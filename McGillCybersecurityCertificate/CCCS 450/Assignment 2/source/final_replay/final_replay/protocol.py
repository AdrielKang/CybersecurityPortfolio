import os
import socket
import hashlib
from dataclasses import dataclass
from common import *
from logger import security_log

ALGORITHMS = ["Ed25519", "X25519", "HKDF-SHA256", "HMAC-SHA256", "AES-256-GCM"]


@dataclass
class Session:
    group_id: str
    session_id: str
    client_nonce: bytes
    server_nonce: bytes
    client_eph_private: object
    server_eph_private: object
    client_key: bytes
    server_key: bytes
    client_finished_key: bytes
    transcript_hash: bytes


def make_hello(identity, role, session_id, nonce, eph_public):
    return {
        "type": "CLIENT_HELLO" if role == "client" else "SERVER_HELLO",
        "version": VERSION,
        "groupID": GROUP_ID,
        "sessionID": session_id,
        "identity": identity,
        "role": role,
        "algorithms": ALGORITHMS,
        "nonce": b64e(nonce),
        "ephemeralPublicKey": b64e(eph_public),
    }


def validate_hello(msg, expected_type, expected_identity, expected_role, expected_group, expected_session):
    required = {"type", "version", "groupID", "sessionID", "identity", "role", "algorithms", "nonce", "ephemeralPublicKey"}
    if set(msg) != required:
        raise ValueError("malformed hello fields")
    if msg["type"] != expected_type or msg["version"] != VERSION:
        raise ValueError("invalid message type or protocol version")
    if msg["groupID"] != expected_group or msg["sessionID"] != expected_session:
        raise ValueError("context mismatch")
    if msg["identity"] != expected_identity or msg["role"] != expected_role:
        raise ValueError("identity/role mismatch")
    if msg["algorithms"] != ALGORITHMS:
        raise ValueError("algorithm mismatch")
    if len(b64d(msg["nonce"])) != 32 or len(b64d(msg["ephemeralPublicKey"])) != 32:
        raise ValueError("invalid fresh value length")


def build_session(client_hello, server_hello, client_eph_private, server_eph_private, shared_secret):
    th = transcript_hash(client_hello, server_hello)
    client_key, server_key, finished_key = derive_keys(shared_secret, th)
    return Session(
        GROUP_ID, client_hello["sessionID"], b64d(client_hello["nonce"]), b64d(server_hello["nonce"]),
        client_eph_private, server_eph_private, client_key, server_key, finished_key, th
    )


def server_handshake(conn, group_id=GROUP_ID, weak=False):
    # Server trusts Alice through the local CA-backed trust store.
    first = recv_frame(conn)
    session_id = first.get("sessionID", "unknown")
    try:
        validate_hello(first, "CLIENT_HELLO", "alice", "client", group_id, session_id)
        trust = load_trust_store()
        alice_cert = load_certificate("alice")
        alice_pub = verify_certificate(alice_cert, trust, "alice")
        security_log(group_id, session_id, "TRUST_VERIFY", "SUCCESS")

        # lab switch: weak=True deliberately omits replay checks.
        # This mode is only for isolated localhost tests
        client_nonce = b64d(first["nonce"])
        if not weak:
            # Replay protection: this server instance keeps session IDs/nonces in memory.
            if session_id in USED_SESSIONS:
                raise ProtocolError("REPLAY", "session already used")
            USED_SESSIONS.add(session_id)
            if client_nonce in USED_NONCES:
                raise ProtocolError("REPLAY", "nonce already used")
            USED_NONCES.add(client_nonce)

        server_nonce = os.urandom(32)
        server_eph = x25519.X25519PrivateKey.generate()
        server_hello = make_hello("bob", "server", session_id, server_nonce, server_eph.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))
        send_frame(conn, server_hello)
        security_log(group_id, session_id, "SESSION_VALUES", "SUCCESS")

        auth = recv_frame(conn)
        if auth.get("type") != "CLIENT_AUTH":
            raise ProtocolError("PROTOCOL", "expected client authentication")
        expected = transcript_hash(first, server_hello, weak=weak)
        verify(alice_pub, auth["signature"], transcript_obj(first, server_hello, weak=weak))
        if b64d(auth["transcriptHash"]) != expected:
            raise ProtocolError("TRANSCRIPT", "transcript hash mismatch")
        security_log(group_id, session_id, "CLIENT_SIGNATURE_VERIFY", "SUCCESS")

        bob_private = load_ed_private(KEYS / "bob_private.pem")
        server_signature = sign(bob_private, transcript_obj(first, server_hello, weak=weak))
        send_frame(conn, {"type": "SERVER_AUTH", "signature": server_signature, "transcriptHash": b64e(expected)})
        security_log(group_id, session_id, "SERVER_SIGNATURE_VERIFY", "SUCCESS")

        client_eph = load_x_public(first["ephemeralPublicKey"])
        shared = server_eph.exchange(client_eph)
        th = expected
        client_key, server_key, finished_key = derive_keys(shared, th)
        security_log(group_id, session_id, "KEY_DERIVATION", "SUCCESS")

        expected_client_finished = finished(finished_key, b"client-finished", th)
        fin = recv_frame(conn)
        if fin.get("type") != "CLIENT_FINISHED" or b64d(fin["value"]) != expected_client_finished:
            raise ProtocolError("FINISHED", "client finished verification failed")
        security_log(group_id, session_id, "CLIENT_FINISHED", "SUCCESS")

        server_finished = finished(finished_key, b"server-finished", th)
        send_frame(conn, {"type": "SERVER_FINISHED", "value": b64e(server_finished)})
        security_log(group_id, session_id, "SERVER_FINISHED", "SUCCESS")

        app = recv_frame(conn)
        if app.get("type") != "APPLICATION":
            raise ProtocolError("PROTOCOL", "expected application message")
        aad = app_aad(group_id, session_id, "APPLICATION")
        plaintext = aes_decrypt(client_key, b64d(app["nonce"]), b64d(app["ciphertext"]), aad)
        # Do not log plaintext. This check demonstrates authenticated decryption.
        if not plaintext.startswith(b"g4:"):
            raise ProtocolError("CONTEXT", "group-specific message rejected")
        security_log(group_id, session_id, "APPLICATION", "SUCCESS")
        return True
    except ProtocolError as e:
        security_log(group_id, session_id, e.category, "FAILURE", e.detail)
        return False
    except Exception as e:
        security_log(group_id, session_id, "HANDSHAKE", "FAILURE", type(e).__name__)
        return False


class ProtocolError(Exception):
    def __init__(self, category, detail):
        super().__init__(detail)
        self.category = category
        self.detail = detail


USED_SESSIONS = set()
USED_NONCES = set()
