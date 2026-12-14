import os
import socket
from datetime import datetime, timezone
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import x25519
from common import *
from logger import security_log
from protocol import make_hello, transcript_obj, transcript_hash

HOST = "127.0.0.1"
PORT = 5050


def run_client(sock, group_id=GROUP_ID, session_id=None, application=b"g4: Hello from Alice"):
    session_id = session_id or b64e(os.urandom(16))
    try:
        trust = load_trust_store()
        bob_cert = load_certificate("bob")
        bob_pub = verify_certificate(bob_cert, trust, "bob")
        security_log(group_id, session_id, "TRUST_VERIFY", "SUCCESS")

        alice_private = load_ed_private(KEYS / "alice_private.pem")
        client_nonce = os.urandom(32)
        client_eph = x25519.X25519PrivateKey.generate()
        client_hello = make_hello("alice", "client", session_id, client_nonce,
            client_eph.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))
        send_frame(sock, client_hello)

        server_hello = recv_frame(sock)
        from protocol import validate_hello
        validate_hello(server_hello, "SERVER_HELLO", "bob", "server", group_id, session_id)
        security_log(group_id, session_id, "SESSION_VALUES", "SUCCESS")

        th = transcript_hash(client_hello, server_hello)
        signature = sign(alice_private, transcript_obj(client_hello, server_hello))
        send_frame(sock, {"type": "CLIENT_AUTH", "signature": signature, "transcriptHash": b64e(th)})
        security_log(group_id, session_id, "CLIENT_SIGNATURE_GENERATED", "SUCCESS")

        server_auth = recv_frame(sock)
        if server_auth.get("type") != "SERVER_AUTH":
            raise ValueError("expected server authentication")
        verify(bob_pub, server_auth["signature"], transcript_obj(client_hello, server_hello))
        if b64d(server_auth["transcriptHash"]) != th:
            raise ValueError("server transcript hash mismatch")
        security_log(group_id, session_id, "SERVER_SIGNATURE_VERIFY", "SUCCESS")

        server_eph = load_x_public(server_hello["ephemeralPublicKey"])
        shared = client_eph.exchange(server_eph)
        client_key, server_key, finished_key = derive_keys(shared, th)
        security_log(group_id, session_id, "KEY_DERIVATION", "SUCCESS")

        cf = finished(finished_key, b"client-finished", th)
        send_frame(sock, {"type": "CLIENT_FINISHED", "value": b64e(cf)})
        security_log(group_id, session_id, "CLIENT_FINISHED", "SUCCESS")

        sf = recv_frame(sock)
        if sf.get("type") != "SERVER_FINISHED" or b64d(sf["value"]) != finished(finished_key, b"server-finished", th):
            raise ValueError("server finished verification failed")
        security_log(group_id, session_id, "SERVER_FINISHED", "SUCCESS")

        aad = app_aad(group_id, session_id, "APPLICATION")
        nonce, ciphertext = aes_encrypt(client_key, application, aad)
        send_frame(sock, {"type": "APPLICATION", "nonce": b64e(nonce), "ciphertext": b64e(ciphertext)})
        security_log(group_id, session_id, "APPLICATION", "SUCCESS")
        return True
    except Exception as e:
        security_log(group_id, session_id, "CLIENT", "FAILURE", type(e).__name__)
        return False


if __name__ == "__main__":
    print(f"CCCS450 client | groupID={GROUP_ID} | time={datetime.now(timezone.utc).isoformat()} | version={VERSION}")
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.connect((HOST, PORT))
        run_client(s)
