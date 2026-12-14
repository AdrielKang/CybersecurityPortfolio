import base64
import json
import os
import socket
import threading
from datetime import datetime, timezone
import pytest
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from client import run_client
from common import (
    GROUP_ID,
    KEYS,
    aes_decrypt,
    aes_encrypt,
    app_aad,
    b64d,
    b64e,
    canonical,
    derive_keys,
    finished,
    load_certificate,
    load_ed_private,
    load_trust_store,
    sign,
    transcript_hash,
    transcript_obj,
    verify,
    verify_certificate,
)
from protocol import server_handshake, validate_hello


# Sanitized structured security logging (step 10 from workbench example)
def security_event(
    group_id: str,
    session_id: str,
    message_type: str,
    result: str,
    failure_category: str | None = None,
    log_filepath: str = "evidence/security_events.log",
) -> str:
    """Return a sanitized JSON event with no secret material."""
    event = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "group_id": group_id,
        "session_id": session_id,
        "message_type": message_type,
        "result": result,
        "failure_category": failure_category,
    }
    json_log = json.dumps(event, sort_keys=True)

    # Ensure evidence directory exists
    os.makedirs(os.path.dirname(log_filepath), exist_ok=True)

    # Append JSON line directly to security_events.log
    with open(log_filepath, "a", encoding="utf-8") as f:
        f.write(json_log + "\n")

    return json_log


# Helper Fixture for In-Memory Socket Pairing
# @pytest.fixture ensures clean-up between each test and creates new fresh socket pairs. Avoids causing interference between tests
@pytest.fixture
def socket_pair():
    """Creates a connected pair of local sockets for testing client-server interactions without port binding issues."""
    server_sock, client_sock = socket.socketpair()
    yield server_sock, client_sock
    server_sock.close()
    client_sock.close()


# =====================================================================
# P1: Normal Mutual Authentication
# =====================================================================
def test_P1_normal_mutual_authentication(socket_pair):
    """P1: Valid run results in session acceptance and protected message delivery."""
    server_sock, client_sock = socket_pair
    server_result = []

    def server_thread():
        res = server_handshake(server_sock, group_id=GROUP_ID)
        server_result.append(res)

    t1 = threading.Thread(target=server_thread)
    t1.start()

    app_payload = b"g4: Hello Bob"
    client_success = run_client(
        client_sock, group_id=GROUP_ID, application=app_payload
    )
    t1.join()

    assert client_success is True, "P1 FAILURE: Client failed normal authentication sequence."
    assert (
        len(server_result) > 0 and server_result[0] is True
    ), f"P1 FAILURE: Server rejected valid client connection (server_result={server_result})."

    # Log successful authentication
    security_event(
        group_id=GROUP_ID,
        session_id="p1-session-success",
        message_type="handshake_completion",
        result="success",
        failure_category=None,
    )


# =====================================================================
# P2: Replay Attack (Reused Session or Nonce)
# =====================================================================
def test_P2_replay_authentication_rejected(socket_pair):
    """P2: Replaying a previously used sessionID or nonce is rejected."""
    server_sock1, client_sock1 = socket_pair
    # generate random base64 sessionID to re-use accross 2 session attempts
    reused_session_id = b64e(os.urandom(16))

    # First Session (Legitimate Baseline)
    def server_thread1():
        server_handshake(server_sock1, group_id=GROUP_ID)

    t2a = threading.Thread(target=server_thread1)
    t2a.start()

    app_payload = b"g4: Msg 1"
    run_client(
        client_sock1,
        group_id=GROUP_ID,
        session_id=reused_session_id,
        application=app_payload,
    )
    t2a.join()

    # Second Session (Replay Attempt)
    server_sock2, client_sock2 = socket.socketpair()
    # Timeout is required as client will be left hanging as explained in the report in part 4.
    server_sock2.settimeout(5.0)
    client_sock2.settimeout(5.0)

    server_result = []

    try:
        def server_thread2():
            res = server_handshake(server_sock2, group_id=GROUP_ID)
            server_result.append(res)

        t2b = threading.Thread(target=server_thread2)
        t2b.start()

        client_success = False
        try:
            client_success = run_client(
                client_sock2,
                group_id=GROUP_ID,
                session_id=reused_session_id,
                application=b"g4: Replayed Msg",
            )
        except (socket.timeout, ConnectionResetError, BrokenPipeError):
            client_success = False

        t2b.join()

        assert (
            len(server_result) > 0 and server_result[0] is False
        ), f"P2 REPLAY ATTACK VULNERABILITY DETECTED: Server accepted duplicate sessionID/nonce '{reused_session_id}'."
        assert (
            client_success is False
        ), "P2 REPLAY ATTACK VULNERABILITY DETECTED: Client completed handshake on a replayed session ID."

        # Log replay rejection event
        security_event(
            group_id=GROUP_ID,
            session_id=reused_session_id,
            message_type="CLIENT_HELLO",
            result="rejected",
            failure_category="replay_detected",
        )

    finally:
        server_sock2.close()
        client_sock2.close()


# =====================================================================
# P3: Message Tampering (Ephemeral Key in our case)
# =====================================================================
def test_P3_tampered_hello_field_fails_verification():
    """P3: Modifying transcript fields breaks signature verification."""
    #alice_private.pem is the name of the file containing her permanent key
    alice_private = load_ed_private(KEYS / "alice_private.pem")
    alice_cert = load_certificate("alice")
    trust = load_trust_store()
    alice_pub = verify_certificate(alice_cert, trust, "alice")

    session_id = "test-session-123"

    client_hello = {
        "type": "CLIENT_HELLO",
        "version": "1.0",
        "groupID": GROUP_ID,
        "sessionID": session_id,
        "identity": "alice",
        "role": "client",
        "algorithms": ["Ed25519", "X25519", "HKDF-SHA256", "HMAC-SHA256", "AES-256-GCM"],
        "nonce": b64e(os.urandom(32)),
        "ephemeralPublicKey": b64e(x25519.X25519PrivateKey.generate().public_key().public_bytes_raw()),
    }
    server_hello = {
        "type": "SERVER_HELLO",
        "version": "1.0",
        "groupID": GROUP_ID,
        "sessionID": session_id,
        "identity": "bob",
        "role": "server",
        "algorithms": ["Ed25519", "X25519", "HKDF-SHA256", "HMAC-SHA256", "AES-256-GCM"],
        "nonce": b64e(os.urandom(32)),
        "ephemeralPublicKey": b64e(x25519.X25519PrivateKey.generate().public_key().public_bytes_raw()),
    }
    #generate valid signature over original transcript
    original_transcript = transcript_obj(client_hello, server_hello)
    signature = sign(alice_private, original_transcript)

    # Tamper with identity field in transit
    tampered_client_hello = dict(client_hello)
    tampered_client_hello["identity"] = "mallory"
    tampered_transcript = transcript_obj(tampered_client_hello, server_hello)

    try:
        verify(alice_pub, signature, tampered_transcript)
        pytest.fail("P3 TAMPERING VULNERABILITY DETECTED: Tampered transcript was verified.")
    except InvalidSignature:
        # Log signature failure event
        security_event(
            group_id=GROUP_ID,
            session_id=session_id,
            message_type="CLIENT_HELLO",
            result="rejected",
            failure_category="signature_failure",
        )


# =====================================================================
# P4: Ephemeral Key Substitution (MitM Attempt)
# =====================================================================
def test_P4_ephemeral_key_substitution_fails():
    """P4: Attacker substitutes their ephemeral key in the transcript."""
    alice_private = load_ed_private(KEYS / "alice_private.pem")
    alice_pub = verify_certificate(load_certificate("alice"), load_trust_store(), "alice")

    session_id = "mitm-session"

    client_hello = {
        "type": "CLIENT_HELLO",
        "version": "1.0",
        "groupID": GROUP_ID,
        "sessionID": session_id,
        "identity": "alice",
        "role": "client",
        "algorithms": ["Ed25519", "X25519", "HKDF-SHA256", "HMAC-SHA256", "AES-256-GCM"],
        "nonce": b64e(os.urandom(32)),
        "ephemeralPublicKey": b64e(x25519.X25519PrivateKey.generate().public_key().public_bytes_raw()),
    }
    server_hello = {
        "type": "SERVER_HELLO",
        "version": "1.0",
        "groupID": GROUP_ID,
        "sessionID": session_id,
        "identity": "bob",
        "role": "server",
        "algorithms": ["Ed25519", "X25519", "HKDF-SHA256", "HMAC-SHA256", "AES-256-GCM"],
        "nonce": b64e(os.urandom(32)),
        "ephemeralPublicKey": b64e(x25519.X25519PrivateKey.generate().public_key().public_bytes_raw()),
    }

    alice_signature = sign(alice_private, transcript_obj(client_hello, server_hello))

    # Attacker subtstitutes Alice's ephemeral key with their own key in transit
    attacker_eph = x25519.X25519PrivateKey.generate()
    substituted_client_hello = dict(client_hello)
    substituted_client_hello["ephemeralPublicKey"] = b64e(attacker_eph.public_key().public_bytes_raw())

    # Server tries to verify Alice's signature agaisnt the transcript containing attacker's key
    substituted_transcript = transcript_obj(substituted_client_hello, server_hello)
    try:
        verify(alice_pub, alice_signature, substituted_transcript)
        pytest.fail("P4 MITM VULNERABILITY DETECTED: Ephemeral key substitution attack was accepted.")
    except InvalidSignature:
        # Log key substitution signature failure
        security_event(
            group_id=GROUP_ID,
            session_id=session_id,
            message_type="CLIENT_HELLO",
            result="rejected",
            failure_category="signature_failure",
        )


# =====================================================================
# P5: Untrusted / Rogue Signing Key
# =====================================================================
def test_P5_untrusted_signing_key_rejected():
    """P5: Signature made by an untrusted long-term key is rejected."""
    # Generate uncertified Ed25519 private key to simulate an attacker's key pair (long-term key)
    attacker_private = ed25519.Ed25519PrivateKey.generate()
    session_id = "untrusted-key-session"

    # Load legitimate trust store containing only Alice and Bob
    trust = load_trust_store()
    alice_pub = verify_certificate(load_certificate("alice"), trust, "alice")

    # Signing a transcript using the attacker's untrusted key
    dummy_transcript = {"test": "data"}
    forged_signature = sign(attacker_private, dummy_transcript)

    try:
        verify(alice_pub, forged_signature, dummy_transcript)
        pytest.fail("P5 IMPERSONATION VULNERABILITY DETECTED: Untrusted signing key was verified.")
    except InvalidSignature:
        # Log untrusted key failure
        security_event(
            group_id=GROUP_ID,
            session_id=session_id,
            message_type="CLIENT_HELLO",
            result="rejected",
            failure_category="untrusted_key_rejected",
        )


# =====================================================================
# P6: AEAD Payload Tampering (Ciphertext, AAD, Nonce)
# =====================================================================
# run same test on each tampering
@pytest.mark.parametrize("tamper_type", ["ciphertext", "nonce", "aad"])
def test_P6_aead_tampering_fails_closed(tamper_type):
    """P6: Modifying AEAD ciphertext, AAD, or Nonce fails verification without releasing plaintext."""
    # Generate random AES-256 key to build standard AAD, and encrypt a plaintext payload using AES-GCM
    key = os.urandom(32)
    session_id = "aead-tamper-session"
    aad = app_aad(GROUP_ID, session_id, "APPLICATION")
    plaintext = b"g4: Confidential Data"

    nonce, ciphertext = aes_encrypt(key, plaintext, aad)

    # tmapering with ciphertext by flipping the last byte (line 446 workbench)
    if tamper_type == "ciphertext":
        tampered_ciphertext = bytearray(ciphertext)
        tampered_ciphertext[-1] ^= 0x01
        try:
            aes_decrypt(key, nonce, bytes(tampered_ciphertext), aad)
            pytest.fail("P6 AEAD TAMPERING DETECTED: Modified ciphertext was accepted.")
        except InvalidTag:
            security_event(
                group_id=GROUP_ID,
                session_id=session_id,
                message_type="application_record",
                result="rejected",
                failure_category="aead_verification_failed",
            )
    # keep original ciphertext, but modify the nonce
    elif tamper_type == "nonce":
        tampered_nonce = bytearray(nonce)
        tampered_nonce[0] ^= 0x01
        try:
            aes_decrypt(key, bytes(tampered_nonce), ciphertext, aad)
            pytest.fail("P6 AEAD TAMPERING DETECTED: Modified nonce was accepted.")
        except InvalidTag:
            security_event(
                group_id=GROUP_ID,
                session_id=session_id,
                message_type="application_record",
                result="rejected",
                failure_category="aead_verification_failed",
            )
    # Keep orginal ciphertext and nonce, but modify sessionID in AAD
    elif tamper_type == "aad":
        tampered_aad = app_aad(GROUP_ID, "different-session-id", "APPLICATION")
        try:
            aes_decrypt(key, nonce, ciphertext, tampered_aad)
            pytest.fail("P6 AEAD TAMPERING DETECTED: Mismatched AAD was accepted.")
        except InvalidTag:
            security_event(
                group_id=GROUP_ID,
                session_id=session_id,
                message_type="application_record",
                result="rejected",
                failure_category="aead_verification_failed",
            )