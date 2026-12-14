
import base64
import hashlib
import json
import os
import struct
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.hmac import HMAC

BASE = Path(__file__).resolve().parent
KEYS = BASE / "keys"
VERSION = "1.0"
GROUP_ID = "g4"
MAX_FRAME = 1024 * 1024


def b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def b64d(s: str) -> bytes:
    return base64.b64decode(s.encode("ascii"), validate=True)


def canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def fingerprint(public_key_bytes: bytes) -> str:
    return hashlib.sha256(public_key_bytes).hexdigest()


def send_frame(sock, obj: dict):
    data = canonical(obj)
    if len(data) > MAX_FRAME:
        raise ValueError("frame too large")
    sock.sendall(struct.pack("!I", len(data)) + data)


def recv_frame(sock) -> dict:
    header = _recv_exact(sock, 4)
    if not header:
        raise ConnectionError("peer closed connection")
    n = struct.unpack("!I", header)[0]
    if n <= 0 or n > MAX_FRAME:
        raise ValueError("invalid frame length")
    data = _recv_exact(sock, n)
    return json.loads(data.decode())


def _recv_exact(sock, n):
    chunks = []
    remaining = n
    while remaining:
        chunk = sock.recv(remaining)
        if not chunk:
            raise ConnectionError("peer closed connection")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def load_ed_private(path: Path):
    return serialization.load_pem_private_key(path.read_bytes(), password=None)


def load_ed_public(path: Path):
    return serialization.load_pem_public_key(path.read_bytes())


def load_x_public(b64: str):
    return x25519.X25519PublicKey.from_public_bytes(b64d(b64))


def sign(private_key, obj: dict) -> str:
    return b64e(private_key.sign(canonical(obj)))


def verify(public_key, signature_b64: str, obj: dict):
    public_key.verify(b64d(signature_b64), canonical(obj))


def derive_keys(shared_secret: bytes, transcript_hash: bytes):
    # 128-bit AES keys plus two independent 256-bit Finished HMAC keys.
    material = HKDF(
        algorithm=hashes.SHA256(),
        length=96,
        salt=transcript_hash,
        info=b"CCCS450/1.0/SESSION-KEYS/" + transcript_hash,
    ).derive(shared_secret)
    return material[:32], material[32:64], material[64:96]


def finished(key: bytes, label: bytes, transcript_hash: bytes) -> bytes:
    h = HMAC(key, hashes.SHA256())
    h.update(label + b"|" + transcript_hash)
    return h.finalize()


def aes_encrypt(key: bytes, plaintext: bytes, aad: bytes):
    nonce = os.urandom(12)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)
    return nonce, ciphertext


def aes_decrypt(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
    return AESGCM(key).decrypt(nonce, ciphertext, aad)


def transcript_obj(client_hello: dict, server_hello: dict, weak=False):
    # Weak mode intentionally excludes server nonce from the signed transcript.
    # This is ONLY for the isolated Part 3 replay demonstration.
    fields = {
        "version": client_hello["version"],
        "groupID": client_hello["groupID"],
        "sessionID": client_hello["sessionID"],
        "clientIdentity": client_hello["identity"],
        "serverIdentity": server_hello["identity"],
        "clientRole": client_hello["role"],
        "serverRole": server_hello["role"],
        "algorithms": client_hello["algorithms"],
        "clientNonce": client_hello["nonce"],
        "clientEphemeral": client_hello["ephemeralPublicKey"],
        "serverEphemeral": server_hello["ephemeralPublicKey"],
    }
    if not weak:
        fields["serverNonce"] = server_hello["nonce"]
    return fields


def transcript_hash(client_hello: dict, server_hello: dict, weak=False) -> bytes:
    return hashlib.sha256(canonical(transcript_obj(client_hello, server_hello, weak))).digest()


def app_aad(group_id: str, session_id: str, message_type: str) -> bytes:
    return canonical({"groupID": group_id, "sessionID": session_id, "messageType": message_type})


def load_certificate(name: str) -> dict:
    return json.loads((KEYS / f"{name}.cert.json").read_text())


def load_trust_store() -> dict:
    return json.loads((KEYS / "trust_store.json").read_text())


def verify_certificate(cert: dict, trust_store: dict, expected_identity: str):
    if cert["version"] != 1 or cert["identity"] != expected_identity:
        raise ValueError("invalid certificate identity/version")
    if cert["issuer"] != trust_store["issuer"]:
        raise ValueError("untrusted certificate issuer")
    if cert["publicKeyFingerprint"] != fingerprint(b64d(cert["publicKey"])):
        raise ValueError("certificate fingerprint mismatch")
    ca_pub = ed25519.Ed25519PublicKey.from_public_bytes(b64d(trust_store["caPublicKey"]))
    unsigned = dict(cert)
    sig = unsigned.pop("signature")
    verify(ca_pub, sig, unsigned)
    expected_fp = trust_store["trustedIdentities"].get(expected_identity)
    if expected_fp != cert["publicKeyFingerprint"]:
        raise ValueError("identity not present in trusted store")
    return ed25519.Ed25519PublicKey.from_public_bytes(b64d(cert["publicKey"]))
