import json
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from common import KEYS, b64e, fingerprint, canonical, sign

KEYS.mkdir(exist_ok=True)

ca_private = ed25519.Ed25519PrivateKey.generate()
ca_public = ca_private.public_key()
(KEYS / "ca_private.pem").write_bytes(ca_private.private_bytes(
    serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
(KEYS / "ca_public.pem").write_bytes(ca_public.public_bytes(
    serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))

trusted = {}
for name in ("alice", "bob"):
    priv = ed25519.Ed25519PrivateKey.generate()
    pub = priv.public_key()
    pub_bytes = pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    (KEYS / f"{name}_private.pem").write_bytes(priv.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    (KEYS / f"{name}_public.pem").write_bytes(pub.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    cert = {
        "version": 1,
        "issuer": "CCCS450-LAB-CA",
        "identity": name,
        "publicKey": b64e(pub_bytes),
        "publicKeyFingerprint": fingerprint(pub_bytes),
    }
    cert["signature"] = sign(ca_private, cert)
    (KEYS / f"{name}.cert.json").write_text(json.dumps(cert, indent=2))
    trusted[name] = cert["publicKeyFingerprint"]

trust = {
    "version": 1,
    "issuer": "CCCS450-LAB-CA",
    "caPublicKey": b64e(ca_public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)),
    "trustedIdentities": trusted,
}
(KEYS / "trust_store.json").write_text(json.dumps(trust, indent=2))
print("Generated localhost-only lab keys and trust material for Alice and Bob.")
