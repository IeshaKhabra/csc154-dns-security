"""
Iesha Khabra dns_crypto.py 
reusable cryptography module for the DNS Security Simulation

built from the sample code (secure_message.py) reusing the same
RSA-2048 key generation, password-protected PEM storage, SHA-256 hashing and
RSA-PSS signing of a pre-computed hash (utils.Prehashed)

DNSSEC gives authentication and integrity but not confidentiality, so unlike the
sample code nothing here is encrypted with AES, records are only signed

Canonical record format (deterministic, fields always in this order, joined
with "|"):

    name|record_type|address|ttl|key_id|inception|expiration|transaction_id|nonce|status

    name        lower-case, trailing dot removed   (www.example.com)
    record_type upper-case                          (A)
    address     the IP address, or "" for errors    (192.168.1.10)
    ttl         integer seconds                     (300)
    key_id      first 16 hex chars of the key fingerprint
    inception   signature start time, Unix seconds
    expiration  signature end time, Unix seconds
    transaction_id, nonce  copied from the client's query
    status      SUCCESS / NXDOMAIN / NOTIMP

Example:
    www.example.com|A|192.168.1.10|300|3f9a1c...|1764436800|1764437100|abc123|r4nd0m|SUCCESS
"""

import base64
import hashlib
import os
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa, utils

# same PSS settings as the sample code
PSS = padding.PSS(
    mgf=padding.MGF1(hashes.SHA256()),
    salt_length=padding.PSS.MAX_LENGTH,
)

SEPARATOR = "|"

# fields covered by the signature, in canonical order
SIGNED_FIELDS = [
    "name", "record_type", "address", "ttl", "key_id",
    "inception", "expiration", "transaction_id", "nonce", "status",
]
# fields in a response that are not signed (used only for routing/processing or verified another way)
UNSIGNED_FIELDS = {
    "type": "message type, used only to dispatch the message",
    "public_key": "not signed - verified against the trust anchor fingerprint instead",
    "signature": "the signature itself",
}


class ValidationError(Exception):
    """Raised when a DNS response fails any validation check."""


# base64 helpers 
def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode()


def b64d(text: str) -> bytes:
    return base64.b64decode(text.encode(), validate=True)


# key management (from the sample code) 
def generate_keypair(private_path: str, public_path: str, password: bytes, bits: int = 2048):
    """Create an RSA key pair and save it as PEM. The private key is encrypted
    with the password and never leaves this machine."""
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    os.makedirs(os.path.dirname(private_path) or ".", exist_ok=True)
    with open(private_path, "wb") as f:
        f.write(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.BestAvailableEncryption(password),
        ))
    try:
        os.chmod(private_path, 0o600)  # owner read/write only
    except OSError:
        pass
    with open(public_path, "wb") as f:
        f.write(public_pem(private_key.public_key()))
    return private_key, private_key.public_key()


def load_private_key(path: str, password: bytes):
    with open(path, "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=password)


def load_public_key(path: str):
    with open(path, "rb") as f:
        return serialization.load_pem_public_key(f.read())


def public_pem(public_key) -> bytes:
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def public_key_from_pem(pem: str):
    return serialization.load_pem_public_key(pem.encode())


def fingerprint(public_key) -> str:
    """SHA-256 over the DER-encoded public key, as hex. This is the trust anchor."""
    der = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(der).hexdigest()


def key_id(public_key) -> str:
    """Short key identifier: first 16 hex chars of the fingerprint."""
    return fingerprint(public_key)[:16]


# canonical form + signing 
def canonical(fields: dict) -> bytes:
    """Build the deterministic canonical representation of a signed record."""
    values = []
    for name in SIGNED_FIELDS:
        value = fields.get(name, "")
        if name == "name":
            value = str(value).strip().lower().rstrip(".")
        elif name == "record_type":
            value = str(value).strip().upper()
        value = str(value)
        if SEPARATOR in value:
            raise ValueError(f"field {name!r} may not contain {SEPARATOR!r}")
        values.append(value)
    return SEPARATOR.join(values).encode("utf-8")


def sign_fields(fields: dict, private_key) -> str:
    """Hash the canonical record with SHA-256 and sign the hash (RSA-PSS),
    exactly like the sample code signs a message hash. Returns base64."""
    digest = hashlib.sha256(canonical(fields)).digest()
    signature = private_key.sign(digest, PSS, utils.Prehashed(hashes.SHA256()))
    return b64e(signature)


def verify_fields(fields: dict, signature_b64: str, public_key) -> None:
    """Rebuild the canonical record, hash it and verify. Raises ValidationError."""
    try:
        signature = b64d(signature_b64)
    except Exception:
        raise ValidationError("signature is not valid base64 (corrupted)")
    digest = hashlib.sha256(canonical(fields)).digest()
    try:
        public_key.verify(signature, digest, PSS, utils.Prehashed(hashes.SHA256()))
    except InvalidSignature:
        raise ValidationError(
            "signature INVALID - a signed field was modified or the signature is corrupted")


# building a signed response (server side) 
def build_response(query: dict, address: str, status: str, ttl: int,
                   private_key, public_key, validity_seconds: int = 300,
                   now: int = None) -> dict:
    now = int(time.time()) if now is None else now
    response = {
        "type": "DNS_RESPONSE",
        "transaction_id": query.get("transaction_id", ""),
        "nonce": query.get("nonce", ""),
        "name": str(query.get("name", "")).strip().lower().rstrip("."),
        "record_type": str(query.get("record_type", "")).strip().upper(),
        "address": address,
        "ttl": ttl,
        "key_id": key_id(public_key),
        "inception": now,
        "expiration": now + validity_seconds,
        "status": status,
        "public_key": public_pem(public_key).decode(),
    }
    response["signature"] = sign_fields(response, private_key)
    return response


# validating a response (client side)
def validate_response(response: dict, query: dict, trusted_fingerprint: str,
                      now: int = None, clock_skew: int = 30) -> dict:
    """Run every check, in order, before the address may be trusted.
    Returns the response on success, raises ValidationError on any failure."""
    now = int(time.time()) if now is None else now

    if response.get("type") != "DNS_RESPONSE":
        raise ValidationError("not a DNS_RESPONSE message")

    # 1. must be signed at all
    if not response.get("signature"):
        raise ValidationError("response is UNSIGNED - refusing to trust it")

    # 2. trust anchor: the key must match our configured fingerprint
    pem = response.get("public_key")
    if not pem:
        raise ValidationError("response carries no public key")
    try:
        server_key = public_key_from_pem(pem)
    except Exception:
        raise ValidationError("public key in response could not be parsed")
    fp = fingerprint(server_key)
    if fp != trusted_fingerprint.strip().lower():
        raise ValidationError(
            f"UNTRUSTED KEY - fingerprint {fp[:16]}... does not match trust anchor "
            f"{trusted_fingerprint[:16]}... (key substitution?)")
    if response.get("key_id") != fp[:16]:
        raise ValidationError("key_id does not match the trusted key")

    # 3. digital signature over the canonical record
    verify_fields(response, response["signature"], server_key)

    # 4. transaction id and nonce must echo our query (stops replay)
    if response.get("transaction_id") != query["transaction_id"]:
        raise ValidationError("transaction_id does not match our query (replayed or forged response)")
    if response.get("nonce") != query["nonce"]:
        raise ValidationError("nonce does not match our query (replayed response)")

    # 5. record contents must answer the question we asked
    if response.get("name") != query["name"].strip().lower().rstrip("."):
        raise ValidationError("answer is for a different domain name")
    if response.get("record_type") != query["record_type"].strip().upper():
        raise ValidationError("answer is for a different record type")

    # 6. validity period (stale / not-yet-valid)
    try:
        inception, expiration = int(response["inception"]), int(response["expiration"])
    except (KeyError, TypeError, ValueError):
        raise ValidationError("missing or malformed validity period")
    if now + clock_skew < inception:
        raise ValidationError("signature is not valid yet (inception in the future)")
    if now > expiration:
        raise ValidationError(
            f"STALE response - signature expired {now - expiration} s ago")

    return response


def new_nonce() -> str:
    return b64e(os.urandom(16))


def new_transaction_id() -> str:
    return os.urandom(4).hex()
