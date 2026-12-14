"""ECDSA (P-256) key handling, signing and verification.

Accounts are identified by their compressed public key encoded as hex.
"""
import hashlib

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

CURVE = ec.SECP256R1()


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def generate_keypair() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(CURVE)


def public_key_hex(private_key: ec.EllipticCurvePrivateKey) -> str:
    raw = private_key.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint
    )
    return raw.hex()


def sign(private_key: ec.EllipticCurvePrivateKey, message: bytes) -> str:
    return private_key.sign(message, ec.ECDSA(hashes.SHA256())).hex()


def verify(public_key_hex_str: str, message: bytes, signature_hex: str) -> bool:
    """Return True only if the signature is valid. Never raises on bad input."""
    try:
        pub = ec.EllipticCurvePublicKey.from_encoded_point(
            CURVE, bytes.fromhex(public_key_hex_str)
        )
        pub.verify(bytes.fromhex(signature_hex), message, ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError):
        return False
