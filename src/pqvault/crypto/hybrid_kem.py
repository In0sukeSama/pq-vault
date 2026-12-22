"""Hybrid X25519 + ML-KEM-768 key encapsulation and file-key derivation."""

from __future__ import annotations

import hashlib

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from ..errors import CryptoError
from ..format import FILE_KEY_INFO_PREFIX
from .keystore import PublicBundle, SecretKeys


def derive_info(
    header_bytes: bytes,
    recipient_x25519_pk: bytes,
    recipient_mlkem_pk: bytes,
) -> bytes:
    """info = prefix || SHA256(header || recipient_x25519_pk || recipient_mlkem_pk)."""
    transcript = hashlib.sha256(
        header_bytes + recipient_x25519_pk + recipient_mlkem_pk
    ).digest()
    return FILE_KEY_INFO_PREFIX + transcript


def derive_dek(
    ikm: bytes,
    header_bytes: bytes,
    recipient_x25519_pk: bytes,
    recipient_mlkem_pk: bytes,
) -> bytes:
    """HKDF-SHA256(ikm, salt=None, info, 32)."""
    if len(ikm) != 64:
        raise CryptoError("invalid key material length")
    info = derive_info(header_bytes, recipient_x25519_pk, recipient_mlkem_pk)
    try:
        return HKDF(
            algorithm=hashes.SHA256(), length=32, salt=None, info=info
        ).derive(ikm)
    except ValueError as exc:
        raise CryptoError("key derivation failed") from exc


def encapsulate(recipient: PublicBundle) -> tuple[bytes, bytes, bytes]:
    """Create a fresh hybrid encapsulation.

    Return (ephemeral X25519 public bytes, ML-KEM ciphertext, ikm),
    where ikm = ss_pq || ss_x (the order required by the specification).
    """
    ephemeral_sk = X25519PrivateKey.generate()
    ephemeral_pk = ephemeral_sk.public_key().public_bytes_raw()
    try:
        ss_x = ephemeral_sk.exchange(recipient.x25519_pk)
    except ValueError as exc:
        raise CryptoError("X25519 key agreement with recipient key failed") from exc
    try:
        ss_pq, ciphertext = recipient.mlkem_pk.encapsulate()
    except ValueError as exc:
        raise CryptoError("ML-KEM encapsulation failed") from exc
    if len(ss_x) != 32 or len(ss_pq) != 32:
        raise CryptoError("unexpected shared secret size")
    return ephemeral_pk, ciphertext, ss_pq + ss_x


def decapsulate(
    secret: SecretKeys,
    ephemeral_x25519_pk: bytes,
    mlkem_ciphertext: bytes,
) -> bytes:
    """Recover ikm = ss_pq || ss_x from the header values."""
    try:
        peer = X25519PublicKey.from_public_bytes(ephemeral_x25519_pk)
    except ValueError as exc:
        raise CryptoError("invalid ephemeral X25519 public key") from exc
    try:
        ss_x = secret.x25519.exchange(peer)
    except ValueError as exc:
        raise CryptoError("X25519 key agreement failed") from exc
    try:
        ss_pq = secret.mlkem.decapsulate(mlkem_ciphertext)
    except ValueError as exc:
        raise CryptoError("ML-KEM decapsulation failed") from exc
    if len(ss_x) != 32 or len(ss_pq) != 32:
        raise CryptoError("unexpected shared secret size")
    return ss_pq + ss_x
