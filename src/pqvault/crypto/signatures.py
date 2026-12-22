"""Optional Ed25519 + ML-DSA-65 signature trailer."""

from __future__ import annotations

from cryptography.exceptions import InvalidSignature

from ..errors import CryptoError, VerificationError
from ..format import (
    ED25519_SIGNATURE_SIZE,
    SIGNATURE_MESSAGE_PREFIX,
    TRAILER_SIZE,
)
from .keystore import PublicBundle, SecretKeys


def signature_message(digest: bytes) -> bytes:
    """msg = b"pq-vault-v1-signature" || digest."""
    return SIGNATURE_MESSAGE_PREFIX + digest


def sign_digest(secret: SecretKeys, digest: bytes) -> bytes:
    """Return trailer = Ed25519 signature || ML-DSA-65 signature."""
    if len(digest) != 64:
        raise CryptoError("invalid signature digest length")
    message = signature_message(digest)
    try:
        ed_signature = secret.ed25519.sign(message)
        mldsa_signature = secret.mldsa.sign(message)
    except ValueError as exc:
        raise CryptoError("signing failed") from exc
    trailer = ed_signature + mldsa_signature
    if len(trailer) != TRAILER_SIZE:
        raise CryptoError("unexpected signature trailer size")
    return trailer


def verify_trailer(sender: PublicBundle, digest: bytes, trailer: bytes) -> None:
    """Verify both signatures. Raise VerificationError if either fails."""
    if len(digest) != 64:
        raise VerificationError("invalid signature digest length")
    if len(trailer) != TRAILER_SIZE:
        raise VerificationError("signature trailer has wrong length")
    message = signature_message(digest)
    ed_signature = trailer[:ED25519_SIGNATURE_SIZE]
    mldsa_signature = trailer[ED25519_SIGNATURE_SIZE:]
    try:
        sender.ed25519_pk.verify(ed_signature, message)
    except (InvalidSignature, ValueError) as exc:
        raise VerificationError("Ed25519 signature verification failed") from exc
    try:
        sender.mldsa_pk.verify(mldsa_signature, message)
    except (InvalidSignature, ValueError) as exc:
        raise VerificationError("ML-DSA-65 signature verification failed") from exc
