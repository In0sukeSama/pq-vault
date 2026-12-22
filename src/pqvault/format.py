"""Byte formats and constants for PQ-Vault (all integers big-endian)."""

from __future__ import annotations

from dataclasses import dataclass

from .errors import FormatError

# .pqv container
FILE_MAGIC = b"PQVLT1"
FILE_VERSION = 0x01
FLAG_SIGNED = 0x01
FLAG_MASK = 0x01

HEADER_SIZE = 1192
CHUNK_SIZE = 65536
TAG_SIZE = 16
CHUNK_RECORD_SIZE = CHUNK_SIZE + TAG_SIZE  # 65552
ED25519_SIGNATURE_SIZE = 64
MLDSA65_SIGNATURE_SIZE = 3309
TRAILER_SIZE = ED25519_SIGNATURE_SIZE + MLDSA65_SIGNATURE_SIZE  # 3373

RECIPIENT_ID_OFFSET = 8
SIGNER_ID_OFFSET = 40
EPHEMERAL_KEY_OFFSET = 72
MLKEM_CIPHERTEXT_OFFSET = 104
ID_SIZE = 32
EPHEMERAL_KEY_SIZE = 32
MLKEM_CIPHERTEXT_SIZE = 1088

ZERO_ID = b"\x00" * ID_SIZE
FILE_KEY_INFO_PREFIX = b"pq-vault-v1-file-key"
SIGNATURE_MESSAGE_PREFIX = b"pq-vault-v1-signature"

# .pub public key file (3207 bytes)
PUB_MAGIC = b"PQVPUB"
PUB_VERSION = 0x01
PUB_X25519_SIZE = 32
PUB_MLKEM_SIZE = 1184
PUB_ED25519_SIZE = 32
PUB_MLDSA_SIZE = 1952
PUB_X25519_OFFSET = 7
PUB_MLKEM_OFFSET = PUB_X25519_OFFSET + PUB_X25519_SIZE  # 39
PUB_ED25519_OFFSET = PUB_MLKEM_OFFSET + PUB_MLKEM_SIZE  # 1223
PUB_MLDSA_OFFSET = PUB_ED25519_OFFSET + PUB_ED25519_SIZE  # 1255
PUB_SIZE = PUB_MLDSA_OFFSET + PUB_MLDSA_SIZE  # 3207

# .sec private key file (223 bytes)
SEC_MAGIC = b"PQVSEC"
SEC_VERSION = 0x01
SEC_MEMORY_OFFSET = 7
SEC_ITERATIONS_OFFSET = 11
SEC_LANES_OFFSET = 15
SEC_SALT_OFFSET = 19
SEC_SALT_SIZE = 16
SEC_NONCE_OFFSET = 35
SEC_NONCE_SIZE = 12
SEC_PREFIX_SIZE = 47
SEC_ENCRYPTED_OFFSET = SEC_PREFIX_SIZE
SEED_X25519_SIZE = 32
SEED_MLKEM_SIZE = 64
SEED_ED25519_SIZE = 32
SEED_MLDSA_SIZE = 32
SEEDS_SIZE = (
    SEED_X25519_SIZE + SEED_MLKEM_SIZE + SEED_ED25519_SIZE + SEED_MLDSA_SIZE
)  # 160
SEC_ENCRYPTED_SIZE = SEEDS_SIZE + TAG_SIZE  # 176
SEC_SIZE = SEC_PREFIX_SIZE + SEC_ENCRYPTED_SIZE  # 223

# Argon2id parameters
ARGON2_MEMORY_KIB = 65536
ARGON2_ITERATIONS = 3
ARGON2_LANES = 4
ARGON2_KEY_SIZE = 32
MAX_ARGON2_MEMORY_KIB = 1_048_576
MIN_ARGON2_ITERATIONS = 1
MAX_ARGON2_ITERATIONS = 10
MIN_ARGON2_LANES = 1
MAX_ARGON2_LANES = 16


@dataclass(frozen=True)
class Header:
    """Parsed 1192-byte file header."""

    version: int
    flags: int
    recipient_id: bytes
    signer_id: bytes
    ephemeral_x25519: bytes
    mlkem_ciphertext: bytes
    raw: bytes

    @property
    def signed(self) -> bool:
        return bool(self.flags & FLAG_SIGNED)


def build_header(
    flags: int,
    recipient_id: bytes,
    signer_id: bytes,
    ephemeral_x25519: bytes,
    mlkem_ciphertext: bytes,
) -> bytes:
    """Build the 1192-byte header. Raises ValueError on inconsistent input."""
    if flags & ~FLAG_MASK:
        raise ValueError("unsupported flags")
    if len(recipient_id) != ID_SIZE or len(signer_id) != ID_SIZE:
        raise ValueError("invalid ID length")
    if len(ephemeral_x25519) != EPHEMERAL_KEY_SIZE:
        raise ValueError("invalid ephemeral key length")
    if len(mlkem_ciphertext) != MLKEM_CIPHERTEXT_SIZE:
        raise ValueError("invalid ML-KEM ciphertext length")
    if flags & FLAG_SIGNED:
        if signer_id == ZERO_ID:
            raise ValueError("signed file needs a signer ID")
    elif signer_id != ZERO_ID:
        raise ValueError("unsigned file must have a zero signer ID")
    raw = (
        FILE_MAGIC
        + bytes([FILE_VERSION, flags])
        + recipient_id
        + signer_id
        + ephemeral_x25519
        + mlkem_ciphertext
    )
    if len(raw) != HEADER_SIZE:
        raise ValueError("invalid header size")
    return raw


def parse_header(raw: bytes) -> Header:
    """Parse and validate the header bytes."""
    if len(raw) != HEADER_SIZE:
        raise FormatError("invalid header length")
    if raw[0:6] != FILE_MAGIC:
        raise FormatError("not a PQ-Vault file (bad magic)")
    version = raw[6]
    if version != FILE_VERSION:
        raise FormatError(f"unsupported file version: {version}")
    flags = raw[7]
    if flags & ~FLAG_MASK:
        raise FormatError(f"unsupported file flags: 0x{flags:02x}")
    recipient_id = raw[RECIPIENT_ID_OFFSET:SIGNER_ID_OFFSET]
    signer_id = raw[SIGNER_ID_OFFSET:EPHEMERAL_KEY_OFFSET]
    ephemeral = raw[EPHEMERAL_KEY_OFFSET:MLKEM_CIPHERTEXT_OFFSET]
    ciphertext = raw[MLKEM_CIPHERTEXT_OFFSET:HEADER_SIZE]
    if flags & FLAG_SIGNED:
        if signer_id == ZERO_ID:
            raise FormatError("signed file has a zero signer ID")
    elif signer_id != ZERO_ID:
        raise FormatError("unsigned file has a non-zero signer ID")
    return Header(
        version=version,
        flags=flags,
        recipient_id=recipient_id,
        signer_id=signer_id,
        ephemeral_x25519=ephemeral,
        mlkem_ciphertext=ciphertext,
        raw=raw,
    )


def validate_body_layout(body_length: int) -> None:
    """Check the encrypted body length rules from the specification."""
    if body_length < TAG_SIZE:
        raise FormatError("truncated file: missing encrypted data")
    rem = body_length % CHUNK_RECORD_SIZE
    if 0 < rem < TAG_SIZE:
        raise FormatError("invalid chunk layout in file")
    if rem == TAG_SIZE and body_length > TAG_SIZE:
        raise FormatError("invalid empty final chunk in file")


def chunk_count_and_final_size(body_length: int) -> tuple[int, int]:
    """Return the number of encrypted chunks and the final record size."""
    validate_body_layout(body_length)
    if body_length == TAG_SIZE:
        return 1, TAG_SIZE
    count = (body_length + CHUNK_RECORD_SIZE - 1) // CHUNK_RECORD_SIZE
    final_size = body_length - (count - 1) * CHUNK_RECORD_SIZE
    return count, final_size
