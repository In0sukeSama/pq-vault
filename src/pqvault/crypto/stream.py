"""Chunked AES-256-GCM file encryption, decryption and verification."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
from typing import BinaryIO

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .. import format as fmt
from ..errors import (
    CryptoError,
    FileError,
    FormatError,
    RecipientError,
    VerificationError,
)
from ..fileio import AtomicFile, open_input, read_up_to
from . import hybrid_kem, signatures
from .keystore import (
    PublicBundle,
    SecretKeys,
    public_bundle_from_secret,
)


@dataclass(frozen=True)
class FileLayout:
    """Header and body layout of an inspected .pqv file."""

    header: fmt.Header
    file_size: int
    body_length: int
    chunk_count: int
    final_chunk_length: int


@dataclass(frozen=True)
class EncryptResult:
    signed: bool
    plaintext_size: int
    output_size: int
    chunk_count: int


@dataclass(frozen=True)
class DecryptResult:
    plaintext_size: int
    chunk_count: int
    signed: bool
    verified: bool


def _chunk_nonce(counter: int, is_final: bool) -> bytes:
    if counter < 0 or counter >= (1 << 88):
        raise CryptoError("chunk counter overflow")
    return counter.to_bytes(11, "big") + (b"\x01" if is_final else b"\x00")


def inspect_stream(handle: BinaryIO) -> FileLayout:
    """Read the header and file size and validate the container layout.

    Leaves the file position just after the header.
    """
    try:
        handle.seek(0)
        file_size = os.fstat(handle.fileno()).st_size
    except OSError as exc:
        raise FileError(f"cannot inspect input file: {exc.strerror or exc}") from exc
    header_bytes = read_up_to(handle, fmt.HEADER_SIZE)
    if len(header_bytes) != fmt.HEADER_SIZE:
        raise FormatError("truncated file: incomplete header")
    header = fmt.parse_header(header_bytes)
    trailer_size = fmt.TRAILER_SIZE if header.signed else 0
    body_length = file_size - fmt.HEADER_SIZE - trailer_size
    chunk_count, final_length = fmt.chunk_count_and_final_size(body_length)
    return FileLayout(
        header=header,
        file_size=file_size,
        body_length=body_length,
        chunk_count=chunk_count,
        final_chunk_length=final_length,
    )


def encrypt_file(
    input_path: Path,
    output_path: Path,
    recipient: PublicBundle,
    signing: SecretKeys | None = None,
) -> EncryptResult:
    """Encrypt input_path to output_path with a hybrid file key."""
    ephemeral_pk, mlkem_ct, ikm = hybrid_kem.encapsulate(recipient)
    recipient_id = hashlib.sha256(recipient.file_bytes).digest()
    if signing is not None:
        signer_bundle = public_bundle_from_secret(signing)
        signer_id = hashlib.sha256(signer_bundle.file_bytes).digest()
        flags = fmt.FLAG_SIGNED
        signed = True
    else:
        signer_id = fmt.ZERO_ID
        flags = 0
        signed = False
    try:
        header_bytes = fmt.build_header(
            flags, recipient_id, signer_id, ephemeral_pk, mlkem_ct
        )
    except ValueError as exc:
        raise CryptoError("failed to build file header") from exc
    dek = hybrid_kem.derive_dek(
        ikm, header_bytes, recipient.x25519_bytes, recipient.mlkem_bytes
    )
    aad = hashlib.sha256(header_bytes).digest()
    aesgcm = AESGCM(dek)
    digest = hashlib.sha512() if signed else None
    if digest is not None:
        digest.update(header_bytes)
    plaintext_size = 0
    chunk_count = 0
    with open_input(input_path) as fin, AtomicFile(output_path) as tmp:
        tmp.write(header_bytes)
        pending = read_up_to(fin, fmt.CHUNK_SIZE)
        counter = 0
        while True:
            lookahead = read_up_to(fin, fmt.CHUNK_SIZE)
            is_final = len(lookahead) == 0
            nonce = _chunk_nonce(counter, is_final)
            try:
                ciphertext = aesgcm.encrypt(nonce, pending, aad)
            except ValueError as exc:
                raise CryptoError("chunk encryption failed") from exc
            tmp.write(ciphertext)
            if digest is not None:
                digest.update(ciphertext)
            plaintext_size += len(pending)
            chunk_count += 1
            if is_final:
                break
            pending = lookahead
            counter += 1
        if signed:
            if digest is None or signing is None:
                raise CryptoError("signature state is missing")
            trailer = signatures.sign_digest(signing, digest.digest())
            tmp.write(trailer)
        tmp.commit()
    output_size = (
        fmt.HEADER_SIZE
        + plaintext_size
        + chunk_count * fmt.TAG_SIZE
        + (fmt.TRAILER_SIZE if signed else 0)
    )
    return EncryptResult(
        signed=signed,
        plaintext_size=plaintext_size,
        output_size=output_size,
        chunk_count=chunk_count,
    )


def decrypt_stream(
    handle: BinaryIO,
    output_path: Path,
    layout: FileLayout,
    secret: SecretKeys,
    verify_sender: PublicBundle | None = None,
) -> DecryptResult:
    """Decrypt an inspected file to output_path (layout must come from it).

    The output is written to a temp file and moved into place only after
    every chunk tag and, when verify_sender is given, both signatures pass.
    A signed file with verify_sender=None is decrypted without verification
    (the caller must have requested --no-verify).
    """
    header = layout.header
    recipient_bundle = public_bundle_from_secret(secret)
    recipient_id = hashlib.sha256(recipient_bundle.file_bytes).digest()
    if recipient_id != header.recipient_id:
        raise RecipientError("wrong recipient key")
    ikm = hybrid_kem.decapsulate(
        secret, header.ephemeral_x25519, header.mlkem_ciphertext
    )
    dek = hybrid_kem.derive_dek(
        ikm,
        header.raw,
        recipient_bundle.x25519_bytes,
        recipient_bundle.mlkem_bytes,
    )
    aad = hashlib.sha256(header.raw).digest()
    aesgcm = AESGCM(dek)
    verifying = header.signed and verify_sender is not None
    digest = hashlib.sha512() if verifying else None
    if digest is not None:
        digest.update(header.raw)
    try:
        handle.seek(0)
    except OSError as exc:
        raise FileError(f"cannot read input file: {exc.strerror or exc}") from exc
    skipped = read_up_to(handle, fmt.HEADER_SIZE)
    if len(skipped) != fmt.HEADER_SIZE:
        raise FormatError("truncated file: incomplete header")
    plaintext_size = 0
    verified = False
    with AtomicFile(output_path) as tmp:
        for index in range(layout.chunk_count):
            is_final = index == layout.chunk_count - 1
            expected = (
                layout.final_chunk_length if is_final else fmt.CHUNK_RECORD_SIZE
            )
            record = read_up_to(handle, expected)
            if len(record) != expected:
                raise FormatError("truncated file: encrypted data ended early")
            if digest is not None:
                digest.update(record)
            nonce = _chunk_nonce(index, is_final)
            try:
                plaintext = aesgcm.decrypt(nonce, record, aad)
            except InvalidTag as exc:
                raise CryptoError(
                    "decryption failed: wrong key or corrupted file"
                ) from exc
            except ValueError as exc:
                raise CryptoError("decryption failed: corrupted file") from exc
            if is_final and layout.body_length > fmt.TAG_SIZE and not plaintext:
                raise FormatError("invalid empty final chunk in file")
            tmp.write(plaintext)
            plaintext_size += len(plaintext)
        if verifying:
            trailer = read_up_to(handle, fmt.TRAILER_SIZE)
            if len(trailer) != fmt.TRAILER_SIZE:
                raise FormatError("truncated file: incomplete signature trailer")
            if digest is None or verify_sender is None:
                raise VerificationError("signature state is missing")
            signatures.verify_trailer(verify_sender, digest.digest(), trailer)
            verified = True
        tmp.commit()
    return DecryptResult(
        plaintext_size=plaintext_size,
        chunk_count=layout.chunk_count,
        signed=header.signed,
        verified=verified,
    )


def verify_stream(
    handle: BinaryIO,
    layout: FileLayout,
    sender: PublicBundle,
) -> None:
    """Verify the signature of an inspected signed file without decrypting."""
    if not layout.header.signed:
        raise VerificationError("file is not signed")
    try:
        handle.seek(0)
    except OSError as exc:
        raise FileError(f"cannot read input file: {exc.strerror or exc}") from exc
    header_bytes = read_up_to(handle, fmt.HEADER_SIZE)
    if len(header_bytes) != fmt.HEADER_SIZE:
        raise FormatError("truncated file: incomplete header")
    digest = hashlib.sha512()
    digest.update(header_bytes)
    remaining = layout.body_length
    while remaining > 0:
        block = read_up_to(handle, min(1024 * 1024, remaining))
        if not block:
            raise FormatError("truncated file: encrypted data ended early")
        digest.update(block)
        remaining -= len(block)
    trailer = read_up_to(handle, fmt.TRAILER_SIZE)
    if len(trailer) != fmt.TRAILER_SIZE:
        raise FormatError("truncated file: incomplete signature trailer")
    signatures.verify_trailer(sender, digest.digest(), trailer)
