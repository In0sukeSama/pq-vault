"""Key generation, key files (.pub / .sec) and passphrase protection."""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.mldsa import (
    MLDSA65PrivateKey,
    MLDSA65PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.mlkem import (
    MLKEM768PrivateKey,
    MLKEM768PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

from .. import format as fmt
from ..errors import KeyFileError, PassphraseError


@dataclass(frozen=True)
class SecretKeys:
    """Long-term private keys loaded from a .sec file."""

    x25519: X25519PrivateKey
    mlkem: MLKEM768PrivateKey
    ed25519: Ed25519PrivateKey
    mldsa: MLDSA65PrivateKey


@dataclass(frozen=True)
class PublicBundle:
    """Public keys from a .pub file, plus raw bytes for hashing and KDF info."""

    x25519_pk: X25519PublicKey
    mlkem_pk: MLKEM768PublicKey
    ed25519_pk: Ed25519PublicKey
    mldsa_pk: MLDSA65PublicKey
    x25519_bytes: bytes
    mlkem_bytes: bytes
    ed25519_bytes: bytes
    mldsa_bytes: bytes
    file_bytes: bytes


def _build_secret(seeds: bytes) -> SecretKeys:
    if len(seeds) != fmt.SEEDS_SIZE:
        raise KeyFileError("invalid secret key length")
    x_seed = seeds[0:32]
    mlkem_seed = seeds[32:96]
    ed_seed = seeds[96:128]
    mldsa_seed = seeds[128:160]
    try:
        return SecretKeys(
            x25519=X25519PrivateKey.from_private_bytes(x_seed),
            mlkem=MLKEM768PrivateKey.from_seed_bytes(mlkem_seed),
            ed25519=Ed25519PrivateKey.from_private_bytes(ed_seed),
            mldsa=MLDSA65PrivateKey.from_seed_bytes(mldsa_seed),
        )
    except ValueError as exc:
        raise KeyFileError("invalid secret key material") from exc


def secret_from_seeds(seeds: bytes) -> SecretKeys:
    """Build private key objects from the 160-byte seed block."""
    return _build_secret(seeds)


def generate_keypair() -> tuple[bytes, bytes]:
    """Generate a new key pair. Return (canonical .pub file bytes, seeds)."""
    seeds = (
        os.urandom(fmt.SEED_X25519_SIZE)
        + os.urandom(fmt.SEED_MLKEM_SIZE)
        + os.urandom(fmt.SEED_ED25519_SIZE)
        + os.urandom(fmt.SEED_MLDSA_SIZE)
    )
    secret = _build_secret(seeds)
    pub_bytes = public_bundle_from_secret(secret).file_bytes
    return pub_bytes, seeds


def public_bundle_from_secret(secret: SecretKeys) -> PublicBundle:
    """Rebuild the canonical .pub bundle from private keys."""
    try:
        x_pk = secret.x25519.public_key()
        mlkem_pk = secret.mlkem.public_key()
        ed_pk = secret.ed25519.public_key()
        mldsa_pk = secret.mldsa.public_key()
        x_bytes = x_pk.public_bytes_raw()
        mlkem_bytes = mlkem_pk.public_bytes_raw()
        ed_bytes = ed_pk.public_bytes_raw()
        mldsa_bytes = mldsa_pk.public_bytes_raw()
    except ValueError as exc:
        raise KeyFileError("cannot derive public keys from private key") from exc
    file_bytes = (
        fmt.PUB_MAGIC
        + bytes([fmt.PUB_VERSION])
        + x_bytes
        + mlkem_bytes
        + ed_bytes
        + mldsa_bytes
    )
    if len(file_bytes) != fmt.PUB_SIZE:
        raise KeyFileError("unexpected public key file size")
    return PublicBundle(
        x25519_pk=x_pk,
        mlkem_pk=mlkem_pk,
        ed25519_pk=ed_pk,
        mldsa_pk=mldsa_pk,
        x25519_bytes=x_bytes,
        mlkem_bytes=mlkem_bytes,
        ed25519_bytes=ed_bytes,
        mldsa_bytes=mldsa_bytes,
        file_bytes=file_bytes,
    )


def parse_pub_bytes(data: bytes) -> PublicBundle:
    """Parse and validate a 3207-byte .pub file."""
    if len(data) != fmt.PUB_SIZE:
        raise KeyFileError(
            f"invalid public key file length: {len(data)} bytes "
            f"(expected {fmt.PUB_SIZE})"
        )
    if data[0:6] != fmt.PUB_MAGIC:
        raise KeyFileError("invalid public key file magic")
    version = data[6]
    if version != fmt.PUB_VERSION:
        raise KeyFileError(f"unsupported public key file version: {version}")
    x_bytes = data[fmt.PUB_X25519_OFFSET:fmt.PUB_MLKEM_OFFSET]
    mlkem_bytes = data[fmt.PUB_MLKEM_OFFSET:fmt.PUB_ED25519_OFFSET]
    ed_bytes = data[fmt.PUB_ED25519_OFFSET:fmt.PUB_MLDSA_OFFSET]
    mldsa_bytes = data[fmt.PUB_MLDSA_OFFSET:fmt.PUB_SIZE]
    try:
        x_pk = X25519PublicKey.from_public_bytes(x_bytes)
        mlkem_pk = MLKEM768PublicKey.from_public_bytes(mlkem_bytes)
        ed_pk = Ed25519PublicKey.from_public_bytes(ed_bytes)
        mldsa_pk = MLDSA65PublicKey.from_public_bytes(mldsa_bytes)
    except ValueError as exc:
        raise KeyFileError("invalid public key material in file") from exc
    return PublicBundle(
        x25519_pk=x_pk,
        mlkem_pk=mlkem_pk,
        ed25519_pk=ed_pk,
        mldsa_pk=mldsa_pk,
        x25519_bytes=x_bytes,
        mlkem_bytes=mlkem_bytes,
        ed25519_bytes=ed_bytes,
        mldsa_bytes=mldsa_bytes,
        file_bytes=data,
    )


def _read_key_file(path: Path, max_size: int) -> bytes:
    p = Path(path)
    if not p.exists():
        raise KeyFileError(f"key file not found: {p}")
    if p.is_dir():
        raise KeyFileError(f"key file path is a directory: {p}")
    try:
        with open(p, "rb") as handle:
            return handle.read(max_size + 1)
    except OSError as exc:
        raise KeyFileError(f"cannot read key file {p}: {exc.strerror or exc}") from exc


def load_public_key_file(path: Path) -> PublicBundle:
    """Read and validate a .pub file."""
    data = _read_key_file(path, fmt.PUB_SIZE)
    return parse_pub_bytes(data)


def wrap_secret(
    seeds: bytes,
    passphrase: str,
    *,
    memory_kib: int = fmt.ARGON2_MEMORY_KIB,
    iterations: int = fmt.ARGON2_ITERATIONS,
    lanes: int = fmt.ARGON2_LANES,
) -> bytes:
    """Protect the seed block with Argon2id + AES-256-GCM. Return .sec bytes."""
    if len(seeds) != fmt.SEEDS_SIZE:
        raise KeyFileError("invalid secret key material")
    salt = os.urandom(fmt.SEC_SALT_SIZE)
    nonce = os.urandom(fmt.SEC_NONCE_SIZE)
    prefix = (
        fmt.SEC_MAGIC
        + bytes([fmt.SEC_VERSION])
        + memory_kib.to_bytes(4, "big")
        + iterations.to_bytes(4, "big")
        + lanes.to_bytes(4, "big")
        + salt
        + nonce
    )
    if len(prefix) != fmt.SEC_PREFIX_SIZE:
        raise KeyFileError("unexpected private key header size")
    try:
        key = Argon2id(
            salt=salt,
            length=fmt.ARGON2_KEY_SIZE,
            iterations=iterations,
            lanes=lanes,
            memory_cost=memory_kib,
        ).derive(passphrase.encode("utf-8"))
        encrypted = AESGCM(key).encrypt(nonce, seeds, prefix)
    except ValueError as exc:
        raise KeyFileError("cannot protect private key") from exc
    blob = prefix + encrypted
    if len(blob) != fmt.SEC_SIZE:
        raise KeyFileError("unexpected private key file size")
    return blob


def unwrap_secret(sec_bytes: bytes, passphrase: str) -> SecretKeys:
    """Validate and decrypt a .sec file, then build private keys."""
    if len(sec_bytes) != fmt.SEC_SIZE:
        raise KeyFileError(
            f"invalid private key file length: {len(sec_bytes)} bytes "
            f"(expected {fmt.SEC_SIZE})"
        )
    if sec_bytes[0:6] != fmt.SEC_MAGIC:
        raise KeyFileError("invalid private key file magic")
    version = sec_bytes[6]
    if version != fmt.SEC_VERSION:
        raise KeyFileError(f"unsupported private key file version: {version}")
    memory_kib = int.from_bytes(
        sec_bytes[fmt.SEC_MEMORY_OFFSET:fmt.SEC_ITERATIONS_OFFSET], "big"
    )
    iterations = int.from_bytes(
        sec_bytes[fmt.SEC_ITERATIONS_OFFSET:fmt.SEC_LANES_OFFSET], "big"
    )
    lanes = int.from_bytes(
        sec_bytes[fmt.SEC_LANES_OFFSET:fmt.SEC_SALT_OFFSET], "big"
    )
    # Reject hostile Argon2id parameters before allocating memory or running Argon2.
    if memory_kib > fmt.MAX_ARGON2_MEMORY_KIB:
        raise KeyFileError("private key file memory cost is too large")
    if not (
        fmt.MIN_ARGON2_ITERATIONS <= iterations <= fmt.MAX_ARGON2_ITERATIONS
    ):
        raise KeyFileError("private key file iteration count is out of range")
    if not (fmt.MIN_ARGON2_LANES <= lanes <= fmt.MAX_ARGON2_LANES):
        raise KeyFileError("private key file lane count is out of range")
    if memory_kib < 8 * lanes:
        raise KeyFileError("private key file memory cost is too small")
    salt = sec_bytes[fmt.SEC_SALT_OFFSET:fmt.SEC_NONCE_OFFSET]
    nonce = sec_bytes[fmt.SEC_NONCE_OFFSET:fmt.SEC_PREFIX_SIZE]
    prefix = sec_bytes[:fmt.SEC_PREFIX_SIZE]
    encrypted = sec_bytes[fmt.SEC_ENCRYPTED_OFFSET:fmt.SEC_SIZE]
    try:
        key = Argon2id(
            salt=salt,
            length=fmt.ARGON2_KEY_SIZE,
            iterations=iterations,
            lanes=lanes,
            memory_cost=memory_kib,
        ).derive(passphrase.encode("utf-8"))
    except ValueError as exc:
        raise KeyFileError("invalid Argon2id parameters in private key file") from exc
    try:
        seeds = AESGCM(key).decrypt(nonce, encrypted, prefix)
    except InvalidTag as exc:
        raise PassphraseError(
            "wrong passphrase or corrupted private key file"
        ) from exc
    except ValueError as exc:
        raise KeyFileError("corrupted private key file") from exc
    if len(seeds) != fmt.SEEDS_SIZE:
        raise KeyFileError("corrupted private key file")
    return _build_secret(seeds)


def load_secret_key_file(path: Path, passphrase: str) -> SecretKeys:
    """Read a .sec file and unlock it with the passphrase."""
    data = _read_key_file(path, fmt.SEC_SIZE)
    return unwrap_secret(data, passphrase)
