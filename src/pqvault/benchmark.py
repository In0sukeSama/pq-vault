"""Benchmark tables for PQ-Vault (run with ``pq-vault bench``)."""

from __future__ import annotations

from importlib import metadata
import os
import platform
from statistics import median
import time
from typing import Callable

from cryptography import __version__ as cryptography_version
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from rich import box
from rich.console import Console
from rich.table import Table

from . import format as fmt
from .crypto import hybrid_kem, keystore
from .errors import CryptoError, UsageError

_SIZE_UNITS = {
    "": 1,
    "B": 1,
    "KB": 1000,
    "KIB": 1024,
    "MB": 1000**2,
    "MIB": 1024**2,
    "GB": 1000**3,
    "GIB": 1024**3,
}


def parse_size(text: str) -> int:
    """Parse a size such as 50MB, 512KiB or 1048576 into bytes."""
    if text is None:
        raise UsageError("invalid size: empty value")
    value = str(text).strip().upper().replace("_", "").replace(" ", "")
    if not value:
        raise UsageError("invalid size: empty value")
    index = 0
    while index < len(value) and (value[index].isdigit() or value[index] == "."):
        index += 1
    number_part = value[:index]
    unit = value[index:]
    if not number_part or unit not in _SIZE_UNITS:
        raise UsageError(f"invalid size: {text}")
    try:
        number = float(number_part)
    except ValueError as exc:
        raise UsageError(f"invalid size: {text}") from exc
    if number < 0 or number != number or number == float("inf"):
        raise UsageError(f"invalid size: {text}")
    return int(number * _SIZE_UNITS[unit])


def _median_seconds(runs: int, function: Callable[[], object]) -> float:
    times: list[float] = []
    for _ in range(runs):
        start = time.perf_counter()
        function()
        times.append(time.perf_counter() - start)
    return median(times)


def _measure_sign_verify(
    runs: int,
    sign_function: Callable[[], object],
    verify_function: Callable[[object], None],
) -> tuple[float, float]:
    sign_times: list[float] = []
    verify_times: list[float] = []
    for _ in range(runs):
        start = time.perf_counter()
        signature = sign_function()
        sign_times.append(time.perf_counter() - start)
        start = time.perf_counter()
        verify_function(signature)
        verify_times.append(time.perf_counter() - start)
    return median(sign_times), median(verify_times)


def _measure_wrap_unwrap(
    runs: int,
    wrap_function: Callable[[], object],
    unwrap_function: Callable[[object], None],
) -> tuple[float, float]:
    wrap_times: list[float] = []
    unwrap_times: list[float] = []
    for _ in range(runs):
        start = time.perf_counter()
        artifact = wrap_function()
        wrap_times.append(time.perf_counter() - start)
        start = time.perf_counter()
        unwrap_function(artifact)
        unwrap_times.append(time.perf_counter() - start)
    return median(wrap_times), median(unwrap_times)


def _package_version(name: str) -> str:
    try:
        return metadata.version(name)
    except metadata.PackageNotFoundError:
        return "unknown"


def _format_bytes(value: int) -> str:
    return f"{value:,}"


def _ms(seconds: float) -> str:
    return f"{seconds * 1000.0:.3f}"


def _make_table(title: str, columns: list[str]) -> Table:
    table = Table(title=title, box=box.ASCII, title_justify="left")
    for column in columns:
        table.add_column(column, justify="right" if column != columns[0] else "left")
    return table


def run_benchmark(size_bytes: int, runs: int) -> None:
    """Run all benchmarks and print rich tables."""
    console = Console(highlight=False, emoji=False)
    console.print("PQ-Vault benchmark (medians)")
    console.print(
        f"Python {platform.python_version()} on "
        f"{platform.system()} {platform.release()} ({platform.machine()})"
    )
    console.print(
        f"cryptography {cryptography_version}, "
        f"typer {_package_version('typer')}, rich {_package_version('rich')}"
    )
    console.print(
        f"Data size: {_format_bytes(size_bytes)} bytes "
        f"({size_bytes / 1_000_000:.3f} MB), runs: {runs}"
    )

    # 1. Key generation
    keygen_table = _make_table(
        "Key generation", ["Algorithm", "Median (ms)", "Runs"]
    )
    keygen_table.add_row(
        "X25519",
        _ms(_median_seconds(runs, lambda: X25519PrivateKey.generate())),
        str(runs),
    )
    keygen_table.add_row(
        "ML-KEM-768 (from 64-byte seed)",
        _ms(
            _median_seconds(
                runs,
                lambda: MLKEM768PrivateKey.from_seed_bytes(os.urandom(64)),
            )
        ),
        str(runs),
    )

    def hybrid_keygen() -> None:
        X25519PrivateKey.generate().public_key()
        MLKEM768PrivateKey.from_seed_bytes(os.urandom(64)).public_key()

    keygen_table.add_row(
        "Hybrid X25519 + ML-KEM-768",
        _ms(_median_seconds(runs, hybrid_keygen)),
        str(runs),
    )
    keygen_table.add_row(
        "Ed25519",
        _ms(_median_seconds(runs, lambda: Ed25519PrivateKey.generate())),
        str(runs),
    )
    keygen_table.add_row(
        "ML-DSA-65 (from 32-byte seed)",
        _ms(
            _median_seconds(
                runs,
                lambda: MLDSA65PrivateKey.from_seed_bytes(os.urandom(32)),
            )
        ),
        str(runs),
    )
    keygen_table.add_row(
        "RSA-2048",
        _ms(
            _median_seconds(
                runs,
                lambda: rsa.generate_private_key(
                    public_exponent=65537, key_size=2048
                ),
            )
        ),
        str(runs),
    )
    console.print(keygen_table)

    # 2. Key wrap / unwrap
    wrap_table = _make_table(
        "File-key wrap / unwrap", ["Method", "Wrap median (ms)", "Unwrap median (ms)"]
    )
    x_recipient = X25519PrivateKey.generate()
    x_recipient_pk = x_recipient.public_key()
    x_info = b"pq-vault-benchmark-x25519"

    def x_wrap() -> object:
        ephemeral = X25519PrivateKey.generate()
        shared = ephemeral.exchange(x_recipient_pk)
        wrapped = HKDF(
            algorithm=hashes.SHA256(), length=32, salt=None, info=x_info
        ).derive(shared)
        return ephemeral.public_key().public_bytes_raw(), wrapped

    def x_unwrap(artifact: object) -> None:
        ephemeral_raw, expected = artifact  # type: ignore[misc]
        peer = X25519PublicKey.from_public_bytes(ephemeral_raw)
        shared = x_recipient.exchange(peer)
        wrapped = HKDF(
            algorithm=hashes.SHA256(), length=32, salt=None, info=x_info
        ).derive(shared)
        if wrapped != expected:
            raise CryptoError("X25519 benchmark wrap/unwrap mismatch")

    x_wrap_time, x_unwrap_time = _measure_wrap_unwrap(runs, x_wrap, x_unwrap)
    wrap_table.add_row(
        "X25519 + HKDF-SHA256", _ms(x_wrap_time), _ms(x_unwrap_time)
    )

    hybrid_pub_bytes, hybrid_seeds = keystore.generate_keypair()
    hybrid_pub = keystore.parse_pub_bytes(hybrid_pub_bytes)
    hybrid_secret = keystore.secret_from_seeds(hybrid_seeds)
    bench_header = bytes(fmt.HEADER_SIZE)

    def hybrid_wrap() -> object:
        ephemeral_pk, mlkem_ct, ikm = hybrid_kem.encapsulate(hybrid_pub)
        dek = hybrid_kem.derive_dek(
            ikm,
            bench_header,
            hybrid_pub.x25519_bytes,
            hybrid_pub.mlkem_bytes,
        )
        return ephemeral_pk, mlkem_ct, dek

    def hybrid_unwrap(artifact: object) -> None:
        ephemeral_pk, mlkem_ct, expected = artifact  # type: ignore[misc]
        ikm = hybrid_kem.decapsulate(hybrid_secret, ephemeral_pk, mlkem_ct)
        dek = hybrid_kem.derive_dek(
            ikm,
            bench_header,
            hybrid_pub.x25519_bytes,
            hybrid_pub.mlkem_bytes,
        )
        if dek != expected:
            raise CryptoError("hybrid benchmark wrap/unwrap mismatch")

    h_wrap_time, h_unwrap_time = _measure_wrap_unwrap(
        runs, hybrid_wrap, hybrid_unwrap
    )
    wrap_table.add_row(
        "Hybrid X25519 + ML-KEM-768",
        _ms(h_wrap_time),
        _ms(h_unwrap_time),
    )

    rsa_private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rsa_public = rsa_private.public_key()
    oaep = padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None,
    )
    rsa_key = os.urandom(32)

    def rsa_wrap() -> object:
        return rsa_public.encrypt(rsa_key, oaep)

    def rsa_unwrap(artifact: object) -> None:
        if rsa_private.decrypt(artifact, oaep) != rsa_key:  # type: ignore[arg-type]
            raise CryptoError("RSA benchmark wrap/unwrap mismatch")

    rsa_wrap_time, rsa_unwrap_time = _measure_wrap_unwrap(
        runs, rsa_wrap, rsa_unwrap
    )
    wrap_table.add_row(
        "RSA-2048 OAEP-SHA256", _ms(rsa_wrap_time), _ms(rsa_unwrap_time)
    )
    console.print(wrap_table)

    # 3. Signatures
    sign_table = _make_table(
        "Signature sign / verify", ["Scheme", "Sign median (ms)", "Verify median (ms)"]
    )
    message = b"pq-vault benchmark message" * 4
    ed25519_key = Ed25519PrivateKey.generate()
    ed25519_pub = ed25519_key.public_key()

    def ed_sign() -> object:
        return ed25519_key.sign(message)

    def ed_verify(signature: object) -> None:
        ed25519_pub.verify(signature, message)  # type: ignore[arg-type]

    sign_time, verify_time = _measure_sign_verify(runs, ed_sign, ed_verify)
    sign_table.add_row("Ed25519", _ms(sign_time), _ms(verify_time))

    mldsa_key = MLDSA65PrivateKey.from_seed_bytes(os.urandom(32))
    mldsa_pub = mldsa_key.public_key()

    def mldsa_sign() -> object:
        return mldsa_key.sign(message)

    def mldsa_verify(signature: object) -> None:
        mldsa_pub.verify(signature, message)  # type: ignore[arg-type]

    sign_time, verify_time = _measure_sign_verify(runs, mldsa_sign, mldsa_verify)
    sign_table.add_row("ML-DSA-65", _ms(sign_time), _ms(verify_time))

    def both_sign() -> object:
        return ed25519_key.sign(message), mldsa_key.sign(message)

    def both_verify(signature: object) -> None:
        ed_signature, mldsa_signature = signature  # type: ignore[misc]
        ed25519_pub.verify(ed_signature, message)
        mldsa_pub.verify(mldsa_signature, message)

    sign_time, verify_time = _measure_sign_verify(runs, both_sign, both_verify)
    sign_table.add_row(
        "Both (Ed25519 + ML-DSA-65)", _ms(sign_time), _ms(verify_time)
    )
    console.print(sign_table)

    # 4. AES-256-GCM throughput
    aes_table = _make_table(
        "AES-256-GCM throughput", ["Operation", "Data size", "Median (ms)", "MB/s"]
    )
    data = os.urandom(size_bytes)
    aesgcm = AESGCM(os.urandom(32))
    nonce = os.urandom(12)
    aad = os.urandom(32)
    encrypt_times: list[float] = []
    decrypt_times: list[float] = []
    megabyte = 1_000_000.0
    for _ in range(runs):
        start = time.perf_counter()
        ciphertext = aesgcm.encrypt(nonce, data, aad)
        encrypt_times.append(time.perf_counter() - start)
        start = time.perf_counter()
        decrypted = aesgcm.decrypt(nonce, ciphertext, aad)
        decrypt_times.append(time.perf_counter() - start)
        if decrypted != data:
            raise CryptoError("AES-GCM benchmark round trip failed")
    encrypt_median = median(encrypt_times)
    decrypt_median = median(decrypt_times)
    encrypt_mbps = (size_bytes / megabyte / encrypt_median) if encrypt_median > 0 else 0.0
    decrypt_mbps = (size_bytes / megabyte / decrypt_median) if decrypt_median > 0 else 0.0
    aes_table.add_row(
        "Encrypt",
        f"{_format_bytes(size_bytes)} B",
        _ms(encrypt_median),
        f"{encrypt_mbps:.1f}",
    )
    aes_table.add_row(
        "Decrypt",
        f"{_format_bytes(size_bytes)} B",
        _ms(decrypt_median),
        f"{decrypt_mbps:.1f}",
    )
    console.print(aes_table)

    # 5. Argon2id
    argon_table = _make_table("Argon2id key derivation", ["Parameters", "Median (ms)"])
    salt = os.urandom(fmt.SEC_SALT_SIZE)

    def argon() -> None:
        Argon2id(
            salt=salt,
            length=fmt.ARGON2_KEY_SIZE,
            iterations=fmt.ARGON2_ITERATIONS,
            lanes=fmt.ARGON2_LANES,
            memory_cost=fmt.ARGON2_MEMORY_KIB,
        ).derive(b"pq-vault benchmark passphrase")

    argon_table.add_row(
        f"m={fmt.ARGON2_MEMORY_KIB} KiB, t={fmt.ARGON2_ITERATIONS}, "
        f"p={fmt.ARGON2_LANES}",
        _ms(_median_seconds(runs, argon)),
    )
    console.print(argon_table)

    # 6. Size overhead
    overhead_table = _make_table(
        "Size overhead (chunked container)",
        ["Variant", "Plaintext bytes", "Output bytes", "Overhead bytes", "Overhead %"],
    )
    if size_bytes == 0:
        chunk_count = 1
    else:
        chunk_count = (size_bytes + fmt.CHUNK_SIZE - 1) // fmt.CHUNK_SIZE
    body_bytes = size_bytes + chunk_count * fmt.TAG_SIZE
    unsigned_total = fmt.HEADER_SIZE + body_bytes
    signed_total = unsigned_total + fmt.TRAILER_SIZE
    for variant, total, extra in (
        ("Unsigned", unsigned_total, unsigned_total - size_bytes),
        ("Signed", signed_total, signed_total - size_bytes),
    ):
        percent = f"{100.0 * extra / size_bytes:.3f}" if size_bytes > 0 else "n/a"
        overhead_table.add_row(
            variant,
            _format_bytes(size_bytes),
            _format_bytes(total),
            _format_bytes(extra),
            percent,
        )
    console.print(overhead_table)
