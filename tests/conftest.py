"""Shared helpers and fixtures for the PQ-Vault test suite."""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
PASSPHRASE = "correct horse battery staple"

BASE_ENV = os.environ.copy()
BASE_ENV["PQVAULT_PASSPHRASE"] = PASSPHRASE
BASE_ENV["PYTHONIOENCODING"] = "utf-8"
_existing = BASE_ENV.get("PYTHONPATH", "")
BASE_ENV["PYTHONPATH"] = str(SRC) + (os.pathsep + _existing if _existing else "")


def run_cli(*args, env=None, timeout=180):
    """Run ``python -m pqvault`` with the test environment."""
    child_env = BASE_ENV.copy()
    if env:
        for key, value in env.items():
            if value is None:
                child_env.pop(key, None)
            else:
                child_env[key] = value
    return subprocess.run(
        [sys.executable, "-m", "pqvault", *[str(arg) for arg in args]],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=child_env,
        timeout=timeout,
    )


def assert_cli_error(result, code: int = 1, text: str | None = None) -> None:
    assert result.returncode == code, (
        f"expected exit {code}, got {result.returncode}; "
        f"stdout={result.stdout!r} stderr={result.stderr!r}"
    )
    assert "Traceback" not in result.stderr, result.stderr
    lines = [line for line in result.stderr.splitlines() if line.strip()]
    assert len(lines) == 1, f"expected one stderr line, got: {result.stderr!r}"
    assert lines[0].startswith("error:"), f"stderr line is not an error: {result.stderr!r}"
    if text is not None:
        assert text in result.stderr, result.stderr


def assert_clean(directory: Path, output: Path | None = None) -> None:
    """Assert that no output and no temporary file remains."""
    if output is not None:
        assert not output.exists(), f"output file exists: {output}"
    leftovers = list(directory.glob(".pqvault-*.tmp"))
    assert leftovers == [], f"temporary files remain: {leftovers}"


def encrypt_cmd(keys: Path, source: Path, out: Path, recipient: str = "bob", signer: str | None = None, force: bool = False):
    args = [
        "encrypt",
        source,
        "--recipient-pub",
        keys / f"{recipient}.pub",
        "--out",
        out,
    ]
    if signer is not None:
        args += ["--sign-key", keys / f"{signer}.sec"]
    if force:
        args.append("--force")
    return run_cli(*args)


def decrypt_cmd(
    keys: Path,
    source: Path,
    out: Path,
    priv: str = "bob",
    sender: str | None = "alice",
    no_verify: bool = False,
    force: bool = False,
    env=None,
):
    args = [
        "decrypt",
        source,
        "--priv-key",
        keys / f"{priv}.sec",
        "--out",
        out,
    ]
    if sender is not None:
        args += ["--sender-pub", keys / f"{sender}.pub"]
    if no_verify:
        args.append("--no-verify")
    if force:
        args.append("--force")
    return run_cli(*args, env=env)


def verify_cmd(keys: Path, source: Path, sender: str = "alice"):
    return run_cli("verify", source, "--sender-pub", keys / f"{sender}.pub")


def flip_byte(data: bytes | bytearray, index: int, mask: int = 0x01) -> bytes:
    mutated = bytearray(data)
    mutated[index] ^= mask
    return bytes(mutated)


@pytest.fixture(scope="session")
def keys(tmp_path_factory) -> Path:
    key_dir = tmp_path_factory.mktemp("keys")
    for name in ("alice", "bob", "carol"):
        result = run_cli("keygen", "--name", name, "--out-dir", key_dir)
        assert result.returncode == 0, result.stderr
        assert (key_dir / f"{name}.pub").exists()
        assert (key_dir / f"{name}.sec").exists()
    return key_dir


@pytest.fixture()
def signed_file(keys: Path, tmp_path: Path):
    """A signed 2-chunk file with known plaintext."""
    plaintext = os.urandom(70_000)
    source = tmp_path / "plain.bin"
    source.write_bytes(plaintext)
    encrypted = tmp_path / "signed.pqv"
    result = encrypt_cmd(keys, source, encrypted, signer="alice")
    assert result.returncode == 0, result.stderr
    return source, encrypted, plaintext


@pytest.fixture()
def unsigned_file(keys: Path, tmp_path: Path):
    """An unsigned 2-chunk file with known plaintext."""
    plaintext = os.urandom(70_000)
    source = tmp_path / "plain.bin"
    source.write_bytes(plaintext)
    encrypted = tmp_path / "unsigned.pqv"
    result = encrypt_cmd(keys, source, encrypted, signer=None)
    assert result.returncode == 0, result.stderr
    return source, encrypted, plaintext
