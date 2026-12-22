"""End-to-end CLI tests for PQ-Vault."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path

import pytest

from conftest import (
    assert_clean,
    assert_cli_error,
    decrypt_cmd,
    encrypt_cmd,
    flip_byte,
    run_cli,
    verify_cmd,
)

HEADER = 1192
CHUNK = 65536
TAG = 16
RECORD = CHUNK + TAG
TRAILER = 3373


# ---------------------------------------------------------------------------
# Round trips and layout
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("size", [0, 1, 65535, 65536, 65537, 200_000])
@pytest.mark.parametrize("signer", [None, "alice"])
def test_round_trip(keys: Path, tmp_path: Path, size: int, signer):
    plaintext = os.urandom(size)
    source = tmp_path / "plain.bin"
    source.write_bytes(plaintext)
    encrypted = tmp_path / "data.pqv"
    result = encrypt_cmd(keys, source, encrypted, signer=signer)
    assert result.returncode == 0, result.stderr
    assert encrypted.exists()

    chunks = 1 if size == 0 else (size + CHUNK - 1) // CHUNK
    expected_size = HEADER + size + chunks * TAG + (TRAILER if signer else 0)
    data = encrypted.read_bytes()
    assert len(data) == expected_size
    assert data[0:6] == b"PQVLT1"
    assert data[6] == 0x01
    assert data[7] == (0x01 if signer else 0x00)
    assert data[8:40] == hashlib.sha256((keys / "bob.pub").read_bytes()).digest()
    if signer:
        expected_signer = hashlib.sha256((keys / "alice.pub").read_bytes()).digest()
        assert data[40:72] == expected_signer
    else:
        assert data[40:72] == b"\x00" * 32

    if signer:
        verified = verify_cmd(keys, encrypted, sender="alice")
        assert verified.returncode == 0, verified.stderr

    output = tmp_path / "out.bin"
    result = decrypt_cmd(
        keys,
        encrypted,
        output,
        priv="bob",
        sender="alice" if signer else None,
    )
    assert result.returncode == 0, result.stderr
    assert output.read_bytes() == plaintext
    assert_clean(tmp_path)


# ---------------------------------------------------------------------------
# Bit flips in the header
# ---------------------------------------------------------------------------


SIGNED_HEADER_FLIPS = [
    ("magic", 0, 0x01),
    ("version", 6, 0x01),
    ("flags_extra_bit", 7, 0x02),
    ("flags_clear_signed", 7, 0x01),
    ("recipient_id", 8, 0x01),
    ("recipient_id_last", 39, 0x80),
    ("signer_id", 40, 0x01),
    ("signer_id_last", 71, 0x80),
    ("ephemeral", 72, 0x01),
    ("ephemeral_last", 103, 0x80),
    ("mlkem_first", 104, 0x01),
    ("mlkem_middle", 104 + 544, 0x10),
    ("mlkem_last", 1191, 0x80),
]

UNSIGNED_HEADER_FLIPS = [
    ("magic", 0, 0x01),
    ("version", 6, 0x01),
    ("flags_set_signed", 7, 0x01),
    ("flags_extra_bit", 7, 0x04),
    ("recipient_id", 8, 0x01),
    ("signer_id_nonzero", 41, 0x01),
    ("ephemeral", 72, 0x01),
    ("mlkem", 104 + 7, 0x01),
    ("mlkem_last", 1191, 0x80),
]


@pytest.mark.parametrize("label,offset,mask", SIGNED_HEADER_FLIPS)
def test_bit_flip_signed_header(keys: Path, signed_file, tmp_path: Path, label, offset, mask):
    _source, encrypted, _plaintext = signed_file
    mutated = tmp_path / f"mutated_{label}.pqv"
    mutated.write_bytes(flip_byte(encrypted.read_bytes(), offset, mask))
    out = tmp_path / f"out_{label}.bin"
    result = decrypt_cmd(keys, mutated, out, priv="bob", sender="alice")
    assert_cli_error(result, 1)
    assert_clean(tmp_path, out)

    verified = verify_cmd(keys, mutated, sender="alice")
    assert_cli_error(verified, 1)
    assert_clean(tmp_path)


@pytest.mark.parametrize("label,offset,mask", UNSIGNED_HEADER_FLIPS)
def test_bit_flip_unsigned_header(keys: Path, unsigned_file, tmp_path: Path, label, offset, mask):
    _source, encrypted, _plaintext = unsigned_file
    mutated = tmp_path / f"mutated_{label}.pqv"
    mutated.write_bytes(flip_byte(encrypted.read_bytes(), offset, mask))
    out = tmp_path / f"out_{label}.bin"
    result = decrypt_cmd(keys, mutated, out, priv="bob", sender=None)
    assert_cli_error(result, 1)
    assert_clean(tmp_path, out)


# ---------------------------------------------------------------------------
# Bit flips in chunks, tags and signatures
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "label,position",
    [
        ("first_chunk_ciphertext", HEADER + 10),
        ("first_chunk_tag", HEADER + CHUNK + 3),
        ("final_chunk_ciphertext", HEADER + RECORD + 5),
        ("final_chunk_tag", "body_end-1"),
        ("ed25519_signature", "body_end+10"),
        ("ed25519_signature_last", "body_end+63"),
        ("mldsa_signature_start", "body_end+64"),
        ("mldsa_signature_end", "last"),
    ],
)
def test_bit_flip_signed_chunk_tag_signature(
    keys: Path, signed_file, tmp_path: Path, label, position
):
    _source, encrypted, _plaintext = signed_file
    data = encrypted.read_bytes()
    body_end = len(data) - TRAILER
    assert body_end > HEADER + RECORD
    if position == "body_end-1":
        offset = body_end - 1
    elif position == "last":
        offset = len(data) - 1
    elif isinstance(position, str):
        offset = body_end + int(position.split("+")[1])
    else:
        offset = position
    mutated = tmp_path / f"mutated_{label}.pqv"
    mutated.write_bytes(flip_byte(data, offset))
    out = tmp_path / f"out_{label}.bin"
    result = decrypt_cmd(keys, mutated, out, priv="bob", sender="alice")
    assert_cli_error(result, 1)
    assert_clean(tmp_path, out)

    verified = verify_cmd(keys, mutated, sender="alice")
    assert_cli_error(verified, 1)
    assert_clean(tmp_path)


@pytest.mark.parametrize(
    "label,position",
    [
        ("first_chunk_ciphertext", HEADER + 0),
        ("first_chunk_tag", HEADER + CHUNK + 15),
        ("final_chunk_ciphertext", HEADER + RECORD + 0),
        ("final_chunk_tag", "body_end-1"),
    ],
)
def test_bit_flip_unsigned_chunk_tag(
    keys: Path, unsigned_file, tmp_path: Path, label, position
):
    _source, encrypted, _plaintext = unsigned_file
    data = encrypted.read_bytes()
    body_end = len(data)
    offset = body_end - 1 if position == "body_end-1" else position
    mutated = tmp_path / f"mutated_{label}.pqv"
    mutated.write_bytes(flip_byte(data, offset))
    out = tmp_path / f"out_{label}.bin"
    result = decrypt_cmd(keys, mutated, out, priv="bob", sender=None)
    assert_cli_error(result, 1)
    assert_clean(tmp_path, out)


# ---------------------------------------------------------------------------
# Structural tampering
# ---------------------------------------------------------------------------


def test_truncation_at_chunk_boundary_signed(keys: Path, signed_file, tmp_path: Path):
    _source, encrypted, _plaintext = signed_file
    data = encrypted.read_bytes()
    truncated = tmp_path / "truncated.pqv"
    truncated.write_bytes(data[: HEADER + RECORD])
    out = tmp_path / "out.bin"
    result = decrypt_cmd(keys, truncated, out, priv="bob", sender="alice")
    assert_cli_error(result, 1)
    assert_clean(tmp_path, out)
    verified = verify_cmd(keys, truncated, sender="alice")
    assert_cli_error(verified, 1)
    assert_clean(tmp_path)


def test_truncation_at_chunk_boundary_unsigned(keys: Path, unsigned_file, tmp_path: Path):
    _source, encrypted, _plaintext = unsigned_file
    data = encrypted.read_bytes()
    truncated = tmp_path / "truncated.pqv"
    truncated.write_bytes(data[: HEADER + RECORD])
    out = tmp_path / "out.bin"
    result = decrypt_cmd(keys, truncated, out, priv="bob", sender=None)
    assert_cli_error(result, 1)
    assert_clean(tmp_path, out)


def _split_records(data: bytes, signed: bool):
    header = data[:HEADER]
    trailer = data[len(data) - TRAILER :] if signed else b""
    body = data[HEADER : len(data) - (TRAILER if signed else 0)]
    records = [body[:RECORD], body[RECORD:]]
    assert len(records[0]) == RECORD
    assert len(records[1]) > TAG
    return header, records, trailer


@pytest.mark.parametrize("signed", [True, False])
def test_swapped_chunks(keys: Path, tmp_path: Path, signed: bool):
    source = tmp_path / "plain.bin"
    source.write_bytes(os.urandom(70_000))
    encrypted = tmp_path / "data.pqv"
    result = encrypt_cmd(keys, source, encrypted, signer="alice" if signed else None)
    assert result.returncode == 0, result.stderr
    header, records, trailer = _split_records(encrypted.read_bytes(), signed)
    mutated = tmp_path / "swapped.pqv"
    mutated.write_bytes(header + records[1] + records[0] + trailer)
    out = tmp_path / "out.bin"
    result = decrypt_cmd(
        keys, mutated, out, priv="bob", sender="alice" if signed else None
    )
    assert_cli_error(result, 1)
    assert_clean(tmp_path, out)
    if signed:
        verified = verify_cmd(keys, mutated, sender="alice")
        assert_cli_error(verified, 1)
        assert_clean(tmp_path)


@pytest.mark.parametrize("signed", [True, False])
def test_duplicated_chunk(keys: Path, tmp_path: Path, signed: bool):
    source = tmp_path / "plain.bin"
    source.write_bytes(os.urandom(70_000))
    encrypted = tmp_path / "data.pqv"
    result = encrypt_cmd(keys, source, encrypted, signer="alice" if signed else None)
    assert result.returncode == 0, result.stderr
    header, records, trailer = _split_records(encrypted.read_bytes(), signed)
    mutated = tmp_path / "duplicated.pqv"
    mutated.write_bytes(header + records[0] + records[0] + records[1] + trailer)
    out = tmp_path / "out.bin"
    result = decrypt_cmd(
        keys, mutated, out, priv="bob", sender="alice" if signed else None
    )
    assert_cli_error(result, 1)
    assert_clean(tmp_path, out)
    if signed:
        verified = verify_cmd(keys, mutated, sender="alice")
        assert_cli_error(verified, 1)
        assert_clean(tmp_path)


@pytest.mark.parametrize(
    "extra", [b"\x00", b"\x00" * 16, b"extra data appended to file"]
)
@pytest.mark.parametrize("signed", [True, False])
def test_appended_bytes(keys: Path, tmp_path: Path, signed: bool, extra: bytes):
    source = tmp_path / "plain.bin"
    source.write_bytes(os.urandom(70_000))
    encrypted = tmp_path / "data.pqv"
    result = encrypt_cmd(keys, source, encrypted, signer="alice" if signed else None)
    assert result.returncode == 0, result.stderr
    mutated = tmp_path / "appended.pqv"
    mutated.write_bytes(encrypted.read_bytes() + extra)
    out = tmp_path / "out.bin"
    result = decrypt_cmd(
        keys, mutated, out, priv="bob", sender="alice" if signed else None
    )
    assert_cli_error(result, 1)
    assert_clean(tmp_path, out)
    if signed:
        verified = verify_cmd(keys, mutated, sender="alice")
        assert_cli_error(verified, 1)
        assert_clean(tmp_path)


def test_stripped_signature_with_flag_cleared(keys: Path, signed_file, tmp_path: Path):
    _source, encrypted, _plaintext = signed_file
    data = encrypted.read_bytes()
    stripped = bytearray(data[:-TRAILER])
    stripped[7] &= ~0x01
    assert stripped[40:72] != b"\x00" * 32
    mutated = tmp_path / "stripped.pqv"
    mutated.write_bytes(bytes(stripped))

    out = tmp_path / "out.bin"
    result = decrypt_cmd(keys, mutated, out, priv="bob", sender=None)
    assert_cli_error(result, 1)
    assert_clean(tmp_path, out)

    out2 = tmp_path / "out2.bin"
    result = decrypt_cmd(keys, mutated, out2, priv="bob", sender=None, no_verify=True)
    assert_cli_error(result, 1)
    assert_clean(tmp_path, out2)

    verified = verify_cmd(keys, mutated, sender="alice")
    assert_cli_error(verified, 1)
    assert_clean(tmp_path)


# ---------------------------------------------------------------------------
# Keys, passphrases, senders and the behavior table
# ---------------------------------------------------------------------------


def test_wrong_recipient_key(keys: Path, signed_file, tmp_path: Path):
    _source, encrypted, _plaintext = signed_file
    out = tmp_path / "out.bin"
    result = decrypt_cmd(keys, encrypted, out, priv="carol", sender="alice")
    assert_cli_error(result, 1, "wrong recipient key")
    assert_clean(tmp_path, out)


def test_wrong_passphrase(keys: Path, signed_file, tmp_path: Path):
    _source, encrypted, _plaintext = signed_file
    out = tmp_path / "out.bin"
    result = decrypt_cmd(
        keys,
        encrypted,
        out,
        priv="bob",
        sender="alice",
        env={"PQVAULT_PASSPHRASE": "wrong passphrase for test"},
    )
    assert_cli_error(result, 1)
    assert_clean(tmp_path, out)


def test_wrong_passphrase_on_signing_key(keys: Path, tmp_path: Path):
    source = tmp_path / "plain.bin"
    source.write_bytes(b"secret data")
    out = tmp_path / "ok.pqv"
    result = encrypt_cmd(keys, source, out, signer="alice")
    assert result.returncode == 0
    out2 = tmp_path / "out2.pqv"
    result = run_cli(
        "encrypt",
        source,
        "--recipient-pub",
        keys / "bob.pub",
        "--sign-key",
        keys / "alice.sec",
        "--out",
        out2,
        env={"PQVAULT_PASSPHRASE": "definitely wrong passphrase"},
    )
    assert_cli_error(result, 1)
    assert_clean(tmp_path, out2)


def test_keygen_short_passphrase(tmp_path: Path):
    out_dir = tmp_path / "keys"
    result = run_cli(
        "keygen",
        "--name",
        "shorty",
        "--out-dir",
        out_dir,
        env={"PQVAULT_PASSPHRASE": "1234567"},
    )
    assert_cli_error(result, 1)
    assert not (out_dir / "shorty.pub").exists()
    assert not (out_dir / "shorty.sec").exists()
    if out_dir.exists():
        assert list(out_dir.glob(".pqvault-*.tmp")) == []


def test_wrong_sender(keys: Path, signed_file, tmp_path: Path):
    _source, encrypted, _plaintext = signed_file
    out = tmp_path / "out.bin"
    result = decrypt_cmd(keys, encrypted, out, priv="bob", sender="carol")
    assert_cli_error(result, 1)
    assert_clean(tmp_path, out)
    verified = verify_cmd(keys, encrypted, sender="carol")
    assert_cli_error(verified, 1)
    assert_clean(tmp_path)


def test_sender_pub_given_for_unsigned_file(keys: Path, unsigned_file, tmp_path: Path):
    _source, encrypted, _plaintext = unsigned_file
    out = tmp_path / "out.bin"
    result = decrypt_cmd(keys, encrypted, out, priv="bob", sender="alice")
    assert_cli_error(result, 1)
    assert_clean(tmp_path, out)


def test_signed_file_without_sender_or_no_verify(keys: Path, signed_file, tmp_path: Path):
    _source, encrypted, _plaintext = signed_file
    out = tmp_path / "out.bin"
    result = decrypt_cmd(keys, encrypted, out, priv="bob", sender=None)
    assert_cli_error(result, 1)
    assert_clean(tmp_path, out)


def test_signed_file_no_verify(keys: Path, signed_file, tmp_path: Path):
    _source, encrypted, plaintext = signed_file
    out = tmp_path / "out.bin"
    result = decrypt_cmd(keys, encrypted, out, priv="bob", sender=None, no_verify=True)
    assert result.returncode == 0, result.stderr
    assert "warning" in result.stderr.lower()
    assert out.read_bytes() == plaintext
    assert_clean(tmp_path)


def test_both_sender_pub_and_no_verify(keys: Path, signed_file, tmp_path: Path):
    _source, encrypted, _plaintext = signed_file
    out = tmp_path / "out.bin"
    result = decrypt_cmd(keys, encrypted, out, priv="bob", sender="alice", no_verify=True)
    assert_cli_error(result, 2)
    assert_clean(tmp_path, out)


def test_unsigned_file_without_sender(keys: Path, unsigned_file, tmp_path: Path):
    _source, encrypted, plaintext = unsigned_file
    out = tmp_path / "out.bin"
    result = decrypt_cmd(keys, encrypted, out, priv="bob", sender=None)
    assert result.returncode == 0, result.stderr
    assert "warning" in result.stderr.lower()
    assert out.read_bytes() == plaintext
    assert_clean(tmp_path)


def test_verify_unsigned_file(keys: Path, unsigned_file, tmp_path: Path):
    _source, encrypted, _plaintext = unsigned_file
    result = verify_cmd(keys, encrypted, sender="alice")
    assert_cli_error(result, 1)
    assert_clean(tmp_path)


def test_existing_output_untouched_without_force(keys: Path, signed_file, tmp_path: Path):
    _source, encrypted, _plaintext = signed_file
    existing = tmp_path / "existing.bin"
    existing.write_bytes(b"keep this content")
    result = decrypt_cmd(keys, encrypted, existing, priv="bob", sender="alice")
    assert_cli_error(result, 1)
    assert existing.read_bytes() == b"keep this content"
    assert_clean(tmp_path)

    source = tmp_path / "plain2.bin"
    source.write_bytes(b"fresh plaintext")
    existing_enc = tmp_path / "existing.pqv"
    existing_enc.write_bytes(b"keep this encrypted placeholder")
    result = encrypt_cmd(keys, source, existing_enc)
    assert_cli_error(result, 1)
    assert existing_enc.read_bytes() == b"keep this encrypted placeholder"
    assert_clean(tmp_path)

    result = encrypt_cmd(keys, source, existing_enc, force=True)
    assert result.returncode == 0, result.stderr
    assert existing_enc.read_bytes()[:6] == b"PQVLT1"
    assert_clean(tmp_path)


def test_existing_key_files_without_force(tmp_path: Path):
    target = tmp_path / "keys"
    result = run_cli("keygen", "--name", "dave", "--out-dir", target)
    assert result.returncode == 0, result.stderr
    pub_before = (target / "dave.pub").read_bytes()
    sec_before = (target / "dave.sec").read_bytes()

    result = run_cli("keygen", "--name", "dave", "--out-dir", target)
    assert_cli_error(result, 1)
    assert (target / "dave.pub").read_bytes() == pub_before
    assert (target / "dave.sec").read_bytes() == sec_before
    assert list(target.glob(".pqvault-*.tmp")) == []

    result = run_cli("keygen", "--name", "dave", "--out-dir", target, "--force")
    assert result.returncode == 0, result.stderr
    assert (target / "dave.pub").read_bytes() != pub_before
    assert (target / "dave.sec").read_bytes() != sec_before
    assert len((target / "dave.pub").read_bytes()) == 3207
    assert len((target / "dave.sec").read_bytes()) == 223
    assert list(target.glob(".pqvault-*.tmp")) == []


def test_same_output_as_input_rejected_even_with_force(keys: Path, tmp_path: Path):
    source = tmp_path / "plain.bin"
    original = b"do not overwrite this plaintext"
    source.write_bytes(original)
    result = encrypt_cmd(keys, source, source, force=True)
    assert_cli_error(result, 1)
    assert source.read_bytes() == original
    assert_clean(tmp_path)

    encrypted = tmp_path / "data.pqv"
    result = encrypt_cmd(keys, source, encrypted, signer="alice")
    assert result.returncode == 0, result.stderr
    cipher_before = encrypted.read_bytes()
    result = decrypt_cmd(
        keys, encrypted, encrypted, priv="bob", sender="alice", force=True
    )
    assert_cli_error(result, 1)
    assert encrypted.read_bytes() == cipher_before
    assert_clean(tmp_path)


@pytest.mark.parametrize(
    "target", ["recipient_pub", "sign_key", "priv_key", "sender_pub"]
)
def test_output_cannot_be_a_key_file(
    keys: Path, signed_file, tmp_path: Path, target: str
):
    source, encrypted, _plaintext = signed_file
    key_paths = {
        "recipient_pub": keys / "bob.pub",
        "sign_key": keys / "alice.sec",
        "priv_key": keys / "bob.sec",
        "sender_pub": keys / "alice.pub",
    }
    key_path = key_paths[target]
    before = key_path.read_bytes()
    if target == "recipient_pub":
        result = encrypt_cmd(keys, source, key_path, force=True)
    elif target == "sign_key":
        result = run_cli(
            "encrypt",
            source,
            "--recipient-pub",
            keys / "bob.pub",
            "--sign-key",
            key_path,
            "--out",
            key_path,
            "--force",
        )
    else:
        result = decrypt_cmd(
            keys,
            encrypted,
            key_path,
            priv="bob",
            sender="alice",
            force=True,
        )
    assert_cli_error(result, 1)
    assert key_path.read_bytes() == before
    assert list(keys.glob(".pqvault-*.tmp")) == []
    assert_clean(tmp_path)


def test_missing_inputs_are_clean_errors(keys: Path, tmp_path: Path):
    missing = tmp_path / "missing.bin"
    out = tmp_path / "out.bin"
    result = encrypt_cmd(keys, missing, out)
    assert_cli_error(result, 1)
    assert_clean(tmp_path, out)

    result = decrypt_cmd(keys, missing, out, priv="bob", sender="alice")
    assert_cli_error(result, 1)
    assert_clean(tmp_path, out)

    verified = verify_cmd(keys, missing)
    assert_cli_error(verified, 1)
    assert_clean(tmp_path)

    finger = run_cli("fingerprint", missing)
    assert_cli_error(finger, 1)
    assert_clean(tmp_path)


def test_empty_and_garbage_inputs_are_clean_errors(keys: Path, tmp_path: Path):
    empty = tmp_path / "empty.pqv"
    empty.write_bytes(b"")
    out = tmp_path / "out.bin"
    result = decrypt_cmd(keys, empty, out, priv="bob", sender=None)
    assert_cli_error(result, 1)
    assert_clean(tmp_path, out)
    verified = verify_cmd(keys, empty)
    assert_cli_error(verified, 1)
    assert_clean(tmp_path)

    for label, payload in [
        ("short_header", b"PQVLT1\x01\x00" + b"\x00" * 50),
        ("garbage", os.urandom(5000)),
        ("bad_magic", b"NOTPVL" + os.urandom(2000)),
    ]:
        bad = tmp_path / f"{label}.pqv"
        bad.write_bytes(payload)
        result = decrypt_cmd(keys, bad, out, priv="bob", sender=None)
        assert_cli_error(result, 1)
        assert_clean(tmp_path, out)
        verified = verify_cmd(keys, bad)
        assert_cli_error(verified, 1)
        assert_clean(tmp_path)


def test_usage_errors_exit_2(tmp_path: Path):
    result = run_cli()
    assert_cli_error(result, 2)
    result = run_cli("no-such-command")
    assert_cli_error(result, 2)
    result = run_cli("fingerprint")
    assert_cli_error(result, 2)
    result = run_cli("fingerprint", "x", "--bogus")
    assert_cli_error(result, 2)
    result = run_cli("bench", "--size", "1MB", "--runs", "0")
    assert_cli_error(result, 2)
    result = run_cli("bench", "--size", "nonsense", "--runs", "1")
    assert_cli_error(result, 2)
    assert list(tmp_path.glob(".pqvault-*.tmp")) == []


def test_fingerprint_output(keys: Path):
    pub_bytes = (keys / "alice.pub").read_bytes()
    result = run_cli("fingerprint", keys / "alice.pub")
    assert result.returncode == 0, result.stderr
    expected = hashlib.sha256(pub_bytes).hexdigest()
    assert result.stdout.splitlines() == [expected]
    assert len(expected) == 64
    assert expected == expected.lower()


@pytest.mark.parametrize(
    "kind", ["text", "empty", "sec", "truncated", "bad_magic", "bad_version"]
)
def test_fingerprint_rejects_invalid_pub(keys: Path, tmp_path: Path, kind: str):
    bad = tmp_path / f"{kind}.pub"
    if kind == "text":
        bad.write_bytes(b"not a public key")
    elif kind == "empty":
        bad.write_bytes(b"")
    elif kind == "sec":
        bad.write_bytes((keys / "alice.sec").read_bytes())
    else:
        data = bytearray((keys / "alice.pub").read_bytes())
        if kind == "truncated":
            data = data[:-1]
        elif kind == "bad_magic":
            data[0] ^= 0x01
        else:
            data[6] = 0x02
        bad.write_bytes(bytes(data))
    result = run_cli("fingerprint", bad)
    assert_cli_error(result, 1)
    assert result.stdout == ""


def test_bench_runs(keys: Path):
    result = run_cli("bench", "--size", "1MB", "--runs", "1")
    assert result.returncode == 0, result.stderr
    assert "AES-256-GCM" in result.stdout
    assert "Argon2id" in result.stdout
    assert "Ed25519" in result.stdout
    assert "ML-DSA-65" in result.stdout
    assert "Python" in result.stdout
    assert "cryptography" in result.stdout
