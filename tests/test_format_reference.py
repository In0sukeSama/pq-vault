"""Byte-format cross-checks against a reference implementation of the spec.

This file deliberately does NOT import pqvault. It builds and parses .pub,
.sec and .pqv files directly from the specification with cryptography, so it
checks the exact byte layout, KDF inputs, nonces, AAD and signatures.
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path

from cryptography.hazmat.primitives import hashes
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
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
import pytest

from conftest import PASSPHRASE, assert_clean, decrypt_cmd, encrypt_cmd, run_cli, verify_cmd

HEADER_SIZE = 1192
CHUNK_SIZE = 65536
CHUNK_RECORD = 65552
TRAILER_SIZE = 3373
FILE_KEY_PREFIX = b"pq-vault-v1-file-key"
SIG_PREFIX = b"pq-vault-v1-signature"


def parse_pub(path: Path) -> dict[str, bytes]:
    data = path.read_bytes()
    assert len(data) == 3207
    assert data[0:6] == b"PQVPUB"
    assert data[6] == 0x01
    return {
        "raw": data,
        "x25519": data[7:39],
        "mlkem": data[39:1223],
        "ed25519": data[1223:1255],
        "mldsa": data[1255:3207],
    }


def unwrap_sec(path: Path) -> dict[str, bytes]:
    data = path.read_bytes()
    assert len(data) == 223
    assert data[0:6] == b"PQVSEC"
    assert data[6] == 0x01
    memory = int.from_bytes(data[7:11], "big")
    iterations = int.from_bytes(data[11:15], "big")
    lanes = int.from_bytes(data[15:19], "big")
    assert (memory, iterations, lanes) == (65536, 3, 4)
    salt = data[19:35]
    nonce = data[35:47]
    aad = data[:47]
    encrypted = data[47:223]
    assert len(encrypted) == 176
    key = Argon2id(
        salt=salt, length=32, iterations=3, lanes=4, memory_cost=65536
    ).derive(PASSPHRASE.encode("utf-8"))
    seeds = AESGCM(key).decrypt(nonce, encrypted, aad)
    assert len(seeds) == 160
    return {
        "seeds": seeds,
        "x25519": seeds[0:32],
        "mlkem": seeds[32:96],
        "ed25519": seeds[96:128],
        "mldsa": seeds[128:160],
    }


def test_key_files_match_reference(keys: Path):
    for name in ("alice", "bob", "carol"):
        pub = parse_pub(keys / f"{name}.pub")
        sec = unwrap_sec(keys / f"{name}.sec")
        assert (
            X25519PrivateKey.from_private_bytes(sec["x25519"])
            .public_key()
            .public_bytes_raw()
            == pub["x25519"]
        )
        assert (
            MLKEM768PrivateKey.from_seed_bytes(sec["mlkem"])
            .public_key()
            .public_bytes_raw()
            == pub["mlkem"]
        )
        assert (
            Ed25519PrivateKey.from_private_bytes(sec["ed25519"])
            .public_key()
            .public_bytes_raw()
            == pub["ed25519"]
        )
        assert (
            MLDSA65PrivateKey.from_seed_bytes(sec["mldsa"])
            .public_key()
            .public_bytes_raw()
            == pub["mldsa"]
        )
        fingerprint = run_cli("fingerprint", keys / f"{name}.pub")
        assert fingerprint.returncode == 0
        assert fingerprint.stdout.strip() == hashlib.sha256(pub["raw"]).hexdigest()


def _decrypt_reference_pqv(
    pqv: bytes, recipient_pub: dict[str, bytes], recipient_sec: dict[str, bytes]
) -> bytes:
    header = pqv[:HEADER_SIZE]
    assert header[0:6] == b"PQVLT1"
    assert header[6] == 0x01
    flags = header[7]
    assert flags in (0, 1)
    assert header[8:40] == hashlib.sha256(recipient_pub["raw"]).digest()
    ephemeral_raw = header[72:104]
    mlkem_ct = header[104:1192]
    body = pqv[HEADER_SIZE : len(pqv) - (TRAILER_SIZE if flags & 1 else 0)]
    x_sk = X25519PrivateKey.from_private_bytes(recipient_sec["x25519"])
    mlkem_sk = MLKEM768PrivateKey.from_seed_bytes(recipient_sec["mlkem"])
    ss_x = x_sk.exchange(X25519PublicKey.from_public_bytes(ephemeral_raw))
    ss_pq = mlkem_sk.decapsulate(mlkem_ct)
    ikm = ss_pq + ss_x
    info = (
        FILE_KEY_PREFIX
        + hashlib.sha256(header + recipient_pub["x25519"] + recipient_pub["mlkem"]).digest()
    )
    dek = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(ikm)
    aad = hashlib.sha256(header).digest()
    aesgcm = AESGCM(dek)
    assert len(body) >= 16
    plaintext = bytearray()
    counter = 0
    offset = 0
    while offset < len(body):
        remaining = len(body) - offset
        record_len = CHUNK_RECORD if remaining > CHUNK_RECORD else remaining
        record = body[offset : offset + record_len]
        offset += record_len
        is_final = offset == len(body)
        nonce = counter.to_bytes(11, "big") + (b"\x01" if is_final else b"\x00")
        plaintext.extend(aesgcm.decrypt(nonce, record, aad))
        counter += 1
    return bytes(plaintext)


def _check_reference_trailer(
    pqv: bytes, recipient_pub: dict[str, bytes], recipient_sec: dict[str, bytes], sender_pub: dict[str, bytes]
):
    header = pqv[:HEADER_SIZE]
    body = pqv[HEADER_SIZE:-TRAILER_SIZE]
    trailer = pqv[-TRAILER_SIZE:]
    digest = hashlib.sha512(header + body).digest()
    msg = SIG_PREFIX + digest
    Ed25519PublicKey.from_public_bytes(sender_pub["ed25519"]).verify(
        trailer[:64], msg
    )
    MLDSA65PublicKey.from_public_bytes(sender_pub["mldsa"]).verify(
        trailer[64:], msg
    )


@pytest.mark.parametrize("size", [0, 1, 65536, 70_000])
@pytest.mark.parametrize("signed", [True, False])
def test_cli_output_decrypts_with_reference(keys: Path, tmp_path: Path, size: int, signed: bool):
    plaintext = os.urandom(size)
    source = tmp_path / "plain.bin"
    source.write_bytes(plaintext)
    encrypted = tmp_path / "data.pqv"
    result = encrypt_cmd(keys, source, encrypted, signer="alice" if signed else None)
    assert result.returncode == 0, result.stderr
    pqv = encrypted.read_bytes()
    bob_pub = parse_pub(keys / "bob.pub")
    bob_sec = unwrap_sec(keys / "bob.sec")
    alice_pub = parse_pub(keys / "alice.pub")

    assert pqv[8:40] == hashlib.sha256(bob_pub["raw"]).digest()
    if signed:
        assert pqv[7] == 1
        assert pqv[40:72] == hashlib.sha256(alice_pub["raw"]).digest()
        _check_reference_trailer(pqv, bob_pub, bob_sec, alice_pub)
    else:
        assert pqv[7] == 0
        assert pqv[40:72] == b"\x00" * 32

    assert _decrypt_reference_pqv(pqv, bob_pub, bob_sec) == plaintext


def _build_reference_pqv(
    plaintext: bytes,
    recipient_pub: dict[str, bytes],
    signer_pub: dict[str, bytes] | None,
    signer_sec: dict[str, bytes] | None,
) -> bytes:
    ephemeral = X25519PrivateKey.generate()
    recipient_x = X25519PublicKey.from_public_bytes(recipient_pub["x25519"])
    recipient_mlkem = MLKEM768PublicKey.from_public_bytes(recipient_pub["mlkem"])
    ss_x = ephemeral.exchange(recipient_x)
    ss_pq, mlkem_ct = recipient_mlkem.encapsulate()
    ikm = ss_pq + ss_x
    flags = 0x01 if signer_pub is not None else 0x00
    recipient_id = hashlib.sha256(recipient_pub["raw"]).digest()
    signer_id = (
        hashlib.sha256(signer_pub["raw"]).digest()
        if signer_pub is not None
        else b"\x00" * 32
    )
    header = (
        b"PQVLT1"
        + bytes([0x01, flags])
        + recipient_id
        + signer_id
        + ephemeral.public_key().public_bytes_raw()
        + mlkem_ct
    )
    assert len(header) == HEADER_SIZE
    info = (
        FILE_KEY_PREFIX
        + hashlib.sha256(header + recipient_pub["x25519"] + recipient_pub["mlkem"]).digest()
    )
    dek = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(ikm)
    aad = hashlib.sha256(header).digest()
    aesgcm = AESGCM(dek)

    if plaintext == b"":
        chunks = [b""]
    else:
        chunks = [plaintext[i : i + CHUNK_SIZE] for i in range(0, len(plaintext), CHUNK_SIZE)]
    body = bytearray()
    for counter, chunk in enumerate(chunks):
        is_final = counter == len(chunks) - 1
        nonce = counter.to_bytes(11, "big") + (b"\x01" if is_final else b"\x00")
        body.extend(aesgcm.encrypt(nonce, chunk, aad))

    trailer = b""
    if signer_pub is not None:
        assert signer_sec is not None
        digest = hashlib.sha512(header + bytes(body)).digest()
        msg = SIG_PREFIX + digest
        ed_key = Ed25519PrivateKey.from_private_bytes(signer_sec["ed25519"])
        mldsa_key = MLDSA65PrivateKey.from_seed_bytes(signer_sec["mldsa"])
        trailer = ed_key.sign(msg) + mldsa_key.sign(msg)
        assert len(trailer) == TRAILER_SIZE
    return header + bytes(body) + trailer


@pytest.mark.parametrize("size", [0, 1, 65536, 70_000])
@pytest.mark.parametrize("signed", [True, False])
def test_cli_decrypts_reference_output(keys: Path, tmp_path: Path, size: int, signed: bool):
    plaintext = os.urandom(size)
    bob_pub = parse_pub(keys / "bob.pub")
    bob_sec = unwrap_sec(keys / "bob.sec")
    alice_pub = parse_pub(keys / "alice.pub")
    alice_sec = unwrap_sec(keys / "alice.sec")
    reference = _build_reference_pqv(
        plaintext,
        bob_pub,
        alice_pub if signed else None,
        alice_sec if signed else None,
    )
    encrypted = tmp_path / "reference.pqv"
    encrypted.write_bytes(reference)

    if signed:
        verified = verify_cmd(keys, encrypted, sender="alice")
        assert verified.returncode == 0, verified.stderr

    out = tmp_path / "out.bin"
    result = decrypt_cmd(
        keys,
        encrypted,
        out,
        priv="bob",
        sender="alice" if signed else None,
    )
    assert result.returncode == 0, result.stderr
    assert out.read_bytes() == plaintext
    assert_clean(tmp_path)
