"""Command-line interface for PQ-Vault ("pq-vault" and ``python -m pqvault``)."""

from __future__ import annotations

import getpass
import hashlib
import os
from pathlib import Path
import sys
from typing import Optional

from typer._click.exceptions import UsageError as _ClickUsageError
from typer.main import get_command
import typer

from .benchmark import parse_size, run_benchmark
from .crypto import keystore, stream
from .errors import (
    FileError,
    OutputExistsError,
    PassphraseError,
    PQVaultError,
    SameFileError,
    UsageError,
    VerificationError,
)
from .fileio import (
    AtomicFile,
    check_output_allowed,
    ensure_input_file,
    is_same_file,
    open_input,
)

PASSPHRASE_ENV = "PQVAULT_PASSPHRASE"
MIN_PASSPHRASE_LENGTH = 8


def _report_error(message: object) -> None:
    text = " ".join(str(message).split())
    if not text:
        text = "unknown error"
    print(f"error: {text}", file=sys.stderr)


class PQVaultTyper(typer.Typer):
    """Typer app that prints every failure as one ``error:`` line."""

    def __call__(self, *args, **kwargs):
        kwargs["standalone_mode"] = False
        try:
            command = get_command(self)
            result = command.main(*args, **kwargs)
        except typer.Exit as exc:
            raise SystemExit(exc.exit_code) from None
        except _ClickUsageError as exc:
            _report_error(exc.format_message())
            raise SystemExit(2) from None
        except typer.TyperException as exc:
            _report_error(exc.format_message())
            raise SystemExit(getattr(exc, "exit_code", 1)) from None
        except typer.Abort:
            _report_error("aborted")
            raise SystemExit(1) from None
        except PQVaultError as exc:
            _report_error(str(exc))
            raise SystemExit(exc.exit_code) from None
        except KeyboardInterrupt:
            _report_error("interrupted")
            raise SystemExit(1) from None
        except BrokenPipeError:
            raise SystemExit(1) from None
        except OSError as exc:
            _report_error(f"file operation failed: {exc.strerror or exc}")
            raise SystemExit(1) from None
        except Exception as exc:  # last resort: never show a traceback
            _report_error(f"unexpected error: {exc}")
            raise SystemExit(1) from None
        if isinstance(result, int):
            raise SystemExit(result)
        raise SystemExit(0)


app = PQVaultTyper(
    no_args_is_help=False,
    add_completion=False,
    rich_markup_mode=None,
    help="PQ-Vault: hybrid post-quantum file encryption.",
)


def _read_passphrase(confirm: bool = False) -> str:
    """Use PQVAULT_PASSPHRASE if set, otherwise prompt without echo."""
    env_value = os.environ.get(PASSPHRASE_ENV)
    if env_value is not None:
        return env_value
    try:
        first = getpass.getpass("Passphrase: ")
        if confirm:
            second = getpass.getpass("Confirm passphrase: ")
            if first != second:
                raise PassphraseError("passphrases do not match")
        return first
    except (EOFError, OSError) as exc:
        raise PassphraseError("cannot read passphrase from the terminal") from exc


def _validate_key_name(name: str) -> None:
    if (
        not name
        or name in (".", "..")
        or "/" in name
        or "\\" in name
        or "\x00" in name
    ):
        raise UsageError("invalid key name")


def _check_key_output_collision(
    out: Path, key_paths: tuple[Optional[Path], ...]
) -> None:
    for key_path in key_paths:
        if key_path is not None and is_same_file(key_path, out):
            raise SameFileError(
                f"output path is the same file as a key file: {out}"
            )


@app.command(help="Create NAME.pub and NAME.sec in DIR.")
def keygen(
    name: str = typer.Option(..., "--name", help="Key pair name."),
    out_dir: Path = typer.Option(..., "--out-dir", help="Output directory."),
    force: bool = typer.Option(
        False, "--force", help="Overwrite existing key files."
    ),
) -> None:
    _validate_key_name(name)
    out_dir = Path(out_dir)
    pub_path = out_dir / f"{name}.pub"
    sec_path = out_dir / f"{name}.sec"
    if not force:
        for existing in (pub_path, sec_path):
            if existing.exists():
                raise OutputExistsError(
                    f"key file already exists (use --force to overwrite): {existing}"
                )
    if out_dir.exists() and not out_dir.is_dir():
        raise FileError(f"output directory is not a directory: {out_dir}")
    passphrase = _read_passphrase(confirm=True)
    if len(passphrase) < MIN_PASSPHRASE_LENGTH:
        raise PassphraseError(
            f"passphrase must be at least {MIN_PASSPHRASE_LENGTH} characters"
        )
    pub_bytes, seeds = keystore.generate_keypair()
    sec_bytes = keystore.wrap_secret(seeds, passphrase)
    try:
        out_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise FileError(
            f"cannot create output directory {out_dir}: {exc.strerror or exc}"
        ) from exc
    with AtomicFile(pub_path) as pub_tmp, AtomicFile(sec_path) as sec_tmp:
        pub_tmp.write(pub_bytes)
        sec_tmp.write(sec_bytes)
        sec_tmp.commit()
        pub_tmp.commit()
    print(f"created {pub_path}")
    print(f"created {sec_path}")
    print(f"fingerprint {hashlib.sha256(pub_bytes).hexdigest()}")


@app.command(help="Print the SHA256 fingerprint of a .pub file.")
def fingerprint(
    pubfile: Path = typer.Argument(..., help="Public key file."),
) -> None:
    bundle = keystore.load_public_key_file(pubfile)
    print(hashlib.sha256(bundle.file_bytes).hexdigest())


@app.command(help="Encrypt FILE to OUT for a recipient.")
def encrypt(
    file: Path = typer.Argument(..., help="Plaintext input file."),
    recipient_pub: Path = typer.Option(
        ..., "--recipient-pub", help="Recipient public key file."
    ),
    sign_key: Optional[Path] = typer.Option(
        None, "--sign-key", help="Sender private key file for signing."
    ),
    out: Path = typer.Option(..., "--out", help="Output .pqv file."),
    force: bool = typer.Option(
        False, "--force", help="Overwrite an existing output file."
    ),
) -> None:
    _check_key_output_collision(out, (recipient_pub, sign_key))
    check_output_allowed(file, out, force)
    recipient = keystore.load_public_key_file(recipient_pub)
    signing = None
    if sign_key is not None:
        passphrase = _read_passphrase()
        signing = keystore.load_secret_key_file(sign_key, passphrase)
    result = stream.encrypt_file(file, out, recipient, signing)
    print(
        f"encrypted {file} -> {out} "
        f"({result.plaintext_size} bytes plaintext, {result.output_size} bytes output)"
    )


@app.command(help="Decrypt FILE to OUT with a private key.")
def decrypt(
    file: Path = typer.Argument(..., help="Encrypted .pqv input file."),
    priv_key: Path = typer.Option(
        ..., "--priv-key", help="Recipient private key file."
    ),
    sender_pub: Optional[Path] = typer.Option(
        None, "--sender-pub", help="Sender public key file for verification."
    ),
    no_verify: bool = typer.Option(
        False, "--no-verify", help="Decrypt a signed file without verification."
    ),
    out: Path = typer.Option(..., "--out", help="Output plaintext file."),
    force: bool = typer.Option(
        False, "--force", help="Overwrite an existing output file."
    ),
) -> None:
    if sender_pub is not None and no_verify:
        raise UsageError("--sender-pub cannot be used with --no-verify")
    _check_key_output_collision(out, (priv_key, sender_pub))
    ensure_input_file(file)
    check_output_allowed(file, out, force)
    with open_input(file) as handle:
        layout = stream.inspect_stream(handle)
        header = layout.header
        sender = None
        if header.signed:
            if not no_verify:
                if sender_pub is None:
                    raise VerificationError(
                        "file is signed: give --sender-pub or --no-verify"
                    )
                sender = keystore.load_public_key_file(sender_pub)
                if hashlib.sha256(sender.file_bytes).digest() != header.signer_id:
                    raise VerificationError(
                        "signer ID does not match the sender public key"
                    )
        else:
            if sender_pub is not None:
                raise VerificationError(
                    "file is unsigned but --sender-pub was given"
                )
        passphrase = _read_passphrase()
        secret = keystore.load_secret_key_file(priv_key, passphrase)
        result = stream.decrypt_stream(handle, out, layout, secret, sender)
        if not header.signed:
            print("warning: file is unsigned; sender is unknown", file=sys.stderr)
        elif no_verify:
            print("warning: signature not verified", file=sys.stderr)
    print(f"decrypted {file} -> {out} ({result.plaintext_size} bytes)")


@app.command(help="Verify the signature of FILE with a sender public key.")
def verify(
    file: Path = typer.Argument(..., help="Encrypted .pqv input file."),
    sender_pub: Path = typer.Option(
        ..., "--sender-pub", help="Sender public key file."
    ),
) -> None:
    ensure_input_file(file)
    with open_input(file) as handle:
        layout = stream.inspect_stream(handle)
        if not layout.header.signed:
            raise VerificationError("file is not signed")
        sender = keystore.load_public_key_file(sender_pub)
        if hashlib.sha256(sender.file_bytes).digest() != layout.header.signer_id:
            raise VerificationError("signer ID does not match the sender public key")
        stream.verify_stream(handle, layout, sender)
    print("signature valid")


@app.command(help="Run benchmark tables for PQ-Vault primitives.")
def bench(
    size: str = typer.Option("50MB", "--size", help="Data size, for example 50MB."),
    runs: int = typer.Option(5, "--runs", help="Runs for each median."),
) -> None:
    if runs < 1:
        raise UsageError("--runs must be at least 1")
    size_bytes = parse_size(size)
    run_benchmark(size_bytes, runs)
