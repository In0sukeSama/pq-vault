"""Error types for PQ-Vault.

Every user-facing failure is one of these exceptions. The CLI turns them
into a single ``error:`` line on stderr and the matching exit code.
"""

from __future__ import annotations


class PQVaultError(Exception):
    """Base class for all errors that PQ-Vault reports to the user."""

    exit_code = 1


class UsageError(PQVaultError):
    """The command line was used in an invalid way."""

    exit_code = 2


class FileError(PQVaultError):
    """A file could not be read or written."""


class OutputExistsError(FileError):
    """The output file exists and --force was not given."""


class SameFileError(FileError):
    """The output path is the same file as the input or a key file."""


class FormatError(PQVaultError):
    """A container file is malformed or truncated."""


class KeyFileError(PQVaultError):
    """A key file is malformed or cannot be read."""


class PassphraseError(KeyFileError):
    """The passphrase is missing, too short, or does not match."""


class CryptoError(PQVaultError):
    """A cryptographic operation failed."""


class VerificationError(CryptoError):
    """A signature is missing or does not verify."""


class RecipientError(CryptoError):
    """The private key does not match the file recipient."""
