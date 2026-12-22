"""Safe file input and output helpers."""

from __future__ import annotations

from contextlib import contextmanager
import os
from pathlib import Path
import tempfile
from typing import BinaryIO, Iterator

from .errors import FileError, OutputExistsError, SameFileError


def ensure_input_file(path: Path) -> None:
    """Check that the input path exists and is a regular file."""
    p = Path(path)
    if not p.exists():
        raise FileError(f"input file not found: {p}")
    if p.is_dir():
        raise FileError(f"input path is a directory: {p}")


@contextmanager
def open_input(path: Path) -> Iterator[BinaryIO]:
    """Open an input file for binary reading and map OS errors."""
    p = Path(path)
    ensure_input_file(p)
    try:
        handle = open(p, "rb")
    except OSError as exc:
        raise FileError(f"cannot open input file {p}: {exc.strerror or exc}") from exc
    try:
        yield handle
    finally:
        handle.close()


def read_up_to(handle: BinaryIO, size: int) -> bytes:
    """Read up to ``size`` bytes, looping until full or EOF."""
    if size <= 0:
        return b""
    parts: list[bytes] = []
    remaining = size
    while remaining > 0:
        try:
            part = handle.read(remaining)
        except OSError as exc:
            raise FileError(f"cannot read input file: {exc.strerror or exc}") from exc
        if not part:
            break
        parts.append(part)
        remaining -= len(part)
    if not parts:
        return b""
    if len(parts) == 1:
        return parts[0]
    return b"".join(parts)


def _normalized_absolute(path: Path) -> str:
    try:
        resolved = os.path.realpath(os.fspath(path))
    except OSError:
        resolved = os.path.abspath(os.fspath(path))
    return os.path.normcase(resolved)


def is_same_file(first: Path, second: Path) -> bool:
    """Return True if two paths point to the same file."""
    a, b = Path(first), Path(second)
    try:
        if a.exists() and b.exists() and os.path.samefile(a, b):
            return True
    except OSError:
        pass
    return _normalized_absolute(a) == _normalized_absolute(b)


def check_output_allowed(input_path: Path, output_path: Path, force: bool) -> None:
    """Validate input and output paths before any work starts."""
    ensure_input_file(input_path)
    out = Path(output_path)
    if is_same_file(input_path, out):
        raise SameFileError(f"output path is the same file as the input: {out}")
    if out.exists():
        if out.is_dir():
            raise FileError(f"output path is a directory: {out}")
        if not force:
            raise OutputExistsError(
                f"output file already exists (use --force to overwrite): {out}"
            )
    parent = out.parent if str(out.parent) else Path(".")
    if not parent.exists():
        raise FileError(f"output directory does not exist: {parent}")
    if not parent.is_dir():
        raise FileError(f"output directory is not a directory: {parent}")


class AtomicFile:
    """Write to an owner-only temp file in the destination directory.

    The destination is replaced only when ``commit()`` is called. Any
    exception (including KeyboardInterrupt) removes the temp file and
    leaves the destination untouched.
    """

    def __init__(self, destination: Path) -> None:
        self.destination = Path(destination)
        self._tmp_path: Path | None = None
        self._handle: BinaryIO | None = None
        self._closed = False
        self._committed = False

    def __enter__(self) -> "AtomicFile":
        parent = self.destination.parent
        directory = parent if str(parent) else Path(".")
        try:
            fd, tmp_name = tempfile.mkstemp(
                prefix=".pqvault-", suffix=".tmp", dir=os.fspath(directory)
            )
        except OSError as exc:
            raise FileError(
                f"cannot create temporary file in {directory}: {exc.strerror or exc}"
            ) from exc
        self._tmp_path = Path(tmp_name)
        try:
            try:
                os.chmod(tmp_name, 0o600)
            except OSError:
                pass
            self._handle = os.fdopen(fd, "wb")
        except OSError as exc:
            try:
                os.close(fd)
            except OSError:
                pass
            try:
                self._tmp_path.unlink()
            except OSError:
                pass
            self._tmp_path = None
            raise FileError(f"cannot open temporary file: {exc.strerror or exc}") from exc
        return self

    def write(self, data: bytes) -> None:
        if self._handle is None or self._closed:
            raise FileError("temporary output file is closed")
        try:
            self._handle.write(data)
        except OSError as exc:
            raise FileError(f"cannot write output file: {exc.strerror or exc}") from exc

    def _close_handle(self) -> None:
        if self._handle is not None and not self._closed:
            handle = self._handle
            self._closed = True
            handle.close()

    def commit(self) -> None:
        """Flush, close and atomically move the temp file into place."""
        if self._committed:
            return
        if self._handle is None or self._closed:
            raise FileError("temporary output file is not open")
        try:
            self._handle.flush()
            os.fsync(self._handle.fileno())
        except OSError as exc:
            raise FileError(f"cannot write output file: {exc.strerror or exc}") from exc
        try:
            self._close_handle()
        except OSError as exc:
            raise FileError(f"cannot close output file: {exc.strerror or exc}") from exc
        if self._tmp_path is None:
            raise FileError("temporary output file is missing")
        tmp_path = self._tmp_path
        try:
            os.replace(tmp_path, self.destination)
        except OSError as exc:
            raise FileError(
                f"cannot move temporary file to {self.destination}: {exc.strerror or exc}"
            ) from exc
        self._committed = True
        self._tmp_path = None

    def abort(self) -> None:
        """Close and delete the temp file if it still exists."""
        if self._handle is not None and not self._closed:
            try:
                self._handle.close()
            except OSError:
                pass
            self._closed = True
        if not self._committed and self._tmp_path is not None:
            try:
                self._tmp_path.unlink()
            except FileNotFoundError:
                pass
            except OSError:
                pass
            self._tmp_path = None

    def __exit__(self, exc_type, exc, tb) -> bool:
        if exc_type is not None or not self._committed:
            self.abort()
        return False
