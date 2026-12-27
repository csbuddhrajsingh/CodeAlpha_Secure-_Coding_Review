"""Safe file upload handling, archive validation, and ZIP Slip/Bomb protection.

Guarantees:
- Only allowlisted extensions are accepted and extracted
- Absolute paths, ``..`` traversal segments, symlinks, and device entries are rejected
- Cumulative extraction size, file count, and compression ratio are strictly capped
- Extracted files are written with non-executable permissions (0o600 / 0o400)
- Uploaded source code is NEVER executed or imported
"""

from __future__ import annotations

import hashlib
import os
import shutil
import stat
import tempfile
import uuid
import zipfile
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

from werkzeug.datastructures import FileStorage
from werkzeug.utils import secure_filename


MAX_COMPRESSION_RATIO = 100.0


class UploadValidationError(ValueError):
    """Raised when an uploaded file or archive violates security policies."""


@dataclass
class ValidatedUpload:
    """Metadata describing a safely validated & stored project directory."""

    storage_dir: str
    original_filename: str
    file_count: int
    total_size_bytes: int
    sha256_digest: str
    has_python_files: bool
    has_requirements: bool


def _is_probably_text(data: bytes) -> bool:
    """Reject disguised binary payloads containing null bytes."""
    if not data:
        return True
    sample = data[:4096]
    if b"\x00" in sample:
        return False
    return True


def _validate_member_path(member_name: str, allowed_exts: frozenset[str], allowed_dep_names: frozenset[str]) -> Path | None:
    """Validate a ZIP member path and return a safe relative Path (or None to skip benign dirs/ignored)."""
    if "\x00" in member_name:
        raise UploadValidationError("Archive contains a filename with null bytes.")

    normalized = member_name.replace("\\", "/")
    # Reject drive letters and absolute paths
    if normalized.startswith("/") or (len(normalized) >= 2 and normalized[1] == ":"):
        raise UploadValidationError(f"Archive contains unsafe absolute path: {member_name!r}")

    rel = Path(normalized)
    if any(part == ".." for part in rel.parts):
        raise UploadValidationError(f"Archive contains path traversal segment: {member_name!r}")

    # Skip macOS metadata / __pycache__ / VCS internals safely
    if any(part in ("__MACOSX", "__pycache__", ".git", "venv", ".venv", "node_modules") for part in rel.parts):
        return None

    # Ignore pure directory entries
    if normalized.endswith("/"):
        return None

    # Strip hidden dot-prefixed filenames other than allowed configs
    filename = rel.name
    if not filename or filename in (".", ".."):
        return None

    ext = rel.suffix.lower()
    if ext not in allowed_exts and filename.lower() not in allowed_dep_names:
        return None

    return rel


def _is_symlink_or_special(info: zipfile.ZipInfo) -> bool:
    """Detect POSIX symlink, FIFO, or device entries inside a ZIP archive."""
    unix_mode = info.external_attr >> 16
    if unix_mode == 0:
        return False
    file_type = stat.S_IFMT(unix_mode)
    return file_type not in (0, stat.S_IFREG, stat.S_IFDIR)


def _write_non_exec_file(destination: Path, data: bytes) -> None:
    """Write validated bytes to ``destination`` with owner-only read/write (no execute bit)."""
    destination.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(str(destination), flags, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)


def save_and_validate_upload(
    uploaded_file: FileStorage,
    upload_root: str,
    user_id: int,
    *,
    allowed_single_exts: frozenset[str],
    allowed_archive_exts: frozenset[str],
    allowed_extracted_exts: frozenset[str],
    allowed_dep_names: frozenset[str],
    max_upload_bytes: int,
    max_extracted_bytes: int,
    max_archive_files: int,
    max_single_file_bytes: int,
) -> ValidatedUpload:
    """Validate and safely store an uploaded Python file or ZIP project archive."""
    raw_name = uploaded_file.filename or ""
    if not raw_name.strip():
        raise UploadValidationError("No file selected. Please upload a .py file or .zip archive.")

    if "\x00" in raw_name or ".." in raw_name.replace("\\", "/").split("/"):
        raise UploadValidationError("Invalid filename detected.")

    safe_name = secure_filename(os.path.basename(raw_name))
    if not safe_name:
        raise UploadValidationError("Filename contains no valid characters.")

    ext = Path(safe_name).suffix.lower()
    if ext not in allowed_single_exts and ext not in allowed_archive_exts:
        allowed_display = ", ".join(sorted(allowed_single_exts | allowed_archive_exts))
        raise UploadValidationError(f"Unsupported file type '{ext or 'none'}'. Allowed: {allowed_display}")

    # Read bounded raw upload bytes (defense-in-depth beyond MAX_CONTENT_LENGTH)
    raw_bytes = uploaded_file.stream.read(max_upload_bytes + 1)
    if not raw_bytes:
        raise UploadValidationError("Uploaded file is empty.")
    if len(raw_bytes) > max_upload_bytes:
        raise UploadValidationError(
            f"Uploaded file exceeds maximum allowed size of {max_upload_bytes // (1024 * 1024)} MB."
        )

    sha256_digest = hashlib.sha256(raw_bytes).hexdigest()

    # Create isolated per-user UUID directory
    root_path = Path(upload_root).resolve()
    user_root = (root_path / f"user_{int(user_id)}").resolve()
    project_uuid = uuid.uuid4().hex
    dest_dir = (user_root / project_uuid).resolve()
    if not dest_dir.is_relative_to(root_path):
        raise UploadValidationError("Resolved upload directory escaped upload root.")

    dest_dir.mkdir(parents=True, exist_ok=False)
    try:
        os.chmod(user_root, 0o700)
        os.chmod(dest_dir, 0o700)
    except OSError:
        pass

    file_count = 0
    total_size = 0
    has_python = False
    has_reqs = False

    try:
        if ext in allowed_archive_exts:
            temp_zip = dest_dir / ".upload_temp.zip"
            _write_non_exec_file(temp_zip, raw_bytes)
            try:
                if not zipfile.is_zipfile(temp_zip):
                    raise UploadValidationError("Uploaded .zip file is invalid or corrupted.")

                with zipfile.ZipFile(temp_zip, "r") as zf:
                    members = zf.infolist()
                    if len(members) > max_archive_files * 4:
                        raise UploadValidationError(
                            f"Archive contains too many entries (limit: {max_archive_files * 4})."
                        )

                    for info in members:
                        # Reject encrypted entries
                        if info.flag_bits & 0x1:
                            raise UploadValidationError("Password-protected/encrypted ZIP archives are not allowed.")

                        # Reject symlinks, FIFOs, and special device files
                        if _is_symlink_or_special(info):
                            raise UploadValidationError(
                                f"Archive contains disallowed symlink or special file: {info.filename!r}"
                            )

                        rel_path = _validate_member_path(
                            info.filename, allowed_extracted_exts, allowed_dep_names
                        )
                        if rel_path is None:
                            continue

                        if file_count >= max_archive_files:
                            raise UploadValidationError(
                                f"Archive exceeds maximum allowed file count ({max_archive_files})."
                            )

                        # Header-based ZIP bomb check
                        if info.file_size > max_single_file_bytes:
                            raise UploadValidationError(
                                f"File '{rel_path}' exceeds per-file limit "
                                f"({max_single_file_bytes // 1024} KB)."
                            )
                        if info.compress_size > 0 and (info.file_size / info.compress_size) > MAX_COMPRESSION_RATIO:
                            raise UploadValidationError(
                                f"Suspicious compression ratio detected in '{rel_path}' (possible ZIP bomb)."
                            )
                        if info.compress_size == 0 and info.file_size > 4096:
                            raise UploadValidationError(
                                f"Suspicious archive metadata detected in '{rel_path}'."
                            )

                        # Strict ZIP Slip check using real resolved path
                        target_path = (dest_dir / rel_path).resolve()
                        if not target_path.is_relative_to(dest_dir):
                            raise UploadValidationError(
                                f"Archive member escaped extraction directory: {info.filename!r}"
                            )

                        # Stream-read with hard byte cap (never trust ZIP header file_size alone)
                        with zf.open(info, "r") as member_fh:
                            content = member_fh.read(max_single_file_bytes + 1)
                        if len(content) > max_single_file_bytes:
                            raise UploadValidationError(
                                f"Decompressed file '{rel_path}' exceeds per-file size limit."
                            )

                        total_size += len(content)
                        if total_size > max_extracted_bytes:
                            raise UploadValidationError(
                                f"Total extracted size exceeds limit ({max_extracted_bytes // (1024 * 1024)} MB)."
                            )

                        if not _is_probably_text(content):
                            continue

                        _write_non_exec_file(target_path, content)
                        file_count += 1
                        if target_path.suffix.lower() in (".py", ".pyw"):
                            has_python = True
                        if target_path.name.lower() in allowed_dep_names:
                            has_reqs = True
            finally:
                if temp_zip.exists():
                    temp_zip.unlink()

            if file_count == 0:
                raise UploadValidationError(
                    "Archive contained no analyzable Python source or dependency files "
                    "(.py, requirements.txt, .cfg, .ini, .toml, .yml)."
                )
        else:
            if len(raw_bytes) > max_single_file_bytes:
                raise UploadValidationError(
                    f"Source file exceeds single-file limit ({max_single_file_bytes // 1024} KB)."
                )
            if not _is_probably_text(raw_bytes):
                raise UploadValidationError("Uploaded file appears to be binary rather than source text.")

            target_path = (dest_dir / safe_name).resolve()
            if not target_path.is_relative_to(dest_dir):
                raise UploadValidationError("Invalid resolved file path.")

            _write_non_exec_file(target_path, raw_bytes)
            file_count = 1
            total_size = len(raw_bytes)
            has_python = target_path.suffix.lower() in (".py", ".pyw")
            has_reqs = target_path.name.lower() in allowed_dep_names

    except UploadValidationError:
        shutil.rmtree(dest_dir, ignore_errors=True)
        raise
    except zipfile.BadZipFile as exc:
        shutil.rmtree(dest_dir, ignore_errors=True)
        raise UploadValidationError(f"Invalid ZIP archive: {exc}") from exc
    except Exception:
        shutil.rmtree(dest_dir, ignore_errors=True)
        raise

    return ValidatedUpload(
        storage_dir=str(dest_dir),
        original_filename=safe_name,
        file_count=file_count,
        total_size_bytes=total_size,
        sha256_digest=sha256_digest,
        has_python_files=has_python,
        has_requirements=has_reqs,
    )


def safe_delete_project_dir(storage_dir: str, upload_root: str) -> bool:
    """Delete a project directory only if it resides strictly inside ``upload_root``."""
    if not storage_dir:
        return False
    try:
        root_path = Path(upload_root).resolve()
        target = Path(storage_dir).resolve()
        if target == root_path or not target.is_relative_to(root_path):
            return False
        # Require at least <root>/user_<id>/<uuid> depth
        rel_parts = target.relative_to(root_path).parts
        if len(rel_parts) < 2:
            return False
        if target.exists():
            shutil.rmtree(target)
        return True
    except (ValueError, OSError):
        return False


@contextmanager
def isolated_scan_copy(source_dir: str) -> Iterator[str]:
    """Create a temporary isolated, read-only copy of ``source_dir`` for scanners.

    Guarantees scanners cannot modify original uploads and all extracted files
    remain non-executable (0o400 files, 0o500 dirs) during analysis.
    """
    src = Path(source_dir).resolve()
    temp_root = Path(tempfile.mkdtemp(prefix="sentinelaudit_scan_")).resolve()
    dest = temp_root / "workspace"
    try:
        shutil.copytree(src, dest, symlinks=False, ignore_dangling_symlinks=True)
        for root, dirs, files in os.walk(dest, topdown=False):
            for fname in files:
                fpath = Path(root) / fname
                try:
                    os.chmod(fpath, 0o400)
                except OSError:
                    pass
            for dname in dirs:
                dpath = Path(root) / dname
                try:
                    os.chmod(dpath, 0o500)
                except OSError:
                    pass
        try:
            os.chmod(dest, 0o500)
        except OSError:
            pass
        yield str(dest)
    finally:
        # Restore write/exec bits briefly so shutil.rmtree can clean up cleanly
        for root, dirs, files in os.walk(temp_root, topdown=True):
            try:
                os.chmod(root, 0o700)
            except OSError:
                pass
            for fname in files:
                try:
                    os.chmod(Path(root) / fname, 0o600)
                except OSError:
                    pass
        shutil.rmtree(temp_root, ignore_errors=True)
