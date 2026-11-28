"""Validate consumer coverage artifacts and map them to Sonar properties."""

from __future__ import annotations

import json
import os
import re
import stat
import xml.etree.ElementTree as ET
import zipfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any


LANGUAGE_PROPERTIES = {
    "python": "sonar.python.coverage.reportPaths",
    "java": "sonar.coverage.jacoco.xmlReportPaths",
    "go": "sonar.go.coverage.reportPaths",
    "scala": "sonar.scala.coverage.reportPaths",
    "javascript": "sonar.javascript.lcov.reportPaths",
    "typescript": "sonar.javascript.lcov.reportPaths",
}
SUPPORTED_LANGUAGES = frozenset(LANGUAGE_PROPERTIES)
XML_ROOTS = {"python": "coverage", "java": "report", "scala": "scoverage"}
MAX_ARCHIVE_ENTRIES = 1024
MAX_ARTIFACT_BYTES = 200 * 1024 * 1024
MAX_REPORT_BYTES = 100 * 1024 * 1024
MAX_MANIFEST_BYTES = 1024 * 1024
MAX_REPORTS = 128
_SHA_RE = re.compile(r"\A[0-9a-f]{40}(?:[0-9a-f]{24})?\Z")
_RUN_ID_RE = re.compile(r"\A[0-9]{1,20}\Z")
_GO_MODE_RE = re.compile(r"\Amode: (?:set|count|atomic)\Z")
_GO_LINE_RE = re.compile(r"\A.+:\d+\.\d+,\d+\.\d+\s+\d+\s+\d+\Z")


class CoverageError(ValueError):
    """A coverage archive is unsafe or cannot be read; messages contain no data."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


@dataclass(frozen=True)
class CoverageImport:
    properties: dict[str, tuple[str, ...]]
    warnings: tuple[str, ...]

    def sonar_properties(self) -> dict[str, str]:
        return {key: ",".join(paths) for key, paths in self.properties.items() if paths}


def extract_artifact_zip(archive_path: Path, destination: Path) -> Path:
    """Extract a verified artifact archive into an existing, empty directory."""
    if archive_path.is_symlink() or destination.is_symlink():
        raise CoverageError("artifact_link_rejected")
    try:
        archive = archive_path.resolve(strict=True)
        root = destination.resolve(strict=True)
        if not archive.is_file() or not root.is_dir() or any(root.iterdir()):
            raise CoverageError("invalid_artifact_location")
        if archive.stat().st_size > MAX_ARTIFACT_BYTES:
            raise CoverageError("artifact_archive_size_limit")
        with zipfile.ZipFile(archive) as bundle:
            entries = bundle.infolist()
            if not entries or len(entries) > MAX_ARCHIVE_ENTRIES:
                raise CoverageError("artifact_entry_limit")
            declared_total = 0
            for entry in entries:
                _validate_zip_entry(entry)
                declared_total += entry.file_size
                if entry.file_size > MAX_REPORT_BYTES or declared_total > MAX_ARTIFACT_BYTES:
                    raise CoverageError("artifact_size_limit")
            actual_total = 0
            for entry in entries:
                target = _zip_target(root, entry.filename)
                if entry.is_dir():
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                copied = 0
                with bundle.open(entry, "r") as source, target.open("xb") as output:
                    while True:
                        chunk = source.read(1024 * 1024)
                        if not chunk:
                            break
                        copied += len(chunk)
                        actual_total += len(chunk)
                        if copied > entry.file_size or actual_total > MAX_ARTIFACT_BYTES:
                            raise CoverageError("artifact_size_limit")
                        output.write(chunk)
                if copied != entry.file_size:
                    raise CoverageError("artifact_size_mismatch")
        return root
    except CoverageError:
        raise
    except (OSError, RuntimeError, zipfile.BadZipFile, zipfile.LargeZipFile, NotImplementedError):
        raise CoverageError("artifact_archive_invalid") from None


def build_import_plan(
    artifact_dir: Path | None,
    *,
    expected_repository: str,
    expected_run_id: str,
    expected_sha: str,
    artifact_repository: str | None,
    artifact_run_id: str | None,
) -> CoverageImport:
    """Return only validated report paths; invalid items become warnings."""
    if not _SHA_RE.fullmatch(expected_sha):
        raise ValueError("invalid expected SHA")
    if not _RUN_ID_RE.fullmatch(expected_run_id):
        raise ValueError("invalid expected run ID")
    if not isinstance(expected_repository, str) or "/" not in expected_repository:
        raise ValueError("invalid expected repository")
    if artifact_dir is None:
        return CoverageImport({}, ("coverage_artifact_missing",))
    if artifact_repository != expected_repository:
        return CoverageImport({}, ("artifact_repository_mismatch",))
    if artifact_run_id != expected_run_id:
        return CoverageImport({}, ("artifact_run_mismatch",))

    try:
        root = _artifact_root(artifact_dir)
        _inspect_artifact_tree(root)
        manifest_path = _safe_path(root, "manifest.json", want_directory=False)
        if manifest_path.stat().st_size > MAX_MANIFEST_BYTES:
            raise CoverageError("manifest_size_limit")
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (CoverageError, OSError, UnicodeError, json.JSONDecodeError):
        return CoverageImport({}, ("coverage_manifest_invalid",))

    if not _valid_manifest_shape(manifest):
        return CoverageImport({}, ("coverage_manifest_invalid",))
    if manifest["source_sha"] != expected_sha:
        return CoverageImport({}, ("coverage_source_sha_mismatch",))

    warnings: list[str] = []
    properties: dict[str, list[str]] = {}
    for index, item in enumerate(manifest["reports"], start=1):
        if not isinstance(item, dict) or set(item) != {"language", "path"}:
            warnings.append(f"report_{index}_invalid_entry")
            continue
        language = item["language"]
        if not isinstance(language, str) or language not in SUPPORTED_LANGUAGES:
            warnings.append(f"report_{index}_unsupported_language")
            continue
        try:
            report_path = _safe_path(root, item["path"], want_directory=False)
            _validate_report(language, report_path)
        except (CoverageError, OSError, UnicodeError, ET.ParseError):
            warnings.append(f"report_{index}_invalid_or_unsafe")
            continue
        property_name = LANGUAGE_PROPERTIES[language]
        path_value = str(report_path)
        values = properties.setdefault(property_name, [])
        if path_value not in values:
            values.append(path_value)

    binary_paths = manifest.get("java_binaries", [])
    if binary_paths:
        if not isinstance(binary_paths, list):
            warnings.append("java_binaries_invalid")
        else:
            for index, relative in enumerate(binary_paths, start=1):
                try:
                    binary_dir = _safe_path(root, relative, want_directory=True)
                except (CoverageError, OSError):
                    warnings.append(f"java_binaries_{index}_invalid_or_unsafe")
                    continue
                values = properties.setdefault("sonar.java.binaries", [])
                path_value = str(binary_dir)
                if path_value not in values:
                    values.append(path_value)

    if not properties and not warnings:
        warnings.append("coverage_reports_missing")
    return CoverageImport({key: tuple(value) for key, value in properties.items()}, tuple(dict.fromkeys(warnings)))


def _valid_manifest_shape(value: Any) -> bool:
    if not isinstance(value, dict) or set(value) - {"version", "source_sha", "reports", "java_binaries"}:
        return False
    if not {"version", "source_sha", "reports"}.issubset(value):
        return False
    if type(value["version"]) is not int or value["version"] != 1:
        return False
    if not isinstance(value["source_sha"], str) or not _SHA_RE.fullmatch(value["source_sha"]):
        return False
    if not isinstance(value["reports"], list) or len(value["reports"]) > MAX_REPORTS:
        return False
    return "java_binaries" not in value or (
        isinstance(value["java_binaries"], list) and len(value["java_binaries"]) <= MAX_REPORTS
    )


def _artifact_root(artifact_dir: Path) -> Path:
    if artifact_dir.is_symlink():
        raise CoverageError("artifact_link_rejected")
    root = artifact_dir.resolve(strict=True)
    if not root.is_dir():
        raise CoverageError("artifact_directory_required")
    return root


def _inspect_artifact_tree(root: Path) -> None:
    entries_seen = 0
    bytes_seen = 0
    pending = [root]
    while pending:
        directory = pending.pop()
        try:
            entries = list(os.scandir(directory))
        except OSError:
            raise CoverageError("artifact_unreadable") from None
        for entry in entries:
            entries_seen += 1
            if entries_seen > MAX_ARCHIVE_ENTRIES or entry.is_symlink():
                raise CoverageError("artifact_entries_invalid")
            if entry.is_dir(follow_symlinks=False):
                pending.append(Path(entry.path))
            elif entry.is_file(follow_symlinks=False):
                try:
                    bytes_seen += entry.stat(follow_symlinks=False).st_size
                except OSError:
                    raise CoverageError("artifact_unreadable") from None
                if bytes_seen > MAX_ARTIFACT_BYTES:
                    raise CoverageError("artifact_size_limit")
            else:
                raise CoverageError("artifact_entries_invalid")


def _safe_path(root: Path, relative: Any, *, want_directory: bool) -> Path:
    if not isinstance(relative, str) or not relative or len(relative) > 500:
        raise CoverageError("invalid_relative_path")
    if any(char in relative for char in ("\\", "\x00", "\r", "\n", ",")):
        raise CoverageError("invalid_relative_path")
    posix = PurePosixPath(relative)
    parts = relative.split("/")
    if posix.is_absolute() or any(part in {"", ".", ".."} for part in parts):
        raise CoverageError("invalid_relative_path")
    if len(parts[0]) >= 2 and parts[0][1] == ":":
        raise CoverageError("invalid_relative_path")
    candidate = root.joinpath(*parts)
    current = root
    for part in parts:
        current = current / part
        if current.is_symlink():
            raise CoverageError("artifact_link_rejected")
    try:
        resolved = candidate.resolve(strict=True)
        resolved.relative_to(root)
    except (OSError, ValueError):
        raise CoverageError("path_outside_artifact") from None
    if want_directory and not resolved.is_dir():
        raise CoverageError("coverage_directory_required")
    if not want_directory and not resolved.is_file():
        raise CoverageError("coverage_file_required")
    if not want_directory:
        try:
            if resolved.stat().st_size > MAX_REPORT_BYTES:
                raise CoverageError("coverage_report_size_limit")
        except OSError:
            raise CoverageError("coverage_report_unreadable") from None
    return resolved


def _validate_report(language: str, path: Path) -> None:
    raw = path.read_bytes()
    if language in XML_ROOTS:
        # XML permits UTF-16/UTF-32 input; remove their NUL padding before
        # looking for declarations that ElementTree must not process.
        upper = raw.replace(b"\x00", b"").upper()
        if b"<!DOCTYPE" in upper or b"<!ENTITY" in upper:
            raise CoverageError("xml_entities_rejected")
        root = ET.fromstring(raw)
        if root.tag.rsplit("}", 1)[-1].lower() != XML_ROOTS[language]:
            raise CoverageError("coverage_xml_format_invalid")
        _validate_xml_source_paths(root)
        return
    text = raw.decode("utf-8")
    if language == "go":
        _validate_go_profile(text)
    else:
        _validate_lcov(text)


def _validate_zip_entry(entry: zipfile.ZipInfo) -> None:
    filename = entry.filename
    if not filename or "\\" in filename or "\x00" in filename or filename.startswith("/"):
        raise CoverageError("artifact_path_unsafe")
    if entry.flag_bits & 0x1 or entry.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
        raise CoverageError("artifact_encoding_unsupported")
    if entry.external_attr & 0x400:
        raise CoverageError("artifact_link_rejected")
    mode = entry.external_attr >> 16
    kind = stat.S_IFMT(mode)
    if kind not in (0, stat.S_IFREG, stat.S_IFDIR):
        raise CoverageError("artifact_link_rejected")
    if entry.is_dir() != (kind == stat.S_IFDIR) and kind != 0:
        raise CoverageError("artifact_path_unsafe")
    raw_parts = filename[:-1].split("/") if entry.is_dir() else filename.split("/")
    if not raw_parts or any(part in {"", ".", ".."} for part in raw_parts):
        raise CoverageError("artifact_path_unsafe")
    if len(raw_parts[0]) >= 2 and raw_parts[0][1] == ":":
        raise CoverageError("artifact_path_unsafe")


def _zip_target(root: Path, filename: str) -> Path:
    relative = filename[:-1] if filename.endswith("/") else filename
    parts = relative.split("/")
    if not relative or any(part in {"", ".", ".."} for part in parts):
        raise CoverageError("artifact_path_unsafe")
    target = root.joinpath(*parts)
    try:
        target.resolve(strict=False).relative_to(root)
    except ValueError:
        raise CoverageError("artifact_path_unsafe") from None
    return target


def _validate_xml_source_paths(root: ET.Element) -> None:
    for element in root.iter():
        for name in ("filename", "sourcefile", "path"):
            value = element.attrib.get(name)
            if value is None:
                continue
            _validate_source_ref(value)


def _validate_go_profile(text: str) -> None:
    lines = [line for line in text.splitlines() if line]
    if len(lines) < 2 or not _GO_MODE_RE.fullmatch(lines[0]):
        raise CoverageError("go_coverage_format_invalid")
    for line in lines[1:]:
        if not _GO_LINE_RE.fullmatch(line):
            raise CoverageError("go_coverage_format_invalid")
        _validate_source_ref(line.rsplit(":", 1)[0])


def _validate_lcov(text: str) -> None:
    current_source: str | None = None
    has_data = False
    completed = 0
    for line in text.splitlines():
        if line.startswith("TN:"):
            continue
        if line.startswith("SF:"):
            if current_source is not None:
                raise CoverageError("lcov_record_invalid")
            current_source = line[3:]
            _validate_source_ref(current_source)
            has_data = False
            continue
        if line == "end_of_record":
            if current_source is None or not has_data:
                raise CoverageError("lcov_record_invalid")
            completed += 1
            current_source = None
            continue
        if line.startswith(("DA:", "FNDA:", "BRDA:")) and current_source is not None:
            has_data = True
    if current_source is not None or completed == 0:
        raise CoverageError("lcov_record_invalid")


def _validate_source_ref(value: str) -> None:
    if not value or value.startswith(("/", "\\")) or "\\" in value or "\x00" in value:
        raise CoverageError("coverage_source_path_invalid")
    parts = value.split("/")
    if any(part in {"", ".", ".."} for part in parts):
        raise CoverageError("coverage_source_path_invalid")
    if len(parts[0]) >= 2 and parts[0][1] == ":":
        raise CoverageError("coverage_source_path_invalid")


if __name__ == "__main__":
    raise SystemExit("coverage.py is a library module")
