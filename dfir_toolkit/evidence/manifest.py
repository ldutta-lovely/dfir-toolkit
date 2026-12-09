
"""Evidence manifests and chain-of-custody records."""

from __future__ import annotations

import hmac
import json
import logging
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from dfir_toolkit.exceptions import DFIRError
from dfir_toolkit.evidence.hashing import HashingError, sha256_file

log = logging.getLogger(__name__)

SCHEMA_VERSION = "1.0"

STATUS_OK = "OK"
STATUS_MODIFIED = "MODIFIED"
STATUS_MISSING = "MISSING"
STATUS_ERROR = "ERROR"


class ManifestError(DFIRError):
    """Raised for invalid, unreadable or unsafe manifest operations."""


def utc_now_iso() -> str:
    """Current time in UTC, ISO 8601, second precision."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass
class CustodyEntry:
    """One chain-of-custody event."""
    timestamp: str
    action: str
    handler: str
    notes: str = ""


@dataclass
class EvidenceItem:
    """One piece of evidence with its integrity fingerprint."""
    evidence_id: str
    file_name: str
    source_path: str
    size_bytes: int
    sha256: str
    collected_at: str
    collected_by: str
    custody_log: list[CustodyEntry] = field(default_factory=list)


@dataclass
class EvidenceManifest:
    """A collection of evidence items for one case."""
    case_label: str
    created_at: str
    created_by: str
    items: list[EvidenceItem] = field(default_factory=list)
    schema_version: str = SCHEMA_VERSION

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class VerificationResult:
    """Outcome of re-hashing one evidence item."""
    evidence_id: str
    path: str
    status: str
    expected_sha256: str
    actual_sha256: str | None = None


def add_custody_entry(
    item: EvidenceItem,
    action: str,
    handler: str,
    notes: str = "",
) -> None:
    """Append a custody event."""
    if not handler.strip():
        raise ManifestError("A handler name is required for custody entries")

    item.custody_log.append(
        CustodyEntry(utc_now_iso(), action, handler, notes)
    )
    log.info("Custody: %s %s by %s", item.evidence_id, action, handler)


def create_evidence_item(
    path: str | Path,
    handler: str,
    evidence_id: str,
) -> EvidenceItem:
    """Hash one file (read-only) and create its manifest record."""
    file_path = Path(path)
    sha256 = sha256_file(file_path)

    item = EvidenceItem(
        evidence_id=evidence_id,
        file_name=file_path.name,
        source_path=str(file_path.resolve()),
        size_bytes=file_path.stat().st_size,
        sha256=sha256,
        collected_at=utc_now_iso(),
        collected_by=handler,
    )

    add_custody_entry(
        item,
        "COLLECTED",
        handler,
        "Hashed read-only; original not modified",
    )
    return item


def build_manifest(
    paths: list[str | Path],
    case_label: str,
    handler: str,
) -> EvidenceManifest:
    """Build a manifest for the given files."""
    if not handler.strip():
        raise ManifestError("A handler name is required")
    if not case_label.strip():
        raise ManifestError("A case label is required")

    manifest = EvidenceManifest(
        case_label=case_label,
        created_at=utc_now_iso(),
        created_by=handler,
    )

    for index, path in enumerate(paths, start=1):
        manifest.items.append(
            create_evidence_item(path, handler, f"EV-{index:04d}")
        )

    log.info(
        "Built manifest '%s' with %d item(s)",
        case_label,
        len(manifest.items),
    )
    return manifest


def save_manifest(
    manifest: EvidenceManifest,
    out_path: str | Path,
) -> str:
    """Write JSON without overwriting; return the manifest's SHA-256."""
    out = Path(out_path)

    try:
        with open(out, "x", encoding="utf-8") as handle:
            json.dump(manifest.to_dict(), handle, indent=2, sort_keys=True)
            handle.write("\n")
    except FileExistsError as exc:
        raise ManifestError(
            f"Refusing to overwrite existing file: {out}"
        ) from exc
    except OSError as exc:
        raise ManifestError(
            f"Cannot write manifest {out}: {exc}"
        ) from exc

    return sha256_file(out)



def load_manifest(path: str | Path) -> EvidenceManifest:
    """Load and strictly validate an evidence manifest."""

    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ManifestError(
            f"Cannot read manifest {path}: {exc}"
        ) from exc

    try:
        if not isinstance(data, dict):
            raise ManifestError("Manifest root must be an object")

        schema_version = data.get("schema_version", SCHEMA_VERSION)
        if schema_version != SCHEMA_VERSION:
            raise ManifestError(
                f"Unsupported schema version: {schema_version}"
            )

        for field_name in ("case_label", "created_at", "created_by"):
            value = data[field_name]
            if not isinstance(value, str) or not value.strip():
                raise ManifestError(
                    f"Invalid manifest field: {field_name}"
                )

        raw_items = data["items"]
        if not isinstance(raw_items, list):
            raise ManifestError("Manifest items must be a list")

        items = []

        for raw in raw_items:
            if not isinstance(raw, dict):
                raise ManifestError("Evidence item must be an object")

            required_strings = (
                "evidence_id",
                "file_name",
                "source_path",
                "collected_at",
                "collected_by",
                "sha256",
            )

            for field_name in required_strings:
                value = raw[field_name]
                if not isinstance(value, str) or not value.strip():
                    raise ManifestError(
                        f"Invalid evidence field: {field_name}"
                    )

            digest = raw["sha256"]
            if (
                len(digest) != 64
                or any(c not in "0123456789abcdefABCDEF" for c in digest)
            ):
                raise ManifestError("Invalid SHA-256 digest")

            size_bytes = raw["size_bytes"]
            if (
                isinstance(size_bytes, bool)
                or not isinstance(size_bytes, int)
                or size_bytes < 0
            ):
                raise ManifestError("Invalid evidence file size")

            raw_custody = raw.get("custody_log", [])
            if not isinstance(raw_custody, list):
                raise ManifestError("Custody log must be a list")

            custody = []
            for entry in raw_custody:
                if not isinstance(entry, dict):
                    raise ManifestError("Custody entry must be an object")

                for field_name in ("timestamp", "action", "handler"):
                    value = entry.get(field_name)
                    if not isinstance(value, str) or not value.strip():
                        raise ManifestError(
                            f"Invalid custody field: {field_name}"
                        )

                notes = entry.get("notes", "")
                if not isinstance(notes, str):
                    raise ManifestError("Invalid custody notes")

                custody.append(CustodyEntry(**entry))

            fields = {
                key: value
                for key, value in raw.items()
                if key != "custody_log"
            }

            items.append(
                EvidenceItem(**fields, custody_log=custody)
            )

        return EvidenceManifest(
            case_label=data["case_label"],
            created_at=data["created_at"],
            created_by=data["created_by"],
            items=items,
            schema_version=schema_version,
        )

    except (KeyError, TypeError) as exc:
        raise ManifestError(
            f"Manifest has invalid structure: {exc!r}"
        ) from exc


def verify_manifest(
    manifest: EvidenceManifest,
) -> list[VerificationResult]:
    """Re-hash every item and report its integrity status."""
    results: list[VerificationResult] = []

    for item in manifest.items:
        path = Path(item.source_path)
        expected = item.sha256.lower()

        if not path.is_file():
            results.append(
                VerificationResult(
                    item.evidence_id,
                    item.source_path,
                    STATUS_MISSING,
                    expected,
                )
            )
            continue

        try:
            actual = sha256_file(path)
        except HashingError as exc:
            log.error("Cannot verify %s: %s", item.evidence_id, exc)
            results.append(
                VerificationResult(
                    item.evidence_id,
                    item.source_path,
                    STATUS_ERROR,
                    expected,
                )
            )
            continue

        status = (
            STATUS_OK
            if hmac.compare_digest(actual, expected)
            else STATUS_MODIFIED
        )

        if status != STATUS_OK:
            log.warning(
                "INTEGRITY FAILURE: %s (%s)",
                item.evidence_id,
                item.source_path,
            )

        results.append(
            VerificationResult(
                item.evidence_id,
                item.source_path,
                status,
                expected,
                actual,
            )
        )

    return results
