"""Evidence integrity: hashing, manifests, chain of custody, preservation."""

from dfir_toolkit.evidence.hashing import (
    HashingError,
    sha256_bytes,
    sha256_file,
    verify_file_hash,
)

from dfir_toolkit.evidence.manifest import (
    CustodyEntry,
    EvidenceItem,
    EvidenceManifest,
    ManifestError,
    VerificationResult,
    add_custody_entry,
    build_manifest,
    load_manifest,
    save_manifest,
    verify_manifest,
)

__all__ = [
    "HashingError",
    "sha256_bytes",
    "sha256_file",
    "verify_file_hash",
    "CustodyEntry",
    "EvidenceItem",
    "EvidenceManifest",
    "ManifestError",
    "VerificationResult",
    "add_custody_entry",
    "build_manifest",
    "load_manifest",
    "save_manifest",
    "verify_manifest",
]
