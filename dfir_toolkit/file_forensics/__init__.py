"""File forensics: metadata extraction and filesystem analysis."""

from dfir_toolkit.file_forensics.metadata import (
    FileMetadata,
    MetadataError,
    collect_file_metadata,
    collect_metadata,
)

__all__ = [
    "FileMetadata",
    "MetadataError",
    "collect_file_metadata",
    "collect_metadata",
]
