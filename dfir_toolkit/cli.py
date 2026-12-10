
"""Command-line interface for DFIR Toolkit."""

import argparse
import json
import logging
import sys
from dataclasses import asdict

from dfir_toolkit import __version__
from dfir_toolkit.config import load_config
from dfir_toolkit.exceptions import DFIRError
from dfir_toolkit.logging_config import setup_logging
from dfir_toolkit.evidence.hashing import sha256_file
from dfir_toolkit.evidence.manifest import (
    STATUS_OK,
    build_manifest,
    load_manifest,
    save_manifest,
    verify_manifest,
)
from dfir_toolkit.file_forensics import collect_metadata

EXIT_SUCCESS = 0
EXIT_ERROR = 1
EXIT_USAGE = 2
EXIT_INTEGRITY_FAILURE = 3
EXIT_INTERNAL_ERROR = 4


def build_parser() -> argparse.ArgumentParser:
    """Build the command-line argument parser."""

    parser = argparse.ArgumentParser(
        prog="dfir-toolkit",
        description="Automated Digital Forensics & Incident Response Toolkit",
    )

    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    parser.add_argument(
        "--config",
        help="Path to a JSON configuration file",
    )

    parser.add_argument("--log-level")
    parser.add_argument("--log-file")
    parser.add_argument("--evidence-store")
    parser.add_argument("--default-handler")
    parser.add_argument("--chunk-size", type=int)

    subparsers = parser.add_subparsers(
        dest="command",
        required=True,
    )

    # Hash command.
    hash_parser = subparsers.add_parser(
        "hash",
        help="Calculate a file's SHA-256 hash",
    )
    hash_parser.add_argument("file")

    # Manifest commands.
    manifest_parser = subparsers.add_parser(
        "manifest",
        help="Create or verify evidence manifests",
    )

    manifest_subparsers = manifest_parser.add_subparsers(
        dest="manifest_action",
        required=True,
    )

    create_parser = manifest_subparsers.add_parser(
        "create",
        help="Create an evidence manifest",
    )
    create_parser.add_argument("files", nargs="+")
    create_parser.add_argument("--case-label", required=True)
    create_parser.add_argument("--handler")
    create_parser.add_argument("--output", required=True)

    verify_parser = manifest_subparsers.add_parser(
        "verify",
        help="Verify evidence integrity",
    )
    verify_parser.add_argument("manifest")

    # Show configuration command.
    subparsers.add_parser(
        "show-config",
        help="Display effective configuration",
    )

    # File metadata command.
    metadata_parser = subparsers.add_parser(
        "file-meta",
        help="Extract file metadata and SHA-256 hashes",
    )
    metadata_parser.add_argument(
        "path",
        help="File or directory to examine",
    )
    metadata_parser.add_argument(
        "-r",
        "--recursive",
        action="store_true",
        help="Recursively examine directory contents",
    )
    metadata_parser.add_argument(
        "--no-hash",
        action="store_true",
        help="Skip SHA-256 hashing",
    )
    metadata_parser.add_argument(
        "--json",
        action="store_true",
        help="Output metadata as JSON",
    )

    return parser


def _get_cli_overrides(args: argparse.Namespace) -> dict:
    """Extract explicitly supplied configuration overrides."""

    return {
        "log_level": args.log_level,
        "log_file": args.log_file,
        "evidence_store": args.evidence_store,
        "default_handler": args.default_handler,
        "chunk_size": args.chunk_size,
    }


def _run_hash(args, config, logger) -> int:
    """Calculate and display a file's SHA-256 hash."""

    digest = sha256_file(
        args.file,
        chunk_size=config.chunk_size,
    )

    print(json.dumps({
        "file": args.file,
        "sha256": digest,
    }, indent=2))

    logger.info("Hash calculation completed")
    return EXIT_SUCCESS



def _run_manifest_create(args, config, logger) -> int:
    """Create and save an evidence manifest."""

    handler = args.handler or config.default_handler

    if not handler.strip():
        raise DFIRError(
            "A handler is required. Use --handler or configure "
            "DFIR_DEFAULT_HANDLER."
        )

    manifest = build_manifest(
        paths=args.files,
        case_label=args.case_label,
        handler=handler,
    )

    manifest_hash = save_manifest(
        manifest,
        args.output,
    )

    print(json.dumps({
        "manifest": args.output,
        "case_label": manifest.case_label,
        "items": len(manifest.items),
        "sha256": manifest_hash,
    }, indent=2))

    logger.info("Manifest created successfully")
    return EXIT_SUCCESS


def _run_manifest_verify(args, logger) -> int:
    """Verify an existing evidence manifest."""

    manifest = load_manifest(args.manifest)
    results = verify_manifest(manifest)

    output = [asdict(result) for result in results]

    print(json.dumps(output, indent=2))

    failed = [
        result
        for result in results
        if result.status != STATUS_OK
    ]

    if failed:
        logger.error(
            "Manifest verification failed for %d item(s)",
            len(failed),
        )
        return EXIT_INTEGRITY_FAILURE

    logger.info("Manifest integrity verified")
    return EXIT_SUCCESS

def _run_file_meta(args, config, logger) -> int:
    """Collect and display filesystem metadata."""

    records = collect_metadata(
        path=args.path,
        recursive=args.recursive,
        compute_hash=not args.no_hash,
        chunk_size=config.chunk_size,
    )

    if args.json:
        print(json.dumps(
            [asdict(record) for record in records],
            indent=2,
        ))
    else:
        headers = [
            "NAME",
            "TYPE",
            "SIZE",
            "PERMISSIONS",
            "SHA256",
            "FLAGS",
            "ERROR",
        ]

        rows = []

        for record in records:
            rows.append([
                record.name,
                record.file_type,
                str(record.size_bytes),
                record.mode_octal or "-",
                record.sha256 or "-",
                ",".join(record.flags) or "-",
                record.error or "-",
            ])

        widths = [
            max(
                len(headers[index]),
                *(len(row[index]) for row in rows),
            )
            for index in range(len(headers))
        ]

        print(
            "  ".join(
                header.ljust(widths[index])
                for index, header in enumerate(headers)
            )
        )

        print(
            "  ".join(
                "-" * width
                for width in widths
            )
        )

        for row in rows:
            print(
                "  ".join(
                    value.ljust(widths[index])
                    for index, value in enumerate(row)
                )
            )

    failed = [
        record for record in records
        if record.error is not None
    ]

    logger.info(
        "File metadata collection completed: %d record(s)",
        len(records),
    )

    if failed:
        logger.warning(
            "Metadata collection had %d error(s)",
            len(failed),
        )
        return EXIT_ERROR

    return EXIT_SUCCESS



def main(argv: list[str] | None = None) -> int:
    """Run the CLI and return its exit code."""

    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        config = load_config(
            config_path=args.config,
            cli_overrides=_get_cli_overrides(args),
        )

        logger = setup_logging(config)

        if args.command == "hash":
            return _run_hash(args, config, logger)

        if args.command == "manifest":
            if args.manifest_action == "create":
                return _run_manifest_create(args, config, logger)

            if args.manifest_action == "verify":
                return _run_manifest_verify(args, logger)

        if args.command == "show-config":

            print(json.dumps(asdict(config), indent=2))
            return EXIT_SUCCESS

        if args.command == "file-meta":
            return _run_file_meta(args, config, logger)

        return EXIT_USAGE

    except DFIRError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return EXIT_ERROR

    except (OSError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return EXIT_ERROR

    except Exception:
        logging.getLogger("dfir_toolkit").exception(
            "Unexpected internal error"
        )
        print(
            "Internal error. Check the application logs.",
            file=sys.stderr,
        )
        return EXIT_INTERNAL_ERROR
