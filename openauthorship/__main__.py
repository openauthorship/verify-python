import argparse
import json
from pathlib import Path

from . import MIB, verify_certificate, verify_manuscript


def read(path, limit=MIB):
    if not path.is_file() or path.stat().st_size > limit:
        raise ValueError()
    with path.open("rb") as f:
        blob = f.read(limit + 1)
    if len(blob) > limit:
        raise ValueError()
    return blob


def main():
    parser = argparse.ArgumentParser(
        description="Check local records. Supply independently trusted keys.",
        allow_abbrev=False,
    )
    parser.add_argument("certificate", type=Path)
    parser.add_argument("--keys", required=True, type=Path)
    parser.add_argument("--document", type=Path, help="Exact stored body at issue")
    parser.add_argument("--receipt", type=Path)
    parser.add_argument("--file", type=Path, help="Exported PDF or DOCX")
    args = parser.parse_args()
    if bool(args.receipt) != bool(args.file) or (args.file and args.document):
        parser.error("Use --receipt and --file together or --document alone")
    try:
        cert, keys = read(args.certificate), read(args.keys)
        if args.file:
            result = verify_manuscript(
                cert, keys, read(args.receipt), read(args.file, 64 * MIB)
            )
        else:
            result = verify_certificate(
                cert, keys, read(args.document, 64 * MIB) if args.document else None
            )
    except (ValueError, OSError):
        parser.error(
            "Expected readable files up to 1 MiB for JSON and 64 MiB for a document"
        )
    print(json.dumps(result, indent=2))
    return (
        0
        if result["status"] == ("file_match" if args.file else "signature_valid")
        else 1
    )


if __name__ == "__main__":
    raise SystemExit(main())
