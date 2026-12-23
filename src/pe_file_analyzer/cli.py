"""Command-line interface for pe-file-analyzer."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys
from typing import Sequence

from . import __version__
from .formatter import format_json_report, format_text_report
from .parser import DEFAULT_ENTROPY_THRESHOLD, PEFormatError, analyze_pe_file


def build_parser() -> argparse.ArgumentParser:
    """Create the CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="pe-analyzer",
        description=(
            "Static Windows PE32/PE32+ binary analyzer. Inspects headers, "
            "sections, Shannon entropy, imports/imphash, and exports without "
            "executing the target file."
        ),
    )
    parser.add_argument(
        "target",
        help="Path to the PE binary file to analyze statically.",
    )
    parser.add_argument(
        "-f",
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output report format (default: text).",
    )
    parser.add_argument(
        "-o",
        "--output",
        help="Write the report to the specified output file instead of stdout.",
    )
    parser.add_argument(
        "--entropy-threshold",
        type=float,
        default=DEFAULT_ENTROPY_THRESHOLD,
        help=(
            "Shannon entropy threshold (0.0-8.0) used to flag high-entropy "
            f"sections (default: {DEFAULT_ENTROPY_THRESHOLD})."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point returning a POSIX exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if not 0.0 <= args.entropy_threshold <= 8.0:
        print(
            "Error: --entropy-threshold must be between 0.0 and 8.0.",
            file=sys.stderr,
        )
        return 2

    try:
        result = analyze_pe_file(
            args.target,
            entropy_threshold=args.entropy_threshold,
        )
    except (FileNotFoundError, IsADirectoryError, PermissionError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    except PEFormatError as exc:
        print(f"PE format error: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"I/O error reading target file: {exc}", file=sys.stderr)
        return 1

    if args.format == "json":
        rendered = format_json_report(result)
    else:
        rendered = format_text_report(result)

    if args.output:
        output_path = Path(args.output)
        try:
            output_path.parent.mkdir(parents=True, exist_ok=True)
            output_path.write_text(rendered + "\n", encoding="utf-8")
        except OSError as exc:
            print(f"Error writing output file '{output_path}': {exc}", file=sys.stderr)
            return 1
    else:
        print(rendered)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
