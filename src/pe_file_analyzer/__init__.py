"""Static Windows PE32/PE32+ binary analyzer."""

from __future__ import annotations

__version__ = "1.1.0"

from .formatter import format_json_report, format_text_report
from .ordlookup import lookup_ordinal
from .parser import (
    DEFAULT_ENTROPY_THRESHOLD,
    PEAnalysisResult,
    PEFormatError,
    analyze_pe_bytes,
    analyze_pe_file,
    calculate_shannon_entropy,
    compute_imphash,
)

__all__ = [
    "__version__",
    "DEFAULT_ENTROPY_THRESHOLD",
    "PEAnalysisResult",
    "PEFormatError",
    "analyze_pe_bytes",
    "analyze_pe_file",
    "calculate_shannon_entropy",
    "compute_imphash",
    "format_json_report",
    "format_text_report",
    "lookup_ordinal",
]
