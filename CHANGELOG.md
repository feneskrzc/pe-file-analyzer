# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.1.0] - 2026-12-24

### Added
- Offline, zero-dependency `pe_file_analyzer.ordlookup` module providing standard Mandiant/`pefile` ordinal-to-symbol lookup tables for `ws2_32.dll`, `wsock32.dll`, and `oleaut32.dll` (`lookup_ordinal()`).
- Optional `resolved_name` field on `ImportedFunction` (default `None`) exposing resolved canonical symbol names for standard ordinal imports without altering existing fields (`name`, `ordinal`, `hint`, `by_ordinal`).
- Text report display of resolved ordinal names (e.g., `Ordinal #115 (WSAStartup)`).
- Comprehensive regression tests covering `ws2_32`/`wsock32`/`oleaut32` ordinal `imphash` resolution, `.dll`/`.ocx`/`.sys` extension stripping, unknown ordinal fallback (`ord<N>`), export aliases, forwarded exports, and empty zero-RVA export slots.
- `.gitignore` rules for local analysis outputs (`reports/`, `*.pe_report.json`).

### Fixed
- **Imphash standard compliance**: `compute_imphash()` now resolves well-known ordinal imports (`ws2_32.dll`, `wsock32.dll`, `oleaut32.dll`) to lowercase canonical symbol names per the Mandiant/`pefile` specification, falling back to `ord<N>` only when no standard mapping exists.
- **Export alias preservation**: `_parse_exports()` now preserves all exported symbol names sharing the same ordinal index instead of overwriting earlier names, while properly skipping unused zero-RVA export slots and retaining unnamed ordinal-only exports.

## [1.0.0] - 2026-12-23

### Added
- Initial release of `pe-file-analyzer` (`pe-analyzer` CLI), a zero-dependency Python 3.11+ static PE32/PE32+ analyzer.
- DOS header, PE signature, COFF File Header, PE32/PE32+ Optional Header, security mitigation flag decoding, and Data Directory parsing.
- Section Table inspection with per-section Shannon entropy, configurable high-entropy alerts, and RWX permission warnings.
- Import Directory Table (`OriginalFirstThunk`/`FirstThunk`), Export Directory Table, cryptographic hashing (MD5/SHA-1/SHA-256), and `imphash` calculation.
- Structured `text` and `json` report formatters and automated synthetic PE32/PE32+ test suite.
