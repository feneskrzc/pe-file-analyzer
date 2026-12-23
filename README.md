# PE File Analyzer

[![CI](https://img.shields.io/github/actions/workflow/status/feneskrzc/pe-file-analyzer/ci.yml?branch=main&label=CI)](https://github.com/feneskrzc/pe-file-analyzer/actions/workflows/ci.yml)
[![Python Version](https://img.shields.io/python/required-version-toml?tomlFilePath=https%3A%2F%2Fraw.githubusercontent.com%2Ffeneskrzc%2Fpe-file-analyzer%2Fmain%2Fpyproject.toml)](https://github.com/feneskrzc/pe-file-analyzer/blob/main/pyproject.toml)
[![License](https://img.shields.io/github/license/feneskrzc/pe-file-analyzer)](https://github.com/feneskrzc/pe-file-analyzer/blob/main/LICENSE)
[![Latest Release](https://img.shields.io/github/v/release/feneskrzc/pe-file-analyzer)](https://github.com/feneskrzc/pe-file-analyzer/releases/latest)

A standalone, zero-dependency Python 3.11+ command-line tool for **strictly static analysis** of Windows Portable Executable (PE32 and PE32+) binaries. Designed for digital forensics, malware triage, and defensive binary inspection, `pe-analyzer` parses PE structures directly from raw bytes and **never executes** any analyzed file.

> **Authorized & Ethical Use Notice**
> This tool is intended exclusively for defensive security research, digital forensics, incident response, and software verification on binaries you own or are explicitly authorized to inspect. Always handle untrusted binaries in isolated analysis environments.

## Features

- **Zero External Runtime Dependencies**: Built entirely with the Python 3.11+ standard library.
- **File Metadata & Hashing**: Computes file size, MD5, SHA-1, SHA-256, and overall file Shannon entropy.
- **DOS Header & PE Signature Validation**: Strict bounds checking on `MZ` magic, `e_lfanew`, and `PE\0\0` signature to safely reject truncated or malformed inputs.
- **COFF File Header Inspection**: Decodes machine architecture (`AMD64`, `I386`, `ARM64`, etc.), section count, UTC ISO-8601 compile timestamp, symbol table metadata, optional header size, and characteristic flags.
- **PE32 (`0x010B`) & PE32+ (`0x020B`) Optional Header**: Extracts entry point RVA, image base, alignments, subsystem, data directories, and security mitigation flags (`DYNAMIC_BASE`/ASLR, `HIGH_ENTROPY_VA`, `NX_COMPAT`/DEP, `GUARD_CF`/CFG, `FORCE_INTEGRITY`, `NO_SEH`).
- **Section Table Analysis**: Displays null-cleaned section names, virtual/raw offsets and sizes, decoded permission flags, per-section Shannon entropy (`0.0` to `8.0`), high-entropy alerts (default `>= 7.0`), and **RWX** (`MEM_READ | MEM_WRITE | MEM_EXECUTE`) section warnings.
- **Import Directory Table & Standard Imphash**: Performs RVA-to-file-offset translation for both 32-bit and 64-bit thunk tables (`OriginalFirstThunk` with `FirstThunk` fallback), resolves standard ordinal imports (`ws2_32.dll`, `wsock32.dll`, `oleaut32.dll`) offline via built-in lookup tables, strips `.dll`/`.ocx`/`.sys` extensions, and computes Mandiant/`pefile`-compatible `imphash`.
- **Export Directory Table**: Extracts exported DLL name, ordinal base, named/ordinal-only exported symbols, RVAs, full export alias support (multiple symbol names sharing an ordinal index), and forwarded exports while skipping unused zero-RVA slots.
- **Flexible Reporting**: Structured terminal `text` reports and machine-readable `json` output (`--format text|json`, `--output <file>`).

## Installation

Requires **Python 3.11 or newer**.

```bash
git clone https://github.com/feneskrzc/pe-file-analyzer.git
cd pe-file-analyzer
pip install -e .
```

You can run the tool using the installed `pe-analyzer` console command or via `python -m pe_file_analyzer`.

## CLI Usage

```bash
# Default structured text report
pe-analyzer examples/synthetic_sample.bin

# JSON output to stdout
pe-analyzer examples/synthetic_sample.bin --format json

# Save JSON report to a file with a custom entropy alert threshold
pe-analyzer examples/synthetic_sample.bin --format json --entropy-threshold 6.8 --output report.json

# Run directly as a Python module
python -m pe_file_analyzer examples/synthetic_sample.bin
```

### Example Output (`examples/synthetic_sample.bin`)

The repository includes a benign synthetic PE32+ fixture (`examples/synthetic_sample.bin`) constructed purely for static demonstration and testing:

```text
============================================================================
PE FILE STATIC ANALYSIS REPORT
============================================================================
[FILE METADATA]
  File Name     : synthetic_sample.bin
  File Size     : 5,120 bytes
  Entropy       : 4.9329 / 8.0000
  MD5           : ffa6902c726ba33f0b4b4a40f44a2e5a
  SHA-1         : 957945be43d542131fe1f992450fbdbaf5ead9d6
  SHA-256       : 3dba6e7fdffa5988daa5a9b7361fbebab05cb3a949605056fcc905a88babcb1f
  Imphash       : 9ec3f1d13b2262c92d4d9990bda68b18

[DOS & COFF HEADERS]
  DOS Magic     : MZ
  e_lfanew      : 0x00000080
  Machine       : AMD64 (0x8664)
  Sections      : 5
  Timestamp     : 2025-01-01T00:00:00Z (raw: 1735689600)
  Symbol Table  : offset 0x00000000 (0 symbols)
  Opt. Hdr Size : 240 bytes
  COFF Chars    : 0x2022 [EXECUTABLE_IMAGE, LARGE_ADDRESS_AWARE, DLL]

[OPTIONAL HEADER]
  Format        : PE32+ (0x020B)
  Entry Point   : 0x00001000
  Image Base    : 0x0000000140000000
  Section Align : 0x00001000
  File Align    : 0x00000200
  Size of Image : 0x00006000 (24,576 bytes)
  Size of Hdrs  : 0x00000400 (1,024 bytes)
  Subsystem     : WINDOWS_CUI (3)
  DLL Chars     : 0x4160 [HIGH_ENTROPY_VA, DYNAMIC_BASE, NX_COMPAT, GUARD_CF]
  Mitigations   : ASLR=YES, HIGH_ENTROPY_VA=YES, DEP/NX=YES, CFG=YES
  Data Directories (populated):
    [00] EXPORT             RVA=0x00002000  Size=100 bytes
    [01] IMPORT             RVA=0x00002068  Size=240 bytes

[SECTIONS (5)]
  Name       VAddr      VSize      RawOff     RawSize    Entropy  Alerts
  --------------------------------------------------------------------------
  .text      0x00001000 0x0000008C 0x00000400 0x00000200 1.8741   -
    Flags (0x60000020): CNT_CODE, MEM_EXECUTE, MEM_READ
  .rdata     0x00002000 0x00000158 0x00000600 0x00000200 2.3863   -
    Flags (0x40000040): CNT_INITIALIZED_DATA, MEM_READ
  .data      0x00003000 0x0000004A 0x00000800 0x00000200 0.7089   -
    Flags (0xC0000040): CNT_INITIALIZED_DATA, MEM_READ, MEM_WRITE
  .packed    0x00004000 0x00000800 0x00000A00 0x00000800 7.8879   HIGH_ENTROPY
    Flags (0x40000040): CNT_INITIALIZED_DATA, MEM_READ
  .rwx       0x00005000 0x00000080 0x00001200 0x00000200 1.6432   RWX
    Flags (0xE0000020): CNT_CODE, MEM_EXECUTE, MEM_READ, MEM_WRITE

[IMPORTS (2 DLLs, 4 functions)]
  KERNEL32.dll (3):
    - ExitProcess (hint 0)
    - GetProcAddress (hint 1)
    - Ordinal #42
  USER32.dll (1):
    - MessageBoxA (hint 0)

[EXPORTS]
  DLL Name: synthetic.dll | Ordinal Base: 1 | Symbols: 2
    - [   1] 0x00001000  SampleExport
    - [   2] 0x00001020  InitModule

[WARNINGS (2)]
  ! Section '.packed' has high entropy (7.8879 >= 7.00); possible packing or encryption.
  ! Section '.rwx' has RWX permissions (MEM_READ | MEM_WRITE | MEM_EXECUTE).
============================================================================
```

### Example JSON Snippet

```json
{
  "metadata": {
    "file_name": "synthetic_sample.bin",
    "file_size": 5120,
    "md5": "ffa6902c726ba33f0b4b4a40f44a2e5a",
    "sha1": "957945be43d542131fe1f992450fbdbaf5ead9d6",
    "sha256": "3dba6e7fdffa5988daa5a9b7361fbebab05cb3a949605056fcc905a88babcb1f",
    "entropy": 4.9329
  },
  "imphash": "9ec3f1d13b2262c92d4d9990bda68b18",
  "warnings": [
    "Section '.packed' has high entropy (7.8879 >= 7.00); possible packing or encryption.",
    "Section '.rwx' has RWX permissions (MEM_READ | MEM_WRITE | MEM_EXECUTE)."
  ]
}
```

## Testing & Validation

All automated unit tests run 100% locally against synthetic PE32 and PE32+ fixtures built in memory by `tests/pe_builder.py`:

```bash
python -m unittest discover -s tests -v
```

If running without editable installation:

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
```

In addition to the offline synthetic unit test suite, parser accuracy was cross-validated read-only against standard PE32 and PE32+ system binaries against the reference `pefile` parser, verifying exact parity across DOS/COFF/Optional headers, section tables, import tables (including ordinal-imported `ws2_32.dll` and `oleaut32.dll` symbols), export tables (including aliased and forwarded exports), and `imphash` digests.

## Project Structure

```text
pe-file-analyzer/
├── .github/
│   └── workflows/
│       └── ci.yml                  # Python 3.11/3.12 test matrix + Gitleaks scan
├── examples/
│   └── synthetic_sample.bin        # Benign synthetic PE32+ fixture for CLI demos
├── src/
│   └── pe_file_analyzer/
│       ├── __init__.py             # Package exports and version
│       ├── __main__.py             # `python -m pe_file_analyzer` entry point
│       ├── cli.py                  # Command-line interface (`pe-analyzer`)
│       ├── constants.py            # PE/COFF constants and bitmask flag decoders
│       ├── formatter.py            # Text and JSON report renderers
│       ├── ordlookup.py            # Offline ws2_32/wsock32/oleaut32 ordinal tables
│       └── parser.py               # Static binary parser, entropy, and imphash
├── tests/
│   ├── __init__.py
│   ├── pe_builder.py               # Synthetic PE32/PE32+ fixture builder
│   └── test_pe_analyzer.py         # Automated unittest suite
├── .gitignore
├── CHANGELOG.md
├── LICENSE
├── pyproject.toml
├── README.md
└── requirements.txt
```

## License

This project is licensed under the MIT License — see the [LICENSE](LICENSE) file for details.
