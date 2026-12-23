"""Report formatters (human-readable text and JSON) for PE analysis results."""

from __future__ import annotations

import json

from .parser import PEAnalysisResult


def _hex(value: int, width: int = 8) -> str:
    return f"0x{value:0{width}X}"


def format_json_report(result: PEAnalysisResult, indent: int = 2) -> str:
    """Serialize a PEAnalysisResult into a formatted JSON string."""
    return json.dumps(result.to_dict(), indent=indent)


def format_text_report(result: PEAnalysisResult) -> str:
    """Render a PEAnalysisResult into a structured, human-readable text report."""
    lines: list[str] = []
    sep = "=" * 76
    subsep = "-" * 76

    meta = result.metadata
    dos = result.dos_header
    coff = result.coff_header
    opt = result.optional_header

    lines.append(sep)
    lines.append("PE FILE STATIC ANALYSIS REPORT")
    lines.append(sep)

    # 1. File Metadata & Hashes
    lines.append("[FILE METADATA]")
    lines.append(f"  File Name     : {meta.file_name}")
    lines.append(f"  File Size     : {meta.file_size:,} bytes")
    lines.append(f"  Entropy       : {meta.entropy:.4f} / 8.0000")
    lines.append(f"  MD5           : {meta.md5}")
    lines.append(f"  SHA-1         : {meta.sha1}")
    lines.append(f"  SHA-256       : {meta.sha256}")
    lines.append(f"  Imphash       : {result.imphash or 'N/A'}")
    lines.append("")

    # 2. DOS & COFF Headers
    lines.append("[DOS & COFF HEADERS]")
    lines.append(f"  DOS Magic     : {dos.magic}")
    lines.append(f"  e_lfanew      : {_hex(dos.e_lfanew)}")
    lines.append(f"  Machine       : {coff.machine_name} ({coff.machine_hex})")
    lines.append(f"  Sections      : {coff.number_of_sections}")
    lines.append(f"  Timestamp     : {coff.timestamp_utc} (raw: {coff.timestamp})")
    lines.append(
        f"  Symbol Table  : offset {_hex(coff.pointer_to_symbol_table)} "
        f"({coff.number_of_symbols} symbols)"
    )
    lines.append(f"  Opt. Hdr Size : {coff.size_of_optional_header} bytes")
    coff_flags = ", ".join(coff.characteristics_flags) if coff.characteristics_flags else "NONE"
    lines.append(f"  COFF Chars    : {coff.characteristics_hex} [{coff_flags}]")
    lines.append("")

    # 3. Optional Header
    lines.append("[OPTIONAL HEADER]")
    if opt is None:
        lines.append("  Not present (SizeOfOptionalHeader = 0)")
    else:
        base_width = 16 if opt.format == "PE32+" else 8
        lines.append(f"  Format        : {opt.format} ({opt.magic_hex})")
        lines.append(f"  Entry Point   : {_hex(opt.entry_point_rva)}")
        lines.append(f"  Image Base    : {_hex(opt.image_base, base_width)}")
        lines.append(f"  Section Align : {_hex(opt.section_alignment)}")
        lines.append(f"  File Align    : {_hex(opt.file_alignment)}")
        lines.append(f"  Size of Image : {_hex(opt.size_of_image)} ({opt.size_of_image:,} bytes)")
        lines.append(f"  Size of Hdrs  : {_hex(opt.size_of_headers)} ({opt.size_of_headers:,} bytes)")
        lines.append(f"  Subsystem     : {opt.subsystem_name} ({opt.subsystem})")
        dll_flags = (
            ", ".join(opt.dll_characteristics_flags)
            if opt.dll_characteristics_flags
            else "NONE"
        )
        lines.append(f"  DLL Chars     : {opt.dll_characteristics_hex} [{dll_flags}]")

        mitigations = opt.security_mitigations
        mitigation_summary = ", ".join(
            f"{label}={'YES' if enabled else 'NO'}"
            for label, enabled in (
                ("ASLR", mitigations.get("aslr", False)),
                ("HIGH_ENTROPY_VA", mitigations.get("high_entropy_va", False)),
                ("DEP/NX", mitigations.get("dep_nx", False)),
                ("CFG", mitigations.get("cfg", False)),
            )
        )
        lines.append(f"  Mitigations   : {mitigation_summary}")

        populated_dirs = [
            d for d in opt.data_directories if d.virtual_address != 0 or d.size != 0
        ]
        if populated_dirs:
            lines.append("  Data Directories (populated):")
            for d in populated_dirs:
                lines.append(
                    f"    [{d.index:02d}] {d.name:<18} RVA={_hex(d.virtual_address)}  "
                    f"Size={d.size:,} bytes"
                )
        else:
            lines.append("  Data Directories: none populated")
    lines.append("")

    # 4. Section Table
    lines.append(f"[SECTIONS ({len(result.sections)})]")
    if not result.sections:
        lines.append("  No sections found.")
    else:
        header = (
            f"  {'Name':<10} {'VAddr':<10} {'VSize':<10} {'RawOff':<10} "
            f"{'RawSize':<10} {'Entropy':<8} {'Alerts'}"
        )
        lines.append(header)
        lines.append("  " + subsep[:-2])
        for sec in result.sections:
            alerts: list[str] = []
            if sec.is_rwx:
                alerts.append("RWX")
            if sec.high_entropy:
                alerts.append("HIGH_ENTROPY")
            alert_text = ",".join(alerts) if alerts else "-"
            lines.append(
                f"  {sec.name:<10} {_hex(sec.virtual_address):<10} "
                f"{_hex(sec.virtual_size):<10} {_hex(sec.raw_offset):<10} "
                f"{_hex(sec.raw_size):<10} {sec.entropy:<8.4f} {alert_text}"
            )
            flags_str = (
                ", ".join(sec.characteristics_flags)
                if sec.characteristics_flags
                else "NONE"
            )
            lines.append(f"    Flags ({sec.characteristics_hex}): {flags_str}")
    lines.append("")

    # 5. Imports
    total_imports = sum(len(dll.functions) for dll in result.imports)
    lines.append(f"[IMPORTS ({len(result.imports)} DLLs, {total_imports} functions)]")
    if not result.imports:
        lines.append("  No imports found.")
    else:
        for dll in result.imports:
            lines.append(f"  {dll.dll_name} ({len(dll.functions)}):")
            for func in dll.functions:
                if func.by_ordinal:
                    resolved_str = (
                        f" ({func.resolved_name})" if func.resolved_name else ""
                    )
                    lines.append(f"    - Ordinal #{func.ordinal}{resolved_str}")
                else:
                    hint_str = f" (hint {func.hint})" if func.hint is not None else ""
                    lines.append(f"    - {func.name}{hint_str}")
    lines.append("")

    # 6. Exports
    lines.append("[EXPORTS]")
    if result.exports is None:
        lines.append("  No export directory present.")
    else:
        exp = result.exports
        lines.append(
            f"  DLL Name: {exp.dll_name or '(unnamed)'} | "
            f"Ordinal Base: {exp.ordinal_base} | "
            f"Symbols: {len(exp.symbols)}"
        )
        for sym in exp.symbols:
            sym_label = sym.name if sym.name is not None else "<ordinal-only>"
            fwd_text = f" -> {sym.forwarder}" if sym.forwarder else ""
            lines.append(
                f"    - [{sym.ordinal:>4}] {_hex(sym.rva)}  {sym_label}{fwd_text}"
            )
    lines.append("")

    # 7. Warnings
    lines.append(f"[WARNINGS ({len(result.warnings)})]")
    if not result.warnings:
        lines.append("  None.")
    else:
        for warning in result.warnings:
            lines.append(f"  ! {warning}")

    lines.append(sep)
    return "\n".join(lines)
