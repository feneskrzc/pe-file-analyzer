"""Synthetic PE32 and PE32+ binary builder for offline unit testing.

Constructs spec-compliant, non-functional PE test fixtures purely in memory
for deterministic static analysis tests. Never contains real executables or
malicious code.
"""

from __future__ import annotations

from dataclasses import dataclass
import random
import struct

from pe_file_analyzer.constants import (
    OPTIONAL_MAGIC_PE32,
    OPTIONAL_MAGIC_PE32_PLUS,
    SECTION_MEM_EXECUTE,
    SECTION_MEM_READ,
    SECTION_MEM_WRITE,
)

SECTION_ALIGNMENT = 0x1000
FILE_ALIGNMENT = 0x200
DEFAULT_TIMESTAMP = 1735689600  # 2025-01-01T00:00:00Z


@dataclass(slots=True)
class SyntheticSection:
    """Section specification for building a synthetic PE binary."""

    name: str
    data: bytes
    characteristics: int
    virtual_size: int | None = None


def _align(value: int, alignment: int) -> int:
    if value == 0:
        return 0
    return ((value + alignment - 1) // alignment) * alignment


def _pad_to(buf: bytearray, alignment: int) -> None:
    rem = len(buf) % alignment
    if rem:
        buf.extend(b"\x00" * (alignment - rem))


ExportSpec = tuple[str, int, list[tuple[str | list[str] | tuple[str, ...] | None, int | str]]]


def _build_rdata(
    rdata_rva: int,
    *,
    pe32_plus: bool,
    imports: list[tuple[str, list[str | int]]] | None,
    exports: ExportSpec | None,
    use_first_thunk_only: bool = False,
) -> tuple[bytes, tuple[int, int], tuple[int, int]]:
    """Build a synthetic .rdata section containing Export and Import tables."""
    buf = bytearray()

    def alloc(payload: bytes, align_to: int = 1) -> int:
        if align_to > 1:
            _pad_to(buf, align_to)
        rva = rdata_rva + len(buf)
        buf.extend(payload)
        return rva

    export_dir = (0, 0)
    if exports is not None:
        exp_dll_name, ordinal_base, sym_specs = exports
        _pad_to(buf, 4)
        exp_offset = len(buf)
        exp_rva = rdata_rva + exp_offset
        buf.extend(b"\x00" * 40)

        dll_name_rva = alloc(exp_dll_name.encode("ascii") + b"\x00")

        resolved_func_rvas: list[int] = []
        for _, target in sym_specs:
            if isinstance(target, str):
                # Forwarded export: RVA points to forwarder string inside export dir.
                fwd_rva = alloc(target.encode("ascii") + b"\x00")
                resolved_func_rvas.append(fwd_rva)
            else:
                resolved_func_rvas.append(target)

        func_rvas = struct.pack(f"<{len(resolved_func_rvas)}I", *resolved_func_rvas)
        aof_rva = alloc(func_rvas, align_to=4) if resolved_func_rvas else 0

        named_pairs: list[tuple[int, int]] = []
        for idx, (sym_names, _) in enumerate(sym_specs):
            if sym_names is None:
                continue
            names_list = [sym_names] if isinstance(sym_names, str) else list(sym_names)
            for sym_name in names_list:
                name_rva = alloc(sym_name.encode("ascii") + b"\x00")
                named_pairs.append((idx, name_rva))

        if named_pairs:
            aon_rva = alloc(
                struct.pack(
                    f"<{len(named_pairs)}I", *(name_rva for _, name_rva in named_pairs)
                ),
                align_to=4,
            )
            aono_rva = alloc(
                struct.pack(
                    f"<{len(named_pairs)}H", *(idx for idx, _ in named_pairs)
                ),
                align_to=2,
            )
        else:
            aon_rva = 0
            aono_rva = 0

        struct.pack_into(
            "<IIHHIIIIIII",
            buf,
            exp_offset,
            0,  # Characteristics
            DEFAULT_TIMESTAMP,  # TimeDateStamp
            1,  # MajorVersion
            0,  # MinorVersion
            dll_name_rva,
            ordinal_base,
            len(sym_specs),
            len(named_pairs),
            aof_rva,
            aon_rva,
            aono_rva,
        )
        export_dir = (exp_rva, len(buf) - exp_offset)

    import_dir = (0, 0)
    if imports:
        _pad_to(buf, 8)
        imp_offset = len(buf)
        imp_rva = rdata_rva + imp_offset
        # Reserve descriptor array + all-zero terminator descriptor
        buf.extend(b"\x00" * ((len(imports) + 1) * 20))

        thunk_fmt = "<Q" if pe32_plus else "<I"
        thunk_align = 8 if pe32_plus else 4
        ordinal_flag = 0x8000000000000000 if pe32_plus else 0x80000000

        for desc_idx, (dll_name, functions) in enumerate(imports):
            dll_name_rva = alloc(dll_name.encode("ascii") + b"\x00")
            thunk_values: list[int] = []
            for hint_idx, fn in enumerate(functions):
                if isinstance(fn, int):
                    thunk_values.append(ordinal_flag | (fn & 0xFFFF))
                else:
                    ibn_bytes = struct.pack("<H", hint_idx) + fn.encode("ascii") + b"\x00"
                    ibn_rva = alloc(ibn_bytes, align_to=2)
                    thunk_values.append(ibn_rva)
            thunk_values.append(0)  # Null terminator

            thunk_blob = b"".join(struct.pack(thunk_fmt, v) for v in thunk_values)
            if use_first_thunk_only:
                ilt_rva = 0
                iat_rva = alloc(thunk_blob, align_to=thunk_align)
            else:
                ilt_rva = alloc(thunk_blob, align_to=thunk_align)
                iat_rva = alloc(thunk_blob, align_to=thunk_align)

            struct.pack_into(
                "<IIIII",
                buf,
                imp_offset + desc_idx * 20,
                ilt_rva,
                0,
                0,
                dll_name_rva,
                iat_rva,
            )

        import_dir = (imp_rva, len(buf) - imp_offset)

    if not buf:
        buf.extend(b"\x00" * 16)

    return bytes(buf), export_dir, import_dir


def build_synthetic_pe(
    *,
    pe32_plus: bool = True,
    machine: int | None = None,
    timestamp: int = DEFAULT_TIMESTAMP,
    coff_characteristics: int | None = None,
    subsystem: int = 3,  # WINDOWS_CUI
    dll_characteristics: int = 0x4160,  # HIGH_ENTROPY_VA | DYNAMIC_BASE | NX_COMPAT | GUARD_CF
    imports: list[tuple[str, list[str | int]]] | None = None,
    exports: ExportSpec | None = None,
    use_first_thunk_only: bool = False,
    include_high_entropy_section: bool = False,
    include_rwx_section: bool = False,
    extra_sections: list[SyntheticSection] | None = None,
) -> bytes:
    """Build a complete, spec-compliant synthetic PE32 or PE32+ byte buffer."""
    if machine is None:
        machine = 0x8664 if pe32_plus else 0x014C

    if coff_characteristics is None:
        coff_characteristics = 0x0022 if pe32_plus else 0x0102
        if exports is not None:
            coff_characteristics |= 0x2000  # DLL

    text_data = b"SYNTHETIC_TEXT_SECTION_PLACEHOLDER_" * 4
    data_bytes = b"Synthetic PE static analysis test fixture\x00" + (b"\x00" * 32)

    # .text at RVA 0x1000, .rdata at RVA 0x2000
    rdata_rva = 0x2000
    rdata_bytes, export_dir, import_dir = _build_rdata(
        rdata_rva,
        pe32_plus=pe32_plus,
        imports=imports,
        exports=exports,
        use_first_thunk_only=use_first_thunk_only,
    )

    section_specs: list[SyntheticSection] = [
        SyntheticSection(
            name=".text",
            data=text_data,
            characteristics=0x00000020 | SECTION_MEM_EXECUTE | SECTION_MEM_READ,
        ),
        SyntheticSection(
            name=".rdata",
            data=rdata_bytes,
            characteristics=0x00000040 | SECTION_MEM_READ,
        ),
        SyntheticSection(
            name=".data",
            data=data_bytes,
            characteristics=0x00000040 | SECTION_MEM_READ | SECTION_MEM_WRITE,
        ),
    ]

    if include_high_entropy_section:
        rng = random.Random(20260401)
        high_entropy_payload = rng.randbytes(2048)
        section_specs.append(
            SyntheticSection(
                name=".packed",
                data=high_entropy_payload,
                characteristics=0x00000040 | SECTION_MEM_READ,
            )
        )

    if include_rwx_section:
        section_specs.append(
            SyntheticSection(
                name=".rwx",
                data=b"RWX_TEST_SECTION" * 8,
                characteristics=(
                    0x00000020
                    | SECTION_MEM_READ
                    | SECTION_MEM_WRITE
                    | SECTION_MEM_EXECUTE
                ),
            )
        )

    if extra_sections:
        section_specs.extend(extra_sections)

    e_lfanew = 0x80
    num_data_dirs = 16
    opt_header_size = (112 if pe32_plus else 96) + num_data_dirs * 8
    raw_headers_end = e_lfanew + 4 + 20 + opt_header_size + len(section_specs) * 40
    size_of_headers = _align(raw_headers_end, FILE_ALIGNMENT)

    # Assign section virtual addresses and raw file offsets
    laid_out_sections: list[tuple[SyntheticSection, int, int, int, bytes]] = []
    next_va = SECTION_ALIGNMENT
    next_raw = size_of_headers

    for sec in section_specs:
        vsize = sec.virtual_size if sec.virtual_size is not None else len(sec.data)
        raw_size = _align(len(sec.data), FILE_ALIGNMENT)
        padded_raw = sec.data.ljust(raw_size, b"\x00")
        laid_out_sections.append((sec, next_va, vsize, next_raw, padded_raw))
        next_va += _align(max(vsize, raw_size, 1), SECTION_ALIGNMENT)
        next_raw += raw_size

    size_of_image = next_va

    # 1. DOS Header (64 bytes) + stub padding up to e_lfanew
    dos_header = bytearray(e_lfanew)
    dos_header[0:2] = b"MZ"
    struct.pack_into("<I", dos_header, 0x3C, e_lfanew)

    # 2. PE Signature + COFF File Header
    pe_sig = b"PE\x00\x00"
    coff_header = struct.pack(
        "<HHIIIHH",
        machine,
        len(laid_out_sections),
        timestamp,
        0,  # PointerToSymbolTable
        0,  # NumberOfSymbols
        opt_header_size,
        coff_characteristics,
    )

    # 3. Optional Header (PE32 or PE32+)
    data_dirs = [(0, 0)] * num_data_dirs
    data_dirs[0] = export_dir
    data_dirs[1] = import_dir
    data_dirs_bytes = b"".join(struct.pack("<II", va, sz) for va, sz in data_dirs)

    entry_point_rva = 0x1000
    if pe32_plus:
        opt_std = struct.pack(
            "<HBBIIIII",
            OPTIONAL_MAGIC_PE32_PLUS,
            14,  # MajorLinkerVersion
            0,   # MinorLinkerVersion
            _align(len(text_data), FILE_ALIGNMENT),
            _align(len(rdata_bytes) + len(data_bytes), FILE_ALIGNMENT),
            0,
            entry_point_rva,
            0x1000,  # BaseOfCode
        )
        opt_win = struct.pack(
            "<QIIHHHHHHIIIIHHQQQQII",
            0x0000000140000000,  # ImageBase
            SECTION_ALIGNMENT,
            FILE_ALIGNMENT,
            10, 0,  # OS version
            1, 0,   # Image version
            10, 0,  # Subsystem version
            0,      # Win32VersionValue
            size_of_image,
            size_of_headers,
            0,      # CheckSum
            subsystem,
            dll_characteristics,
            0x100000, 0x1000,  # Stack reserve/commit
            0x100000, 0x1000,  # Heap reserve/commit
            0,                 # LoaderFlags
            num_data_dirs,
        )
    else:
        opt_std = struct.pack(
            "<HBBIIIIII",
            OPTIONAL_MAGIC_PE32,
            14,
            0,
            _align(len(text_data), FILE_ALIGNMENT),
            _align(len(rdata_bytes) + len(data_bytes), FILE_ALIGNMENT),
            0,
            entry_point_rva,
            0x1000,  # BaseOfCode
            0x2000,  # BaseOfData
        )
        opt_win = struct.pack(
            "<IIIHHHHHHIIIIHHIIIIII",
            0x00400000,  # ImageBase
            SECTION_ALIGNMENT,
            FILE_ALIGNMENT,
            6, 0,
            1, 0,
            6, 0,
            0,
            size_of_image,
            size_of_headers,
            0,
            subsystem,
            dll_characteristics,
            0x100000, 0x1000,
            0x100000, 0x1000,
            0,
            num_data_dirs,
        )

    optional_header = opt_std + opt_win + data_dirs_bytes
    assert len(optional_header) == opt_header_size

    # 4. Section Table
    sec_headers = bytearray()
    for sec, va, vsize, raw_off, padded_raw in laid_out_sections:
        name_bytes = sec.name.encode("ascii")[:8].ljust(8, b"\x00")
        sec_headers.extend(
            struct.pack(
                "<8sIIIIIIHHI",
                name_bytes,
                vsize,
                va,
                len(padded_raw),
                raw_off,
                0,
                0,
                0,
                0,
                sec.characteristics,
            )
        )

    headers = bytearray(dos_header + pe_sig + coff_header + optional_header + sec_headers)
    assert len(headers) <= size_of_headers
    headers.extend(b"\x00" * (size_of_headers - len(headers)))

    image = bytearray(headers)
    for _, _, _, _, padded_raw in laid_out_sections:
        image.extend(padded_raw)

    return bytes(image)
