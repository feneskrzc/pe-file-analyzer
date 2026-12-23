"""Core static binary parser for Windows PE32 and PE32+ files."""

from __future__ import annotations

from collections import Counter
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import hashlib
import math
from pathlib import Path
import struct
from typing import Any

from .constants import (
    COFF_CHARACTERISTICS,
    DATA_DIRECTORY_NAMES,
    DLL_CHARACTERISTICS,
    DOS_MAGIC,
    IMPHASH_STRIP_EXTENSIONS,
    MACHINE_TYPES,
    OPTIONAL_MAGIC_NAMES,
    OPTIONAL_MAGIC_PE32,
    OPTIONAL_MAGIC_PE32_PLUS,
    PE_SIGNATURE,
    SECTION_CHARACTERISTICS,
    SECTION_RWX_MASK,
    SUBSYSTEMS,
    decode_flags,
)
from .ordlookup import lookup_ordinal

DOS_HEADER_SIZE = 64
PE_SIGNATURE_SIZE = 4
COFF_HEADER_SIZE = 20
SECTION_HEADER_SIZE = 40
IMPORT_DESCRIPTOR_SIZE = 20
EXPORT_DIRECTORY_SIZE = 40

PE32_OPTIONAL_FIXED_SIZE = 96
PE32_PLUS_OPTIONAL_FIXED_SIZE = 112

DEFAULT_ENTROPY_THRESHOLD = 7.0
MAX_DATA_DIRECTORIES = 16
MAX_IMPORT_DESCRIPTORS = 4096
MAX_THUNKS_PER_DLL = 65536
MAX_EXPORT_ENTRIES = 65536
MAX_CSTRING_LENGTH = 512


class PEFormatError(ValueError):
    """Raised when input data is not a valid or structurally intact PE file."""


@dataclass(slots=True)
class FileMetadata:
    """File-level cryptographic hashes, size, and overall Shannon entropy."""

    file_name: str
    file_size: int
    md5: str
    sha1: str
    sha256: str
    entropy: float


@dataclass(slots=True)
class DosHeaderInfo:
    """Parsed MS-DOS header summary."""

    magic: str
    e_lfanew: int


@dataclass(slots=True)
class CoffHeaderInfo:
    """Parsed COFF File Header fields."""

    machine: int
    machine_hex: str
    machine_name: str
    number_of_sections: int
    timestamp: int
    timestamp_utc: str
    pointer_to_symbol_table: int
    number_of_symbols: int
    size_of_optional_header: int
    characteristics: int
    characteristics_hex: str
    characteristics_flags: list[str]


@dataclass(slots=True)
class DataDirectoryInfo:
    """Single PE Optional Header Data Directory entry."""

    index: int
    name: str
    virtual_address: int
    size: int


@dataclass(slots=True)
class OptionalHeaderInfo:
    """Parsed PE32 or PE32+ Optional Header."""

    magic: int
    magic_hex: str
    format: str
    entry_point_rva: int
    image_base: int
    section_alignment: int
    file_alignment: int
    size_of_image: int
    size_of_headers: int
    subsystem: int
    subsystem_name: str
    dll_characteristics: int
    dll_characteristics_hex: str
    dll_characteristics_flags: list[str]
    security_mitigations: dict[str, bool]
    number_of_rva_and_sizes: int
    data_directories: list[DataDirectoryInfo]


@dataclass(slots=True)
class SectionInfo:
    """Parsed PE Section Table entry with entropy and permission flags."""

    name: str
    virtual_address: int
    virtual_size: int
    raw_offset: int
    raw_size: int
    entropy: float
    high_entropy: bool
    characteristics: int
    characteristics_hex: str
    characteristics_flags: list[str]
    is_rwx: bool


@dataclass(slots=True)
class ImportedFunction:
    """Single imported function (by name or ordinal)."""

    name: str | None
    ordinal: int | None
    hint: int | None
    by_ordinal: bool
    resolved_name: str | None = None


@dataclass(slots=True)
class ImportedDll:
    """DLL entry from the Import Directory Table."""

    dll_name: str
    functions: list[ImportedFunction]


@dataclass(slots=True)
class ExportedSymbol:
    """Single exported symbol from the Export Directory Table."""

    name: str | None
    ordinal: int
    rva: int
    forwarder: str | None = None


@dataclass(slots=True)
class ExportDirectoryInfo:
    """Parsed Export Directory Table."""

    dll_name: str
    ordinal_base: int
    number_of_functions: int
    number_of_names: int
    symbols: list[ExportedSymbol]


@dataclass(slots=True)
class PEAnalysisResult:
    """Complete static analysis report for a PE binary."""

    metadata: FileMetadata
    dos_header: DosHeaderInfo
    coff_header: CoffHeaderInfo
    optional_header: OptionalHeaderInfo | None
    sections: list[SectionInfo]
    imports: list[ImportedDll]
    imphash: str | None
    exports: ExportDirectoryInfo | None
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Convert the analysis result into a JSON-serializable dictionary."""
        return asdict(self)


def calculate_shannon_entropy(data: bytes) -> float:
    """Compute Shannon entropy in bits per byte (range 0.0 to 8.0)."""
    length = len(data)
    if length == 0:
        return 0.0

    counts = Counter(data)
    entropy = 0.0
    for count in counts.values():
        probability = count / length
        entropy -= probability * math.log2(probability)

    # Guard against -0.0 from floating-point rounding on uniform buffers.
    return round(max(0.0, entropy), 4)


def compute_imphash(imports: list[ImportedDll]) -> str | None:
    """Compute the standard Mandiant/pefile imphash (MD5 of 'dll_stem.func' entries)."""
    entries: list[str] = []
    for imported_dll in imports:
        dll_lower = imported_dll.dll_name.strip().lower()
        if not dll_lower:
            continue

        parts = dll_lower.rsplit(".", 1)
        if len(parts) == 2 and parts[1] in IMPHASH_STRIP_EXTENSIONS:
            dll_stem = parts[0]
        else:
            dll_stem = dll_lower

        for func in imported_dll.functions:
            if func.by_ordinal and func.ordinal is not None:
                resolved = lookup_ordinal(dll_lower, func.ordinal, fallback=True)
                func_label = (resolved or f"ord{func.ordinal}").lower()
            elif func.name:
                func_label = func.name.lower()
            else:
                continue
            entries.append(f"{dll_stem}.{func_label}")

    if not entries:
        return None

    joined = ",".join(entries).encode("ascii", errors="replace")
    return hashlib.md5(joined).hexdigest()


def _format_utc_timestamp(timestamp: int) -> str:
    """Format a 32-bit Unix timestamp into UTC ISO-8601 format."""
    return datetime.fromtimestamp(timestamp, tz=timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )


def _read_cstring(data: bytes, offset: int, max_length: int = MAX_CSTRING_LENGTH) -> str | None:
    """Safely read a null-terminated string starting at a file offset."""
    if offset < 0 or offset >= len(data):
        return None

    end_limit = min(len(data), offset + max_length)
    null_pos = data.find(b"\x00", offset, end_limit)
    if null_pos == -1:
        raw = data[offset:end_limit]
    else:
        raw = data[offset:null_pos]

    return raw.decode("utf-8", errors="replace")


def rva_to_file_offset(
    rva: int,
    sections: list[SectionInfo],
    file_size: int,
    size_of_headers: int = 0,
) -> int | None:
    """Translate a Relative Virtual Address (RVA) into a file offset."""
    if rva < 0:
        return None

    for section in sections:
        mapped_span = max(section.virtual_size, section.raw_size)
        if mapped_span == 0:
            continue
        if section.virtual_address <= rva < section.virtual_address + mapped_span:
            delta = rva - section.virtual_address
            if delta >= section.raw_size:
                return None
            file_offset = section.raw_offset + delta
            if 0 <= file_offset < file_size:
                return file_offset
            return None

    if size_of_headers > 0 and rva < size_of_headers and rva < file_size:
        return rva

    return None


def _parse_dos_header(data: bytes) -> DosHeaderInfo:
    if len(data) < DOS_HEADER_SIZE:
        raise PEFormatError(
            f"File is too small ({len(data)} bytes) to contain a 64-byte DOS header."
        )

    if data[:2] != DOS_MAGIC:
        raise PEFormatError(
            f"Invalid DOS header magic {data[:2]!r}; expected {DOS_MAGIC!r}."
        )

    (e_lfanew,) = struct.unpack_from("<i", data, 0x3C)
    if e_lfanew < 0:
        raise PEFormatError(f"Invalid negative e_lfanew offset: {e_lfanew}.")

    min_pe_end = e_lfanew + PE_SIGNATURE_SIZE + COFF_HEADER_SIZE
    if min_pe_end > len(data):
        raise PEFormatError(
            f"e_lfanew offset (0x{e_lfanew:X}) points beyond end of file ({len(data)} bytes)."
        )

    return DosHeaderInfo(magic="MZ", e_lfanew=e_lfanew)


def _parse_coff_header(data: bytes, e_lfanew: int) -> CoffHeaderInfo:
    sig = data[e_lfanew : e_lfanew + PE_SIGNATURE_SIZE]
    if sig != PE_SIGNATURE:
        raise PEFormatError(
            f"Invalid PE signature {sig!r} at offset 0x{e_lfanew:X}; expected {PE_SIGNATURE!r}."
        )

    coff_offset = e_lfanew + PE_SIGNATURE_SIZE
    (
        machine,
        num_sections,
        timestamp,
        ptr_sym_table,
        num_symbols,
        size_opt_header,
        characteristics,
    ) = struct.unpack_from("<HHIIIHH", data, coff_offset)

    return CoffHeaderInfo(
        machine=machine,
        machine_hex=f"0x{machine:04X}",
        machine_name=MACHINE_TYPES.get(machine, "UNKNOWN"),
        number_of_sections=num_sections,
        timestamp=timestamp,
        timestamp_utc=_format_utc_timestamp(timestamp),
        pointer_to_symbol_table=ptr_sym_table,
        number_of_symbols=num_symbols,
        size_of_optional_header=size_opt_header,
        characteristics=characteristics,
        characteristics_hex=f"0x{characteristics:04X}",
        characteristics_flags=decode_flags(characteristics, COFF_CHARACTERISTICS),
    )


def _parse_optional_header(
    data: bytes,
    offset: int,
    declared_size: int,
    warnings: list[str],
) -> OptionalHeaderInfo | None:
    if declared_size == 0:
        warnings.append("Optional Header size is 0; no Optional Header present.")
        return None

    if offset + declared_size > len(data):
        raise PEFormatError(
            f"Optional Header (size {declared_size} at 0x{offset:X}) is truncated "
            f"beyond file size ({len(data)} bytes)."
        )

    if declared_size < 2:
        raise PEFormatError("Optional Header is too small to contain magic identifier.")

    (magic,) = struct.unpack_from("<H", data, offset)
    if magic == OPTIONAL_MAGIC_PE32:
        is_pe32_plus = False
        min_fixed_size = PE32_OPTIONAL_FIXED_SIZE
    elif magic == OPTIONAL_MAGIC_PE32_PLUS:
        is_pe32_plus = True
        min_fixed_size = PE32_PLUS_OPTIONAL_FIXED_SIZE
    else:
        label = OPTIONAL_MAGIC_NAMES.get(magic, "UNKNOWN")
        raise PEFormatError(
            f"Unsupported Optional Header magic 0x{magic:04X} ({label}); "
            "expected PE32 (0x010B) or PE32+ (0x020B)."
        )

    if declared_size < min_fixed_size:
        raise PEFormatError(
            f"{OPTIONAL_MAGIC_NAMES[magic]} Optional Header size ({declared_size} bytes) "
            f"is smaller than required minimum ({min_fixed_size} bytes)."
        )

    # Standard fields: Magic(H), LinkerVer(BB), SizeOfCode(I), SizeOfInitData(I),
    # SizeOfUninitData(I), AddressOfEntryPoint(I), BaseOfCode(I)
    (
        _magic,
        _major_linker,
        _minor_linker,
        _size_of_code,
        _size_of_init_data,
        _size_of_uninit_data,
        entry_point_rva,
        _base_of_code,
    ) = struct.unpack_from("<HBBIIIII", data, offset)

    if is_pe32_plus:
        win_offset = offset + 24
        (
            image_base,
            section_alignment,
            file_alignment,
            _os_maj,
            _os_min,
            _img_maj,
            _img_min,
            _sub_maj,
            _sub_min,
            _win32_ver,
            size_of_image,
            size_of_headers,
            _checksum,
            subsystem,
            dll_characteristics,
            _stack_res,
            _stack_com,
            _heap_res,
            _heap_com,
            _loader_flags,
            num_rva_and_sizes,
        ) = struct.unpack_from("<QIIHHHHHHIIIIHHQQQQII", data, win_offset)
        dir_offset = offset + PE32_PLUS_OPTIONAL_FIXED_SIZE
    else:
        # PE32 has an extra 4-byte BaseOfData field at offset + 24.
        win_offset = offset + 28
        (
            image_base,
            section_alignment,
            file_alignment,
            _os_maj,
            _os_min,
            _img_maj,
            _img_min,
            _sub_maj,
            _sub_min,
            _win32_ver,
            size_of_image,
            size_of_headers,
            _checksum,
            subsystem,
            dll_characteristics,
            _stack_res,
            _stack_com,
            _heap_res,
            _heap_com,
            _loader_flags,
            num_rva_and_sizes,
        ) = struct.unpack_from("<IIIHHHHHHIIIIHHIIIIII", data, win_offset)
        dir_offset = offset + PE32_OPTIONAL_FIXED_SIZE

    available_dir_bytes = (offset + declared_size) - dir_offset
    max_readable_dirs = max(0, available_dir_bytes // 8)
    dir_count = min(num_rva_and_sizes, MAX_DATA_DIRECTORIES, max_readable_dirs)

    if num_rva_and_sizes > MAX_DATA_DIRECTORIES:
        warnings.append(
            f"NumberOfRvaAndSizes ({num_rva_and_sizes}) exceeds standard 16; "
            f"clamped to {dir_count}."
        )

    data_directories: list[DataDirectoryInfo] = []
    for idx in range(dir_count):
        va, size = struct.unpack_from("<II", data, dir_offset + idx * 8)
        dir_name = (
            DATA_DIRECTORY_NAMES[idx]
            if idx < len(DATA_DIRECTORY_NAMES)
            else f"DIRECTORY_{idx}"
        )
        data_directories.append(
            DataDirectoryInfo(
                index=idx,
                name=dir_name,
                virtual_address=va,
                size=size,
            )
        )

    dll_flags = decode_flags(dll_characteristics, DLL_CHARACTERISTICS)
    flag_set = set(dll_flags)
    security_mitigations = {
        "aslr": "DYNAMIC_BASE" in flag_set,
        "high_entropy_va": "HIGH_ENTROPY_VA" in flag_set,
        "dep_nx": "NX_COMPAT" in flag_set,
        "cfg": "GUARD_CF" in flag_set,
        "force_integrity": "FORCE_INTEGRITY" in flag_set,
        "no_seh": "NO_SEH" in flag_set,
    }

    return OptionalHeaderInfo(
        magic=magic,
        magic_hex=f"0x{magic:04X}",
        format=OPTIONAL_MAGIC_NAMES[magic],
        entry_point_rva=entry_point_rva,
        image_base=image_base,
        section_alignment=section_alignment,
        file_alignment=file_alignment,
        size_of_image=size_of_image,
        size_of_headers=size_of_headers,
        subsystem=subsystem,
        subsystem_name=SUBSYSTEMS.get(subsystem, "UNKNOWN"),
        dll_characteristics=dll_characteristics,
        dll_characteristics_hex=f"0x{dll_characteristics:04X}",
        dll_characteristics_flags=dll_flags,
        security_mitigations=security_mitigations,
        number_of_rva_and_sizes=num_rva_and_sizes,
        data_directories=data_directories,
    )


def _parse_sections(
    data: bytes,
    section_table_offset: int,
    num_sections: int,
    entropy_threshold: float,
    warnings: list[str],
) -> list[SectionInfo]:
    table_end = section_table_offset + num_sections * SECTION_HEADER_SIZE
    if table_end > len(data):
        raise PEFormatError(
            f"Section table ({num_sections} entries at 0x{section_table_offset:X}) "
            f"extends beyond file size ({len(data)} bytes)."
        )

    sections: list[SectionInfo] = []
    for idx in range(num_sections):
        entry_offset = section_table_offset + idx * SECTION_HEADER_SIZE
        (
            raw_name,
            virtual_size,
            virtual_address,
            raw_size,
            raw_offset,
            _ptr_relocs,
            _ptr_linenums,
            _num_relocs,
            _num_linenums,
            characteristics,
        ) = struct.unpack_from("<8sIIIIIIHHI", data, entry_offset)

        clean_name = raw_name.split(b"\x00", 1)[0].decode("utf-8", errors="replace")

        if raw_size == 0:
            section_bytes = b""
        elif raw_offset >= len(data):
            section_bytes = b""
            warnings.append(
                f"Section '{clean_name}' raw offset (0x{raw_offset:X}) is beyond end of file."
            )
        else:
            raw_end = raw_offset + raw_size
            if raw_end > len(data):
                warnings.append(
                    f"Section '{clean_name}' raw data is truncated "
                    f"(declared {raw_size} bytes at 0x{raw_offset:X}, file size {len(data)})."
                )
            section_bytes = data[raw_offset : min(raw_end, len(data))]

        entropy = calculate_shannon_entropy(section_bytes)
        high_entropy = entropy >= entropy_threshold
        is_rwx = (characteristics & SECTION_RWX_MASK) == SECTION_RWX_MASK
        flags = decode_flags(characteristics, SECTION_CHARACTERISTICS)

        if is_rwx:
            warnings.append(
                f"Section '{clean_name}' has RWX permissions "
                "(MEM_READ | MEM_WRITE | MEM_EXECUTE)."
            )
        if high_entropy:
            warnings.append(
                f"Section '{clean_name}' has high entropy ({entropy:.4f} >= "
                f"{entropy_threshold:.2f}); possible packing or encryption."
            )

        sections.append(
            SectionInfo(
                name=clean_name,
                virtual_address=virtual_address,
                virtual_size=virtual_size,
                raw_offset=raw_offset,
                raw_size=raw_size,
                entropy=entropy,
                high_entropy=high_entropy,
                characteristics=characteristics,
                characteristics_hex=f"0x{characteristics:08X}",
                characteristics_flags=flags,
                is_rwx=is_rwx,
            )
        )

    return sections


def _parse_imports(
    data: bytes,
    optional_header: OptionalHeaderInfo | None,
    sections: list[SectionInfo],
    warnings: list[str],
) -> list[ImportedDll]:
    if optional_header is None or len(optional_header.data_directories) <= 1:
        return []

    import_dir = optional_header.data_directories[1]
    if import_dir.virtual_address == 0 or import_dir.size == 0:
        return []

    table_offset = rva_to_file_offset(
        import_dir.virtual_address,
        sections,
        len(data),
        optional_header.size_of_headers,
    )
    if table_offset is None:
        warnings.append(
            f"Import Directory RVA 0x{import_dir.virtual_address:X} could not be mapped to a file offset."
        )
        return []

    is_pe32_plus = optional_header.magic == OPTIONAL_MAGIC_PE32_PLUS
    thunk_fmt = "<Q" if is_pe32_plus else "<I"
    thunk_size = 8 if is_pe32_plus else 4
    ordinal_flag = 0x8000000000000000 if is_pe32_plus else 0x80000000

    imported_dlls: list[ImportedDll] = []
    for desc_idx in range(MAX_IMPORT_DESCRIPTORS):
        desc_offset = table_offset + desc_idx * IMPORT_DESCRIPTOR_SIZE
        if desc_offset + IMPORT_DESCRIPTOR_SIZE > len(data):
            warnings.append("Import Directory truncated before null terminator.")
            break

        orig_first_thunk, _timestamp, _forwarder, name_rva, first_thunk = (
            struct.unpack_from("<IIIII", data, desc_offset)
        )
        if (
            orig_first_thunk == 0
            and _timestamp == 0
            and _forwarder == 0
            and name_rva == 0
            and first_thunk == 0
        ):
            break

        name_offset = rva_to_file_offset(
            name_rva, sections, len(data), optional_header.size_of_headers
        )
        if name_offset is None:
            warnings.append(
                f"Import descriptor #{desc_idx} has unmappable DLL name RVA 0x{name_rva:X}."
            )
            continue

        dll_name = _read_cstring(data, name_offset)
        if not dll_name:
            warnings.append(f"Import descriptor #{desc_idx} has an empty DLL name.")
            continue

        thunk_rva = orig_first_thunk if orig_first_thunk != 0 else first_thunk
        functions: list[ImportedFunction] = []

        if thunk_rva != 0:
            thunk_offset = rva_to_file_offset(
                thunk_rva, sections, len(data), optional_header.size_of_headers
            )
            if thunk_offset is None:
                warnings.append(
                    f"Import thunk table RVA 0x{thunk_rva:X} for '{dll_name}' could not be mapped."
                )
            else:
                for thunk_idx in range(MAX_THUNKS_PER_DLL):
                    entry_pos = thunk_offset + thunk_idx * thunk_size
                    if entry_pos + thunk_size > len(data):
                        warnings.append(
                            f"Import thunk table for '{dll_name}' truncated before null entry."
                        )
                        break

                    (thunk_val,) = struct.unpack_from(thunk_fmt, data, entry_pos)
                    if thunk_val == 0:
                        break

                    if (thunk_val & ordinal_flag) != 0:
                        ordinal = thunk_val & 0xFFFF
                        functions.append(
                            ImportedFunction(
                                name=None,
                                ordinal=ordinal,
                                hint=None,
                                by_ordinal=True,
                                resolved_name=lookup_ordinal(dll_name, ordinal),
                            )
                        )
                    else:
                        ibn_rva = thunk_val & 0x7FFFFFFF
                        ibn_offset = rva_to_file_offset(
                            ibn_rva,
                            sections,
                            len(data),
                            optional_header.size_of_headers,
                        )
                        if ibn_offset is None or ibn_offset + 2 >= len(data):
                            warnings.append(
                                f"Unmappable IMAGE_IMPORT_BY_NAME RVA 0x{ibn_rva:X} in '{dll_name}'."
                            )
                            continue
                        (hint,) = struct.unpack_from("<H", data, ibn_offset)
                        func_name = _read_cstring(data, ibn_offset + 2)
                        functions.append(
                            ImportedFunction(
                                name=func_name or "",
                                ordinal=None,
                                hint=hint,
                                by_ordinal=False,
                            )
                        )

        imported_dlls.append(ImportedDll(dll_name=dll_name, functions=functions))

    return imported_dlls


def _parse_exports(
    data: bytes,
    optional_header: OptionalHeaderInfo | None,
    sections: list[SectionInfo],
    warnings: list[str],
) -> ExportDirectoryInfo | None:
    if optional_header is None or len(optional_header.data_directories) == 0:
        return None

    export_dir = optional_header.data_directories[0]
    if export_dir.virtual_address == 0 or export_dir.size == 0:
        return None

    dir_offset = rva_to_file_offset(
        export_dir.virtual_address,
        sections,
        len(data),
        optional_header.size_of_headers,
    )
    if dir_offset is None or dir_offset + EXPORT_DIRECTORY_SIZE > len(data):
        warnings.append(
            f"Export Directory RVA 0x{export_dir.virtual_address:X} could not be mapped or is truncated."
        )
        return None

    (
        _characteristics,
        _timestamp,
        _major_ver,
        _minor_ver,
        name_rva,
        ordinal_base,
        num_functions,
        num_names,
        addr_of_functions_rva,
        addr_of_names_rva,
        addr_of_name_ordinals_rva,
    ) = struct.unpack_from("<IIHHIIIIIII", data, dir_offset)

    dll_name = ""
    name_offset = rva_to_file_offset(
        name_rva, sections, len(data), optional_header.size_of_headers
    )
    if name_offset is not None:
        dll_name = _read_cstring(data, name_offset) or ""

    if num_functions > MAX_EXPORT_ENTRIES or num_names > MAX_EXPORT_ENTRIES:
        warnings.append(
            f"Export table counts exceed safety limit ({MAX_EXPORT_ENTRIES}); truncating."
        )
    capped_functions = min(num_functions, MAX_EXPORT_ENTRIES)
    capped_names = min(num_names, MAX_EXPORT_ENTRIES)

    # Map function table index -> all exported symbol names (preserving aliases)
    index_to_names: dict[int, list[str]] = {}
    names_offset = rva_to_file_offset(
        addr_of_names_rva, sections, len(data), optional_header.size_of_headers
    )
    ordinals_offset = rva_to_file_offset(
        addr_of_name_ordinals_rva, sections, len(data), optional_header.size_of_headers
    )
    if capped_names > 0 and names_offset is not None and ordinals_offset is not None:
        for i in range(capped_names):
            n_pos = names_offset + i * 4
            o_pos = ordinals_offset + i * 2
            if n_pos + 4 > len(data) or o_pos + 2 > len(data):
                warnings.append("Export name/ordinal tables are truncated.")
                break
            (sym_name_rva,) = struct.unpack_from("<I", data, n_pos)
            (func_idx,) = struct.unpack_from("<H", data, o_pos)
            sym_name_offset = rva_to_file_offset(
                sym_name_rva, sections, len(data), optional_header.size_of_headers
            )
            if sym_name_offset is not None:
                sym_name = _read_cstring(data, sym_name_offset)
                if sym_name is not None:
                    index_to_names.setdefault(func_idx, []).append(sym_name)

    symbols: list[ExportedSymbol] = []
    funcs_offset = rva_to_file_offset(
        addr_of_functions_rva, sections, len(data), optional_header.size_of_headers
    )
    if capped_functions > 0 and funcs_offset is None:
        warnings.append(
            f"Export AddressOfFunctions RVA 0x{addr_of_functions_rva:X} could not be mapped."
        )
    elif funcs_offset is not None:
        export_start = export_dir.virtual_address
        export_end = export_dir.virtual_address + export_dir.size
        for idx in range(capped_functions):
            f_pos = funcs_offset + idx * 4
            if f_pos + 4 > len(data):
                warnings.append("Export function address table is truncated.")
                break
            (func_rva,) = struct.unpack_from("<I", data, f_pos)
            sym_names = index_to_names.get(idx)
            if func_rva == 0:
                continue

            forwarder: str | None = None
            if export_start <= func_rva < export_end:
                fwd_offset = rva_to_file_offset(
                    func_rva, sections, len(data), optional_header.size_of_headers
                )
                if fwd_offset is not None:
                    forwarder = _read_cstring(data, fwd_offset)

            if sym_names:
                for sym_name in sym_names:
                    symbols.append(
                        ExportedSymbol(
                            name=sym_name,
                            ordinal=ordinal_base + idx,
                            rva=func_rva,
                            forwarder=forwarder,
                        )
                    )
            else:
                symbols.append(
                    ExportedSymbol(
                        name=None,
                        ordinal=ordinal_base + idx,
                        rva=func_rva,
                        forwarder=forwarder,
                    )
                )

    return ExportDirectoryInfo(
        dll_name=dll_name,
        ordinal_base=ordinal_base,
        number_of_functions=num_functions,
        number_of_names=num_names,
        symbols=symbols,
    )


def analyze_pe_bytes(
    data: bytes,
    file_name: str = "<memory>",
    entropy_threshold: float = DEFAULT_ENTROPY_THRESHOLD,
) -> PEAnalysisResult:
    """Statically parse and analyze a PE32 or PE32+ binary from raw bytes."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("Input data must be a bytes-like object.")
    raw = bytes(data)

    warnings: list[str] = []

    dos_header = _parse_dos_header(raw)
    coff_header = _parse_coff_header(raw, dos_header.e_lfanew)

    optional_header_offset = dos_header.e_lfanew + PE_SIGNATURE_SIZE + COFF_HEADER_SIZE
    optional_header = _parse_optional_header(
        raw,
        optional_header_offset,
        coff_header.size_of_optional_header,
        warnings,
    )

    section_table_offset = optional_header_offset + coff_header.size_of_optional_header
    sections = _parse_sections(
        raw,
        section_table_offset,
        coff_header.number_of_sections,
        entropy_threshold,
        warnings,
    )

    imports = _parse_imports(raw, optional_header, sections, warnings)
    imphash = compute_imphash(imports)
    exports = _parse_exports(raw, optional_header, sections, warnings)

    metadata = FileMetadata(
        file_name=file_name,
        file_size=len(raw),
        md5=hashlib.md5(raw).hexdigest(),
        sha1=hashlib.sha1(raw).hexdigest(),
        sha256=hashlib.sha256(raw).hexdigest(),
        entropy=calculate_shannon_entropy(raw),
    )

    return PEAnalysisResult(
        metadata=metadata,
        dos_header=dos_header,
        coff_header=coff_header,
        optional_header=optional_header,
        sections=sections,
        imports=imports,
        imphash=imphash,
        exports=exports,
        warnings=warnings,
    )


def analyze_pe_file(
    file_path: str | Path,
    entropy_threshold: float = DEFAULT_ENTROPY_THRESHOLD,
) -> PEAnalysisResult:
    """Read a file from disk (never executing it) and run static PE analysis."""
    path = Path(file_path)
    if not path.exists():
        raise FileNotFoundError(f"Target file not found: {path}")
    if not path.is_file():
        raise IsADirectoryError(f"Target path is not a regular file: {path}")

    data = path.read_bytes()
    return analyze_pe_bytes(
        data,
        file_name=path.name,
        entropy_threshold=entropy_threshold,
    )
