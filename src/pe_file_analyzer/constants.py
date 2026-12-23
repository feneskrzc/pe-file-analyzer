"""PE/COFF binary format constants and flag decoders."""

from __future__ import annotations

DOS_MAGIC = b"MZ"
PE_SIGNATURE = b"PE\x00\x00"

OPTIONAL_MAGIC_PE32 = 0x010B
OPTIONAL_MAGIC_PE32_PLUS = 0x020B
OPTIONAL_MAGIC_ROM = 0x0107

OPTIONAL_MAGIC_NAMES: dict[int, str] = {
    OPTIONAL_MAGIC_PE32: "PE32",
    OPTIONAL_MAGIC_PE32_PLUS: "PE32+",
    OPTIONAL_MAGIC_ROM: "ROM",
}

MACHINE_TYPES: dict[int, str] = {
    0x0000: "UNKNOWN",
    0x014C: "I386",
    0x0162: "R3000",
    0x0166: "R4000",
    0x0168: "R10000",
    0x0169: "WCEMIPSV2",
    0x0184: "ALPHA",
    0x01A2: "SH3",
    0x01A3: "SH3DSP",
    0x01A6: "SH4",
    0x01A8: "SH5",
    0x01C0: "ARM",
    0x01C2: "THUMB",
    0x01C4: "ARMNT",
    0x01D3: "AM33",
    0x01F0: "POWERPC",
    0x01F1: "POWERPCFP",
    0x0200: "IA64",
    0x0266: "MIPS16",
    0x0366: "MIPSFPU",
    0x0466: "MIPSFPU16",
    0x0EBC: "EBC",
    0x5032: "RISCV32",
    0x5064: "RISCV64",
    0x5128: "RISCV128",
    0x6232: "LOONGARCH32",
    0x6264: "LOONGARCH64",
    0x8664: "AMD64",
    0x9041: "M32R",
    0xAA64: "ARM64",
}

COFF_CHARACTERISTICS: tuple[tuple[int, str], ...] = (
    (0x0001, "RELOCS_STRIPPED"),
    (0x0002, "EXECUTABLE_IMAGE"),
    (0x0004, "LINE_NUMS_STRIPPED"),
    (0x0008, "LOCAL_SYMS_STRIPPED"),
    (0x0010, "AGGRESSIVE_WS_TRIM"),
    (0x0020, "LARGE_ADDRESS_AWARE"),
    (0x0080, "BYTES_REVERSED_LO"),
    (0x0100, "32BIT_MACHINE"),
    (0x0200, "DEBUG_STRIPPED"),
    (0x0400, "REMOVABLE_RUN_FROM_SWAP"),
    (0x0800, "NET_RUN_FROM_SWAP"),
    (0x1000, "SYSTEM"),
    (0x2000, "DLL"),
    (0x4000, "UP_SYSTEM_ONLY"),
    (0x8000, "BYTES_REVERSED_HI"),
)

SUBSYSTEMS: dict[int, str] = {
    0: "UNKNOWN",
    1: "NATIVE",
    2: "WINDOWS_GUI",
    3: "WINDOWS_CUI",
    5: "OS2_CUI",
    7: "POSIX_CUI",
    8: "NATIVE_WINDOWS",
    9: "WINDOWS_CE_GUI",
    10: "EFI_APPLICATION",
    11: "EFI_BOOT_SERVICE_DRIVER",
    12: "EFI_RUNTIME_DRIVER",
    13: "EFI_ROM",
    14: "XBOX",
    16: "WINDOWS_BOOT_APPLICATION",
}

DLL_CHARACTERISTICS: tuple[tuple[int, str], ...] = (
    (0x0020, "HIGH_ENTROPY_VA"),
    (0x0040, "DYNAMIC_BASE"),
    (0x0080, "FORCE_INTEGRITY"),
    (0x0100, "NX_COMPAT"),
    (0x0200, "NO_ISOLATION"),
    (0x0400, "NO_SEH"),
    (0x0800, "NO_BIND"),
    (0x1000, "APPCONTAINER"),
    (0x2000, "WDM_DRIVER"),
    (0x4000, "GUARD_CF"),
    (0x8000, "TERMINAL_SERVER_AWARE"),
)

SECTION_MEM_EXECUTE = 0x20000000
SECTION_MEM_READ = 0x40000000
SECTION_MEM_WRITE = 0x80000000
SECTION_RWX_MASK = SECTION_MEM_READ | SECTION_MEM_WRITE | SECTION_MEM_EXECUTE

SECTION_CHARACTERISTICS: tuple[tuple[int, str], ...] = (
    (0x00000008, "TYPE_NO_PAD"),
    (0x00000020, "CNT_CODE"),
    (0x00000040, "CNT_INITIALIZED_DATA"),
    (0x00000080, "CNT_UNINITIALIZED_DATA"),
    (0x00000200, "LNK_INFO"),
    (0x00000800, "LNK_REMOVE"),
    (0x00001000, "LNK_COMDAT"),
    (0x00008000, "GPREL"),
    (0x01000000, "LNK_NRELOC_OVFL"),
    (0x02000000, "MEM_DISCARDABLE"),
    (0x04000000, "MEM_NOT_CACHED"),
    (0x08000000, "MEM_NOT_PAGED"),
    (0x10000000, "MEM_SHARED"),
    (SECTION_MEM_EXECUTE, "MEM_EXECUTE"),
    (SECTION_MEM_READ, "MEM_READ"),
    (SECTION_MEM_WRITE, "MEM_WRITE"),
)

DATA_DIRECTORY_NAMES: tuple[str, ...] = (
    "EXPORT",
    "IMPORT",
    "RESOURCE",
    "EXCEPTION",
    "SECURITY",
    "BASERELOC",
    "DEBUG",
    "ARCHITECTURE",
    "GLOBALPTR",
    "TLS",
    "LOAD_CONFIG",
    "BOUND_IMPORT",
    "IAT",
    "DELAY_IMPORT",
    "CLR_RUNTIME_HEADER",
    "RESERVED",
)

IMPHASH_STRIP_EXTENSIONS: frozenset[str] = frozenset({"dll", "ocx", "sys"})


def decode_flags(value: int, table: tuple[tuple[int, str], ...]) -> list[str]:
    """Decode a bitmask integer into a list of matching symbolic flag names."""
    return [name for mask, name in table if (value & mask) == mask]
