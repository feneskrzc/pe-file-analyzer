"""Comprehensive unit tests for pe_file_analyzer."""

from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from pe_file_analyzer.cli import main as cli_main
from pe_file_analyzer.formatter import format_json_report, format_text_report
from pe_file_analyzer.ordlookup import lookup_ordinal
from pe_file_analyzer.parser import (
    ImportedDll,
    ImportedFunction,
    PEFormatError,
    analyze_pe_bytes,
    analyze_pe_file,
    calculate_shannon_entropy,
    compute_imphash,
)
from tests.pe_builder import DEFAULT_TIMESTAMP, build_synthetic_pe


class TestEntropyAndHashes(unittest.TestCase):
    """Tests for Shannon entropy calculation and cryptographic hashes."""

    def test_shannon_entropy_edge_cases(self) -> None:
        self.assertEqual(calculate_shannon_entropy(b""), 0.0)
        self.assertEqual(calculate_shannon_entropy(b"\x00" * 1024), 0.0)
        self.assertEqual(calculate_shannon_entropy(b"\x00\x01" * 512), 1.0)
        self.assertEqual(calculate_shannon_entropy(bytes(range(256)) * 4), 8.0)

    def test_file_hashes_and_metadata(self) -> None:
        pe_bytes = build_synthetic_pe(pe32_plus=True)
        result = analyze_pe_bytes(pe_bytes, file_name="unit_test.bin")

        self.assertEqual(result.metadata.file_name, "unit_test.bin")
        self.assertEqual(result.metadata.file_size, len(pe_bytes))
        self.assertEqual(result.metadata.md5, hashlib.md5(pe_bytes).hexdigest())
        self.assertEqual(result.metadata.sha1, hashlib.sha1(pe_bytes).hexdigest())
        self.assertEqual(result.metadata.sha256, hashlib.sha256(pe_bytes).hexdigest())
        self.assertGreaterEqual(result.metadata.entropy, 0.0)
        self.assertLessEqual(result.metadata.entropy, 8.0)


class TestPE32PlusAndPE32Parsing(unittest.TestCase):
    """Tests for PE32+ (64-bit) and PE32 (32-bit) header, import, and export parsing."""

    def test_pe32_plus_full_analysis(self) -> None:
        imports = [
            ("KERNEL32.dll", ["ExitProcess", "GetProcAddress", 42]),
            ("ADVAPI32.DLL", ["RegOpenKeyExW"]),
        ]
        exports = (
            "synthetic.dll",
            1,
            [("SampleExport", 0x1000), ("InitModule", 0x1020), (None, 0x1040)],
        )
        pe_bytes = build_synthetic_pe(
            pe32_plus=True,
            imports=imports,
            exports=exports,
            include_high_entropy_section=True,
            include_rwx_section=True,
        )

        result = analyze_pe_bytes(pe_bytes, file_name="sample64.bin")

        # DOS Header
        self.assertEqual(result.dos_header.magic, "MZ")
        self.assertEqual(result.dos_header.e_lfanew, 0x80)

        # COFF Header
        self.assertEqual(result.coff_header.machine, 0x8664)
        self.assertEqual(result.coff_header.machine_hex, "0x8664")
        self.assertEqual(result.coff_header.machine_name, "AMD64")
        self.assertEqual(result.coff_header.number_of_sections, 5)
        self.assertEqual(result.coff_header.timestamp, DEFAULT_TIMESTAMP)
        self.assertEqual(result.coff_header.timestamp_utc, "2025-01-01T00:00:00Z")
        self.assertIn("EXECUTABLE_IMAGE", result.coff_header.characteristics_flags)
        self.assertIn("DLL", result.coff_header.characteristics_flags)

        # Optional Header
        opt = result.optional_header
        self.assertIsNotNone(opt)
        assert opt is not None
        self.assertEqual(opt.magic, 0x020B)
        self.assertEqual(opt.magic_hex, "0x020B")
        self.assertEqual(opt.format, "PE32+")
        self.assertEqual(opt.entry_point_rva, 0x1000)
        self.assertEqual(opt.image_base, 0x0000000140000000)
        self.assertEqual(opt.section_alignment, 0x1000)
        self.assertEqual(opt.file_alignment, 0x200)
        self.assertEqual(opt.subsystem, 3)
        self.assertEqual(opt.subsystem_name, "WINDOWS_CUI")
        self.assertIn("DYNAMIC_BASE", opt.dll_characteristics_flags)
        self.assertIn("HIGH_ENTROPY_VA", opt.dll_characteristics_flags)
        self.assertIn("NX_COMPAT", opt.dll_characteristics_flags)
        self.assertIn("GUARD_CF", opt.dll_characteristics_flags)
        self.assertTrue(opt.security_mitigations["aslr"])
        self.assertTrue(opt.security_mitigations["dep_nx"])
        self.assertTrue(opt.security_mitigations["cfg"])
        self.assertEqual(len(opt.data_directories), 16)
        self.assertEqual(opt.data_directories[0].name, "EXPORT")
        self.assertEqual(opt.data_directories[1].name, "IMPORT")
        self.assertGreater(opt.data_directories[0].virtual_address, 0)
        self.assertGreater(opt.data_directories[1].virtual_address, 0)

        # Sections: entropy & RWX detection
        sections_by_name = {s.name: s for s in result.sections}
        self.assertEqual(
            list(sections_by_name.keys()),
            [".text", ".rdata", ".data", ".packed", ".rwx"],
        )
        self.assertFalse(sections_by_name[".text"].high_entropy)
        self.assertFalse(sections_by_name[".text"].is_rwx)
        self.assertIn("CNT_CODE", sections_by_name[".text"].characteristics_flags)
        self.assertIn("MEM_EXECUTE", sections_by_name[".text"].characteristics_flags)

        self.assertTrue(sections_by_name[".packed"].high_entropy)
        self.assertGreaterEqual(sections_by_name[".packed"].entropy, 7.0)
        self.assertFalse(sections_by_name[".packed"].is_rwx)

        self.assertTrue(sections_by_name[".rwx"].is_rwx)
        self.assertTrue(any("RWX" in w and ".rwx" in w for w in result.warnings))
        self.assertTrue(
            any("high entropy" in w and ".packed" in w for w in result.warnings)
        )

        # Imports & Imphash
        self.assertEqual(len(result.imports), 2)
        k32 = result.imports[0]
        self.assertEqual(k32.dll_name, "KERNEL32.dll")
        self.assertEqual(len(k32.functions), 3)
        self.assertEqual(k32.functions[0].name, "ExitProcess")
        self.assertFalse(k32.functions[0].by_ordinal)
        self.assertEqual(k32.functions[1].name, "GetProcAddress")
        self.assertTrue(k32.functions[2].by_ordinal)
        self.assertEqual(k32.functions[2].ordinal, 42)
        self.assertIsNone(k32.functions[2].name)

        expected_imp_str = (
            "kernel32.exitprocess,kernel32.getprocaddress,"
            "kernel32.ord42,advapi32.regopenkeyexw"
        )
        expected_imphash = hashlib.md5(expected_imp_str.encode("ascii")).hexdigest()
        self.assertEqual(result.imphash, expected_imphash)
        self.assertEqual(compute_imphash(result.imports), expected_imphash)

        # Exports
        exp = result.exports
        self.assertIsNotNone(exp)
        assert exp is not None
        self.assertEqual(exp.dll_name, "synthetic.dll")
        self.assertEqual(exp.ordinal_base, 1)
        self.assertEqual(exp.number_of_functions, 3)
        self.assertEqual(exp.number_of_names, 2)
        self.assertEqual(len(exp.symbols), 3)
        self.assertEqual(exp.symbols[0].name, "SampleExport")
        self.assertEqual(exp.symbols[0].ordinal, 1)
        self.assertEqual(exp.symbols[0].rva, 0x1000)
        self.assertEqual(exp.symbols[1].name, "InitModule")
        self.assertEqual(exp.symbols[1].ordinal, 2)
        self.assertEqual(exp.symbols[1].rva, 0x1020)
        self.assertIsNone(exp.symbols[2].name)
        self.assertEqual(exp.symbols[2].ordinal, 3)
        self.assertEqual(exp.symbols[2].rva, 0x1040)

    def test_pe32_parsing_and_first_thunk_fallback(self) -> None:
        imports = [("KERNEL32.dll", ["LoadLibraryA", 7]), ("DRIVER.sys", ["IoInit"])]
        pe_bytes = build_synthetic_pe(
            pe32_plus=False,
            imports=imports,
            exports=None,
            use_first_thunk_only=True,
            dll_characteristics=0x0140,  # DYNAMIC_BASE | NX_COMPAT
        )

        result = analyze_pe_bytes(pe_bytes, file_name="sample32.bin")

        self.assertEqual(result.coff_header.machine, 0x014C)
        self.assertEqual(result.coff_header.machine_name, "I386")
        assert result.optional_header is not None
        self.assertEqual(result.optional_header.magic, 0x010B)
        self.assertEqual(result.optional_header.format, "PE32")
        self.assertEqual(result.optional_header.image_base, 0x00400000)
        self.assertTrue(result.optional_header.security_mitigations["aslr"])
        self.assertTrue(result.optional_header.security_mitigations["dep_nx"])
        self.assertFalse(result.optional_header.security_mitigations["cfg"])

        self.assertIsNone(result.exports)
        self.assertEqual(len(result.imports), 2)
        self.assertEqual(result.imports[0].functions[0].name, "LoadLibraryA")
        self.assertTrue(result.imports[0].functions[1].by_ordinal)
        self.assertEqual(result.imports[0].functions[1].ordinal, 7)

        expected_imphash = hashlib.md5(
            b"kernel32.loadlibrarya,kernel32.ord7,driver.ioinit"
        ).hexdigest()
        self.assertEqual(result.imphash, expected_imphash)

    def test_no_imports_returns_none_imphash(self) -> None:
        pe_bytes = build_synthetic_pe(pe32_plus=True, imports=None, exports=None)
        result = analyze_pe_bytes(pe_bytes)
        self.assertEqual(result.imports, [])
        self.assertIsNone(result.imphash)
        self.assertIsNone(result.exports)


class TestImphashAndOrdLookup(unittest.TestCase):
    """Regression tests for Mandiant/pefile-compatible imphash and ordlookup."""

    def test_ordlookup_standard_tables(self) -> None:
        self.assertEqual(lookup_ordinal("ws2_32.dll", 115), "WSAStartup")
        self.assertEqual(lookup_ordinal("WS2_32.DLL", 116), "WSACleanup")
        self.assertEqual(lookup_ordinal("ws2_32.dll", 1), "accept")
        self.assertEqual(lookup_ordinal("ws2_32.dll", 500), "WEP")
        self.assertEqual(lookup_ordinal("wsock32.dll", 115), "WSAStartup")
        self.assertEqual(lookup_ordinal("WSOCK32.DLL", 1140), "TransmitFile")
        self.assertEqual(lookup_ordinal("oleaut32.dll", 2), "SysAllocString")
        self.assertEqual(lookup_ordinal("OLEAUT32.dll", 6), "SysFreeString")
        self.assertEqual(lookup_ordinal("oleaut32.dll", 202), "CreateErrorInfo")

        # Unknown ordinal in known DLL
        self.assertIsNone(lookup_ordinal("ws2_32.dll", 9999))
        self.assertEqual(
            lookup_ordinal("ws2_32.dll", 9999, fallback=True), "ord9999"
        )
        # Unknown DLL
        self.assertIsNone(lookup_ordinal("KERNEL32.dll", 42))
        self.assertEqual(
            lookup_ordinal("KERNEL32.dll", 42, fallback=True), "ord42"
        )

    def test_imphash_ws2_32_wsock32_oleaut32_and_unknown_ordinal(self) -> None:
        imports: list[tuple[str, list[str | int]]] = [
            ("WS2_32.dll", [115, 116, 9999]),
            ("WSOCK32.DLL", [1140]),
            ("OLEAUT32.dll", [2, 6, 202]),
            ("KERNEL32.dll", [42]),
        ]
        pe_bytes = build_synthetic_pe(pe32_plus=True, imports=imports)
        result = analyze_pe_bytes(pe_bytes, file_name="ord_test.bin")

        # Verify resolved_name metadata while keeping name=None for ordinal imports
        ws2_funcs = result.imports[0].functions
        self.assertTrue(ws2_funcs[0].by_ordinal)
        self.assertIsNone(ws2_funcs[0].name)
        self.assertEqual(ws2_funcs[0].ordinal, 115)
        self.assertEqual(ws2_funcs[0].resolved_name, "WSAStartup")

        self.assertEqual(ws2_funcs[1].ordinal, 116)
        self.assertEqual(ws2_funcs[1].resolved_name, "WSACleanup")

        self.assertEqual(ws2_funcs[2].ordinal, 9999)
        self.assertIsNone(ws2_funcs[2].resolved_name)

        ole_funcs = result.imports[2].functions
        self.assertEqual(
            [f.resolved_name for f in ole_funcs],
            ["SysAllocString", "SysFreeString", "CreateErrorInfo"],
        )

        # Mandiant/pefile canonical imphash vector
        expected_imp_str = (
            "ws2_32.wsastartup,"
            "ws2_32.wsacleanup,"
            "ws2_32.ord9999,"
            "wsock32.transmitfile,"
            "oleaut32.sysallocstring,"
            "oleaut32.sysfreestring,"
            "oleaut32.createerrorinfo,"
            "kernel32.ord42"
        )
        expected_hash = hashlib.md5(expected_imp_str.encode("ascii")).hexdigest()
        self.assertEqual(result.imphash, expected_hash)

        # Formatter displays resolved ordinal names when available
        text = format_text_report(result)
        self.assertIn("Ordinal #115 (WSAStartup)", text)
        self.assertIn("Ordinal #116 (WSACleanup)", text)
        self.assertIn("Ordinal #9999\n", text)

    def test_imphash_extension_stripping_ocx_sys_dll_and_non_stripped(self) -> None:
        dlls = [
            ImportedDll(
                dll_name="Custom.Control.OCX",
                functions=[
                    ImportedFunction(
                        name="DllRegisterServer", ordinal=None, hint=0, by_ordinal=False
                    )
                ],
            ),
            ImportedDll(
                dll_name="FilterDrv.SYS",
                functions=[
                    ImportedFunction(
                        name="IoCreateDevice", ordinal=None, hint=0, by_ordinal=False
                    )
                ],
            ),
            ImportedDll(
                dll_name="USER32.DLL",
                functions=[
                    ImportedFunction(
                        name="MessageBoxW", ordinal=None, hint=0, by_ordinal=False
                    )
                ],
            ),
            ImportedDll(
                dll_name="ntoskrnl.exe",
                functions=[
                    ImportedFunction(
                        name="KeBugCheckEx", ordinal=None, hint=0, by_ordinal=False
                    )
                ],
            ),
        ]
        expected_str = (
            "custom.control.dllregisterserver,"
            "filterdrv.iocreatedevice,"
            "user32.messageboxw,"
            "ntoskrnl.exe.kebugcheckex"
        )
        expected_hash = hashlib.md5(expected_str.encode("ascii")).hexdigest()
        self.assertEqual(compute_imphash(dlls), expected_hash)


class TestExportParsingRegressions(unittest.TestCase):
    """Regression tests for export aliases, forwarders, and zero-RVA slots."""

    def test_export_aliases_are_all_preserved(self) -> None:
        exports = (
            "alias_demo.dll",
            10,
            [
                (["PrimaryFunc", "AliasFunc", "ThirdAlias"], 0x1000),
                ("UniqueFunc", 0x1040),
            ],
        )
        pe_bytes = build_synthetic_pe(pe32_plus=True, exports=exports)
        result = analyze_pe_bytes(pe_bytes, file_name="alias_demo.dll")

        self.assertIsNotNone(result.exports)
        assert result.exports is not None
        self.assertEqual(result.exports.dll_name, "alias_demo.dll")
        self.assertEqual(result.exports.ordinal_base, 10)
        self.assertEqual(result.exports.number_of_functions, 2)
        self.assertEqual(result.exports.number_of_names, 4)
        self.assertEqual(len(result.exports.symbols), 4)

        parsed = [(s.ordinal, s.name, s.rva, s.forwarder) for s in result.exports.symbols]
        self.assertEqual(
            parsed,
            [
                (10, "PrimaryFunc", 0x1000, None),
                (10, "AliasFunc", 0x1000, None),
                (10, "ThirdAlias", 0x1000, None),
                (11, "UniqueFunc", 0x1040, None),
            ],
        )

    def test_forwarded_exports_and_aliased_forwarders(self) -> None:
        exports = (
            "fwd_demo.dll",
            1,
            [
                ("DirectFunc", 0x1000),
                ("HeapAlloc", "NTDLL.RtlAllocateHeap"),
                (["EnterCrit", "EnterCritAlias"], "NTDLL.RtlEnterCriticalSection"),
            ],
        )
        pe_bytes = build_synthetic_pe(pe32_plus=True, exports=exports)
        result = analyze_pe_bytes(pe_bytes, file_name="fwd_demo.dll")

        assert result.exports is not None
        self.assertEqual(len(result.exports.symbols), 4)

        by_name = {s.name: s for s in result.exports.symbols}
        self.assertIsNone(by_name["DirectFunc"].forwarder)
        self.assertEqual(by_name["HeapAlloc"].forwarder, "NTDLL.RtlAllocateHeap")
        self.assertEqual(by_name["HeapAlloc"].ordinal, 2)
        self.assertEqual(
            by_name["EnterCrit"].forwarder, "NTDLL.RtlEnterCriticalSection"
        )
        self.assertEqual(
            by_name["EnterCritAlias"].forwarder, "NTDLL.RtlEnterCriticalSection"
        )
        self.assertEqual(by_name["EnterCrit"].ordinal, 3)
        self.assertEqual(by_name["EnterCritAlias"].ordinal, 3)

        text = format_text_report(result)
        self.assertIn("HeapAlloc -> NTDLL.RtlAllocateHeap", text)
        self.assertIn("EnterCritAlias -> NTDLL.RtlEnterCriticalSection", text)

    def test_empty_zero_rva_export_slot_is_skipped(self) -> None:
        exports = (
            "sparse_demo.dll",
            5,
            [
                ("FirstExport", 0x1000),
                (None, 0),  # Unused/empty slot at ordinal 6
                (None, 0x1020),  # Unnamed ordinal-only export at ordinal 7
                ("LastExport", 0x1040),  # Named export at ordinal 8
            ],
        )
        pe_bytes = build_synthetic_pe(pe32_plus=True, exports=exports)
        result = analyze_pe_bytes(pe_bytes, file_name="sparse_demo.dll")

        assert result.exports is not None
        self.assertEqual(result.exports.number_of_functions, 4)
        self.assertEqual(len(result.exports.symbols), 3)
        parsed = [(s.ordinal, s.name, s.rva) for s in result.exports.symbols]
        self.assertEqual(
            parsed,
            [
                (5, "FirstExport", 0x1000),
                (7, None, 0x1020),
                (8, "LastExport", 0x1040),
            ],
        )


class TestMalformedInputHandling(unittest.TestCase):
    """Tests for strict bounds checks and error handling on invalid files."""

    def test_empty_and_too_small_files(self) -> None:
        with self.assertRaises(PEFormatError):
            analyze_pe_bytes(b"")
        with self.assertRaises(PEFormatError):
            analyze_pe_bytes(b"MZ" + b"\x00" * 30)

    def test_non_mz_magic(self) -> None:
        with self.assertRaisesRegex(PEFormatError, "Invalid DOS header magic"):
            analyze_pe_bytes(b"\x7fELF" + b"\x00" * 200)

    def test_out_of_bounds_and_negative_e_lfanew(self) -> None:
        dos_oob = bytearray(128)
        dos_oob[0:2] = b"MZ"
        struct.pack_into("<I", dos_oob, 0x3C, 0xFFFF)
        with self.assertRaisesRegex(PEFormatError, "beyond end of file"):
            analyze_pe_bytes(bytes(dos_oob))

        dos_neg = bytearray(128)
        dos_neg[0:2] = b"MZ"
        struct.pack_into("<i", dos_neg, 0x3C, -16)
        with self.assertRaisesRegex(PEFormatError, "negative e_lfanew"):
            analyze_pe_bytes(bytes(dos_neg))

    def test_invalid_pe_signature(self) -> None:
        buf = bytearray(build_synthetic_pe(pe32_plus=True))
        buf[0x80:0x84] = b"PX\x00\x00"
        with self.assertRaisesRegex(PEFormatError, "Invalid PE signature"):
            analyze_pe_bytes(bytes(buf))

    def test_unsupported_optional_header_magic(self) -> None:
        buf = bytearray(build_synthetic_pe(pe32_plus=True))
        opt_offset = 0x80 + 4 + 20
        struct.pack_into("<H", buf, opt_offset, 0x0107)  # ROM
        with self.assertRaisesRegex(PEFormatError, "Unsupported Optional Header magic"):
            analyze_pe_bytes(bytes(buf))

    def test_truncated_optional_header(self) -> None:
        buf = build_synthetic_pe(pe32_plus=True)
        # Cut right in the middle of the Optional Header
        truncated = buf[: 0x80 + 4 + 20 + 40]
        with self.assertRaisesRegex(PEFormatError, "Optional Header.*truncated"):
            analyze_pe_bytes(truncated)

    def test_truncated_section_table(self) -> None:
        buf = build_synthetic_pe(pe32_plus=True)
        # Cut in the middle of the Section Table
        opt_size = 240
        sec_table_start = 0x80 + 4 + 20 + opt_size
        truncated = buf[: sec_table_start + 20]
        with self.assertRaisesRegex(PEFormatError, "Section table.*extends beyond"):
            analyze_pe_bytes(truncated)

    def test_missing_file_and_directory_errors(self) -> None:
        with self.assertRaises(FileNotFoundError):
            analyze_pe_file("nonexistent_file_12345.bin")

        with tempfile.TemporaryDirectory() as tmpdir:
            with self.assertRaises(IsADirectoryError):
                analyze_pe_file(tmpdir)


class TestFormattersAndCLI(unittest.TestCase):
    """Tests for text/JSON output formatters and CLI execution."""

    def setUp(self) -> None:
        self.sample_bytes = build_synthetic_pe(
            pe32_plus=True,
            imports=[("KERNEL32.dll", ["ExitProcess", "GetProcAddress", 12])],
            exports=("synthetic.dll", 1, [("SampleExport", 0x1000)]),
            include_high_entropy_section=True,
            include_rwx_section=True,
        )

    def test_text_and_json_formatters(self) -> None:
        result = analyze_pe_bytes(self.sample_bytes, file_name="demo.bin")

        text_out = format_text_report(result)
        self.assertIn("PE FILE STATIC ANALYSIS REPORT", text_out)
        self.assertIn("AMD64 (0x8664)", text_out)
        self.assertIn("PE32+ (0x020B)", text_out)
        self.assertIn("KERNEL32.dll", text_out)
        self.assertIn("ExitProcess", text_out)
        self.assertIn("Ordinal #12", text_out)
        self.assertIn("SampleExport", text_out)
        self.assertIn("RWX", text_out)
        self.assertIn("HIGH_ENTROPY", text_out)

        json_out = format_json_report(result)
        parsed = json.loads(json_out)
        self.assertEqual(parsed["metadata"]["file_name"], "demo.bin")
        self.assertEqual(parsed["optional_header"]["format"], "PE32+")
        self.assertEqual(parsed["imphash"], result.imphash)
        self.assertEqual(len(parsed["sections"]), 5)
        self.assertEqual(parsed["exports"]["dll_name"], "synthetic.dll")

    def test_cli_text_json_and_output_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            sample_path = Path(tmpdir) / "sample.bin"
            sample_path.write_bytes(self.sample_bytes)
            out_json_path = Path(tmpdir) / "report.json"

            # Text output to stdout
            stdout_buf = io.StringIO()
            with patch("sys.stdout", stdout_buf):
                rc = cli_main([str(sample_path)])
            self.assertEqual(rc, 0)
            self.assertIn("PE FILE STATIC ANALYSIS REPORT", stdout_buf.getvalue())

            # JSON output to file
            rc = cli_main(
                [str(sample_path), "--format", "json", "--output", str(out_json_path)]
            )
            self.assertEqual(rc, 0)
            self.assertTrue(out_json_path.exists())
            report_data = json.loads(out_json_path.read_text(encoding="utf-8"))
            self.assertEqual(report_data["metadata"]["file_name"], "sample.bin")
            self.assertEqual(report_data["coff_header"]["machine_name"], "AMD64")

            # Invalid entropy threshold
            stderr_buf = io.StringIO()
            with patch("sys.stderr", stderr_buf):
                rc_bad_thresh = cli_main([str(sample_path), "--entropy-threshold", "9.5"])
            self.assertEqual(rc_bad_thresh, 2)

            # Invalid non-PE file
            bad_file = Path(tmpdir) / "not_a_pe.txt"
            bad_file.write_text("plain text content", encoding="utf-8")
            stderr_buf = io.StringIO()
            with patch("sys.stderr", stderr_buf):
                rc_bad_file = cli_main([str(bad_file)])
            self.assertEqual(rc_bad_file, 1)
            self.assertIn("PE format error", stderr_buf.getvalue())

    def test_module_subprocess_execution(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            sample_path = Path(tmpdir) / "subproc_sample.bin"
            sample_path.write_bytes(self.sample_bytes)

            proc = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "pe_file_analyzer",
                    str(sample_path),
                    "--format",
                    "json",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["optional_header"]["format"], "PE32+")


if __name__ == "__main__":
    unittest.main()
