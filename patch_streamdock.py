#!/usr/bin/env python3
"""Idempotent, anchor-verified patcher for StreamDock.exe mainland China language lock."""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import io
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

DEFAULT_TARGET = Path(r"C:\Program Files (x86)\StreamDock\StreamDock.exe")


class PatchError(RuntimeError):
    """Raised when PE parsing, pattern verification, or file safety checks fail."""


@dataclass(frozen=True)
class PeSection:
    name: str
    virtual_size: int
    virtual_address: int
    raw_size: int
    raw_pointer: int


@dataclass(frozen=True)
class PeImage:
    image_base: int
    sections: tuple[PeSection, ...]

    def get_section(self, name: str) -> PeSection:
        for sec in self.sections:
            if sec.name == name:
                return sec
        raise PatchError(f"Required PE section '{name}' not found.")

    def va_to_raw(self, va: int) -> int | None:
        rva = va - self.image_base
        for sec in self.sections:
            span = min(sec.virtual_size, sec.raw_size) if sec.virtual_size else sec.raw_size
            if sec.virtual_address <= rva < sec.virtual_address + span:
                return sec.raw_pointer + (rva - sec.virtual_address)
        return None


@dataclass(frozen=True)
class PatchSpec:
    patch_id: str
    description: str
    unpatched_regex: re.Pattern[bytes]
    patched_regex: re.Pattern[bytes]
    patch_offset: int
    unpatched_byte: int
    patched_byte: int
    anchor_kind: str


@dataclass(frozen=True)
class PatchStatus:
    spec: PatchSpec
    state: str  # "unpatched" or "patched"
    va: int
    file_offset: int
    anchor_details: str


PATCH_SPECS: dict[str, PatchSpec] = {
    "region_gate": PatchSpec(
        patch_id="region_gate",
        description="Bypass StreamDock::connectToDevice region language lock (Hotspot/AJAZZ)",
        unpatched_regex=re.compile(
            rb"\xff\x15.{4}\x85\xc0\x74\x05\x45\x32\xff\xeb\x03\x41\xb7\x01\xe8.{4}",
            re.S,
        ),
        patched_regex=re.compile(
            rb"\xff\x15.{4}\x85\xc0\x74\x05\x45\x32\xff\xeb\x03\x41\xb7\x00\xe8.{4}",
            re.S,
        ),
        patch_offset=17,
        unpatched_byte=0x01,
        patched_byte=0x00,
        anchor_kind="region_gate",
    ),
    "k1pro_dropdown": PatchSpec(
        patch_id="k1pro_dropdown",
        description="Bypass SDSetting::SDSetting K1Pro Chinese-only dropdown override",
        unpatched_regex=re.compile(
            rb"\x48\x8d\x0d.{4}\xe8.{4}\x0f\xb6\xd8\x48\x8d\x8d.{4}\xff\x15.{4}\x84\xdb\x74.",
            re.S,
        ),
        patched_regex=re.compile(
            rb"\x48\x8d\x0d.{4}\xe8.{4}\x0f\xb6\xd8\x48\x8d\x8d.{4}\xff\x15.{4}\x84\xdb\xeb.",
            re.S,
        ),
        patch_offset=30,
        unpatched_byte=0x74,
        patched_byte=0xEB,
        anchor_kind="k1pro_dropdown",
    ),
}


def parse_pe32_plus(data: bytes) -> PeImage:
    """Parse PE32+ (x64) headers and section table."""
    if len(data) < 0x40 or data[0:2] != b"MZ":
        raise PatchError("Target is not a valid MZ executable.")

    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew + 24 > len(data) or data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        raise PatchError("Target does not contain a valid PE signature.")

    num_sections = struct.unpack_from("<H", data, e_lfanew + 6)[0]
    opt_header_size = struct.unpack_from("<H", data, e_lfanew + 20)[0]
    opt_off = e_lfanew + 24

    if opt_off + opt_header_size > len(data) or opt_header_size < 32:
        raise PatchError("PE optional header is truncated or malformed.")

    magic = struct.unpack_from("<H", data, opt_off)[0]
    if magic != 0x20B:
        raise PatchError(f"Expected PE32+ (0x20b) executable, got magic {hex(magic)}.")

    image_base = struct.unpack_from("<Q", data, opt_off + 24)[0]
    sec_off = opt_off + opt_header_size
    if sec_off + num_sections * 40 > len(data):
        raise PatchError("PE section table exceeds file bounds.")

    sections: list[PeSection] = []
    for idx in range(num_sections):
        entry = sec_off + idx * 40
        raw_name = data[entry : entry + 8]
        name = raw_name.split(b"\x00", 1)[0].decode("ascii", errors="replace")
        vsize, vaddr, rsize, rptr = struct.unpack_from("<IIII", data, entry + 8)
        if rptr + rsize > len(data):
            raise PatchError(f"PE section '{name}' raw data extends past EOF.")
        sections.append(
            PeSection(
                name=name,
                virtual_size=vsize,
                virtual_address=vaddr,
                raw_size=rsize,
                raw_pointer=rptr,
            )
        )

    return PeImage(image_base=image_base, sections=tuple(sections))


def read_cstr_at_va(data: bytes, pe: PeImage, va: int, max_len: int = 256) -> str | None:
    """Read a null-terminated UTF-8 string if VA lies inside .rdata."""
    rdata = pe.get_section(".rdata")
    rva = va - pe.image_base
    rdata_span = min(rdata.virtual_size, rdata.raw_size) if rdata.virtual_size else rdata.raw_size
    if not (rdata.virtual_address <= rva < rdata.virtual_address + rdata_span):
        return None

    raw = rdata.raw_pointer + (rva - rdata.virtual_address)
    limit = min(rdata.raw_pointer + rdata.raw_size, raw + max_len)
    end = data.find(b"\x00", raw, limit)
    if end < 0:
        return None
    try:
        return data[raw:end].decode("utf-8")
    except UnicodeDecodeError:
        return None


def iter_rip_lea_targets(
    data: bytes, pe: PeImage, text_sec: PeSection, start_off: int, end_off: int
) -> list[tuple[int, int, str]]:
    """Find 7-byte RIP-relative LEA instructions in [start_off, end_off) resolving to .rdata strings."""
    results: list[tuple[int, int, str]] = []
    text_base_va = pe.image_base + text_sec.virtual_address
    text_raw = text_sec.raw_pointer
    lo = max(0, start_off)
    hi = min(text_sec.raw_size - 7, end_off - 7)
    for pos in range(lo, hi + 1):
        b0 = data[text_raw + pos]
        b1 = data[text_raw + pos + 1]
        b2 = data[text_raw + pos + 2]
        if b0 in (0x48, 0x4C) and b1 == 0x8D and (b2 & 0xC7) == 0x05:
            disp = struct.unpack_from("<i", data, text_raw + pos + 3)[0]
            instr_va = text_base_va + pos
            target_va = instr_va + 7 + disp
            s = read_cstr_at_va(data, pe, target_va)
            if s is not None:
                results.append((instr_va, target_va, s))
    return results


def verify_anchors(
    data: bytes, pe: PeImage, text_sec: PeSection, spec: PatchSpec, match_start: int
) -> str | None:
    """Verify semantic string-xref anchors around a matched pattern."""
    text_base_va = pe.image_base + text_sec.virtual_address
    text_raw = text_sec.raw_pointer

    if spec.anchor_kind == "region_gate":
        back_leas = iter_rip_lea_targets(
            data, pe, text_sec, match_start - 32, match_start
        )
        ajazz_hit = next((x for x in back_leas if x[2] == "AJAZZ"), None)
        if ajazz_hit is None:
            return None

        fwd_leas = iter_rip_lea_targets(
            data, pe, text_sec, match_start, match_start + 0x280
        )
        prompt_hit = next(
            (x for x in fwd_leas if x[2].startswith("This device is %1 version")), None
        )
        if prompt_hit is None:
            return None

        return (
            f"anchors verified: 'AJAZZ' @ {hex(ajazz_hit[0])}, "
            f"'This device is %1 version...' @ {hex(prompt_hit[0])}"
        )

    if spec.anchor_kind == "k1pro_dropdown":
        if (
            data[text_raw + match_start] != 0x48
            or data[text_raw + match_start + 1] != 0x8D
            or data[text_raw + match_start + 2] != 0x0D
        ):
            return None
        disp = struct.unpack_from("<i", data, text_raw + match_start + 3)[0]
        match_va = text_base_va + match_start
        k1pro_target = match_va + 7 + disp
        k1pro_str = read_cstr_at_va(data, pe, k1pro_target)
        if k1pro_str != "K1Pro":
            return None

        fwd_leas = iter_rip_lea_targets(
            data, pe, text_sec, match_start, match_start + 0x80
        )
        zh_hit = next((x for x in fwd_leas if x[2] == "中文"), None)
        if zh_hit is None:
            return None

        return (
            f"anchors verified: 'K1Pro' @ {hex(match_va)}, "
            f"'中文' @ {hex(zh_hit[0])}"
        )

    raise PatchError(f"Unknown anchor kind: {spec.anchor_kind}")


def inspect_patch(data: bytes, pe: PeImage, spec: PatchSpec) -> PatchStatus:
    """Locate and uniquely classify a patch site; fail closed on ambiguity."""
    text_sec = pe.get_section(".text")
    text_bytes = data[text_sec.raw_pointer : text_sec.raw_pointer + text_sec.raw_size]
    text_base_va = pe.image_base + text_sec.virtual_address

    verified_unpatched: list[tuple[int, str]] = []
    verified_patched: list[tuple[int, str]] = []

    for m in spec.unpatched_regex.finditer(text_bytes):
        details = verify_anchors(data, pe, text_sec, spec, m.start())
        if details is not None:
            verified_unpatched.append((m.start(), details))

    for m in spec.patched_regex.finditer(text_bytes):
        details = verify_anchors(data, pe, text_sec, spec, m.start())
        if details is not None:
            verified_patched.append((m.start(), details))

    total = len(verified_unpatched) + len(verified_patched)
    if total == 0:
        raise PatchError(
            f"[{spec.patch_id}] No anchor-verified match found. "
            "This StreamDock.exe build may be unsupported."
        )
    if total > 1:
        raise PatchError(
            f"[{spec.patch_id}] Ambiguous matches ({total} verified sites); aborting fail-closed."
        )

    if len(verified_unpatched) == 1:
        start, details = verified_unpatched[0]
        state = "unpatched"
        expected_byte = spec.unpatched_byte
    else:
        start, details = verified_patched[0]
        state = "patched"
        expected_byte = spec.patched_byte

    patch_text_off = start + spec.patch_offset
    file_offset = text_sec.raw_pointer + patch_text_off
    va = text_base_va + patch_text_off
    actual_byte = data[file_offset]
    if actual_byte != expected_byte:
        raise PatchError(
            f"[{spec.patch_id}] Internal byte mismatch at {hex(file_offset)}: "
            f"expected {hex(expected_byte)}, found {hex(actual_byte)}."
        )

    return PatchStatus(
        spec=spec,
        state=state,
        va=va,
        file_offset=file_offset,
        anchor_details=details,
    )


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def is_admin() -> bool:
    """Return True if the current process has Administrator privileges (or non-Windows)."""
    if os.name != "nt":
        return True
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def relaunch_elevated(argv_args: list[str], output_log: Path) -> int:
    """Relaunch this script via UAC (ShellExecuteExW 'runas') and return child exit code."""
    from ctypes import wintypes

    SEE_MASK_NOCLOSEPROCESS = 0x00000040
    SW_HIDE = 0
    INFINITE = 0xFFFFFFFF
    ERROR_CANCELLED = 1223

    class SHELLEXECUTEINFOW(ctypes.Structure):
        _fields_ = [
            ("cbSize", wintypes.DWORD),
            ("fMask", wintypes.ULONG),
            ("hwnd", wintypes.HWND),
            ("lpVerb", wintypes.LPCWSTR),
            ("lpFile", wintypes.LPCWSTR),
            ("lpParameters", wintypes.LPCWSTR),
            ("lpDirectory", wintypes.LPCWSTR),
            ("nShow", ctypes.c_int),
            ("hInstApp", wintypes.HINSTANCE),
            ("lpIDList", ctypes.c_void_p),
            ("lpClass", wintypes.LPCWSTR),
            ("hkeyClass", wintypes.HKEY),
            ("dwHotKey", wintypes.DWORD),
            ("hIconOrMonitor", wintypes.HANDLE),
            ("hProcess", wintypes.HANDLE),
        ]

    params = subprocess.list2cmdline(
        [
            str(Path(__file__).resolve()),
            *argv_args,
            "--elevated-child",
            "--output-log",
            str(output_log),
        ]
    )

    sei = SHELLEXECUTEINFOW()
    sei.cbSize = ctypes.sizeof(SHELLEXECUTEINFOW)
    sei.fMask = SEE_MASK_NOCLOSEPROCESS
    sei.hwnd = None
    sei.lpVerb = "runas"
    sei.lpFile = sys.executable
    sei.lpParameters = params
    sei.lpDirectory = os.getcwd()
    sei.nShow = SW_HIDE

    shell32 = ctypes.WinDLL("shell32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    if not shell32.ShellExecuteExW(ctypes.byref(sei)):
        err = ctypes.get_last_error()
        if err == ERROR_CANCELLED:
            raise PatchError("UAC elevation was canceled by the user.")
        raise PatchError(f"UAC elevation failed with Win32 error code {err}.")

    if not sei.hProcess:
        raise PatchError("UAC elevation succeeded without a process handle.")

    try:
        kernel32.WaitForSingleObject(sei.hProcess, INFINITE)
        exit_code = wintypes.DWORD(1)
        if not kernel32.GetExitCodeProcess(sei.hProcess, ctypes.byref(exit_code)):
            err = ctypes.get_last_error()
            raise PatchError(f"Failed to query elevated process exit code (Win32 error {err}).")
        return int(exit_code.value)
    finally:
        kernel32.CloseHandle(sei.hProcess)


def ensure_target_not_running(target: Path) -> None:
    """Refuse to modify Target while a StreamDock.exe process is running against it."""
    if os.name != "nt":
        return

    target_norm = os.path.normcase(os.path.realpath(str(target)))
    default_norm = os.path.normcase(os.path.realpath(str(DEFAULT_TARGET)))

    ps_exe = shutil.which("pwsh") or shutil.which("powershell")
    if ps_exe:
        cmd = [
            ps_exe,
            "-NoProfile",
            "-Command",
            "Get-CimInstance Win32_Process -Filter \"Name='StreamDock.exe'\" | "
            "ForEach-Object { \"$($_.ProcessId)|$($_.ExecutablePath)\" }",
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if proc.returncode == 0:
            for line in proc.stdout.splitlines():
                line = line.strip()
                if not line or "|" not in line:
                    continue
                pid, exe_path = line.split("|", 1)
                exe_path = exe_path.strip()
                if not exe_path:
                    if target_norm == default_norm:
                        raise PatchError(
                            f"StreamDock.exe (PID {pid}) appears to be running (path unreadable); "
                            "close Stream Dock before patching."
                        )
                    continue
                if os.path.normcase(os.path.realpath(exe_path)) == target_norm:
                    raise PatchError(
                        f"StreamDock.exe is currently running (PID {pid}, {exe_path}); "
                        "close Stream Dock before patching."
                    )
            return

    # Fallback if PowerShell CIM query is unavailable
    if target_norm == default_norm:
        proc = subprocess.run(
            ["tasklist", "/FI", "IMAGENAME eq StreamDock.exe", "/NH"],
            capture_output=True,
            text=True,
            check=False,
        )
        if "StreamDock.exe" in proc.stdout:
            raise PatchError(
                "StreamDock.exe is currently running; close Stream Dock before patching."
            )


def atomic_write_bytes(target: Path, payload: bytes) -> None:
    """Write payload to a sibling temp file, fsync, and atomically replace target."""
    tmp_path = target.with_name(f"{target.name}.tmp.{os.getpid()}")
    try:
        with open(tmp_path, "wb") as f:
            f.write(payload)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, target)
    except PermissionError as exc:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise PatchError(
            f"Permission denied writing '{target}'. "
            "If patching under Program Files, run from an elevated Administrator shell."
        ) from exc
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise


def selected_specs(include_k1pro: bool) -> list[PatchSpec]:
    specs = [PATCH_SPECS["region_gate"]]
    if include_k1pro:
        specs.append(PATCH_SPECS["k1pro_dropdown"])
    return specs


def inspect_all(data: bytes, include_k1pro: bool) -> tuple[PeImage, list[PatchStatus]]:
    pe = parse_pe32_plus(data)
    statuses = [inspect_patch(data, pe, spec) for spec in selected_specs(include_k1pro)]
    return pe, statuses


def print_status_report(target: Path, data_hash: str, statuses: list[PatchStatus]) -> None:
    print(f"Target : {target}")
    print(f"SHA-256: {data_hash}")
    for st in statuses:
        print(
            f"  - {st.spec.patch_id}: state={st.state} "
            f"VA={hex(st.va)} file_offset={hex(st.file_offset)} ({st.anchor_details})"
        )


def run_check(target: Path, include_k1pro: bool) -> int:
    data = target.read_bytes()
    _, statuses = inspect_all(data, include_k1pro)
    print_status_report(target, sha256_bytes(data), statuses)
    return 0


def assert_exact_byte_diffs(
    before: bytes, after: bytes | bytearray, expected: dict[int, int]
) -> None:
    """Verify only the expected offsets changed and equal their target values."""
    if len(before) != len(after):
        raise PatchError(f"Self-check failed: file length changed ({len(before)} -> {len(after)}).")

    mv_before = memoryview(before)
    mv_after = memoryview(after)
    cursor = 0
    for off in sorted(expected):
        if not (0 <= off < len(before)):
            raise PatchError(f"Self-check failed: offset {hex(off)} out of range.")
        target_val = expected[off]
        if before[off] == after[off] or after[off] != target_val:
            raise PatchError(
                f"Self-check failed: byte at {hex(off)} did not change to {hex(target_val)}."
            )
        if mv_before[cursor:off] != mv_after[cursor:off]:
            raise PatchError(
                f"Self-check failed: unexpected diff in range [{hex(cursor)}, {hex(off)})."
            )
        cursor = off + 1
    if mv_before[cursor:] != mv_after[cursor:]:
        raise PatchError(f"Self-check failed: unexpected diff in tail starting at {hex(cursor)}.")


def run_apply(target: Path, include_k1pro: bool, no_backup: bool) -> int:
    ensure_target_not_running(target)
    original = target.read_bytes()
    orig_hash = sha256_bytes(original)
    _, statuses = inspect_all(original, include_k1pro)

    to_flip = [st for st in statuses if st.state == "unpatched"]
    if not to_flip:
        print("Already patched; no changes written.")
        print_status_report(target, orig_hash, statuses)
        return 0

    if not no_backup:
        backup = target.with_name(f"{target.name}.bak")
        if not backup.exists():
            try:
                shutil.copy2(target, backup)
                print(f"Created backup: {backup}")
            except PermissionError as exc:
                raise PatchError(
                    f"Permission denied creating backup '{backup}'. "
                    "Run from an elevated Administrator shell."
                ) from exc
        else:
            print(f"Preserving existing backup: {backup}")

    patched = bytearray(original)
    expected_bytes: dict[int, int] = {}
    for st in to_flip:
        patched[st.file_offset] = st.spec.patched_byte
        expected_bytes[st.file_offset] = st.spec.patched_byte

    assert_exact_byte_diffs(original, patched, expected_bytes)

    patched_bytes = bytes(patched)
    _, verify_statuses = inspect_all(patched_bytes, include_k1pro)
    if any(st.state != "patched" for st in verify_statuses):
        raise PatchError("Post-patch verification failed: not all selected patches report 'patched'.")

    atomic_write_bytes(target, patched_bytes)
    new_hash = sha256_bytes(target.read_bytes())
    print(f"Applied {len(expected_bytes)} byte change(s).")
    print(f"Old SHA-256: {orig_hash}")
    print(f"New SHA-256: {new_hash}")
    for st in verify_statuses:
        print(f"  - {st.spec.patch_id}: state={st.state} VA={hex(st.va)} file_offset={hex(st.file_offset)}")
    return 0


def run_revert(target: Path, include_k1pro: bool, from_backup: bool) -> int:
    ensure_target_not_running(target)

    if from_backup:
        backup = target.with_name(f"{target.name}.bak")
        if not backup.is_file():
            raise PatchError(f"Backup file not found: {backup}")
        bak_bytes = backup.read_bytes()
        inspect_all(bak_bytes, include_k1pro)
        cur_hash = sha256_bytes(target.read_bytes())
        bak_hash = sha256_bytes(bak_bytes)
        if cur_hash == bak_hash:
            print("Target already matches backup; no changes written.")
            print(f"SHA-256: {cur_hash}")
            return 0
        atomic_write_bytes(target, bak_bytes)
        print(f"Restored from backup: {backup}")
        print(f"Old SHA-256: {cur_hash}")
        print(f"New SHA-256: {sha256_bytes(target.read_bytes())}")
        return 0

    current = target.read_bytes()
    cur_hash = sha256_bytes(current)
    _, statuses = inspect_all(current, include_k1pro)

    to_revert = [st for st in statuses if st.state == "patched"]
    if not to_revert:
        print("Already unpatched; no changes written.")
        print_status_report(target, cur_hash, statuses)
        return 0

    reverted = bytearray(current)
    expected_bytes: dict[int, int] = {}
    for st in to_revert:
        reverted[st.file_offset] = st.spec.unpatched_byte
        expected_bytes[st.file_offset] = st.spec.unpatched_byte

    assert_exact_byte_diffs(current, reverted, expected_bytes)

    reverted_bytes = bytes(reverted)
    _, verify_statuses = inspect_all(reverted_bytes, include_k1pro)
    if any(st.state != "unpatched" for st in verify_statuses):
        raise PatchError("Post-revert verification failed: not all selected patches report 'unpatched'.")

    atomic_write_bytes(target, reverted_bytes)
    new_hash = sha256_bytes(target.read_bytes())
    print(f"Reverted {len(expected_bytes)} byte change(s).")
    print(f"Old SHA-256: {cur_hash}")
    print(f"New SHA-256: {new_hash}")
    for st in verify_statuses:
        print(f"  - {st.spec.patch_id}: state={st.state} VA={hex(st.va)} file_offset={hex(st.file_offset)}")
    return 0


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Anchor-verified patcher for StreamDock.exe mainland China language lock."
    )
    parser.add_argument(
        "--target",
        type=Path,
        default=DEFAULT_TARGET,
        help=f"Path to StreamDock.exe (default: {DEFAULT_TARGET})",
    )
    mode_group = parser.add_mutually_exclusive_group()
    mode_group.add_argument("--check", action="store_true", help="Inspect binary without modifying (default)")
    mode_group.add_argument("--apply", action="store_true", help="Apply patch to target executable")
    mode_group.add_argument("--revert", action="store_true", help="Revert patch on target executable")
    parser.add_argument(
        "--include-k1pro",
        action="store_true",
        help="Also include the SDSetting K1Pro Chinese-only dropdown patch",
    )
    parser.add_argument(
        "--from-backup",
        action="store_true",
        help="With --revert, restore directly from <target>.bak",
    )
    parser.add_argument(
        "--no-backup",
        action="store_true",
        help="With --apply, skip creating <target>.bak",
    )
    parser.add_argument(
        "--no-elevate",
        action="store_true",
        help="Do not automatically prompt for UAC elevation in --apply/--revert",
    )
    parser.add_argument(
        "--elevated-child",
        action="store_true",
        help=argparse.SUPPRESS,
    )
    parser.add_argument(
        "--output-log",
        type=Path,
        default=None,
        help=argparse.SUPPRESS,
    )
    return parser


class _TeeTextIO(io.TextIOBase):
    def __init__(self, primary: io.TextIOBase, log_file: io.TextIOBase) -> None:
        self._primary = primary
        self._log_file = log_file

    def write(self, s: str) -> int:
        self._primary.write(s)
        self._log_file.write(s)
        return len(s)

    def flush(self) -> None:
        self._primary.flush()
        self._log_file.flush()


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.from_backup and not args.revert:
        parser.error("--from-backup is only valid with --revert.")
    if args.no_backup and not args.apply:
        parser.error("--no-backup is only valid with --apply.")

    target: Path = args.target
    if not target.is_file():
        print(f"Error: target file not found: {target}", file=sys.stderr)
        return 1

    resolved_target = target.resolve()

    if (args.apply or args.revert) and os.name == "nt" and not args.no_elevate and not is_admin():
        if args.elevated_child:
            msg = "Error: UAC elevation failed; process is still not running as Administrator."
            if args.output_log is not None:
                args.output_log.write_text(msg + "\n", encoding="utf-8")
            print(msg, file=sys.stderr)
            return 1

        elevate_args = ["--target", str(resolved_target)]
        if args.apply:
            elevate_args.append("--apply")
        elif args.revert:
            elevate_args.append("--revert")
        if args.include_k1pro:
            elevate_args.append("--include-k1pro")
        if args.from_backup:
            elevate_args.append("--from-backup")
        if args.no_backup:
            elevate_args.append("--no-backup")

        tmp_fd, tmp_name = tempfile.mkstemp(prefix="streamdock_uac_", suffix=".log")
        os.close(tmp_fd)
        tmp_log = Path(tmp_name)
        try:
            rc = relaunch_elevated(elevate_args, tmp_log)
            log_text = tmp_log.read_text(encoding="utf-8", errors="replace") if tmp_log.is_file() else ""
            if log_text:
                dest = sys.stdout if rc == 0 else sys.stderr
                dest.write(log_text)
                if not log_text.endswith("\n"):
                    dest.write("\n")
            return rc
        except PatchError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
        finally:
            tmp_log.unlink(missing_ok=True)

    log_handle: io.TextIOBase | None = None
    orig_stdout, orig_stderr = sys.stdout, sys.stderr
    try:
        if args.output_log is not None:
            log_handle = open(args.output_log, "w", encoding="utf-8")
            sys.stdout = _TeeTextIO(orig_stdout, log_handle)
            sys.stderr = _TeeTextIO(orig_stderr, log_handle)

        if args.apply:
            return run_apply(resolved_target, include_k1pro=args.include_k1pro, no_backup=args.no_backup)
        if args.revert:
            return run_revert(resolved_target, include_k1pro=args.include_k1pro, from_backup=args.from_backup)
        return run_check(resolved_target, include_k1pro=args.include_k1pro)
    except PatchError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    finally:
        sys.stdout = orig_stdout
        sys.stderr = orig_stderr
        if log_handle is not None:
            log_handle.close()


if __name__ == "__main__":
    raise SystemExit(main())
