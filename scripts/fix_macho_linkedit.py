#!/usr/bin/env python3
"""Repair an ld-produced Mach-O whose LINKEDIT string pool is not 8-byte aligned."""

from __future__ import annotations

import argparse
import os
import stat
import struct
import subprocess
import tempfile
from pathlib import Path


LC_SYMTAB = 0x2
LC_DYSYMTAB = 0xB
LC_SEGMENT_64 = 0x19
LC_CODE_SIGNATURE = 0x1D
LC_SEGMENT_SPLIT_INFO = 0x1E
LC_DYLD_INFO = 0x22
LC_FUNCTION_STARTS = 0x26
LC_DATA_IN_CODE = 0x29
LC_DYLIB_CODE_SIGN_DRS = 0x2B
LC_LINKER_OPTIMIZATION_HINT = 0x2E
LC_ATOM_INFO = 0x36
LC_DYLD_INFO_ONLY = 0x80000022
LC_DYLD_EXPORTS_TRIE = 0x80000033
LC_DYLD_CHAINED_FIXUPS = 0x80000034
MH_MAGIC_64 = 0xFEEDFACF
CPU_TYPE_ARM64 = 0x0100000C
_LINKEDIT_DATA_COMMANDS = {
    LC_CODE_SIGNATURE,
    LC_SEGMENT_SPLIT_INFO,
    LC_FUNCTION_STARTS,
    LC_DATA_IN_CODE,
    LC_DYLIB_CODE_SIGN_DRS,
    LC_LINKER_OPTIMIZATION_HINT,
    LC_ATOM_INFO,
    LC_DYLD_EXPORTS_TRIE,
    LC_DYLD_CHAINED_FIXUPS,
}


def _parse_commands(data: bytes, path: Path) -> tuple[int, int, int, list[tuple[int, int, int]]]:
    if len(data) < 32 or struct.unpack_from("<I", data)[0] != MH_MAGIC_64:
        raise ValueError(f"{path}: expected a little-endian 64-bit Mach-O")

    cputype = struct.unpack_from("<I", data, 4)[0]
    ncmds = struct.unpack_from("<I", data, 16)[0]
    offset = 32
    symtab_command = None
    linkedit_command = None
    commands: list[tuple[int, int, int]] = []

    for _ in range(ncmds):
        if offset + 8 > len(data):
            raise ValueError(f"{path}: truncated Mach-O load command header")
        command, command_size = struct.unpack_from("<II", data, offset)
        if command_size < 8 or offset + command_size > len(data):
            raise ValueError(f"{path}: invalid Mach-O load command")
        commands.append((command, offset, command_size))
        if command == LC_SYMTAB:
            if command_size < 24:
                raise ValueError(f"{path}: truncated LC_SYMTAB command")
            symtab_command = offset
        elif command == LC_SEGMENT_64:
            if command_size < 72:
                raise ValueError(f"{path}: truncated LC_SEGMENT_64 command")
            segment_name = bytes(data[offset + 8 : offset + 24]).rstrip(b"\0")
            if segment_name == b"__LINKEDIT":
                linkedit_command = offset
        offset += command_size

    if symtab_command is None or linkedit_command is None:
        raise ValueError(f"{path}: missing LC_SYMTAB or __LINKEDIT")

    return cputype, symtab_command, linkedit_command, commands


def _validate_no_trailing_payloads(
    data: bytes, commands: list[tuple[int, int, int]], string_offset: int, path: Path
) -> None:
    for command, offset, size in commands:
        if command in _LINKEDIT_DATA_COMMANDS and size >= 16:
            dataoff, datasize = struct.unpack_from("<II", data, offset + 8)
            if datasize > 0 and dataoff + datasize > string_offset:
                raise ValueError(
                    f"{path}: LINKEDIT payload (cmd {command:#x} at {dataoff:#x}+{datasize:#x}) "
                    f"overlaps or lies after string table ({string_offset:#x})"
                )
        elif command == LC_SYMTAB and size >= 24:
            symoff, nsyms = struct.unpack_from("<II", data, offset + 8)
            if nsyms > 0 and symoff + nsyms * 16 > string_offset:
                raise ValueError(
                    f"{path}: LC_SYMTAB symbol table at {symoff:#x} overlaps or lies after "
                    f"string table ({string_offset:#x})"
                )
        elif command in (LC_DYLD_INFO, LC_DYLD_INFO_ONLY) and size >= 48:
            for off_field, size_field in ((8, 12), (16, 20), (24, 28), (32, 36), (40, 44)):
                table_off, table_size = struct.unpack_from("<II", data, offset + off_field)
                if table_size > 0 and table_off + table_size > string_offset:
                    raise ValueError(
                        f"{path}: LC_DYLD_INFO payload at {table_off:#x}+{table_size:#x} "
                        f"overlaps or lies after string table ({string_offset:#x})"
                    )
        elif command == LC_DYSYMTAB and size >= 80:
            # Check toc / modtab / extrefsym / indirectsym / extrel / locrel pairs when non-empty.
            for off_field, count_field in (
                (32, 36),
                (40, 44),
                (48, 52),
                (56, 60),
                (64, 68),
                (72, 76),
            ):
                table_off = struct.unpack_from("<I", data, offset + off_field)[0]
                table_cnt = struct.unpack_from("<I", data, offset + count_field)[0]
                if table_cnt > 0 and table_off >= string_offset:
                    raise ValueError(
                        f"{path}: LC_DYSYMTAB table at {table_off:#x} lies at or after "
                        f"string table ({string_offset:#x})"
                    )


def repair(path: Path) -> bool:
    path = path.resolve()
    raw = path.read_bytes()
    _, symtab_command, _, initial_commands = _parse_commands(raw, path)
    string_offset = struct.unpack_from("<I", raw, symtab_command + 16)[0]
    padding = (-string_offset) % 8
    if padding == 0:
        return False
    has_signature = any(cmd == LC_CODE_SIGNATURE for cmd, _, _ in initial_commands)

    # Work on a same-directory temporary copy so an interrupted run or failed
    # codesign never leaves the target dylib corrupt or unsigned.
    fd, temp_name = tempfile.mkstemp(prefix=".macho-repair-", suffix=".tmp", dir=path.parent)
    os.close(fd)
    temp_path = Path(temp_name)
    try:
        temp_path.write_bytes(raw)
        if has_signature:
            # Removing the signature also removes LC_CODE_SIGNATURE and truncates its
            # blob, making the string table the final LINKEDIT payload to adjust.
            subprocess.run(
                ["codesign", "--remove-signature", str(temp_path)],
                check=True,
                stdout=subprocess.DEVNULL,
            )
        data = bytearray(temp_path.read_bytes())
        cputype, symtab_command, linkedit_command, commands = _parse_commands(data, path)

        string_offset, string_size = struct.unpack_from("<II", data, symtab_command + 16)
        padding = (-string_offset) % 8
        if padding == 0:
            return False
        if string_offset > len(data):
            raise ValueError(f"{path}: LC_SYMTAB stroff ({string_offset:#x}) exceeds file size")
        if string_offset + padding > 0xFFFFFFFF:
            raise ValueError(f"{path}: padded LC_SYMTAB stroff overflows 32-bit offset")
        linkedit_fileoff = struct.unpack_from("<Q", data, linkedit_command + 40)[0]
        linkedit_filesize = struct.unpack_from("<Q", data, linkedit_command + 48)[0]
        if not (
            linkedit_fileoff <= string_offset
            and string_offset + string_size <= linkedit_fileoff + linkedit_filesize
        ):
            raise ValueError(
                f"{path}: LC_SYMTAB string table ({string_offset:#x}+{string_size:#x}) lies outside __LINKEDIT "
                f"({linkedit_fileoff:#x}..{linkedit_fileoff + linkedit_filesize:#x})"
            )
        _validate_no_trailing_payloads(data, commands, string_offset, path)

        struct.pack_into("<I", data, symtab_command + 16, string_offset + padding)
        linkedit_vmsize = struct.unpack_from("<Q", data, linkedit_command + 32)[0]
        new_filesize = linkedit_filesize + padding
        struct.pack_into("<Q", data, linkedit_command + 48, new_filesize)
        if new_filesize > linkedit_vmsize:
            page_size = 0x4000 if cputype == CPU_TYPE_ARM64 else 0x1000
            new_vmsize = ((new_filesize + page_size - 1) // page_size) * page_size
            struct.pack_into("<Q", data, linkedit_command + 32, new_vmsize)

        data[string_offset:string_offset] = bytes(padding)
        temp_path.write_bytes(data)

        subprocess.run(
            ["codesign", "--force", "--sign", "-", str(temp_path)],
            check=True,
            stdout=subprocess.DEVNULL,
        )
        temp_path.chmod(stat.S_IMODE(path.stat().st_mode))
        os.replace(temp_path, path)
    finally:
        temp_path.unlink(missing_ok=True)
    return True


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("dylib", type=Path)
    args = parser.parse_args()
    changed = repair(args.dylib)
    print(f"{'repaired' if changed else 'already aligned'}: {args.dylib}")


if __name__ == "__main__":
    main()
