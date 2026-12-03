"""Unpack and repack the Debonosu PAK variant used by Kagura3."""

from __future__ import annotations

import argparse
import shutil
import stat
import struct
import sys
import tempfile
import zlib
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Iterator


HEADER = struct.Struct("<4sHHII")
INDEX_INFO = struct.Struct("<6I")
RECORD = struct.Struct("<3QI3Q")
DIRECTORY = 0x10
FILE = 0x20
WINDOWS_DEVICES = {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"} | {
    f"{prefix}{number}" for prefix in ("COM", "LPT") for number in "123456789¹²³"
}


class PakError(ValueError):
    pass


@dataclass
class Entry:
    name: str
    encoded_name: bytes
    flags: int
    times: tuple[int, int, int] = (0, 0, 0)
    offset: int = 0
    size: int = 0
    packed_size: int = 0
    children: tuple[Entry, ...] = ()

    @property
    def is_dir(self) -> bool:
        return bool(self.flags & DIRECTORY)


@dataclass
class Archive:
    prefix: bytes
    index: bytes
    packed_index: bytes
    data_start: int
    roots: tuple[Entry, ...]


def validate_name(name: str) -> None:
    if (
        not name
        or name[-1] in " ."
        or name.split(".", 1)[0].rstrip(" ").upper() in WINDOWS_DEVICES
        or any(char in '<>:"/\\|?*' or ord(char) < 32 for char in name)
    ):
        raise PakError(f"unsafe path component {name!r}")


def encode_name(name: str) -> bytes:
    validate_name(name)
    encoded = name.encode("cp932")
    if encoded.decode("cp932") != name:
        raise PakError(f"file name cannot round-trip through CP932: {name!r}")
    return encoded


def read_exact(stream: BinaryIO, size: int, label: str) -> bytes:
    data = stream.read(size)
    if len(data) != size:
        raise PakError(f"truncated {label}: expected {size} bytes, got {len(data)}")
    return data


def inflate(data: bytes, size: int, label: str) -> bytes:
    reader = zlib.decompressobj(-15)
    try:
        decoded = reader.decompress(data, size + 1)
    except zlib.error as exc:
        raise PakError(f"invalid raw DEFLATE in {label}: {exc}") from exc
    if len(decoded) != size or not reader.eof or reader.unused_data or reader.unconsumed_tail:
        raise PakError(f"DEFLATE length or stream boundary mismatch in {label} (expected {size} bytes)")
    return decoded


def deflate(data: bytes) -> bytes:
    writer = zlib.compressobj(level=6, wbits=-15)
    return writer.compress(data) + writer.flush()


def walk(entries: tuple[Entry, ...], parent: tuple[str, ...] = ()) -> Iterator[tuple[tuple[str, ...], Entry]]:
    for entry in entries:
        path = (*parent, entry.name)
        yield path, entry
        yield from walk(entry.children, path)


def single_root(entries: tuple[Entry, ...]) -> Entry | None:
    if len(entries) == 1 and entries[0].is_dir:
        return entries[0]
    return None


def read_archive(stream: BinaryIO) -> Archive:
    file_size = stream.seek(0, 2)
    stream.seek(0)
    header = read_exact(stream, HEADER.size, "PAK header")
    magic, info_offset, marker, reserved_a, reserved_b = HEADER.unpack(header)
    if magic != b"PAK\0":
        raise PakError("missing PAK signature")
    if info_offset < HEADER.size or marker != 6 or reserved_a or reserved_b:
        raise PakError("unsupported PAK header variant")
    padding = read_exact(stream, info_offset - HEADER.size, "header extension")
    info = read_exact(stream, INDEX_INFO.size, "index information")
    info_size, reserved, root_count, index_size, packed_size, tail = INDEX_INFO.unpack(info)
    data_start = info_offset + info_size + packed_size
    if info_size != INDEX_INFO.size or reserved or tail or data_start > file_size:
        raise PakError("invalid or unsupported index information")
    packed_index = read_exact(stream, packed_size, "compressed index")
    index = inflate(packed_index, index_size, "index")
    cursor = 0
    next_offset = 0

    def parse_entries(count: int, parent: str) -> tuple[Entry, ...]:
        nonlocal cursor, next_offset
        if count > (len(index) - cursor) // (RECORD.size + 2):
            raise PakError(f"impossible entry count in {parent} at index offset {cursor:#x}")
        entries = []
        seen = set()
        for _ in range(count):
            record_at = cursor
            name_start = cursor + RECORD.size
            name_end = index.find(b"\0", name_start)
            if name_end <= name_start:
                raise PakError(f"missing or empty entry name at index offset {record_at:#x}")
            encoded_name = index[name_start:name_end]
            name = encoded_name.decode("cp932")
            validate_name(name)
            path = f"{parent}/{name}"
            key = name.casefold()
            if key in seen:
                raise PakError(f"duplicate path {path}")
            seen.add(key)
            offset, size, stored, flags, created, accessed, modified = RECORD.unpack_from(index, cursor)
            cursor = name_end + 1
            entry = Entry(name, encoded_name, flags, (created, accessed, modified), offset, size, stored)
            if entry.is_dir:
                if offset or stored:
                    raise PakError(f"unexpected directory data fields in {path}")
                entry.children = parse_entries(size, path)
            else:
                if offset != next_offset or stored < 2 or data_start + offset + stored > file_size:
                    raise PakError(f"invalid or unsupported data range in {path} at index offset {record_at:#x}")
                if size > 0xFFFFFFFF or stored > 0xFFFFFFFF:
                    raise PakError(f"entry exceeds the 32-bit engine size limit: {path}")
                next_offset += stored
            entries.append(entry)
        return tuple(entries)

    roots = parse_entries(root_count, "")
    if cursor != len(index) or data_start + next_offset != file_size:
        raise PakError("unexpected bytes after the final index record or file stream")
    return Archive(header + padding, index, packed_index, data_start, roots)


def read_payload(stream: BinaryIO, archive: Archive, entry: Entry, name: str) -> bytes:
    stream.seek(archive.data_start + entry.offset)
    return read_exact(stream, entry.packed_size, name)


def ensure_new(path: Path) -> None:
    if path.exists() or path.is_symlink():
        raise PakError(f"output already exists: {path}")


def unpack(source: Path, output: Path, keep_root: bool) -> None:
    ensure_new(output)
    with source.open("rb") as stream:
        archive = read_archive(stream)
        root = None if keep_root else single_root(archive.roots)
        entries = root.children if root is not None else archive.roots
        output.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=output.parent, prefix=".pak-") as temp:
            staging = Path(temp) / "content"
            staging.mkdir()
            files = 0
            for path, entry in walk(entries):
                target = staging.joinpath(*path)
                if entry.is_dir:
                    target.mkdir()
                    continue
                label = "/".join(path)
                packed = read_payload(stream, archive, entry, label)
                target.write_bytes(inflate(packed, entry.size, label))
                files += 1
            ensure_new(output)
            staging.rename(output)
    print(f"Unpacked {files} files to {output}")


def scan(directory: Path) -> tuple[Entry, ...]:
    entries = []
    seen = set()
    for path in sorted(directory.iterdir(), key=lambda item: (item.name.casefold(), item.name)):
        name = path.name
        encoded = encode_name(name)
        key = name.casefold()
        if key in seen:
            raise PakError(f"duplicate path {path}")
        seen.add(key)
        metadata = path.lstat()
        if path.is_symlink() or getattr(metadata, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise PakError(f"cannot pack a symbolic link or reparse point: {path}")
        if stat.S_ISDIR(metadata.st_mode):
            entries.append(Entry(name, encoded, DIRECTORY, children=scan(path)))
        elif stat.S_ISREG(metadata.st_mode):
            entries.append(Entry(name, encoded, FILE))
        else:
            raise PakError(f"cannot pack this file type: {path}")
    return tuple(entries)


def check_layout(expected: tuple[Entry, ...], actual: tuple[Entry, ...]) -> None:
    before = {(path, entry.is_dir) for path, entry in walk(expected)}
    after = {(path, entry.is_dir) for path, entry in walk(actual)}
    if before == after:
        return
    differences = []
    for label, paths in (("missing", before - after), ("extra", after - before)):
        if paths:
            first, is_dir = min(paths)
            suffix = "/" if is_dir else ""
            differences.append(f"{len(paths)} {label}, first: {'/'.join(first)}{suffix}")
    raise PakError("template layout differs from input (" + "; ".join(differences) + ")")


def pack(source: Path, output: Path, template: Path | None, keep_root: bool, root_name: str | None) -> None:
    ensure_new(output)
    local_roots = scan(source)
    strip = 0
    files = reused = 0
    with ExitStack() as resources:
        original = resources.enter_context(template.open("rb")) if template is not None else None
        archive = read_archive(original) if original is not None else None
        if archive is not None:
            roots = archive.roots
            root = None if keep_root else single_root(roots)
            check_layout(root.children if root is not None else roots, local_roots)
            strip = int(root is not None)
            prefix = archive.prefix
        else:
            roots = local_roots
            if root_name is not None:
                roots = (Entry(root_name, encode_name(root_name), DIRECTORY, children=roots),)
                strip = 1
            prefix = HEADER.pack(b"PAK\0", HEADER.size, 6, 0, 0)

        output.parent.mkdir(parents=True, exist_ok=True)
        index = bytearray()
        temp = resources.enter_context(tempfile.TemporaryDirectory(dir=output.parent, prefix=".pak-"))
        temp_path = Path(temp)
        with (temp_path / "payload").open("w+b") as payload:
            for path, entry in walk(roots):
                if entry.is_dir:
                    index.extend(RECORD.pack(0, len(entry.children), 0, entry.flags, *entry.times))
                else:
                    local = source.joinpath(*path[strip:])
                    if local.stat().st_size > 0xFFFFFFFF:
                        raise PakError(f"file exceeds the 32-bit engine size limit: {local}")
                    data = local.read_bytes()
                    packed = None
                    if archive is not None and original is not None and len(data) == entry.size:
                        name = "/".join(path)
                        candidate = read_payload(original, archive, entry, name)
                        if inflate(candidate, entry.size, name) == data:
                            packed = candidate
                            reused += 1
                    if packed is None:
                        packed = deflate(data)
                    if len(data) > 0xFFFFFFFF or len(packed) > 0xFFFFFFFF:
                        raise PakError(f"entry exceeds the 32-bit engine size limit: {local}")
                    index.extend(RECORD.pack(payload.tell(), len(data), len(packed), entry.flags, *entry.times))
                    payload.write(packed)
                    files += 1
                index.extend(entry.encoded_name)
                index.append(0)

            packed_index = archive.packed_index if archive is not None and index == archive.index else deflate(index)
            info = INDEX_INFO.pack(INDEX_INFO.size, 0, len(roots), len(index), len(packed_index), 0)
            staging = temp_path / "archive.pak"
            with staging.open("wb") as dest:
                dest.write(prefix)
                dest.write(info)
                dest.write(packed_index)
                payload.seek(0)
                shutil.copyfileobj(payload, dest, 1024 * 1024)
        ensure_new(output)
        staging.rename(output)
    print(f"Packed {files} files to {output} ({reused} original streams reused)")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    extract = commands.add_parser("unpack", help="extract an archive into a new directory")
    extract.add_argument("archive", type=Path)
    extract.add_argument("output", type=Path)
    extract.add_argument("--keep-root", action="store_true", help="retain a lone top-level archive directory")
    build = commands.add_parser("pack", help="write a new archive from a directory")
    build.add_argument("input", type=Path)
    build.add_argument("output", type=Path)
    mode = build.add_mutually_exclusive_group()
    mode.add_argument("--template", type=Path, help="preserve the index layout, metadata, and unchanged streams")
    mode.add_argument("--root-name", help="create a named top-level directory when building without a template")
    build.add_argument("--keep-root", action="store_true", help="input includes the template's lone top-level directory")
    args = parser.parse_args()
    try:
        if args.command == "unpack":
            unpack(args.archive, args.output, args.keep_root)
        else:
            if args.keep_root and args.template is None:
                parser.error("pack --keep-root requires --template")
            pack(args.input, args.output, args.template, args.keep_root, args.root_name)
    except (OSError, PakError, UnicodeError, RecursionError, OverflowError, struct.error) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
