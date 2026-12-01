"""ANOS4 DMKHARC PAK unpacker and packer (Python 3.10+, standard library)."""

import argparse
import hashlib
import json
import os
import re
import struct
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path, PureWindowsPath
from typing import BinaryIO

MAGIC = b"DMKHARC\0"
HEADER = struct.Struct("<8sII")
SPAN = struct.Struct("<II")
COMP_HEADER = struct.Struct("<4sI")
DIMG_HEADER_SIZE = 32
WINDOW_SIZE = 4096
WINDOW_MASK = WINDOW_SIZE - 1
MAX_MATCH = 18
WINDOW_START = WINDOW_SIZE - MAX_MATCH
INT32_MAX = 0x7FFFFFFF  # Engine uses a 32-bit SetFilePointer distance.
MANIFEST = "_anos4_manifest.json"


class PakError(ValueError):
    pass


@dataclass(frozen=True)
class Entry:
    name: bytes
    offset: int
    size: int


def archive_name(filename: str) -> str:
    # The engine opens the name from its uppercase PAK table, even on Windows.
    if not re.fullmatch(r"[A-Za-z0-9_.-]+\.pak", filename, re.IGNORECASE | re.ASCII):
        raise PakError(f"expected an ASCII PAK basename, got {filename!r}")
    return filename.upper()


def make_key(filename: str) -> bytes:
    # ANOS4.EXE sub_43AF40. The EXE uses the requested archive basename.
    state = 137 * sum(archive_name(filename).encode("ascii"))
    key = bytearray()
    for _ in range(256):
        key.append(state & 0xFF)
        feedback = ((state >> 29) ^ (state >> 17)) & 1
        state = ((state << 1) | feedback) & 0xFFFFFFFF
    return bytes(key)


def xor_bytes(data: bytes, key: bytes, start: int = 0) -> bytes:
    # ANOS4.EXE sub_43AB50. Only the header starts at key index 0xF0.
    if start:
        key = key[start:] + key[:start]
    blocks, tail = divmod(len(data), len(key))
    mask = key * blocks + key[:tail]
    return (int.from_bytes(data, "little") ^ int.from_bytes(mask, "little")).to_bytes(
        len(data), "little"
    )


def sha256_file(stream: BinaryIO) -> str:
    stream.seek(0)
    digest = hashlib.sha256()
    for data in iter(lambda: stream.read(1024 * 1024), b""):
        digest.update(data)
    return digest.hexdigest()


def read_exact(stream: BinaryIO, size: int) -> bytes:
    data = stream.read(size)
    if len(data) != size:
        raise PakError(f"short read, expected {size} bytes and found {len(data)}")
    return data


def read_directory(stream: BinaryIO, key: bytes) -> list[Entry]:
    # ANOS4.EXE sub_43C010. Directory order and payload order can differ.
    file_size = stream.seek(0, os.SEEK_END)
    stream.seek(0)
    magic, count, directory_at = HEADER.unpack(xor_bytes(read_exact(stream, HEADER.size), key, 0xF0))
    if magic != MAGIC:
        raise PakError("DMKHARC signature mismatch (check the archive name or --key-name)")
    if not HEADER.size <= directory_at < file_size <= INT32_MAX:
        raise PakError("invalid directory offset or archive length")
    directory_size = file_size - directory_at
    if not 0 < count <= directory_size // (2 + SPAN.size):
        raise PakError("invalid entry count")
    stream.seek(directory_at)
    directory = xor_bytes(read_exact(stream, directory_size), key)
    entries = []
    names = set()
    cursor = 0
    for index in range(count):
        end = directory.find(b"\0", cursor)
        if end <= cursor or end + 1 + SPAN.size > directory_size:
            raise PakError(f"invalid directory record #{index}")
        name = directory[cursor:end]
        offset, size = SPAN.unpack_from(directory, end + 1)
        if name in names or not (HEADER.size <= offset < offset + size <= directory_at):
            raise PakError(f"duplicate name or invalid payload range for entry #{index}")
        names.add(name)
        entries.append(Entry(name, offset, size))
        cursor = end + 1 + SPAN.size
    if cursor != directory_size:
        raise PakError("unexpected trailing bytes in the directory")
    by_offset = sorted(entries, key=lambda entry: entry.offset)
    for first, second in zip(by_offset, by_offset[1:]):
        if first.offset + first.size > second.offset:
            raise PakError("overlapping payload ranges")
    return entries


def decode_comp(data: bytes) -> bytes:
    # ANOS4.EXE sub_43C830. Prefix the output with the initialized ring bytes
    # so copies can use output positions, including wraparound and overlap.
    if len(data) < COMP_HEADER.size:
        raise PakError("truncated COMP header")
    magic, size = COMP_HEADER.unpack_from(data)
    if magic != b"COMP" or size > (len(data) - COMP_HEADER.size) * 9:
        raise PakError("invalid COMP signature or decoded size")
    output = bytearray(WINDOW_START + size)
    end = len(output)
    write = WINDOW_START
    read = COMP_HEADER.size
    while write < end:
        if read == len(data):
            raise PakError("truncated COMP control byte")
        flags = data[read]
        read += 1
        if flags == 0xFF:
            length = min(end - write, 8)
            if read + length > len(data):
                raise PakError("truncated COMP literals")
            output[write:write + length] = data[read:read + length]
            write += length
            read += length
            continue
        for bit in range(8):
            if flags & (1 << bit):
                if read == len(data):
                    raise PakError("truncated COMP literal")
                output[write] = data[read]
                write += 1
                read += 1
            else:
                if read + 2 > len(data):
                    raise PakError("truncated COMP match")
                low, high = data[read], data[read + 1]
                read += 2
                length = (high & 0xF) + 3
                ring_offset = low | ((high & 0xF0) << 4)
                distance = ((write - ring_offset) & WINDOW_MASK) or WINDOW_SIZE
                source = write - distance
                if source < 0 or write + length > end:
                    raise PakError("invalid COMP match range")
                if distance >= length:
                    copied = output[source:source + length]
                else:
                    repeat, tail = divmod(length, distance)
                    seed = output[source:write]
                    copied = seed * repeat + seed[:tail]
                output[write:write + length] = copied
                write += length
            if write == end:
                break
    if read != len(data):
        raise PakError("unexpected trailing bytes in COMP stream")
    return bytes(memoryview(output)[WINDOW_START:])


def encode_comp(data: bytes) -> bytes:
    # Search a sliding window for a previous three-byte prefix. Look ahead
    # into a match when it overlaps the write head, as the decoder copies one
    # byte at a time. Ring coordinates are measured from the 0xFEE start.
    size = len(data)
    if size > INT32_MAX:
        raise PakError("decoded COMP entry is too large")
    packed = bytearray(COMP_HEADER.pack(b"COMP", size))
    cursor = 0
    while cursor < size:
        flag_at = len(packed)
        packed.append(0)
        flags = 0
        for bit in range(8):
            remaining = size - cursor
            if not remaining:
                break
            limit = min(MAX_MATCH, remaining)
            match = -1
            if limit >= 3:
                match = data.rfind(data[cursor:cursor + 3], max(0, cursor - WINDOW_SIZE), cursor + 2)
            if match < 0:
                flags |= 1 << bit
                packed.append(data[cursor])
                cursor += 1
                continue
            if data[match:match + limit] == data[cursor:cursor + limit]:
                length = limit
            else:
                length = 3
                while length < limit and data[match + length] == data[cursor + length]:
                    length += 1
            ring_offset = (match + WINDOW_START) & WINDOW_MASK
            packed.append(ring_offset & 0xFF)
            packed.append(((ring_offset >> 4) & 0xF0) | (length - 3))
            cursor += length
        packed[flag_at] = flags
    return bytes(packed)


def check_dimg(data: bytes) -> None:
    if len(data) < DIMG_HEADER_SIZE or not data.startswith(b"DIMG"):
        raise PakError("expected the original 32-byte DIMG header before its decoded pixels")
    width, height = struct.unpack_from("<II", data, 4)
    frames, = struct.unpack_from("<I", data, 28)
    if not (width and height and frames) or len(data) - DIMG_HEADER_SIZE != width * height * frames * 4:
        raise PakError("DIMG payload length does not match width × height × frames × 4")


def decode_entry(data: bytes) -> tuple[str, bytes]:
    if data.startswith(b"COMP"):
        return "COMP", decode_comp(data)
    if data.startswith(b"DIMG"):
        decoded = data[:DIMG_HEADER_SIZE] + decode_comp(data[DIMG_HEADER_SIZE:])
        check_dimg(decoded)
        return "DIMG", decoded
    return "raw", data


def encode_entry(kind: str, data: bytes) -> bytes:
    if kind == "COMP":
        return encode_comp(data)
    if kind == "DIMG":
        check_dimg(data)
        return data[:DIMG_HEADER_SIZE] + encode_comp(data[DIMG_HEADER_SIZE:])
    if kind == "raw" and data and not data.startswith((b"COMP", b"DIMG")):
        return data
    raise PakError(f"invalid entry data for {kind!r}")


def safe_filename(name: str) -> bool:
    return bool(
        name and not name.endswith((" ", "."))
        and not any(ch in '<>:"/\\|?*' or ord(ch) < 32 for ch in name)
        and not PureWindowsPath(name).is_reserved()
    )


def extract_name(raw_name: bytes, index: int, used: set[str]) -> str:
    try:
        name = raw_name.decode("cp932")
    except UnicodeDecodeError:
        name = ""
    if not safe_filename(name) or name.casefold() in used:
        suffix = raw_name.rsplit(b".", 1)[-1]
        suffix = "." + suffix.decode("ascii") if re.fullmatch(rb"[a-zA-Z0-9]{1,8}", suffix) else ".bin"
        name = f"__anos4_entry_{index:04d}{suffix}"
        while name.casefold() in used:
            name = "_" + name
    used.add(name.casefold())
    return name


def require_new(path: Path) -> None:
    if path.exists() or path.is_symlink():
        raise PakError(f"output already exists: {path}")


def unpack(archive: Path, destination: Path, key_name: str | None) -> None:
    require_new(destination)
    key_name = archive_name(key_name or archive.name)
    key = make_key(key_name)
    destination.parent.mkdir(parents=True, exist_ok=True)
    with archive.open("rb") as stream, tempfile.TemporaryDirectory(dir=destination.parent) as tmp:
        entries = read_directory(stream, key)
        digest = sha256_file(stream)
        staging = Path(tmp) / "unpacked"
        staging.mkdir()
        manifest_entries = []
        used_names = {MANIFEST.casefold()}
        total = 0
        for index, entry in enumerate(entries):
            filename = extract_name(entry.name, index, used_names)
            stream.seek(entry.offset)
            try:
                kind, decoded = decode_entry(xor_bytes(read_exact(stream, entry.size), key))
            except PakError as exc:
                raise PakError(f"{filename}: {exc}") from exc
            (staging / filename).write_bytes(decoded)
            manifest_entries.append({
                "name_hex": entry.name.hex(), "file": filename, "format": kind,
                "offset": entry.offset, "stored_size": entry.size,
                "sha256": hashlib.sha256(decoded).hexdigest(),
            })
            total += len(decoded)
        (staging / MANIFEST).write_text(json.dumps({
            "format": "ANOS4 DMKHARC", "version": 1, "key_name": key_name,
            "archive_sha256": digest, "entries": manifest_entries,
        }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        require_new(destination)
        staging.rename(destination)
    print(f"Unpacked {len(entries)} entries ({total:,} decoded bytes) to {destination}")


def pack_entries(
    source: Path, out: BinaryIO, manifest: dict, key: bytes, original: BinaryIO | None,
) -> tuple[int, int]:
    records = manifest["entries"]
    if not records or not isinstance(records, list):
        raise PakError("manifest must contain a nonempty entry list")
    original_key = make_key(manifest["key_name"])
    if original is not None:
        if sha256_file(original) != manifest["archive_sha256"]:
            raise PakError("--original SHA-256 differs from the archive recorded in the manifest")
        lookup = {entry.name: entry for entry in read_directory(original, original_key)}
    out.write(b"\0" * HEADER.size)
    names = set()
    files = {MANIFEST.casefold()}
    spans = {}
    reused = 0
    for record in sorted(records, key=lambda record: record["offset"]):
        name = bytes.fromhex(record["name_hex"])
        filename = record["file"]
        if not name or b"\0" in name or name in names:
            raise PakError(f"invalid or duplicate raw archive name for {filename!r}")
        if not safe_filename(filename) or filename.casefold() in files:
            raise PakError(f"invalid or duplicate local filename {filename!r}")
        member = source / filename
        if member.resolve().parent != source:
            raise PakError(f"entry resolves outside the input directory: {filename!r}")
        names.add(name)
        files.add(filename.casefold())
        data = member.read_bytes()
        try:
            entry = lookup.get(name) if original is not None else None
            if (entry is not None and entry.offset == record["offset"] and entry.size == record["stored_size"]
                    and hashlib.sha256(data).hexdigest() == record["sha256"]):
                original.seek(entry.offset)
                encrypted = read_exact(original, entry.size)
                if original_key != key:
                    encrypted = xor_bytes(xor_bytes(encrypted, original_key), key)
                reused += 1
            else:
                encrypted = xor_bytes(encode_entry(record["format"], data), key)
        except PakError as exc:
            raise PakError(f"{filename}: {exc}") from exc
        offset = out.tell()
        if offset + len(encrypted) > INT32_MAX:
            raise PakError("archive exceeds 32-bit engine file offsets")
        out.write(encrypted)
        spans[name] = SPAN.pack(offset, len(encrypted))
    directory_at = out.tell()
    directory = b"".join(name + b"\0" + spans[name] for name in (
        bytes.fromhex(record["name_hex"]) for record in records
    ))
    if directory_at + len(directory) > INT32_MAX:
        raise PakError("archive including its directory exceeds the engine file size limit")
    out.write(xor_bytes(directory, key))
    out.seek(0)
    out.write(xor_bytes(HEADER.pack(MAGIC, len(records), directory_at), key, 0xF0))
    return len(records), reused


def pack(source: Path, archive: Path, original: Path | None, key_name: str | None) -> None:
    require_new(archive)
    source = source.resolve()
    manifest = json.loads((source / MANIFEST).read_text(encoding="utf-8"))
    if manifest.get("format") != "ANOS4 DMKHARC" or manifest.get("version") != 1:
        raise PakError("unsupported manifest format or version")
    key_name = archive_name(key_name or manifest["key_name"])
    key = make_key(key_name)
    archive.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=archive.parent) as tmp:
        staging = Path(tmp) / "archive.pak"
        with staging.open("wb") as out:
            if original is None:
                count, reused = pack_entries(source, out, manifest, key, None)
            else:
                with original.open("rb") as original_file:
                    count, reused = pack_entries(source, out, manifest, key, original_file)
        require_new(archive)
        staging.rename(archive)
    print(f"Packed {count} entries to {archive} (engine name: {key_name}, original streams reused: {reused})")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    unpack_parser = commands.add_parser("unpack", help="decrypt and decompress a DMKHARC archive")
    unpack_parser.add_argument("archive", type=Path)
    unpack_parser.add_argument("directory", type=Path)
    unpack_parser.add_argument("--key-name", help="PAK basename when the input file was renamed")
    pack_parser = commands.add_parser("pack", help="compress and encrypt a directory from unpack")
    pack_parser.add_argument("directory", type=Path)
    pack_parser.add_argument("archive", type=Path)
    pack_parser.add_argument("--original", type=Path, help="reuse unchanged streams from this original PAK")
    pack_parser.add_argument("--key-name", help="engine PAK basename, defaults to the name in the manifest")
    args = parser.parse_args()
    try:
        if args.command == "unpack":
            unpack(args.archive, args.directory, args.key_name)
        else:
            pack(args.directory, args.archive, args.original, args.key_name)
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
