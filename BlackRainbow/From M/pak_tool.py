#!/usr/bin/env python3
"""Unpack and repack the FromM msp.pak scene archive."""

import argparse
import hashlib
import json
import re
import struct
import tempfile
from pathlib import Path


HEADER_WORD = 0x8492E36F  # Observed in this format, preserved on repack.
ARCHIVE_HEADER = struct.Struct("<II")
U32 = struct.Struct("<I")
SCENE_HEADER_SIZE = 0x48
SCENE_SIZE_OFFSET = 0x40
RECORD_SIZE = 0x2C
PAYLOAD_OPS = frozenset((8, 9, 10, 11, 13, 32, 34))
MAX_ARCHIVE_SIZE = 0x7FFFFFFF  # 32-bit signed SetFilePointer in fromm.exe.
FORMAT = "fromm-msp-v1"
MANIFEST = "manifest.json"
ILLEGAL_FILENAME_CHARS = re.compile(r'[<>:"/\\|?*\x00-\x1f\x7f]')


def ror2(value):
    return (value >> 2) | ((value << 6) & 0xFF)


def rol2(value):
    return ((value << 2) & 0xFF) | (value >> 6)


DECODE = bytes(ror2(value ^ 0x9C) for value in range(256))
ENCODE = bytes(rol2(value) ^ 0x9C for value in range(256))


class PakError(ValueError):
    pass


def scene_string(raw):
    """CP932 is used for display only. The full scene file keeps the raw bytes."""
    return raw.split(b"\0", 1)[0].decode("cp932", errors="backslashreplace")


def scene_filename(index):
    """Match GARbro's extensionless, zero-based MSP entry names."""
    return f"msp#{index:04d}"


def scene_record_count(scene, label, *, check_size):
    if len(scene) < SCENE_HEADER_SIZE:
        raise PakError(f"{label}: truncated 0x48-byte scene header")
    body_size, count = ARCHIVE_HEADER.unpack_from(scene, SCENE_SIZE_OFFSET)
    actual_size = len(scene) - SCENE_HEADER_SIZE
    if check_size and body_size != actual_size:
        raise PakError(f"{label}: scene size field {body_size} != {actual_size}")
    if count > actual_size // RECORD_SIZE:
        raise PakError(f"{label}: record count {count} cannot fit in {actual_size} bytes")

    pos = SCENE_HEADER_SIZE
    for index in range(count):
        if len(scene) - pos < RECORD_SIZE:
            raise PakError(f"{label}: record {index} header truncated at +0x{pos:X}")
        opcode, size = ARCHIVE_HEADER.unpack_from(scene, pos)
        pos += RECORD_SIZE
        if opcode in PAYLOAD_OPS:
            if size > len(scene) - pos:
                raise PakError(f"{label}: record {index} (op {opcode:#x}) payload overruns at +0x{pos:X}")
            pos += size
    if pos != len(scene):
        raise PakError(f"{label}: {len(scene) - pos} unparsed bytes at +0x{pos:X}")
    return count


def read_archive(path):
    if path.stat().st_size > MAX_ARCHIVE_SIZE:
        raise PakError("archive exceeds the game's signed 32-bit seek range")
    data = path.read_bytes()
    if len(data) < ARCHIVE_HEADER.size:
        raise PakError("truncated archive header")
    word, count = ARCHIVE_HEADER.unpack_from(data)
    if word != HEADER_WORD:
        raise PakError(f"unsupported archive header 0x{word:08X}, expected 0x{HEADER_WORD:08X}")
    base = ARCHIVE_HEADER.size + U32.size * count
    if base > len(data):
        raise PakError("truncated offset table")

    data_size = len(data) - base
    offsets = [item[0] for item in U32.iter_unpack(memoryview(data)[ARCHIVE_HEADER.size:base])]
    offsets.append(data_size)
    if offsets[0] != 0:
        raise PakError("first scene offset must be 0 (or data section empty for zero scenes)")
    entries = []
    for index, (start, end) in enumerate(zip(offsets, offsets[1:])):
        if not (start < end <= data_size):
            raise PakError(f"scene {index}: invalid archive range [{start:#x}, {end:#x})")
        scene = data[base + start:base + end].translate(DECODE)
        label = f"scene {index} at archive offset 0x{base + start:X}"
        records = scene_record_count(scene, label, check_size=True)
        name = scene_string(scene[:0x20])
        meta = {
            "index": index,
            "file": scene_filename(index),
            "name": name,
            "voice_archive": scene_string(scene[0x20:0x40]),
            "archive_offset": base + start,
            "size": len(scene),
            "records": records,
        }
        entries.append((meta, scene))
    return entries, hashlib.sha256(data).hexdigest()


def unpack(archive, output):
    entries, original_hash = read_archive(archive)
    if output.exists() or output.is_symlink():
        raise PakError(f"output directory already exists: {output}")
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".msp-", dir=output.parent) as temp:
        staging = Path(temp) / "unpacked"
        staging.mkdir()
        for meta, scene in entries:
            (staging / meta["file"]).write_bytes(scene)
        manifest = {"format": FORMAT, "source_sha256": original_hash,
                    "entries": [meta for meta, _ in entries]}
        (staging / MANIFEST).write_text(
            json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        staging.rename(output.absolute())
    print(f"Unpacked {len(entries)} scenes, {sum(meta['records'] for meta, _ in entries)} records.")


def repack(directory, output):
    directory = directory.resolve(strict=True)
    manifest = json.loads((directory / MANIFEST).read_text(encoding="utf-8"))
    if not isinstance(manifest, dict) or manifest.get("format") != FORMAT:
        raise PakError(f"invalid {MANIFEST} format")
    entries = manifest.get("entries")
    if not isinstance(entries, list):
        raise PakError(f"missing entries list in {MANIFEST}")
    base = ARCHIVE_HEADER.size + U32.size * len(entries)
    if base > MAX_ARCHIVE_SIZE:
        raise PakError("offset table exceeds the game's signed 32-bit seek range")

    offsets = bytearray()
    bodies = []
    pos = 0
    for index, meta in enumerate(entries):
        if not isinstance(meta, dict) or meta.get("index") != index:
            raise PakError(f"manifest entries must be in their numbered order (expected {index})")
        filename = meta.get("file")
        # Accept old manifests so previously extracted scenes can still be repacked.
        legacy_filename = (
            isinstance(filename, str)
            and filename.startswith(f"{index:04d}_")
            and filename.endswith(".msp")
            and not ILLEGAL_FILENAME_CHARS.search(filename)
        )
        if filename != scene_filename(index) and not legacy_filename:
            raise PakError(f"invalid scene filename for entry {index}: {filename!r}")
        path = (directory / filename).resolve(strict=True)
        if path.parent != directory:
            raise PakError(f"scene file resolves outside the unpack directory: {filename!r}")
        scene = bytearray(path.read_bytes())
        if base + pos + len(scene) > MAX_ARCHIVE_SIZE:
            raise PakError("repacked archive exceeds the game's signed 32-bit seek range")
        scene_record_count(scene, filename, check_size=False)
        U32.pack_into(scene, SCENE_SIZE_OFFSET, len(scene) - SCENE_HEADER_SIZE)
        offsets.extend(U32.pack(pos))
        bodies.append(scene.translate(ENCODE))
        pos += len(scene)

    output.parent.mkdir(parents=True, exist_ok=True)
    stream = output.open("xb")
    try:
        with stream:
            stream.write(ARCHIVE_HEADER.pack(HEADER_WORD, len(entries)))
            stream.write(offsets)
            stream.writelines(bodies)
    except BaseException:
        output.unlink(missing_ok=True)
        raise
    print(f"Repacked {len(entries)} scenes, {base + pos} bytes.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    extract = commands.add_parser("unpack", help="extract decrypted scenes as msp#0000, msp#0001, ... with a manifest")
    extract.add_argument("archive", type=Path)
    extract.add_argument("directory", type=Path)
    pack = commands.add_parser("pack", help="re-encrypt scenes and rebuild the archive")
    pack.add_argument("directory", type=Path)
    pack.add_argument("archive", type=Path)
    args = parser.parse_args()
    try:
        if args.command == "unpack":
            unpack(args.archive, args.directory)
        else:
            repack(args.directory, args.archive)
    except (OSError, ValueError) as exc:
        parser.exit(1, f"pak_tool: {exc}\n")


if __name__ == "__main__":
    main()
