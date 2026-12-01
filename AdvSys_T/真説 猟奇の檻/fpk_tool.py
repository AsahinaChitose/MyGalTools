#!/usr/bin/env python3
"""Read/write AdvSys_T MFWY FPK archives, including the GR2/*Pola entry codec.

The FPK directory itself is not compressed or encrypted. GR2 payloads beginning
with *Pola* use the game's separate LZSS stream; unpack decodes these by default
and pack re-encodes edited decoded entries.
"""
from __future__ import annotations

import argparse
import array
import hashlib
import json
import shutil
import struct
import sys
from dataclasses import dataclass
from itertools import product
from pathlib import Path, PureWindowsPath

MAGIC = b"MFWY"
HEADER_SIZE = 0x10
ENTRY_SIZE = 0x20
NAME_SIZE = 0x18
MANIFEST_NAME = ".fpk_manifest.json"
POLA_MAGIC = b"*Pola"
POLA_NEW_HEADER = b"*Pola*  "
POLA_HEADER_SIZE = 0x14
MAX_ENTRIES = 100_000
MAX_UNPACKED_SIZE = 256 * 1024 * 1024
UINT32_MAX = 0xFFFFFFFF


class FpkError(Exception):
    """Malformed archive, unsafe entry, or unsupported payload."""


@dataclass
class Entry:
    index: int
    name: str
    name_field: bytes
    size: int
    offset: int


@dataclass
class Archive:
    path: Path
    file_size: int
    count: int
    data_offset: int
    reserved: int
    header: bytes
    entries: list[Entry]


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def _safe_entry_name(name: str) -> None:
    if not name or name in {".", ".."}:
        raise FpkError(f"empty or invalid entry name: {name!r}")
    if "\x00" in name or any(c in name for c in '<>:"/\\|?*'):
        raise FpkError(f"unsafe/non-flat FPK entry name: {name!r}")
    if name.endswith((" ", ".")):
        raise FpkError(f"Windows-incompatible entry name: {name!r}")
    win = PureWindowsPath(name)
    if win.is_absolute() or win.drive or len(win.parts) != 1:
        raise FpkError(f"path traversal/absolute FPK name rejected: {name!r}")
    if name.casefold() == MANIFEST_NAME.casefold():
        raise FpkError(f"entry name conflicts with tool manifest: {name!r}")
    base = name.split(".", 1)[0].upper()
    reserved = {"CON", "PRN", "AUX", "NUL"}
    reserved.update(f"COM{i}" for i in range(1, 10))
    reserved.update(f"LPT{i}" for i in range(1, 10))
    if base in reserved:
        raise FpkError(f"Windows-reserved entry name: {name!r}")


def read_archive(path: Path) -> Archive:
    path = path.resolve()
    size = path.stat().st_size
    if size < HEADER_SIZE:
        raise FpkError(f"{path}: shorter than the 16-byte FPK header")
    with path.open("rb") as f:
        header = f.read(HEADER_SIZE)
        magic, count, data_offset, reserved = struct.unpack("<4sIII", header)
        if magic != MAGIC:
            raise FpkError(f"{path}: expected MFWY signature, got {magic!r}")
        if count == 0 or count > MAX_ENTRIES:
            raise FpkError(f"{path}: unreasonable entry count {count}")
        table_end = HEADER_SIZE + count * ENTRY_SIZE
        if data_offset < table_end:
            raise FpkError(f"{path}: data offset 0x{data_offset:X} precedes table end 0x{table_end:X}")
        if data_offset > size:
            raise FpkError(f"{path}: data offset 0x{data_offset:X} exceeds file size 0x{size:X}")
        f.seek(HEADER_SIZE)
        table = f.read(count * ENTRY_SIZE)
        if len(table) != count * ENTRY_SIZE:
            raise FpkError(f"{path}: truncated entry table")

    entries: list[Entry] = []
    seen: dict[str, str] = {}
    for i in range(count):
        rec = table[i * ENTRY_SIZE:(i + 1) * ENTRY_SIZE]
        name_field = rec[:NAME_SIZE]
        raw_name = name_field.split(b"\0", 1)[0]
        if not raw_name:
            raise FpkError(f"{path}: entry {i} has an empty name")
        try:
            name = raw_name.decode("cp932")
        except UnicodeDecodeError as e:
            raise FpkError(f"{path}: entry {i} name is not valid CP932: {e}") from e
        _safe_entry_name(name)
        key = name.casefold()
        if key in seen:
            raise FpkError(f"{path}: duplicate/case-colliding names {seen[key]!r} and {name!r}")
        seen[key] = name
        entry_size, entry_offset = struct.unpack_from("<II", rec, NAME_SIZE)
        end = entry_offset + entry_size
        if entry_offset < data_offset or end > size or end < entry_offset:
            raise FpkError(f"{path}: entry {i} {name!r} range 0x{entry_offset:X}..0x{end:X} is out of bounds")
        entries.append(Entry(i, name, name_field, entry_size, entry_offset))

    ordered = sorted(entries, key=lambda e: (e.offset, e.offset + e.size, e.index))
    previous_end = data_offset
    previous_name = "<table>"
    for e in ordered:
        if e.offset < previous_end:
            raise FpkError(f"{path}: payload overlap at {e.name!r} after {previous_name!r}")
        previous_end = e.offset + e.size
        previous_name = e.name
    return Archive(path, size, count, data_offset, reserved, header, entries)


def read_entry(archive: Archive, entry: Entry) -> bytes:
    with archive.path.open("rb") as f:
        f.seek(entry.offset)
        data = f.read(entry.size)
    if len(data) != entry.size:
        raise FpkError(f"{archive.path}: short read for {entry.name!r}")
    return data


class _PolaBits:
    """Bit reader matching the game's/GARbro's 16-bit LSB-first reader."""
    def __init__(self, data: bytes, start: int):
        self.data = data
        self.pos = start
        self.bits = 2

    def bit(self) -> int:
        bit = self.bits & 1
        self.bits >>= 1
        # The 17th marker bit prefetches the next word on the same call as bit
        # 16, before any payload byte belonging to that token is read.
        if self.bits == 1:
            if self.pos + 2 > len(self.data):
                raise FpkError("truncated *Pola* control word")
            self.bits = int.from_bytes(self.data[self.pos:self.pos + 2], "little") | 0x10000
            self.pos += 2
        return bit

    def byte(self) -> int:
        if self.pos >= len(self.data):
            raise FpkError("truncated *Pola* literal/offset byte")
        value = self.data[self.pos]
        self.pos += 1
        return value


def pola_decompress(data: bytes) -> bytes:
    """Decode a new-version AdvSys_T *Pola* stream to its raw GR2 bytes."""
    if len(data) < POLA_HEADER_SIZE + 2 or not data.startswith(POLA_MAGIC):
        raise FpkError("not a supported *Pola* payload")
    if data[:8] != POLA_NEW_HEADER:
        raise FpkError("unsupported legacy *Pola* header; refusing to guess its size")
    expected = struct.unpack_from("<I", data, 8)[0]
    if expected < 16 or expected > MAX_UNPACKED_SIZE:
        raise FpkError(f"unreasonable *Pola* output size {expected}")

    bits = _PolaBits(data, POLA_HEADER_SIZE)
    bits.bit()  # Initializes/prefetches the first 16-bit control word.
    out = bytearray()
    capacity = expected + 2

    def copy_back(offset: int, count: int) -> None:
        if count <= 0:
            raise FpkError(f"invalid *Pola* copy length {count}")
        if len(out) + count > capacity:
            raise FpkError("*Pola* stream expands beyond declared size + 2")
        dst = len(out)
        src = dst + offset
        if src < 0 or src >= dst:
            raise FpkError(f"invalid *Pola* back-reference offset={offset} at output={dst}")
        pattern = bytes(out[src:dst])
        if not pattern:
            raise FpkError("empty *Pola* back-reference pattern")
        out.extend((pattern * ((count + len(pattern) - 1) // len(pattern)))[:count])

    while len(out) < expected:
        if bits.bit():
            out.append(bits.byte())
            continue

        count = 0
        if bits.bit():
            offset = bits.byte() - 256
            if bits.bit() == 0:
                count += 256
            if bits.bit() == 0:
                offset -= 512
                if bits.bit() == 0:
                    count *= 2
                    if bits.bit() == 0:
                        count += 256
                    offset -= 512
                    if bits.bit() == 0:
                        count *= 2
                        if bits.bit() == 0:
                            count += 256
                        offset -= 1024
                        if bits.bit() == 0:
                            offset -= 2048
                            count *= 2
                            if bits.bit() == 0:
                                count += 256
            offset -= count

            if bits.bit():
                count = 3
            elif bits.bit():
                count = 4
            elif bits.bit():
                count = 5
            elif bits.bit():
                count = 6
            elif bits.bit():
                count = 8 if bits.bit() else 7
            elif bits.bit() == 0:
                count = 9
                if bits.bit():
                    count += 4
                if bits.bit():
                    count += 2
                if bits.bit():
                    count += 1
            else:
                count = bits.byte() + 17
            count = min(count, capacity - len(out))
            copy_back(offset, count)
        else:
            offset = bits.byte() - 256
            if bits.bit() == 0:
                if offset != -1:
                    copy_back(offset, 2)
                elif bits.bit() == 0:
                    break
                # Offset -1 with a 1 continuation bit is a no-op in the
                # original reader; proceed to the next token.
            else:
                offset -= 256
                if bits.bit() == 0:
                    offset -= 1024
                if bits.bit() == 0:
                    offset -= 512
                if bits.bit() == 0:
                    offset -= 256
                copy_back(offset, 2)

    if len(out) < expected:
        raise FpkError(f"*Pola* terminator after {len(out)} bytes; expected {expected}")
    decoded = bytes(out[:expected])
    if not decoded.startswith(b"GR2_"):
        raise FpkError(f"*Pola* output lacks GR2_ signature: {decoded[:8]!r}")
    return decoded


def _decode_long_distance_flags(flags: tuple[int, ...]) -> tuple[int, int]:
    i = 0
    count = 0
    offset_extra = 0
    def bit() -> int:
        nonlocal i
        if i >= len(flags):
            raise IndexError
        value = flags[i]
        i += 1
        return value
    if bit() == 0:
        count += 256
    if bit() == 0:
        offset_extra += 512
        if bit() == 0:
            count *= 2
            if bit() == 0:
                count += 256
            offset_extra += 512
            if bit() == 0:
                count *= 2
                if bit() == 0:
                    count += 256
                offset_extra += 1024
                if bit() == 0:
                    offset_extra += 2048
                    count *= 2
                    if bit() == 0:
                        count += 256
    return offset_extra + count, i


def _decode_short_distance_flags(flags: tuple[int, ...]) -> tuple[int, int]:
    i = 0
    extra = 0
    if flags[i] == 0:
        return extra, 1
    extra += 256
    if flags[i + 1] == 0:
        extra += 1024
    if flags[i + 2] == 0:
        extra += 512
    if flags[i + 3] == 0:
        extra += 256
    return extra, 4


def _distance_tables() -> tuple[dict[int, tuple[tuple[int, ...], int]], dict[int, tuple[tuple[int, ...], int]]]:
    long_table: dict[int, tuple[tuple[int, ...], int]] = {}
    for seq in product((0, 1), repeat=8):
        try:
            extra, used = _decode_long_distance_flags(seq)
        except IndexError:
            continue
        flags = tuple(seq[:used])
        for base_distance in range(1, 257):
            distance = base_distance + extra
            raw_offset = 256 - base_distance
            candidate = (flags, raw_offset)
            old = long_table.get(distance)
            if old is None or (len(flags), flags, raw_offset) < (len(old[0]), old[0], old[1]):
                long_table[distance] = candidate
    short_table: dict[int, tuple[tuple[int, ...], int]] = {}
    for seq in product((0, 1), repeat=4):
        extra, used = _decode_short_distance_flags(seq)
        flags = tuple(seq[:used])
        for base_distance in range(1, 257):
            raw_offset = 256 - base_distance
            if raw_offset == 0xFF:  # Reserved for the short-match terminator.
                continue
            distance = base_distance + extra
            candidate = (flags, raw_offset)
            old = short_table.get(distance)
            if old is None or (len(flags), flags, raw_offset) < (len(old[0]), old[0], old[1]):
                short_table[distance] = candidate
    return long_table, short_table


_LONG_DISTANCES, _SHORT_DISTANCES = _distance_tables()


class _PolaWriter:
    """Interleave control words and token bytes exactly as the reader expects."""
    def __init__(self) -> None:
        self.data = bytearray(b"\0\0")
        self.word_pos = 0
        self.word = 0
        self.bit_count = 0
    def bit(self, value: int) -> None:
        self.word |= (value & 1) << self.bit_count
        self.bit_count += 1
        if self.bit_count == 16:
            struct.pack_into("<H", self.data, self.word_pos, self.word)
            self.word_pos = len(self.data)
            self.data.extend(b"\0\0")
            self.word = 0
            self.bit_count = 0
    def byte(self, value: int) -> None:
        self.data.append(value & 0xFF)
    def finish(self) -> bytes:
        struct.pack_into("<H", self.data, self.word_pos, self.word)
        return bytes(self.data)


def _emit_long_length(w: _PolaWriter, length: int) -> None:
    if length == 3:
        flags = (1,)
    elif length == 4:
        flags = (0, 1)
    elif length == 5:
        flags = (0, 0, 1)
    elif length == 6:
        flags = (0, 0, 0, 1)
    elif length in (7, 8):
        flags = (0, 0, 0, 0, 1, length - 7)
    elif 9 <= length <= 16:
        delta = length - 9
        flags = (0, 0, 0, 0, 0, 0, (delta >> 2) & 1, (delta >> 1) & 1, delta & 1)
    elif 17 <= length <= 272:
        flags = (0, 0, 0, 0, 0, 1)
        for value in flags:
            w.bit(value)
        w.byte(length - 17)
        return
    else:
        raise FpkError(f"unsupported *Pola* match length {length}")
    for value in flags:
        w.bit(value)


def pola_compress(raw: bytes, original_prefix: bytes | None = None) -> bytes:
    """Encode raw GR2 data in the game's *Pola* LZSS container."""
    if not raw.startswith(b"GR2_"):
        raise FpkError("only GR2_ data can be encoded as *Pola*")
    if len(raw) > MAX_UNPACKED_SIZE or len(raw) > UINT32_MAX:
        raise FpkError(f"GR2 payload too large: {len(raw)} bytes")
    if original_prefix is None:
        prefix = bytearray(POLA_NEW_HEADER + b"\0" * 12)
    else:
        if len(original_prefix) < POLA_HEADER_SIZE or original_prefix[:8] != POLA_NEW_HEADER:
            raise FpkError("manifest has an unsupported *Pola* header prefix")
        prefix = bytearray(original_prefix[:POLA_HEADER_SIZE])
    struct.pack_into("<I", prefix, 8, len(raw))

    n = len(raw)
    if n < 16:
        raise FpkError("GR2 payload is shorter than its 16-byte header")
    prev3 = array.array("i", [-1]) * n
    prev2 = array.array("i", [-1]) * n
    last3: dict[int, int] = {}
    last2: dict[int, int] = {}
    def key3(i: int) -> int:
        return raw[i] | (raw[i + 1] << 8) | (raw[i + 2] << 16)
    def key2(i: int) -> int:
        return raw[i] | (raw[i + 1] << 8)
    def add_position(i: int) -> None:
        if i + 2 < n:
            k = key3(i)
            prev3[i] = last3.get(k, -1)
            last3[k] = i
        if i + 1 < n:
            k2 = key2(i)
            prev2[i] = last2.get(k2, -1)
            last2[k2] = i

    writer = _PolaWriter()
    pos = 0
    while pos < n:
        remaining = n - pos
        best_len = 0
        best_dist = 0
        if remaining >= 3:
            candidate = last3.get(key3(pos), -1)
            min_pos = max(0, pos - 8192)
            tries = 0
            limit = min(272, remaining)
            while candidate >= min_pos and tries < 96:
                distance = pos - candidate
                length = 3
                while length < limit and raw[candidate + length] == raw[pos + length]:
                    length += 1
                if length > best_len and distance in _LONG_DISTANCES:
                    best_len, best_dist = length, distance
                    if length == limit:
                        break
                candidate = prev3[candidate]
                tries += 1

        if best_len >= 4:
            length = min(best_len, 272)
            flags, raw_offset = _LONG_DISTANCES[best_dist]
            writer.bit(0)
            writer.bit(1)
            writer.byte(raw_offset)
            for value in flags:
                writer.bit(value)
            _emit_long_length(writer, length)
            step = length
        else:
            short_dist = 0
            if remaining >= 2:
                candidate = last2.get(key2(pos), -1)
                min_pos = max(0, pos - 2304)
                tries = 0
                while candidate >= min_pos and tries < 96:
                    distance = pos - candidate
                    if distance in _SHORT_DISTANCES:
                        short_dist = distance
                        break
                    candidate = prev2[candidate]
                    tries += 1
            if short_dist:
                flags, raw_offset = _SHORT_DISTANCES[short_dist]
                writer.bit(0)
                writer.bit(0)
                writer.byte(raw_offset)
                for value in flags:
                    writer.bit(value)
                step = 2
            else:
                writer.bit(1)
                writer.byte(raw[pos])
                step = 1
        for i in range(pos, pos + step):
            add_position(i)
        pos += step

    # End marker: token 00, offset FF, short-extension bit 0, terminator bit 0.
    writer.bit(0)
    writer.bit(0)
    writer.byte(0xFF)
    writer.bit(0)
    writer.bit(0)
    packed = bytes(prefix) + writer.finish()
    if pola_decompress(packed) != raw:
        raise FpkError("internal *Pola* compressor self-check failed")
    return packed


def _read_source_payload(source_path: Path, item: dict) -> bytes:
    with source_path.open("rb") as f:
        f.seek(int(item["offset"]))
        data = f.read(int(item["stored_size"]))
    if len(data) != int(item["stored_size"]):
        raise FpkError(f"short read from source archive for {item['name']!r}")
    return data


def list_archive(path: Path) -> None:
    arc = read_archive(path)
    print(f"{arc.path}: {arc.file_size:,} bytes, MFWY, {arc.count} entries, data@0x{arc.data_offset:X}")
    print("index  stored-size  offset      name                           payload")
    pola_count = raw_gr2 = 0
    for e in arc.entries:
        data = read_entry(arc, e)
        tag = "*Pola* (LZSS)" if data.startswith(POLA_MAGIC) else ("GR2 raw" if data.startswith(b"GR2_") else "raw")
        if data.startswith(POLA_MAGIC):
            pola_count += 1
        elif data.startswith(b"GR2_"):
            raw_gr2 += 1
        print(f"{e.index:5d}  {e.size:11,d}  0x{e.offset:08X}  {e.name[:30]:30s} {tag}")
    print(f"payload formats: {pola_count} *Pola/LZSS, {raw_gr2} raw GR2, {arc.count-pola_count-raw_gr2} other raw")


def verify_archive(path: Path, quiet: bool = False) -> dict[str, int | str]:
    arc = read_archive(path)
    stats: dict[str, int | str] = {"entries": arc.count, "pola": 0, "raw_gr2": 0, "other_raw": 0, "decoded_bytes": 0}
    for e in arc.entries:
        data = read_entry(arc, e)
        if data.startswith(POLA_MAGIC):
            decoded = pola_decompress(data)
            stats["pola"] = int(stats["pola"]) + 1
            stats["decoded_bytes"] = int(stats["decoded_bytes"]) + len(decoded)
        elif data.startswith(b"GR2_"):
            stats["raw_gr2"] = int(stats["raw_gr2"]) + 1
        else:
            stats["other_raw"] = int(stats["other_raw"]) + 1
        if not quiet and (e.index + 1) % 200 == 0:
            print(f"verified {e.index + 1}/{arc.count} entries...", flush=True)
    if not quiet:
        print(f"PASS {arc.path.name}: {arc.count} entries; {stats['pola']} *Pola decoded; {stats['raw_gr2']} raw GR2; {stats['other_raw']} other raw; {stats['decoded_bytes']:,} decoded bytes")
    return stats


def unpack_archive(path: Path, out_dir: Path, keep_pola: bool = False, overwrite: bool = False) -> None:
    arc = read_archive(path)
    out_dir = out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    existing = [p for p in out_dir.iterdir() if p.name != MANIFEST_NAME]
    if existing and not overwrite:
        raise FpkError(f"output directory is not empty: {out_dir} (use --overwrite to replace matching files)")
    archive_hash = sha256_file(arc.path)
    items = []
    decoded_count = 0
    for entry in arc.entries:
        stored = read_entry(arc, entry)
        is_pola = stored.startswith(POLA_MAGIC)
        if is_pola and not keep_pola:
            output = pola_decompress(stored)
            decoded = True
            decoded_count += 1
            prefix = stored[:POLA_HEADER_SIZE]
        else:
            output = stored
            decoded = False
            prefix = stored[:POLA_HEADER_SIZE] if is_pola else b""
        target = out_dir / entry.name
        if target.exists() and not overwrite:
            raise FpkError(f"refusing to overwrite existing file: {target}")
        target.write_bytes(output)
        items.append({"index": entry.index, "name": entry.name, "name_field_hex": entry.name_field.hex(), "offset": entry.offset, "stored_size": entry.size, "stored_sha256": sha256_bytes(stored), "decoded": decoded, "pola": is_pola, "pola_prefix_hex": prefix.hex(), "file_sha256": sha256_bytes(output), "file_size": len(output)})
    manifest = {"format": "AdvSys_T MFWY FPK", "manifest_version": 1, "source_archive": str(arc.path), "archive_sha256": archive_hash, "header_hex": arc.header.hex(), "magic": MAGIC.decode("ascii"), "count": arc.count, "data_offset": arc.data_offset, "reserved": arc.reserved, "archive_layer_compression": "none", "archive_layer_encryption": "none", "pola_decoded_on_unpack": not keep_pola, "entries": items}
    (out_dir / MANIFEST_NAME).write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"unpacked {arc.count} entries to {out_dir}; auto-decoded {decoded_count} *Pola GR2 payloads")


def _encode_name_field(name: str, preserved_hex: str | None = None) -> bytes:
    _safe_entry_name(name)
    if preserved_hex:
        raw = bytes.fromhex(preserved_hex)
        if len(raw) != NAME_SIZE or raw.split(b"\0", 1)[0].decode("cp932", "strict") != name:
            raise FpkError(f"manifest name field does not match {name!r}")
        return raw
    try:
        encoded = name.encode("cp932")
    except UnicodeEncodeError as e:
        raise FpkError(f"entry name is not representable in CP932: {name!r}") from e
    if len(encoded) >= NAME_SIZE:
        raise FpkError(f"entry name exceeds 23 CP932 bytes: {name!r}")
    return encoded + b"\0" * (NAME_SIZE - len(encoded))


def _load_manifest(folder: Path) -> dict | None:
    path = folder / MANIFEST_NAME
    if not path.exists():
        return None
    try:
        manifest = json.loads(path.read_text(encoding="utf-8"))
    except Exception as e:
        raise FpkError(f"cannot parse {path}: {e}") from e
    if manifest.get("format") != "AdvSys_T MFWY FPK" or manifest.get("manifest_version") != 1 or not isinstance(manifest.get("entries"), list):
        raise FpkError(f"unsupported/invalid manifest in {path}")
    return manifest


def pack_directory(folder: Path, output: Path, force: bool = False) -> None:
    folder = folder.resolve()
    output = output.resolve()
    if not folder.is_dir():
        raise FpkError(f"not a directory: {folder}")
    if output.exists() and not force:
        raise FpkError(f"output already exists (use --force to replace): {output}")
    manifest = _load_manifest(folder)
    manifest_items = manifest["entries"] if manifest else []
    source_path: Path | None = None
    source_valid = False
    if manifest and manifest.get("source_archive"):
        source_path = Path(manifest["source_archive"])
        if source_path.is_file():
            source_valid = sha256_file(source_path) == manifest.get("archive_sha256")

    files = {}
    for p in folder.iterdir():
        if p.is_dir():
            raise FpkError(f"FPK directories are flat; unexpected subdirectory: {p.name}")
        if not p.is_file() or p.name == MANIFEST_NAME:
            continue
        key = p.name.casefold()
        if key in files:
            raise FpkError(f"case-colliding extracted filenames: {files[key].name!r} and {p.name!r}")
        files[key] = p

    prepared = []
    seen: set[str] = set()
    all_unchanged = bool(manifest and source_valid)
    for item in manifest_items:
        name = item["name"]
        _safe_entry_name(name)
        key = name.casefold()
        if key in seen:
            raise FpkError(f"duplicate name in manifest: {name!r}")
        seen.add(key)
        file_path = files.pop(key, None)
        if file_path is None:
            raise FpkError(f"missing extracted entry: {name!r}")
        file_data = file_path.read_bytes()
        unchanged = sha256_bytes(file_data) == item.get("file_sha256")
        all_unchanged = all_unchanged and unchanged
        if unchanged and source_valid and source_path is not None:
            payload = _read_source_payload(source_path, item)
            if sha256_bytes(payload) != item.get("stored_sha256"):
                raise FpkError(f"source archive entry hash mismatch for {name!r}")
        elif item.get("decoded"):
            payload = pola_compress(file_data, bytes.fromhex(item.get("pola_prefix_hex", "")))
        else:
            payload = file_data
        name_field = _encode_name_field(name, item.get("name_field_hex"))
        prepared.append((name, name_field, payload))

    new_files = sorted(files.values(), key=lambda p: p.name.encode("cp932", "strict"))
    for file_path in new_files:
        name = file_path.name
        _safe_entry_name(name)
        payload = file_path.read_bytes()
        prepared.append((name, _encode_name_field(name), payload))
        all_unchanged = False
    if not prepared:
        raise FpkError("refusing to create an empty FPK")

    if all_unchanged and source_valid and source_path is not None:
        if output == source_path.resolve():
            raise FpkError("output path equals source archive; refusing to overwrite original")
        output.parent.mkdir(parents=True, exist_ok=True)
        if output.exists() and force:
            output.unlink()
        shutil.copyfile(source_path, output)
        print(f"unchanged round-trip: copied source byte-for-byte to {output}")
        return

    reserved = int(manifest.get("reserved", 0)) if manifest else 0
    requested_data_offset = int(manifest.get("data_offset", 0)) if manifest else 0
    table_end = HEADER_SIZE + ENTRY_SIZE * len(prepared)
    data_offset = max(table_end, requested_data_offset if len(prepared) == len(manifest_items) else table_end)
    if data_offset > UINT32_MAX:
        raise FpkError("FPK table too large")

    offset = data_offset
    records = bytearray()
    for name, name_field, payload in prepared:
        if len(payload) > UINT32_MAX or offset + len(payload) > UINT32_MAX:
            raise FpkError(f"32-bit FPK size/offset limit exceeded at {name!r}")
        records.extend(name_field)
        records.extend(struct.pack("<II", len(payload), offset))
        offset += len(payload)

    output.parent.mkdir(parents=True, exist_ok=True)
    temp = output.with_name(output.name + ".tmp")
    try:
        with temp.open("wb") as f:
            f.write(struct.pack("<4sIII", MAGIC, len(prepared), data_offset, reserved))
            f.write(records)
            if f.tell() > data_offset:
                raise FpkError("internal table/data offset mismatch")
            f.write(b"\0" * (data_offset - f.tell()))
            for _name, _name_field, payload in prepared:
                f.write(payload)
        if output.exists():
            if not force:
                raise FpkError(f"output appeared during packing: {output}")
            output.unlink()
        temp.replace(output)
    finally:
        if temp.exists():
            temp.unlink()
    print(f"packed {len(prepared)} entries to {output} ({output.stat().st_size:,} bytes)")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="AdvSys_T MFWY FPK unpack/pack tool")
    sub = parser.add_subparsers(dest="command", required=True)
    p_list = sub.add_parser("list", help="list entries and payload markers")
    p_list.add_argument("archive", type=Path)
    p_verify = sub.add_parser("verify", help="validate archive bounds and decode every *Pola* GR2 entry")
    p_verify.add_argument("archive", type=Path)
    p_verify.add_argument("--quiet", action="store_true")
    p_unpack = sub.add_parser("unpack", help="extract entries; decode *Pola* GR2 by default")
    p_unpack.add_argument("archive", type=Path)
    p_unpack.add_argument("-o", "--output", required=True, type=Path, dest="out_dir")
    p_unpack.add_argument("--keep-pola", action="store_true", help="keep *Pola* wrapper bytes instead of decoding")
    p_unpack.add_argument("--overwrite", action="store_true", help="overwrite matching files")
    p_pack = sub.add_parser("pack", help="rebuild an FPK from a flat directory")
    p_pack.add_argument("directory", type=Path)
    p_pack.add_argument("-o", "--output", required=True, type=Path)
    p_pack.add_argument("--force", action="store_true", help="replace existing output")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "list":
            list_archive(args.archive)
        elif args.command == "verify":
            verify_archive(args.archive, quiet=args.quiet)
        elif args.command == "unpack":
            unpack_archive(args.archive, args.out_dir, keep_pola=args.keep_pola, overwrite=args.overwrite)
        elif args.command == "pack":
            pack_directory(args.directory, args.output, force=args.force)
        return 0
    except (FpkError, OSError, ValueError, KeyError, struct.error) as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
