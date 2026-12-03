#!/usr/bin/env python3
"""Inspect, unpack, and repack Studio e.go! PAK0 archives.

The parser follows the directory and length-prefixed name tables used by the
supplied GARbro extraction and by mikokon.exe. Payloads are stored verbatim:
the supplied game01.dat/game02.dat samples have no archive-level compression
or encryption layer.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import struct
import sys
from collections import Counter
from pathlib import Path, PurePosixPath
from typing import Any

MAGIC = b"PAK0"
FIXED_HEADER_SIZE = 0x10
ENTRY_SIZE = 0x10
MANIFEST_DIR = "__dat_tool__"
MANIFEST_NAME = "manifest.json"
HEADER_NAME = "header.bin"
WINDOWS_RESERVED = {
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}


class ArchiveError(Exception):
    """Malformed or unsupported archive / extraction set."""


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def u32(data: bytes, offset: int) -> int:
    if offset < 0 or offset + 4 > len(data):
        raise ArchiveError(f"u32 read outside buffer at 0x{offset:X}")
    return struct.unpack_from("<I", data, offset)[0]


def safe_component(value: str, *, what: str) -> str:
    if not value or value in {".", ".."}:
        raise ArchiveError(f"unsafe empty/dot {what}: {value!r}")
    if any(ord(ch) < 0x20 or ch in '<>:"|?*/\\' for ch in value):
        raise ArchiveError(f"unsafe character in {what}: {value!r}")
    if value.endswith((" ", ".")):
        raise ArchiveError(f"Windows-incompatible trailing space/dot in {what}: {value!r}")
    if value.split(".", 1)[0].upper() in WINDOWS_RESERVED:
        raise ArchiveError(f"Windows-reserved {what}: {value!r}")
    return value


def safe_relative_path(value: str) -> str:
    if not isinstance(value, str) or not value:
        raise ArchiveError(f"invalid archive path: {value!r}")
    path = PurePosixPath(value)
    if path.is_absolute() or path.drive or "\\" in value:
        raise ArchiveError(f"absolute or unsafe archive path: {value!r}")
    parts = path.parts
    if not parts or "." in parts or ".." in parts:
        raise ArchiveError(f"path traversal in archive path: {value!r}")
    for part in parts:
        safe_component(part, what="path component")
    return "/".join(parts)


def read_length_prefixed_name(data: bytes, pos: int, limit: int, what: str) -> tuple[str, int]:
    if pos >= limit:
        raise ArchiveError(f"missing {what} length at 0x{pos:X}")
    length = data[pos]
    end = pos + 1 + length
    if end > limit:
        raise ArchiveError(f"{what} at 0x{pos:X} extends beyond name table")
    raw = data[pos + 1:end]
    try:
        # The current archives use ASCII names. CP932 keeps compatibility with
        # the executable's multibyte-string handling if a future name is Japanese.
        value = raw.decode("cp932")
    except UnicodeDecodeError as exc:
        raise ArchiveError(f"invalid CP932 {what} at 0x{pos + 1:X}") from exc
    return value, end


def parse_layout(data: bytes) -> dict[str, Any]:
    """Parse the PAK0 directory/name/index area, without reading payload content."""
    if len(data) < FIXED_HEADER_SIZE or data[:4] != MAGIC:
        got = data[:4].hex(" ") if data else "<empty>"
        raise ArchiveError(f"expected PAK0 signature, got {got}")

    declared_header_len = u32(data, 4)
    directory_count = u32(data, 8)
    count_field = u32(data, 12)
    if directory_count == 0 or count_field == 0:
        raise ArchiveError("invalid PAK0 directory/file count")

    directory_table = FIXED_HEADER_SIZE
    table_data_offset = directory_table + 8 * directory_count
    table_end = table_data_offset + ENTRY_SIZE * count_field
    if table_end > len(data):
        raise ArchiveError(
            f"index/name table exceeds available bytes: end 0x{table_end:X}, size 0x{len(data):X}"
        )
    if declared_header_len < table_end or declared_header_len > len(data):
        raise ArchiveError(
            f"declared header/name-table end 0x{declared_header_len:X} is outside the available header"
        )

    # Each directory record is (parent directory index, cumulative last file index).
    directory_records: list[tuple[int, int]] = []
    for index in range(directory_count):
        pos = directory_table + 8 * index
        parent, last_index = struct.unpack_from("<ii", data, pos)
        if parent < -1 or parent >= directory_count or parent == index:
            raise ArchiveError(f"invalid parent {parent} in directory record {index}")
        if last_index < 0 or last_index > count_field:
            raise ArchiveError(f"invalid last-file index {last_index} in directory record {index}")
        if index and last_index < directory_records[-1][1]:
            raise ArchiveError("directory last-file indices are not cumulative")
        directory_records.append((parent, last_index))

    # The name table begins after the directory records and count_field 16-byte
    # slots. Directory names (except the unnamed root) precede file basenames.
    name_pos = table_end
    directories: list[dict[str, Any]] = []
    for index, (parent, last_index) in enumerate(directory_records):
        if parent == -1:
            name = ""
        else:
            name, name_pos = read_length_prefixed_name(
                data, name_pos, declared_header_len, f"directory name {index}"
            )
            safe_component(name, what=f"directory name {index}")
        directories.append({
            "index": index,
            "parent": parent,
            "last_index": last_index,
            "name": name,
        })

    def directory_path(index: int) -> str:
        parts: list[str] = []
        seen: set[int] = set()
        current = index
        while directories[current]["parent"] != -1:
            if current in seen:
                raise ArchiveError(f"cycle in directory parent table at directory {current}")
            seen.add(current)
            parts.append(directories[current]["name"])
            current = directories[current]["parent"]
        return "/".join(reversed(parts))

    for directory in directories:
        directory["path"] = directory_path(directory["index"])

    files: list[dict[str, Any]] = []
    file_index = 0
    previous_last = 0
    for directory in directories:
        last_index = directory["last_index"]
        if last_index < previous_last:
            raise ArchiveError("directory file ranges overlap or run backwards")
        while file_index < last_index:
            basename, name_pos = read_length_prefixed_name(
                data, name_pos, declared_header_len, f"file name {file_index}"
            )
            safe_component(basename, what=f"file name {file_index}")
            relative = "/".join(filter(None, (directory["path"], basename)))
            relative = safe_relative_path(relative)

            # GARbro/EXE layout: file 0's offset+size pair is at table_data_offset;
            # later records have 8 metadata bytes followed by each offset+size pair.
            pair_pos = table_data_offset + ENTRY_SIZE * file_index
            if pair_pos + 8 > table_end:
                raise ArchiveError(f"file {file_index} offset/size pair exceeds index table")
            offset, size = struct.unpack_from("<II", data, pair_pos)
            if file_index == 0:
                table_offset = pair_pos
                marker = metadata_word = None
            else:
                table_offset = table_data_offset + 8 + ENTRY_SIZE * (file_index - 1)
                marker, metadata_word = struct.unpack_from("<II", data, table_offset)
            files.append({
                "index": file_index,
                "file": relative,
                "table_offset": table_offset,
                "offset_field": pair_pos,
                "offset": offset,
                "size": size,
                "marker": marker,
                "metadata_word": metadata_word,
            })
            file_index += 1
        previous_last = last_index

    if file_index != count_field:
        raise ArchiveError(
            f"directory table names {file_index} files, but PAK0 count field is {count_field}"
        )
    if not files:
        raise ArchiveError("archive contains no files")

    names_tail = data[name_pos:declared_header_len]
    if any(names_tail):
        raise ArchiveError(
            f"unexpected nonzero bytes after the path table at 0x{name_pos:X}"
        )

    folded_names: set[str] = set()
    for row in files:
        folded = row["file"].casefold()
        if folded in folded_names:
            raise ArchiveError(f"case-insensitive duplicate archive path: {row['file']}")
        folded_names.add(folded)
        if PurePosixPath(row["file"]).parts[0].casefold() == MANIFEST_DIR.casefold():
            raise ArchiveError(f"archive path collides with tool metadata directory: {row['file']}")

    aux_size = u32(data, table_data_offset + 4)
    if files[0]["offset"] != declared_header_len:
        raise ArchiveError(
            f"first file starts at 0x{files[0]['offset']:X}; expected declared header end "
            f"0x{declared_header_len:X}"
        )
    if files[0]["size"] != aux_size:
        raise ArchiveError(
            f"first file size 0x{files[0]['size']:X} disagrees with auxiliary size 0x{aux_size:X}"
        )

    return {
        "declared_header_len": declared_header_len,
        "directory_count": directory_count,
        "count_field": count_field,
        "directory_table": directory_table,
        "table_data_offset": table_data_offset,
        "table_end": table_end,
        "name_table_end": name_pos,
        "aux_size": aux_size,
        "directories": directories,
        "files": files,
    }


def parse_archive(path: Path) -> dict[str, Any]:
    try:
        blob = path.read_bytes()
    except OSError as exc:
        raise ArchiveError(f"cannot read {path}: {exc}") from exc
    layout = parse_layout(blob)

    cursor = layout["declared_header_len"]
    for row in layout["files"]:
        offset, size = row["offset"], row["size"]
        if offset != cursor:
            raise ArchiveError(
                f"file {row['index']} ({row['file']}) starts at 0x{offset:X}; "
                f"expected contiguous offset 0x{cursor:X}"
            )
        if size > len(blob) - offset:
            raise ArchiveError(
                f"file {row['index']} range 0x{offset:X}..0x{offset + size:X} exceeds EOF"
            )
        cursor = offset + size
    if cursor != len(blob):
        raise ArchiveError(
            f"files end at 0x{cursor:X}, but archive ends at 0x{len(blob):X}; "
            "unsupported gap/trailer layout"
        )

    header = blob[:layout["declared_header_len"]]
    return {
        **layout,
        "path": path,
        "blob": blob,
        "size": len(blob),
        "sha256": sha256(blob),
        "header": header,
        "header_sha256": sha256(header),
    }


def payload_magic_counts(parsed: dict[str, Any]) -> Counter[bytes]:
    blob = parsed["blob"]
    counts: Counter[bytes] = Counter()
    for row in parsed["files"]:
        start = row["offset"]
        counts[blob[start:start + 4]] += 1
    return counts


def inspect_archive(path: Path) -> None:
    parsed = parse_archive(path)
    markers = sorted({r["marker"] for r in parsed["files"] if r["marker"] is not None})
    print(f"File:                  {path}")
    print(f"Size:                  {parsed['size']:,} bytes (0x{parsed['size']:X})")
    print(f"SHA-256:               {parsed['sha256']}")
    print("Signature:             PAK0")
    print(f"Directory count:       {parsed['directory_count']}")
    print(f"File count:            {parsed['count_field']} (includes first file record)")
    print(f"Directory table:       0x{parsed['directory_table']:X}")
    print(f"File index/name area:  0x{parsed['table_data_offset']:X}..0x{parsed['table_end']:X}")
    print(f"Declared header end:   0x{parsed['declared_header_len']:X}")
    print(f"First file:            {parsed['files'][0]['file']} ({parsed['files'][0]['size']:,} bytes)")
    print(f"Entry marker values:   {', '.join(hex(x) for x in markers)}")
    print("Payload storage:       raw/verbatim; no archive-level compression/encryption detected")
    print("First four-byte signatures:")
    for signature, count in payload_magic_counts(parsed).most_common():
        print(f"  {signature!r}: {count}")


def unpack_archive(archive: Path, out_dir: Path) -> None:
    parsed = parse_archive(archive)
    out_dir = out_dir.resolve()
    if out_dir.exists():
        raise ArchiveError(f"output directory already exists; refusing to overwrite: {out_dir}")
    out_dir.mkdir(parents=True)

    blob = parsed["blob"]
    manifest_entries: list[dict[str, Any]] = []
    for row in parsed["files"]:
        payload = blob[row["offset"]:row["offset"] + row["size"]]
        relative = safe_relative_path(row["file"])
        target = out_dir.joinpath(*PurePosixPath(relative).parts)
        target.parent.mkdir(parents=True, exist_ok=True)
        try:
            with target.open("xb") as stream:
                stream.write(payload)
        except FileExistsError as exc:
            raise ArchiveError(f"duplicate output path: {target}") from exc
        except OSError as exc:
            raise ArchiveError(f"cannot write {target}: {exc}") from exc
        manifest_entries.append({
            **row,
            "original_sha256": sha256(payload),
        })

    metadata_dir = out_dir / MANIFEST_DIR
    metadata_dir.mkdir()
    header_path = metadata_dir / HEADER_NAME
    header_path.write_bytes(parsed["header"])
    manifest = {
        "format": "PAK0",
        "schema_version": 2,
        "tool": "dat_tool.py",
        "archive_name": archive.name,
        "archive_source_path": str(archive.resolve()),
        "archive_size": parsed["size"],
        "archive_sha256": parsed["sha256"],
        "payload_transform": "none (raw/verbatim)",
        "directory_count": parsed["directory_count"],
        "count_field": parsed["count_field"],
        "entry_count": len(parsed["files"]),
        "table_data_offset": parsed["table_data_offset"],
        "table_end": parsed["table_end"],
        "declared_header_len": parsed["declared_header_len"],
        "header_file": f"{MANIFEST_DIR}/{HEADER_NAME}",
        "header_size": len(parsed["header"]),
        "header_sha256": parsed["header_sha256"],
        "entries": manifest_entries,
    }
    (metadata_dir / MANIFEST_NAME).write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(f"Extracted {len(manifest_entries)} named files from {archive}")
    print(f"GARbro-style output: {out_dir}")
    print(f"Preserved PAK0 header/path table: {len(parsed['header']):,} bytes")
    print(f"Tool metadata: {metadata_dir}")


def pack_archive(source_dir: Path, output: Path) -> None:
    source_dir = source_dir.resolve()
    output = output.resolve()
    metadata_dir = source_dir / MANIFEST_DIR
    manifest_path = metadata_dir / MANIFEST_NAME
    if not manifest_path.is_file():
        raise ArchiveError(f"{source_dir} must contain {MANIFEST_DIR}/{MANIFEST_NAME}")
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        header_relative = safe_relative_path(manifest.get("header_file", ""))
        header_path = source_dir.joinpath(*PurePosixPath(header_relative).parts)
        header = header_path.read_bytes()
    except (OSError, json.JSONDecodeError) as exc:
        raise ArchiveError(f"cannot read extraction metadata: {exc}") from exc

    if manifest.get("format") != "PAK0" or manifest.get("schema_version") != 2:
        raise ArchiveError("unsupported manifest format/schema; expected PAK0 schema_version 2")
    if len(header) != manifest.get("header_size") or sha256(header) != manifest.get("header_sha256"):
        raise ArchiveError("__dat_tool__/header.bin differs from the extracted original")
    source_archive = Path(manifest.get("archive_source_path", "")).resolve()
    if output == source_archive:
        raise ArchiveError("refusing to overwrite the original archive; choose a separate output path")
    if output.exists():
        raise ArchiveError(f"output already exists; refusing to overwrite: {output}")

    layout = parse_layout(header)
    if (
        layout["directory_count"] != manifest.get("directory_count")
        or layout["count_field"] != manifest.get("count_field")
        or layout["table_data_offset"] != manifest.get("table_data_offset")
        or layout["table_end"] != manifest.get("table_end")
        or layout["declared_header_len"] != manifest.get("declared_header_len")
    ):
        raise ArchiveError("manifest index/name-table geometry does not match preserved header")

    entries = manifest.get("entries")
    if not isinstance(entries, list) or len(entries) != layout["count_field"]:
        raise ArchiveError(f"manifest must list exactly {layout['count_field']} named files")
    expected_files = [row["file"] for row in layout["files"]]
    actual_names: list[str] = []
    folded_names: set[str] = set()
    payload_paths: list[Path] = []
    payload_sizes: list[int] = []
    changed = 0
    for index, (entry, expected_file) in enumerate(zip(entries, expected_files, strict=True)):
        if not isinstance(entry, dict):
            raise ArchiveError(f"manifest entry {index} is not an object")
        relative = safe_relative_path(entry.get("file", ""))
        if entry.get("index") != index or relative != expected_file:
            raise ArchiveError(f"manifest entry {index} path/order differs from embedded PAK0 name table")
        folded = relative.casefold()
        if folded in folded_names:
            raise ArchiveError(f"duplicate manifest path: {relative}")
        folded_names.add(folded)
        actual_names.append(relative)
        file_path = source_dir.joinpath(*PurePosixPath(relative).parts)
        resolved_file = file_path.resolve()
        if not resolved_file.is_relative_to(source_dir) or not resolved_file.is_file():
            raise ArchiveError(f"missing or unsafe payload path: {relative}")
        size = resolved_file.stat().st_size
        payload_paths.append(resolved_file)
        payload_sizes.append(size)
        if sha256_file(resolved_file) != entry.get("original_sha256"):
            changed += 1

    expected_set = {name.casefold() for name in expected_files}
    actual_set: set[str] = set()
    for item in source_dir.rglob("*"):
        if not item.is_file():
            continue
        rel = item.relative_to(source_dir).as_posix()
        if PurePosixPath(rel).parts[0].casefold() == MANIFEST_DIR.casefold():
            continue
        actual_set.add(rel.casefold())
    if actual_set != expected_set:
        missing = sorted(expected_set - actual_set)
        extra = sorted(actual_set - expected_set)
        raise ArchiveError(f"payload file set mismatch; missing={missing[:5]}, extra={extra[:5]}")

    output.parent.mkdir(parents=True, exist_ok=True)
    rebuilt_header = bytearray(header)
    table_data_offset = layout["table_data_offset"]
    declared_header_len = layout["declared_header_len"]
    cursor = declared_header_len
    for index, size in enumerate(payload_sizes):
        pair_pos = table_data_offset + ENTRY_SIZE * index
        if index == 0:
            struct.pack_into("<II", rebuilt_header, pair_pos, declared_header_len, size)
            struct.pack_into("<I", rebuilt_header, table_data_offset + 4, size)
        else:
            struct.pack_into("<II", rebuilt_header, pair_pos, cursor, size)
        cursor += size

    try:
        with output.open("xb") as stream:
            stream.write(rebuilt_header)
            for file_path in payload_paths:
                with file_path.open("rb") as payload:
                    shutil.copyfileobj(payload, stream, length=1024 * 1024)
    except FileExistsError as exc:
        raise ArchiveError(f"output appeared during packing; refusing overwrite: {output}") from exc
    except OSError as exc:
        raise ArchiveError(f"cannot write packed archive {output}: {exc}") from exc

    verified = parse_archive(output)
    print(f"Packed {len(payload_paths)} named files to {output}")
    print(f"Modified payloads: {changed}; archive-level compression/encryption: none")
    print(f"Output size: {verified['size']:,} bytes; SHA-256: {verified['sha256']}")


def verify_archive(path: Path) -> None:
    parsed = parse_archive(path)
    print(
        f"PASS: {path} is structurally valid PAK0; {len(parsed['files'])} named files, "
        f"first=0x{parsed['declared_header_len']:X}, end=0x{parsed['size']:X}, "
        f"SHA-256={parsed['sha256']}"
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Studio e.go! PAK0 unpacker/repacker (GARbro-style paths)")
    sub = parser.add_subparsers(dest="command", required=True)

    p_inspect = sub.add_parser("inspect", help="inspect PAK0 header, names, and payload signatures")
    p_inspect.add_argument("archive", type=Path)

    p_unpack = sub.add_parser("unpack", help="extract named files and a lossless manifest")
    p_unpack.add_argument("archive", type=Path)
    p_unpack.add_argument("output_dir", type=Path)

    p_pack = sub.add_parser("pack", help="rebuild a PAK0 archive from a named extraction directory")
    p_pack.add_argument("source_dir", type=Path)
    p_pack.add_argument("output", type=Path)

    p_verify = sub.add_parser("verify", help="validate PAK0 structure and file boundaries")
    p_verify.add_argument("archive", type=Path)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "inspect":
            inspect_archive(args.archive)
        elif args.command == "unpack":
            unpack_archive(args.archive, args.output_dir)
        elif args.command == "pack":
            pack_archive(args.source_dir, args.output)
        elif args.command == "verify":
            verify_archive(args.archive)
        return 0
    except (ArchiveError, OSError, KeyError, ValueError, TypeError, struct.error) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
