#!/usr/bin/env python3
"""Disassemble Stay JAM scripts into editable UTF-8 semantic assembly."""
from __future__ import annotations

import argparse
import hashlib
import re
import sys
import unicodedata
from dataclasses import dataclass
from pathlib import Path

from opcodelist import OPCODES, load_script_context


@dataclass
class TextValue:
    body: bytes
    terminator: int


@dataclass
class Record:
    offset: int
    opcode: int
    fields: list
    options: list[TextValue]


class FormatError(Exception):
    pass


class Reader:
    def __init__(self, data: bytes, source: Path):
        self.data = data
        self.source = source
        self.pos = 0
        self.limit = len(data)
        self.trailer = b""
        if data.endswith(b"\0\0\0\0"):
            self.limit -= 4
            self.trailer = data[self.limit:]

    def u32(self):
        start = self.pos
        if start + 4 > self.limit:
            raise FormatError(f"truncated DWORD at offset 0x{start:X}")
        value = int.from_bytes(self.data[start:start + 4], "little")
        self.pos += 4
        return value

    def line(self, max_bytes: int):
        start = self.pos
        end = min(self.limit, start + max_bytes)
        cursor = start
        while cursor < end and self.data[cursor] not in (0x0A, 0x0D):
            cursor += 1
        if cursor >= end:
            raise FormatError(
                f"unterminated line string at offset 0x{start:X} "
                f"(maximum {max_bytes} bytes)"
            )
        value = TextValue(self.data[start:cursor], self.data[cursor])
        self.pos = cursor + 1
        return value


def text_to_asm(value: TextValue, encoding: str, control_codes: bool = False) -> str:
    """Render round-trippable text; unsafe/unmapped bytes use {{XX:YY}}."""
    pieces = []
    raw = value.body
    pos = 0
    while pos < len(raw):
        decoded = None
        consumed = 0
        for width in range(1, min(8, len(raw) - pos) + 1):
            chunk = raw[pos:pos + width]
            try:
                candidate = chunk.decode(encoding, errors="strict")
            except UnicodeDecodeError:
                continue
            if len(candidate) != 1:
                continue
            try:
                if candidate.encode(encoding, errors="strict") != chunk:
                    continue
            except UnicodeEncodeError:
                continue
            decoded = candidate
            consumed = width
            break
        if decoded is None:
            pieces.append("{{{{{:02X}}}}}".format(raw[pos]))
            pos += 1
            continue
        category = unicodedata.category(decoded)
        if control_codes and decoded in "DdPpRr":
            pieces.append("{{{{{:02X}}}}}".format(raw[pos]))
        elif decoded != "\u3000" and (category.startswith("C") or not decoded.isprintable()):
            pieces.append("{{{{{}}}}}".format(":".join(f"{b:02X}" for b in raw[pos:pos + consumed])))
        elif decoded == "\\":
            pieces.append("\\\\")
        elif decoded == '"':
            pieces.append('\\"')
        elif decoded == "{" and raw[pos:pos + consumed + 4].startswith(b"{{"):
            pieces.append("\\{")
        else:
            pieces.append(decoded)
        pos += consumed
    if value.terminator not in (0x0A, 0x0D):
        raise FormatError(f"unsupported line terminator 0x{value.terminator:02X}")
    pieces.append("{{{{{:02X}}}}}".format(value.terminator))
    return '"' + "".join(pieces) + '"'


def _record_fields(reader: Reader, opcode: int):
    definition = OPCODES[opcode]
    result = []
    options = []
    for kind in definition["schema"]:
        if kind == "u32":
            result.append(reader.u32())
        elif kind == "script_ref":
            result.append(reader.u32())
        elif kind == "label_ref":
            result.append(reader.u32())
        elif kind == "line260":
            result.append(reader.line(260))
        elif kind == "line4095":
            result.append(reader.line(4095))
        elif kind == "counted_line":
            byte_length = reader.u32()
            if byte_length > 3823:
                raise FormatError(f"counted text length {byte_length} exceeds VM buffer")
            text = reader.line(max(2, byte_length + 2))
            if len(text.body) != byte_length:
                raise FormatError(
                    f"counted text length mismatch: field says {byte_length}, "
                    f"line has {len(text.body)} bytes"
                )
            result.append(text)
        elif kind == "choice_list":
            count = reader.u32()
            if count > 2048:
                raise FormatError(f"implausible choice count {count}")
            for _ in range(count):
                options.append(reader.line(260))
        else:
            raise FormatError(f"internal schema error: unknown field type {kind}")
    return result, options


def parse_script(data: bytes, source: Path):
    reader = Reader(data, source)
    records = []
    while reader.pos < reader.limit:
        start = reader.pos
        try:
            opcode = reader.u32()
            if opcode not in OPCODES:
                left = max(0, start - 8)
                right = min(len(data), start + 12)
                context = data[left:right].hex(" ").upper()
                raise FormatError(
                    f"unknown opcode 0x{opcode:08X} at file offset 0x{start:X}; "
                    f"context[{left:#x}:{right:#x}]={context}"
                )
            fields, options = _record_fields(reader, opcode)
            if reader.pos <= start:
                raise FormatError(f"decoder made no progress at offset 0x{start:X}")
            records.append(Record(start, opcode, fields, options))
        except FormatError as exc:
            raise FormatError(f"{source.name}: {exc}") from exc
    return records, reader.trailer


def symbol(prefix: str, value: int) -> str:
    return f"{prefix}_{value:05d}"


def find_source_script_id(source: Path, context) -> int | None:
    return context["script_ids_by_name"].get(source.name.casefold())


def _target_for_label(label_id: int, context):
    entry = context["labels_by_id"].get(label_id)
    if entry is None:
        return None
    script_id, offset = entry
    return context["script_paths"].get(script_id), offset, script_id


def render_script(source: Path, data: bytes, encoding: str, context):
    records, trailer = parse_script(data, source)
    source_id = find_source_script_id(source, context)
    record_starts = {record.offset for record in records}
    labels_at = {}
    warnings = []
    if source_id is not None:
        for label_id, target_script_id, offset in context["labels"]:
            if target_script_id != source_id:
                continue
            if offset in record_starts or offset == (len(data) - len(trailer)):
                labels_at.setdefault(offset, []).append(label_id)
            else:
                warnings.append(
                    f"label {symbol('label', label_id)} points inside a record at 0x{offset:X}"
                )

    script_refs = sorted({rec.fields[0] for rec in records if rec.opcode == 0x0E})
    label_refs = sorted({rec.fields[0] for rec in records if rec.opcode in (0x18, 0x19)})
    lines = [
        "; Stay JAM semantic assembly; source bytes are read-only.",
        f".encoding {encoding}",
        f'.source_name "{source.name}"',
        f".original_size {len(data)}",
    ]
    if source_id is not None:
        lines.append(f".script_index {symbol('script', source_id)}")

    local_label_ids = {label_id for ids in labels_at.values() for label_id in ids}
    for label_id in label_refs:
        if label_id in local_label_ids:
            continue
        target = _target_for_label(label_id, context)
        target_name = target[0] if target else ""
        if target_name:
            lines.append(f".extern_label {symbol('label', label_id)}, \"{target_name}\"")
        else:
            lines.append(f".extern_label {symbol('label', label_id)}")
    for script_id in script_refs:
        target_name = context["script_paths"].get(script_id)
        if target_name:
            lines.append(f".extern_script {symbol('script', script_id)}, \"{target_name}\"")
        else:
            lines.append(f".extern_script {symbol('script', script_id)}")

    lines.append("")
    for record in records:
        for label_id in labels_at.get(record.offset, []):
            if lines[-1] != "":
                lines.append("")
            lines.append(f"{symbol('label', label_id)}:")
        definition = OPCODES[record.opcode]
        operands = []
        option_values = []
        field_index = 0
        for kind in definition["schema"]:
            if kind == "choice_list":
                option_values = record.options
                continue
            value = record.fields[field_index]
            field_index += 1
            if kind == "u32":
                operands.append(f"0x{value:08X}")
            elif kind == "script_ref":
                operands.append(symbol("script", value))
            elif kind == "label_ref":
                operands.append(symbol("label", value))
            elif kind in ("line260", "line4095", "counted_line"):
                operands.append(text_to_asm(value, encoding, control_codes=(kind == "counted_line")))
            elif kind == "choice_list":
                option_values = record.options
            else:
                raise FormatError(f"internal formatter error: {kind}")
        lines.append(f"{definition['mnemonic']}" + (" " + ", ".join(operands) if operands else ""))
        for option in option_values:
            lines.append(f"    OPTION {text_to_asm(option, encoding)}")
    end_offset = len(data) - len(trailer)
    for label_id in labels_at.get(end_offset, []):
        if lines[-1] != "":
            lines.append("")
        lines.append(f"{symbol('label', label_id)}:")
    if trailer:
        lines.append(".byte " + ", ".join(f"0x{value:02X}" for value in trailer))
    if warnings:
        return "\n".join(lines).rstrip() + "\n", warnings
    return "\n".join(lines).rstrip() + "\n", []


def project_root(path: Path):
    path = path.resolve()
    directory = path if path.is_dir() else path.parent
    for parent in (directory, *directory.parents):
        if (parent / "汉化").is_dir():
            return parent
    return None


def default_output_dir(input_path: Path):
    root = project_root(input_path)
    if root:
        out = root / "汉化" / "JAM_asm"
        if input_path.is_dir():
            try:
                rel = input_path.resolve().relative_to(root)
                if rel.parts and rel.parts[0].casefold() == "data":
                    return out
                return out / input_path.name
            except ValueError:
                pass
        return out
    return input_path.parent / (input_path.stem + "_asm" if input_path.is_file() else input_path.name + "_asm")


def _is_in_dir(path: Path, parent: Path):
    try:
        path.resolve().relative_to(parent.resolve())
        return True
    except ValueError:
        return False


def collect_inputs(input_args):
    """Expand file/folder arguments while retaining folder-relative paths."""
    entries = []
    seen = set()
    for raw in input_args:
        source = Path(raw).resolve()
        if not source.exists():
            raise FormatError(f"input does not exist: {source}")
        if source.is_dir():
            matches = sorted(
                (p for p in source.rglob("*") if p.is_file() and p.suffix.casefold() == ".jam"),
                key=lambda p: str(p).casefold(),
            )
            for path in matches:
                key = str(path.resolve()).casefold()
                if key not in seen:
                    entries.append((path.resolve(), source))
                    seen.add(key)
        elif source.is_file():
            key = str(source).casefold()
            if key not in seen:
                entries.append((source, None))
                seen.add(key)
        else:
            raise FormatError(f"input is neither a file nor directory: {source}")
    if not entries:
        raise FormatError("no .JAM files found")
    return entries


def choose_outputs(entries, output_arg: str | None):
    file_target = None
    if output_arg:
        target = Path(output_arg).resolve()
        looks_file = target.is_file() if target.exists() else bool(target.suffix)
        if looks_file:
            if len(entries) == 1 and entries[0][1] is None:
                file_target = target
                base_dir = None
            else:
                raise FormatError("multiple/directory inputs require -o to be a directory")
        else:
            if target.exists() and target.is_file():
                raise FormatError("output path is a file")
            base_dir = target
    else:
        base_dir = None

    results = []
    for source, input_dir in entries:
        if file_target:
            destination = file_target
        else:
            if output_arg:
                out_dir = base_dir
            elif input_dir is not None:
                default_dir = default_output_dir(input_dir)
                try:
                    relative = source.parent.relative_to(input_dir)
                except ValueError:
                    relative = Path()
                out_dir = default_dir / relative
            else:
                out_dir = default_output_dir(source)
            destination = out_dir / f"{source.stem}.asm.txt"
        root = project_root(source)
        if root and _is_in_dir(destination, root / "DATA"):
            raise FormatError("refusing to write assembly into the original DATA directory; choose 汉化/JAM_asm")
        results.append((source, destination))

    targets = [str(dst).casefold() for _, dst in results]
    if len(targets) != len(set(targets)):
        raise FormatError("multiple inputs map to the same output; choose distinct names or separate directories")
    return results


def main(argv=None):
    parser = argparse.ArgumentParser(description="Disassemble Stay .JAM scripts to UTF-8 semantic asm.txt")
    parser.add_argument("input", nargs="+", help="one or more .JAM files or directories")
    parser.add_argument("-o", "--output", help="output asm file (one input) or directory")
    parser.add_argument("--encoding", default="cp932", help="script text encoding (default: cp932)")
    args = parser.parse_args(argv)
    try:
        import codecs
        codecs.lookup(args.encoding)
        entries = collect_inputs(args.input)
        destinations = choose_outputs(entries, args.output)
        failures = 0
        for jam, output in destinations:
            try:
                source_bytes = jam.read_bytes()
                asm, warnings = render_script(jam, source_bytes, args.encoding, load_script_context(jam))
                output.parent.mkdir(parents=True, exist_ok=True)
                output.write_text(asm, encoding="utf-8", newline="\n")
                print(f"OK {jam.name} -> {output} ({len(source_bytes)} bytes, {hashlib.sha256(source_bytes).hexdigest()})")
                for warning in warnings:
                    print(f"WARN {jam.name}: {warning}", file=sys.stderr)
            except (OSError, FormatError, UnicodeError, ValueError) as exc:
                failures += 1
                print(f"ERROR {jam}: {exc}", file=sys.stderr)
        return 1 if failures else 0
    except (FormatError, OSError, UnicodeError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())



