#!/usr/bin/env python3
"""Assemble semantic Stay JAM asm.txt files back into binary .JAM scripts."""
from __future__ import annotations

import argparse
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

from opcodelist import OPCODES, BY_MNEMONIC, load_script_context


class AssemblyError(Exception):
    pass


@dataclass
class Instruction:
    line_no: int
    opcode: int
    operands: list[str]
    options: list[str] = field(default_factory=list)


@dataclass
class Label:
    line_no: int
    name: str


@dataclass
class DataBytes:
    line_no: int
    data: bytes


@dataclass
class Program:
    encoding: str | None = None
    source_name: str | None = None
    script_index: int | None = None
    extern_labels: dict[str, str | None] = field(default_factory=dict)
    extern_scripts: dict[str, str | None] = field(default_factory=dict)
    events: list[Instruction | Label | DataBytes] = field(default_factory=list)


def strip_comment(line: str) -> str:
    quoted = False
    escaped = False
    for index, char in enumerate(line):
        if quoted:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                quoted = False
        elif char == '"':
            quoted = True
        elif char == ";":
            return line[:index]
    if quoted:
        raise AssemblyError("unterminated quote")
    return line


def split_operands(source: str):
    if not source.strip():
        return []
    parts = []
    start = 0
    quoted = False
    escaped = False
    for index, char in enumerate(source):
        if quoted:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                quoted = False
        elif char == '"':
            quoted = True
        elif char == ",":
            parts.append(source[start:index].strip())
            start = index + 1
    if quoted:
        raise AssemblyError("unterminated quote in operands")
    parts.append(source[start:].strip())
    if any(not item for item in parts):
        raise AssemblyError("empty operand")
    return parts


def parse_symbol(token: str, prefix: str):
    match = re.fullmatch(re.escape(prefix) + r"_(\d+)", token, flags=re.IGNORECASE)
    if not match:
        raise AssemblyError(f"expected {prefix}_NNNNN symbol, got {token!r}")
    value = int(match.group(1), 10)
    if not 0 <= value <= 0xFFFFFFFF:
        raise AssemblyError(f"{prefix} symbol index is out of range: {value}")
    return value


def parse_number(token: str, bits=32):
    try:
        value = int(token, 0)
    except ValueError as exc:
        raise AssemblyError(f"invalid integer operand {token!r}") from exc
    if not 0 <= value < (1 << bits):
        raise AssemblyError(f"integer operand {value} does not fit in {bits} bits")
    return value


def decode_asm_string(token: str, encoding: str) -> bytes:
    if len(token) < 2 or token[0] != '"' or token[-1] != '"':
        raise AssemblyError("string operand must be enclosed in double quotes")
    body = token[1:-1]
    output = bytearray()
    index = 0
    while index < len(body):
        char = body[index]
        if char == "\\":
            index += 1
            if index >= len(body):
                raise AssemblyError("dangling backslash escape in string")
            escaped = body[index]
            if escaped not in ('\\', '"', '{'):
                raise AssemblyError(f"unsupported string escape \\{escaped}")
            output.extend(escaped.encode(encoding, errors="strict"))
            index += 1
            continue
        if body.startswith("{{", index):
            end = body.find("}}", index + 2)
            if end < 0:
                raise AssemblyError("unclosed byte placeholder; expected {{XX}} or {{XX:YY}}")
            digits = body[index + 2:end]
            if not re.fullmatch(r"[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2})*", digits):
                raise AssemblyError(f"invalid byte placeholder {{{{{digits}}}}}")
            output.extend(int(part, 16) for part in digits.split(":"))
            index = end + 2
            continue
        if char in ("\r", "\n"):
            raise AssemblyError("literal line breaks are not allowed inside a string operand")
        output.extend(char.encode(encoding, errors="strict"))
        index += 1
    encoded = bytes(output)
    if not encoded or encoded[-1] not in (0x0A, 0x0D):
        raise AssemblyError("line string must end with an explicit {{0A}} or {{0D}} token")
    if any(byte in (0x0A, 0x0D) for byte in encoded[:-1]):
        raise AssemblyError("line string contains an internal CR/LF byte")
    return encoded


def line_parts(token: str, encoding: str):
    encoded = decode_asm_string(token, encoding)
    return encoded[:-1], encoded[-1]


def parse_program(path: Path) -> Program:
    try:
        source = path.read_text(encoding="utf-8-sig")
    except UnicodeError as exc:
        raise AssemblyError(f"asm input must be UTF-8: {exc}") from exc
    program = Program()
    last_choice = None
    for line_no, original in enumerate(source.splitlines(), 1):
        try:
            line = strip_comment(original).strip()
            if not line:
                continue
            if line.endswith(":"):
                name = line[:-1].strip()
                if not re.fullmatch(r"label_\d+", name, flags=re.IGNORECASE):
                    raise AssemblyError(f"unsupported label name {name!r}")
                program.events.append(Label(line_no, name.casefold()))
                last_choice = None
                continue
            if line.startswith("."):
                directive, _, rest = line.partition(" ")
                directive = directive.casefold()
                rest = rest.strip()
                if directive == ".encoding":
                    if not rest:
                        raise AssemblyError(".encoding requires a codec name")
                    program.encoding = rest
                elif directive == ".source_name":
                    if rest.startswith('"'):
                        program.source_name = rest[1:-1].replace('\\"', '"').replace('\\\\', '\\')
                    else:
                        program.source_name = rest
                elif directive == ".script_index":
                    program.script_index = parse_symbol(rest, "script")
                elif directive == ".original_size":
                    parse_number(rest)
                elif directive == ".extern_label":
                    parts = split_operands(rest)
                    if not parts:
                        raise AssemblyError(".extern_label requires a label symbol")
                    parse_symbol(parts[0], "label")
                    target = None
                    if len(parts) > 1:
                        if len(parts) != 2 or not (parts[1].startswith('"') and parts[1].endswith('"')):
                            raise AssemblyError(".extern_label target must be a quoted name")
                        target = parts[1][1:-1]
                    program.extern_labels[parts[0].casefold()] = target
                elif directive == ".extern_script":
                    parts = split_operands(rest)
                    if not parts:
                        raise AssemblyError(".extern_script requires a script symbol")
                    parse_symbol(parts[0], "script")
                    target = None
                    if len(parts) > 1:
                        if len(parts) != 2 or not (parts[1].startswith('"') and parts[1].endswith('"')):
                            raise AssemblyError(".extern_script target must be a quoted name")
                        target = parts[1][1:-1]
                    program.extern_scripts[parts[0].casefold()] = target
                elif directive == ".byte":
                    values = split_operands(rest)
                    if not values:
                        raise AssemblyError(".byte requires one or more values")
                    raw = bytes(parse_number(value, 8) for value in values)
                    program.events.append(DataBytes(line_no, raw))
                else:
                    raise AssemblyError(f"unknown directive {directive}")
                last_choice = None
                continue
            mnemonic, _, operand_text = line.partition(" ")
            mnemonic = mnemonic.upper()
            if mnemonic == "OPTION":
                if last_choice is None:
                    raise AssemblyError("OPTION must immediately follow a CHOICE instruction")
                parts = split_operands(operand_text)
                if len(parts) != 1:
                    raise AssemblyError("OPTION takes exactly one quoted line")
                last_choice.options.append(parts[0])
                continue
            opcode = BY_MNEMONIC.get(mnemonic)
            if opcode is None:
                raise AssemblyError(f"unknown mnemonic {mnemonic!r}")
            operands = split_operands(operand_text)
            definition = OPCODES[opcode]
            expected = sum(0 if kind == "choice_list" else 1 for kind in definition["schema"])
            if len(operands) != expected:
                raise AssemblyError(f"{mnemonic} expects {expected} operand(s), got {len(operands)}")
            record = Instruction(line_no, opcode, operands)
            program.events.append(record)
            last_choice = record if opcode == 0x08 else None
        except (AssemblyError, UnicodeEncodeError) as exc:
            if isinstance(exc, UnicodeEncodeError):
                message = f"character is not encodable: {exc}"
            else:
                message = str(exc)
            raise AssemblyError(f"{path.name}:{line_no}: {message}") from exc
    return program


def encode_instruction(instruction: Instruction, encoding: str,
                       declared_labels: set[str], declared_scripts: set[str]) -> bytes:
    definition = OPCODES[instruction.opcode]
    output = bytearray(instruction.opcode.to_bytes(4, "little"))
    operand_index = 0
    for kind in definition["schema"]:
        if kind == "choice_list":
            if len(instruction.options) > 2048:
                raise AssemblyError(f"line {instruction.line_no}: too many choice options")
            output.extend(len(instruction.options).to_bytes(4, "little"))
            for option in instruction.options:
                body, eol = line_parts(option, encoding)
                if len(body) > 258:
                    raise AssemblyError(f"line {instruction.line_no}: choice option exceeds VM limit")
                output.extend(body)
                output.append(eol)
            continue
        token = instruction.operands[operand_index]
        operand_index += 1
        if kind == "u32":
            value = parse_number(token)
            output.extend(value.to_bytes(4, "little"))
        elif kind == "script_ref":
            name = token.casefold()
            if name not in declared_scripts:
                raise AssemblyError(f"line {instruction.line_no}: unresolved script symbol {token}")
            value = parse_symbol(token, "script")
            output.extend(value.to_bytes(4, "little"))
        elif kind == "label_ref":
            name = token.casefold()
            if name not in declared_labels:
                raise AssemblyError(f"line {instruction.line_no}: unresolved label symbol {token}")
            value = parse_symbol(token, "label")
            output.extend(value.to_bytes(4, "little"))
        elif kind in ("line260", "line4095"):
            body, eol = line_parts(token, encoding)
            max_size = 259 if kind == "line260" else 4094
            if len(body) > max_size:
                raise AssemblyError(f"line {instruction.line_no}: text exceeds {kind} limit")
            output.extend(body)
            output.append(eol)
        elif kind == "counted_line":
            body, eol = line_parts(token, encoding)
            if len(body) > 3823:
                raise AssemblyError(f"line {instruction.line_no}: counted text exceeds VM buffer")
            output.extend(len(body).to_bytes(4, "little"))
            output.extend(body)
            output.append(eol)
        else:
            raise AssemblyError(f"line {instruction.line_no}: unsupported field type {kind}")
    if operand_index != len(instruction.operands):
        raise AssemblyError(f"line {instruction.line_no}: extra operands")
    return bytes(output)


def build_program(program: Program, encoding: str, context):
    output = bytearray()
    label_offsets = {}
    extern_labels = set(program.extern_labels)
    extern_scripts = set(program.extern_scripts)
    label_definitions = set()
    for event in program.events:
        if isinstance(event, Label):
            if event.name in label_definitions:
                raise AssemblyError(f"line {event.line_no}: duplicate label {event.name}")
            label_definitions.add(event.name)
    for event in program.events:
        if isinstance(event, Label):
            label_offsets[event.name] = len(output)
        elif isinstance(event, DataBytes):
            output.extend(event.data)
        else:
            output.extend(encode_instruction(event, encoding, label_definitions | extern_labels,
                                             extern_scripts))
    all_refs = set()
    for event in program.events:
        if isinstance(event, Instruction):
            for kind, token in zip((k for k in OPCODES[event.opcode]["schema"] if k != "choice_list"), event.operands):
                if kind == "label_ref":
                    all_refs.add(token.casefold())
                elif kind == "script_ref":
                    if token.casefold() not in extern_scripts:
                        raise AssemblyError(f"line {event.line_no}: unresolved script symbol {token}")
    missing = sorted(all_refs - (label_definitions | extern_labels))
    if missing:
        raise AssemblyError(f"unresolved label symbol(s): {', '.join(missing)}")

    # Current VM scripts call label 0 in TCOUNTER.JAM. Its table entry is at
    # offset zero. If an assembly moves any external LBL.CAC target, fail closed
    # rather than silently emit a binary that jumps into the wrong record.
    if program.script_index is not None and context.get("labels"):
        for label_id, target_script_id, old_offset in context["labels"]:
            if target_script_id != program.script_index:
                continue
            name = f"label_{label_id:05d}"
            if name not in label_offsets:
                raise AssemblyError(
                    f"LBL.CAC maps {name} into this script, but the symbol is absent from asm"
                )
            if label_offsets[name] != old_offset:
                raise AssemblyError(
                    f"{name} moved from {old_offset:#x} to {label_offsets[name]:#x}; "
                    "LBL.CAC relocation is required and is not emitted by this JAM-only assembler"
                )
    return bytes(output), label_offsets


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
        return root / "汉化" / "JAM_rebuild"
    return input_path.parent / (input_path.stem + "_rebuild" if input_path.is_file() else input_path.name + "_rebuild")


def in_dir(path: Path, parent: Path):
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
            raise AssemblyError(f"input does not exist: {source}")
        if source.is_dir():
            matches = sorted(
                (p for p in source.rglob("*") if p.is_file() and p.name.casefold().endswith(".asm.txt")),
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
            raise AssemblyError(f"input is neither a file nor directory: {source}")
    if not entries:
        raise AssemblyError("no .asm.txt files found")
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
                raise AssemblyError("multiple/directory inputs require -o to be a directory")
        else:
            if target.exists() and target.is_file():
                raise AssemblyError("output path is a file")
            base_dir = target
    else:
        base_dir = None

    out = []
    for source, input_dir in entries:
        if file_target:
            target = file_target
        else:
            if output_arg:
                directory = base_dir
            elif input_dir is not None:
                default_dir = default_output_dir(input_dir)
                try:
                    relative = source.parent.relative_to(input_dir)
                except ValueError:
                    relative = Path()
                directory = default_dir / relative
            else:
                directory = default_output_dir(source)
            base_name = source.name[:-8] if source.name.casefold().endswith(".asm.txt") else source.stem
            target = directory / f"{base_name}.JAM"
        root = project_root(source)
        if root and in_dir(target, root / "DATA"):
            raise AssemblyError("refusing to write rebuilt scripts into the original DATA directory")
        out.append((source, target))

    targets = [str(dst).casefold() for _, dst in out]
    if len(targets) != len(set(targets)):
        raise AssemblyError("multiple inputs map to the same output; choose distinct names or separate directories")
    return out


def main(argv=None):
    parser = argparse.ArgumentParser(description="Assemble UTF-8 semantic asm.txt into Stay .JAM scripts")
    parser.add_argument("input", nargs="+", help="one or more .asm.txt files or directories")
    parser.add_argument("-o", "--output", help="output rebuilt file (one input) or directory")
    parser.add_argument("--encoding", help="codec for every text field; overrides .encoding")
    args = parser.parse_args(argv)
    try:
        import codecs
        entries = collect_inputs(args.input)
        outputs = choose_outputs(entries, args.output)
        failures = 0
        for asm_path, out_path in outputs:
            try:
                program = parse_program(asm_path)
                encoding = args.encoding or program.encoding
                if not encoding:
                    raise AssemblyError("no encoding selected; use --encoding or .encoding directive")
                codecs.lookup(encoding)
                context = load_script_context(asm_path)
                binary, _ = build_program(program, encoding, context)
                out_path.parent.mkdir(parents=True, exist_ok=True)
                out_path.write_bytes(binary)
                print(f"OK {asm_path.name} -> {out_path} ({len(binary)} bytes; text codec={encoding})")
            except (OSError, AssemblyError, UnicodeError, ValueError) as exc:
                failures += 1
                print(f"ERROR {asm_path}: {exc}", file=sys.stderr)
        return 1 if failures else 0
    except (AssemblyError, OSError, UnicodeError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

