from __future__ import annotations

import argparse
import codecs
import json
import os
import re
import struct
import sys
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from opcodelist import (
    JUMP_OPCODES,
    OPCODES,
    OP_SUBOPCODES,
    PUSH_SUBOPCODES,
    SAFE_CAST_TYPES,
)

MAGIC = b"SCR "


class FormatError(Exception):
    pass


@dataclass
class Symbol:
    index: int
    raw_name: bytes
    target: int

    @property
    def ident(self) -> str:
        return f"sym_{self.index:04d}"


@dataclass
class Instruction:
    offset: int
    opcode: int
    operands: tuple
    size: int


@dataclass
class ScrFile:
    revision: int
    global_data: bytes
    pre_data: bytes
    code: bytes
    jump_table: list[int]
    symbols: list[Symbol]
    instructions: list[Instruction]


def checked_encoding(name: str) -> str:
    try:
        return codecs.lookup(name).name
    except LookupError as exc:
        raise FormatError(f"未知编码 {name!r}") from exc


def read_u32(data: bytes, offset: int, field: str) -> tuple[int, int]:
    if offset + 4 > len(data):
        raise FormatError(f"文件偏移 0x{offset:X}: {field} 的 u32 越界")
    return struct.unpack_from("<I", data, offset)[0], offset + 4


def read_cstring(data: bytes, offset: int, section_name: str) -> tuple[bytes, int]:
    end = data.find(b"\0", offset)
    if end < 0:
        raise FormatError(f"{section_name} 偏移 0x{offset:X}: 缺少 NUL 终止符")
    return data[offset:end], end + 1


def parse_script(data: bytes, encoding: str, source: str) -> ScrFile:
    if len(data) < 28:
        raise FormatError(f"{source}: 文件短于 SCR 固定头（至少 28 字节）")
    if data[:4] != MAGIC:
        raise FormatError(f"{source}: magic 不匹配，应为 ASCII 'SCR '")
    revision = struct.unpack_from("<I", data, 4)[0]
    global_size = struct.unpack_from("<I", data, 8)[0]
    pos = 12

    def take_region(size: int, label: str) -> bytes:
        nonlocal pos
        end = pos + size
        if end > len(data):
            raise FormatError(f"{source}: {label} 在文件偏移 0x{pos:X} 超出文件边界")
        value = data[pos:end]
        pos = end
        return value

    global_data = take_region(global_size, "global_data")
    pre_size, pos = read_u32(data, pos, "pre_size")
    pre_data = take_region(pre_size, "pre_data")
    code_size, pos = read_u32(data, pos, "code_size")
    code = take_region(code_size, "code")
    jump_size, pos = read_u32(data, pos, "jump_size")
    jump_bytes = take_region(jump_size, "jump_table")
    if jump_size % 4:
        raise FormatError(f"{source}: jump_size={jump_size} 不是 4 的倍数")
    jump_table = list(struct.unpack(f"<{jump_size // 4}I", jump_bytes)) if jump_size else []
    symbol_size, pos = read_u32(data, pos, "symbol_size")
    symbol_bytes = take_region(symbol_size, "symbols")
    if pos != len(data):
        raise FormatError(f"{source}: 文件尾还有 {len(data) - pos} 个未解释字节（偏移 0x{pos:X}）")

    symbols: list[Symbol] = []
    sp = 0
    while sp < len(symbol_bytes):
        raw_name, next_pos = read_cstring(symbol_bytes, sp, "symbols")
        if next_pos + 4 > len(symbol_bytes):
            raise FormatError(f"{source}: symbol record 在符号区偏移 0x{sp:X} 截断")
        target = struct.unpack_from("<I", symbol_bytes, next_pos)[0]
        symbols.append(Symbol(len(symbols), raw_name, target))
        sp = next_pos + 4

    instructions: list[Instruction] = []
    pc = 0
    while pc < len(code):
        start = pc
        opcode = code[pc]
        pc += 1
        if opcode not in OPCODES:
            raise FormatError(f"{source}: code+0x{start:X}: 未知主 opcode 0x{opcode:02X}")
        if opcode == 0x00:
            if pc >= len(code):
                raise FormatError(f"{source}: code+0x{start:X}: PUSH 缺少子 opcode")
            sub = code[pc]
            pc += 1
            spec = PUSH_SUBOPCODES.get(sub)
            if spec is None:
                raise FormatError(f"{source}: code+0x{start:X}: 未知 PUSH 子 opcode 0x{sub:02X}")
            if sub == 0x0A:
                raw, pc = read_cstring(code, pc, "code PUSH_STRING")
                operands = (sub, raw)
            else:
                if pc + 4 > len(code):
                    raise FormatError(f"{source}: code+0x{start:X}: {spec['mnemonic']} 的 4 字节操作数被截断")
                value = code[pc:pc + 4]
                pc += 4
                operands = (sub, value)
        elif opcode == 0x02:
            if pc >= len(code):
                raise FormatError(f"{source}: code+0x{start:X}: OP 缺少子 opcode")
            sub = code[pc]
            pc += 1
            if sub not in OP_SUBOPCODES:
                raise FormatError(f"{source}: code+0x{start:X}: 未知 OP 子 opcode 0x{sub:02X}")
            if sub == 0x08:
                if pc >= len(code):
                    raise FormatError(f"{source}: code+0x{start:X}: CAST 缺少类型 selector")
                cast_type = code[pc]
                pc += 1
                if cast_type not in SAFE_CAST_TYPES:
                    raise FormatError(
                        f"{source}: code+0x{start:X}: CAST selector 0x{cast_type:02X} 未被加载器安全性证据确认"
                    )
                operands = (sub, cast_type)
            else:
                operands = (sub,)
        elif opcode in JUMP_OPCODES:
            if pc + 4 > len(code):
                raise FormatError(f"{source}: code+0x{start:X}: 跳转表索引被截断")
            index = struct.unpack_from("<I", code, pc)[0]
            pc += 4
            if index >= len(jump_table):
                raise FormatError(f"{source}: code+0x{start:X}: jump table 索引 {index} 越界（表长 {len(jump_table)}）")
            operands = (index,)
        elif opcode == 0x08:
            raw, pc = read_cstring(code, pc, "code JUMP_SYMBOL")
            operands = (raw,)
        elif opcode in (0x09, 0x0A):
            first, pc = read_cstring(code, pc, "code script_path")
            second, pc = read_cstring(code, pc, "code entry_name")
            operands = (first, second)
        elif opcode == 0x0B:
            text, pc = read_cstring(code, pc, "code TEXT_COMMAND")
            operands = (text,)
        elif opcode == 0x0C:
            if pc + 5 > len(code):
                raise FormatError(f"{source}: code+0x{start:X}: CALL_HOST 操作数被截断")
            native_id = struct.unpack_from("<I", code, pc)[0]
            argc = code[pc + 4]
            pc += 5
            operands = (native_id, argc)
        else:
            operands = ()
        instructions.append(Instruction(start, opcode, operands, pc - start))

    boundaries = {ins.offset for ins in instructions}
    boundaries.add(len(code))
    for index, target in enumerate(jump_table):
        if target not in boundaries:
            raise FormatError(f"{source}: jump_table[{index}] 指向非指令边界 code+0x{target:X}")
    for symbol in symbols:
        try:
            symbol.raw_name.decode(encoding, errors="strict")
        except UnicodeDecodeError as exc:
            # Invalid display bytes remain representable using {{HH}} tokens;
            # the name still keeps its original bytes for symbol matching.
            pass
        if symbol.target not in boundaries or symbol.target == len(code):
            raise FormatError(f"{source}: 符号表第 {symbol.index} 项目标不是指令起始位置：code+0x{symbol.target:X}")

    # A JUMP_SYMBOL resolves by the engine's multibyte case-insensitive name lookup.
    name_map: dict[str, list[int]] = {}
    for symbol in symbols:
        try:
            key = symbol.raw_name.decode(encoding, errors="strict").casefold()
        except UnicodeDecodeError:
            key = "bytes:" + symbol.raw_name.hex()
        name_map.setdefault(key, []).append(symbol.index)
    for ins in instructions:
        if ins.opcode == 0x08:
            raw = ins.operands[0]
            try:
                key = raw.decode(encoding, errors="strict").casefold()
            except UnicodeDecodeError:
                key = "bytes:" + raw.hex()
            if key not in name_map:
                raise FormatError(f"{source}: code+0x{ins.offset:X}: JUMP_SYMBOL 名称未在符号表定义")

    return ScrFile(revision, global_data, pre_data, code, jump_table, symbols, instructions)


def quote_bytes(raw: bytes, encoding: str) -> str:
    out: list[str] = ['"']
    i = 0
    while i < len(raw):
        chosen = None
        for width in (1, 2):
            if i + width > len(raw):
                continue
            piece = raw[i:i + width]
            try:
                text = piece.decode(encoding, errors="strict")
            except UnicodeDecodeError:
                continue
            if not text:
                continue
            chosen = (piece, text)
            break
        if chosen is None:
            out.append(f"{{{{{raw[i]:02X}}}}}")
            i += 1
            continue
        piece, text = chosen
        # Keep the ideographic space as text so it can be re-encoded.
        if any(
            ch != "\u3000" and (not ch.isprintable() or unicodedata.category(ch) in {"Co", "Cf", "Cs"})
            for ch in text
        ):
            out.extend(f"{{{{{b:02X}}}}}" for b in piece)
        else:
            escaped = text.replace("\\", "\\\\").replace('"', '\\"')
            escaped = escaped.replace("{", "\\{").replace("}", "\\}")
            out.append(escaped)
        i += len(piece)
    out.append('"')
    return "".join(out)


def label_for(offset: int, code_size: int) -> str:
    return f"loc_{offset:08X}" if offset < code_size else "loc_code_end"


def byte_lines(data: bytes, indent: str = "    ") -> list[str]:
    lines: list[str] = []
    for start in range(0, len(data), 16):
        values = ", ".join(f"0x{byte:02X}" for byte in data[start:start + 16])
        lines.append(f"{indent}.byte {values}")
    return lines


def format_f32(raw: bytes) -> str:
    bits = struct.unpack("<I", raw)[0]
    value = struct.unpack("<f", raw)[0]
    if not (value == value or value in (float("inf"), float("-inf"))):
        return f"bits:0x{bits:08X}"
    return repr(value)


def entry_offsets(scr: ScrFile) -> set[int]:
    return set(scr.jump_table) | {symbol.target for symbol in scr.symbols}


def text_push_uses(scr: ScrFile) -> dict[int, tuple[str, int]]:
    """Map literal instruction indices to their semantic ASM alias and host call."""
    entries = entry_offsets(scr)
    stack: list[int | None] = []
    uses: dict[int, tuple[str, int]] = {}
    host_aliases = {
        1: "PUSH_NAME", 31: "PUSH_CHOICE", 32: "PUSH_CHOICE",
        33: "PUSH_CHOICE", 35: "PUSH_CHAPTER", 39: "PUSH_TEXT_FORMAT",
    }
    for index, instruction in enumerate(scr.instructions):
        if instruction.offset in entries:
            stack.clear()
        opcode, operands = instruction.opcode, instruction.operands
        if opcode == 0x00:
            if operands[0] in (0x06, 0x09, 0x0A):
                stack.append(index)
            elif stack:
                stack[-1] = None  # An indexed variable replaces the index on the stack.
        elif opcode == 0x02:
            if operands[0] >= 0x09 and stack:
                stack.pop()
            if stack:
                stack[-1] = None
        elif opcode == 0x01:
            if stack:
                stack.pop()
        elif opcode == 0x0C:
            native, count = operands
            if count and len(stack) >= count:
                args = stack[-count:]
                alias = host_aliases.get(native)
                if native == 0 and count >= 2 and args[0] is not None:
                    selector = scr.instructions[args[0]].operands
                    if selector == (0x06, b"\x0b\0\0\0"):
                        alias = "PUSH_NOTICE"
                        args = args[1:2]
                elif native not in (31, 32):
                    args = args[:1]
                if alias:
                    for producer in args:
                        if producer is not None and scr.instructions[producer].operands[0] == 0x0A:
                            uses[producer] = (alias, index)
            # Later calls are analyzed from local producers with known identity.
            stack.clear()
        elif opcode != 0x0B:
            stack.clear()
    return uses


def render_asm(scr: ScrFile, encoding: str, source_name: str) -> str:
    labels = entry_offsets(scr)
    text_uses = text_push_uses(scr)

    # Stable symbol IDs preserve table identity even when names repeat.
    symbol_ids_by_key: dict[str, list[int]] = {}
    for symbol in scr.symbols:
        try:
            key = symbol.raw_name.decode(encoding, errors="strict").casefold()
        except UnicodeDecodeError:
            key = "bytes:" + symbol.raw_name.hex()
        symbol_ids_by_key.setdefault(key, []).append(symbol.index)

    lines = [
        "; Studio e.go! SCR semantic assembly",
        ".format SCR",
        f".encoding {encoding}",
        f".source {json.dumps(source_name, ensure_ascii=False)}",
        f".revision {scr.revision}",
        ".global_data",
        *byte_lines(scr.global_data),
        ".end_global_data",
        ".pre_data",
        *byte_lines(scr.pre_data),
        ".end_pre_data",
        ".jump_table",
    ]
    for index, target in enumerate(scr.jump_table):
        lines.append(f"    .jt {index}, {label_for(target, len(scr.code))}")
    lines.extend([".end_jump_table", ".symbols"])
    for symbol in scr.symbols:
        target = label_for(symbol.target, len(scr.code))
        name = quote_bytes(symbol.raw_name, encoding)
        lines.append(f"    .symbol {symbol.ident}, {name}, {target}")
    lines.extend([".end_symbols", ".code"])

    for index, ins in enumerate(scr.instructions):
        if ins.offset in labels:
            if lines[-1] != "":
                lines.append("")
            lines.append(f"{label_for(ins.offset, len(scr.code))}:")
        op = ins.opcode
        operands = ins.operands
        if op == 0x00:
            sub = operands[0]
            spec = PUSH_SUBOPCODES[sub]
            if sub == 0x06:
                arg = struct.unpack("<i", operands[1])[0]
                rendered = str(arg)
            elif sub == 0x09:
                rendered = format_f32(operands[1])
            elif sub == 0x0A:
                rendered = quote_bytes(operands[1], encoding)
            else:
                rendered = str(struct.unpack("<I", operands[1])[0])
            use = text_uses.get(index)
            mnemonic = use[0] if use else spec["mnemonic"]
            line = f"    {mnemonic} {rendered}"
        elif op == 0x02:
            sub = operands[0]
            mnemonic = OP_SUBOPCODES[sub]
            if sub == 0x08:
                line = f"    CAST {operands[1]}"
            else:
                line = f"    {mnemonic}"
        elif op in JUMP_OPCODES:
            target = scr.jump_table[operands[0]]
            line = f"    {OPCODES[op]['mnemonic']} {label_for(target, len(scr.code))}, jt={operands[0]}"
        elif op == 0x08:
            raw = operands[0]
            try:
                key = raw.decode(encoding, errors="strict").casefold()
            except UnicodeDecodeError:
                key = "bytes:" + raw.hex()
            index = symbol_ids_by_key[key][0]
            line = f"    JUMP_SYMBOL @{scr.symbols[index].ident}, {quote_bytes(raw, encoding)}"
        elif op in (0x09, 0x0A):
            line = f"    {OPCODES[op]['mnemonic']} {quote_bytes(operands[0], encoding)}, {quote_bytes(operands[1], encoding)}"
        elif op == 0x0B:
            line = f"    TEXT_COMMAND {quote_bytes(operands[0], encoding)}"
        elif op == 0x0C:
            line = f"    CALL_HOST {operands[0]}, {operands[1]}"
        else:
            line = f"    {OPCODES[op]['mnemonic']}"
        lines.append(line)
    if len(scr.code) in labels:
        if lines[-1] != "":
            lines.append("")
        lines.append("loc_code_end:")
    lines.extend([".end_code", ""])
    return "\n".join(lines)


def disassemble_file(input_path: Path, output_path: Path, encoding: str, force: bool) -> None:
    if output_path.exists() and not force:
        raise FormatError(f"拒绝覆盖已有输出：{output_path}（如确认覆盖，使用 --force）")
    raw = input_path.read_bytes()
    script = parse_script(raw, encoding, str(input_path))
    text = render_asm(script, encoding, input_path.name)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(text, encoding="utf-8", newline="\n")
    print(f"OK  {input_path} -> {output_path}  ({len(script.instructions)} instructions)")


def collect_inputs(path: Path) -> list[Path]:
    if path.is_file():
        return [path]
    if path.is_dir():
        found = sorted(p for p in path.rglob("*.scr") if p.is_file())
        if not found:
            raise FormatError(f"目录中没有 .scr 文件：{path}")
        return found
    raise FormatError(f"输入不存在：{path}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Studio e.go! SCR semantic disassembler")
    parser.add_argument("inputs", nargs="+", type=Path, help="一个或多个 SCR 文件，或含 .scr 文件的目录")
    parser.add_argument("-o", "--output", type=Path, help="输出 asm.txt 文件或目录")
    parser.add_argument("--encoding", default="cp932", help="SCR 字符串编码（默认 cp932）")
    parser.add_argument("--force", action="store_true", help="允许覆盖已有输出文件")
    args = parser.parse_args(argv)
    try:
        encoding = checked_encoding(args.encoding)
        expanded: list[tuple[Path, Path | None]] = []
        for source in args.inputs:
            batch = collect_inputs(source)
            if source.is_dir():
                expanded.extend((item, source) for item in batch)
            else:
                expanded.append((batch[0], None))
        if not expanded:
            raise FormatError("没有可处理的输入文件")
        batch_mode = len(args.inputs) > 1 or any(source.is_dir() for source in args.inputs)
        if batch_mode:
            out_root = args.output
            if out_root is None:
                if len(args.inputs) == 1 and args.inputs[0].is_dir():
                    out_root = args.inputs[0].with_name(args.inputs[0].name + "_asm")
                else:
                    out_root = None
            planned: list[tuple[Path, Path]] = []
            for item, source_dir in expanded:
                if out_root is None:
                    dest = item.with_name(item.name + ".asm.txt")
                elif source_dir is not None:
                    prefix = Path() if len(args.inputs) == 1 else Path(source_dir.name)
                    dest = out_root / prefix / item.relative_to(source_dir).with_name(item.name + ".asm.txt")
                else:
                    dest = out_root / (item.name + ".asm.txt")
                planned.append((item, dest))
            if len({dest.resolve() for _, dest in planned}) != len(planned):
                raise FormatError("多个输入映射到同一输出路径")
            for item, dest in planned:
                disassemble_file(item, dest, encoding, args.force)
        else:
            item = expanded[0][0]
            dest = args.output if args.output else item.with_name(item.name + ".asm.txt")
            disassemble_file(item, dest, encoding, args.force)
    except (OSError, FormatError, UnicodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
