from __future__ import annotations

import argparse
import codecs
import json
import math
import re
import struct
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from opcodelist import JUMP_OPCODES, OPCODES, OP_SUBOPCODES, PUSH_SUBOPCODES, SAFE_CAST_TYPES, TEXT_PUSH_KINDS


class AssemblyError(Exception):
    pass


@dataclass
class SymbolDef:
    ident: str
    name: bytes
    target: str
    line: int


@dataclass
class Instruction:
    mnemonic: str
    args: list[Any]
    line: int
    offset: int = 0
    encoded_size: int = 0


@dataclass
class Program:
    encoding: str = ""
    source_name: str = ""
    revision: int | None = None
    global_data: bytearray = field(default_factory=bytearray)
    pre_data: bytearray = field(default_factory=bytearray)
    jump_defs: dict[int, tuple[str, int]] = field(default_factory=dict)
    symbols: list[SymbolDef] = field(default_factory=list)
    instructions: list[Instruction] = field(default_factory=list)
    labels: dict[str, int] = field(default_factory=dict)


def lookup_encoding(name: str) -> str:
    try:
        return codecs.lookup(name).name
    except LookupError as exc:
        raise AssemblyError(f"未知编码 {name!r}") from exc


def strip_comment(line: str) -> str:
    quoted = False
    escaped = False
    i = 0
    while i < len(line):
        ch = line[i]
        if quoted:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                quoted = False
        else:
            if ch == '"':
                quoted = True
            elif ch == ";":
                return line[:i]
        i += 1
    return line


def split_operands(text: str) -> list[str]:
    if not text.strip():
        return []
    out: list[str] = []
    start = 0
    quoted = escaped = False
    for i, ch in enumerate(text):
        if quoted:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                quoted = False
        elif ch == '"':
            quoted = True
        elif ch == ",":
            out.append(text[start:i].strip())
            start = i + 1
    if quoted:
        raise AssemblyError("字符串缺少结束双引号")
    out.append(text[start:].strip())
    return out


BYTE_ATOM = re.compile(r"\{\{([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2})*)\}\}")


def quoted_parts(token: str, line_no: int) -> list[str | bytes]:
    token = token.strip()
    if len(token) < 2 or token[0] != '"' or token[-1] != '"':
        raise AssemblyError(f"第 {line_no} 行：需要双引号字符串，实际为 {token!r}")
    body = token[1:-1]
    out: list[str | bytes] = []
    chars: list[str] = []

    def flush() -> None:
        if chars:
            out.append("".join(chars))
            chars.clear()

    i = 0
    while i < len(body):
        if body.startswith("{{", i):
            match = BYTE_ATOM.match(body, i)
            if match:
                flush()
                out.append(bytes.fromhex(match[1].replace(":", " ")))
                i = match.end()
                continue
        ch = body[i]
        if ch == "\\":
            i += 1
            if i >= len(body):
                raise AssemblyError(f"第 {line_no} 行：字符串末尾反斜杠不完整")
            escaped = body[i]
            if escaped not in ('\\', '"', "{", "}"):
                raise AssemblyError(f"第 {line_no} 行：不支持的字符串转义 \\{escaped}")
            chars.append(escaped)
            i += 1
            continue
        if ch in "\r\n\0":
            raise AssemblyError(f"第 {line_no} 行：字符串中包含物理换行或 NUL；请使用规范占位符或拆分字段")
        chars.append(ch)
        i += 1
    flush()
    return out


def parse_quoted(token: str, encoding: str, line_no: int) -> bytes:
    try:
        return b"".join(part if isinstance(part, bytes) else part.encode(encoding)
                        for part in quoted_parts(token, line_no))
    except UnicodeEncodeError as exc:
        bad = exc.object[exc.start:exc.end]
        raise AssemblyError(f"第 {line_no} 行：字符串含 {encoding} 不可编码字符 {bad!r}") from exc


def parse_int(token: str, line_no: int, label: str = "整数") -> int:
    token = token.strip().replace("_", "")
    try:
        if re.fullmatch(r"[+-]?0[xX][0-9A-Fa-f]+", token):
            return int(token, 16)
        return int(token, 10)
    except ValueError as exc:
        raise AssemblyError(f"第 {line_no} 行：{label}格式无效：{token!r}") from exc


def parse_label(token: str, line_no: int) -> str:
    token = token.strip()
    if not re.fullmatch(r"[A-Za-z_.$][A-Za-z0-9_.$]*", token):
        raise AssemblyError(f"第 {line_no} 行：标签名无效：{token!r}")
    return token


def parse_asm(path: Path, override_encoding: str | None) -> Program:
    return parse_asm_text(path.read_text(encoding="utf-8-sig"), override_encoding)


def parse_asm_text(text: str, override_encoding: str | None = None) -> Program:
    lines = text.splitlines()
    program = Program(encoding=lookup_encoding(override_encoding) if override_encoding else "")
    override_is_set = override_encoding is not None
    current_section: str | None = None
    seen_encoding = False
    section_ended: set[str] = set()
    found_format = False
    for line_no, original in enumerate(lines, 1):
        line = strip_comment(original).strip()
        if not line:
            continue
        if current_section == "code" and line.endswith(":"):
            label = parse_label(line[:-1], line_no)
            if label in program.labels:
                raise AssemblyError(f"第 {line_no} 行：重复标签 {label}")
            program.labels[label] = len(program.instructions)
            # Offset is resolved during the sizing pass; store instruction index temporarily.
            continue
        if current_section in {"global_data", "pre_data"}:
            end_directive = f".end_{current_section}"
            if line == end_directive:
                current_section = None
                section_ended.add(end_directive)
                continue
            if not line.lower().startswith(".byte"):
                raise AssemblyError(f"第 {line_no} 行：{current_section} 区只接受 .byte 或 {end_directive}")
            args = split_operands(line[5:].strip())
            if not args:
                raise AssemblyError(f"第 {line_no} 行：.byte 至少需要一个数值")
            target = program.global_data if current_section == "global_data" else program.pre_data
            for item in args:
                value = parse_int(item, line_no, ".byte")
                if not 0 <= value <= 255:
                    raise AssemblyError(f"第 {line_no} 行：.byte 值超出 0..255：{value}")
                target.append(value)
            continue
        if current_section == "jump_table":
            if line == ".end_jump_table":
                current_section = None
                section_ended.add(line)
                continue
            if not line.lower().startswith(".jt"):
                raise AssemblyError(f"第 {line_no} 行：jump_table 区只接受 .jt 或 .end_jump_table")
            args = split_operands(line[3:].strip())
            if len(args) != 2:
                raise AssemblyError(f"第 {line_no} 行：用法为 .jt index, label")
            index = parse_int(args[0], line_no, "jump table 索引")
            if index < 0 or index in program.jump_defs:
                raise AssemblyError(f"第 {line_no} 行：jump table 索引非法或重复：{index}")
            program.jump_defs[index] = (parse_label(args[1], line_no), line_no)
            continue
        if current_section == "symbols":
            if line == ".end_symbols":
                current_section = None
                section_ended.add(line)
                continue
            if not (line.startswith(".symbol ") or line == ".symbol"):
                raise AssemblyError(f"第 {line_no} 行：symbols 区只接受 .symbol 或 .end_symbols")
            args = split_operands(line[7:].strip())
            if len(args) != 3:
                raise AssemblyError(f"第 {line_no} 行：用法为 .symbol id, \"name\", label")
            ident = args[0].strip()
            if not re.fullmatch(r"sym_[0-9]{4,}", ident):
                raise AssemblyError(f"第 {line_no} 行：符号 ID 格式应为 sym_0000：{ident!r}")
            if any(item.ident == ident for item in program.symbols):
                raise AssemblyError(f"第 {line_no} 行：重复符号 ID {ident}")
            program.symbols.append(SymbolDef(ident, parse_quoted(args[1], program.encoding or "cp932", line_no), parse_label(args[2], line_no), line_no))
            continue
        if current_section == "code":
            if line == ".end_code":
                current_section = None
                section_ended.add(line)
                continue
            parts = line.split(None, 1)
            mnemonic = parts[0].upper()
            if mnemonic in TEXT_PUSH_KINDS:
                mnemonic = "PUSH_STRING"
            args = split_operands(parts[1] if len(parts) > 1 else "")
            quoted_positions = {
                "PUSH_STRING": (0,),
                "JUMP_SYMBOL": (1,),
                "CALL_SCRIPT": (0, 1),
                "TAILCALL_SCRIPT": (0, 1),
                "TEXT_COMMAND": (0,),
            }.get(mnemonic, ())
            for position in quoted_positions:
                if position >= len(args):
                    raise AssemblyError(f"第 {line_no} 行：{mnemonic} 缺少字符串操作数")
                args[position] = parse_quoted(args[position], program.encoding or "cp932", line_no)
            program.instructions.append(Instruction(mnemonic, args, line_no))
            continue

        if line.startswith("."):
            parts = line.split(None, 1)
            directive = parts[0].lower()
            rest = parts[1].strip() if len(parts) > 1 else ""
            if directive == ".format":
                if rest.upper() != "SCR":
                    raise AssemblyError(f"第 {line_no} 行：仅支持 .format SCR")
                found_format = True
            elif directive == ".encoding":
                if seen_encoding:
                    raise AssemblyError(f"第 {line_no} 行：重复 .encoding")
                declared_encoding = lookup_encoding(rest)
                seen_encoding = True
                if not override_is_set:
                    program.encoding = declared_encoding
            elif directive == ".source":
                program.source_name = json.loads(rest)
                if not isinstance(program.source_name, str):
                    raise AssemblyError(f"第 {line_no} 行：.source 必须是字符串")
            elif directive == ".revision":
                if program.revision is not None:
                    raise AssemblyError(f"第 {line_no} 行：重复 .revision")
                program.revision = parse_int(rest, line_no, "revision")
                if not 0 <= program.revision <= 0xFFFFFFFF:
                    raise AssemblyError(f"第 {line_no} 行：revision 超出 u32 范围")
            elif directive in {".global_data", ".pre_data", ".jump_table", ".symbols", ".code"}:
                section = directive[1:]
                if section in section_ended or current_section is not None:
                    raise AssemblyError(f"第 {line_no} 行：区段重复或嵌套：{directive}")
                current_section = section
            else:
                raise AssemblyError(f"第 {line_no} 行：未知伪指令 {directive}")
        else:
            raise AssemblyError(f"第 {line_no} 行：区段外出现内容")

    if current_section is not None:
        raise AssemblyError(f"文件结束时区段 {current_section} 尚未关闭")
    if not found_format:
        raise AssemblyError("缺少 .format SCR")
    if program.revision is None:
        raise AssemblyError("缺少 .revision")
    if not program.encoding:
        raise AssemblyError("缺少 .encoding；或在命令行指定 --encoding")
    if len(program.jump_defs) and set(program.jump_defs) != set(range(len(program.jump_defs))):
        raise AssemblyError("jump table 索引必须从 0 开始连续排列")
    if not all(name in section_ended for name in (".end_global_data", ".end_pre_data", ".end_jump_table", ".end_symbols", ".end_code")):
        raise AssemblyError("汇编文件必须显式包含所有 section 的起止标记")
    # Re-encode symbol names using the selected CLI encoding even if .encoding differs.
    return program


def require_argc(ins: Instruction, count: int) -> None:
    if len(ins.args) != count:
        raise AssemblyError(f"第 {ins.line} 行：{ins.mnemonic} 需要 {count} 个操作数，实际 {len(ins.args)}")


def instruction_size(ins: Instruction, symbols: dict[str, SymbolDef]) -> int:
    m = ins.mnemonic
    if m == "PUSH_I32" or m == "PUSH_F32" or m == "INDEX_GLOBAL" or m == "INDEX_LOCAL":
        require_argc(ins, 1)
        return 6
    if m == "PUSH_STRING":
        require_argc(ins, 1)
        return 2 + len(ins.args[0]) + 1
    if m in OP_SUBOPCODES.values():
        if m == "CAST":
            require_argc(ins, 1)
            cast = parse_int(ins.args[0], ins.line, "cast selector")
            if cast not in SAFE_CAST_TYPES:
                raise AssemblyError(f"第 {ins.line} 行：CAST selector {cast} 未被加载器安全性证据确认")
            return 3
        require_argc(ins, 0)
        return 2
    if m in {"POP", "END_SCRIPT"}:
        require_argc(ins, 0)
        return 1
    if m in {"JUMP", "JUMP_IF_FALSE", "JUMP_IF_TRUE", "JUMP_IF_EQUAL"}:
        require_argc(ins, 2)
        return 5
    if m == "JUMP_SYMBOL":
        require_argc(ins, 2)
        return 1 + len(ins.args[1]) + 1
    if m in {"CALL_SCRIPT", "TAILCALL_SCRIPT"}:
        require_argc(ins, 2)
        return 1 + len(ins.args[0]) + 1 + len(ins.args[1]) + 1
    if m == "TEXT_COMMAND":
        require_argc(ins, 1)
        return 1 + len(ins.args[0]) + 1
    if m == "CALL_HOST":
        require_argc(ins, 2)
        return 6
    raise AssemblyError(f"第 {ins.line} 行：未知语义指令 {m!r}")


def encode_f32(token: str, line_no: int) -> bytes:
    token = token.strip()
    if token.lower().startswith("bits:"):
        raw = parse_int(token[5:], line_no, "float bit pattern")
        if not 0 <= raw <= 0xFFFFFFFF:
            raise AssemblyError(f"第 {line_no} 行：f32 bits 超出 u32")
        return struct.pack("<I", raw)
    try:
        value = float(token)
        return struct.pack("<f", value)
    except (ValueError, OverflowError, struct.error) as exc:
        raise AssemblyError(f"第 {line_no} 行：f32 数值无效：{token!r}") from exc


def encode_u32(value: int, line: int, field: str) -> bytes:
    if not 0 <= value <= 0xFFFFFFFF:
        raise AssemblyError(f"第 {line} 行：{field} 超出 u32 范围：{value}")
    return struct.pack("<I", value)


def assemble_program(program: Program) -> bytes:
    symbols_by_id = {symbol.ident: symbol for symbol in program.symbols}
    if len(symbols_by_id) != len(program.symbols):
        raise AssemblyError("符号 ID 重复")

    # Symbol references carry both the stable table ID and an inline name. Requiring
    # equality prevents accidental divergence between code and the separate table.
    for ins in program.instructions:
        if ins.mnemonic == "JUMP_SYMBOL":
            ident = ins.args[0].lstrip("@")
            if ident not in symbols_by_id:
                raise AssemblyError(f"第 {ins.line} 行：未定义符号 ID {ident}")
            if ins.args[1] != symbols_by_id[ident].name:
                raise AssemblyError(
                    f"第 {ins.line} 行：JUMP_SYMBOL 内联名与 {ident} 的 .symbol 名称不一致；请同步修改引用和定义"
                )

    pc = 0
    labels_at_index: dict[str, int] = {}
    for name, instruction_index in program.labels.items():
        if not 0 <= instruction_index <= len(program.instructions):
            raise AssemblyError(f"标签 {name} 的位置无效")
    for ins in program.instructions:
        ins.offset = pc
        ins.encoded_size = instruction_size(ins, symbols_by_id)
        pc += ins.encoded_size
    code_size = pc
    for name, instruction_index in program.labels.items():
        if instruction_index == len(program.instructions):
            labels_at_index[name] = code_size
        else:
            labels_at_index[name] = program.instructions[instruction_index].offset
    if len(set(labels_at_index.values())) != len(labels_at_index):
        # Multiple labels at one byte boundary are harmless, but generated data is
        # deterministic; permit aliases as long as their names are distinct.
        pass

    def target_offset(label: str, line: int, allow_end: bool = True) -> int:
        if label not in labels_at_index:
            raise AssemblyError(f"第 {line} 行：未定义代码标签 {label}")
        value = labels_at_index[label]
        if not allow_end and value == code_size:
            raise AssemblyError(f"第 {line} 行：符号目标不能指向代码尾端")
        return value

    if program.jump_defs:
        jump_targets = ["" for _ in range(len(program.jump_defs))]
        for index, (label, line) in program.jump_defs.items():
            target_offset(label, line, allow_end=True)
            jump_targets[index] = label
    else:
        jump_targets = []

    referenced_slot_targets: dict[int, tuple[str, int]] = {}
    for ins in program.instructions:
        if ins.mnemonic in {"JUMP", "JUMP_IF_FALSE", "JUMP_IF_TRUE", "JUMP_IF_EQUAL"}:
            label = parse_label(str(ins.args[0]), ins.line)
            index_token = str(ins.args[1])
            match = re.fullmatch(r"jt\s*=\s*(\d+)", index_token, re.IGNORECASE)
            if not match:
                raise AssemblyError(f"第 {ins.line} 行：跳转第二操作数必须为 jt=索引")
            index = int(match.group(1))
            if index >= len(jump_targets):
                raise AssemblyError(f"第 {ins.line} 行：jump table 索引 {index} 不存在")
            target_offset(label, ins.line, allow_end=True)
            previous = referenced_slot_targets.get(index)
            if previous and previous[0] != label:
                raise AssemblyError(f"第 {ins.line} 行：jump table 槽 {index} 被引用到多个不同标签")
            referenced_slot_targets[index] = (label, ins.line)
            jump_targets[index] = label

    code = bytearray()
    for ins in program.instructions:
        m = ins.mnemonic
        line = ins.line
        args = ins.args
        if m == "PUSH_I32":
            value = parse_int(args[0], line, "s32")
            if not -(1 << 31) <= value < (1 << 31):
                raise AssemblyError(f"第 {line} 行：PUSH_I32 超出 s32 范围")
            code.extend((0x00, 0x06))
            code.extend(struct.pack("<i", value))
        elif m == "PUSH_F32":
            code.extend((0x00, 0x09))
            code.extend(encode_f32(args[0], line))
        elif m == "PUSH_STRING":
            if b"\0" in args[0]:
                raise AssemblyError(f"第 {line} 行：PUSH_STRING 包含终止 NUL 占位符")
            code.extend((0x00, 0x0A))
            code.extend(args[0] + b"\0")
        elif m in {"INDEX_GLOBAL", "INDEX_LOCAL"}:
            value = parse_int(args[0], line, "变量索引")
            code.extend((0x00, 0x0B if m == "INDEX_GLOBAL" else 0x0C))
            code.extend(encode_u32(value, line, "变量索引"))
        elif m == "CAST":
            value = parse_int(args[0], line, "cast selector")
            if value not in SAFE_CAST_TYPES:
                raise AssemblyError(f"第 {line} 行：CAST selector {value} 未被加载器安全性证据确认")
            code.extend((0x02, 0x08, value))
        elif m in OP_SUBOPCODES.values():
            sub = next(key for key, name in OP_SUBOPCODES.items() if name == m)
            code.extend((0x02, sub))
        elif m == "POP":
            code.append(0x01)
        elif m == "END_SCRIPT":
            code.append(0x03)
        elif m in {"JUMP", "JUMP_IF_FALSE", "JUMP_IF_TRUE", "JUMP_IF_EQUAL"}:
            opcode = next(key for key in JUMP_OPCODES if OPCODES[key]["mnemonic"] == m)
            index = int(re.fullmatch(r"jt\s*=\s*(\d+)", str(args[1]), re.IGNORECASE).group(1))
            code.append(opcode)
            code.extend(encode_u32(index, line, "jump table 索引"))
        elif m == "JUMP_SYMBOL":
            ident = str(args[0]).lstrip("@")
            name = symbols_by_id[ident].name
            if b"\0" in name:
                raise AssemblyError(f"第 {line} 行：符号名包含 NUL")
            code.append(0x08)
            code.extend(name + b"\0")
        elif m in {"CALL_SCRIPT", "TAILCALL_SCRIPT"}:
            path, entry = args
            if b"\0" in path or b"\0" in entry:
                raise AssemblyError(f"第 {line} 行：脚本路径/入口不能含 NUL")
            code.append(0x0A if m == "CALL_SCRIPT" else 0x09)
            code.extend(path + b"\0" + entry + b"\0")
        elif m == "TEXT_COMMAND":
            if b"\0" in args[0]:
                raise AssemblyError(f"第 {line} 行：TEXT_COMMAND 包含 NUL")
            code.append(0x0B)
            code.extend(args[0] + b"\0")
        elif m == "CALL_HOST":
            native_id = parse_int(args[0], line, "宿主命令 ID")
            argc = parse_int(args[1], line, "参数数量")
            if not 0 <= native_id <= 39:
                raise AssemblyError(f"第 {line} 行：宿主命令 ID 仅确认 0..39")
            if not 0 <= argc <= 255:
                raise AssemblyError(f"第 {line} 行：CALL_HOST 参数数超出 u8")
            code.append(0x0C)
            code.extend(encode_u32(native_id, line, "宿主命令 ID"))
            code.append(argc)
        else:
            raise AssemblyError(f"第 {line} 行：未实现指令 {m}")
    if len(code) != code_size:
        raise AssemblyError(f"内部错误：代码长度预测 {code_size} 与实际 {len(code)} 不同")

    jump_values = [target_offset(label, program.jump_defs[index][1], allow_end=True) for index, label in enumerate(jump_targets)]
    symbol_bytes = bytearray()
    for symbol in program.symbols:
        if b"\0" in symbol.name:
            raise AssemblyError(f"第 {symbol.line} 行：符号名包含 NUL")
        target = target_offset(symbol.target, symbol.line, allow_end=False)
        symbol_bytes.extend(symbol.name)
        symbol_bytes.append(0)
        symbol_bytes.extend(struct.pack("<I", target))

    out = bytearray(b"SCR ")
    out.extend(struct.pack("<I", program.revision))
    out.extend(encode_u32(len(program.global_data), 0, "global_size"))
    out.extend(program.global_data)
    out.extend(encode_u32(len(program.pre_data), 0, "pre_size"))
    out.extend(program.pre_data)
    out.extend(encode_u32(len(code), 0, "code_size"))
    out.extend(code)
    out.extend(encode_u32(4 * len(jump_values), 0, "jump_size"))
    for target in jump_values:
        out.extend(struct.pack("<I", target))
    out.extend(encode_u32(len(symbol_bytes), 0, "symbol_size"))
    out.extend(symbol_bytes)
    return bytes(out)


def collect_asm_files(path: Path) -> list[Path]:
    if path.is_file():
        return [path]
    if path.is_dir():
        found = sorted(p for p in path.rglob("*.txt") if p.is_file()
                       and (p.name.lower() == "asm.txt" or p.name.lower().endswith(".asm.txt")))
        if not found:
            raise AssemblyError(f"目录中没有 .asm.txt 或 asm.txt：{path}")
        return found
    raise AssemblyError(f"输入不存在：{path}")


def output_name(input_path: Path, source_name: str) -> str:
    name = Path(source_name).name
    if name:
        return name

    stem = input_path.stem
    if stem.lower().endswith(".asm"):
        stem = stem[:-len(".asm")]
    return stem if stem.lower().endswith(".scr") else stem + ".scr"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Studio e.go! SCR semantic assembler")
    parser.add_argument("inputs", nargs="+", type=Path, help="一个或多个 UTF-8 asm.txt 文件，或汇编目录")
    parser.add_argument("-o", "--output", type=Path, help="输出文件或目录")
    parser.add_argument("--encoding", help="字符串目标编码；覆盖 .encoding，例如 gbk")
    parser.add_argument("--force", action="store_true", help="允许覆盖已有输出文件")
    args = parser.parse_args(argv)
    try:
        expanded: list[tuple[Path, Path | None]] = []
        for source in args.inputs:
            batch = collect_asm_files(source)
            if source.is_dir():
                expanded.extend((item, source) for item in batch)
            else:
                expanded.append((batch[0], None))
        if not expanded:
            raise AssemblyError("没有可处理的输入汇编文件")
        batch_mode = len(args.inputs) > 1 or any(source.is_dir() for source in args.inputs)
        if batch_mode:
            if args.output:
                out_root = args.output
            elif len(args.inputs) == 1 and args.inputs[0].is_dir():
                out_root = args.inputs[0].with_name(args.inputs[0].name + "_rebuild")
            else:
                out_root = None
            planned: list[tuple[Path, Program, bytes, Path]] = []
            for asm_path, source_dir in expanded:
                program = parse_asm(asm_path, args.encoding)
                rebuilt = assemble_program(program)
                name = output_name(asm_path, program.source_name)
                if out_root is None:
                    dest = asm_path.with_name(name)
                else:
                    if source_dir is None:
                        relative_parent = Path()
                    elif len(args.inputs) == 1:
                        relative_parent = asm_path.relative_to(source_dir).parent
                    else:
                        relative_parent = Path(source_dir.name) / asm_path.relative_to(source_dir).parent
                    dest = out_root / relative_parent / name
                planned.append((asm_path, program, rebuilt, dest))
            if len({dest.resolve() for _, _, _, dest in planned}) != len(planned):
                raise AssemblyError("多个汇编输入映射到同一输出路径")
            for asm_path, program, rebuilt, dest in planned:
                if dest.exists() and not args.force:
                    raise AssemblyError(f"拒绝覆盖已有输出：{dest}（如确认覆盖，使用 --force）")
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(rebuilt)
                print(f"OK  {asm_path} -> {dest}  ({len(rebuilt)} bytes, encoding={program.encoding})")
        else:
            asm_path, _ = expanded[0]
            program = parse_asm(asm_path, args.encoding)
            rebuilt = assemble_program(program)
            name = output_name(asm_path, program.source_name)
            if args.output is None:
                dest = asm_path.with_name(name)
            elif args.output.is_dir():
                dest = args.output / name
            else:
                dest = args.output
            if dest.exists() and not args.force:
                raise AssemblyError(f"拒绝覆盖已有输出：{dest}（如确认覆盖，使用 --force）")
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(rebuilt)
            print(f"OK  {asm_path} -> {dest}  ({len(rebuilt)} bytes, encoding={program.encoding})")
    except (OSError, AssemblyError, UnicodeError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


