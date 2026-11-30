"""ScrCore SCO instruction set, binary layout and shared assembler conventions."""
from __future__ import annotations

import argparse
import codecs
from dataclasses import dataclass
import os
from pathlib import Path
import re
import struct
import tempfile

MAGIC = b"sco\0"
HEADER = struct.Struct("<4s5I")
RECORD = struct.Struct("<III")
LENGTH = struct.Struct("<I")
UINT_MAX = 0xFFFFFFFF
LOCAL_LIMIT = 2048
MAX_GLOBALS = 0x80000000 - LOCAL_LIMIT
FORMAT = "scrcore-sco-v1"
DEFAULT_ENCODING = "cp932"


class ScoError(ValueError):
    """Invalid SCO data, assembly, encoding or conversion request."""


@dataclass(frozen=True)
class Operand:
    kind: str
    bits: int = 32


@dataclass(frozen=True)
class Variant:
    mnemonic: str
    field: int | None = None  # A/B in the pair, not byte offset
    value: int | None = None  # None with a field means a tested fallback
    operands: tuple[Operand, ...] | None = None
    description: str = ""


@dataclass(frozen=True)
class Opcode:
    bytecode: int
    mnemonic: str
    length: int
    operands: tuple[Operand, Operand]  # fields A and B, including ignored fields
    handler: int
    description: str
    variants: tuple[Variant, ...] = ()

    @property
    def sub_opcodes(self):
        return {v.value: v.mnemonic for v in self.variants if v.value is not None}


def op(code, mnemonic, a, b, handler, description, variants=()):
    return Opcode(code, mnemonic, RECORD.size, (Operand(a), Operand(b)), handler,
                  description, tuple(variants))


def addressing(name):
    return (Variant(f"{name}.VAR", 1, 1, description="direct slot"),
            Variant(f"{name}.ARRAY", 1, 2, description="slot + popped index"),
            Variant(f"{name}.REFER", 1, 4, description="referenced slot + popped index"),
            Variant(f"{name}.REFER_RAW", 1, description="same runtime path as REFER; preserves a non-standard mode"))


OPCODES = {o.bytecode: o for o in (
    op(0x00, "_LOAD", "slot", "address_mode", 0x10004923, "push the typed value in a slot", addressing("_LOAD")),
    op(0x01, "_ADDR", "slot", "address_mode", 0x10004AA1, "push a reference to the resolved slot", addressing("_ADDR")),
    op(0x02, "_PUSH", "literal_type", "literal", 0x10004CB9, "push a literal", (
        Variant("_PUSH.CONSTANT", 0, 1, (Operand("literal_type"), Operand("i32")), "signed constant"),
        Variant("_PUSH.STRING", 0, 2, (Operand("literal_type"), Operand("text_id")), "static string pool reference"))),
    op(0x03, "_POP", "unused", "unused", 0x10004D05, "discard top of stack"),
    op(0x04, "_ASGN", "unused", "unused", 0x10004BD2, "store RHS into the LHS reference; push result"),
    op(0x05, "_ADD", "unused", "unused", 0x10004E99, "push lhs + rhs"),
    op(0x06, "_SUB", "unused", "unused", 0x10004EDC, "push lhs - rhs"),
    op(0x07, "_MUL", "unused", "unused", 0x10004F35, "push lhs * rhs"),
    op(0x08, "_DIV", "unused", "unused", 0x10004F79, "push signed lhs / rhs, truncated toward zero"),
    op(0x09, "_MOD", "unused", "unused", 0x10004FC4, "push signed remainder"),
    op(0x0A, "_INVT", "unused", "unused", 0x1000500F, "push arithmetic negation"),
    op(0x0B, "_CMP", "comparison", "unused", 0x10004D68, "compare lhs against rhs; push 0 or 1", (
        Variant("_CMP.EQEQ", 0, 0x2C, description="=="), Variant("_CMP.NOTEQ", 0, 0x2D, description="!="),
        Variant("_CMP.LT", 0, 0x2E, description="<"), Variant("_CMP.LE", 0, 0x2F, description="<="),
        Variant("_CMP.GT", 0, 0x30, description=">"), Variant("_CMP.GE", 0, 0x31, description=">="))),
    op(0x0C, "_RET", "unused", "unused", 0x10005038, "restore caller and jump to its instruction after CALL"),
    op(0x0D, "_JMP", "label", "unused", 0x10005131, "unconditional branch"),
    op(0x0E, "_FJMP", "label", "bool_push", 0x10004D45, "branch on false; push 0 on taken branch when B!=0"),
    op(0x0F, "_TJMP", "label", "bool_push", 0x10004D22, "branch on true; push 1 on taken branch when B!=0"),
    op(0x10, "_CALL", "label", "frame", 0x100051C1, "call script routine using B frame slots"),
    op(0x12, "_EXIT", "unused", "unused", 0x100053DE, "stop VM execution"),
    op(0x14, "_INPCALL", "ordinal", "module_id", 0x100052AD, "call DLL export by ordinal; push result"),
    op(0x15, "_SYSCALL", "builtin", "unused", 0x1000537A, "dispatch via builtin table at 0x1000EC9C", (
        Variant("_SYSCALL.SAVESTATE", 0, 0, description="save state to a path"),
        Variant("_SYSCALL.LOADSTATE", 0, 1, description="load path, restore saved PC, return given integer"))),
)}
COMPILER_ONLY = {0x11: "label", 0x13: "library declaration"}
MNEMONICS = {v.mnemonic: (spec, v) for spec in OPCODES.values()
             for v in (spec.variants or (Variant(spec.mnemonic),))}


# Semantic ASM alias only. resolve_opcode() still exposes the native variant.
PUSH_NAME = "_PUSH.NAME"
ASM_ALIASES = {PUSH_NAME: "_PUSH.STRING"}


def canonical_mnemonic(name):
    name = name.upper()
    return ASM_ALIASES.get(name, name)


def resolve_opcode(code, a, b):
    spec = OPCODES.get(code)
    if spec is None:
        why = f"compiler-only {COMPILER_ONLY[code]}" if code in COMPILER_ONLY else "unknown opcode"
        raise ScoError(f"{why} 0x{code:08X}")
    if not spec.variants:
        return spec, MNEMONICS[spec.mnemonic][1]
    pair = (a, b)
    for v in spec.variants:
        if v.value is None or pair[v.field] == v.value:
            return spec, v
    field = spec.variants[0].field
    raise ScoError(f"{spec.mnemonic}: invalid sub-opcode {'AB'[field]}=0x{pair[field]:X}")


def check_record(record, code_count, globals_count, text_count, module_count):
    spec, variant = resolve_opcode(*record)
    fields = variant.operands or spec.operands
    for info, value in zip(fields, record[1:]):
        kind = info.kind
        if kind == "slot" and not (value < LOCAL_LIMIT or LOCAL_LIMIT <= value < LOCAL_LIMIT + globals_count and value < 0x80000000):
            raise ScoError(f"invalid local/global slot {value}")
        if kind == "label" and value >= code_count:
            raise ScoError(f"branch target PC {value} out of range (instructions: {code_count})")
        if kind == "text_id" and value >= text_count:
            raise ScoError(f"string index {value} out of range (static strings: {text_count})")
        if kind == "module_id" and value >= module_count:
            raise ScoError(f"module index {value} out of range (modules: {module_count})")
        if kind == "ordinal" and not 1 <= value <= 0xFFFF:
            raise ScoError(f"invalid on-disk PE export ordinal {value}")
        if kind == "frame" and value >= LOCAL_LIMIT:
            raise ScoError(f"call frame size {value} >= {LOCAL_LIMIT}")
    return spec, variant


@dataclass(frozen=True)
class Sco:
    entry: int
    globals_count: int
    code: tuple[tuple[int, int, int], ...]
    texts: tuple[bytes, ...]
    modules: tuple[bytes, ...]


def read_sco(data: bytes) -> Sco:
    if len(data) < HEADER.size:
        raise ScoError("truncated SCO header at file offset 0x0")
    magic, count, entry, globals_count, text_count, module_count = HEADER.unpack_from(data)
    if magic != MAGIC:
        raise ScoError("wrong magic at file offset 0x0 (expected sco with NUL)")
    if globals_count > MAX_GLOBALS:
        raise ScoError(f"global slot count {globals_count} overflows signed slots at file offset 0x0C")
    if entry >= count:
        raise ScoError(f"invalid entry PC {entry} at file offset 0x08 (instructions: {count})")
    end_code = HEADER.size + count * RECORD.size
    if end_code > len(data):
        raise ScoError(f"truncated code section at file offset 0x{len(data):X} (expected end 0x{end_code:X})")
    code = tuple(RECORD.iter_unpack(memoryview(data)[HEADER.size:end_code]))
    for pc, record in enumerate(code):
        try:
            check_record(record, count, globals_count, text_count, module_count)
        except ScoError as exc:
            offset = HEADER.size + pc * RECORD.size
            context = "; ".join(f"PC {i:#x}: {code[i]}" for i in range(max(0, pc - 1), min(count, pc + 2)))
            raise ScoError(f"PC 0x{pc:X}, file offset 0x{offset:X}: {exc}; record bytes: "
                           f"{data[offset:offset + RECORD.size].hex(' ')}; context: {context}. "
                           "Check engine version and the 12-byte instruction boundary.") from exc
    offset = end_code

    def pool(name, items):
        nonlocal offset
        if items > (len(data) - offset) // LENGTH.size:
            raise ScoError(f"impossible {name} count {items} at file offset 0x{offset:X}")
        result = []
        for i in range(items):
            if offset + LENGTH.size > len(data):
                raise ScoError(f"missing {name} length #{i} at file offset 0x{offset:X}")
            size, = LENGTH.unpack_from(data, offset)
            offset += LENGTH.size
            end = offset + size
            if end > len(data):
                raise ScoError(f"truncated {name} #{i} at file offset 0x{offset:X} (length {size})")
            result.append(data[offset:end])
            offset = end
        return tuple(result)

    texts = pool("text", text_count)
    modules = pool("module", module_count)
    if offset != len(data):
        raise ScoError(f"unrecognized trailing data at file offset 0x{offset:X} ({len(data)-offset} bytes)")
    return Sco(entry, globals_count, code, texts, modules)


def write_sco(sco: Sco) -> bytes:
    result = bytearray(HEADER.pack(MAGIC, len(sco.code), sco.entry, sco.globals_count,
                                   len(sco.texts), len(sco.modules)))
    for record in sco.code:
        result += RECORD.pack(*record)
    for pool in (sco.texts, sco.modules):
        for payload in pool:
            if len(payload) > UINT_MAX:
                raise ScoError("payload exceeds the u32 length field")
            result += LENGTH.pack(len(payload))
            result += payload
    return bytes(result)


# Stateless encodings with one Unicode scalar per encoded unit and ASCII syntax bytes.
CODEC_WIDTH = {"ascii": 1, "cp1252": 1, "iso8859-1": 1, "cp932": 2, "shift_jis": 2,
               "gbk": 2, "gb2312": 2, "gb18030": 4, "big5": 2, "cp950": 2, "utf-8": 4}



def canonical_codec(name):
    try:
        found = codecs.lookup(name).name
    except LookupError as exc:
        raise ScoError(f"unknown encoding {name!r}") from exc
    if found not in CODEC_WIDTH:
        raise ScoError(f"unsupported encoding {name!r}; use a supported stateless Windows code page or UTF-8")
    return found


def visible(char):
    return char.isprintable() or char == "\u3000"


IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")


def uint(token, kind="u32", upper=UINT_MAX):
    if not re.fullmatch(r"(?:[0-9]+|0[xX][0-9a-fA-F]+)", token):
        raise ScoError(f"invalid {kind}: {token!r}")
    try:
        value = int(token, 16 if token[:2].lower() == "0x" else 10)
    except ValueError as exc:
        raise ScoError(f"invalid or oversized {kind}") from exc
    if not 0 <= value <= upper:
        raise ScoError(f"{kind} out of range 0..{upper}: {token!r}")
    return value


def pool_id(token, prefix):
    if not token.startswith(prefix):
        raise ScoError(f"expected {prefix}NN ID, got {token!r}")
    suffix = token[len(prefix):]
    if not suffix or any(c not in "0123456789" for c in suffix):
        raise ScoError(f"invalid pool ID {token!r}")
    return uint(suffix, "pool ID")


def text_id(index):
    return f"text_{index:06d}"


def lib_id(index):
    return f"lib_{index:02d}"


def loc(index):
    return f"loc_{index:08X}"


def cli_parser(description, assembling=False):
    p = argparse.ArgumentParser(description=description)
    p.add_argument("inputs", nargs="+", metavar="INPUT", help="file(s) or directory/directories")
    p.add_argument("-o", "--output", metavar="PATH", help="output filename or directory")
    p.add_argument("--encoding", metavar="CODEC", help="SCO payload codec; ASM itself is always UTF-8")
    p.add_argument("--force", action="store_true", help="replace existing output files (never an input)")
    if assembling:
        p.add_argument("--strict-encoding", action="store_true", help="disable the documented GBK compatibility mappings")
        p.add_argument("--verify-original", action="store_true", help="require the rebuilt size and SHA-256 to match the ASM header")
    return p


def jobs(args, assembling=False):
    files = []
    multiple = len(args.inputs) != 1
    for value in args.inputs:
        src = Path(value).resolve()
        if src.is_dir():
            multiple = True
            children = sorted((p for p in src.rglob("*") if p.is_file() and (
                p.name.lower() == "asm.txt" or p.name.lower().endswith(".asm.txt") if assembling
                else p.suffix.lower() == ".sco")), key=lambda p: str(p).casefold())
            if not children:
                raise ScoError(f"no {'*.asm.txt or asm.txt' if assembling else '*.sco'} files in {src}")
            for child in children:
                suffix = "_rebuild" if assembling else "_asm"
                files.append((child, src.parent / ((src.name or "scripts") + suffix),
                              child.relative_to(src).parent))
        elif src.is_file():
            files.append((src, src.parent, Path()))
        else:
            raise ScoError(f"input does not exist: {src}")
    out = Path(args.output) if args.output else None
    if multiple and out is not None and out.is_file():
        raise ScoError(f"batch output must be a directory: {out}")
    is_dir = multiple or (out is not None and (out.is_dir() or args.output.endswith(("/", "\\")) or (not out.exists() and not out.suffix)))
    inputs, seen, result = {src.resolve() for src, _, _ in files}, set(), []
    for src, default_dir, relative in files:
        if assembling:
            base = src.name[:-8] if src.name.lower().endswith(".asm.txt") else (
                src.parent.name or "script" if src.name.lower() == "asm.txt" else src.stem)
            name = base + ".rebuild"
        else:
            name = src.stem + ".asm.txt"
        dest = default_dir / relative / name if out is None else out / relative / name if is_dir else out
        resolved = dest.resolve()
        if resolved in inputs:
            raise ScoError(f"refusing to overwrite an input: {dest}")
        if assembling and src.name.lower().endswith(".asm.txt"):
            original = src.with_name(base + ".sco")
            if original.exists() and resolved == original.resolve():
                raise ScoError(f"refusing to overwrite the adjacent original SCO: {original}")
        if resolved in seen:
            raise ScoError(f"multiple inputs would create {dest}")
        if dest.exists() and (dest.is_dir() or not args.force):
            raise ScoError(f"output already exists: {dest} (use --force for generated files)")
        seen.add(resolved)
        result.append((src, dest))
    return result


def atomic_write(dest, data, force=False):
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = None
    try:
        with tempfile.NamedTemporaryFile(dir=dest.parent, prefix=f".{dest.name}.", suffix=".tmp", delete=False) as stream:
            tmp = Path(stream.name)
            stream.write(data)
        if force:
            os.replace(tmp, dest)
        elif os.name == "nt":
            os.rename(tmp, dest)  # Windows rename fails rather than clobbering
        else:
            os.link(tmp, dest)  # atomic create-if-absent
    finally:
        if tmp is not None:
            tmp.unlink(missing_ok=True)
