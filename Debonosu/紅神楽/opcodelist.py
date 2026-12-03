"""Instruction definitions and the binary layout for Kagura3's Lua 5.1 chunks."""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import shutil
import struct
import sys
import tempfile
import unicodedata
from dataclasses import dataclass
from pathlib import Path


HEADER = b'\x1bLua\x51\x00\x01\x04\x04\x04\x08\x00'
ENCODINGS = ('cp932', 'gbk', 'utf-8')
BIAS = 131071
FIELD = {'A': (6, 8), 'B': (23, 9), 'C': (14, 9), 'Bx': (14, 18)}
TAG_NAMES = {0: 'nil', 1: 'bool', 3: 'number', 4: 'string'}
TAGS = {name: tag for tag, name in TAG_NAMES.items()}
IDENTIFIER = re.compile(r'[A-Za-z_][A-Za-z_0-9]*\Z')
HEX_BYTES = re.compile(r'[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2})*\Z')
TOKEN = re.compile(r'"(?:\\.|[^"\\])*"|[^\s;"]+|;.*')


class ScbError(ValueError):
    pass


class TextEncodingError(ScbError):
    pass


@dataclass(frozen=True)
class Form:
    mnemonic: str
    opcode: int
    fields: tuple[tuple[str, str], ...]
    width: int = 1
    fixed_c: int = 0
    ignored: str = ''


def form(mnemonic, opcode, schema='', *, width=1, fixed_c=0, ignored=''):
    return Form(mnemonic, opcode, tuple(tuple(field.split(':')) for field in schema.split()), width, fixed_c, ignored)


# Order and names follow Lua 5.1.4 lopcodes.h. E is a following word; X is an
# implicit skip target. Register-or-constant indices have their own RK mode.
_BASE = (
    form('MOVE', 0, 'A:r B:r'),
    form('LOADK', 1, 'A:r Bx:k'),
    form('LOADBOOL', 2, 'A:r B:bool'),
    form('LOADNIL', 3, 'A:r B:r'),
    form('GETUPVAL', 4, 'A:r B:u'),
    form('GETGLOBAL', 5, 'A:r Bx:string'),
    form('GETTABLE', 6, 'A:r B:r C:rk'),
    form('SETGLOBAL', 7, 'A:r Bx:string'),
    form('SETUPVAL', 8, 'A:r B:u'),
    form('SETTABLE', 9, 'A:r B:rk C:rk'),
    form('NEWTABLE', 10, 'A:r B:fb C:fb'),
    form('SELF', 11, 'A:r B:r C:rk'),
    form('ADD', 12, 'A:r B:rk C:rk'),
    form('SUB', 13, 'A:r B:rk C:rk'),
    form('MUL', 14, 'A:r B:rk C:rk'),
    form('DIV', 15, 'A:r B:rk C:rk'),
    form('MOD', 16, 'A:r B:rk C:rk'),
    form('POW', 17, 'A:r B:rk C:rk'),
    form('UNM', 18, 'A:r B:r'),
    form('NOT', 19, 'A:r B:r'),
    form('LEN', 20, 'A:r B:r'),
    form('CONCAT', 21, 'A:r B:r C:r'),
    form('JMP', 22, 'Bx:jump', ignored='A'),
    form('EQ', 23, 'A:bool B:rk C:rk X:skip'),
    form('LT', 24, 'A:bool B:rk C:rk X:skip'),
    form('LE', 25, 'A:bool B:rk C:rk X:skip'),
    form('TEST', 26, 'A:r C:bool X:skip', ignored='B'),
    form('TESTSET', 27, 'A:r B:r C:bool X:skip'),
    form('CALL', 28, 'A:r B:args C:results'),
    form('TAILCALL', 29, 'A:r B:args C:results'),
    form('RETURN', 30, 'A:r B:results'),
    form('FORLOOP', 31, 'A:r Bx:jump'),
    form('FORPREP', 32, 'A:r Bx:jump'),
    form('TFORLOOP', 33, 'A:r C:count X:skip'),
    form('SETLIST', 34, 'A:r B:items C:block'),
    form('CLOSE', 35, 'A:r'),
    form('CLOSURE', 36, 'A:r Bx:p'),
    form('VARARG', 37, 'A:r B:results'),
)
OPCODES = {definition.opcode: definition for definition in _BASE}
LOADBOOL_SKIP = form('LOADBOOL.SKIP', 2, 'A:r B:bool X:skip', fixed_c=1)
SETLIST_EXTRA = form('SETLIST.EXTRA', 34, 'A:r B:items E:block', width=2)
CAPTURE_LOCAL = form('CAPTURE.LOCAL', 0, 'B:r', ignored='A')
CAPTURE_UPVALUE = form('CAPTURE.UPVALUE', 4, 'B:u', ignored='A')
VARIANTS = {2: (LOADBOOL_SKIP,), 34: (SETLIST_EXTRA,), 36: (CAPTURE_LOCAL, CAPTURE_UPVALUE)}
FORMS = {item.mnemonic: item for item in (*_BASE, LOADBOOL_SKIP, SETLIST_EXTRA, CAPTURE_LOCAL, CAPTURE_UPVALUE)}


# Semantic display aliases all assemble as Lua's regular LOADK.
TEXT_LOAD_FORMS = {f'LOADK.{kind}': FORMS['LOADK'] for kind in ('NAME', 'TEXT', 'CHAPTER', 'CHOICE')}


@dataclass
class Prototype:
    source: bytes | None
    meta: tuple[int, int, int, int, int, int]
    code: list[int]
    constants: list[tuple[str, bytes | bool | None]]
    children: list[Prototype]
    lines: list[int]
    locals: list[tuple[bytes, int, int]]
    upvalues: list[bytes]
    offset: int | None = None

    @property
    def nups(self):
        return self.meta[2]


@dataclass(frozen=True)
class Instruction:
    pc: int
    form: Form
    values: tuple[int, ...]
    ignored: int


def field(word, name):
    shift, bits = FIELD[name]
    return word >> shift & ((1 << bits) - 1)


def pack_field(name, value):
    shift, bits = FIELD[name]
    if not 0 <= value < (1 << bits):
        raise ScbError(f'{name} operand out of range: {value}')
    return value << shift


def symbol(text):
    if not IDENTIFIER.fullmatch(text):
        raise ScbError(f'invalid symbol {text!r}')
    return text


def integer(text, minimum=0, maximum=0x7FFFFFFF):
    if re.fullmatch(r'-?[0-9]+', text):
        value = int(text, 10)
    elif re.fullmatch(r'-?0[xX][0-9a-fA-F]+', text):
        value = int(text, 16)
    else:
        raise ScbError(f'invalid integer {text!r}')
    if not minimum <= value <= maximum:
        raise ScbError(f'{text} outside {minimum}..{maximum}')
    return value


def tokenize(line):
    tokens = []
    cursor = 0
    for match in TOKEN.finditer(line):
        if line[cursor:match.start()].strip():
            raise ScbError('malformed token or unterminated quoted string')
        token = match.group()
        if token.startswith(';'):
            return tokens
        if cursor == match.start() and tokens:
            raise ScbError('tokens must be separated by spaces')
        tokens.append(token)
        cursor = match.end()
    if line[cursor:].strip():
        raise ScbError('malformed token or unterminated quoted string')
    return tokens


def quote(raw, encoding):
    parts = ['"']
    pending = []
    pos = 0
    for char in raw.decode(encoding, errors='surrogateescape'):
        if 0xDC80 <= ord(char) <= 0xDCFF:
            original = raw[pos:pos + 1]
            visible = False
        else:
            canonical = char.encode(encoding)
            original = raw[pos:pos + len(canonical)]
            visible = canonical == original and not unicodedata.category(char).startswith('C') and char not in '\u2028\u2029'
        pos += len(original)
        if not visible:
            if char in '\r\n':
                if pending:
                    parts.append('{{' + ':'.join(pending) + '}}')
                    pending.clear()
                parts.append(f'{{{{{original[0]:02X}}}}}')
                continue
            pending.extend(f'{byte:02X}' for byte in original)
            continue
        if pending:
            parts.append('{{' + ':'.join(pending) + '}}')
            pending.clear()
        if char in '\\"{}':
            parts.append('\\')
        parts.append(char)
    if pending:
        parts.append('{{' + ':'.join(pending) + '}}')
    if pos != len(raw):
        raise ScbError('codec did not consume the entire string')
    return ''.join(parts) + '"'


def unquote(token, encoding):
    if len(token) < 2 or not token.startswith('"') or not token.endswith('"'):
        raise ScbError('expected a quoted string')
    raw = bytearray()
    text = []

    def flush():
        try:
            raw.extend(''.join(text).encode(encoding))
        except UnicodeEncodeError as exc:
            chars = exc.object[exc.start:exc.end]
            points = ' '.join(f'U+{ord(char):04X}' for char in chars)
            raise TextEncodingError(f'{encoding} cannot encode {chars!r} ({points}) in {token[:120]}') from exc
        text.clear()

    pos = 1
    stop = len(token) - 1
    while pos < stop:
        char = token[pos]
        if char == '\\':
            pos += 1
            if pos >= stop or token[pos] not in '\\"{}n':
                raise ScbError('unsupported escape; use a byte placeholder such as {{0A}}')
            if token[pos] == 'n':
                flush()
                raw.append(10)
            else:
                text.append(token[pos])
        elif token.startswith('{{', pos):
            end = token.find('}}', pos + 2, stop)
            payload = token[pos + 2:end] if end >= 0 else ''
            if not HEX_BYTES.fullmatch(payload):
                raise ScbError('invalid byte placeholder; expected {{XX}} or {{XX:XX}}')
            flush()
            raw.extend(bytes.fromhex(payload.replace(':', '')))
            pos = end + 1
        elif char in '{}"' or unicodedata.category(char).startswith('C') or char in '\u2028\u2029':
            raise ScbError(f'escape literal {char!r} or use a byte placeholder')
        else:
            text.append(char)
        pos += 1
    flush()
    return bytes(raw)


def fingerprint(token):
    return hashlib.sha256(token.encode('utf-8')).hexdigest()


def read_chunk(data):
    if data[:12] != HEADER:
        raise ScbError('offset 0x0: unsupported header (expected Lua 5.1 x86 little-endian double)')
    pos = len(HEADER)

    def take(size, label):
        nonlocal pos
        if size > len(data) - pos:
            raise ScbError(f'file offset {pos:#x}: truncated {label}')
        start = pos
        pos += size
        return data[start:pos]

    def count(label, minimum_size=1):
        size = struct.unpack('<i', take(4, label))[0]
        if size < 0 or size > (len(data) - pos) // minimum_size:
            raise ScbError(f'file offset {pos - 4:#x}: invalid {label} count {size}')
        return size

    def string(label, nullable=False):
        start = pos
        size = struct.unpack('<I', take(4, f'{label} length'))[0]
        if size == 0 and nullable:
            return None
        raw = take(size, label)
        if not raw or raw[-1] != 0:
            raise ScbError(f'file offset {start:#x}: {label} lacks a terminating NUL')
        return raw[:-1]

    def proto():
        src = string('source name', nullable=True)
        meta = struct.unpack('<2i4B', take(12, 'prototype metadata'))
        code_size = count('code word', 4)
        offset = pos
        code = [word for word, in struct.iter_unpack('<I', take(4 * code_size, 'code'))]
        constants = []
        for _ in range(count('constant')):
            tag = take(1, 'constant tag')[0]
            if tag not in TAG_NAMES:
                raise ScbError(f'file offset {pos - 1:#x}: unknown constant tag {tag:#x}')
            value = None
            if tag == 1:
                byte = take(1, 'boolean')[0]
                if byte not in (0, 1):
                    raise ScbError(f'file offset {pos - 1:#x}: invalid boolean {byte}')
                value = bool(byte)
            elif tag == 3:
                value = take(8, 'number')
            elif tag == 4:
                value = string('constant string')
            constants.append((TAG_NAMES[tag], value))
        children = [proto() for _ in range(count('child prototype', 40))]
        size = count('debug line', 4)
        lines = [line for line, in struct.iter_unpack('<i', take(4 * size, 'debug lines'))]
        locals_ = []
        for _ in range(count('debug local', 12)):
            name = string('local name')
            start, end = struct.unpack('<2i', take(8, 'local PC range'))
            locals_.append((name, start, end))
        upvalues = [string('upvalue name') for _ in range(count('debug upvalue', 4))]
        return Prototype(src, meta, code, constants, children, lines, locals_, upvalues, offset)

    root = proto()
    if pos != len(data):
        raise ScbError(f'file offset {pos:#x}: unexpected trailing data ({len(data)-pos} bytes)')
    return root


def write_chunk(root):
    data = bytearray(HEADER)

    def integer32(value):
        data.extend(struct.pack('<i', value))

    def string(value):
        data.extend(struct.pack('<I', 0 if value is None else len(value) + 1))
        if value is not None:
            data.extend(value)
            data.append(0)

    def proto(node):
        string(node.source)
        data.extend(struct.pack('<2i4B', *node.meta))
        integer32(len(node.code))
        for word in node.code:
            data.extend(struct.pack('<I', word))
        integer32(len(node.constants))
        for kind, value in node.constants:
            data.append(TAGS[kind])
            if kind == 'string':
                string(value)
            elif kind == 'bool':
                data.append(int(value))
            elif kind == 'number':
                data.extend(value)
        integer32(len(node.children))
        for child in node.children:
            proto(child)
        integer32(len(node.lines))
        for line in node.lines:
            integer32(line)
        integer32(len(node.locals))
        for name, start, end in node.locals:
            string(name)
            integer32(start)
            integer32(end)
        integer32(len(node.upvalues))
        for name in node.upvalues:
            string(name)

    proto(root)
    return bytes(data)


def decode(node, scope='main'):
    code = node.code
    _, _, nups, params, vararg, stack = node.meta
    if not 1 <= stack <= 250 or vararg > 7 or params + (vararg & 1) > stack or (vararg & 4 and not vararg & 1):
        raise ScbError(f'{scope}: invalid prototype stack, parameters or vararg flags')
    if len(node.upvalues) > nups or len(node.lines) not in (0, len(code)):
        raise ScbError(f'{scope}: debug table sizes disagree with the prototype')
    if not code:
        raise ScbError(f'{scope}: instruction stream is empty')

    def fail(pc, message):
        context = ' '.join(f'{index}:{code[index]:08X}' for index in range(max(0, pc - 1), min(pc + 2, len(code))))
        location = f', file offset {node.offset + 4*pc:#x}' if node.offset is not None else ''
        raise ScbError(f'{scope}, PC {pc}{location}: {message}; words {context}')

    def reg(pc, value):
        if not 0 <= value < stack:
            fail(pc, f'register R{value} outside stack of {stack}')

    result = []
    entries = set()
    jumps = []
    pc = captures = 0
    while pc < len(code):
        word = code[pc]
        opcode = word & 63
        a, b, c = (field(word, name) for name in 'ABC')
        if captures:
            if opcode not in (0, 4):
                fail(pc, 'expected a CLOSURE capture word (MOVE or GETUPVAL)')
            spec = CAPTURE_LOCAL if opcode == 0 else CAPTURE_UPVALUE
            captures -= 1
        else:
            entries.add(pc)
            spec = OPCODES.get(opcode)
            if spec is None:
                fail(pc, f'unknown Lua 5.1 opcode {opcode:#x}; expected a 32-bit instruction word')
            if opcode == 2 and c == 1:
                spec = LOADBOOL_SKIP
            elif opcode == 34 and c == 0:
                spec = SETLIST_EXTRA
                if pc + 1 >= len(code) - 1:
                    fail(pc, 'missing SETLIST extension word or terminal RETURN')
        slots = {name for name, _ in spec.fields}
        if 'Bx' not in slots:
            unused_b = 'B' not in slots and spec.ignored != 'B'
            unused_c = 'C' not in slots
            if (unused_b and b) or (unused_c and c != spec.fixed_c):
                fail(pc, f'invalid reserved operand on {spec.mnemonic}')
        if spec.ignored == 'B':
            reg(pc, b)
        if 'A' not in slots or not any(name == 'A' and kind == 'bool' for name, kind in spec.fields):
            reg(pc, a)

        values = []
        for name, kind in spec.fields:
            if name == 'X':
                value = pc + 2
                jumps.append((pc, value))
                if opcode != 2 and (pc + 1 >= len(code) or code[pc + 1] & 63 != 22):
                    fail(pc, f'{spec.mnemonic} requires a following JMP')
            elif name == 'E':
                value = code[pc + 1]
            else:
                value = field(word, name)
            if kind == 'jump':
                value = pc + 1 + value - BIAS
                jumps.append((pc, value))
            elif kind in ('k', 'string') or kind == 'rk' and value >= 256:
                index = value - 256 if kind == 'rk' else value
                if not 0 <= index < len(node.constants):
                    fail(pc, f'constant index {index} out of range')
                if kind == 'string' and node.constants[index][0] != 'string':
                    fail(pc, 'global symbol must reference a string constant')
            elif kind in ('r', 'rk'):
                reg(pc, value)
            elif kind == 'u' and value >= nups:
                fail(pc, f'upvalue index {value} out of range')
            elif kind == 'p':
                if value >= len(node.children):
                    fail(pc, f'child prototype index {value} out of range')
                captures = node.children[value].nups
            elif kind == 'bool' and value > 1:
                fail(pc, f'expected a boolean field, got {value}')
            elif kind == 'block' and not 1 <= value <= (0x7FFFFFFF - 250) // 50 + 1:
                fail(pc, f'table block number {value} out of range')
            elif kind == 'fb' and value > 255:
                fail(pc, f'table capacity hint {value} exceeds the Lua floating-byte range')
            values.append(value)

        if spec is LOADBOOL_SKIP and pc + 1 < len(code) and code[pc + 1] & 63 == 34 and field(code[pc + 1], 'C') == 0:
            fail(pc, 'LOADBOOL cannot skip one word of an extended SETLIST')
        if not spec.mnemonic.startswith('CAPTURE.'):
            if opcode == 11:
                reg(pc, a + 1)
            elif opcode in (3, 21) and (b < a if opcode == 3 else b >= c):
                fail(pc, f'invalid register interval for {spec.mnemonic}')
            elif opcode in (31, 32):
                reg(pc, a + 3)
            elif opcode == 33:
                if not c:
                    fail(pc, 'TFORLOOP needs at least one result')
                reg(pc, a + max(5, 2 + c))
            elif opcode in (28, 29, 30, 34, 37):
                if opcode == 37 and (not vararg & 2 or vararg & 4):
                    fail(pc, 'VARARG cannot execute in this prototype')
                if b > 1 or opcode == 34 and b:
                    last_reg = {28: a+b-1, 29: a+b-1, 30: a+b-2, 34: a+b, 37: a+b-2}[opcode]
                    reg(pc, last_reg)
                if opcode in (28, 29) and c > 1:
                    reg(pc, a + c - 2)
                if (opcode in (28, 29) and not c) or (opcode == 37 and not b):
                    if pc + 1 >= len(code) or code[pc + 1] & 63 not in (28, 29, 30, 34) or field(code[pc + 1], 'B'):
                        fail(pc, 'open result must be consumed by the following instruction')
        result.append(Instruction(pc, spec, tuple(values), field(word, spec.ignored) if spec.ignored else 0))
        pc += spec.width

    if captures or result[-1].form.mnemonic != 'RETURN':
        fail(len(code) - 1, 'incomplete closure captures or missing RETURN')
    for pc, target in jumps:
        if target not in entries:
            fail(pc, f'target PC {target} is not an instruction entry')
    debug_boundaries = entries | {len(code)}
    for _, start, end in node.locals:
        if not 0 <= start <= end <= len(code) or start not in debug_boundaries or end not in debug_boundaries:
            raise ScbError(f'{scope}: invalid debug local PC range [{start}, {end})')
    return result, entries


def batch(description, direction, codecs, convert, *, extra_input=None, assembled_suffix=None):
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument('inputs', nargs='+', type=Path, help='one or more files, or one directory')
    parser.add_argument('-o', '--output', type=Path)
    parser.add_argument('--encoding', choices=ENCODINGS, default=codecs)
    if direction == 'asm':
        parser.add_argument('--verify-original', action='store_true', help='require the emitted size and SHA-256 to match .original')
    args = parser.parse_args()
    directory = len(args.inputs) == 1 and args.inputs[0].is_dir()
    if not directory and len(args.inputs) > 1 and args.output is not None:
        parser.error('-o accepts one file or one input directory')
    if not directory and any(path.is_dir() for path in args.inputs):
        parser.error('pass a directory by itself')
    suffix = '.scb' if direction == 'dis' else '.asm.txt'
    output_suffix = '.asm.txt' if direction == 'dis' else '.rebuild'
    expected_input = '.scb or battle text .dat' if extra_input else suffix

    def has_input_suffix(path):
        name = path.name.lower()
        return (name.endswith(suffix) or (direction == 'asm' and name == 'asm.txt')
                or (extra_input is not None and extra_input(path)))

    if directory:
        root = args.inputs[0]
        target = args.output or root.with_name(root.name + ('_asm' if direction == 'dis' else '_rebuild'))
        sources = sorted(path for path in root.rglob('*') if path.is_file() and has_input_suffix(path))
        if not sources:
            parser.error(f'no {expected_input} files in {root}')
    else:
        sources = args.inputs
    pairs = []
    outputs = set()
    for source in sources:
        if direction == 'dis' and not has_input_suffix(source):
            parser.error(f'expected a {expected_input} file: {source}')
        stem = source.name[:-len(suffix)] if source.name.lower().endswith(suffix) else source.stem
        extension = output_suffix
        if assembled_suffix is not None:
            output_to_directory = directory or (args.output is not None and args.output.is_dir())
            if output_to_directory or args.output is None:
                extension = assembled_suffix(source, output_to_directory)
        name = stem + extension
        if directory:
            destination = target / source.parent.relative_to(root) / name
        elif args.output is None:
            destination = source.with_name(name)
        else:
            destination = args.output / name if args.output.is_dir() else args.output
        canonical = os.path.normcase(str(destination.resolve()))
        if canonical in outputs or destination.exists() or destination.is_symlink():
            parser.error(f'output already exists or conflicts with another output: {destination}')
        outputs.add(canonical)
        pairs.append((source, destination))
    failures = 0
    with tempfile.TemporaryDirectory(prefix='kagura3-asm-') as temp:
        staging = Path(temp)
        for index, (source, _) in enumerate(pairs):
            try:
                (staging / str(index)).write_bytes(convert(source, args))
            except (ScbError, OSError, UnicodeError, RecursionError, OverflowError, struct.error) as exc:
                print(f'{source}: {exc}', file=sys.stderr)
                failures += 1
        if failures:
            print(f'{failures} of {len(pairs)} input file(s) failed. No outputs written.', file=sys.stderr)
            return 1
        for index, (_, destination) in enumerate(pairs):
            try:
                destination.parent.mkdir(parents=True, exist_ok=True)
                with (staging / str(index)).open('rb') as source, destination.open('xb') as output:
                    shutil.copyfileobj(source, output)
            except OSError as exc:
                print(f'{destination}: {exc}', file=sys.stderr)
                return 1
    print(f'{len(pairs)} file(s) written.' if len(pairs) != 1 else f'Wrote {pairs[0][1]}')
    return 0
