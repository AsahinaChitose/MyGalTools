#!/usr/bin/env python3
"""Disassemble AdvSys_T SCD files to editable UTF-8 .asm.txt files."""
import argparse
from collections import Counter
import codecs
from hashlib import sha256
from pathlib import Path
import re
from struct import Struct, error as StructError
import sys
import tempfile
import unicodedata

# Explorer drag-and-drop and batch runs should not deposit a cache beside the tools.
sys.dont_write_bytecode = True
from opcodelist import (
    COMPARISONS, COUNTED, DEFAULT_ENCODING, FLAG_MODES, FORMAT, HEADER_SIZE,
    OPCODES, REF_KINDS, SCDFormatError, operand_schema, value_type,
)

HEADER = Struct('<6I')
INSN = Struct('<HHI')
ENTRY = Struct('<HH')
WORD = Struct('<H')
PTR = Struct('<I')
TOKEN = re.compile(r'"(?:\\[^\r\n]|[^"\\\r\n])*"|[^\s;"\\]+')
IDENT = re.compile(r'[A-Za-z_][A-Za-z_0-9]*\Z')
ESCAPES = {'\\': '\\\\', '"': '\\"', '{': '\\{'}


def codec_name(name):
    try:
        codec = codecs.lookup(name).name
        if 'Aa09\\"{}\n'.encode(codec) != b'Aa09\\"{}\n':
            raise SCDFormatError(f'{name} is not a compatible byte text encoding')
        return codec
    except (LookupError, TypeError, UnicodeError) as error:
        raise SCDFormatError(f'unsupported encoding {name!r}') from error


def lex(line):
    tokens = []
    pos = 0
    while pos < len(line):
        if line[pos].isspace():
            pos += 1
            continue
        if line[pos] == ';':
            break
        match = TOKEN.match(line, pos)
        if not match:
            raise SCDFormatError(f'invalid token at column {pos + 1}')
        tokens.append(match[0])
        pos = match.end()
    return tokens


def digest_rows(rows):
    digest = sha256()
    for tokens in rows:
        for token in tokens:
            digest.update(token.encode('utf-8') + b'\0')
        digest.update(b'\n')
    return digest.hexdigest()


def printable(char):
    return char == '\u3000' or (char.isprintable() and not unicodedata.category(char).startswith('C'))


def placeholder(data):
    return '{{' + ':'.join(f'{value:02X}' for value in data) + '}}'


def quote(data, encoding):
    """Preserve controls, undecodable input, and noncanonical codec aliases."""
    text = data.decode(encoding, errors='surrogateescape')
    if all(printable(char) for char in text) and text.encode(encoding) == data:
        return '"' + ''.join(ESCAPES.get(char, char) for char in text) + '"'
    parts = ['"']
    pos = 0
    for char in text:
        if 0xDC80 <= ord(char) <= 0xDCFF:
            parts.append(placeholder(data[pos:pos + 1]))
            pos += 1
            continue
        canonical = char.encode(encoding)
        width = len(canonical)
        original = data[pos:pos + width]
        if original.decode(encoding, errors='surrogateescape') != char:
            # A duplicate mapping can theoretically have a different width.
            for width in range(1, min(4, len(data) - pos) + 1):
                original = data[pos:pos + width]
                if original.decode(encoding, errors='surrogateescape') == char:
                    break
            else:
                raise SCDFormatError('cannot separate character bytes in the selected encoding')
        parts.append(ESCAPES.get(char, char) if printable(char) and canonical == original
                     else placeholder(original))
        pos += width
    parts.append('"')
    return ''.join(parts)


class BinaryScript:
    def __init__(self, data, encoding):
        self.data = data
        self.encoding = encoding
        self.pool = {}
        self.unresolved = {}
        if len(data) < HEADER.size:
            raise SCDFormatError('truncated SCD header at file offset 0x0')
        count, code, args, strings, nentries, entries = HEADER.unpack_from(data)
        if not (code == HEADER_SIZE and args == code + count * INSN.size
                and args <= strings <= entries <= len(data)
                and entries + nentries * ENTRY.size == len(data)):
            raise SCDFormatError('inconsistent SCD segment boundaries in header at 0x0')
        self.strings = strings
        self.entries_offset = entries
        self.code_offset = code
        self.args_offset = args
        self.instructions = list(INSN.iter_unpack(data[code:args]))
        for index, (number, _, _) in enumerate(self.instructions):
            if number not in OPCODES:
                address = code + index * INSN.size
                raw = data[address:address + INSN.size].hex(' ')
                raise SCDFormatError(f'unknown opcode 0x{number:04X} at file offset 0x{address:X} (record {raw})')
        self.entries = {}
        for index, (number, target) in enumerate(ENTRY.iter_unpack(data[entries:])):
            if number in self.entries or not 0 <= target < min(count, 0x8000):
                raise SCDFormatError(f'invalid entry at 0x{entries + index * ENTRY.size:X}')
            self.entries[number] = target
        self.argument_offsets = [offset for op, _, offset in self.instructions if op != 1]
        self.argument_offsets.append(strings - args)
        if self.argument_offsets[0] != 0 or any(
                left > right for left, right in zip(self.argument_offsets, self.argument_offsets[1:])):
            raise SCDFormatError(f'argument offsets do not cover the segment at 0x{args:X}')

    def text_ref(self, offset, count, reference):
        start = self.strings + offset
        if not self.strings <= start < self.entries_offset:
            raise SCDFormatError(f'text pointer outside pool at 0x{start:X}')
        if count is None:
            stop = self.data.find(b'\0', start, self.entries_offset)
        else:
            stop = start + count
        if not start <= stop < self.entries_offset or self.data[stop] != 0:
            raise SCDFormatError(f'no text terminator at expected boundary for 0x{start:X}')
        if offset not in self.pool:
            literal = quote(self.data[start:stop], self.encoding)
            self.pool[offset] = (stop + 1 - self.strings, literal, 0)
        end, literal, uses = self.pool[offset]
        if end != stop + 1 - self.strings:
            raise SCDFormatError(f'incompatible text lengths for shared entry at 0x{start:X}')
        self.pool[offset] = (end, literal, uses + 1)
        return f'{reference} text_{offset:06X} {literal}'

    def value(self, kind, tag, value, index):
        name = value_type(tag, destination=kind == 'r')
        default = next((code for code in range(8) if value_type(code, kind == 'r') == name), None)
        prefix = name if tag == default else f'{name}[0x{tag:02X}]'
        if not tag & 2:
            if kind == 'j':
                if value in self.entries:
                    return f'{prefix}:entry_{value:05d}'
                if value == 0:
                    return f'{prefix}:none'
                if value == 0xFFFF and self.instructions[index][0] in (0x15, 0x16):
                    return f'{prefix}:next'
                self.unresolved.setdefault(value, []).append(index)
                return f'{prefix}:unresolved_{value:05d}'
            if kind == 'x':
                return f'{prefix}:external_{value:05d}' if value else f'{prefix}:none'
            if kind == 'q' and value < len(COMPARISONS):
                return f'{prefix}:{COMPARISONS[value]}'
            if kind == 'h' and value < len(FLAG_MODES):
                return f'{prefix}:{FLAG_MODES[value]}'
            if kind == 'g':
                return prefix + ':Glyph ' + quote(value.to_bytes(1 + (value > 255), 'big'), self.encoding)
        return f'{prefix}:{value}'

    def assembly(self):
        code = []
        offsets = iter(self.argument_offsets[1:])
        for index, (number, metadata, offset) in enumerate(self.instructions):
            address = self.code_offset + index * INSN.size
            op = OPCODES[number]
            try:
                schema = operand_schema(op, metadata)
                if number in COUNTED and metadata > 0x7FFF:
                    raise SCDFormatError('counted text length exceeds signed 16-bit range')
                args = []
                if number == 1:
                    args.append(self.text_ref(offset, metadata, COUNTED[number]))
                else:
                    start = self.args_offset + offset
                    stop = self.args_offset + next(offsets)
                    payload = self.data[start:stop]
                    cursor = 0
                    for kind in schema:
                        if kind in REF_KINDS or kind == 'c':
                            pointer, = PTR.unpack_from(payload, cursor)
                            counted = kind == 'c'
                            reference = COUNTED[number] if counted else REF_KINDS[kind]
                            args.append(self.text_ref(pointer, metadata if counted else None, reference))
                            cursor += PTR.size
                        elif kind in 'wb':
                            args.append(str(WORD.unpack_from(payload, cursor)[0] if kind == 'w' else payload[cursor]))
                            cursor += 2 if kind == 'w' else 1
                        else:
                            tag = payload[cursor]
                            width = 1 + (tag & 1)
                            cursor += 1
                            if cursor + width > len(payload):
                                raise SCDFormatError(f'truncated value at 0x{start + cursor:X}')
                            value = int.from_bytes(payload[cursor:cursor + width], 'little')
                            args.append(self.value(kind, tag, value, index))
                            cursor += width
                    if cursor != len(payload):
                        raise SCDFormatError(f'expected {cursor} argument bytes, found {len(payload)} at 0x{start:X}')
                code.extend(('', f'loc_{index:05d}:'))
                code.append(f'    {op.mnemonic}' + (' ' + ' '.join(args[:6]) if args else ''))
                for i in range(6, len(args), 6):
                    code.append('        + ' + ' '.join(args[i:i + 6]))
            except (ValueError, IndexError, StructError) as error:
                raise SCDFormatError(f'{op.mnemonic} at file offset 0x{address:X}: {error}') from error

        body = ['.entries']
        body.extend(f'    .entry entry_{number:05d} {number} loc_{target:05d}'
                    for number, target in self.entries.items())
        for number in sorted(self.unresolved):
            body.append(f'    .unresolved unresolved_{number:05d} {number}')
        body.extend(('.end_entries', '', '.code'))
        body.extend(code)
        body.extend(('.end_code', '', '.pool'))
        cursor = 0
        for offset, (end, literal, uses) in sorted(self.pool.items()):
            if cursor > offset:
                raise SCDFormatError(f'text slots overlap at 0x{self.strings + offset:X}')
            body.extend(self.pool_gap(cursor, offset))
            original = ' ' + sha256(literal.encode('utf-8')).hexdigest() if uses > 1 else ''
            body.append(f'    .slot text_{offset:06X}{original}')
            cursor = end
        body.extend(self.pool_gap(cursor, self.entries_offset - self.strings))
        body.append('.end_pool')
        header = [
            '; AdvSys_T SCD semantic assembly. Edit quoted text in the instructions.',
            f'.format {FORMAT}', f'.encoding {self.encoding}',
            f'.source_size {len(self.data)}', f'.source_sha256 {sha256(self.data).hexdigest()}',
            f'.semantic_sha256 {digest_rows(tokens for line in body if (tokens := lex(line)))}', '',
        ]
        return '\n'.join(header + body) + '\n'

    def pool_gap(self, start, stop):
        for offset in range(start, stop, 16):
            data = self.data[self.strings + offset:self.strings + min(stop, offset + 16)]
            yield '    .byte ' + ', '.join(f'0x{byte:02X}' for byte in data)



def jobs(inputs, output, assemble=False):
    """Map drag/drop and CLI inputs to independent output paths."""
    result = []
    for source in inputs:
        source = source.resolve(strict=True)
        if source.is_dir():
            suffix = '.asm.txt' if assemble else '.scd'
            files = sorted(file for file in source.rglob('*') if file.is_file()
                           and (file.name.lower().endswith(suffix)
                                or (assemble and file.name.lower() == 'asm.txt')))
            if not files:
                raise SCDFormatError(f'no {suffix} input files in {source}')
            root = output or source.with_name(source.name + ('_rebuild' if assemble else '_asm'))
            result.extend((file, root / file.relative_to(source).with_name(output_name(file, assemble)))
                          for file in files)
        elif source.is_file():
            if output is None:
                target = source.with_name(output_name(source, assemble))
            elif output.is_dir() or len(inputs) > 1:
                target = output / output_name(source, assemble)
            else:
                target = output
            result.append((source, target))
        else:
            raise SCDFormatError(f'invalid input {source}')
    destinations = set()
    sources = {source.resolve() for source, _ in result}
    for _, target in result:
        path = target.resolve()
        if path in sources or path in destinations:
            raise SCDFormatError(f'output conflicts with another output or input: {path}')
        destinations.add(path)
    return result


def output_name(file, assemble):
    if assemble:
        name = file.name[:-8] if file.name.lower().endswith('.asm.txt') else file.stem
        return name + '.rebuild'
    return file.stem + '.asm.txt'


def write_atomic(target, data):
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=target.parent, prefix='.scd-', delete=False) as tmp:
        temp_path = Path(tmp.name)
        try:
            tmp.write(data)
        except BaseException:
            tmp.close()
            temp_path.unlink(missing_ok=True)
            raise
    try:
        temp_path.replace(target)
    finally:
        temp_path.unlink(missing_ok=True)


def cli(action, assemble=False):
    parser = argparse.ArgumentParser(description=__doc__ if not assemble else
                                    'Assemble AdvSys_T UTF-8 assembly into SCD files.')
    parser.add_argument('input', nargs='+', type=Path, help='file(s) or directory')
    parser.add_argument('-o', '--output', type=Path, help='output file or directory')
    parser.add_argument('--encoding', help='binary text codec (assembler default: .encoding; disassembler: cp932)')
    options = parser.parse_args()
    try:
        encoding = codec_name(options.encoding) if options.encoding else None
        work = jobs(options.input, options.output, assemble)
    except (OSError, ValueError) as error:
        parser.error(str(error))
    success = 0
    for source, target in work:
        try:
            data, warning = action(source, encoding)
            write_atomic(target, data)
            success += 1
            if warning:
                print(f'{source}: warning: {warning}', file=sys.stderr)
        except (OSError, ValueError) as error:
            print(f'{source}: error: {error}', file=sys.stderr)
    print(f'{success}/{len(work)} file(s) written' + (f' to {work[0][1]}' if len(work) == 1 and success else ''))
    return int(success != len(work))


def disassemble(source, encoding):
    script = BinaryScript(source.read_bytes(), encoding or DEFAULT_ENCODING)
    assembly = script.assembly()
    warning = ', '.join(f'{number} at ' + '/'.join(f'loc_{i:05d}' for i in indices)
                        for number, indices in script.unresolved.items())
    return assembly.encode('utf-8'), f'original unresolved entry IDs: {warning}' if warning else ''


if __name__ == '__main__':
    raise SystemExit(cli(disassemble))
