#!/usr/bin/env python3
"""Assemble editable AdvSys_T UTF-8 .asm.txt files to SCD bytecode."""
from hashlib import sha256
import re
import sys

sys.dont_write_bytecode = True
from disassembler import ENTRY, HEADER, IDENT, INSN, PTR, WORD, cli, codec_name, digest_rows, lex, printable
from opcodelist import (
    BY_NAME, COMPARISONS, COUNTED, DEFAULT_ENCODING, FLAG_MODES, FORMAT,
    HEADER_SIZE, REF_KINDS, SCDFormatError, operand_schema, value_type,
)

VALUE = re.compile(r'([a-z][a-z0-9_]*)(?:\[(0[xX][0-9A-Fa-f]{1,2})\])?:(\S+)\Z')
BYTES = re.compile(r'[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2})*\Z')
HEX_DIGEST = re.compile(r'[0-9A-Fa-f]{64}\Z')
INTEGER = re.compile(r'(?:0[xX][0-9A-Fa-f]+|[0-9]+)\Z')
META = {'.format', '.encoding', '.source_size', '.source_sha256', '.semantic_sha256'}


def scalar(token, maximum):
    if not INTEGER.fullmatch(token):
        raise SCDFormatError(f'invalid integer {token!r}')
    value = int(token, 16 if token.lower().startswith('0x') else 10)
    if value > maximum:
        raise SCDFormatError(f'value {token} exceeds {maximum}')
    return value


def symbol(name):
    if not IDENT.fullmatch(name):
        raise SCDFormatError(f'invalid symbol {name!r}')
    return name


def text_bytes(value, source_encoding, encoding, allow_newline):
    """Encode plain text and resolve explicit controls or preserved source aliases."""
    if not value.startswith('"') or not value.endswith('"'):
        raise SCDFormatError('expected a double-quoted string')
    value = value[1:-1]
    output = bytearray()
    chars = []

    def flush():
        if chars:
            output.extend(''.join(chars).encode(encoding))
            chars.clear()

    index = 0
    while index < len(value):
        char = value[index]
        if char == '\\':
            index += 1
            if index == len(value):
                raise SCDFormatError('missing character after backslash')
            char = value[index]
            if char in '\\"{':
                chars.append(char)
            elif char == 'n' and allow_newline:
                flush()
                output.append(0)
            else:
                raise SCDFormatError(f'invalid escape \\{char}; use a byte placeholder for controls')
            index += 1
        elif value.startswith('{{', index):
            stop = value.find('}}', index + 2)
            if stop < 0 or not BYTES.fullmatch(value[index + 2:stop]):
                raise SCDFormatError('invalid byte placeholder; expected {{XX}} or {{XX:YY}}')
            flush()
            raw = bytes.fromhex(value[index + 2:stop].replace(':', ' '))
            if source_encoding != encoding:
                try:
                    decoded = raw.decode(source_encoding)
                except UnicodeError:
                    decoded = ''
                # A decodable noncanonical byte sequence represents a source glyph,
                # and must be encoded again when the target encoding changes.
                if (len(decoded) == 1 and printable(decoded)
                        and decoded.encode(source_encoding) != raw):
                    raw = decoded.encode(encoding)
            output.extend(raw)
            index = stop + 2
        else:
            if not printable(char):
                raise SCDFormatError(f'non-printing U+{ord(char):04X}; use a byte placeholder')
            chars.append(char)
            index += 1
    flush()
    return bytes(output)


class TextAssembly:
    def __init__(self, text, encoding):
        self.meta = {}
        self.sections = {name: [] for name in ('entries', 'code', 'pool')}
        self.sections_seen = set()
        self.entries = {}
        self.unresolved = {}
        self.used_unresolved = set()
        self.labels = {}
        self.code = []
        self.slots = []
        self.references = {}
        self.pool_offsets = {}
        self.pool_lengths = {}
        self.rows = []
        self._read_sections(text)
        if self.meta.get('.format') != FORMAT:
            raise SCDFormatError(f'expected .format {FORMAT}')
        self.source_encoding = codec_name(self.meta.get('.encoding', DEFAULT_ENCODING))
        self.encoding = encoding or self.source_encoding
        self.errors = []

    def _read_sections(self, text):
        section = None
        for number, line in enumerate(text.splitlines(), 1):
            try:
                row = lex(line)
                if not row:
                    continue
                name = row[0]
                if name in META:
                    if section or self.sections_seen or len(row) != 2 or name in self.meta:
                        raise SCDFormatError(f'invalid or duplicate header field {name}')
                    self.meta[name] = row[1]
                elif name[1:] in self.sections and name.startswith('.'):
                    if section or len(row) != 1 or name[1:] in self.sections_seen:
                        raise SCDFormatError(f'invalid or duplicate section {name}')
                    section = name[1:]
                    self.sections_seen.add(section)
                    self.rows.append(row)
                elif name.startswith('.end_'):
                    if len(row) != 1 or section != name[5:]:
                        raise SCDFormatError(f'unexpected terminator {name}')
                    section = None
                    self.rows.append(row)
                elif section:
                    self.sections[section].append((number, row))
                    self.rows.append(row)
                else:
                    raise SCDFormatError(f'unexpected {name} outside a section')
            except SCDFormatError as error:
                raise SCDFormatError(f'line {number}: {error}') from error
        if section or self.sections_seen != self.sections.keys():
            raise SCDFormatError('expected complete .entries, .code and .pool sections')
        checks = {'.source_size', '.source_sha256', '.semantic_sha256'} & self.meta.keys()
        if checks:
            if len(checks) != 3 or any(not HEX_DIGEST.fullmatch(self.meta[key]) for key in
                                      ('.source_sha256', '.semantic_sha256')):
                raise SCDFormatError('invalid source verification metadata')
            scalar(self.meta['.source_size'], 0xFFFFFFFF)

    def _read_entries(self):
        ids = set()
        for line, row in self.sections['entries']:
            try:
                if len(row) == 4 and row[0] == '.entry':
                    name, number, target = symbol(row[1]), scalar(row[2], 0xFFFF), symbol(row[3])
                    if name in self.entries or name in self.unresolved or number in ids:
                        raise SCDFormatError(f'duplicate entry {name} or ID {number}')
                    self.entries[name] = (number, target, line)
                    ids.add(number)
                elif len(row) == 3 and row[0] == '.unresolved':
                    name, number = symbol(row[1]), scalar(row[2], 0xFFFF)
                    if name in self.entries or name in self.unresolved:
                        raise SCDFormatError(f'duplicate entry symbol {name}')
                    self.unresolved[name] = number
                else:
                    raise SCDFormatError('expected .entry LABEL ID TARGET or .unresolved LABEL ID')
            except SCDFormatError as error:
                raise SCDFormatError(f'line {line}: {error}') from error
        if ids.intersection(self.unresolved.values()):
            raise SCDFormatError('an unresolved entry ID is also defined in the entry table')

    def _read_code(self):
        pending = []
        for line, row in self.sections['code']:
            try:
                if row[0].endswith(':'):
                    if len(row) != 1:
                        raise SCDFormatError('label must appear on its own line')
                    name = symbol(row[0][:-1])
                    if name in self.labels:
                        raise SCDFormatError(f'duplicate instruction label {name}')
                    self.labels[name] = len(self.code)
                    pending.append(name)
                elif row[0] == '+':
                    if not self.code or pending or len(row) < 2:
                        raise SCDFormatError('continuation without an instruction')
                    self.code[-1][2].extend((token, line) for token in row[1:])
                else:
                    op = BY_NAME.get(row[0])
                    if op is None:
                        raise SCDFormatError(f'unknown instruction {row[0]}')
                    self.code.append((op, line, [(token, line) for token in row[1:]]))
                    pending.clear()
            except SCDFormatError as error:
                raise SCDFormatError(f'line {line}: {error}') from error
        if pending:
            raise SCDFormatError(f'instruction label {pending[-1]} points past end of code')

    def _read_pool(self):
        ids = set()
        for line, row in self.sections['pool']:
            try:
                if row[0] == '.slot' and len(row) in (2, 3):
                    name = symbol(row[1])
                    if name in ids:
                        raise SCDFormatError(f'duplicate pool slot {name}')
                    baseline = row[2].lower() if len(row) == 3 else None
                    if baseline and not HEX_DIGEST.fullmatch(baseline):
                        raise SCDFormatError(f'invalid baseline digest for {name}')
                    ids.add(name)
                    self.slots.append((name, baseline, line))
                elif row[0] == '.byte' and len(row) > 1:
                    numbers = ' '.join(row[1:]).split(',')
                    self.slots.append((None, bytes(scalar(x.strip(), 255) for x in numbers), line))
                else:
                    raise SCDFormatError('expected .slot ID [baseline] or .byte VALUES')
            except SCDFormatError as error:
                raise SCDFormatError(f'line {line}: {error}') from error
        self.slot_ids = ids

    def _value(self, kind, token, glyph, op):
        match = VALUE.fullmatch(token)
        if not match:
            raise SCDFormatError(f'invalid typed operand {token!r}')
        variant, tag_text, value = match.groups()
        if tag_text is None:
            tag = next((code for code in range(8) if value_type(code, kind == 'r') == variant), None)
        else:
            tag = scalar(tag_text, 255)
        if tag is None or value_type(tag, kind == 'r') != variant:
            raise SCDFormatError(f'invalid tag for {variant}')
        width = 1 + (tag & 1)
        maximum = (1 << (8 * width)) - 1
        if not tag & 2 and kind == 'j':
            if value in self.entries:
                number = self.entries[value][0]
            elif value in self.unresolved:
                self.used_unresolved.add(value)
                number = self.unresolved[value]
            elif value == 'none':
                number = 0
            elif value == 'next' and op.number in (0x15, 0x16):
                number = 0xFFFF
            else:
                raise SCDFormatError(f'unresolved local entry {value!r}')
        elif not tag & 2 and kind == 'x':
            if value == 'none':
                number = 0
            elif value.startswith('external_'):
                number = scalar(value[9:], maximum)
            else:
                raise SCDFormatError(f'expected a numbered external entry, got {value!r}')
        elif not tag & 2 and kind == 'q' and value in COMPARISONS:
            number = COMPARISONS.index(value)
        elif not tag & 2 and kind == 'h' and value in FLAG_MODES:
            number = FLAG_MODES.index(value)
        elif not tag & 2 and kind == 'g':
            if glyph is None or value != 'Glyph':
                raise SCDFormatError('expected a quoted Glyph operand')
            data = text_bytes(glyph, self.source_encoding, self.encoding, False)
            if not data or len(data) > width or b'\0' in data:
                raise SCDFormatError(f'glyph does not fit in {width} byte(s)')
            number = int.from_bytes(data, 'big')
        else:
            number = scalar(value, maximum)
        if number > maximum:
            raise SCDFormatError(f'{value} does not fit in {width} byte(s)')
        return bytes([tag]) + number.to_bytes(width, 'little')

    def _group_operands(self, tokens):
        result = []
        index = 0
        ref_types = {*REF_KINDS.values(), *COUNTED.values()}
        while index < len(tokens):
            token, line = tokens[index]
            remaining = len(tokens) - index
            if token in ref_types:
                if remaining < 3:
                    raise SCDFormatError(f'{token} expects an ID and quoted content')
                name = symbol(tokens[index + 1][0])
                literal = tokens[index + 2][0]
                if not literal.startswith('"'):
                    raise SCDFormatError(f'{token} expects quoted content')
                result.append((token, line, name, literal))
                index += 3
            elif token.endswith(':Glyph'):
                if remaining < 2:
                    raise SCDFormatError('expected quoted glyph')
                result.append((token, line, None, tokens[index + 1][0]))
                index += 2
            else:
                result.append((token, line, None, None))
                index += 1
        return result

    def _instructions(self):
        instructions = []
        for op, line, tokens in self.code:
            try:
                grouped = self._group_operands(tokens)
                counted = op.number in COUNTED
                schema = operand_schema(op, len(grouped))
                if len(grouped) != len(schema):
                    raise SCDFormatError(f'{op.mnemonic} expects {len(schema)} operands')
                fields = []
                count_slot = None
                for kind, (token, position, name, literal) in zip(schema, grouped):
                    if kind in REF_KINDS or kind == 'c':
                        expected = COUNTED[op.number] if kind == 'c' else REF_KINDS[kind]
                        if token != expected or name not in self.slot_ids:
                            raise SCDFormatError(f'expected {expected} with a defined slot, got {token} {name or ""}')
                        self.references.setdefault(name, []).append((literal, position, kind, op.number))
                        if kind == 'c':
                            count_slot = name
                        if op.number != 1:
                            fields.append(name)
                    elif name is not None or (literal is not None and kind != 'g'):
                        raise SCDFormatError(f'unexpected string operand {token}')
                    elif kind in 'wb':
                        fields.append(WORD.pack(scalar(token, 0xFFFF)) if kind == 'w'
                                      else bytes([scalar(token, 255)]))
                    else:
                        fields.append(self._value(kind, token, literal, op))
                if op.number == 0x68 and fields[-1] != b'\xff\xff':
                    raise SCDFormatError('animation must end with duration 65535')
                instructions.append((op.number, count_slot if counted else len(grouped), fields))
            except UnicodeEncodeError as error:
                self.errors.append(f'line {line}, {op.mnemonic}: {encoding_error(error)}')
            except SCDFormatError as error:
                raise SCDFormatError(f'line {line}, {op.mnemonic}: {error}') from error
        return instructions

    def _build_pool(self):
        pool = bytearray()
        for name, baseline, line in self.slots:
            if name is None:
                pool.extend(baseline)
                continue
            references = self.references.get(name)
            if not references:
                raise SCDFormatError(f'line {line}: slot {name} has no reference')
            unique = {literal for literal, _, _, _ in references}
            if len(unique) > 1 and baseline:
                unique = {literal for literal in unique if sha256(literal.encode('utf-8')).hexdigest() != baseline}
            if len(unique) != 1:
                positions = ', '.join(str(row[1]) for row in references)
                raise SCDFormatError(f'conflicting edits for shared slot {name} at lines {positions}')
            literal = next(iter(unique))
            position = next(ref_line for item, ref_line, _, _ in references if item == literal)
            try:
                data = text_bytes(literal, self.source_encoding, self.encoding,
                                  all(number == 1 for _, _, _, number in references))
                if any(kind != 'c' or number == 0x7D for _, _, kind, number in references) and b'\0' in data:
                    raise SCDFormatError('NUL inside a C string or recap title')
                if any(number == 0x7D for _, _, _, number in references) and len(data) > 23:
                    raise SCDFormatError('recap title exceeds 23 bytes')
                if any(kind == 'c' for _, _, kind, _ in references) and len(data) > 0x7FFF:
                    raise SCDFormatError('counted text exceeds 32767 bytes')
            except UnicodeEncodeError as error:
                self.errors.append(f'line {position}, {name}: {encoding_error(error)}')
                continue
            except SCDFormatError as error:
                raise SCDFormatError(f'line {position}, {name}: {error}') from error
            self.pool_offsets[name] = len(pool)
            self.pool_lengths[name] = len(data)
            pool.extend(data)
            pool.append(0)
        return pool

    def rebuild(self):
        self._read_entries()
        self._read_code()
        self._read_pool()
        instructions = self._instructions()
        pool = self._build_pool()
        if self.errors:
            raise SCDFormatError('\n  '.join(self.errors))
        entries = bytearray()
        for number, target, line in self.entries.values():
            if target not in self.labels or self.labels[target] > 0x7FFF:
                raise SCDFormatError(f'line {line}: invalid instruction target {target}')
            entries.extend(ENTRY.pack(number, self.labels[target]))
        code = bytearray()
        args = bytearray()
        for number, metadata, fields in instructions:
            if number == 1:
                code.extend(INSN.pack(number, self.pool_lengths[metadata], self.pool_offsets[metadata]))
                continue
            count = self.pool_lengths[metadata] if isinstance(metadata, str) else metadata
            code.extend(INSN.pack(number, count, len(args)))
            for field in fields:
                args.extend(PTR.pack(self.pool_offsets[field]) if isinstance(field, str) else field)
        args_offset = HEADER_SIZE + len(code)
        strings_offset = args_offset + len(args)
        entries_offset = strings_offset + len(pool)
        result = HEADER.pack(len(instructions), HEADER_SIZE, args_offset, strings_offset,
                             len(self.entries), entries_offset) + code + args + pool + entries
        if (self.encoding == self.source_encoding and '.semantic_sha256' in self.meta
                and digest_rows(self.rows) == self.meta['.semantic_sha256'].lower()):
            expected_size = scalar(self.meta['.source_size'], 0xFFFFFFFF)
            if len(result) != expected_size or sha256(result).hexdigest() != self.meta['.source_sha256'].lower():
                raise SCDFormatError('unchanged assembly failed original size/SHA-256 verification')
        return result


def encoding_error(error):
    points = ' '.join(f'U+{ord(char):04X}' for char in error.object[error.start:error.end])
    return f'cannot encode {error.object[error.start:error.end]!r} ({points}) as {error.encoding}'


def assemble(source, encoding):
    script = TextAssembly(source.read_text(encoding='utf-8-sig'), encoding)
    data = script.rebuild()
    warning = ', '.join(str(script.unresolved[name]) for name in sorted(script.used_unresolved))
    return data, f'preserved declared unresolved entry IDs: {warning}' if warning else ''


if __name__ == '__main__':
    raise SystemExit(cli(assemble, assemble=True))
