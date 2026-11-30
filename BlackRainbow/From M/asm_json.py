#!/usr/bin/env python3
"""Convert FromM UTF-8 assembly to translation JSON and inject it into the source ASM."""

from __future__ import annotations

import argparse
from codecs import BOM_UTF8
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

from assembler import TOKEN, assemble_instruction, tokenize
from opcodelist import BY_NAME, DEFAULT_CODEC, FORMAT, MSPError, unquote, valid_codec, write_outputs


ASM_SUFFIX = '.asm.txt'
FIELD = {'TEXT': 'text', 'CHOICE_TEXT': 'text', 'SHOW_TITLED_CHOICES': 'title'}
LEFT, RIGHT, INDENT = '【', '】', '\u3000'
PROTAGONIST_DELIMITERS = {'「': '」', '『': '』', '（': '）'}
MAX_COLUMNS = 22
ATOM = re.compile(r'\{\{[\dA-Fa-f]{2}(?::[\dA-Fa-f]{2})*\}\}|%[fs]', re.ASCII)
# This source record contains a stray single-byte ASCII 's' (0x73) after its
# opening ellipsis. Allow translators to omit that raw-byte marker.
OMITTABLE_TRANSLATION_BYTES = {'msp#0236#00120': ('{{73}}',)}


def display_value(literal):
    """Use real newlines in JSON values and preserve byte atoms as visible markers."""
    if len(literal) < 2 or literal[0] != '"' or literal[-1] != '"':
        raise MSPError('expected a quoted display literal')
    escapes = {'n': '\n', '\\': '\\', '"': '"'}
    def decode_escape(match):
        char = match[1]
        if char not in escapes:
            raise MSPError(f'invalid display escape {match[0]!r}')
        return escapes[char]

    return re.sub(r'\\(.)', decode_escape, literal[1:-1])


def asm_literal(value):
    return '"' + value.replace('\\', '\\\\').replace('"', '\\"').replace('\n', r'\n') + '"'


def controls(value):
    return [match[0].upper() for match in ATOM.finditer(value)]


def translation_controls_match(entry, message):
    expected = controls(entry.message)
    actual = controls(message)
    if actual == expected:
        return True
    # Permit only the known stray source byte to be omitted from this record;
    # every other placeholder must still be preserved in order.
    for marker in OMITTABLE_TRANSLATION_BYTES.get(entry.id, ()):
        if marker in expected:
            without_marker = expected.copy()
            without_marker.remove(marker)
            if actual == without_marker:
                return True
    return False


def columns(line):
    count = pos = 0
    for atom in ATOM.finditer(line):
        count += atom.start() - pos
        if atom[0] == '%f':
            count += 3
        elif atom[0] == '%s':
            count += 2
        else:
            raw_bytes = atom[0].count(':') + 1
            count += (raw_bytes + 1) // 2
        pos = atom.end()
    return count + len(line) - pos


def is_protagonist_dialogue(value):
    return bool(value) and value[0] in PROTAGONIST_DELIMITERS and value.endswith(PROTAGONIST_DELIMITERS[value[0]])


def dialogue_indent(value, *, restore):
    first, *continuation = value.split('\n')
    if restore:
        continuation = [INDENT + line for line in continuation]
    else:
        continuation = [line.removeprefix(INDENT) for line in continuation]
    return '\n'.join([first, *continuation])


@dataclass(frozen=True)
class Literal:
    token: str
    value: str
    start: int
    end: int
    byte_offset: int

    def metadata(self, codec):
        try:
            payload = unquote(self.token, codec, display=True).hex()
        except MSPError:
            # An injected UTF-8 source can contain characters outside .encoding.
            payload = None
        return {'asm_byte_offset': self.byte_offset, 'literal': self.token,
                'payload_hex': payload, 'control_codes': controls(self.value),
                'line_widths': [columns(line) for line in self.value.split('\n')]}


@dataclass(frozen=True)
class Entry:
    id: str
    line: int
    index: int
    opcode: str
    body: Literal
    speaker: Literal | None
    wrapped: bool
    name: str | None
    message: str
    indent_continuations: bool

    def row(self):
        result = {'id': self.id}
        if self.name is not None:
            result['name'] = self.name
        result.update(pre_jp=self.message, message=self.message)
        return result

    def metadata(self, codec):
        result = {'id': self.id, 'line': self.line, 'record_index': self.index,
                  'opcode': self.opcode, 'body': self.body.metadata(codec)}
        result['indent_continuations'] = self.indent_continuations
        if self.speaker is not None:
            result.update(speaker=self.speaker.metadata(codec), name_bracketed=self.wrapped)
        if self.indent_continuations:
            result['original_continuation_indent'] = [
                line.startswith(INDENT) for line in self.body.value.split('\n')[1:]
            ]
        return result


@dataclass(frozen=True)
class Source:
    text: str
    bom: bytes
    size: int
    digest: str
    script: str
    codec: str
    entries: list[Entry]

    def metadata(self):
        return {'version': 2, 'format': 'FROMM_MSP_ASM', 'layout': 'inline',
                'script': self.script, 'asm_encoding': 'utf-8-sig' if self.bom else 'utf-8',
                'source_size': self.size, 'source_sha256': self.digest, 'script_encoding': self.codec,
                'entries': [entry.metadata(self.codec) for entry in self.entries]}


def parse_asm(data, script):
    bom = BOM_UTF8 if data.startswith(BOM_UTF8) else b''
    text = data[len(bom):].decode('utf-8')
    codec = DEFAULT_CODEC
    entries = []
    state = 'header'
    format_name = None
    char_offset, byte_offset = 0, len(bom)
    record_index = 0
    for line_number, line in enumerate(text.splitlines(keepends=True), 1):
        try:
            tokens = tokenize(line)
            head = tokens[0] if tokens else None
            if head and state == 'header':
                if head in ('.format', '.source', '.encoding') and len(tokens) != 2:
                    raise MSPError(f'invalid {head} directive')
                if head == '.format':
                    format_name = tokens[1]
                elif head == '.source':
                    script = unquote(tokens[1], 'utf-8').decode('utf-8')
                elif head == '.encoding':
                    codec = valid_codec(tokens[1])
                elif head == '.code' and format_name == FORMAT:
                    state = 'code'
                elif head not in {'.voice_archive', '.voice_archive_field', '.scene', '.scene_field', '.symbol_encoding'}:
                    raise MSPError(f'expected a FromM .format {FORMAT} header')
            elif state == 'code' and head == '.end_code':
                state = 'done'
            elif state == 'code' and head and not head.endswith(':'):
                opcode = head.split('.', 1)[0]
                if opcode not in BY_NAME:
                    raise MSPError(f'unrecognized FromM instruction {head!r}')
                if opcode in FIELD:
                    operands = {}
                    pos = line.index(head) + len(head)
                    for token in tokens[1:]:
                        match = TOKEN.search(line, pos)
                        assert match is not None and match[0] == token
                        pos = match.end()
                        key, sep, literal = token.partition('=')
                        if not sep or key in operands:
                            raise MSPError(f'invalid or duplicate operand {key!r}')
                        col = match.start() + len(key) + 1
                        operands[key] = (literal, col)

                    def extract(key):
                        literal, col = operands[key]
                        value = display_value(literal)
                        return Literal(literal, value, char_offset + col, char_offset + col + len(literal),
                                       byte_offset + len(line[:col].encode('utf-8')))

                    if FIELD[opcode] not in operands:
                        raise MSPError(f'missing {FIELD[opcode]} operand')
                    body = extract(FIELD[opcode])
                    speaker = extract('name') if opcode == 'TEXT' and 'name' in operands else None
                    name = speaker.value if speaker is not None else None
                    wrapped = name is not None and name.startswith(LEFT) and name.endswith(RIGHT)
                    if wrapped:
                        name = name[1:-1]
                    indent_continuations = speaker is not None or (
                        opcode == 'TEXT' and is_protagonist_dialogue(body.value)
                    )
                    message = (dialogue_indent(body.value, restore=False)
                               if indent_continuations else body.value)
                    entries.append(Entry(f'{script}#{record_index:05d}', line_number, record_index,
                                         opcode, body, speaker, wrapped, name, message, indent_continuations))
                record_index += 1
            elif head and state == 'done':
                raise MSPError('unexpected content after .end_code')
        except (ValueError, KeyError) as exc:
            raise MSPError(f'ASM line {line_number}: {exc}') from exc
        char_offset += len(line)
        byte_offset += len(line.encode('utf-8'))
    if state != 'done':
        raise MSPError('missing .code or .end_code')
    return Source(text, bom, len(data), sha256(data).hexdigest(), script, codec, entries)


def validate_edit(entry, codec, script, name, body):
    if name is not None:
        values = ['name=' + asm_literal(name)]
    else:
        values = []
    values.append(FIELD[entry.opcode] + '=' + asm_literal(body))
    # Reuse the assembler's text encoding, cell-size and runtime buffer checks.
    defaults = {'TEXT': ['read_flag=0', 'voice=0', 'speaker=0'],
                'SHOW_TITLED_CHOICES': ['count=1'], 'CHOICE_TEXT': []}
    assemble_instruction([entry.opcode, *values, *defaults[entry.opcode]],
                         codec, codec, script, entry.index, depth=0)


def inject(source, rows, metadata, codec):
    if metadata != source.metadata():
        raise MSPError('ASM hash or metadata mismatch; extract again using the original ASM')
    if not isinstance(rows, list):
        raise MSPError('expected a JSON array of translation entries')
    by_id = {}
    expected = {entry.id for entry in source.entries}
    for number, row in enumerate(rows, 1):
        if not isinstance(row, dict) or not isinstance(row.get('id'), str):
            raise MSPError(f'JSON entry {number}: expected an object with a string id')
        key = row['id']
        if key in by_id or key not in expected:
            raise MSPError(f'duplicate or unexpected id {key!r}')
        by_id[key] = row
    replacements, errors, warnings = [], [], []
    changed = 0
    for entry in source.entries:
        where = f'{entry.id} (ASM line {entry.line})'
        try:
            if entry.id not in by_id:
                raise MSPError('missing JSON entry')
            row = by_id[entry.id]
            if row.get('pre_jp') != entry.message:
                raise MSPError('pre_jp differs from the source')
            message = row.get('message', '')
            if not isinstance(message, str):
                raise MSPError('message must be a string')
            # Tolerate CRLF pasted into a JSON string and use ASM \n on writeback.
            message = message.replace('\r\n', '\n') or entry.message
            name = row.get('name', entry.name)
            if 'name' in row and (entry.speaker is None or not isinstance(name, str) or not name
                                  or any(char in name for char in (LEFT, RIGHT, '\n', '\r'))):
                raise MSPError('name requires a named TEXT row and a nonempty unbracketed value')

            text_changed = message != entry.message
            name_changed = name != entry.name
            if text_changed and not translation_controls_match(entry, message):
                raise MSPError('retain the original %f, %s and byte placeholders in order')
            if name_changed and controls(name) != controls(entry.name):
                raise MSPError('retain the original name controls in order')

            body = entry.body.value
            if text_changed:
                body = dialogue_indent(message, restore=True) if entry.indent_continuations else message
            speaker = entry.speaker.value if entry.speaker else None
            if name_changed:
                speaker = LEFT + name + RIGHT if entry.wrapped else name
            fields = [('text' if entry.opcode == 'TEXT' else FIELD[entry.opcode], body, text_changed)]
            if speaker is not None:
                fields.append(('name', speaker, name_changed))
            for field, value, edited in fields:
                for line_number, line in enumerate(value.split('\n'), 1):
                    width = columns(line)
                    if width > MAX_COLUMNS:
                        context_value = message if field == 'text' else line
                        context = json.dumps(context_value, ensure_ascii=False)
                        note = (
                            f'{where}: {field} line {line_number} has {width} characters '
                            f'(max {MAX_COLUMNS}); offending line={json.dumps(line, ensure_ascii=False)}; '
                            f'full text={context}'
                        )
                        if edited:
                            warnings.append(note + '; included in output; review and adjust if desired')
                        else:
                            warnings.append(note + '; original kept')
            if not (text_changed or name_changed):
                continue
            validate_edit(entry, codec, source.script, speaker, body)
            if name_changed:
                replacements.append((entry.speaker.start, entry.speaker.end, asm_literal(speaker)))
            if text_changed:
                replacements.append((entry.body.start, entry.body.end, asm_literal(body)))
            changed += 1
        except MSPError as exc:
            errors.append(f'{where}: {exc}')

    output = []
    last = 0
    for start, end, value in sorted(replacements):
        output.extend((source.text[last:start], value))
        last = end
    output.append(source.text[last:])
    return source.bom + ''.join(output).encode('utf-8'), changed, errors, warnings


def asm_base(path):
    return path.name[:-len(ASM_SUFFIX)] if path.name.lower().endswith(ASM_SUFFIX) else path.stem


def meta_path(path):
    return path.with_name(path.name + '.meta.json')


def read_json(path):
    def unique_keys(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise MSPError(f'duplicate JSON key {key!r}')
            result[key] = value
        return result

    try:
        return json.loads(path.read_text(encoding='utf-8-sig'), object_pairs_hook=unique_keys)
    except ValueError as exc:
        raise MSPError(f'{path}: {exc}') from exc


def dump_json(value):
    return (json.dumps(value, ensure_ascii=False, indent=2) + '\n').encode('utf-8')


def run(args):
    extracting = args.command == 'extract'
    batch = args.src.is_dir()
    if batch:
        inputs = sorted(
            path for path in args.src.rglob('*')
            if path.is_file() and (path.name.lower().endswith(ASM_SUFFIX) or path.name.lower() == 'asm.txt')
        )
    elif args.src.is_file() and args.src.suffix.lower() == '.txt':
        inputs = [args.src]
    else:
        raise MSPError(f'expected an ASM file or directory: {args.src}')
    if not inputs:
        raise MSPError(f'no ASM files found in {args.src}')
    suffix = '.json' if extracting else '.txt'
    single_output = not batch and not args.out.is_dir() and args.out.suffix.lower() == suffix
    if not single_output and args.out.exists() and not args.out.is_dir():
        raise MSPError(f'expected an output directory: {args.out}')
    if not extracting:
        if batch and not args.json.is_dir():
            raise MSPError('directory mode requires a JSON directory')
        codec = valid_codec(args.encoding)

    outputs, errors, warnings = [], [], []
    total = changed = 0
    for path in inputs:
        relative = path.relative_to(args.src) if batch else Path(path.name)
        json_relative = relative.with_name(asm_base(path) + '.json')
        try:
            source = parse_asm(path.read_bytes(), asm_base(path))
            total += len(source.entries)
            if extracting:
                target = args.out if single_output else args.out / json_relative
                outputs.extend(((target, dump_json([entry.row() for entry in source.entries])),
                                (meta_path(target), dump_json(source.metadata()))))
            else:
                translation = args.json / json_relative if args.json.is_dir() else args.json
                data, count, issues, notices = inject(source, read_json(translation),
                                                     read_json(meta_path(translation)), codec)
                changed += count
                errors.extend(issues)
                warnings.extend(notices)
                target = args.out if single_output else args.out / relative
                outputs.append((target, data))
        except (OSError, ValueError) as exc:
            errors.append(f'{path}: {exc}')

    for notice in warnings:
        print(f'warning: {notice}', file=sys.stderr)
    for issue in errors:
        print(f'error: {issue}', file=sys.stderr)
    seen = set()
    for path, _ in outputs:
        resolved = path.resolve()
        if resolved in seen or path.is_symlink() or resolved.exists():
            raise MSPError(f'output already exists or collides: {path}')
        seen.add(resolved)
    write_outputs(outputs)
    print(f'{len(outputs)} output file(s) written from {len(inputs)} input file(s), '
          f'{total} text entries, {changed} changed, {len(warnings)} warning(s) -> {args.out}')
    if errors:
        raise MSPError(f'{len(errors)} error(s); valid entries were written, and entries with errors were left unchanged')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    extract_parser = commands.add_parser('extract', help='ASM -> translation JSON and metadata')
    inject_parser = commands.add_parser('inject', help='source ASM + translation JSON -> edited ASM')
    for command in (extract_parser, inject_parser):
        command.add_argument('--src', type=Path, required=True, help='source ASM file or directory')
        command.add_argument('--out', type=Path, required=True, help='new output file or directory')
    inject_parser.add_argument('--json', type=Path, required=True, help='translation JSON file or directory')
    inject_parser.add_argument('--encoding', default='gbk', help='encoding used to validate edits (default: gbk)')
    try:
        run(parser.parse_args())
    except (OSError, ValueError) as exc:
        parser.exit(1, f'asm_json: {exc}\n')


if __name__ == '__main__':
    main()
