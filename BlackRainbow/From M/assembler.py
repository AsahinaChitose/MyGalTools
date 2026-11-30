#!/usr/bin/env python3
"""Assemble editable UTF-8 FromM assembly back into decrypted MSP scripts."""

import argparse
import re
import sys
from dataclasses import dataclass
from pathlib import Path

from opcodelist import (
    ARITHMETIC, BY_NAME, COMPARISON, DEFAULT_CODEC, FORMAT, LABEL, MSPError,
    Instruction, build_catalog, control_edges, external_target, label_for,
    paths_for, scene_symbol, unquote, valid_codec, variant_name, write_outputs, write_scene,
)

TOKEN = re.compile(r'(?:[^\s";]+|"(?:[^"\\]|\\.)*")+')
EXTERNAL = re.compile(r'@[A-Za-z0-9_.#-]+::entry')


@dataclass
class Source:
    path: Path
    source: str
    scene: bytes
    voice: bytes
    instructions: list
    labels: dict
    targets: dict
    line_numbers: list
    warnings: list


def tokenize(line):
    words = []
    pos = 0
    while pos < len(line):
        if line[pos].isspace():
            pos += 1
        elif line[pos] == ';':
            break
        else:
            match = TOKEN.match(line, pos)
            if match is None:
                raise MSPError('malformed token or unclosed string')
            words.append(match[0])
            pos = match.end()
    return words


def int32(token):
    if not re.fullmatch(r'[+-]?(?:[0-9]+|0[xX][0-9a-fA-F]+)', token):
        raise MSPError(f'invalid integer {token!r}')
    value = int(token, 16 if 'x' in token.lower() else 10)
    if not -0x80000000 <= value <= 0xFFFFFFFF:
        raise MSPError(f'32-bit operand out of range: {token!r}')
    return value - 0x100000000 if value >= 0x80000000 else value


def header_value(token, encoding, full, key):
    value = unquote(token, encoding)
    if full:
        if len(value) != 32:
            raise MSPError(f'{key} must account for exactly 32 bytes')
    elif len(value) >= 32 or b'\0' in value:
        raise MSPError(f'{key} must be shorter than 32 bytes before NUL padding')
    return value.ljust(32, b'\0')


def assemble_instruction(tokens, original_encoding, output_encoding, source, index, depth):
    mnemonic, _, variant = tokens[0].partition('.')
    spec = BY_NAME.get(mnemonic)
    if spec is None:
        raise MSPError(f'unknown mnemonic {mnemonic!r}')
    operands = {}
    for token in tokens[1:]:
        key, sep, value = token.partition('=')
        if not sep or not value or key in operands:
            raise MSPError(f'invalid or duplicate operand {token!r}')
        operands[key] = value
    targets = tuple(operands.pop('target').split(',')) if 'target' in operands else ()
    op = spec.number
    words = [op] + [0] * 10
    consumed = {1} if spec.payload else set()
    notices = []
    data = b''

    def text_operand(key, default=None):
        if key in operands:
            return unquote(operands.pop(key), output_encoding, display=True)
        if default is None:
            raise MSPError(f'missing {key}= operand')
        return default

    if spec.payload == 'dialogue':
        consumed.update((2, 3))
        name = text_operand('name', b'')
        text = text_operand('text')
        if len(name) > 256 or len(name) % 2:
            raise MSPError('speaker name requires complete two-byte cells and at most 256 bytes')
        if len(text) % 2:
            known = source == 'msp#0236' and index == 120 and text[2:3] == b's'
            if not known:
                raise MSPError('dialogue has an incomplete two-byte display cell')
            if output_encoding == 'gbk':
                text = text[:2] + '\uff53'.encode('gbk') + text[3:]
                notices.append('original isolated ASCII s converted to full-width s for GBK')
            else:
                notices.append('preserved original odd-length dialogue')
        words[2:4] = len(name), len(text)
        data = name + text
    elif spec.payload in ('text', 'title'):
        data = text_operand(spec.payload)
        if len(data) >= 256 or len(data) % 2:
            raise MSPError('choice text/title requires complete two-byte cells and fewer than 256 bytes')
    elif spec.payload == 'symbol':
        if 'symbol' in operands:
            data = unquote(operands.pop('symbol'), original_encoding)
            if op in (11, 13):
                scene_symbol(data)
            elif not data or b'\0' in data:
                raise MSPError('local symbol must contain non-NUL bytes')
        elif op != 10:
            raise MSPError('missing symbol= operand')
    if spec.payload:
        words[1] = len(data)
    if spec.variant in ('arithmetic', 'comparison'):
        if spec.variant == 'arithmetic':
            slot, names = 4, ARITHMETIC
        else:
            slot, names = 3, COMPARISON
        if variant not in names:
            raise MSPError(f'{mnemonic} requires a valid sub-opcode')
        consumed.add(slot)
        words[slot] = names.index(variant)
    if op == 34:
        consumed.add(2)
    if op in (29, 30):
        consumed.add(1)
        words[1] = depth - 1
    for slot in range(1, 11):
        if slot in consumed:
            continue
        field = spec.fields[slot - 1] if slot <= len(spec.fields) else '-'
        key = field if field != '-' else f'w{slot}'
        if key in operands:
            words[slot] = int32(operands.pop(key))
        elif field != '-':
            raise MSPError(f'missing {key}= operand')
    if operands:
        raise MSPError(f'unexpected operands: {", ".join(operands)}')
    instruction = Instruction(words, data)
    if variant != variant_name(instruction):
        raise MSPError(f'{mnemonic}: sub-opcode {variant!r} does not match operands')
    return instruction, targets, notices


def parse_source(path, override):
    directives = {}
    instructions, line_numbers, warnings = [], [], []
    labels, targets = {}, {}
    state, depth = 'header', 0
    keys = {'.format', '.encoding', '.symbol_encoding', '.source', '.scene', '.voice_archive',
            '.scene_field', '.voice_archive_field'}
    line_number = 0
    try:
        for line_number, line in enumerate(path.read_text(encoding='utf-8-sig').splitlines(), 1):
            tokens = tokenize(line)
            if not tokens:
                continue
            first = tokens[0]
            if state == 'done':
                raise MSPError('unexpected content after .end_code')
            if state == 'header':
                if first != '.code':
                    if first not in keys or first in directives or len(tokens) != 2:
                        raise MSPError(f'invalid or duplicate header directive {first!r}')
                    directives[first] = tokens[1]
                    continue
                if len(tokens) != 1 or directives.get('.format') != FORMAT:
                    raise MSPError(f'expected .format {FORMAT} and .code')
                encoding = valid_codec(directives.get('.encoding', DEFAULT_CODEC))
                output_encoding = override or encoding
                symbol_encoding = valid_codec(directives.get('.symbol_encoding', encoding))
                if '.source' not in directives:
                    raise MSPError('missing .source directive')
                source_id = unquote(directives['.source'], 'utf-8').decode('utf-8')
                fields = []
                for key in ('.scene', '.voice_archive'):
                    full = key + '_field' in directives
                    if (key in directives) == full:
                        raise MSPError(f'expected exactly one of {key} and {key}_field')
                    fields.append(header_value(directives[key + ('_field' if full else '')], symbol_encoding, full, key))
                state = 'code'
                continue
            if first == '.end_code' and len(tokens) == 1:
                state = 'done'
                continue
            if first.endswith(':') and len(tokens) == 1:
                label = first[:-1]
                if not LABEL.fullmatch(label) or label in labels:
                    raise MSPError(f'invalid or duplicate label {label!r}')
                labels[label] = len(instructions)
                continue
            index = len(instructions)
            inst, refs, notes = assemble_instruction(tokens, symbol_encoding, output_encoding, source_id, index, depth)
            if inst.words[0] in (27, 28):
                depth += 1
            elif inst.words[0] == 29:
                depth -= 1
            if depth < 0:
                raise MSPError('END_IF has no enclosing IF')
            instructions.append(inst)
            line_numbers.append(line_number)
            if refs:
                targets[index] = refs
            warnings.extend(f'{path}:{line_number}: {note}' for note in notes)
        if state != 'done':
            raise MSPError('missing .code or .end_code')
    except (ValueError, OSError) as exc:
        raise MSPError(f'{path}:{line_number}: {exc}') from exc
    return Source(path, source_id, *fields, instructions, labels, targets, line_numbers, warnings)


def relocate(source, catalog, complete):
    records = source.instructions

    def target_index(label):
        if label not in source.labels:
            raise MSPError(f'undefined label {label!r}')
        return source.labels[label]

    try:
        for index, inst in enumerate(records):
            op = inst.words[0]
            target = source.targets.get(index, ())
            if op == 10 and not inst.data:
                if len(target) != 1:
                    raise MSPError('GOTO requires a MARK target')
                dest = target_index(target[0])
                if dest >= len(records) or records[dest].words[0] != 9:
                    raise MSPError('GOTO must reference a MARK record')
                inst.data = records[dest].data
                inst.words[1] = len(inst.data)
            if op == 34:
                if len(target) != 1:
                    raise MSPError('CHOICE_TEXT requires a CHOICE_CASE target')
                dest = target_index(target[0])
                if dest >= len(records) or records[dest].words[0] != 33:
                    raise MSPError('option must reference a CHOICE_CASE record')
                inst.words[2] = records[dest].words[1]
        expected = control_edges(records, source.source)
        for index, inst in enumerate(records):
            refs = source.targets.get(index, ())
            if inst.words[0] in (11, 13):
                truth = external_target(inst, catalog, complete=complete)
                if len(refs) != 1 or not EXTERNAL.fullmatch(refs[0]) and refs[0] != '@runtime::return':
                    raise MSPError('external scene requires an explicit target')
                if truth == '@missing::entry' and (source.source, index, inst.data) not in KNOWN_MISSING:
                    raise MSPError(f'unresolved external scene {inst.data!r}')
                if truth != '@external::entry' and truth != refs[0]:
                    if refs[0] != '@external::entry' or truth == '@missing::entry':
                        raise MSPError(f'external scene target {refs[0]} does not match {truth}')
                if truth in ('@external::entry', '@missing::entry'):
                    source.warnings.append(f'{source.path}:{source.line_numbers[index]}: external target {refs[0]} could not be resolved in this input set')
                continue
            truth = expected.get(index, ())
            actual = tuple(label_for(target_index(name)) if name.startswith('loc_') or name in source.labels else name
                           for name in refs)
            if actual != truth:
                raise MSPError(f'branch target disagrees with engine control flow, expected {truth}, got {refs}')
            if 'unresolved' in truth:
                source.warnings.append(f'{source.path}:{source.line_numbers[index]}: preserved original unresolved {inst.spec.mnemonic}')
    except MSPError as exc:
        line = source.line_numbers[index] if records else 0
        raise MSPError(f'{source.path}:{line}: {exc}') from exc


# Only the two archived exceptions may survive validation of a complete input set.
KNOWN_MISSING = {
    ('msp#0029', 90, '市原村越9'.encode('cp932')),
    ('msp#0282', 98, b'mao11-4'),
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('input', nargs='+', type=Path, help='UTF-8 asm.txt file or directory')
    parser.add_argument('-o', type=Path, help='output file or directory')
    parser.add_argument('--encoding', help='output display text encoding, default is from .encoding')
    args = parser.parse_args()
    try:
        override = valid_codec(args.encoding) if args.encoding else None
        jobs = paths_for(args.input, args.o, assemble=True)
        sources = [parse_source(path, override) for path, _ in jobs]
        catalog = build_catalog((source.source, source.scene) for source in sources)
        complete = {f'msp#{index:04d}' for index in range(569)}.issubset(
            {source.source for source in sources}
        )
        results = []
        for source, (_, dest) in zip(sources, jobs):
            relocate(source, catalog, complete)
            results.append((dest, write_scene(source.scene, source.voice, source.instructions)))
        write_outputs(results)
    except (OSError, ValueError) as exc:
        parser.exit(1, f'assembler: {exc}\n')
    for source in sources:
        for notice in source.warnings:
            print(f'warning: {notice}', file=sys.stderr)
    print(f'Assembled {len(sources)} script(s).')


if __name__ == '__main__':
    main()
