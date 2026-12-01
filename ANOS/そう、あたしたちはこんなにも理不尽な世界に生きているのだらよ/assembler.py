"""Assemble editable ANOS4 UTF-8 assembly and relocate script references."""

import argparse
import hashlib
import json
import os
import re
import sys
import tempfile
from collections import Counter, defaultdict
from pathlib import Path

from opcodelist import (AUX_FILES, ASSET_CODEC, BY_NAME, FILES, VM_FILES, ScriptError, codec_name,
                        NUMBER_TAGS, TEXT_STYLES, display_width_units, encode_string, fingerprint,
                        pack_number, parse_vm, resolve, split_text_units, write_fields)

ORIGINAL_TUTORIAL_SHA256 = '085ed2411b3100642bc4b579e02279c4211f087151a694fbdd1dd4115d49dd02'

LABEL = re.compile(r'[A-Za-z_][A-Za-z0-9_]*')
PARAM_LABEL = re.compile(r'p_([0-9A-F]{6})')
HASH = re.compile(r'[0-9a-f]{64}')
SIGNATURE = re.compile(r'[0-9a-f]{20}')
COMMAND_LABEL = re.compile(r'loc_[0-9A-F]{6}')
SECTIONS = {'commands', 'conditions', 'parameters', 'scenes', 'text_layout',
            'flags', 'tutorial', 'date', 'config'}
AUX_SECTIONS = dict(zip(AUX_FILES, ('flags', 'tutorial', 'date', 'config')))
JSON = json.JSONDecoder()


def payload(text):
    try:
        value, end = JSON.raw_decode(text)
    except json.JSONDecodeError as exc:
        raise ScriptError(f'invalid operand or quoted text at column {exc.colno}: {exc.msg}') from exc
    suffix = text[end:].lstrip()
    if suffix and not suffix.startswith(';'):
        raise ScriptError('unexpected characters after the last operand')
    return value


def parts(text, fields):
    result = text.split(None, fields)
    if len(result) != fields + 1:
        raise ScriptError(f'expected {fields} field(s) and an operand')
    return result


def label(text):
    if not LABEL.fullmatch(text):
        raise ScriptError(f'invalid label {text!r}')
    return text


def param_label(text):
    if text != 'param_end' and not PARAM_LABEL.fullmatch(text):
        raise ScriptError(f'invalid PARAM label {text!r}, expected p_ plus six hex digits')
    return text


class Assembly:
    def __init__(self, source):
        self.source = source
        self.encoding = None
        self.primary = None
        self.sources = {}
        self.sections = {}

    def parse(self):
        current = None
        for line_number, raw in enumerate(self.source.read_text(encoding='utf-8-sig').splitlines(), 1):
            line = raw.strip()
            if not line or line.startswith(';'):
                continue
            try:
                if line.startswith('.'):
                    words = line.split(';', 1)[0].split()
                    directive = words[0][1:]
                    if directive in SECTIONS and len(words) == 1:
                        if directive in self.sections:
                            raise ScriptError(f'duplicate section .{directive}')
                        current = self.sections[directive] = []
                    elif current is not None:
                        raise ScriptError(f'unexpected directive {words[0]}')
                    elif directive == 'primary' and len(words) == 2 and self.primary is None:
                        self.primary = words[1]
                    elif directive == 'encoding' and len(words) == 2 and self.encoding is None:
                        self.encoding = codec_name(words[1])
                    elif directive == 'source' and len(words) == 4 and HASH.fullmatch(words[3]):
                        if words[1] in self.sources or not words[2].isdecimal():
                            raise ScriptError('invalid or duplicate .source declaration')
                        self.sources[words[1]] = (int(words[2]), words[3])
                    else:
                        raise ScriptError(f'invalid directive {line!r}')
                elif current is None:
                    raise ScriptError('record outside a section')
                else:
                    current.append((line_number, line))
            except (ScriptError, LookupError) as exc:
                self.fail(line_number, exc)
        if self.primary not in FILES or self.encoding is None:
            raise ScriptError(f'{self.source} needs .primary and .encoding declarations')
        return self

    def fail(self, line, error):
        raise ScriptError(f'{self.source}:{line}: {error}') from error

    def labeled(self, section):
        pending = None
        for line_number, line in self.sections[section]:
            code = line.split(';', 1)[0].rstrip()
            if code.endswith(':'):
                if pending is not None:
                    self.fail(line_number, ScriptError(f'missing record at label {pending!r}'))
                try:
                    pending = label(code[:-1])
                except ScriptError as exc:
                    self.fail(line_number, exc)
            elif pending is None:
                self.fail(line_number, ScriptError('record must have a label'))
            else:
                yield pending, line_number, line
                pending = None
        if pending is not None:
            raise ScriptError(f'{self.source}: missing record at label {pending!r}')


def operand(data):
    schema, baseline, args = parts(data, 2)
    if (schema not in ('e', 'sn') and not any(schema in op.variants for op in BY_NAME.values())) or schema == '-':
        raise ScriptError(f'unknown operand schema {schema!r}')
    if not SIGNATURE.fullmatch(baseline) and baseline != 'new':
        raise ScriptError('invalid operand fingerprint')
    return schema, baseline, payload(args)


def select_operands(definitions):
    result = {}
    for name, versions in definitions.items():
        originals = {item[1] for _, item in versions}
        if len(originals) != 1:
            raise ScriptError(f'{name} has conflicting original operand fingerprints')
        candidates = {}
        for line, (schema, baseline, values) in versions:
            current = fingerprint(schema, values)
            if current != baseline:
                candidates[current] = (line, schema, values)
        if len(candidates) > 1:
            lines = ', '.join(str(item[0]) for item in candidates.values())
            raise ScriptError(f'conflicting edits for shared parameter {name} on lines {lines}')
        if candidates:
            result[name] = next(iter(candidates.values()))
        else:
            line, (schema, _, values) = versions[0]
            result[name] = line, schema, values
    return result


def text_number(token):
    fields = token.split(':', 1)
    if fields[0] not in NUMBER_TAGS:
        raise ScriptError(f'invalid TEXT read-id tag {fields[0]!r}')
    if fields[0] in ('NUM', 'NUM_ALT'):
        if len(fields) != 2:
            raise ScriptError('numeric TEXT read-id needs a value')
        try:
            return [fields[0], int(fields[1])]
        except ValueError as exc:
            raise ScriptError('invalid numeric TEXT read-id') from exc
    if len(fields) != 1:
        raise ScriptError('non-numeric TEXT read-id cannot carry a value')
    return [fields[0]]


def parse_text_layout(asm):
    """Parse the non-editable split/style map emitted beside merged TEXT."""
    blocks = {}
    current = None
    labels = set()
    for line_number, line in asm.sections.get('text_layout', []):
        try:
            fields = line.split()
            if fields[0] == 'TEXT_BLOCK' and len(fields) == 4:
                name = fields[1]
                if not COMMAND_LABEL.fullmatch(name) or name in blocks:
                    raise ScriptError(f'invalid or duplicate TEXT_BLOCK label {name!r}')
                style = payload(fields[2])
                if type(style) is not str or (style and style not in TEXT_STYLES):
                    raise ScriptError(f'invalid TEXT style {style!r}')
                if not SIGNATURE.fullmatch(fields[3]):
                    raise ScriptError('invalid TEXT_BLOCK source fingerprint')
                current = {'name': name, 'style': style, 'baseline': fields[3],
                           'parts': [], 'line': line_number}
                blocks[name] = current
            elif fields[0] == 'PART' and len(fields) == 5 and current is not None:
                if current['parts']:
                    raise ScriptError('each TEXT_BLOCK must have one initial PART followed by CONT records')
                pointer = param_label(fields[1])
                if not fields[3].isdecimal() or not SIGNATURE.fullmatch(fields[4]):
                    raise ScriptError('invalid PART character count or baseline fingerprint')
                current['parts'].append({'labels': (), 'pointer': pointer, 'number': text_number(fields[2]),
                                         'length': int(fields[3]), 'baseline': fields[4],
                                         'line': line_number})
            elif fields[0] == 'CONT' and len(fields) == 8 and current is not None:
                hidden = fields[1:4]
                if (any(not COMMAND_LABEL.fullmatch(value) for value in hidden)
                        or len(set(hidden)) != 3 or any(value in labels for value in hidden)):
                    raise ScriptError('CONT expects three unique command location labels')
                pointer = param_label(fields[4])
                if not fields[6].isdecimal() or not SIGNATURE.fullmatch(fields[7]):
                    raise ScriptError('invalid CONT character count or baseline fingerprint')
                current['parts'].append({'labels': tuple(hidden), 'pointer': pointer,
                                         'number': text_number(fields[5]), 'length': int(fields[6]),
                                         'baseline': fields[7], 'line': line_number})
            else:
                raise ScriptError('expected TEXT_BLOCK, PART, or CONT')
            if fields[0] in ('PART', 'CONT'):
                item = current['parts'][-1]
                names = item['labels']
                if item['pointer'] == 'param_end' or any(pointer in labels for pointer in names):
                    raise ScriptError('duplicate or invalid hidden TEXT command label')
                labels.update(names)
        except ScriptError as exc:
            asm.fail(line_number, exc)
    for name, block in blocks.items():
        if not block['parts'] or block['parts'][0]['labels']:
            asm.fail(block['line'], ScriptError(f'{name} needs exactly one PART before any CONT'))
    return blocks


def read_script_reference(path, names):
    if path.is_dir():
        return {name: (path / name).read_bytes() for name in names}
    from pak_tool import PakError, decode_entry, make_key, read_directory, read_exact, xor_bytes

    key = make_key('ANOS4SCR.PAK')
    try:
        with path.open('rb') as stream:
            entries = {entry.name: entry for entry in read_directory(stream, key)}
            blobs = {}
            for name in names:
                entry = entries.get(name.encode('ascii'))
                if entry is None:
                    raise ScriptError(f'{path}: missing reference member {name}')
                stream.seek(entry.offset)
                _, blobs[name] = decode_entry(xor_bytes(read_exact(stream, entry.size), key))
            return blobs
    except PakError as exc:
        raise ScriptError(f'{path}: invalid script reference PAK: {exc}') from exc


def restore_legacy_bgm_keys(asm, selected, definitions, commands, reference):
    legacy = sorted({pointer for op, pointer, _ in commands if op.name == 'PLAY_BGM'
                     and pointer in selected and selected[pointer][1] in ('s', 'sn')})
    originals = None
    restored = 0
    for pointer in legacy:
        line, schema, values = selected[pointer]
        baseline = definitions[pointer][0][1][1]
        if baseline != 'new' and fingerprint(schema, values) != baseline:
            if originals is None:
                blobs = read_script_reference(reference, VM_FILES)
                for name, data in blobs.items():
                    if (len(data), hashlib.sha256(data).hexdigest()) != asm.sources.get(name):
                        raise ScriptError(f'{reference}: {name} does not match the original .source. '
                                          'Pass the matching original with --original-script-reference.')
                instructions, blocks, _, _ = parse_vm(blobs, ASSET_CODEC)
                originals = {f'p_{offset:06X}': blocks[offset] for _, op, offset in instructions
                             if op.name == 'PLAY_BGM'}
            actual_schema, original = originals.get(pointer, (None, None))
            if actual_schema != 'a' + schema[1:] or fingerprint(schema, original) != baseline:
                asm.fail(line, ScriptError(f'{pointer}: original BGM operand fingerprint differs'))
            restored += values[0] != original[0]
            values = [original[0], *values[1:]]
        selected[pointer] = (line, 'a' + schema[1:], values)
    if restored:
        print(f'{asm.source.name}: restored {restored} legacy BGM resource keys ({ASSET_CODEC})')


def assemble_vm(asm, encoding, substitutions, text_warnings, script_reference):
    required = {'commands', 'conditions', 'scenes'}
    allowed = required | {'parameters', 'text_layout'}
    if not required <= asm.sections.keys() or asm.sections.keys() - allowed:
        raise ScriptError('VM bundle requires .commands, .conditions and .scenes sections')

    layouts = parse_text_layout(asm)
    used_layouts = set()
    command_offsets, condition_ids = {}, {}
    commands, conditions = [], []
    definitions = defaultdict(list)
    source_text = asm.source.read_text(encoding='utf-8-sig')
    used_param_numbers = [int(value, 16) for value in re.findall(r'\bp_([0-9A-F]{6})\b', source_text)]
    next_generated_param = max(used_param_numbers, default=-1) + 1
    used_read_ids = [part['number'][1] for block in layouts.values() for part in block['parts']
                     if isinstance(part.get('number'), list) and len(part['number']) == 2
                     and part['number'][0] in ('NUM', 'NUM_ALT')]
    next_generated_read_id = max(used_read_ids, default=-1) + 1
    for name, line_number, line in asm.labeled('commands'):
        try:
            fields = line.split(None, 1)
            if len(fields) < 2 or fields[0] not in BY_NAME:
                raise ScriptError(f'unknown instruction {fields[0]!r}')
            if name in command_offsets:
                raise ScriptError(f'duplicate command label {name!r}')
            op = BY_NAME[fields[0]]

            if op.name == 'TEXT' and fields[1].startswith('"'):
                if name not in layouts:
                    raise ScriptError('merged TEXT has no .text_layout reconstruction record')
                block = layouts[name]
                text = payload(fields[1])
                if type(text) is not str:
                    raise ScriptError('merged TEXT expects quoted text')
                used_layouts.add(name)
                unchanged = fingerprint('t', [block['style'], text]) == block['baseline']
                if unchanged and '\n' not in text and len(block['parts']) > 1:
                    # Backward compatibility for older ASM files whose merged TEXT had no page separators.
                    segments = split_text_units(text, [part['length'] for part in block['parts']])
                else:
                    segments = text.split('\n')
                if not unchanged:
                    while len(segments) > 1 and not segments[-1]:
                        segments.pop()
                if not unchanged:
                    for page_index, body in enumerate(segments, 1):
                        width = display_width_units(body)
                        if width > 46:
                            text_warnings.append(('overwidth', name, page_index, width / 2))
                active_parts = list(block['parts'][:len(segments)])
                while len(active_parts) < len(segments):
                    if next_generated_param > 0xFFFFFF:
                        raise ScriptError('no free 24-bit PARAM label remains for additional TEXT pages')
                    generated = {
                        'labels': (), 'pointer': f'p_{next_generated_param:06X}',
                        'number': ['NUM', next_generated_read_id], 'line': line_number,
                        'generated': True,
                    }
                    next_generated_param += 1
                    next_generated_read_id += 1
                    active_parts.append(generated)
                all_labels = [name] + [label_name for part in active_parts for label_name in part['labels']]
                if len(set(all_labels)) != len(all_labels) or set(all_labels) & command_offsets.keys():
                    raise ScriptError(f'{name} has duplicate command labels')
                for part_index, (part, body) in enumerate(zip(active_parts, segments)):
                    if part_index == 0:
                        text_label = name
                    elif part['labels']:
                        wait_label, history_label, text_label = part['labels']
                        for hidden_label in part['labels']:
                            if hidden_label in command_offsets:
                                raise ScriptError(f'duplicate command label {hidden_label!r}')
                        command_offsets[wait_label] = len(commands) * 4
                        commands.append((BY_NAME['TEXT_WAIT'], part['pointer'], line_number))
                        command_offsets[history_label] = len(commands) * 4
                        commands.append((BY_NAME['HISTORY_TEXT_MARK'], part['pointer'], line_number))
                    else:
                        # Additional display pages get the same wait/history
                        # boundary as source continuation pages, with fresh IDs.
                        commands.append((BY_NAME['TEXT_WAIT'], part['pointer'], line_number))
                        commands.append((BY_NAME['HISTORY_TEXT_MARK'], part['pointer'], line_number))
                        text_label = None
                    if text_label is not None:
                        if text_label in command_offsets:
                            raise ScriptError(f'duplicate command label {text_label!r}')
                        command_offsets[text_label] = len(commands) * 4
                    value = part['number'], block['style'] + body
                    baseline = (fingerprint('ns', list(value)) if part.get('generated')
                                else part['baseline'])
                    current = ('ns', baseline, list(value))
                    definitions[part['pointer']].append((line_number, current))
                    commands.append((BY_NAME['TEXT'], part['pointer'], line_number))
                continue

            command_offsets[name] = len(commands) * 4
            operands = fields[1].split(None, 1)
            pointer = param_label(operands[0])
            if len(operands) == 2 and not operands[1].startswith(';'):
                if pointer == 'param_end':
                    raise ScriptError('cannot define operands at PARAM EOF')
                definitions[pointer].append((line_number, operand(operands[1])))
            commands.append((op, pointer, line_number))
        except ScriptError as exc:
            asm.fail(line_number, exc)
    if set(layouts) != used_layouts:
        unused = min(set(layouts) - used_layouts)
        asm.fail(layouts[unused]['line'], ScriptError(f'unreferenced TEXT_BLOCK {unused}'))
    for name, line_number, line in asm.labeled('conditions'):
        try:
            keyword, when, otherwise, end, pointer, expression = parts(line, 5)
            if keyword != 'BRANCH' or name in condition_ids:
                raise ScriptError(f'invalid or duplicate condition definition {name!r}')
            pointer = param_label(pointer)
            item = operand(expression)
            if pointer == 'param_end' or item[0] != 'e':
                raise ScriptError('BRANCH must reference a condition expression')
            definitions[pointer].append((line_number, item))
            condition_ids[name] = len(conditions)
            conditions.append((when, otherwise, end, pointer, line_number))
        except ScriptError as exc:
            asm.fail(line_number, exc)
    for line_number, line in asm.sections.get('parameters', []):
        try:
            keyword, pointer, arg = parts(line, 2)
            if keyword != 'PARAM' or param_label(pointer) == 'param_end':
                raise ScriptError('expected a PARAM definition')
            definitions[pointer].append((line_number, operand(arg)))
        except ScriptError as exc:
            asm.fail(line_number, exc)

    selected = select_operands(definitions)
    restore_legacy_bgm_keys(asm, selected, definitions, commands, script_reference)
    used = {item[1] for item in commands} | {item[3] for item in conditions}
    if selected.keys() - used:
        raise ScriptError(f'unreferenced parameter {min(selected.keys() - used)}')
    if used - selected.keys() - {'param_end'}:
        raise ScriptError(f'undefined parameter {min(used - selected.keys() - {"param_end"})}')
    param_bytes, param_offsets = bytearray(), {}
    for name in sorted(selected, key=lambda key: int(PARAM_LABEL.fullmatch(key)[1], 16)):
        line_number, schema, values = selected[name]
        try:
            data = write_fields(schema, values, encoding, substitutions, condition_ids, internal_strings=(schema == 'nss'))
        except ScriptError as exc:
            asm.fail(line_number, exc)
        param_offsets[name] = len(param_bytes)
        param_bytes.extend(data)
    param_offsets['param_end'] = len(param_bytes)
    if len(param_bytes) > 0xFFFFFF:
        raise ScriptError('relocated parameter section exceeds the 24-bit address space')

    command_bytes = bytearray()
    for op, pointer, line_number in commands:
        try:
            command_bytes.extend(pack_number((resolve(param_offsets, pointer) << 8) | op.code))
        except ScriptError as exc:
            asm.fail(line_number, exc)
    condition_bytes = bytearray(pack_number(len(conditions)))
    for when, otherwise, end, pointer, line_number in conditions:
        try:
            for label_name in (when, otherwise, end):
                condition_bytes.extend(pack_number(resolve(command_offsets, label_name)))
            condition_bytes.extend(pack_number(resolve(param_offsets, pointer)))
        except ScriptError as exc:
            asm.fail(line_number, exc)
    records = asm.sections['scenes']
    scene_bytes = bytearray(pack_number(len(records)))
    for line_number, line in records:
        try:
            keyword, entry, stop, state, keys = parts(line, 4)
            if keyword != 'SCENE' or not state.isdecimal():
                raise ScriptError('expected SCENE with a numeric state word')
            scene_bytes.extend(write_fields('kk', payload(keys), encoding, substitutions, {}))
            for address in (resolve(command_offsets, entry), resolve(command_offsets, stop), int(state)):
                scene_bytes.extend(pack_number(address))
        except ScriptError as exc:
            asm.fail(line_number, exc)
    output = dict(zip(VM_FILES, map(bytes, (command_bytes, param_bytes, condition_bytes, scene_bytes))))
    # Check the relocated VM against the same rules the source binary must obey.
    _, parsed_blocks, _, _ = parse_vm(output, encoding)
    for name, (line_number, schema, _) in selected.items():
        if parsed_blocks[param_offsets[name]][0] != schema:
            asm.fail(line_number, ScriptError(f'operand schema {schema!r} disagrees with its instruction references'))
    return output


def tutorial_key_reference(path, data=None):
    """Read the original CP932 lookup key (TOPIC field 0) from each topic."""
    from opcodelist import Reader

    if data is None:
        path = path / 'TUTORIAL.BIN' if path.is_dir() else path
        data = path.read_bytes()
    reader = Reader(data, str(path))

    def raw_cstr():
        end = reader.data.find(b'\0', reader.pos)
        if end < 0:
            reader.fail('unterminated C string in TUTORIAL key reference')
        value = reader.take(end - reader.pos + 1)[:-1]
        if not value:
            reader.fail('empty TUTORIAL lookup key in reference')
        return value

    groups = []
    for _ in range(reader.number()):
        raw_cstr()  # group display name is not a lookup key
        topics = []
        for _ in range(reader.number()):
            topics.append(raw_cstr())
            for _ in range(4):
                reader.cstr('cp932')
        groups.append(topics)
    reader.finish()
    return groups


def assemble_aux(asm, encoding, substitutions, tutorial_keys=None):
    section = AUX_SECTIONS[asm.primary]
    if set(asm.sections) != {section}:
        raise ScriptError(f'{asm.primary} expects section .{section}')
    if section == 'tutorial' and encoding == 'gbk' and tutorial_keys is None:
        raise ScriptError('GBK TUTORIAL.BIN assembly needs --tutorial-key-reference pointing to the original CP932 TUTORIAL.BIN (or its unpacked directory); topic lookup IDs must not be recoded')
    records = asm.sections[section]
    out, groups, topics = bytearray(), [], None
    if section == 'flags':
        out.extend(pack_number(len(records)))
    if section == 'date' and len(records) != 1:
        raise ScriptError('.date needs one COMPILED record')
    for number, line in records:
        try:
            keyword, body = parts(line, 1)
            args = payload(body)
            if section == 'flags' and keyword == 'FLAG':
                out.extend(encode_string(args, ASSET_CODEC, substitutions))
            elif section == 'tutorial' and keyword == 'GROUP':
                topics = []
                groups.append((encode_string(args, encoding, substitutions), topics))
            elif section == 'tutorial' and keyword == 'TOPIC' and topics is not None:
                if tutorial_keys is None:
                    topic_data = write_fields('sssss', args, encoding, substitutions, {})
                else:
                    group_index = len(groups) - 1
                    topic_index = len(topics)
                    try:
                        lookup_key = tutorial_keys[group_index][topic_index]
                    except IndexError as exc:
                        raise ScriptError(f'TUTORIAL key reference has no key for group {group_index + 1}, topic {topic_index + 1}') from exc
                    topic_data = lookup_key + b'\0' + write_fields('ssss', args[1:], encoding, substitutions, {})
                topics.append(topic_data)
            elif section == 'date' and keyword == 'COMPILED':
                out.extend(write_fields('uuuuuu', args, encoding, substitutions, {}))
            elif section == 'config' and keyword == 'LINE':
                out.extend(encode_string(args, ASSET_CODEC, substitutions, terminated=False))
            else:
                raise ScriptError(f'unexpected {keyword!r} in .{section}')
        except ScriptError as exc:
            asm.fail(number, exc)
    if section == 'tutorial':
        if tutorial_keys is not None:
            actual_counts = [len(topics) for _, topics in groups]
            reference_counts = [len(topics) for topics in tutorial_keys]
            if actual_counts != reference_counts:
                raise ScriptError(f'TUTORIAL key reference structure differs: assembly {actual_counts}, reference {reference_counts}')
        out.extend(pack_number(len(groups)))
        for title, topics in groups:
            out.extend(title + pack_number(len(topics)))
            for topic in topics:
                out.extend(topic)
    return {asm.primary: bytes(out)}


def assemble(source, output, selected_encoding, tutorial_key_reference_path=None, script_reference=None):
    default_reference = script_reference is None
    if default_reference:
        script_reference = Path(__file__).resolve().with_name('anos4scr.pak')
    is_dir = source.is_dir()
    if is_dir:
        files = sorted(path for path in source.iterdir() if path.is_file() and path.name.lower().endswith('.asm.txt'))
        if not files:
            raise ScriptError(f'no .asm.txt scripts in {source}')
        base = output or source.with_name(source.name + '_rebuild')
    else:
        files = [source]
        base = output if output is not None and output.is_dir() else source.parent
    single_file = not is_dir and output is not None and not output.is_dir()
    substitutions = Counter()
    outputs = {}
    tutorial_keys = (tutorial_key_reference(tutorial_key_reference_path)
                     if tutorial_key_reference_path is not None else None)
    text_warnings = []
    for file in files:
        asm = Assembly(file).parse()
        encoding = selected_encoding or asm.encoding
        if asm.primary == 'TUTORIAL.BIN' and encoding == 'gbk' and tutorial_keys is None:
            data = read_script_reference(script_reference, ('TUTORIAL.BIN',))['TUTORIAL.BIN']
            if (default_reference and hashlib.sha256(data).hexdigest()
                    != ORIGINAL_TUTORIAL_SHA256):
                raise ScriptError(f'{script_reference}: TUTORIAL.BIN is not the original CP932 member. '
                                  'Pass the original with --original-script-reference or --tutorial-key-reference.')
            tutorial_keys = tutorial_key_reference(script_reference, data)
        blobs = (assemble_vm(asm, encoding, substitutions, text_warnings, script_reference)
                 if asm.primary in VM_FILES else assemble_aux(
                     asm, encoding, substitutions,
                     tutorial_keys if asm.primary == 'TUTORIAL.BIN' else None))
        if asm.sources.keys() != blobs.keys():
            raise ScriptError(f'{file} has missing or unexpected .source declarations')
        match = sum(asm.sources[name] == (len(data), hashlib.sha256(data).hexdigest())
                    for name, data in blobs.items())
        print(f'{file.name}: {match}/{len(blobs)} source SHA-256 matches ({encoding})')
        for name, data in blobs.items():
            if single_file:
                dependency = name + '.rebuild' if output.parent.resolve() == source.parent.resolve() else name
                target = output if name == asm.primary else output.parent / dependency
            elif is_dir or output is not None:
                target = base / name
            else:
                target = base / (name + '.rebuild')
            target = target.resolve()
            if target == file.resolve() or target in outputs:
                raise ScriptError(f'output collides with an input or another output {target}')
            outputs[target] = data
    # Validate every output before creating any binary and stage on the same volume.
    for target, data in outputs.items():
        if target.exists() and (not target.is_file() or target.read_bytes() != data):
            raise ScriptError(f'choose a new output path, {target} already exists')
    if text_warnings:
        overwidth = [item for item in text_warnings if item[0] == 'overwidth']
        if overwidth:
            print(f'WARNING: {len(overwidth)} TEXT page(s) exceed 23 fullwidth-character units:', file=sys.stderr)
            for _, label, page, width in overwidth:
                print(f'  {label}, page {page}: about {width:g} fullwidth characters', file=sys.stderr)
    from opcodelist import GBK_EQUIVALENTS
    for char, count in substitutions.items():
        print(f'GBK glyph substitution {char} -> {GBK_EQUIVALENTS[char]} ({count} occurrences)', file=sys.stderr)
    for target, data in outputs.items():
        if target.exists():
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=target.parent) as tmp:
            staged = Path(tmp) / target.name
            staged.write_bytes(data)
            if target.exists():
                raise ScriptError(f'{target} appeared during assembly')
            os.rename(staged, target)
        print(f'Wrote {target}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('input', type=Path, nargs='+', help='UTF-8 .asm.txt file(s) or directory')
    parser.add_argument('-o', '--output', type=Path)
    parser.add_argument('--encoding', help='display-text codec; internal/resource keys remain CP932 (default: .encoding)')
    parser.add_argument('--tutorial-key-reference', type=Path,
                        help='original CP932 TUTORIAL.BIN or unpacked directory; restores non-display topic lookup IDs while leaving GBK display text intact')
    parser.add_argument('--original-script-reference', type=Path,
                        help='original CP932 ANOS4SCR.PAK or unpacked directory for legacy resource keys (default: anos4scr.pak next to assembler.py)')
    args = parser.parse_args()
    if args.output is not None and len(args.input) != 1:
        parser.error('-o requires one input file or directory')
    try:
        encoding = codec_name(args.encoding) if args.encoding else None
        for source in args.input:
            assemble(source, args.output, encoding, args.tutorial_key_reference, args.original_script_reference)
    except (ScriptError, LookupError, UnicodeError, OSError) as exc:
        print(f'Error: {exc}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())

