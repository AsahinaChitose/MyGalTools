"""FromM MSP instruction schema, binary records and assembly text primitives."""

import codecs
import re
import struct
import unicodedata
from dataclasses import dataclass
from pathlib import Path

HEADER = struct.Struct('<32s32sII')
RECORD = struct.Struct('<11i')
FORMAT = 'fromm-msp-1'
DEFAULT_CODEC = 'cp932'
SCENE_FILE = re.compile(r'msp#[0-9]+', re.ASCII)
LABEL = re.compile(r'[A-Za-z_][A-Za-z_0-9]*', re.ASCII)
ARITHMETIC = ('ADD', 'SUB', 'MUL', 'DIV')
COMPARISON = ('EQ', 'NE', 'GT', 'LT', 'GE', 'LE')


class MSPError(ValueError):
    pass


@dataclass(frozen=True)
class Opcode:
    number: int
    mnemonic: str
    fields: tuple
    payload: str = ''
    variant: str = ''

    @property
    def bytecode(self):
        return self.number.to_bytes(4, 'little')

    @property
    def length(self):
        return '44 + w1' if self.payload else 44


# Unnamed words are retained as wN. Every named scalar has a 32-bit width.
_DEFINITIONS = (
    ('LOAD_CHARACTER', 'resource layer_arg effect_arg'),
    ('CLEAR_CHARACTER_LAYER', 'layer transition'),
    ('LOAD_BACKGROUND', 'resource layer effect_arg'),
    ('CLEAR_BACKGROUND_LAYER', 'layer transition'),
    ('LOAD_EVENT_IMAGE', 'resource transition'),
    ('CLEAR_EVENT_IMAGE', 'transition'),
    ('SET_TRANSITION', 'effect step'),
    ('RUN_TRANSITION', 'effect step'),
    ('TEXT', '- - - read_flag voice speaker', 'dialogue'),
    ('MARK', '-', 'symbol'),
    ('GOTO', '-', 'symbol'),
    ('CALL_SCENE', '-', 'symbol'),
    ('RETURN_SCENE', ''),
    ('CHANGE_SCENE', '-', 'symbol'),
    ('WAIT_INPUT', ''),
    ('WAIT_MS', 'milliseconds'),
    ('HOLD_OPCODE_10', ''),
    ('CALC_REG', 'dest left right -', '', 'arithmetic'),
    ('CALC_IMM', 'dest left value -', '', 'arithmetic'),
    ('MOVE_VAR', 'dest source'),
    ('SET_VAR', 'dest value'),
    ('PLAY_SOUND', '- resource parameter'),
    ('STOP_SOUND', ''),
    ('HOLD_OPCODE_17', ''),
    ('PLAY_BGM', 'track mode', '', 'bgm'),
    ('STOP_BGM_IF_ENABLED', ''),
    ('STOP_BGM', ''),
    ('IF_REG', 'left right -', '', 'comparison'),
    ('IF_IMM', 'left value -', '', 'comparison'),
    ('END_IF', 'depth'),
    ('ELSE', 'depth'),
    ('SHOW_CHOICES', 'count'),
    ('SHOW_TITLED_CHOICES', '- count', 'title'),
    ('CHOICE_CASE', 'choice'),
    ('CHOICE_TEXT', '- choice', 'text'),
    ('SKIP_CHOICE_CASES', ''),
    ('END_CHOICES', ''),
    ('HOLD_OPCODE_25', ''),
    ('RESET_SKIP', ''),
    ('SHOW_TITLE', ''),
    ('HOLD_OPCODE_28', ''),
    ('START_SCREEN_PULSE', ''),
    ('FADE_TO_TITLE', ''),
    ('BEGIN_TEXT_MODE', ''),
    ('END_TEXT_MODE', ''),
    ('WRITE_FLAG', 'flag value source', '', 'flag'),
    ('READ_FLAG', 'flag dest'),
    ('CLEAR_CHARACTER_LAYERS', 'transition'),
    ('START_PENDING_MENU', ''),
    ('HOLD_OPCODE_31', ''),
    ('SHOW_ENDING', ''),
)
OPCODES = {
    number: Opcode(number, spec[0], tuple(spec[1].split()), *spec[2:])
    for number, spec in enumerate(_DEFINITIONS)
}
BY_NAME = {spec.mnemonic: spec for spec in OPCODES.values()}


@dataclass
class Instruction:
    words: list
    data: bytes
    offset: int = 0

    @property
    def spec(self):
        return OPCODES[self.words[0]]


def valid_codec(name):
    try:
        codec = codecs.lookup(name).name
        if 'A\\n'.encode(codec) != b'A\\n':
            raise ValueError
    except (LookupError, UnicodeError, ValueError):
        raise MSPError(f'expected an ASCII-compatible text encoding, got {name!r}') from None
    return codec


def variant_name(inst):
    spec = inst.spec
    words = inst.words
    if spec.variant in ('arithmetic', 'comparison'):
        variants = ARITHMETIC if spec.variant == 'arithmetic' else COMPARISON
        value = words[4 if spec.variant == 'arithmetic' else 3]
        if not 0 <= value < len(variants):
            raise MSPError(f'{spec.mnemonic}: invalid {spec.variant} sub-opcode {value}')
        return variants[value]
    if spec.variant == 'flag':
        return 'VAR' if words[2] == -1 else 'IMM'
    if spec.variant == 'bgm':
        return 'IF_ENABLED' if words[2] == 0 else 'SKIP'
    return ''


def read_scene(data):
    if len(data) < HEADER.size:
        raise MSPError('incomplete MSP header')
    scene, voice, length, count = HEADER.unpack_from(data)
    if length != len(data) - HEADER.size or count > length // RECORD.size:
        raise MSPError('invalid MSP length or record count')
    pos = HEADER.size
    records = []
    for index in range(count):
        if len(data) - pos < RECORD.size:
            raise MSPError(f'record {index} at 0x{pos:X}: truncated header')
        words = list(RECORD.unpack_from(data, pos))
        spec = OPCODES.get(words[0])
        if spec is None:
            actual = data[pos:pos + 4].hex(' ')
            before = records[-1].spec.mnemonic if records else 'scene header'
            raise MSPError(f'record {index} at 0x{pos:X}: unknown opcode bytes {actual}, after {before}')
        size = words[1] if spec.payload else 0
        end = pos + RECORD.size + size
        if size < 0 or end > len(data):
            raise MSPError(f'record {index} at 0x{pos:X}: invalid payload length {size}')
        if spec.payload == 'dialogue' and (min(words[2:4]) < 0 or sum(words[2:4]) != size):
            raise MSPError(f'record {index} at 0x{pos:X}: inconsistent name and text lengths')
        inst = Instruction(words, data[pos + RECORD.size:end], pos)
        try:
            variant_name(inst)
        except MSPError as exc:
            raise MSPError(f'record {index} at 0x{pos:X}: {exc}') from exc
        records.append(inst)
        pos = end
    if pos != len(data):
        raise MSPError(f'{len(data) - pos} extra bytes at 0x{pos:X}')
    return scene, voice, records


def write_scene(scene, voice, records):
    body = b''.join(RECORD.pack(*inst.words) + inst.data for inst in records)
    return HEADER.pack(scene, voice, len(body), len(records)) + body


def quote(data, encoding, *, display=False):
    """Print reversible text, preserving malformed bytes, aliases and controls."""
    result = ['"']
    pos = 0
    while pos < len(data):
        pair = data[pos:pos + 2]
        if display and pair in (b'\\n', b'%s', b'%f'):
            result.append(pair.decode('ascii'))
            pos += 2
            continue
        for width in range(1, min(4, len(data) - pos) + 1):
            fragment = data[pos:pos + width]
            try:
                char = fragment.decode(encoding)
            except UnicodeError:
                continue
            if len(char) == 1:
                break
        else:
            width, char = 1, ''
            fragment = data[pos:pos + 1]
        if (char and (char.isprintable() or char == '\u3000') and unicodedata.category(char) != 'Co'
                and char not in '{}' and (width == 2 or not display)
                and char.encode(encoding) == fragment):
            result.append('\\' + char if char in '\\"' else char)
        else:
            result.append('{{' + ':'.join(f'{byte:02X}' for byte in fragment) + '}}')
        pos += width
    return ''.join(result) + '"'


def unquote(token, encoding, *, display=False):
    if len(token) < 2 or token[0] != '"' or token[-1] != '"':
        raise MSPError('expected a double-quoted string')
    text = token[1:-1]
    result = bytearray()
    pos = 0
    while pos < len(text):
        char = text[pos]
        if text.startswith('{{', pos):
            end = text.find('}}', pos + 2)
            raw = text[pos + 2:end]
            if end < 0 or re.fullmatch(r'[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2})*', raw) is None:
                raise MSPError(f'invalid byte placeholder near character {pos + 1}')
            result.extend(bytes.fromhex(raw.replace(':', ' ')))
            pos = end + 2
            continue
        if char == '\\':
            escape = text[pos + 1:pos + 2]
            if display and escape == 'n':
                result.extend(b'\\n')
                pos += 2
                continue
            if escape not in ('\\', '"'):
                raise MSPError(f'invalid string escape near character {pos + 1}')
            char = escape
            pos += 1
        elif display and text[pos:pos + 2] in ('%f', '%s'):
            result.extend(text[pos:pos + 2].encode('ascii'))
            pos += 2
            continue
        elif char in '{}"' or (not char.isprintable() and char != '\u3000') or unicodedata.category(char) == 'Co':
            raise MSPError(f'use a byte placeholder for character {pos + 1}')
        if display and encoding == 'gbk' and char == '\u30fb':
            char = '\u00b7'
        try:
            encoded = char.encode(encoding)
        except UnicodeEncodeError as exc:
            raise MSPError(f'{encoding} cannot encode {char!r} (U+{ord(char):04X})') from exc
        if display and len(encoded) != 2:
            raise MSPError(f'{char!r} does not occupy a two-byte display cell in {encoding}')
        result.extend(encoded)
        pos += 1
    return bytes(result)


def label_for(index):
    return f'loc_{index:08X}'


def scene_key(raw):
    return raw.split(b'\0', 1)[0]


def control_edges(records, source):
    """Return per-instruction targets in engine search order."""
    edges = {}
    stack = []
    current_menu = None
    for index, inst in enumerate(records):
        op, a, b = inst.words[:3]
        if op in (27, 28):
            stack.append([index, None])
        elif op in (29, 30):
            if not stack or a != len(stack) - 1:
                raise MSPError(f'{label_for(index)}: invalid condition depth {a}')
            start, alternate = stack[-1]
            if op == 30:
                if alternate is not None:
                    raise MSPError(f'{label_for(index)}: duplicate ELSE')
                stack[-1][1] = index
            else:
                jump = alternate + 1 if alternate is not None else index
                edges[start] = label_for(jump),
                if alternate is not None:
                    edges[alternate] = label_for(index + 1),
                stack.pop()
        elif op == 10:
            target = next((j for j, item in enumerate(records)
                           if item.words[0] == 9 and item.data.startswith(inst.data)), None)
            if target is None and (source, index, inst.data) != ('msp#0257', 34, b'END'):
                raise MSPError(f'{label_for(index)}: unresolved local symbol {inst.data!r}')
            edges[index] = ('unresolved' if target is None else label_for(target)),
        elif op == 12:
            edges[index] = ('@caller::next',)
        elif op in (31, 32):
            count = a if op == 31 else b
            options = records[index + 1:index + 1 + count]
            if not 1 <= count <= 10 or len(options) != count or any(o.words[0] != 34 for o in options):
                raise MSPError(f'{label_for(index)}: invalid choice list')
            edges[index] = tuple(label_for(j) for j in range(index + 1, index + 1 + count))
            current_menu = index, count
        elif op == 34:
            if current_menu is None or not current_menu[0] < index <= sum(current_menu):
                raise MSPError(f'{label_for(index)}: orphan choice text')
            target = None
            for j in range(index + 1, len(records)):
                item = records[j]
                if item.words[0] == 36:
                    break
                if item.words[0] == 33 and item.words[1] == b:
                    target = j
                    break
            if target is None:
                raise MSPError(f'{label_for(index)}: no branch for choice {b}')
            edges[index] = label_for(target),
        elif op == 35:
            target = next((j for j in range(index + 1, len(records)) if records[j].words[0] == 36), None)
            if target is None and (source, index) not in {('msp#0266', 80), ('msp#0386', 83)}:
                raise MSPError(f'{label_for(index)}: missing END_CHOICES')
            edges[index] = ('unresolved' if target is None else label_for(target)),
    if stack:
        raise MSPError(f'{label_for(stack[-1][0])}: missing END_IF')
    return edges


def paths_for(inputs, output, *, assemble):
    """Resolve drag-and-drop, single-file and directory output conventions."""
    if output and len(inputs) > 1 and output.exists() and not output.is_dir():
        raise MSPError('multiple inputs require an output directory')
    jobs = []
    for source in inputs:
        if source.is_dir():
            files = sorted(
                (p for p in source.iterdir() if p.is_file() and (
                    p.name.lower().endswith('.asm.txt') or p.name.lower() == 'asm.txt'
                    if assemble else SCENE_FILE.fullmatch(p.name) or p.suffix.lower() in ('.msp', '.rebuild')
                )), key=lambda p: p.name,
            )
            if not files:
                raise MSPError(f'no scripts found in {source}')
            folder = output or source.with_name(source.name + ('_rebuild' if assemble else '_asm'))
            if folder.exists() and not folder.is_dir():
                raise MSPError(f'expected an output directory: {folder}')
            directory = True
        elif source.is_file():
            files = [source]
            folder = output or source.parent
            directory = not output or output.is_dir() or len(inputs) > 1
        else:
            raise MSPError(f'input does not exist: {source}')
        for path in files:
            name = path.name
            if assemble:
                # Keep the archive-compatible extensionless scene filename.
                name = name[:-8] if name.lower().endswith('.asm.txt') else path.stem
            else:
                name += '.asm.txt'
            destination = folder / name if directory else folder
            jobs.append((path, destination))
    seen = set()
    for source, destination in jobs:
        target = destination.resolve()
        if target == source.resolve() or target in seen or target.exists() or destination.is_symlink():
            raise MSPError(f'output already exists or collides: {destination}')
        seen.add(target)
    return jobs


def write_outputs(results):
    written = []
    try:
        for path, data in results:
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open('xb') as stream:
                written.append(path)
                stream.write(data)
    except BaseException:
        for path in written:
            path.unlink(missing_ok=True)
        raise


def scene_symbol(data):
    if not data or len(data) >= 32 or b'\0' in data:
        raise MSPError('scene or local symbol must contain 1–31 non-NUL bytes')
    return data


def external_target(inst, scene_catalog, *, complete=False):
    if inst.words[0] == 13 and inst.data == b'return' and inst.data not in scene_catalog:
        return '@runtime::return'
    if inst.data in scene_catalog:
        return '@' + scene_catalog[inst.data] + '::entry'
    return '@missing::entry' if complete else '@external::entry'


def build_catalog(headers):
    """Sort standard archive names numerically to preserve first-match semantics."""
    def order(item):
        name = item[0]
        if SCENE_FILE.fullmatch(name):
            return 0, int(name[4:]), name
        return 1, 0, name

    catalog = {}
    for name, scene in sorted(headers, key=order):
        if re.fullmatch(r'[A-Za-z0-9_.#-]+', name):
            catalog.setdefault(scene_key(scene), name)
    return catalog
