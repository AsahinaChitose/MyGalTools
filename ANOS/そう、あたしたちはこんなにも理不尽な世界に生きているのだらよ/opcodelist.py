"""ANOS4 script formats shared by the assembler and disassembler."""

import codecs
import hashlib
import json
import re
import struct
import unicodedata
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

VM_FILES = ('COMMAND.BIN', 'PARAM.BIN', 'CONDITION.BIN', 'SCENE.BIN')
AUX_FILES = ('FLAG.BIN', 'TUTORIAL.BIN', 'CMPLDATE.BIN', 'ANOS4.CFG')
FILES = VM_FILES + AUX_FILES
ASSET_CODEC = 'cp932'
GBK_EQUIVALENTS = {'・': '·', '♪': '※'}


class ScriptError(ValueError):
    pass


@dataclass(frozen=True)
class Opcode:
    code: int
    name: str
    variants: tuple[str, ...]
    handler: str
    description: str
    length: int = 4


# A dash denotes a positioning argument that the handler does not consume.
# Multiple entries describe alternative or compiler-supplied parameter layouts.
_OPCODE_ROWS = '''
00 NOP - 423710 Continue dispatch
01 END_GAME n 416220 End the current game flow
02 CLEAR_WINDOW - 416250 Reset the display window
03 SET_WINDOW_VISIBLE n 416270 Toggle window visibility
04 SET_WINDOW_PAIR nn 4162B0 Set two window parameters
05 SET_WINDOW_LABEL nss 4183F0 Set a numbered pair of window labels
06 UPDATE_WINDOW - 416300 Update window state
07 SCENE_STOP k,- 423710 Stop at scene boundary or end of script
08 IF c 421040 Evaluate condition and select branch
09 ELSE c 417320 Skip to the end of the condition
0A END_IF c 4228E0 Locate condition markers during reverse traversal
0B SCENE_ENTRY k 418510 Declare a scene key
0C GOTO_SCENE k 422ED0 Resolve a scene key and assign its entry PC
0E REWIND_STOP - 424670 Stop forward-wait traversal at a history boundary
0F SET_MAP_PIN nna 424670 Read map coordinates and image key during wait traversal
10 RESET_TEMP_FLAGS - 416F10 Clear transient flag bits and tracking list
11 RESET_WAIT_MODE - 423710 Clear both wait mode fields
12 SET_WAIT_MODE n 416320 Set wait mode from the argument
13 SET_VARIABLE ke 4210A0 Assign an evaluated expression to a named variable
14 ADD_VARIABLE kn 4186A0 Add a value to a named variable
15 SET_FLAG k 4187C0 Set the named flag
16 CLEAR_FLAG k 418880 Clear the named flag
17 ADD_VARIABLE_ALT kn 4186A0 Alternate additive variable update
18 SET_FLAG_ALT k 4187C0 Alternate set-flag command
19 CLEAR_FLAG_ALT k 418880 Alternate clear-flag command
1A OPEN_ANOS_FLAG k 418940 Update named flag and ANOS tracking state
1B CLOSE_ANOS_FLAG k 418A20 Update named flag and clear ANOS tracking state
1D RANDOMIZE_VARIABLE knn 418590 Assign random value in the specified range
1E HISTORY_MARK - 423710 Compiler history marker skipped by forward dispatch
1F HISTORY_TEXT_MARK - 424670 Mark a text boundary for reverse traversal
20 TEXT ns 418EA0 Display text and track its read ID
21 RUBY_BEGIN ns 4301C0 Mark start of the base text for a ruby span
22 RUBY_TEXT s 418FC0 Draw ruby text over the marked span
23 TEXT_WAIT - 416360 Advance text history and optionally wait
24 TEXT_WAIT_SKIP - 4164E0 Advance text history and skip the next command
25 SET_TEXT_WAIT_MODE_2 - 416520 Set display wait mode 2
26 SET_TEXT_WAIT_MODE_3 - 416540 Set display wait mode 3
28 WAIT_DURATION n 4163C0 Wait for the specified duration
29 CHOICE_BEGIN n 416560 Begin choice interface and set its group
2A CHOICE_ITEM nn 4165A0 Register a choice item
2B CHOICE_SHOW n 4165F0 Display the choices and wait
2C CHOICE_HANDLER nn 416610 Handle a choice item selection
2D RESET_TEXT_WINDOW - 4163F0 Reset text window and display controls
2E RESET_WINDOW_CHANNEL n 416430 Reset a selected window channel
2F RESET_HISTORY n,k 416480 Conditionally reset text history
30 RESET_NAMED_STATE k 423000 Clear state for a named scene object
31 CHECK_NAMED_RANGE knn 418AE0 Check a named state against a range
32 CHECK_NAMED_RANGE_ALT knn 418C30 Alternate named-state range check
33 COPY_NAMED_STATE kk 418D60 Use a pair of named-state keys
34 SHOW_BACKGROUND annnnn 419070 Set background and transition parameters
35 SET_DISPLAY_TRANSITION nnnnnn 419220 Apply display transition parameters
36 SHOW_LAYER aannnnnannnnnn 419400 Create or update an image layer
37 REMOVE_LAYER annn 419810 Remove or transition an image layer
38 COMMIT_DISPLAY - 40F620 Process pending display updates
39 WAIT_DISPLAY nnn 416660 Apply timing to pending display changes
3A APPLY_DISPLAY_EFFECT nnnnn 416710 Apply a display effect or transition
3B APPLY_WINDOW_EFFECT nn 4167F0 Apply a window transition
3C MOVE_LAYER annnnn 4199A0 Move a named layer
3D UPDATE_LAYER ann 419B10 Change a named layer property
3E SCALE_LAYER annnnnn 419C10 Apply layer transform parameters
3F TRANSITION_LAYER ann 419DB0 Transition a named layer or the display
40 SHOW_LAYER_ALT aannnnnannnnnn 419400 Alternate layer creation command
41 UPDATE_LAYER_PAIR ann 419EC0 Apply two values to a named layer
42 SET_LAYER_TRANSFORM annnnnn 419FC0 Set a named layer transform
43 CLEAR_NAMED_DISPLAY a 41A1A0 Clear a named display object
44 START_SNOW aannnna 41A240 Start the snow effect with named resources
45 STOP_SNOW an 41A460 Stop the named snow effect
46 SET_EFFECT_TRANSFORM annnnnn 41A540 Change named effect parameters
48 PLAY_BGM a,an 41A6C0 Play a named track on the BGM channel
49 HISTORY_MARK_ALT - 423710 Skip marker in forward dispatch
4A SET_SOUND_PAIR nn 41A7B0 Change two sound handling parameters
4B PLAY_SOUND annn 41A8C0 Start a sound and optionally wait
4C WAIT_SOUND a 41AA60 Wait for the named sound
4D AUDIO_MARK - 423710 Skip audio marker in forward dispatch
4E PLAY_SOUND_WAIT ann 41AB40 Start sound and optionally yield to a wait object
4F SET_WINDOW_SOUND ann 41ACB0 Pass named sound and two values to the window
50 REQUEST_WINDOW_SOUND a 41ADB0 Pass a named sound to the window
51 SET_HISTORY_LIMIT n 417430 Increase history boundary
52 RESET_COUNTER - 423710 Clear VM state counter and yield
53 UPDATE_VARIABLE_STATE k 41AE50 Update state for a named variable
54 SET_STRING_PAIR ss 41AF10 Store a pair of strings in VM state
55 UPDATE_VARIABLE_STATE_ALT k 41AF70 Update state for a named variable in alternate mode
56 SET_TEXT_DISPLAY_MODE n 416870 Set text display option
57 MOVE_DISPLAY_OBJECT annnnnn 41B030 Change named display coordinates and timing
58 READ_DISPLAY_PROPERTY ak 41B1D0 Store display property in a named variable
59 TRANSFORM_DISPLAY_OBJECT annnnnnn 41B310 Change named display transform
5A READ_LAYER_PROPERTY ak 41B4C0 Store a layer property in a variable
5B MODIFY_SOUND annn 41B600 Modify named sound parameters
5C READ_SOUND_PROPERTY ak 41B730 Store named sound query result in a variable
5D MODIFY_SOUND_EXTENDED annnn 41B880 Modify named sound with four parameters
5E SET_LAYER_IMAGE aannn 41B9D0 Swap named layer image or resource
5F BUTTON_MARK - 423710 Skip button marker in forward dispatch
60 DEFINE_BUTTON annannnn 41BB60 Set up named button and resource
61 DEFINE_BUTTON_ALT annannnn 41BDA0 Alternate named button setup
62 MODIFY_NAMED_SOUND annn 41BFE0 Set three parameters of named audio object
63 READ_AUDIO_PROPERTY ak 41C110 Store audio query result in a variable
64 SET_DISPLAY_CHANNEL annnnnn 41C260 Set six values for named display channel
65 READ_DISPLAY_CHANNEL ak 41C3F0 Store display channel value in a variable
66 SET_DISPLAY_CHANNEL_ALT annnnnn 41C530 Alternate six-value display update
67 READ_DISPLAY_CHANNEL_ALT ak 41C6C0 Store alternate display value in a variable
68 SET_OBJECT_TRANSFORM annnnnnnn 41C800 Set eight transform values for a named object
69 READ_OBJECT_TRANSFORM ak 41CA10 Store object transform query in a variable
6A SET_OBJECT_MOTION annnnnnnn 41CB50 Set eight motion values for a named object
6B READ_OBJECT_MOTION ak 41CD40 Store object motion query in a variable
6C SET_NAMED_AUDIO_A annnnn 41CE80 Set five parameters of a named audio object
6D READ_NAMED_AUDIO_A ak 41CFF0 Store named audio query A in a variable
6E SET_NAMED_AUDIO_B annnnn 41D140 Set five parameters of a named audio object in alternate mode
6F READ_NAMED_AUDIO_B ak 41D2B0 Store named audio query B in a variable
'''
OPCODES = {}
for _row in _OPCODE_ROWS.strip().splitlines():
    _byte, _name, _variants, _handler, _description = _row.split(maxsplit=4)
    _code = int(_byte, 16)
    OPCODES[_code] = Opcode(_code, _name, tuple(_variants.split(',')), _handler, _description)
BY_NAME = {item.name: item for item in OPCODES.values()}
BY_NAME['HISTORY_LABEL'] = BY_NAME['PLAY_BGM']  # Legacy ASM mnemonic for opcode 0x48.
CONDITION_OPS = {
    0x00: ('END', '', 1), 0x01: ('CONST', 'i', 0), 0x05: ('VAR', 'k', 0),
    0x06: ('FLAG', 'k', 0), 0x07: ('FLAG_MARK', 'k', 0), 0x08: ('CHOICE_EQ', 'ub', 0),
    0x09: ('ADD', '', 2), 0x0A: ('SUB', '', 2), 0x0B: ('MUL', '', 2),
    0x0C: ('DIV', '', 2), 0x0D: ('NOT', '', 1), 0x0E: ('OR', '', 2),
    0x0F: ('AND', '', 2), 0x10: ('EQ', '', 2), 0x11: ('NE', '', 2),
    0x12: ('GT', '', 2), 0x13: ('GE', '', 2), 0x14: ('LT', '', 2),
    0x15: ('LE', '', 2), 0x16: ('BIT_AND', '', 2), 0x17: ('BIT_OR', '', 2),
    0x18: ('BIT_XOR', '', 2),
}
EXPR_BY_NAME = {name: (code, schema, pops) for code, (name, schema, pops) in CONDITION_OPS.items()}
NUMBER_TAGS = ('ZERO', 'NUM', 'NUM_ALT', 'AUTO', 'DEFAULT')
PLACEHOLDER = re.compile(r'\{\{([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2})*)\}\}')
# Single-byte text-formatting codes consumed by ANOS4.EXE sub_4319D0.
TEXT_STYLES = frozenset('BGHIMRSUWY')
TEXT_CONTINUATION = ('TEXT_WAIT', 'HISTORY_TEXT_MARK', 'TEXT')


def text_units(text):
    """Count visible Unicode characters, treating each opaque-byte token atomically."""
    return len(PLACEHOLDER.sub(' ', text))


def display_char_width_units(char):
    if char in '\r\n' or unicodedata.category(char) in ('Mn', 'Me', 'Cf'):
        return 0
    # The ANOS fonts draw these punctuation marks in fullwidth cells.
    if char in '\u2026\u22ef\u2014' or unicodedata.east_asian_width(char) in ('W', 'F'):
        return 2
    return 1


def display_width_units(text):
    """Return display width in half-fullwidth units; opaque bytes count as one fullwidth glyph."""
    width = 0
    cursor = 0
    while cursor < len(text):
        token = PLACEHOLDER.match(text, cursor)
        if token:
            width += 2
            cursor = token.end()
            continue
        char = text[cursor]
        cursor += 1
        width += display_char_width_units(char)
    return width


def wrap_display_text(text, max_fullwidth=23):
    """Wrap on character/token boundaries without exceeding the requested display width."""
    limit = max_fullwidth * 2
    lines, current, width = [], [], 0
    cursor = 0
    while cursor < len(text):
        if text[cursor] in '\r\n':
            if text[cursor] == '\r' and cursor + 1 < len(text) and text[cursor + 1] == '\n':
                cursor += 1
            lines.append(''.join(current))
            current, width = [], 0
            cursor += 1
            continue
        token = PLACEHOLDER.match(text, cursor)
        if token:
            unit = token.group()
            unit_width = 2
            cursor = token.end()
        else:
            unit = text[cursor]
            unit_width = display_char_width_units(unit)
            cursor += 1
        if current and width + unit_width > limit:
            lines.append(''.join(current))
            current, width = [], 0
        current.append(unit)
        width += unit_width
    lines.append(''.join(current))
    return '\n'.join(lines)


def split_text_units(text, lengths):
    """Split editable text on character/token boundaries using source segment sizes."""
    units = []
    cursor = 0
    while cursor < len(text):
        token = PLACEHOLDER.match(text, cursor)
        if token:
            units.append(token.group())
            cursor = token.end()
        else:
            units.append(text[cursor])
            cursor += 1
    result = []
    cursor = 0
    for length in lengths[:-1]:
        result.append(''.join(units[cursor:cursor + length]))
        cursor += length
    result.append(''.join(units[cursor:]))
    return result


def codec_name(encoding):
    name = codecs.lookup(encoding).name
    if name not in ('cp932', 'shift_jis', 'gbk', 'gb18030', 'cp936'):
        raise ScriptError(f'unsupported ANOS4 multibyte encoding {encoding!r}')
    return name


def byte_token(raw):
    return '{{' + ':'.join(f'{value:02X}' for value in raw) + '}}'


def display_string(raw, encoding):
    text = raw.decode(encoding, 'surrogateescape')
    pieces = []
    offset = 0
    for char in text:
        if ord(char) < 128:
            original = raw[offset:offset + 1]
        else:
            # Preserve CP932 duplicate mappings and invalid bytes individually.
            for width in range(1, min(4, len(raw) - offset) + 1):
                original = raw[offset:offset + width]
                if original.decode(encoding, 'surrogateescape') == char:
                    break
            else:
                raise ScriptError(f'cannot identify character boundary at string offset {offset}')
        offset += len(original)
        if (unicodedata.category(char).startswith('C') or char in '\u2028\u2029'
                or char.encode(encoding) != original):
            pieces.append(byte_token(original))
        else:
            pieces.append(char)
    # Protect literal opening braces, including those adjacent to a placeholder.
    return ''.join('{{7B}}' if part == '{' else part for part in pieces)


def encode_string(text, encoding, substitutions, *, terminated=True):
    if type(text) is not str:
        raise ScriptError('expected a quoted string')
    out = bytearray()
    cursor = 0
    while cursor < len(text):
        mark = text.find('{{', cursor)
        fragment = text[cursor:] if mark == -1 else text[cursor:mark]
        if encoding == 'gbk':
            for source, replacement in GBK_EQUIVALENTS.items():
                count = fragment.count(source)
                if count:
                    substitutions[source] += count
                    fragment = fragment.replace(source, replacement)
        try:
            out.extend(fragment.encode(encoding))
        except UnicodeEncodeError as exc:
            char = fragment[exc.start]
            raise ScriptError(f'{encoding} cannot encode {char!r} (U+{ord(char):04X})') from exc
        if mark == -1:
            break
        token = PLACEHOLDER.match(text, mark)
        if token is None:
            raise ScriptError(f'invalid byte placeholder at character {mark + 1}')
        out.extend(bytes.fromhex(token[1].replace(':', ' ')))
        cursor = token.end()
    if terminated:
        if b'\0' in out:
            raise ScriptError('NUL inside an ANOS C string')
        out.append(0)
    return bytes(out)


class Reader:
    def __init__(self, data, context, offset=0):
        self.data = data
        self.context = context
        self.offset = offset
        self.pos = 0

    def fail(self, message):
        raise ScriptError(f'{self.context} at 0x{self.offset + self.pos:06X}: {message}')

    def take(self, size):
        end = self.pos + size
        if end > len(self.data):
            self.fail(f'truncated field of {size} byte(s)')
        data = self.data[self.pos:end]
        self.pos = end
        return data

    def number(self, kind='u'):
        return int.from_bytes(self.take(1 if kind == 'b' else 4), 'little', signed=kind == 'i')

    def cstr(self, encoding):
        end = self.data.find(b'\0', self.pos)
        if end == -1:
            self.fail('unterminated C string')
        text = display_string(self.data[self.pos:end], encoding)
        self.pos = end + 1
        return text

    def finish(self):
        if self.pos != len(self.data):
            self.fail(f'{len(self.data) - self.pos} trailing bytes')


def pack_number(value, kind='u'):
    if type(value) is not int:
        raise ScriptError(f'expected integer, got {value!r}')
    try:
        return value.to_bytes(1 if kind == 'b' else 4, 'little', signed=kind == 'i')
    except OverflowError as exc:
        raise ScriptError(f'integer out of range {value}') from exc


def cond_name(index):
    return f'cond_{index:04X}'


def read_fields(reader, schema, encoding, *, internal_strings=False):
    values = []
    for field in schema:
        if field in 'ask':
            # ANOS resource/scene keys are always stored in the engine's CP932
            # namespace. Only actual display-string fields follow --encoding.
            codec = ASSET_CODEC if field in 'ak' or (field == 's' and internal_strings) else encoding
            values.append(reader.cstr(codec))
        elif field in 'nc':
            tag = reader.number('b')
            if tag >= len(NUMBER_TAGS):
                reader.fail(f'unknown operand type {tag:#04x}')
            item = [NUMBER_TAGS[tag]]
            if tag in (1, 2):
                value = reader.number('i')
                item.append(cond_name(value) if field == 'c' else value)
            elif field == 'c':
                reader.fail('condition operand must carry an index')
            values.append(item)
        elif field == 'e':
            values.append(read_expression(reader, encoding))
        elif field in 'iub':
            values.append(reader.number(field))
        else:
            raise AssertionError(schema)
    return values


def read_expression(reader, encoding):
    depth, terms = 0, []
    while True:
        code = reader.number('b')
        if code not in CONDITION_OPS:
            reader.fail(f'unknown expression opcode {code:#04x}')
        name, schema, pops = CONDITION_OPS[code]
        if code == 0:
            if depth != 1:
                reader.fail(f'END needs one stack value, got {depth}')
            return terms
        if depth < pops:
            reader.fail(f'{name} stack underflow')
        depth += 1 - pops
        terms.append([name, *read_fields(reader, schema, encoding)])


def write_fields(schema, values, encoding, substitutions, condition_ids, *, internal_strings=False):
    if not isinstance(values, list) or len(schema) != len(values):
        raise ScriptError(f'expected {len(schema)} operand field(s) for schema {schema!r}')
    out = bytearray()
    for field, value in zip(schema, values):
        if field in 'ask':
            codec = ASSET_CODEC if field in 'ak' or (field == 's' and internal_strings) else encoding
            out.extend(encode_string(value, codec, substitutions))
        elif field in 'nc':
            if not isinstance(value, list) or not value or value[0] not in NUMBER_TAGS:
                raise ScriptError(f'invalid typed numeric operand {value!r}')
            tag = NUMBER_TAGS.index(value[0])
            payload = tag in (1, 2)
            if len(value) != 1 + payload or (field == 'c' and not payload):
                raise ScriptError(f'invalid typed numeric operand {value!r}')
            out.append(tag)
            if payload:
                if field == 'c':
                    out.extend(pack_number(resolve(condition_ids, value[1]), 'i'))
                else:
                    out.extend(pack_number(value[1], 'i'))
        elif field == 'e':
            out.extend(write_expression(value, encoding, substitutions))
        elif field in 'iub':
            out.extend(pack_number(value, field))
        else:
            raise AssertionError(schema)
    return bytes(out)


def write_expression(terms, encoding, substitutions):
    if not isinstance(terms, list):
        raise ScriptError('expected expression term list')
    depth, out = 0, bytearray()
    for term in terms:
        if not isinstance(term, list) or not term or type(term[0]) is not str:
            raise ScriptError(f'invalid expression term {term!r}')
        if term[0] == 'END' or term[0] not in EXPR_BY_NAME:
            raise ScriptError(f'invalid expression term {term!r}')
        code, schema, pops = EXPR_BY_NAME[term[0]]
        if depth < pops:
            raise ScriptError(f'{term[0]} stack underflow')
        depth += 1 - pops
        out.append(code)
        out.extend(write_fields(schema, term[1:], encoding, substitutions, {}))
    if depth != 1:
        raise ScriptError(f'END needs one stack value, got {depth}')
    return bytes(out) + b'\0'


def resolve(table, label):
    if type(label) is not str or label not in table:
        raise ScriptError(f'unresolved label {label!r}')
    return table[label]


def compact(value):
    return json.dumps(value, ensure_ascii=False, separators=(', ', ': '))


def fingerprint(schema, values):
    return hashlib.sha256(compact([schema, values]).encode('utf-8')).hexdigest()[:20]


def script_path(directory, filename):
    matches = [path for path in directory.iterdir() if path.is_file() and path.name.upper() == filename]
    if len(matches) != 1:
        raise ScriptError(f'{directory} needs one file named {filename}')
    return matches[0]


def loc(offset):
    return f'loc_{offset:06X}'


def param(offset):
    return f'p_{offset:06X}'


def parse_vm(blobs, encoding):
    command = blobs['COMMAND.BIN']
    parameter = blobs['PARAM.BIN']
    if not command or len(command) % 4:
        raise ScriptError('COMMAND.BIN must contain complete four-byte instructions')
    if not parameter or len(parameter) > 0xFFFFFF:
        raise ScriptError('PARAM.BIN size exceeds this format or has no data')
    instructions, origins = [], defaultdict(list)
    for pc, (word,) in enumerate(struct.iter_unpack('<I', command)):
        code, pointer = word & 0xFF, word >> 8
        pc *= 4
        if code not in OPCODES:
            raise ScriptError(f'unknown opcode {code:#04x} in COMMAND.BIN at {pc:#08x}, '
                              f'raw {command[max(0, pc - 4):pc + 8].hex(" ")}')
        if pointer > len(parameter):
            raise ScriptError(f'{loc(pc)} points past PARAM.BIN at {pointer:#08x}')
        op = OPCODES[code]
        origins[pointer].append((op.variants, loc(pc)))
        instructions.append((pc, op, pointer))

    conditions = []
    reader = Reader(blobs['CONDITION.BIN'], 'CONDITION.BIN')
    count = reader.number()
    if len(reader.data) != 4 + 16 * count:
        reader.fail('condition count does not match file size')
    for index in range(count):
        when, otherwise, end, expression = read_fields(reader, 'uuuu', encoding)
        if not when < otherwise <= end:
            reader.fail(f'{cond_name(index)} has reversed branch markers')
        for pc, accepted in ((when, (8,)), (otherwise, (9, 10)), (end, (10,))):
            if pc % 4 or pc >= len(command) or command[pc] not in accepted:
                reader.fail(f'{cond_name(index)} has invalid branch marker {loc(pc)}')
        if expression >= len(parameter):
            reader.fail(f'{cond_name(index)} has an invalid PARAM expression pointer')
        origins[expression].append((('e',), cond_name(index)))
        conditions.append((when, otherwise, end, expression))

    scenes = []
    reader = Reader(blobs['SCENE.BIN'], 'SCENE.BIN')
    for _ in range(reader.number()):
        name, alias, entry, stop, state = read_fields(reader, 'kkuuu', encoding)
        if entry > stop:
            reader.fail(f'scene {name!r} has reversed command labels')
        for pc, accepted in ((entry, (11,)), (stop, (7, 11))):
            if pc % 4 or pc >= len(command) or command[pc] not in accepted:
                reader.fail(f'scene {name!r} has invalid command label {loc(pc)}')
        scenes.append((name, alias, entry, stop, state))
    reader.finish()

    if 0 not in origins:
        raise ScriptError('unreferenced bytes at start of PARAM.BIN')
    blocks = {}
    starts = sorted(set(origins) | {len(parameter)})
    for start, end in zip(starts, starts[1:]):
        refs = origins[start]
        variants = {schema for schemas, _ in refs for schema in schemas if schema != '-'}
        raw = parameter[start:end]
        # A condition-index reading is stronger evidence than a generic immediate.
        # Assets take precedence over other interpretations of the same string.
        priority = lambda schema: (-schema.count('c'), -schema.count('a'), schema)
        match, diagnostics = None, []
        for schema in sorted(variants, key=priority):
            reader = Reader(raw, 'PARAM.BIN', start)
            try:
                values = read_fields(reader, schema, encoding, internal_strings=(schema == 'nss'))
                reader.finish()
            except ScriptError as exc:
                diagnostics.append(str(exc))
            else:
                match = (schema, values)
                break
        if match is None:
            names = ', '.join(name for _, name in refs[:8])
            context = ' / '.join(diagnostics[:4])
            raise ScriptError(f'no complete operand layout for {param(start)} ({names}), '
                              f'{len(raw)} byte(s), raw {raw[:24].hex(" ")}. {context}')
        blocks[start] = match
        # Check all executable prefix readers, including sharing where one record
        # is also addressed by a marker which reads no bytes.
        for schemas, origin in set(refs):
            if '-' in schemas or match[0] in schemas:
                continue
            for candidate in schemas:
                reader = Reader(raw, 'PARAM.BIN', start)
                try:
                    read_fields(reader, candidate, encoding, internal_strings=(candidate == 'nss'))
                except ScriptError:
                    continue
                break
            else:
                raise ScriptError(f'{origin} cannot read any operand variant at {param(start)}')
    if len(parameter) in origins:
        bad = [name for variants, name in origins[len(parameter)] if '-' not in variants]
        if bad:
            raise ScriptError(f'parameter EOF used by a command with an operand at {bad[0]}')

    scene_map = {name: (alias, entry, stop) for name, alias, entry, stop, _ in scenes}
    if len(scene_map) != len(scenes):
        raise ScriptError('duplicate scene key')
    for name, alias, entry, _stop, _state in scenes:
        if alias and alias not in scene_map:
            raise ScriptError(f'unresolved linked scene {alias!r} for {name!r}')
        entry_param = instructions[entry // 4][2]
        if blocks[entry_param][1][0] != name:
            raise ScriptError(f'scene {name!r} disagrees with {loc(entry)} entry key')
    for pc, op, start in instructions:
        if op.code in (8, 9, 10):
            reader = Reader(parameter[start:start + 5], 'PARAM.BIN', start)
            ((_, index),) = read_fields(reader, 'n', encoding)
            slot = op.code - 8
            if not 0 <= index < len(conditions) or conditions[index][slot] != pc:
                # The no-ELSE format stores END_IF in both branch slots.
                raise ScriptError(f'{loc(pc)} has inconsistent condition index {index}')
        if op.code in (11, 12):
            key = blocks[start][1][0]
            if key not in scene_map:
                raise ScriptError(f'{loc(pc)} refers to absent scene {key!r}')
    return instructions, blocks, conditions, scenes

