"""Assemble editable UTF-8 assembly to Kagura3 SCB or battle text DAT files."""

import hashlib
import re
import struct
from collections import defaultdict

from battle_dat import HEADERS as DAT_HEADERS, assemble_dat
from opcodelist import (BIAS, ENCODINGS, FORMS, TEXT_LOAD_FORMS, Prototype, ScbError, TextEncodingError, batch, decode, fingerprint,
                        integer, pack_field, symbol, tokenize, unquote, write_chunk)


SHA256 = re.compile(r'[0-9a-f]{64}\Z')
INT32_MIN = -0x80000000


class Parser:
    def __init__(self, text, encoding, *, check_name_size=True):
        self.encoding = encoding
        self.check_name_size = check_name_size
        self.encoding_issues = []
        self.lines = self.records(text.splitlines())
        self.current = next(self.lines, None)

    @staticmethod
    def records(lines):
        for number, line in enumerate(lines, 1):
            try:
                tokens = tokenize(line)
            except ScbError as exc:
                raise ScbError(f'line {number}: {exc}') from exc
            if tokens:
                yield number, tokens

    def take(self, directive=None, size=None):
        if self.current is None:
            raise ScbError(f'unexpected end of assembly; expected {directive or "record"}')
        number, tokens = self.current
        if directive is not None and tokens[0] != directive:
            raise ScbError(f'line {number}: expected {directive}, got {tokens[0]}')
        if size is not None and len(tokens) != size:
            raise ScbError(f'line {number}: wrong number of fields for {tokens[0]}')
        self.current = next(self.lines, None)
        return number, tokens

    def encoding_and_original(self):
        number, (_, source_encoding) = self.take('.encoding', 2)
        if source_encoding not in ENCODINGS:
            raise ScbError(f'line {number}: unsupported .encoding {source_encoding!r}')
        self.encoding = self.encoding or source_encoding
        original = None
        if self.current and self.current[1][0] == '.original':
            number, (_, size, digest) = self.take('.original', 3)
            if not SHA256.fullmatch(digest):
                raise ScbError(f'line {number}: invalid SHA-256')
            original = integer(size), digest
        return original

    def file(self):
        number, tokens = self.take('.lua51', 7)
        if tokens[1:] != ['le', '4', '4', '4', '8', 'double']:
            raise ScbError(f'line {number}: incompatible Lua 5.1 ABI')
        original = self.encoding_and_original()
        _, node = self.proto('')
        if self.current is not None:
            raise ScbError(f'line {self.current[0]}: unexpected record after root prototype')
        if self.encoding_issues:
            lines = '\n'.join(self.encoding_issues)
            raise ScbError(f'{len(self.encoding_issues)} string(s) are not representable in {self.encoding}:\n{lines}')
        return node, original

    def proto(self, parent):
        start, (_, name) = self.take('.proto', 2)
        scope = f'{parent}::{name}' if parent else name
        try:
            symbol(name)
            return name, self.prototype(scope)
        except ScbError as exc:
            if getattr(exc, 'scoped', False):
                raise
            error = ScbError(f'{scope} (prototype at line {start}): {exc}')
            error.scoped = True
            raise error from exc

    def text(self, token, line, context=''):
        try:
            return unquote(token, self.encoding)
        except TextEncodingError as exc:
            self.encoding_issues.append(f'  line {line} {context}: {exc}')
            return b''
        except ScbError as exc:
            raise ScbError(f'line {line}: {exc}') from exc

    def prototype(self, scope):
        number, (_, source) = self.take('.source', 2)
        source = None if source == 'inherit' else self.text(source, number, f'{scope} .source')
        _, meta = self.take('.meta', 7)
        meta = tuple(integer(value, INT32_MIN) if i < 2 else integer(value, maximum=255)
                     for i, value in enumerate(meta[1:]))
        self.take('.code', 1)
        pc = 0
        labels = {}
        code_rows = []
        name_constants = set()
        while self.current is not None and self.current[1][0] != '.endcode':
            line, (first, *args) = self.take()
            if first.endswith(':') and not args:
                name = symbol(first[:-1])
                if name in labels:
                    raise ScbError(f'line {line}: duplicate label {name}')
                labels[name] = pc
            elif first in FORMS or first in TEXT_LOAD_FORMS:
                spec = TEXT_LOAD_FORMS[first] if first in TEXT_LOAD_FORMS else FORMS[first]
                if first in TEXT_LOAD_FORMS and (len(args) < 3 or not args[2].startswith('"')):
                    raise ScbError(f'line {line}: {first} requires an inline string')
                if first == 'LOADK.NAME':
                    name_constants.add(args[1])
                code_rows.append((line, pc, spec, args))
                pc += spec.width
            else:
                raise ScbError(f'line {line}: unknown instruction or label {first!r}')
        self.take('.endcode', 1)

        constants = {}
        up_names = {}
        original_text = {}
        locals_ = []
        children = {}

        def label_pc(name):
            if name not in labels:
                raise ScbError(f'unresolved label {name!r}')
            return labels[name]

        while self.current is not None:
            directive = self.current[1][0]
            if directive == '.endproto':
                self.take('.endproto', 1)
                break
            if directive == '.proto':
                number = self.current[0]
                child, node = self.proto(scope)
                if child in children:
                    raise ScbError(f'line {number}: duplicate child name {child}')
                children[child] = node
                continue
            line, (_, *args) = self.take()
            if directive in ('.string', '.nil', '.bool', '.number', '.upvalue'):
                flexible = directive in ('.string', '.upvalue')
                lengths = (1, 2, 3) if flexible else ((1,) if directive == '.nil' else (2,))
                if len(args) not in lengths:
                    raise ScbError(f'line {line}: wrong number of fields for {directive}')
                name = symbol(args[0])
                if directive == '.upvalue':
                    if not re.fullmatch(r'U[0-9]+', name) or int(name[1:]) != len(up_names):
                        raise ScbError(f'line {line}: debug upvalues must be ordered U0, U1, ...')
                    name = int(name[1:])
                    table = up_names
                else:
                    table = constants
                if name in table:
                    raise ScbError(f'line {line}: duplicate symbol {name}')
                declared = args[1] if len(args) == 2 else None
                if len(args) == 3:
                    if args[1] != 'original':
                        raise ScbError(f'line {line}: expected original followed by quoted text for {name}')
                    # The original token is a comparison baseline before target encoding.
                    try:
                        unquote(args[2], 'utf-8')
                    except ScbError as exc:
                        raise ScbError(f'line {line}: invalid original text for {name}: {exc}') from exc
                    original_text[directive[1:], name] = args[2]
                table[name] = directive[1:], declared, line
            elif directive == '.local' and len(args) == 3:
                locals_.append((self.text(args[0], line, f'{scope} .local'), label_pc(args[1]), label_pc(args[2])))
            else:
                raise ScbError(f'line {line}: unexpected record {directive!r}')
        else:
            raise ScbError('missing .endproto')

        k_index = {name: i for i, name in enumerate(constants)}
        p_index = {name: i for i, name in enumerate(children)}
        uses = defaultdict(list)

        def consume_ref(args, cursor, name, line, category, allowed):
            if cursor < len(args) and args[cursor].startswith('"'):
                if not allowed:
                    raise ScbError(f'{name} does not reference a named text slot')
                uses[category, name].append((args[cursor], line))
                cursor += 1
            return cursor

        def bool_arg(token):
            if token not in ('true', 'false'):
                raise ScbError(f'expected true or false, got {token!r}')
            return int(token == 'true')

        def operand(kind, args, cursor, line, pc):
            if cursor >= len(args):
                raise ScbError(f'missing {kind} operand')
            token = args[cursor]
            cursor += 1
            if kind in ('jump', 'skip'):
                target = label_pc(token)
                if kind == 'jump':
                    return target - pc - 1 + BIAS, cursor
                if target != pc + 2:
                    raise ScbError(f'skip target {token} must be two words after the instruction')
                return 0, cursor
            if kind == 'r' or kind == 'rk' and re.fullmatch(r'R[0-9]+', token):
                if not re.fullmatch(r'R[0-9]+', token):
                    raise ScbError(f'expected register, got {token!r}')
                return integer(token[1:], maximum=255), cursor
            if kind in ('k', 'rk', 'string'):
                if token not in k_index:
                    raise ScbError(f'unresolved constant {token!r}')
                is_text = constants[token][0] == 'string'
                if kind == 'string' and not is_text:
                    raise ScbError(f'global symbol requires a string constant, got {token}')
                cursor = consume_ref(args, cursor, token, line, 'string', is_text)
                index = k_index[token]
                if kind == 'rk' and index >= 256:
                    raise ScbError(f'RK constant index exceeds 255: {token}')
                return index + (256 if kind == 'rk' else 0), cursor
            if kind == 'u':
                if not re.fullmatch(r'U[0-9]+', token):
                    raise ScbError(f'expected an upvalue U<number>, got {token!r}')
                idx = integer(token[1:], maximum=255)
                cursor = consume_ref(args, cursor, idx, line, 'upvalue', idx in up_names)
                return idx, cursor
            if kind == 'p':
                if token not in p_index:
                    raise ScbError(f'unresolved child prototype {token!r}')
                return p_index[token], cursor
            if kind == 'bool':
                return bool_arg(token), cursor
            if kind in ('args', 'results'):
                top = 'TOP' if kind == 'args' else 'ALL'
                return 0 if token == top else integer(token, maximum=510) + 1, cursor
            if kind == 'items' and token == 'TOP':
                return 0, cursor
            return integer(token, maximum=0xFFFFFFFF), cursor

        words = []
        debug = []
        for line, pc, spec, args in code_rows:
            try:
                word = spec.opcode | pack_field('C', spec.fixed_c)
                cursor = 0
                ext = None
                for field, kind in spec.fields:
                    value, cursor = operand(kind, args, cursor, line, pc)
                    if field == 'E':
                        ext = value
                    elif field != 'X':
                        word |= pack_field(field, value)
                suffix = spec.ignored.lower() + '='
                if spec.ignored and cursor < len(args) and args[cursor].startswith(suffix):
                    word |= pack_field(spec.ignored, integer(args[cursor][len(suffix):]))
                    cursor += 1
                annotations = args[cursor:]
                if annotations and (len(annotations) != spec.width or any(not arg.startswith('@') for arg in annotations)):
                    raise ScbError(f'unexpected operands for {spec.mnemonic} or incomplete @line annotations')
                debug.extend(integer(arg[1:], INT32_MIN) for arg in annotations)
                words.append(word)
                if ext is not None:
                    words.append(ext)
            except ScbError as exc:
                raise ScbError(f'line {line}: {exc}') from exc

        def resolve_text(category, name, declared, line):
            references = dict(uses[category, name])
            original = original_text.get((category, name))
            if original is not None:
                options = {token: ref_line for token, ref_line in references.items() if token != original}
                options = options or {original: references.get(original, line)}
            elif declared and declared.startswith('hash='):
                digest = declared[5:]
                if not SHA256.fullmatch(digest):
                    raise ScbError(f'line {line}: invalid original text fingerprint for {name}')
                edits = {token: ref_line for token, ref_line in references.items() if fingerprint(token) != digest}
                options = edits or references
            else:
                options = references
                if declared is not None:
                    options.setdefault(declared, line)
            if not options:
                raise ScbError(f'line {line}: no text supplied for {name}')
            if len(options) != 1:
                places = ', '.join(map(str, sorted(options.values())))
                raise ScbError(f'line {line}: conflicting text edits for {name} at lines {places}; use distinct IDs for distinct values')
            (token, ref_line), = options.items()
            raw = self.text(token, ref_line, f'{scope} {category} {name}')
            if self.check_name_size and category == 'string' and name in name_constants and len(raw) > 63:
                raise ScbError(f'line {ref_line}: name {name} uses {len(raw)} bytes in {self.encoding}; limit is 63')
            return raw

        values = []
        for name, (kind, arg, line) in constants.items():
            value = None
            try:
                if kind == 'bool':
                    value = bool(bool_arg(arg))
                elif kind == 'number':
                    if arg.startswith('bits='):
                        value = struct.pack('<Q', integer(arg[5:], maximum=0xFFFFFFFFFFFFFFFF))
                    else:
                        value = struct.pack('<d', float(arg))
            except (ValueError, OverflowError) as exc:
                raise ScbError(f'line {line}: malformed {kind} constant {name}: {exc}') from exc
            if kind == 'string':
                value = resolve_text(kind, name, arg, line)
            values.append((kind, value))
        upvalues = []
        for slot, (_, arg, line) in up_names.items():
            upvalues.append(resolve_text('upvalue', slot, arg, line))
        node = Prototype(source, meta, words, values, list(children.values()), debug, locals_, upvalues)
        instructions, entries = decode(node, scope)
        if any(label not in entries and label != len(words) for label in labels.values()):
            raise ScbError('a code label points to a non-instruction capture word')
        for (line, pc, spec, _), ins in zip(code_rows, instructions):
            if ins.pc != pc or ins.form != spec:
                raise ScbError(f'line {line}: {spec.mnemonic} does not match the expected form {ins.form.mnemonic}')
        if len(instructions) != len(code_rows):
            raise ScbError('instruction boundaries disagree with the serialized code')
        return node


def assembled_suffix(source, output_to_directory):
    try:
        with source.open(encoding='utf-8-sig') as stream:
            first = next(Parser.records(stream), None)
    except (ScbError, OSError, UnicodeError):
        return '.rebuild'  # The conversion pass reports the input error.
    if first and first[1][0] in DAT_HEADERS:
        return '.dat' if output_to_directory else '.rebuild.dat'
    return '.rebuild'


def assemble(source, args):
    parser = Parser(source.read_text(encoding='utf-8-sig'), args.encoding)
    if parser.current and parser.current[1][0] in DAT_HEADERS:
        data, original = assemble_dat(parser)
    else:
        root, original = parser.file()
        data = write_chunk(root)
    if args.verify_original and (len(data), hashlib.sha256(data).hexdigest()) != original:
        raise ScbError('output size or SHA-256 differs from .original (or .original is missing)')
    return data


if __name__ == '__main__':
    raise SystemExit(batch(__doc__, 'asm', None, assemble, assembled_suffix=assembled_suffix))
