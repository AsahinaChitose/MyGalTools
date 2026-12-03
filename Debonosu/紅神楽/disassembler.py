"""Disassemble Kagura3 SCB and battle text DAT files to editable UTF-8 assembly."""

import hashlib
import math
import struct
from collections import Counter, defaultdict, deque

from battle_dat import disassemble_dat, source_header
from opcodelist import batch, decode, quote, read_chunk


def label(pc):
    return f'loc_{pc:06X}'


def constant(index):
    return f'K{index:04d}'


def upvalue(index):
    return f'U{index:02d}'


def child_name(index):
    return f'P{index:04d}'


# These arguments reach the game's display routines in _cmdlist.lua.
DISPLAY_ARGUMENT = {
    b'name': 'NAME', b'_name': 'NAME',
    b'text': 'TEXT', b'_text': 'TEXT',
    b'save': 'CHAPTER', b'_save': 'CHAPTER',
    b'param': 'CHOICE', b'_param': 'CHOICE',
}
CHAPTER_LIST_NAMES = {b'chapter_str', b's_chapter'}


def basic_blocks(instructions):
    starts = {0}
    edges = {}
    limit = instructions[-1].pc + instructions[-1].form.width
    for ins in instructions:
        targets = [value for (_, kind), value in zip(ins.form.fields, ins.values) if kind in ('jump', 'skip')]
        op = ins.form.mnemonic
        if not targets and op not in ('RETURN', 'TAILCALL'):
            continue
        next_pc = ins.pc + ins.form.width
        starts.update((*targets, next_pc))
        if op not in ('JMP', 'FORPREP', 'LOADBOOL.SKIP', 'RETURN', 'TAILCALL'):
            targets.append(next_pc)
        edges[ins.pc] = tuple(target for target in targets if target < limit)

    positions = {ins.pc: index for index, ins in enumerate(instructions)}
    blocks = {}
    ordered = sorted(starts | {limit})
    for start, end in zip(ordered, ordered[1:]):
        rows = instructions[positions[start]:positions.get(end, len(instructions))]
        successors = edges.get(rows[-1].pc, (end,) if end < limit else ())
        blocks[start] = rows, successors
    return blocks


def merge_registers(left, right):
    merged = {}
    for slot in left.keys() & right.keys():
        before, incoming = left[slot], right[slot]
        if before == incoming:
            merged[slot] = before
        elif isinstance(before, frozenset) and isinstance(incoming, frozenset):
            merged[slot] = before | incoming
    return merged


def text_roles(node, instructions, display_arguments=DISPLAY_ARGUMENT):
    # Register facts are engine global names or sets of reaching string LOADKs.
    functions = display_arguments.keys() | {b'select', b'_select'}
    globals_used = {node.constants[ins.values[1]][1] for ins in instructions if ins.form.mnemonic == 'GETGLOBAL'}
    chapter_lists = defaultdict(set)
    for name, begin, end in node.locals:
        if name in CHAPTER_LIST_NAMES and begin < end:
            active = [local for local in node.locals if local[1] <= begin < local[2]]
            chapter_lists[begin].update(i for i, local in enumerate(active) if local[0] == name)
    if not chapter_lists and not globals_used & functions:
        return {}

    captured = {ins.values[0] for ins in instructions if ins.form.mnemonic == 'CAPTURE.LOCAL'}
    chapter_marker = {ins.pc for ins in instructions if ins.form.mnemonic == 'LOADK'
                      and node.constants[ins.values[1]] == ('string', b'*')}
    roles = defaultdict(set)

    def mark(value, role):
        if isinstance(value, frozenset):
            for origin in value:
                if role != 'CHAPTER' or origin not in chapter_marker:
                    roles[origin].add(role)

    def run_block(rows, entry, collect=False):
        registers = entry.copy()
        open_base = None
        for ins in rows:
            previous_open, open_base = open_base, None
            op = ins.form.mnemonic
            if op.startswith('CAPTURE.'):
                continue
            a, *operands = ins.values
            if op == 'LOADK':
                kind, value = node.constants[operands[0]]
                if kind == 'string' and value:
                    registers[a] = frozenset((ins.pc,))
                else:
                    registers.pop(a, None)
            elif op == 'GETGLOBAL':
                name = node.constants[operands[0]][1]
                if name in functions:
                    registers[a] = name
                else:
                    registers.pop(a, None)
            elif op == 'MOVE':
                value = registers.get(operands[0])
                if value is None:
                    registers.pop(a, None)
                else:
                    registers[a] = value
            elif op == 'CONCAT':
                begin, end = operands
                pieces = [registers.pop(slot, None) for slot in range(begin, end + 1)]
                origins = frozenset(origin for piece in pieces if isinstance(piece, frozenset) for origin in piece)
                registers.pop(a, None)
                if origins:
                    registers[a] = origins
            elif op in ('CALL', 'TAILCALL'):
                argc, results = operands
                stop = a + argc if argc else previous_open
                function = registers.get(a)
                if collect and stop is not None:
                    if function in display_arguments and a + 1 < stop:
                        mark(registers.get(a + 1), display_arguments[function])
                    elif function in (b'select', b'_select'):
                        # The wrapper takes a selector, optional bool and number,
                        # then strings. The native function uses fixed slots.
                        first = a + (2 if function == b'select' else 4)
                        for slot in range(first, min(stop, a + 20)):
                            mark(registers.get(slot), 'CHOICE')
                registers = {slot: value for slot, value in registers.items() if slot < a and slot not in captured}
                if not results:
                    open_base = a
            elif op in ('SETLIST', 'SETLIST.EXTRA'):
                count, _ = operands
                if collect and count and a in chapter_lists.get(ins.pc + ins.form.width, ()):
                    for slot in range(a + 1, a + count + 1):
                        mark(registers.get(slot), 'CHAPTER')
            elif op == 'TFORLOOP':
                registers = {slot: value for slot, value in registers.items() if slot < a and slot not in captured}
            elif op in ('LOADNIL', 'SELF'):
                end = operands[0] if op == 'LOADNIL' else a + 1
                for slot in range(a, end + 1):
                    registers.pop(slot, None)
            elif op == 'VARARG':
                results, = operands
                end = a + results - 1 if results else node.meta[-1]
                for slot in range(a, end):
                    registers.pop(slot, None)
                if not results:
                    open_base = a
            elif op in ('FORPREP', 'FORLOOP'):
                for slot in range(a, a + 4):
                    registers.pop(slot, None)
            elif (op in ('LOADBOOL', 'LOADBOOL.SKIP', 'GETUPVAL', 'GETTABLE', 'NEWTABLE', 'CLOSURE', 'TESTSET')
                  or 12 <= ins.form.opcode <= 20):
                registers.pop(a, None)
        return registers

    blocks = basic_blocks(instructions)
    entries = {0: {}}
    pending = deque((0,))
    queued = {0}
    while pending:
        start = pending.popleft()
        queued.remove(start)
        rows, successors = blocks[start]
        outgoing = run_block(rows, entries[start])
        for target in successors:
            previous = entries.get(target)
            incoming = outgoing if previous is None else merge_registers(previous, outgoing)
            if incoming != previous:
                entries[target] = incoming
                if target not in queued:
                    pending.append(target)
                    queued.add(target)
    # For dead code, only use facts established inside its own block.
    for start, (rows, _) in blocks.items():
        run_block(rows, entries.get(start, {}), collect=True)
    return {pc: next(iter(kinds)) for pc, kinds in roles.items() if len(kinds) == 1}


def disassemble(source, args):
    data = source.read_bytes()
    encoding = args.encoding
    header = source_header(source)
    if header is not None:
        return disassemble_dat(data, header, encoding)
    root = read_chunk(data)
    out = ['.lua51 le 4 4 4 8 double', f'.encoding {encoding}',
           f'.original {len(data)} {hashlib.sha256(data).hexdigest()}']

    def emit(node, name, scope, depth):
        indent = '    ' * depth
        instructions, _ = decode(node, scope)
        roles = text_roles(node, instructions)
        targets = {0}
        targets.update(point for _, begin, end in node.locals for point in (begin, end))
        targets.update(value for ins in instructions for (_, kind), value in zip(ins.form.fields, ins.values)
                       if kind in ('jump', 'skip'))
        strings = {i: quote(raw, encoding) for i, (tag, raw) in enumerate(node.constants) if tag == 'string'}
        up_names = [quote(raw, encoding) for raw in node.upvalues]
        string_refs = Counter()
        up_refs = Counter()

        def operand(kind, value):
            if kind in ('jump', 'skip'):
                return label(value)
            if kind == 'r' or kind == 'rk' and value < 256:
                return f'R{value}'
            if kind in ('k', 'string', 'rk'):
                index = value - 256 if kind == 'rk' else value
                if index not in strings:
                    return constant(index)
                string_refs[index] += 1
                return f'{constant(index)} {strings[index]}'
            if kind == 'u':
                tag = upvalue(value)
                if value < len(up_names):
                    up_refs[value] += 1
                    return f'{tag} {up_names[value]}'
                return tag
            if kind == 'p':
                return child_name(value)
            if kind == 'bool':
                return 'true' if value else 'false'
            if kind in ('args', 'results'):
                return str(value - 1) if value else ('TOP' if kind == 'args' else 'ALL')
            if kind == 'items' and not value:
                return 'TOP'
            return str(value)

        out.append('')
        out.append(f'{indent}.proto {name}')
        source_name = 'inherit' if node.source is None else quote(node.source, encoding)
        out.append(f'{indent}.source {source_name}')
        out.append(f'{indent}.meta ' + ' '.join(map(str, node.meta)))
        out.append(f'{indent}.code')
        for ins in instructions:
            if ins.pc in targets:
                out.extend(('', f'{label(ins.pc)}:'))
            args_ = [operand(kind, value) for (_, kind), value in zip(ins.form.fields, ins.values)]
            if ins.ignored:
                args_.append(f'{ins.form.ignored.lower()}={ins.ignored}')
            if node.lines:
                args_.extend(f'@{line}' for line in node.lines[ins.pc:ins.pc + ins.form.width])
            mnemonic = f'LOADK.{roles[ins.pc]}' if ins.pc in roles else ins.form.mnemonic
            out.append(f'{indent}    ' + ' '.join((mnemonic, *args_)))
        if len(node.code) in targets:
            out.extend(('', f'{label(len(node.code))}:'))
        out.append(f'{indent}.endcode')

        def layout(token, references):
            if references == 0:
                return ' ' + token
            if references > 1:
                return ' original ' + token
            return ''

        for index, (kind, value) in enumerate(node.constants):
            arg = ''
            if kind == 'string':
                arg = layout(strings[index], string_refs[index])
            elif kind == 'bool':
                arg = ' true' if value else ' false'
            elif kind == 'number':
                number, = struct.unpack('<d', value)
                bits, = struct.unpack('<Q', value)
                arg = f' bits=0x{bits:016X}' if math.isnan(number) else f' {number!r}'
            out.append(f'{indent}.{kind} {constant(index)}{arg}')
        for raw, begin, end in node.locals:
            out.append(f'{indent}.local {quote(raw, encoding)} {label(begin)} {label(end)}')
        for index, quoted in enumerate(up_names):
            out.append(f'{indent}.upvalue {upvalue(index)}{layout(quoted, up_refs[index])}')
        for index, child in enumerate(node.children):
            tag = child_name(index)
            emit(child, tag, f'{scope}::{tag}', depth + 1)
        out.append(f'{indent}.endproto')

    emit(root, 'main', 'main', 0)
    return ('\n'.join(out) + '\n').encode('utf-8')


if __name__ == '__main__':
    raise SystemExit(batch(__doc__, 'dis', 'cp932', disassemble, extra_input=source_header))
