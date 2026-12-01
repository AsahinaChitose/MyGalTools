"""Read ANOS4 scripts and write editable UTF-8 semantic assembly."""

import argparse
import hashlib
import sys
from collections import Counter
from pathlib import Path

from opcodelist import (ASSET_CODEC, AUX_FILES, FILES, VM_FILES, Reader, ScriptError,
                        TEXT_CONTINUATION, TEXT_STYLES, codec_name, compact,
                        cond_name, display_string, fingerprint, loc, param,
                        parse_vm, read_fields, script_path, text_units)


def header(primary, blobs, encoding):
    lines = ['; ANOS4 semantic assembly. Edit the strings inside double quotes.',
             f'.encoding {encoding}', f'.primary {primary}']
    for name in FILES:
        if name in blobs:
            data = blobs[name]
            lines.append(f'.source {name} {len(data)} {hashlib.sha256(data).hexdigest()}')
    return lines


def text_fragment(text):
    """Separate ANOS4 inline style codes from text that translators edit."""
    style = text[:1] if text[:1] in TEXT_STYLES else ''
    body = text[len(style):]
    # Formatting codes are single-byte ASCII. ASCII characters after the first
    # are ordinary text too; only opaque-byte placeholders make joining unsafe.
    safe = '{{' not in body
    return (style, body, True) if safe else ('', text, False)


def render_vm(blobs, primary, encoding):
    instructions, blocks, conditions, scenes = parse_vm(blobs, encoding)
    lines = header(primary, blobs, encoding)
    lines.extend(['', '.commands'])

    def operand(pointer):
        schema, values = blocks[pointer]
        return f'{schema} {fingerprint(schema, values)} {compact(values)}'

    scene_entries = {name: entry for name, _, entry, _, _ in scenes}
    entries = {pc for row in conditions for pc in row[:3]}
    entries.update(pc for row in scenes for pc in row[2:4])
    entries.update(pc + 8 for pc, op, _ in instructions if op.name == 'TEXT_WAIT_SKIP')
    readers = Counter(pointer for _, op, pointer in instructions if op.variants != ('-',))
    readers.update(row[3] for row in conditions)
    rendered = set()
    layout = []
    index = 0

    def part(pointer, values):
        schema, _ = blocks[pointer]
        rendered.add(pointer)
        number, body = values
        identity = (f'{number[0]}:{number[1]}' if len(number) == 2 else number[0])
        return (f'{param(pointer)} {identity} {text_units(body)} '
                f'{fingerprint(schema, [number, style + body])}')

    while index < len(instructions):
        pc, op, pointer = instructions[index]
        if op.name == 'TEXT' and blocks[pointer][0] == 'ns':
            number, raw_text = blocks[pointer][1]
            style, body, joinable = text_fragment(raw_text)
            part_records = [f'PART {part(pointer, [number, body])}']
            continuations = []
            pieces = [body]
            index += 1
            while joinable and readers[pointer] == 1 and index + 2 < len(instructions):
                gap = instructions[index:index + 3]
                if tuple(item[1].name for item in gap) != TEXT_CONTINUATION:
                    break
                next_pointer = gap[-1][2]
                if (any(addr in entries or arg != next_pointer for addr, _, arg in gap)
                        or readers[next_pointer] != 1 or blocks[next_pointer][0] != 'ns'):
                    break
                next_number, next_text = blocks[next_pointer][1]
                if number[0] != 'NUM' or next_number != ['NUM', number[1] + 1]:
                    break
                next_style, next_body, next_joinable = text_fragment(next_text)
                if not next_joinable or next_style != style:
                    break
                wait, history, text = gap
                continuations.append(f'CONT {loc(wait[0])} {loc(history[0])} '
                                     f'{loc(text[0])} {part(next_pointer, [next_number, next_body])}')
                pieces.append(next_body)
                number, pointer = next_number, next_pointer
                index += 3
            # Keep each original display page explicit in the editable ASM.
            joined = '\n'.join(pieces)
            baseline = fingerprint('t', [style, joined])
            layout.extend(['', f'TEXT_BLOCK {loc(pc)} {compact(style)} {baseline}',
                           *part_records, *continuations])
            lines.extend(['', f'{loc(pc)}:', f'    TEXT {compact(joined)}'])
            continue

        inline = op.variants != ('-',) and pointer in blocks
        label = param(pointer) if pointer in blocks else 'param_end'
        instruction = f'    {op.name} {label}'
        if inline:
            rendered.add(pointer)
            instruction += f' {operand(pointer)}'
        if op.name == 'GOTO_SCENE':
            scene_key = blocks[pointer][1][0]
            instruction += f' ; Scene entry {loc(scene_entries[scene_key])}'
        lines.extend(['', f'{loc(pc)}:', instruction])
        index += 1

    if layout:
        lines.extend(['', '.text_layout',
                      '; Formatting and part boundaries restore the original TEXT records.',
                      '; Lengths count display characters; each {{XX}} placeholder counts as one.']
                     + ['    ' + row if row else '' for row in layout])
    lines.extend(['', '.conditions'])
    for index, (when, otherwise, end, pointer) in enumerate(conditions):
        lines.extend(['', f'{cond_name(index)}:',
                      f'    BRANCH {loc(when)} {loc(otherwise)} {loc(end)} {param(pointer)} {operand(pointer)}'])
        rendered.add(pointer)
    extras = sorted(set(blocks) - rendered)
    if extras:
        lines.extend(['', '.parameters'])
        for pointer in extras:
            lines.append(f'    PARAM {param(pointer)} {operand(pointer)}')
    lines.extend(['', '.scenes'])
    for name, alias, entry, stop, state in scenes:
        lines.append(f'    SCENE {loc(entry)} {loc(stop)} {state} {compact([name, alias])}')
    return '\n'.join(lines) + '\n'


def render_aux(primary, data, encoding):
    lines = header(primary, {primary: data}, encoding)
    reader = Reader(data, primary)
    if primary == 'FLAG.BIN':
        lines.extend(['', '.flags'])
        for _ in range(reader.number()):
            lines.append(f'    FLAG {compact(reader.cstr(ASSET_CODEC))}')
    elif primary == 'TUTORIAL.BIN':
        lines.extend(['', '.tutorial'])
        for _ in range(reader.number()):
            lines.append(f'\n    GROUP {compact(reader.cstr(encoding))}')
            for _ in range(reader.number()):
                # TUTORIAL field 0 is the CP932 lookup key consumed by
                # OPEN_ANOS_FLAG. The other four fields are display strings.
                values = [reader.cstr(ASSET_CODEC), *read_fields(reader, 'ssss', encoding)]
                lines.append(f'    TOPIC {compact(values)}')
    elif primary == 'CMPLDATE.BIN':
        lines.extend(['', '.date', f'    COMPILED {compact(read_fields(reader, "uuuuuu", encoding))}'])
    elif primary == 'ANOS4.CFG':
        lines.extend(['', '.config'])
        while reader.pos < len(data):
            newline = data.find(b'\n', reader.pos)
            end = newline + 1 if newline >= 0 else len(data)
            line = reader.take(end - reader.pos)
            lines.append(f'    LINE {compact(display_string(line, ASSET_CODEC))}')
    reader.finish()
    return '\n'.join(lines) + '\n'


def disassemble(source, output, encoding):
    if source.is_dir():
        names = {path.name.upper() for path in source.iterdir() if path.is_file()}
        jobs = ([] if names.isdisjoint(VM_FILES) else ['COMMAND.BIN'])
        jobs.extend(name for name in AUX_FILES if name in names)
        if not jobs:
            raise ScriptError(f'no recognized ANOS4 script files in {source}')
        base = output or source.with_name(source.name + '_asm')
        root = source
    else:
        primary = source.name.upper()
        if primary not in FILES or not source.is_file():
            raise ScriptError(f'unrecognized ANOS4 script input {source}')
        jobs = [primary]
        base = output if output is not None and output.is_dir() else source.parent
        root = source.parent
    results = []
    for name in jobs:
        if name in VM_FILES:
            blobs = {key: script_path(root, key).read_bytes() for key in VM_FILES}
            text = render_vm(blobs, name, encoding)
        else:
            text = render_aux(name, script_path(root, name).read_bytes(), encoding)
        default = base / f'{name}.asm.txt'
        target = output if not source.is_dir() and output is not None and not output.is_dir() else default
        if target.resolve() == source.resolve() or (
                target.parent.resolve() == root.resolve() and target.name.upper() in FILES):
            raise ScriptError(f'output would overwrite an input script {target}')
        results.append((target, text))
    for target, text in results:
        if target.exists() and (not target.is_file() or target.read_bytes() != text.encode('utf-8')):
            raise ScriptError(f'choose a new output path, {target} already exists')
    for target, text in results:
        if target.exists():
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding='utf-8', newline='\n')
        print(f'Wrote {target}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('input', type=Path, nargs='+', help='ANOS4 binary file(s) or script directory')
    parser.add_argument('-o', '--output', type=Path)
    parser.add_argument('--encoding', default='cp932', help='codec for display text; engine/resource keys are decoded as CP932')
    args = parser.parse_args()
    if args.output is not None and len(args.input) != 1:
        parser.error('-o requires one input file or directory')
    try:
        encoding = codec_name(args.encoding)
        for source in args.input:
            disassemble(source, args.output, encoding)
    except (ScriptError, OSError, LookupError) as exc:
        print(f'Error: {exc}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())


