#!/usr/bin/env python3
"""Disassemble decrypted FromM MSP scripts into editable UTF-8 assembly."""

import argparse
import sys
from pathlib import Path

from opcodelist import (
    DEFAULT_CODEC, FORMAT, HEADER, MSPError, SCENE_FILE, build_catalog, control_edges,
    external_target, label_for, paths_for, quote, read_scene, valid_codec,
    variant_name, write_outputs,
)


def render_scene(source, scene, voice, records, encoding, catalog, complete):
    edges = control_edges(records, source)
    lines = [f'.format {FORMAT}', f'.encoding {encoding}', f'.symbol_encoding {DEFAULT_CODEC}',
             '.source ' + quote(source.encode('utf-8'), 'utf-8')]
    for field, value in (('scene', scene), ('voice_archive', voice)):
        name, _, padding = value.partition(b'\0')
        if not padding or not any(padding):
            if len(name) < 32:
                lines.append(f'.{field} ' + quote(name, DEFAULT_CODEC))
                continue
        lines.append(f'.{field}_field ' + quote(value, DEFAULT_CODEC))
    lines.append('.code')
    labels = {label_for(0)}
    for targets in edges.values():
        labels.update(target for target in targets if target.startswith('loc_'))
    warnings = []
    for index, inst in enumerate(records):
        label = label_for(index)
        if label in labels:
            lines.extend(['', f'{label}:'])
        op = inst.words[0]
        spec = inst.spec
        variant = variant_name(inst)
        operands = [spec.mnemonic + (f'.{variant}' if variant else '')]
        payload = spec.payload
        consumed = set()
        if payload:
            consumed.add(1)
        if payload == 'dialogue':
            consumed.update((2, 3))
            boundary = inst.words[2]
            if boundary:
                operands.append('name=' + quote(inst.data[:boundary], encoding, display=True))
            operands.append('text=' + quote(inst.data[boundary:], encoding, display=True))
            if len(inst.data[boundary:]) % 2:
                warnings.append(f'{source} record {index}: odd original display length at 0x{inst.offset:X}')
        elif payload in ('text', 'title'):
            operands.append(payload + '=' + quote(inst.data, encoding, display=True))
        elif payload == 'symbol':
            explicit_symbol = True
            if op == 10 and edges[index][0] != 'unresolved':
                target = int(edges[index][0][4:], 16)
                explicit_symbol = records[target].data != inst.data
            if explicit_symbol:
                operands.append('symbol=' + quote(inst.data, DEFAULT_CODEC))
        if spec.variant == 'arithmetic':
            consumed.add(4)
        if spec.variant == 'comparison':
            consumed.add(3)
        if op == 34:
            consumed.add(2)
        if op in (29, 30):
            consumed.add(1)
        for slot, word in enumerate(inst.words[1:], 1):
            if slot in consumed:
                continue
            field = spec.fields[slot - 1] if slot <= len(spec.fields) else '-'
            if field != '-':
                operands.append(f'{field}={word}')
            elif word:
                operands.append(f'w{slot}={word}')
        targets = edges.get(index, ())
        if op in (11, 13):
            targets = (external_target(inst, catalog, complete=complete),)
        if targets:
            operands.append('target=' + ','.join(targets))
            if any(target in ('unresolved', '@missing::entry', '@external::entry') for target in targets):
                warnings.append(f'{source} record {index} at 0x{inst.offset:X}: {spec.mnemonic} {targets[0]}')
        lines.append('    ' + ' '.join(operands))
    if label_for(len(records)) in labels:
        lines.extend(['', f'{label_for(len(records))}:'])
    lines.append('.end_code')
    return ('\n'.join(lines) + '\n').encode('utf-8'), warnings


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('input', nargs='+', type=Path, help='decrypted script file or directory')
    parser.add_argument('-o', type=Path, help='output file or directory')
    parser.add_argument('--encoding', default=DEFAULT_CODEC, help='input display and symbol encoding')
    args = parser.parse_args()
    current = ''
    try:
        encoding = valid_codec(args.encoding)
        jobs = paths_for(args.input, args.o, assemble=False)
        catalog_files = {item for item, _ in jobs}
        for parent in {path.parent for path, _ in jobs}:
            catalog_files.update(item for item in parent.iterdir()
                                 if item.is_file() and SCENE_FILE.fullmatch(item.name))
        headers = []
        for item in catalog_files:
            with item.open('rb') as stream:
                header = stream.read(HEADER.size)
            if len(header) == HEADER.size:
                headers.append((item.name, header[:32]))
        catalog = build_catalog(headers)
        complete = len(headers) > 1
        results, warnings = [], []
        for source, output in jobs:
            current = str(source)
            scene, voice, records = read_scene(source.read_bytes())
            data, notes = render_scene(source.name, scene, voice, records, encoding, catalog, complete)
            results.append((output, data))
            warnings.extend(notes)
        write_outputs(results)
    except (OSError, ValueError) as exc:
        parser.exit(1, f'disassembler: {current}: {exc}\n')
    for note in warnings:
        print(f'warning: {note}', file=sys.stderr)
    print(f'Disassembled {len(results)} script(s) to UTF-8 assembly.')


if __name__ == '__main__':
    main()
