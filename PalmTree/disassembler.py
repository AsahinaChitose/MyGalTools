#!/usr/bin/env python3
"""Disassemble ScrCore .sco to editable, layout-preserving UTF-8 assembly."""
from __future__ import annotations

from collections import Counter, defaultdict
import hashlib
import io
import json
from pathlib import Path
import sys

from opcodelist import (
    CODEC_WIDTH, DEFAULT_ENCODING, FORMAT, IDENTIFIER, LOCAL_LIMIT, OPCODES, PUSH_NAME,
    ScoError, atomic_write, canonical_codec, cli_parser, jobs, lib_id, loc,
    read_sco, resolve_opcode, text_id, visible,
)


def format_literal(raw, codec):
    parts = ['"']
    start = 0
    while start < len(raw):
        for end in range(start + 1, min(len(raw), start + CODEC_WIDTH[codec]) + 1):
            chunk = raw[start:end]
            try:
                char = chunk.decode(codec)
            except UnicodeDecodeError:
                continue
            if len(char) != 1:
                continue
            try:
                reversible = char.encode(codec) == chunk
            except UnicodeEncodeError:
                reversible = False
            if not visible(char) or not reversible:
                parts.append("{{" + chunk.hex(":").upper() + "}}")
            else:
                if char in '\\"{}':
                    parts.append("\\")
                parts.append(char)
            start = end
            break
        else:
            parts.append(f"{{{{{raw[start]:02X}}}}}")
            start += 1
    parts.append('"')
    return "".join(parts)


def export_names(src, module):
    """Optional, local IDA export map; never used to infer ordinal values."""
    filename = module.decode("ascii", errors="replace")
    stem = Path(filename).stem
    if not IDENTIFIER.fullmatch(stem) or filename.lower() != stem.lower() + ".dll":
        return {}
    root = Path(__file__).resolve().parent.parent.parent
    for folder in (src.parent / "ida-metadata", src.parent / "exe" / "ida-metadata",
                   root / "exe" / "ida-metadata"):
        path = folder / f"{stem}.json"
        if not path.is_file():
            continue
        report = json.loads(path.read_text(encoding="utf-8-sig"))
        if str(report.get("input", "")).lower() != filename.lower():
            raise ScoError(f"module metadata does not match {filename}: {path}")
        entries = [(e["ordinal"], e["name"]) for e in report["exports_and_entries"]
                   if isinstance(e.get("name"), str) and IDENTIFIER.fullmatch(e["name"])
                   and not e["name"].startswith("ordinal_") and 1 <= e["ordinal"] <= 0xFFFF]
        counts = Counter(name for _, name in entries)
        return {ordinal: name for ordinal, name in entries if counts[name] == 1}
    return {}


def render_record(record, literals, exports, *, speaker_name=False):
    spec, variant = resolve_opcode(*record)
    kinds = tuple(p.kind for p in (variant.operands or spec.operands))
    _, a, b = record
    args = []
    if kinds[0] == "ordinal":
        args.append(f"{lib_id(b)}::{exports.get((b, a), f'ordinal_{a}')}")
    else:
        for i, (kind, value) in enumerate(zip(kinds, (a, b))):
            if kind == "unused":
                if value:
                    args.append(f"unused_{'ab'[i]}=0x{value:X}")
            elif variant.field == i and variant.value is not None:
                continue
            elif kind == "slot":
                args.append(f"local[{value}]" if value < LOCAL_LIMIT else f"global[{value-LOCAL_LIMIT}]")
            elif kind == "address_mode":
                args.append(f"mode={value}")
            elif kind == "i32":
                args.append(str(value if value < 0x80000000 else value - 0x100000000))
            elif kind == "text_id":
                args.extend((text_id(value), literals[value]))
            elif kind == "label":
                args.append(loc(value))
            elif kind == "frame":
                args.append(f"frame={value}")
            elif kind == "bool_push":
                args.append({0: "NO_PUSH", 1: "PUSH_BOOL"}.get(value, f"PUSH_BOOL={value}"))
            else:
                raise AssertionError(f"unformatted operand kind: {kind}")
    mnemonic = PUSH_NAME if speaker_name else variant.mnemonic
    return f"    {mnemonic:<20} {' '.join(args)}".rstrip()


def name_argument_sites(sco, labels):
    """Find the inline argument to this game's verified speaker setter.

    Match instructions and the standard.dll ordinal, not offsets, pool IDs,
    exported symbol names, the language of the string, or its length.
    """
    standard = {index for index, module in enumerate(sco.modules)
                if module.lower() == b"standard.dll"}
    if not standard:
        return set()

    code = sco.code
    name_slot = LOCAL_LIMIT + 72
    setter_prefix = (
        (0x01, name_slot, 1),  # _ADDR.VAR global[72]
        (0x00, 0, 1),          # _LOAD.VAR local[0]
        (0x04, 0, 0),          # _ASGN
        (0x03, 0, 0),          # _POP
        (0x01, name_slot, 1),
    )
    setter_tail = ((0x03, 0, 0), (0x02, 1, 0), (0x0C, 0, 0))  # _POP, push 0, _RET
    setters = set()
    for pc in labels:
        if pc + 11 > len(code) or code[pc:pc + 5] != setter_prefix:
            continue
        newline, count, cat = code[pc + 5:pc + 8]
        if (newline[:2] == (0x02, 2) and sco.texts[newline[2]] == b"\n"
                and count == (0x02, 1, 2)  # _PUSH.CONSTANT 2
                and cat[:2] == (0x14, 63) and cat[2] in standard  # standard!str_cat
                and code[pc + 8:pc + 11] == setter_tail):
            setters.add(pc)
    if not setters:
        return set()

    # Only a direct, single literal argument in the same basic block is safe
    # to label. A dynamically loaded name or an alternate branch stays native.
    return {pc - 2 for pc, (op, target, frame) in enumerate(code)
            if op == 0x10 and target in setters and frame == 1 and pc >= 2
            and pc not in labels and pc - 1 not in labels
            and code[pc - 1] == (0x02, 1, 1) and code[pc - 2][:2] == (0x02, 2)}


def disassemble(src, codec, *, mark_names=True):
    data = src.read_bytes()
    sco = read_sco(data)
    labels = {0, sco.entry}
    references = Counter()
    export_sets = defaultdict(set)
    for op, a, b in sco.code:
        spec = OPCODES[op]
        if spec.operands[0].kind == "label":
            labels.add(a)
        elif spec.operands[0].kind == "ordinal":
            export_sets[b].add(a)
        elif spec.operands[0].kind == "literal_type" and resolve_opcode(op, a, b)[1].operands[1].kind == "text_id":
            references[b] += 1
    name_sites = name_argument_sites(sco, labels) if mark_names else set()
    literals = [format_literal(payload, codec) for payload in sco.texts]
    exports = {}
    output = io.StringIO()
    def line(s=""):
        output.write(s + "\n")

    line("; ScrCore SCO | Semantic assembly (UTF-8)")
    if name_sites:
        line(f"; {PUSH_NAME} marks verified speaker-name arguments; otherwise, strings use _PUSH.STRING.")
    else:
        line("; Edit the quoted text on _PUSH.STRING lines; text IDs are pool identities.")
    line("; Branch labels refer to VM instructions. Native x86 addresses are not used here.")
    line()
    line(f".format {FORMAT}")
    line(f".encoding {codec}")
    line(f".source_size {len(data)}")
    line(f".source_text_count {len(sco.texts)}")
    line(f".source_sha256 {hashlib.sha256(data).hexdigest()}")
    line(f".globals {sco.globals_count}")
    line(f".entry {loc(sco.entry)}")

    if sco.modules:
        line()
        line("; Imported DLLs and named exports (on disk, calls store the ordinal).")
        for i, module in enumerate(sco.modules):
            line(f".module {lib_id(i)} {format_literal(module, codec)}")
            names = export_names(src, module) if export_sets[i] else {}
            for ordinal in sorted(export_sets[i]):
                if ordinal in names:
                    name = exports[i, ordinal] = names[ordinal]
                    line(f".export {lib_id(i)}::{name} {ordinal}")

    line()
    line(".code")
    for pc, record in enumerate(sco.code):
        if pc in labels:
            line()
            line(f"{loc(pc)}:")
        line(render_record(record, literals, exports, speaker_name=pc in name_sites))
    line(".end_code")
    for kind, title, values in (
        ("text", "Unreferenced pool entries (kept in original ID order).",
         [i for i in range(len(literals)) if not references[i]]),
        ("shared", "Original values for shared IDs: edit the instruction(s), not these baselines.",
         sorted(i for i, count in references.items() if count > 1)),
    ):
        if values:
            line()
            line("; " + title)
            for i in values:
                line(f".{kind} {text_id(i)} {literals[i]}")
    return output.getvalue().encode("utf-8"), sco


def main(argv=None):
    parser = cli_parser(__doc__)
    parser.add_argument("--no-name-markers", action="store_true",
                        help="use the original _PUSH.STRING spelling even for known speaker names")
    args = parser.parse_args(argv)
    try:
        codec = canonical_codec(args.encoding or DEFAULT_ENCODING)
        operations = jobs(args)
    except (ScoError, OSError) as exc:
        parser.exit(1, f"error: {exc}\n")
    for src, dest in operations:
        try:
            data, sco = disassemble(src, codec, mark_names=not args.no_name_markers)
            atomic_write(dest, data, args.force)
            print(f"{src} -> {dest} [{codec}; {len(sco.code):,} instructions, {len(sco.texts):,} strings]")
        except (ScoError, OSError, UnicodeError, KeyError, TypeError, json.JSONDecodeError) as exc:
            parser.exit(1, f"error: {src}: {exc}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
