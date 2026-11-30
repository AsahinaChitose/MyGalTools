#!/usr/bin/env python3
"""Assemble UTF-8 ScrCore semantic assembly into a rebuilt SCO file."""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
import hashlib
import re
import sys
import unicodedata

from opcodelist import (
    FORMAT, IDENTIFIER, LOCAL_LIMIT, MAX_GLOBALS, MNEMONICS, UINT_MAX, Sco, ScoError,
    atomic_write, canonical_codec, canonical_mnemonic, check_record, cli_parser, jobs, lib_id, pool_id,
    resolve_opcode, text_id, uint, visible, write_sco,
)

ATOM = re.compile(r'[^\s";]+')
BYTE_LIST = re.compile(r"[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2})*\Z")
SLOT = re.compile(r"(local|global)\[([0-9]+)\]\Z")
HALFWIDTH_KANA = re.compile(r"[\uFF61-\uFF9F]+")
GBK_REPLACEMENTS = {"・": "·", "♪": "☆"}


@dataclass(frozen=True)
class Literal:
    parts: tuple[str | bytes, ...]


def quoted(line, start):
    fragments = []
    chars = []
    pos = start + 1

    def flush():
        if chars:
            fragments.append("".join(chars))
            chars.clear()

    while pos < len(line):
        char = line[pos]
        if char == '"':
            flush()
            return Literal(tuple(fragments)), pos + 1
        if char == "\\":
            if pos + 1 >= len(line):
                raise ScoError("unfinished string escape")
            escaped = line[pos + 1]
            if escaped == "n":
                flush()
                fragments.append(b"\n")
            elif escaped in '\\"{}':
                chars.append(escaped)
            else:
                raise ScoError(f"invalid escape \\{escaped}; use {{{{XX}}}} for byte values")
            pos += 2
        elif line.startswith("{{", pos):
            end = line.find("}}", pos + 2)
            payload = line[pos + 2:end] if end >= 0 else ""
            if not BYTE_LIST.fullmatch(payload):
                raise ScoError(f"invalid byte placeholder at column {pos+1}; expected {{{{XX:XX}}}}")
            flush()
            fragments.append(bytes.fromhex(payload.replace(":", " ")))
            pos = end + 2
        elif line.startswith("}}", pos):
            raise ScoError(f"unmatched placeholder close at column {pos+1}; escape literal braces")
        else:
            if not visible(char):
                raise ScoError(f"non-display character U+{ord(char):04X}; use a byte placeholder")
            chars.append(char)
            pos += 1
    raise ScoError("unterminated quoted string")


def lex(line):
    tokens = []
    pos = 0
    while pos < len(line):
        char = line[pos]
        if char.isspace():
            pos += 1
        elif char == ";":
            break
        elif char == '"':
            token, pos = quoted(line, pos)
            if pos < len(line) and line[pos] != ";" and not line[pos].isspace():
                raise ScoError("expected whitespace or comment after literal")
            tokens.append(token)
        else:
            atom = ATOM.match(line, pos)
            tokens.append(atom.group())
            pos = atom.end()
            if pos < len(line) and line[pos] == '"':
                raise ScoError("expected whitespace before literal")
    return tokens


def identifier(value):
    if not isinstance(value, str) or not IDENTIFIER.fullmatch(value):
        raise ScoError(f"invalid symbol: {value!r}")
    return value


def symbol(value):
    if not isinstance(value, str) or value.count("::") != 1:
        raise ScoError(f"expected module::symbol, got {value!r}")
    dll, name = value.split("::")
    return pool_id(dll, "lib_"), identifier(name)


def bare(value):
    if not isinstance(value, str):
        raise ScoError("expected an unquoted token")
    return value


def literal(value):
    if not isinstance(value, Literal):
        raise ScoError("expected a double-quoted literal")
    return value


def require(args, count, syntax):
    if len(args) != count:
        raise ScoError(f"expected {syntax}")


def option(token, key):
    if not token.startswith(key + "="):
        raise ScoError(f"expected {key}=N, got {token!r}")
    return token[len(key) + 1:]


def constant(token):
    if token.startswith("-"):
        return (-uint(token[1:], "negative i32 magnitude", 0x80000000)) & UINT_MAX
    return uint(token, "positive i32", 0x7FFFFFFF)


def assemble_instruction(tokens, labels, exports):
    name, *args = tokens
    mnemonic = canonical_mnemonic(name) if isinstance(name, str) else None
    if mnemonic not in MNEMONICS:
        raise ScoError(f"unknown mnemonic {name!r}")
    op, variant = MNEMONICS[mnemonic]
    kinds = tuple(p.kind for p in variant.operands or op.operands)
    fields = [0, 0]
    text_reference = None
    i = 0

    def take():
        nonlocal i
        if i == len(args):
            raise ScoError(f"missing operand for {name}")
        i += 1
        return args[i - 1]

    if kinds[0] == "ordinal":
        dll, proc = symbol(take())
        if proc.startswith("ordinal_"):
            ordinal = uint(proc[len("ordinal_"):], "PE ordinal", 0xFFFF)
        else:
            try:
                ordinal = exports[dll, proc]
            except KeyError as exc:
                raise ScoError(f"unresolved export {lib_id(dll)}::{proc}; add .export or use a verified ordinal") from exc
        fields = [ordinal, dll]
    else:
        for j, kind in enumerate(kinds):
            if j == variant.field and variant.value is not None:
                fields[j] = variant.value
                continue
            if kind == "unused":
                key = f"unused_{'ab'[j]}="
                if i < len(args) and isinstance(args[i], str) and args[i].startswith(key):
                    fields[j] = uint(take()[len(key):], key[:-1])
                continue
            tok = bare(take())
            if kind == "label":
                try:
                    fields[j] = labels[identifier(tok)]
                except KeyError as exc:
                    raise ScoError(f"undefined label {tok}") from exc
            elif kind == "frame":
                fields[j] = uint(option(tok, "frame"), "frame slots", LOCAL_LIMIT - 1)
            elif kind == "bool_push":
                if tok in ("NO_PUSH", "PUSH_BOOL"):
                    fields[j] = int(tok == "PUSH_BOOL")
                else:
                    fields[j] = uint(option(tok, "PUSH_BOOL"), "branch flag")
                    if not fields[j]:
                        raise ScoError("PUSH_BOOL=0 is not a push; use NO_PUSH")
            elif kind == "slot":
                match = SLOT.fullmatch(tok)
                if not match:
                    raise ScoError(f"expected local[N] or global[N], got {tok!r}")
                scope, index = match.groups()
                fields[j] = uint(index, "slot", LOCAL_LIMIT - 1 if scope == "local" else 0x7FFFFFFF - LOCAL_LIMIT)
                if scope == "global":
                    fields[j] += LOCAL_LIMIT
            elif kind == "address_mode":
                fields[j] = uint(option(tok, "mode"), "address mode")
            elif kind == "i32":
                fields[j] = constant(tok)
            elif kind == "text_id":
                fields[j] = pool_id(tok, "text_")
                value = literal(take()) if i < len(args) else None
                text_reference = fields[j], value
            else:
                raise AssertionError(f"unparsed operand kind {kind}")
    if i != len(args):
        raise ScoError(f"unexpected extra operand for {name}: {args[i]!r}")
    record = (op.bytecode, *fields)
    if resolve_opcode(*record)[1] != variant:
        raise ScoError(f"operands select a different variant than {name}")
    return record, text_reference


def parse_assembly(source):
    header, modules, exports, labels, extra_text, shared = {}, {}, {}, {}, {}, {}
    instructions = []
    state = "header"
    for lineno, line in enumerate(source.split("\n"), 1):
        try:
            tokens = lex(line)
            if not tokens:
                continue
            head, *args = tokens
            head = bare(head)
            if head.startswith("."):
                if head == ".code" and state == "header":
                    require(args, 0, ".code")
                    state = "code"
                elif head == ".end_code" and state == "code":
                    require(args, 0, ".end_code")
                    state = "tail"
                elif head in {".format", ".encoding", ".source_size", ".source_text_count", ".source_sha256", ".globals", ".entry"} and state == "header":
                    require(args, 1, f"{head} VALUE")
                    if head in header:
                        raise ScoError(f"duplicate {head}")
                    header[head] = bare(args[0])
                elif head == ".module" and state == "header":
                    require(args, 2, ".module lib_NN \"filename\"")
                    key = pool_id(bare(args[0]), "lib_")
                    if key in modules:
                        raise ScoError(f"duplicate module {lib_id(key)}")
                    modules[key] = literal(args[1]), lineno
                elif head == ".export" and state == "header":
                    require(args, 2, ".export lib_NN::name ORDINAL")
                    key = symbol(args[0])
                    if key in exports or key[1].startswith("ordinal_"):
                        raise ScoError(f"duplicate export or reserved symbol: {args[0]}")
                    value = uint(bare(args[1]), "PE ordinal", 0xFFFF)
                    if value == 0:
                        raise ScoError("PE ordinal must be nonzero")
                    exports[key] = value
                elif head in {".text", ".shared"} and state == "tail":
                    require(args, 2, f'{head} text_NNNNNN "value"')
                    key = pool_id(bare(args[0]), "text_")
                    dest = extra_text if head == ".text" else shared
                    if key in dest:
                        raise ScoError(f"duplicate {head} definition for {text_id(key)}")
                    dest[key] = literal(args[1]), lineno
                else:
                    raise ScoError(f"unexpected or misplaced directive {head} in {state}")
            elif state != "code":
                raise ScoError("instructions and labels must be between .code and .end_code")
            elif head.endswith(":"):
                require(args, 0, "label:")
                label = identifier(head[:-1])
                if label in labels:
                    raise ScoError(f"duplicate label {label}")
                labels[label] = len(instructions)
            else:
                instructions.append((lineno, tokens))
        except ScoError as exc:
            raise ScoError(f"line {lineno}: {exc}") from exc
    if state != "tail" or not instructions:
        raise ScoError("missing .code/.end_code or empty code section")
    for key in (".format", ".encoding", ".globals", ".entry"):
        if key not in header:
            raise ScoError(f"missing {key}")
    if header[".format"] != FORMAT:
        raise ScoError(f"unsupported format: {header['.format']!r}")
    if header[".entry"] not in labels:
        raise ScoError(f"undefined entry label {header['.entry']}")
    for label, pc in labels.items():
        if pc >= len(instructions):
            raise ScoError(f"label {label} is outside the instruction stream")
    for dll, export in exports:
        if dll not in modules:
            raise ScoError(f"export {lib_id(dll)}::{export} references an undefined module")
    return header, modules, exports, labels, extra_text, shared, instructions


class EncodingReport:
    def __init__(self):
        self.folds = defaultdict(set)
        self.raw = set()

    def lines(self):
        for (old, new), items in sorted(self.folds.items()):
            yield f"GBK compatibility {old!r} -> {new!r}: {', '.join(sorted(items))}"
        if self.raw:
            yield f"non-ASCII raw byte placeholders preserved (not language text): {', '.join(sorted(self.raw))}"


def encode_literal(value, src_codec, dest_codec, strict, item, report):
    result = bytearray()
    for part in value.parts:
        if isinstance(part, bytes):
            if src_codec != dest_codec and not part.isascii():
                # A visible, noncanonical spelling is lossless as raw bytes in the
                # source codec, but must become Unicode before target transcoding.
                try:
                    decoded = part.decode(src_codec)
                    alias = len(decoded) == 1 and visible(decoded) and decoded.encode(src_codec) != part
                except UnicodeError:
                    alias = False
                if alias:
                    part = decoded
                else:
                    report.raw.add(item)
            if isinstance(part, bytes):
                result.extend(part)
                continue
        try:
            result.extend(part.encode(dest_codec))
        except UnicodeEncodeError:
            if dest_codec == "gbk" and not strict:
                def kana(match):
                    raw = match.group()
                    norm = unicodedata.normalize("NFKC", raw)
                    norm = "".join(GBK_REPLACEMENTS.get(ch, ch) for ch in norm)
                    if norm != raw:
                        report.folds[raw, norm].add(item)
                    return norm
                part = HALFWIDTH_KANA.sub(kana, part)
                for old, new in GBK_REPLACEMENTS.items():
                    if old in part:
                        report.folds[old, new].add(item)
                        part = part.replace(old, new)
            try:
                result.extend(part.encode(dest_codec))
            except UnicodeEncodeError as exc:
                chars = " ".join(f"U+{ord(ch):04X} {ch!r}" for ch in part[exc.start:exc.end])
                raise ScoError(f"{item}: cannot encode {chars} as {dest_codec}") from exc
    return bytes(result)


def ordered_keys(mapping, name):
    for expected, found in enumerate(sorted(mapping)):
        if found != expected:
            raise ScoError(f"missing {name} index {expected}; next declared index is {found}")
        yield found


def assemble(source, encoding=None, strict=False, verify_original=False):
    header, module_defs, exports, labels, extra_text, shared, instructions = parse_assembly(source)
    source_codec = canonical_codec(header[".encoding"])
    target_codec = canonical_codec(encoding) if encoding else source_codec
    globals_count = uint(header[".globals"], "global count", MAX_GLOBALS)
    entry = labels[header[".entry"]]
    notes = EncodingReport()
    modules = []
    for index in ordered_keys(module_defs, "module"):
        value, line = module_defs[index]
        modules.append(encode_literal(value, source_codec, source_codec, True, f"{lib_id(index)} line {line}", notes))

    code, definitions = [], defaultdict(list)
    for index, definition in extra_text.items():
        definitions[index].append(definition)
    for line, tokens in instructions:
        try:
            record, ref = assemble_instruction(tokens, labels, exports)
            if ref is not None:
                index, value = ref
                definitions[index].append((value, line))
            code.append(record)
        except ScoError as exc:
            raise ScoError(f"line {line}: {exc}") from exc
    for index in shared:
        if index not in definitions:
            raise ScoError(f"orphan .shared baseline for {text_id(index)}; use .text to preserve a pool-only entry")

    original_text_count = header.get(".source_text_count")
    if original_text_count is not None and len(definitions) < uint(original_text_count, "original text count"):
        raise ScoError("lost original text pool entries; retain unused IDs as .text directives")
    strings = []
    for index in ordered_keys(definitions, "text"):
        opts = definitions[index]
        baseline = shared[index][0] if index in shared else None
        distinct = {value: line for value, line in opts if value is not None}
        # .shared is original input, not an overriding definition: one distinct
        # content edit fans out to all references, conflicting edits are errors.
        if baseline is not None:
            distinct.pop(baseline, None)
        if len(distinct) > 1:
            lines = ", ".join(map(str, sorted(distinct.values())))
            raise ScoError(f"conflicting values for {text_id(index)} (lines {lines}); edit one, make them agree, or allocate a new ID")
        if distinct:
            value, line = next(iter(distinct.items()))
        elif baseline is not None:
            value, line = shared[index]
        else:
            raise ScoError(f"line {opts[0][1]}: no value defined for {text_id(index)}")
        strings.append(encode_literal(value, source_codec, target_codec, strict, f"{text_id(index)} line {line}", notes))

    for (line, _), record in zip(instructions, code):
        try:
            check_record(record, len(code), globals_count, len(strings), len(modules))
        except ScoError as exc:
            raise ScoError(f"line {line}: {exc}") from exc

    data = write_sco(Sco(entry, globals_count, tuple(code), tuple(strings), tuple(modules)))
    expected = header.get(".source_sha256")
    size_str = header.get(".source_size")
    if (expected is None) != (size_str is None):
        raise ScoError(".source_size and .source_sha256 must be declared together")
    if expected is not None and not re.fullmatch(r"[0-9a-fA-F]{64}", expected):
        raise ScoError("invalid .source_sha256")
    size = uint(size_str, "source size", (1 << 64) - 1) if size_str is not None else None
    digest = hashlib.sha256(data).hexdigest()
    matches = size == len(data) and expected is not None and expected.lower() == digest
    if verify_original and not matches:
        raise ScoError(f"original verification failed: expected {expected or 'no SHA-256'}, built {digest}")
    return data, target_codec, matches, digest, notes


def main(argv=None):
    parser = cli_parser(__doc__, assembling=True)
    args = parser.parse_args(argv)
    try:
        operations = jobs(args, assembling=True)
    except (ScoError, OSError) as exc:
        parser.exit(1, f"error: {exc}\n")
    for src, dest in operations:
        try:
            data, encoding, matches, digest, notes = assemble(src.read_text(encoding="utf-8-sig"), args.encoding,
                                                             args.strict_encoding, args.verify_original)
            atomic_write(dest, data, args.force)
            for note in notes.lines():
                print(f"warning: {src}: {note}", file=sys.stderr)
            print(f"{src} -> {dest} [{encoding}; {len(data):,} B; {'original verified' if matches else 'rebuilt'}; SHA-256 {digest}]")
        except (ScoError, OSError, UnicodeError) as exc:
            parser.exit(1, f"error: {src}: {exc}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
