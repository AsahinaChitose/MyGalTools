#!/usr/bin/env python3
"""Extract and inject RPG Maker MZ text with reversible metadata (format V7).

Extracts Show Text (101/401), Scroll Text (105/405), Actors.json names, and
explicitly recognized player-visible plugin-command arguments. Actor macros
and reversible edge wrappers are restored during injection. Source hashes,
IDs, controls and locations are validated before target JSON strings are
patched in a separate folder. Original data files are never modified.
"""
from __future__ import annotations

import argparse
from collections import Counter
import copy
from hashlib import sha256
import json
from pathlib import Path
import re
import sys
import unicodedata
from typing import Any, Iterator

FORMAT = "RPGMZ_EVENT_TEXT_V7"
LEGACY_FORMATS = {
    "RPGMZ_EVENT_TEXT_V1", "RPGMZ_EVENT_TEXT_V2", "RPGMZ_EVENT_TEXT_V3",
    "RPGMZ_EVENT_TEXT_V4", "RPGMZ_EVENT_TEXT_V5", "RPGMZ_EVENT_TEXT_V6", FORMAT,
}
VERSION = 7
BODY_COMMANDS = {101: 401, 105: 405}
# Only arguments confirmed by the bundled plugin implementation to be shown
# to players belong here. Do not infer translatable text from arbitrary strings
# in plugin-command parameters (many are IDs, resource names, or settings).
PLUGIN_TEXT_FIELDS = {
    ("DestinationWindow", "SET_DESTINATION"): ("destination",),
}
ESCAPE_RE = re.compile(r"\\\\|\\N(?:\[[^\]]*\]|[^\s\\]+)|\\[A-Za-z]+(?:\[[^\]]*\])?|\\[.!|^><{}$]")
ACTOR_CODE_RE = re.compile(r"\\N\[(\d+)\]")
BOM_UTF8 = b"\xef\xbb\xbf"


class ToolError(Exception):
    """Input, validation, or output could not be safely processed."""


def unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ToolError(f"duplicate JSON key: {key!r}")
        result[key] = value
    return result


def decode_json_bytes(raw: bytes, label: str) -> tuple[Any, str, bool]:
    has_bom = raw.startswith(BOM_UTF8)
    encoding = "utf-8-sig" if has_bom else "utf-8"
    try:
        text = raw.decode(encoding)
        obj = json.loads(text, object_pairs_hook=unique_object)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ToolError(f"{label}: invalid UTF-8 JSON: {exc}") from exc
    return obj, text, has_bom


def load_json(path: Path) -> tuple[Any, bytes, str]:
    raw = path.read_bytes()
    obj, _text, has_bom = decode_json_bytes(raw, str(path))
    return obj, raw, ("utf-8-sig" if has_bom else "utf-8")


def read_json(path: Path) -> Any:
    raw = path.read_bytes()
    obj, _text, _has_bom = decode_json_bytes(raw, str(path))
    return obj


def dump_json(obj: Any) -> bytes:
    try:
        return (json.dumps(obj, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ToolError(f"cannot encode output JSON as UTF-8: {exc}") from exc


def pointer(tokens: tuple[str, ...] | list[str]) -> str:
    def escape(token: str) -> str:
        return token.replace("~", "~0").replace("/", "~1")
    return "/" + "/".join(escape(token) for token in tokens)


def pointer_tokens(value: str) -> list[str]:
    if value == "":
        return []
    if not value.startswith("/"):
        raise ToolError(f"invalid JSON Pointer: {value!r}")
    return [part.replace("~1", "/").replace("~0", "~") for part in value[1:].split("/")]


def get_at_pointer(root: Any, path: str) -> Any:
    current = root
    for token in pointer_tokens(path):
        try:
            if isinstance(current, list):
                current = current[int(token)]
            elif isinstance(current, dict):
                current = current[token]
            else:
                raise ToolError(f"JSON Pointer traverses a scalar at {path!r}")
        except (KeyError, IndexError, ValueError) as exc:
            raise ToolError(f"JSON Pointer does not exist: {path!r}") from exc
    return current


def set_at_pointer(root: Any, path: str, value: Any) -> None:
    tokens = pointer_tokens(path)
    if not tokens:
        raise ToolError("refusing to replace the JSON root")
    parent = root
    for token in tokens[:-1]:
        parent = parent[int(token)] if isinstance(parent, list) else parent[token]
    final = tokens[-1]
    if isinstance(parent, list):
        parent[int(final)] = value
    elif isinstance(parent, dict):
        parent[final] = value
    else:
        raise ToolError(f"JSON Pointer parent is not a container: {path!r}")


def escape_tokens(text: str) -> list[str]:
    return [match.group(0) for match in ESCAPE_RE.finditer(text)]

def expand_actor_codes(text: str, actor_names: dict[int, str]) -> tuple[str, list[dict[str, Any]], list[str]]:
    """Expand only RPG Maker actor-name codes, retaining a reversible occurrence map."""
    references: list[dict[str, Any]] = []
    unresolved: list[str] = []

    def replace(match: re.Match[str]) -> str:
        actor_id = int(match.group(1))
        actor_name = actor_names.get(actor_id)
        if not actor_name:
            unresolved.append(match.group(0))
            return match.group(0)
        references.append({"actor_id": actor_id, "code": match.group(0), "source_name": actor_name})
        return actor_name

    return ACTOR_CODE_RE.sub(replace, text), references, unresolved

def is_edge_symbol(char: str) -> bool:
    return char.isspace() or unicodedata.category(char)[0] in {"P", "S"}

def trim_line_edges(text: str, actor_names: dict[int, str]) -> tuple[str, str, str]:
    """Separate reversible edge formatting from the translatable line body.

    Punctuation-only lines such as ``……。`` are prose and stay translatable.
    A line made only of wrappers/symbols is kept in metadata and may have an
    empty core; all cuts are exact slices of the source string.
    """
    escapes = list(ESCAPE_RE.finditer(text))
    starts = {match.start(): match for match in escapes}
    ends = {match.end(): match for match in escapes}

    def actor_name_token(match: re.Match[str]) -> bool:
        actor = ACTOR_CODE_RE.fullmatch(match.group(0))
        return bool(actor and actor_names.get(int(actor.group(1))))

    visible: list[str] = []
    cursor = 0
    for match in escapes:
        visible.extend(text[cursor:match.start()])
        if actor_name_token(match):
            visible.extend(match.group(0))
        cursor = match.end()
    visible.extend(text[cursor:])
    punctuation_only = (
        any(unicodedata.category(ch)[0] == "P" for ch in visible)
        and all(ch.isspace() or unicodedata.category(ch)[0] in {"P", "S"} for ch in visible)
    )
    if punctuation_only:
        start, end = 0, len(text)
        while start < end:
            if text[start].isspace():
                start += 1
                continue
            match = starts.get(start)
            if match is not None and not actor_name_token(match):
                start = match.end()
                continue
            break
        while end > start:
            if text[end - 1].isspace():
                end -= 1
                continue
            match = ends.get(end)
            if match is not None and not actor_name_token(match):
                end = match.start()
                continue
            break
        return text[:start], text[start:end], text[end:]

    start = 0
    while start < len(text):
        if text[start].isspace():
            start += 1
            continue
        match = starts.get(start)
        if match is not None:
            if actor_name_token(match):
                break
            start = match.end()
            continue
        if is_edge_symbol(text[start]):
            start += 1
            continue
        break

    end = len(text)
    while end > start:
        match = ends.get(end)
        if match is not None:
            if actor_name_token(match):
                break
            end = match.start()
            continue
        if text[end - 1].isspace() or unicodedata.category(text[end - 1])[0] in {"P", "S"}:
            end -= 1
            continue
        break

    # Keep ordinary sentence punctuation (e.g. 「本当？」) while allowing
    # symbols/blank padding adjacent to edge control codes to be wrappers.
    if start < len(text) and not escape_tokens(text[:start]):
        start = 0
        while start < len(text) and (text[start].isspace() or unicodedata.category(text[start])[0] == "S"):
            start += 1
    if end > 0 and not escape_tokens(text[end:]):
        end = len(text)
        while end > start and (text[end - 1].isspace() or unicodedata.category(text[end - 1])[0] == "S"):
            end -= 1
    return text[:start], text[start:end], text[end:]

def trim_speaker_prefix(text: str) -> tuple[str, str, str]:
    """Hide the game\'s literal speaker marker ``\\N`` but not an actor code ``\\N[n]``."""
    if text.startswith("\\N") and not text.startswith("\\N["):
        return "\\N", text[2:], ""
    return "", text, ""

def actor_table_info(path: Path | None, base: Path) -> dict[str, Any] | None:
    if path is None:
        return None
    raw = path.read_bytes()
    try:
        relative = path.resolve().relative_to(base.resolve()).as_posix()
    except ValueError:
        relative = path.name
    return {"source_file": relative, "source_sha256": sha256(raw).hexdigest(), "source_size": len(raw)}

def read_actor_names(path: Path | None) -> dict[int, str]:
    if path is None:
        return {}
    root = read_json(path)
    if not isinstance(root, list):
        raise ToolError(f"{path}: Actors.json root must be an array")
    names: dict[int, str] = {}
    for index, actor in enumerate(root):
        if not isinstance(actor, dict):
            continue
        actor_id, name = actor.get("id"), actor.get("name")
        if isinstance(actor_id, int) and isinstance(name, str) and name:
            if actor_id in names:
                raise ToolError(f"{path}: duplicate actor id {actor_id}")
            names[actor_id] = name
    return names


def is_command_list(value: Any) -> bool:
    return isinstance(value, list) and all(
        isinstance(item, dict)
        and isinstance(item.get("code"), int)
        and isinstance(item.get("parameters", []), list)
        for item in value
    )


def find_command_lists(node: Any, path: tuple[str, ...] = ()) -> Iterator[tuple[tuple[str, ...], list[dict[str, Any]]]]:
    """Yield RPGMZ event command arrays stored under a `list` key."""
    if isinstance(node, dict):
        commands = node.get("list")
        if isinstance(commands, list) and commands and is_command_list(commands):
            yield path + ("list",), commands
            for key, value in node.items():
                if key != "list":
                    yield from find_command_lists(value, path + (key,))
            return
        for key, value in node.items():
            yield from find_command_lists(value, path + (key,))
    elif isinstance(node, list):
        for index, value in enumerate(node):
            yield from find_command_lists(value, path + (str(index),))


def get_line_text(command: dict[str, Any]) -> str | None:
    parameters = command.get("parameters", [])
    if not isinstance(parameters, list) or not parameters or not isinstance(parameters[0], str):
        return None
    return parameters[0]


def extract_plugin_text_fields(
    relative: Path,
    command_path: tuple[str, ...],
    command_index: int,
    command: dict[str, Any],
    actor_names: dict[int, str],
) -> list[tuple[dict[str, Any], dict[str, Any]]]:
    """Extract whitelisted player-visible strings from plugin command 357."""
    parameters = command.get("parameters", [])
    if not isinstance(parameters, list) or len(parameters) < 2:
        return []
    plugin_name, plugin_command = parameters[:2]
    if not isinstance(plugin_name, str) or not isinstance(plugin_command, str):
        return []
    field_names = PLUGIN_TEXT_FIELDS.get((plugin_name, plugin_command), ())
    if not field_names:
        return []
    if len(parameters) < 4 or not isinstance(parameters[3], dict):
        raise ToolError(
            f"{relative.as_posix()} {pointer(command_path)}/{command_index}: "
            f"malformed whitelisted plugin command {plugin_name}.{plugin_command}"
        )
    arguments = parameters[3]

    command_pointer = pointer(command_path + (str(command_index),))
    results: list[tuple[dict[str, Any], dict[str, Any]]] = []
    for field_name in field_names:
        if field_name not in arguments:
            raise ToolError(
                f"{relative.as_posix()} {command_pointer}: missing whitelisted plugin argument {field_name}"
            )
        original = arguments[field_name]
        if not isinstance(original, str):
            raise ToolError(
                f"{relative.as_posix()} {command_pointer}: whitelisted plugin argument {field_name} is not a string"
            )
        if original == "":
            continue
        expanded, actor_refs, unresolved = expand_actor_codes(original, actor_names)
        prefix, core, suffix = trim_line_edges(expanded, actor_names)
        field_pointer = pointer(command_path + (str(command_index), "parameters", "3", field_name))
        entry_id = (
            f"{relative.as_posix()}#{pointer(command_path)}@{command_index + 1:05d}"
            f":{plugin_name}:{plugin_command}:{field_name}"
        )
        record = {"id": entry_id, "pre_jp": core, "message": core}
        metadata = {
            "id": entry_id,
            "kind": "plugin_command_text",
            "json_pointer": field_pointer,
            "command_pointer": command_pointer,
            "command_code": 357,
            "plugin_name": plugin_name,
            "plugin_command": plugin_command,
            "argument_key": field_name,
            "original_value": original,
            "expanded_value": expanded,
            "core_original_value": core,
            "wrapper": {"prefix": prefix, "suffix": suffix},
            "actor_references": actor_refs,
            "unresolved_actor_codes": unresolved,
            "control_codes": escape_tokens(original),
        }
        results.append((record, metadata))
    return results


def extract_source(
    relative: Path,
    source_path: Path,
    include_empty: bool,
    actor_names: dict[int, str] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any], Counter[str]]:
    actor_names = actor_names or {}
    root, raw, encoding = load_json(source_path)
    records: list[dict[str, Any]] = []
    meta_entries: list[dict[str, Any]] = []
    warnings: list[dict[str, Any]] = []
    command_counts: Counter[str] = Counter()
    skipped_empty = 0

    for command_path, commands in find_command_lists(root):
        command_path_text = pointer(command_path)
        for command in commands:
            command_counts[str(command["code"])] += 1

        index = 0
        while index < len(commands):
            header = commands[index]
            header_code = header["code"]
            if header_code == 357:
                for record, entry in extract_plugin_text_fields(
                    relative, command_path, index, header, actor_names
                ):
                    records.append(record)
                    meta_entries.append(entry)
            body_code = BODY_COMMANDS.get(header_code)
            if body_code is None:
                if header_code in (401, 405):
                    warnings.append({
                        "kind": "orphan_body_command",
                        "json_pointer": f"{command_path_text}/{index}",
                        "command_code": header_code,
                        "message": "Text line is not immediately preceded by its matching message header/group.",
                    })
                index += 1
                continue

            body_indexes: list[int] = []
            lines: list[str] = []
            cursor = index + 1
            while cursor < len(commands) and commands[cursor]["code"] == body_code:
                body_indexes.append(cursor)
                text = get_line_text(commands[cursor])
                if text is None:
                    warnings.append({
                        "kind": "invalid_body_parameters",
                        "json_pointer": f"{command_path_text}/{cursor}",
                        "command_code": body_code,
                        "message": "Expected parameters[0] to be a string; placeholder retained as an empty line.",
                    })
                    text = ""
                lines.append(text)
                cursor += 1

            if not body_indexes:
                warnings.append({
                    "kind": "header_without_body",
                    "json_pointer": f"{command_path_text}/{index}",
                    "command_code": header_code,
                    "message": f"No consecutive {body_code} text commands found.",
                })
                index += 1
                continue

            if not include_empty and all(line == "" for line in lines):
                skipped_empty += 1
                index = cursor
                continue

            header_parameters = header.get("parameters", [])
            speaker: str | None = None
            if header_code == 101 and isinstance(header_parameters, list) and len(header_parameters) > 4:
                candidate = header_parameters[4]
                if isinstance(candidate, str) and candidate:
                    speaker = candidate

            entry_id = f"{relative.as_posix()}#{command_path_text}@{index + 1:05d}"
            expanded_lines: list[str] = []
            core_lines: list[str] = []
            line_wrappers: list[dict[str, str]] = []
            message_refs: list[list[dict[str, Any]]] = []
            unresolved_message_codes: list[str] = []
            for line in lines:
                expanded, refs, unresolved = expand_actor_codes(line, actor_names)
                prefix, core, suffix = trim_line_edges(expanded, actor_names)
                expanded_lines.append(expanded)
                core_lines.append(core)
                line_wrappers.append({"prefix": prefix, "suffix": suffix})
                message_refs.append(refs)
                unresolved_message_codes.extend(unresolved)
            message = "\n".join(core_lines)

            expanded_speaker: str | None = None
            speaker_wrapper = {"prefix": "", "suffix": ""}
            speaker_refs: list[dict[str, Any]] = []
            unresolved_speaker_codes: list[str] = []
            display_speaker: str | None = None
            if speaker is not None:
                expanded_speaker, speaker_refs, unresolved_speaker_codes = expand_actor_codes(speaker, actor_names)
                speaker_prefix, display_speaker, speaker_suffix = trim_speaker_prefix(expanded_speaker)
                speaker_wrapper = {"prefix": speaker_prefix, "suffix": speaker_suffix}

            record: dict[str, Any] = {"id": entry_id}
            if display_speaker is not None:
                record["name"] = display_speaker
            record["pre_jp"] = message
            record["message"] = message
            records.append(record)
            meta_entries.append({
                "id": entry_id,
                "kind": "message",
                "json_pointer": f"{command_path_text}/{index}",
                "header_command_index": index,
                "header_code": header_code,
                "body_command_code": body_code,
                "body_command_indexes": body_indexes,
                "body_line_count": len(lines),
                "original_lines": lines,
                "expanded_lines": expanded_lines,
                "core_original_lines": core_lines,
                "line_wrappers": line_wrappers,
                "name": speaker,
                "expanded_name": display_speaker,
                "speaker_wrapper": speaker_wrapper,
                "actor_references": {"message": message_refs, "name": speaker_refs},
                "unresolved_actor_codes": {"message": unresolved_message_codes, "name": unresolved_speaker_codes},
                "control_codes": escape_tokens("\n".join(lines)),
                "speaker_control_codes": escape_tokens(speaker) if speaker is not None else [],
                "line_breaks_in_message": max(0, len(lines) - 1),
            })
            index = cursor

    actor_name_count = 0
    if relative.name.casefold() == "actors.json":
        if not isinstance(root, list):
            warnings.append({"kind": "invalid_actors_root", "message": "Actors.json root is not an array."})
        else:
            for array_index, actor in enumerate(root):
                if not isinstance(actor, dict):
                    continue
                actor_id = actor.get("id")
                actor_name = actor.get("name")
                if not isinstance(actor_id, int) or not isinstance(actor_name, str) or not actor_name:
                    continue
                entry_id = f"{relative.as_posix()}#actor-{actor_id:04d}"
                name_pointer = pointer((str(array_index), "name"))
                records.append({"id": entry_id, "pre_jp": actor_name, "message": actor_name})
                meta_entries.append({
                    "id": entry_id,
                    "kind": "actor_name",
                    "actor_id": actor_id,
                    "json_pointer": name_pointer,
                    "original_value": actor_name,
                    "control_codes": escape_tokens(actor_name),
                })
                actor_name_count += 1

    metadata = {
        "version": VERSION,
        "format": FORMAT,
        "engine": "RPG Maker MZ",
        "source_file": relative.as_posix(),
        "source_encoding": encoding,
        "translation_json_encoding": "utf-8",
        "source_sha256": sha256(raw).hexdigest(),
        "source_size": len(raw),
        "extraction_scope": {
            "message_commands": "101 Show Text header + consecutive 401 body lines",
            "scroll_text_commands": "105 Scroll Text header + consecutive 405 body lines",
            "body_lines_joined_with": "\\n",
            "speaker_name_source": "101.parameters[4], stored separately as optional name",
            "actor_name_source": "Actors.json [array index].name; nickname/profile excluded",
            "plugin_command_text_fields": {"DestinationWindow.SET_DESTINATION": ["destination"]},
            "plugin_field_policy": "Only explicitly whitelisted arguments confirmed as player-visible are extracted; other plugin strings/settings are ignored.",
        "actor_codes": "Resolvable \\N[n] codes are expanded for translation and restored from metadata during injection",
        "edge_wrappers": "Leading/trailing whitespace, formatting codes, and edge-only decoration are stored in line_wrappers",
            "choices_and_non_dialogue_fields": "not extracted except explicitly whitelisted plugin command text fields",
            "include_empty": include_empty,
            "skipped_all_empty_messages": skipped_empty,
            "actor_names_extracted": actor_name_count,
        },
        "command_code_counts": dict(sorted(command_counts.items(), key=lambda item: int(item[0]))),
        "warnings": warnings,
        "entries": meta_entries,
    }
    return records, metadata, command_counts


def extract_targets(src: Path, out: Path) -> list[tuple[Path, Path, Path]]:
    if src.is_file():
        inputs = [src]
        root = src.parent.resolve()
        rels = [Path(src.name)]
    elif src.is_dir():
        root = src.resolve()
        inputs = sorted((p for p in src.rglob("*.json") if p.is_file()), key=lambda p: p.as_posix().casefold())
        rels = [p.resolve().relative_to(root) for p in inputs]
    else:
        raise ToolError(f"source does not exist or is not a file/directory: {src}")
    if not inputs:
        raise ToolError(f"no .json source files found: {src}")
    out_resolved = out.resolve()
    if src.is_dir() and (out_resolved == root or root in out_resolved.parents):
        raise ToolError("output directory must be outside the source directory")

    targets = []
    source_resolved = {p.resolve() for p in inputs}
    for source, relative in zip(inputs, rels):
        translated = out / relative
        meta = translated.with_name(translated.name + ".meta.json")
        if translated.resolve() in source_resolved or meta.resolve() in source_resolved:
            raise ToolError(f"output would overwrite a source file: {translated}")
        targets.append((source, translated, meta))
    return targets


def run_extract(args: argparse.Namespace) -> int:
    src = args.src.expanduser()
    out = args.out.expanduser()
    targets = extract_targets(src, out)
    prepared: list[tuple[Path, bytes, Path, bytes]] = []
    total_entries = total_skipped = total_warnings = 0

    actor_path = None
    for source, _translated, _meta in targets:
        if source.name.casefold() == "actors.json":
            actor_path = source
            break
    if actor_path is None:
        candidate = (src if src.is_dir() else src.parent) / "Actors.json"
        if candidate.is_file():
            actor_path = candidate
    actor_names = read_actor_names(actor_path)

    for source, translated_path, meta_path in targets:
        relative = source.resolve().relative_to(src.resolve()) if src.is_dir() else Path(source.name)
        records, metadata, _counts = extract_source(relative, source, args.include_empty, actor_names)
        if not records and not metadata["warnings"]:
            continue
        total_entries += len(records)
        total_skipped += metadata["extraction_scope"]["skipped_all_empty_messages"]
        total_warnings += len(metadata["warnings"])
        prepared.append((translated_path, dump_json(records), meta_path, dump_json(metadata)))

    if not prepared:
        raise ToolError("no eligible text entries found in the selected JSON files")
    destinations = [p for item in prepared for p in (item[0], item[2])]
    existing = [p for p in destinations if p.exists()]
    if existing:
        raise ToolError("output already exists; choose a new output directory or input file: " + ", ".join(map(str, existing[:5])))

    for translated_path, translated_bytes, meta_path, meta_bytes in prepared:
        translated_path.parent.mkdir(parents=True, exist_ok=True)
        meta_path.parent.mkdir(parents=True, exist_ok=True)
        with translated_path.open("xb") as handle:
            handle.write(translated_bytes)
        with meta_path.open("xb") as handle:
            handle.write(meta_bytes)

    print(f"{len(prepared)} file(s) -> {out}")
    print(f"{total_entries} entries; {total_skipped} all-empty message(s) skipped; {total_warnings} warning(s)")
    print("Extracted event/scroll bodies, Actor names, and whitelisted visible plugin-command text; expanded Actor macros and omitted reversible edge wrappers.")
    return 0


class JsonStringSpanParser:
    """Index JSON string-value spans by JSON Pointer without reformatting the file."""
    def __init__(self, text: str):
        self.text = text
        self.pos = 0
        self.spans: dict[str, tuple[int, int]] = {}

    def skip_ws(self) -> None:
        while self.pos < len(self.text) and self.text[self.pos] in " \t\r\n":
            self.pos += 1

    def parse_string(self, path: tuple[str, ...] | None = None) -> str:
        self.skip_ws()
        start = self.pos
        if self.pos >= len(self.text) or self.text[self.pos] != '"':
            raise ToolError(f"expected JSON string at character {self.pos}")
        self.pos += 1
        while self.pos < len(self.text):
            char = self.text[self.pos]
            if char == "\\":
                self.pos += 2
                continue
            self.pos += 1
            if char == '"':
                token = self.text[start:self.pos]
                try:
                    value = json.loads(token)
                except json.JSONDecodeError as exc:
                    raise ToolError(f"invalid string token at character {start}: {exc}") from exc
                if path is not None:
                    self.spans[pointer(path)] = (start, self.pos)
                return value
        raise ToolError(f"unterminated JSON string at character {start}")

    def parse_value(self, path: tuple[str, ...]) -> None:
        self.skip_ws()
        if self.pos >= len(self.text):
            raise ToolError("unexpected end of JSON while indexing string positions")
        char = self.text[self.pos]
        if char == '"':
            self.parse_string(path)
        elif char == "{":
            self.pos += 1
            self.skip_ws()
            if self.pos < len(self.text) and self.text[self.pos] == "}":
                self.pos += 1
                return
            while True:
                key = self.parse_string()
                self.skip_ws()
                if self.pos >= len(self.text) or self.text[self.pos] != ":":
                    raise ToolError(f"expected ':' at character {self.pos}")
                self.pos += 1
                self.parse_value(path + (key,))
                self.skip_ws()
                if self.pos < len(self.text) and self.text[self.pos] == ",":
                    self.pos += 1
                    self.skip_ws()
                    continue
                if self.pos < len(self.text) and self.text[self.pos] == "}":
                    self.pos += 1
                    return
                raise ToolError(f"expected ',' or '}}' at character {self.pos}")
        elif char == "[":
            self.pos += 1
            self.skip_ws()
            if self.pos < len(self.text) and self.text[self.pos] == "]":
                self.pos += 1
                return
            index = 0
            while True:
                self.parse_value(path + (str(index),))
                index += 1
                self.skip_ws()
                if self.pos < len(self.text) and self.text[self.pos] == ",":
                    self.pos += 1
                    continue
                if self.pos < len(self.text) and self.text[self.pos] == "]":
                    self.pos += 1
                    return
                raise ToolError(f"expected ',' or ']' at character {self.pos}")
        else:
            start = self.pos
            while self.pos < len(self.text) and self.text[self.pos] not in " \t\r\n,]}":
                self.pos += 1
            if self.pos == start:
                raise ToolError(f"invalid JSON token at character {self.pos}")

    def index(self) -> dict[str, tuple[int, int]]:
        self.skip_ws()
        self.parse_value(())
        self.skip_ws()
        if self.pos != len(self.text):
            raise ToolError(f"unexpected trailing content at character {self.pos}")
        return self.spans


def patch_json_strings(raw: bytes, original_root: Any, changes: dict[str, str]) -> bytes:
    if not changes:
        return raw
    _parsed, text, has_bom = decode_json_bytes(raw, "source JSON")
    spans = JsonStringSpanParser(text).index()
    replacements: list[tuple[int, int, str, str]] = []
    expected_root = copy.deepcopy(original_root)
    for path, new_value in changes.items():
        if path not in spans:
            raise ToolError(f"target string JSON Pointer is missing: {path}")
        old_value = get_at_pointer(original_root, path)
        if not isinstance(old_value, str):
            raise ToolError(f"target JSON Pointer is not a string: {path}")
        start, end = spans[path]
        try:
            serialized = json.dumps(new_value, ensure_ascii=False)
            serialized.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ToolError(f"{path}: translated text contains invalid Unicode: {exc}") from exc
        replacements.append((start, end, serialized, path))
        set_at_pointer(expected_root, path, new_value)

    replacements.sort(key=lambda item: item[0], reverse=True)
    patched_text = text
    last_start = len(text) + 1
    for start, end, serialized, path in replacements:
        if end > last_start:
            raise ToolError(f"overlapping JSON string patches near {path}")
        patched_text = patched_text[:start] + serialized + patched_text[end:]
        last_start = start
    output = (BOM_UTF8 if has_bom else b"") + patched_text.encode("utf-8")
    actual, _output_text, _ = decode_json_bytes(output, "patched JSON")
    if actual != expected_root:
        raise ToolError("patched JSON semantic verification failed")
    return output


def translation_rows(rows: Any, meta: Any, relative: Path, source_raw: bytes) -> tuple[dict[str, dict[str, Any]], list[dict[str, Any]]]:
    label = relative.as_posix()
    if not isinstance(meta, dict) or meta.get("format") not in LEGACY_FORMATS:
        raise ToolError(f"{label}: unsupported or missing RPG_tool metadata")
    if meta.get("source_file") != label:
        raise ToolError(f"{label}: metadata source_file mismatch")
    if meta.get("source_sha256") != sha256(source_raw).hexdigest():
        raise ToolError(f"{label}: source SHA-256 mismatch; extract from the current source again")
    if meta.get("source_size") != len(source_raw):
        raise ToolError(f"{label}: source size mismatch")
    if not isinstance(rows, list) or not isinstance(meta.get("entries"), list):
        raise ToolError(f"{label}: expected a translation array and metadata entries array")

    by_id: dict[str, dict[str, Any]] = {}
    for position, row in enumerate(rows, 1):
        if not isinstance(row, dict) or not isinstance(row.get("id"), str):
            raise ToolError(f"{label}: JSON row {position} must contain a string id")
        if row["id"] in by_id:
            raise ToolError(f"{label}: duplicate translation id {row['id']}")
        by_id[row["id"]] = row

    entry_ids: set[str] = set()
    for entry in meta["entries"]:
        if not isinstance(entry, dict) or not isinstance(entry.get("id"), str):
            raise ToolError(f"{label}: malformed metadata entry")
        if entry["id"] in entry_ids:
            raise ToolError(f"{label}: duplicate metadata id {entry['id']}")
        entry_ids.add(entry["id"])
    if set(by_id) != entry_ids:
        missing = sorted(entry_ids - set(by_id))
        extra = sorted(set(by_id) - entry_ids)
        raise ToolError(f"{label}: translation IDs mismatch; missing={missing[:3]}, extra={extra[:3]}")
    return by_id, meta["entries"]


def translation_value(row: dict[str, Any], original: str, entry_id: str) -> str:
    if row.get("pre_jp") != original:
        raise ToolError(f"{entry_id}: pre_jp differs from source; restore it from a fresh extraction")
    value = row.get("message", "")
    if value is None or value == "":
        return original
    if not isinstance(value, str):
        raise ToolError(f"{entry_id}: message must be a string")
    if escape_tokens(value) != escape_tokens(original):
        raise ToolError(f"{entry_id}: RPG Maker escape codes were changed or reordered")
    return value


def translated_speaker(row: dict[str, Any], original: str | None, entry_id: str) -> str | None:
    if "name" not in row:
        return original
    value = row["name"]
    if value is None or value == "":
        return original
    if original is None:
        raise ToolError(f"{entry_id}: cannot add a speaker name where the source has none")
    if not isinstance(value, str):
        raise ToolError(f"{entry_id}: name must be a string")
    if escape_tokens(value) != escape_tokens(original):
        raise ToolError(f"{entry_id}: speaker escape codes were changed or reordered")
    return value


def restore_actor_references(
    text: str,
    references: Any,
    actor_aliases: dict[int, set[str]],
    entry_id: str,
    field: str,
) -> str:
    if not isinstance(references, list):
        raise ToolError(f"{entry_id}: malformed actor-reference metadata for {field}")
    replacements: list[tuple[int, int, str]] = []
    cursor = 0
    for reference in references:
        if not isinstance(reference, dict):
            raise ToolError(f"{entry_id}: malformed actor-reference item for {field}")
        actor_id, code = reference.get("actor_id"), reference.get("code")
        source_name = reference.get("source_name")
        if not isinstance(actor_id, int) or not isinstance(code, str) or not isinstance(source_name, str):
            raise ToolError(f"{entry_id}: inconsistent actor-reference item for {field}")
        aliases = set(actor_aliases.get(actor_id, set()))
        aliases.add(source_name)
        # Accept an already-restored macro, otherwise find the next matching
        # translated/source Actor name. Replacements are applied right-to-left.
        options: list[tuple[int, int]] = []
        macro_at = text.find(code, cursor)
        if macro_at >= 0:
            options.append((macro_at, macro_at + len(code)))
        for alias in aliases:
            if not alias:
                continue
            at = text.find(alias, cursor)
            if at >= 0:
                options.append((at, at + len(alias)))
        if not options:
            raise ToolError(f"{entry_id}: cannot locate Actor {actor_id} name/code while restoring {field}")
        start, end = min(options, key=lambda item: (item[0], -(item[1] - item[0])))
        replacements.append((start, end, code))
        cursor = end
    result = text
    for start, end, code in reversed(replacements):
        result = result[:start] + code + result[end:]
    return result


def build_actor_aliases(
    actor_names: dict[int, str],
    selected: dict[str, tuple[Path, Path]],
    source_map: dict[str, tuple[Path, Path]],
) -> dict[int, set[str]]:
    aliases = {actor_id: {name} for actor_id, name in actor_names.items()}
    actor_key = next((key for key in source_map if Path(key).name.casefold() == "actors.json"), None)
    if actor_key is None or actor_key not in selected:
        return aliases
    source, relative = source_map[actor_key]
    json_path, meta_path = selected[actor_key]
    raw = source.read_bytes()
    rows, meta = read_json(json_path), read_json(meta_path)
    by_id, entries = translation_rows(rows, meta, relative, raw)
    for entry in entries:
        if entry.get("kind") != "actor_name":
            continue
        actor_id = entry.get("actor_id")
        if not isinstance(actor_id, int) or actor_id not in actor_names:
            continue
        row = by_id[entry["id"]]
        translated = row.get("message")
        if row.get("pre_jp") != actor_names[actor_id]:
            raise ToolError(f"{entry['id']}: Actor pre_jp differs from source Actors.json")
        if translated is None or translated == "":
            translated = actor_names[actor_id]
        if not isinstance(translated, str):
            raise ToolError(f"{entry['id']}: Actor message must be a string")
        aliases.setdefault(actor_id, set()).add(translated)
    return aliases


def apply_expanded_translation(
    relative: Path,
    source_raw: bytes,
    rows: Any,
    meta: Any,
    root: Any,
    actor_names: dict[int, str],
    actor_aliases: dict[int, set[str]],
) -> tuple[bytes, int, int]:
    by_id, entries = translation_rows(rows, meta, relative, source_raw)
    changes: dict[str, str] = {}
    changed_entries = 0
    for entry in entries:
        entry_kind = entry.get("kind", "message")
        if entry_kind == "plugin_command_text":
            entry_id = entry["id"]
            row = by_id[entry_id]
            field_path = entry.get("json_pointer")
            command_path = entry.get("command_pointer")
            plugin_name = entry.get("plugin_name")
            plugin_command = entry.get("plugin_command")
            argument_key = entry.get("argument_key")
            if not all(isinstance(value, str) for value in (field_path, command_path, plugin_name, plugin_command, argument_key)):
                raise ToolError(f"{entry_id}: incomplete plugin-command text metadata")
            if argument_key not in PLUGIN_TEXT_FIELDS.get((plugin_name, plugin_command), ()):
                raise ToolError(f"{entry_id}: plugin text field is not whitelisted")
            expected_field_path = pointer(pointer_tokens(command_path) + ["parameters", "3", argument_key])
            if field_path != expected_field_path:
                raise ToolError(f"{entry_id}: plugin argument JSON Pointer does not match command metadata")
            command = get_at_pointer(root, command_path)
            if not isinstance(command, dict) or command.get("code") != 357 or entry.get("command_code") != 357:
                raise ToolError(f"{entry_id}: plugin command no longer matches metadata")
            parameters = command.get("parameters")
            if (not isinstance(parameters, list) or len(parameters) < 4
                    or parameters[0] != plugin_name or parameters[1] != plugin_command
                    or not isinstance(parameters[3], dict)):
                raise ToolError(f"{entry_id}: plugin identity/arguments differ from metadata")
            original = parameters[3].get(argument_key)
            if not isinstance(original, str) or original != entry.get("original_value"):
                raise ToolError(f"{entry_id}: plugin argument source differs from metadata")
            expanded, actor_refs, unresolved = expand_actor_codes(original, actor_names)
            prefix, core, suffix = trim_line_edges(expanded, actor_names)
            if (entry.get("expanded_value") != expanded
                    or entry.get("core_original_value") != core
                    or entry.get("wrapper") != {"prefix": prefix, "suffix": suffix}
                    or entry.get("actor_references") != actor_refs
                    or entry.get("unresolved_actor_codes") != unresolved):
                raise ToolError(f"{entry_id}: plugin edge/Actor metadata differs from source; extract again")
            translated = translation_value(row, core, entry_id)
            restored_core = restore_actor_references(translated, actor_refs, actor_aliases, entry_id, "plugin text")
            updated = prefix + restored_core + suffix
            if updated != original:
                changes[field_path] = updated
                changed_entries += 1
            continue

        if entry_kind == "actor_name":
            entry_id = entry["id"]
            row = by_id[entry_id]
            name_path = entry.get("json_pointer")
            if not isinstance(name_path, str):
                raise ToolError(f"{entry_id}: missing actor name JSON Pointer")
            original = get_at_pointer(root, name_path)
            if not isinstance(original, str) or original != entry.get("original_value"):
                raise ToolError(f"{entry_id}: Actors.json source name does not match metadata")
            translated = translation_value(row, original, entry_id)
            if translated != original:
                changes[name_path] = translated
                changed_entries += 1
            continue

        entry_id = entry["id"]
        row = by_id[entry_id]
        header_path = entry.get("json_pointer")
        body_indexes = entry.get("body_command_indexes")
        original_lines = entry.get("original_lines")
        if not isinstance(header_path, str) or not isinstance(body_indexes, list) or not body_indexes or not isinstance(original_lines, list):
            raise ToolError(f"{entry_id}: incomplete event location metadata")
        commands = get_at_pointer(root, pointer(pointer_tokens(header_path)[:-1]))
        header_index = int(pointer_tokens(header_path)[-1])
        if not isinstance(commands, list) or not (0 <= header_index < len(commands)):
            raise ToolError(f"{entry_id}: event command list location is invalid")
        header = commands[header_index]
        if not isinstance(header, dict) or header.get("code") != entry.get("header_code"):
            raise ToolError(f"{entry_id}: event header command no longer matches metadata")

        current_lines: list[str] = []
        for body_index in body_indexes:
            if not isinstance(body_index, int) or not (0 <= body_index < len(commands)):
                raise ToolError(f"{entry_id}: body command index is invalid")
            command = commands[body_index]
            if not isinstance(command, dict) or command.get("code") != entry.get("body_command_code"):
                raise ToolError(f"{entry_id}: body command code no longer matches metadata")
            line = get_line_text(command)
            if line is None:
                raise ToolError(f"{entry_id}: body parameters[0] is not a string")
            current_lines.append(line)
        if current_lines != original_lines:
            raise ToolError(f"{entry_id}: original body lines differ from metadata")

        core_lines = entry.get("core_original_lines")
        wrappers = entry.get("line_wrappers")
        reference_lines = (entry.get("actor_references") or {}).get("message")
        if meta.get("format") == "RPGMZ_EVENT_TEXT_V5":
            # V5 exposed Actor-expanded display lines; core_original_lines in V5
            # remained the unexpanded source slice used to derive the wrappers.
            core_lines = entry.get("expanded_lines")
        elif not isinstance(core_lines, list) or len(core_lines) != len(current_lines):
            core_lines = entry.get("expanded_lines")
        if not isinstance(core_lines, list) or len(core_lines) != len(current_lines):
            raise ToolError(f"{entry_id}: missing reversible core-line metadata")
        if not isinstance(wrappers, list) or len(wrappers) != len(current_lines):
            wrappers = [{"prefix": "", "suffix": ""} for _ in current_lines]
        if not isinstance(reference_lines, list) or len(reference_lines) != len(current_lines):
            reference_lines = [[] for _ in current_lines]

        # Recalculate expansions/trims against the source so edited metadata
        # cannot silently redirect a translation to another location.
        source_expanded_lines: list[str] = []
        expected_cores: list[str] = []
        expected_wrappers: list[dict[str, str]] = []
        expected_refs: list[list[dict[str, Any]]] = []
        for original_line in current_lines:
            expanded, refs, _unresolved = expand_actor_codes(original_line, actor_names)
            prefix, core, suffix = trim_line_edges(expanded, actor_names)
            source_expanded_lines.append(expanded)
            expected_cores.append(core)
            expected_wrappers.append({"prefix": prefix, "suffix": suffix})
            expected_refs.append(refs)
        if meta.get("format") in {"RPGMZ_EVENT_TEXT_V6", "RPGMZ_EVENT_TEXT_V7"}:
            if core_lines != expected_cores:
                raise ToolError(f"{entry_id}: core-line metadata differs from source; extract again")
            if wrappers != expected_wrappers:
                raise ToolError(f"{entry_id}: edge-wrapper metadata differs from source; extract again")
        else:
            # V3-V5 used earlier expansion/trim layouts. Select the stored view
            # that actually matches this translation row, then verify exact
            # reconstruction from its reversible wrapper slices.
            candidates = [entry.get("core_original_lines"), entry.get("expanded_lines")]
            chosen = next((candidate for candidate in candidates
                           if isinstance(candidate, list) and candidate == expected_cores
                           and "\n".join(candidate) == row.get("pre_jp")), None)
            if chosen is None:
                raise ToolError(f"{entry_id}: legacy extracted core does not match source; re-extract or migrate translations")
            core_lines = chosen
            for expanded, core, wrapper in zip(source_expanded_lines, core_lines, wrappers):
                if not isinstance(wrapper, dict) or wrapper.get("prefix", "") + core + wrapper.get("suffix", "") != expanded:
                    raise ToolError(f"{entry_id}: legacy edge-wrapper partition does not match source")
        if meta.get("format") not in {"RPGMZ_EVENT_TEXT_V6", "RPGMZ_EVENT_TEXT_V7"} and isinstance(reference_lines, list) and all(isinstance(item, dict) for item in reference_lines):
            if reference_lines != [ref for line_refs in expected_refs for ref in line_refs]:
                raise ToolError(f"{entry_id}: Actor-reference metadata differs from source; extract again")
            reference_lines = expected_refs
        elif reference_lines != expected_refs:
            raise ToolError(f"{entry_id}: Actor-reference metadata differs from source; extract again")

        core_message = "\n".join(core_lines)
        if row.get("pre_jp") != core_message:
            raise ToolError(f"{entry_id}: pre_jp differs from extracted core text; restore it from extraction")
        translated = row.get("message", "")
        if translated is None or translated == "":
            translated = core_message
        if not isinstance(translated, str):
            raise ToolError(f"{entry_id}: message must be a string")
        if escape_tokens(translated) != escape_tokens(core_message):
            raise ToolError(f"{entry_id}: internal RPG Maker control codes changed or reordered")
        translated_lines = translated.split("\n")
        if len(translated_lines) != len(current_lines):
            raise ToolError(f"{entry_id}: translated text has {len(translated_lines)} lines; source has {len(current_lines)} text slots")

        restored_lines: list[str] = []
        for i, (line, wrapper, refs) in enumerate(zip(translated_lines, wrappers, reference_lines)):
            if not isinstance(wrapper, dict) or not isinstance(wrapper.get("prefix", ""), str) or not isinstance(wrapper.get("suffix", ""), str):
                raise ToolError(f"{entry_id}: malformed edge-wrapper metadata")
            restored_core = restore_actor_references(line, refs, actor_aliases, entry_id, f"message line {i + 1}")
            restored = wrapper.get("prefix", "") + restored_core + wrapper.get("suffix", "")
            if escape_tokens(restored) != escape_tokens(current_lines[i]):
                raise ToolError(f"{entry_id}: control codes differ after edge/Actor restoration")
            restored_lines.append(restored)
        new_message = "\n".join(restored_lines)
        for body_index, current, updated in zip(body_indexes, current_lines, restored_lines):
            if current != updated:
                path = pointer(pointer_tokens(header_path)[:-1] + [str(body_index), "parameters", "0"])
                changes[path] = updated

        parameters = header.get("parameters", [])
        original_name = None
        if entry.get("header_code") == 101 and isinstance(parameters, list) and len(parameters) > 4:
            candidate = parameters[4]
            if isinstance(candidate, str) and candidate:
                original_name = candidate
        if entry.get("name") != original_name:
            raise ToolError(f"{entry_id}: original speaker differs from metadata")
        if original_name is not None:
            expanded_source, speaker_refs, _unresolved = expand_actor_codes(original_name, actor_names)
            if meta.get("format") in {"RPGMZ_EVENT_TEXT_V6", "RPGMZ_EVENT_TEXT_V7"}:
                speaker_prefix, display_source, speaker_suffix = trim_speaker_prefix(expanded_source)
                expected_speaker_wrapper = {"prefix": speaker_prefix, "suffix": speaker_suffix}
                if entry.get("speaker_wrapper") != expected_speaker_wrapper:
                    raise ToolError(f"{entry_id}: speaker-wrapper metadata differs from source; extract again")
            else:
                display_source = entry.get("expanded_name")
                if not isinstance(display_source, str):
                    display_source = expanded_source
                speaker_prefix, speaker_suffix = "", ""
            stored_refs = (entry.get("actor_references") or {}).get("name", speaker_refs)
            if stored_refs != speaker_refs:
                raise ToolError(f"{entry_id}: speaker Actor-reference metadata differs from source")
            if entry.get("expanded_name", display_source) != display_source:
                raise ToolError(f"{entry_id}: expanded speaker metadata differs from source")
            translated_name = row.get("name")
            if translated_name is None or translated_name == "":
                translated_name = display_source
            if not isinstance(translated_name, str):
                raise ToolError(f"{entry_id}: name must be a string")
            if escape_tokens(translated_name) != escape_tokens(display_source):
                raise ToolError(f"{entry_id}: speaker control codes changed or reordered")
            restored_name = restore_actor_references(translated_name, speaker_refs, actor_aliases, entry_id, "speaker")
            if meta.get("format") in {"RPGMZ_EVENT_TEXT_V6", "RPGMZ_EVENT_TEXT_V7"}:
                new_name = speaker_prefix + restored_name + speaker_suffix
            else:
                new_name = restored_name
            if new_name != original_name:
                name_path = pointer(pointer_tokens(header_path)[:-1] + [str(header_index), "parameters", "4"])
                changes[name_path] = new_name
        if new_message != "\n".join(current_lines) or (original_name is not None and new_name != original_name):
            changed_entries += 1

    patched = patch_json_strings(source_raw, root, changes)
    return patched, changed_entries, len(changes)


def apply_translation_file(
    relative: Path,
    source_raw: bytes,
    rows: Any,
    meta: Any,
    actor_names: dict[int, str] | None = None,
    actor_aliases: dict[int, set[str]] | None = None,
) -> tuple[bytes, int, int]:
    label = relative.as_posix()
    root, _text, _has_bom = decode_json_bytes(source_raw, label)
    if isinstance(meta, dict) and meta.get("format") in {
        "RPGMZ_EVENT_TEXT_V3", "RPGMZ_EVENT_TEXT_V4", "RPGMZ_EVENT_TEXT_V5",
        "RPGMZ_EVENT_TEXT_V6", "RPGMZ_EVENT_TEXT_V7"
    }:
        return apply_expanded_translation(
            relative, source_raw, rows, meta, root, actor_names or {}, actor_aliases or {}
        )
    by_id, entries = translation_rows(rows, meta, relative, source_raw)
    changes: dict[str, str] = {}
    changed_entries = 0

    for entry in entries:
        entry_id = entry["id"]
        row = by_id[entry_id]
        kind = entry.get("kind", "message")
        if kind == "actor_name":
            name_path = entry.get("json_pointer")
            if not isinstance(name_path, str):
                raise ToolError(f"{entry_id}: missing actor name JSON Pointer")
            original = get_at_pointer(root, name_path)
            if not isinstance(original, str) or original != entry.get("original_value"):
                raise ToolError(f"{entry_id}: Actors.json source name does not match metadata")
            new_value = translation_value(row, original, entry_id)
            if new_value != original:
                changes[name_path] = new_value
                changed_entries += 1
            continue

        header_path = entry.get("json_pointer")
        body_indexes = entry.get("body_command_indexes")
        original_lines = entry.get("original_lines")
        header_code = entry.get("header_code")
        body_code = entry.get("body_command_code")
        if (not isinstance(header_path, str) or not isinstance(body_indexes, list)
                or not body_indexes or not isinstance(original_lines, list)):
            raise ToolError(f"{entry_id}: incomplete event location metadata")
        commands = get_at_pointer(root, pointer(pointer_tokens(header_path)[:-1]))
        header_index = int(pointer_tokens(header_path)[-1])
        if not isinstance(commands, list) or header_index >= len(commands):
            raise ToolError(f"{entry_id}: event command list location is invalid")
        header = commands[header_index]
        if not isinstance(header, dict) or header.get("code") != header_code:
            raise ToolError(f"{entry_id}: event header command no longer matches metadata")
        if header_code not in BODY_COMMANDS or BODY_COMMANDS[header_code] != body_code:
            raise ToolError(f"{entry_id}: unsupported message command pair")

        current_lines: list[str] = []
        for body_index in body_indexes:
            if not isinstance(body_index, int) or body_index < 0 or body_index >= len(commands):
                raise ToolError(f"{entry_id}: body command index is invalid")
            body_command = commands[body_index]
            if not isinstance(body_command, dict) or body_command.get("code") != body_code:
                raise ToolError(f"{entry_id}: body command code no longer matches metadata")
            line = get_line_text(body_command)
            if line is None:
                raise ToolError(f"{entry_id}: body parameters[0] is not a string")
            current_lines.append(line)
        if current_lines != original_lines:
            raise ToolError(f"{entry_id}: original body lines differ from metadata")
        original_message = "\n".join(current_lines)
        new_message = translation_value(row, original_message, entry_id)
        new_lines = current_lines
        if new_message != original_message:
            if any("\n" in line or "\r" in line for line in current_lines):
                raise ToolError(f"{entry_id}: source contains embedded line breaks; cannot safely redistribute translated lines")
            new_lines = new_message.split("\n")
            if len(new_lines) != len(body_indexes):
                raise ToolError(
                    f"{entry_id}: translated text has {len(new_lines)} lines; source has {len(body_indexes)} 401/405 slots. "
                    "Keep the same number of lines so event structure remains unchanged."
                )
            for body_index, value in zip(body_indexes, new_lines):
                parameters = commands[body_index].get("parameters")
                if not isinstance(parameters, list) or not parameters:
                    raise ToolError(f"{entry_id}: body parameters array is malformed")
                body_path = pointer(pointer_tokens(header_path)[:-1] + [str(body_index), "parameters", "0"])
                changes[body_path] = value

        parameters = header.get("parameters")
        original_name: str | None = None
        if header_code == 101 and isinstance(parameters, list) and len(parameters) > 4:
            candidate = parameters[4]
            if isinstance(candidate, str) and candidate:
                original_name = candidate
        if entry.get("name") != original_name:
            raise ToolError(f"{entry_id}: original speaker field differs from metadata")
        new_name = translated_speaker(row, original_name, entry_id)
        if new_name != original_name:
            name_path = pointer(pointer_tokens(header_path)[:-1] + [str(header_index), "parameters", "4"])
            changes[name_path] = new_name
        if new_message != original_message or new_name != original_name:
            changed_entries += 1

    patched = patch_json_strings(source_raw, root, changes)
    return patched, changed_entries, len(changes)


def translation_inputs(translations: Path, source_files: dict[str, tuple[Path, Path]]) -> dict[str, tuple[Path, Path]]:
    if not translations.is_dir():
        raise ToolError(f"translation JSON directory not found: {translations}")
    selected: dict[str, tuple[Path, Path]] = {}
    for path in translations.rglob("*.json"):
        if path.name.endswith(".meta.json"):
            continue
        relative = path.relative_to(translations)
        key = relative.as_posix().casefold()
        if key not in source_files:
            raise ToolError(f"translation file has no corresponding source JSON: {relative}")
        meta_path = path.with_name(path.name + ".meta.json")
        if not meta_path.is_file():
            raise ToolError(f"missing metadata sidecar: {meta_path}")
        if key in selected:
            raise ToolError(f"duplicate translation file for source: {relative}")
        selected[key] = (path, meta_path)
    for meta_path in translations.rglob("*.json.meta.json"):
        main_path = meta_path.with_name(meta_path.name[:-len(".meta.json")])
        if not main_path.is_file():
            raise ToolError(f"orphan metadata sidecar: {meta_path}")
    return selected


def run_inject(args: argparse.Namespace) -> int:
    src = args.src.expanduser().resolve()
    translations = args.json.expanduser().resolve()
    out = args.out.expanduser()
    if not src.is_dir():
        raise ToolError(f"--src must be a data directory: {src}")
    if not translations.is_dir():
        raise ToolError(f"--json must be an extraction directory: {translations}")
    out_resolved = out.resolve()
    for protected in (src, translations):
        if out_resolved == protected or protected in out_resolved.parents:
            raise ToolError("--out must be outside both source data and translation directories")

    sources = sorted((p for p in src.rglob("*.json") if p.is_file()), key=lambda p: p.as_posix().casefold())
    if not sources:
        raise ToolError(f"no source JSON files found: {src}")
    source_map = {p.relative_to(src).as_posix().casefold(): (p, p.relative_to(src)) for p in sources}
    selected = translation_inputs(translations, source_map)
    actor_key = next((key for key in source_map if Path(key).name.casefold() == "actors.json"), None)
    actor_names = read_actor_names(source_map[actor_key][0]) if actor_key is not None else {}
    actor_aliases = build_actor_aliases(actor_names, selected, source_map)

    prepared: list[tuple[Path, bytes]] = []
    changed_entries = changed_strings = translated_files = 0
    for key, (source, relative) in source_map.items():
        raw = source.read_bytes()
        if key in selected:
            json_path, meta_path = selected[key]
            patched, file_entries, file_strings = apply_translation_file(
                relative, raw, read_json(json_path), read_json(meta_path), actor_names, actor_aliases
            )
            changed_entries += file_entries
            changed_strings += file_strings
            translated_files += 1
        else:
            patched = raw
        prepared.append((out / relative, patched))

    collisions = [path for path, _data in prepared if path.exists()]
    if collisions:
        raise ToolError("output already exists; choose a new directory: " + ", ".join(map(str, collisions[:5])))

    for path, data in prepared:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as handle:
            handle.write(data)

    print(f"{len(prepared)} source JSON file(s) -> {out}")
    print(f"{translated_files} file(s) validated; {changed_entries} translated entry/entries; {changed_strings} JSON string field(s) changed")
    print("Only target string values were patched; unmodified JSON bytes and all source files remain untouched.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    extract = subparsers.add_parser("extract", help="extract event bodies, Actor names, whitelisted visible plugin text, and reversible edge wrappers")
    extract.add_argument("--src", type=Path, required=True, help="a data directory or one RPGMZ JSON file")
    extract.add_argument("--out", type=Path, required=True, help="new output directory, separate from source data")
    extract.add_argument("--include-empty", action="store_true", help="also emit messages whose body lines are all empty")

    inject = subparsers.add_parser("inject", help="inject validated translations into a separate data copy")
    inject.add_argument("--src", type=Path, required=True, help="original RPGMZ data directory")
    inject.add_argument("--json", "--translations", dest="json", type=Path, required=True, help="extract JSON directory with .meta.json sidecars")
    inject.add_argument("--out", type=Path, required=True, help="new output data directory; never overwrites source or existing files")

    args = parser.parse_args()
    try:
        if args.command == "extract":
            return run_extract(args)
        return run_inject(args)
    except (ToolError, OSError, ValueError, KeyError, IndexError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
