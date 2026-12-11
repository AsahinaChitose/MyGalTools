"""Verified JAM command registry for Stay～あなたのとなりに～.

Every command is a little-endian u32 tag followed by the fields listed here.
Layouts are cross-checked against the command dispatcher in STAY.exe and
REC_READ_SCRIPT helpers in RecReadScript.dll; see vm_analysis.md.
"""


def _op(mnemonic, schema, description, evidence):
    return {
        "mnemonic": mnemonic,
        "schema": tuple(schema),
        "description": description,
        "evidence": evidence,
        "sub_opcodes": {},
        "variants": (),
    }


OPCODES = {
    0x01: _op("IMAGE_LOAD", ("u32", "line260"), "Load an image resource and a line-delimited resource name.", "STAY.exe sub_403290"),
    0x02: _op("HISTORY_MARK", (), "Save the current dialogue state; no inline operands.", "STAY.exe sub_403380"),
    0x03: _op("DRAW_SPRITE", ("u32", "u32", "u32", "u32", "u32", "u32", "u32", "u32", "u32"), "Draw/copy a sprite; nine DWORD fields including a four-DWORD rectangle.", "STAY.exe sub_403400"),
    0x04: _op("DISPLAY_EFFECT", ("u32",), "Display transition/effect selector.", "STAY.exe sub_4034E0"),
    0x05: _op("TEXT", ("line260",), "Display a line of text.", "STAY.exe sub_403610"),
    0x06: _op("TEXT_RESET", ("line260",), "Reset dialogue state, then display a line.", "STAY.exe sub_403640"),
    0x07: _op("MESSAGE", ("u32", "counted_line"), "Message speaker/type DWORD, byte-length DWORD, then text line.", "STAY.exe sub_403690"),
    0x08: _op("CHOICE", ("u32", "u32", "choice_list"), "Two DWORD settings, option-count DWORD, then that many text lines.", "STAY.exe sub_403910"),
    0x09: _op("VAR_ARITH", ("u32", "u32", "u32", "u32"), "Variable target, operation selector, RHS mode, RHS value/variable.", "STAY.exe sub_403A00"),
    0x0A: _op("FLAG_SET", ("u32", "u32"), "Flag addressing mode and flag index/value.", "STAY.exe sub_403B10"),
    0x0B: _op("VAR_FROM_FLAG", ("u32", "u32", "u32"), "Variable target, flag addressing mode, flag index/value.", "STAY.exe sub_403B80"),
    0x0C: _op("BGM_PLAY", ("u32", "u32"), "BGM table index and play/stop mode.", "STAY.exe sub_403C00"),
    0x0D: _op("SE_PLAY", ("line260", "u32"), "Sound-effect name followed by a DWORD playback selector.", "STAY.exe sub_403DC0"),
    0x0E: _op("SCRIPT_JUMP", ("script_ref",), "Switch to a script-table entry.", "STAY.exe sub_403FA0; JFL.CAC table"),
    0x0F: _op("IF_TEST", ("u32", "u32", "u32", "u32"), "Conditional test; a false condition skips through the matching END_IF.", "STAY.exe sub_404010; sub_404130"),
    0x10: _op("END_IF", (), "No-payload continue command; also closes the conditional skip span.", "STAY.exe sub_402C30; sub_404130"),
    0x11: _op("TEXT_RECT", ("line4095", "u32", "u32", "u32", "u32"), "Line text followed by a four-DWORD rectangle.", "STAY.exe sub_404130; dispatcher yield at sub_404380"),
    0x12: _op("CAPTURE_INPUT", ("u32", "u32", "u32"), "Three variable indices receive pointer/button state.", "STAY.exe sub_4043A0"),
    0x13: _op("WAIT_TICKS", ("u32",), "Wait duration/count.", "STAY.exe sub_404440"),
    0x15: _op("SET_RECT_A", ("u32", "u32", "u32", "u32"), "Four rectangle bounds; stored as origin and derived width/height.", "STAY.exe sub_404490"),
    0x16: _op("SET_RECT_B", ("u32", "u32", "u32", "u32"), "Four rectangle bounds; stored as origin and derived width/height.", "STAY.exe sub_404500"),
    0x18: _op("JUMP_LABEL", ("label_ref",), "Jump to a label-table entry.", "STAY.exe sub_404570; LBL.CAC table"),
    0x19: _op("CALL_LABEL", ("label_ref",), "Push return script/offset, then jump to a label-table entry.", "STAY.exe sub_404600; sub_404570; LBL.CAC table"),
    0x1A: _op("RETURN", (), "Return to a saved script/offset.", "STAY.exe sub_404650"),
    0x1B: _op("DISPLAY_RESET", (), "Run two display/text reset helpers.", "STAY.exe sub_404ED0"),
    0x1C: _op("MUSIC_CONTROL", ("u32",), "Music/audio control selector.", "STAY.exe sub_403D20"),
    0x1D: _op("SET_SCENE_VALUE", ("u32",), "Set one scene/runtime value.", "STAY.exe sub_404710"),
    0x1E: _op("SET_TEXT_MODE", ("u32",), "Set one text/render mode value.", "STAY.exe sub_404740"),
    0x1F: _op("SET_WAIT_MODE", ("u32",), "Set one wait/runtime mode value.", "STAY.exe sub_404770"),
    0x20: _op("SET_SCROLL_MODE", ("u32", "u32"), "Two DWORD scroll/runtime mode values.", "STAY.exe sub_4047A0"),
    0x21: _op("BACKGROUND_LOAD", ("line260",), "Load a background RED image by line-delimited resource name.", "STAY.exe sub_404850"),
    0x22: _op("SET_DIALOG_VALUE", ("u32",), "Set one dialogue-state value.", "STAY.exe sub_404910"),
    0x23: _op("SET_LAYOUT_VALUE", ("u32",), "Set one layout-state value.", "STAY.exe sub_404940"),
    0x24: _op("SE_STOP", ("u32",), "Stop/control sound playback.", "STAY.exe sub_403F00"),
    0x25: _op("SET_PARAM_A", ("u32",), "Set one rendering parameter.", "STAY.exe sub_404CE0"),
    0x26: _op("SET_PARAM_B", ("u32",), "Set one rendering parameter.", "STAY.exe sub_404D10"),
    0x27: _op("SCRIPT_ABORT", (), "Stop the current event/script processing.", "STAY.exe sub_404D40"),
    0x28: _op("SET_INVERSE_MODE", ("u32",), "Set a value derived as three minus the operand.", "STAY.exe sub_404D80"),
    0x29: _op("SET_SAVE_PARAMS", ("u32", "u32"), "Two save/transition parameter DWORDs.", "STAY.exe sub_404810"),
    0x2A: _op("SAVE_MENU", (), "Show the save-slot popup menu.", "STAY.exe sub_404DB0"),
    0x81: _op("CHOICE_BEGIN", (), "Choice/UI state transition; no serialized operands.", "STAY.exe sub_404970"),
    0x82: _op("CHOICE_END", (), "Choice/UI completion transition; no serialized operands.", "STAY.exe sub_404B20"),
}

# Explicit fields required by the VM/opcode catalogue contract. The registry
# schema is the source of truth; byte_pattern is the serialized u32 tag.
_FIELD_TYPES = {
    "u32": ("imm32", 32, 4),
    "script_ref": ("script_ref", 32, 4),
    "label_ref": ("label_ref", 32, 4),
    "line260": ("line_string", "variable", 1),
    "line4095": ("line_string", "variable", 1),
    "counted_line": ("counted_line", "variable", 5),
    "choice_list": ("counted_line_list", "variable", 4),
}
for _opcode, _definition in OPCODES.items():
    _definition["opcode"] = _opcode
    _definition["bytecode"] = _opcode
    _definition["byte_pattern"] = _opcode.to_bytes(4, "little")
    _definition["operands"] = [
        {"type": _FIELD_TYPES[field][0], "width": _FIELD_TYPES[field][1],
         "minimum_bytes": _FIELD_TYPES[field][2]}
        for field in _definition["schema"]
    ]
    _min_length = 4 + sum(
        4 if field in ("u32", "script_ref", "label_ref") else _FIELD_TYPES[field][2]
        for field in _definition["schema"]
    )
    _variable = any(field not in ("u32", "script_ref", "label_ref")
                    for field in _definition["schema"])
    _definition["length"] = {
        "minimum": _min_length,
        "rule": "fixed" if not _variable else "schema-driven variable line/list",
    }
    _definition["sub_opcode"] = None
    _definition["operand_schema"] = _definition["operands"]

BY_MNEMONIC = {definition["mnemonic"]: opcode for opcode, definition in OPCODES.items()}

# Cross-checked in sub_404130. The four trailing zero bytes in current samples are
# kept as ordinary .byte data, not interpreted as an opcode.
SAMPLE_TRAILER = b"\x00\x00\x00\x00"

import struct
from pathlib import Path


def decode_cac_blob(blob):
    """Decode the repository's CAC/DAT wrapper (ReFreeze.dll bit/LZ stream).

    The wrapper is magic + uncompressed-size DWORD + a bitstream. Bits are
    consumed MSB-first; a zero bit precedes a literal, while a one bit precedes
    an 8-bit backward distance and 8-bit length. Distance zero ends the stream.
    """
    if len(blob) < 8 or blob[:4] not in (b"CAC\0", b"DAT\0"):
        raise ValueError("not a recognized CAC/DAT wrapper")
    expected = struct.unpack_from("<I", blob, 4)[0]
    if expected > 64 * 1024 * 1024:
        raise ValueError(f"unreasonable declared decompressed size: {expected}")
    bit_pos = 64
    output = bytearray()
    window = bytearray()

    def take_bits(count):
        nonlocal bit_pos
        value = 0
        for _ in range(count):
            if bit_pos >= len(blob) * 8:
                raise ValueError("compressed stream ended before its terminator")
            value = (value << 1) | ((blob[bit_pos >> 3] >> (7 - (bit_pos & 7))) & 1)
            bit_pos += 1
        return value

    while True:
        flag = take_bits(1)
        if flag == 0:
            value = take_bits(8)
            output.append(value)
            window.append(value)
        else:
            distance = take_bits(8)
            length = take_bits(8)
            if distance == 0:
                break
            if distance > len(window):
                raise ValueError(f"invalid CAC back-reference distance {distance}")
            for _ in range(length):
                value = window[-distance]
                output.append(value)
                window.append(value)
                if len(output) > expected:
                    raise ValueError("CAC stream expands beyond its declared size")
                if len(window) > 256:
                    del window[:-256]
    if len(output) > expected:
        raise ValueError("CAC stream exceeds its declared size")
    # ReFreeze's allocator zero-initializes the destination; the terminator
    # sometimes leaves the final declared byte untouched.
    output.extend(bytes(expected - len(output)))
    return bytes(output)


def _lookup_dirs(anchor):
    path = Path(anchor).resolve()
    directory = path if path.is_dir() else path.parent
    dirs = [directory, *directory.parents]
    if directory.name.casefold() == "data" and len(dirs) > 1:
        # STAY.exe loads JFL.CAC/LBL.CAC from the game root while scripts live
        # in DATA; some DATA folders contain stale same-named copies.
        dirs = [dirs[1], dirs[0], *dirs[2:]]
    seen = set()
    for item in dirs:
        key = str(item).casefold()
        if key not in seen:
            seen.add(key)
            yield item


def find_auxiliary(anchor, filename):
    for directory in _lookup_dirs(anchor):
        candidate = directory / filename
        if candidate.is_file():
            return candidate
    return None


def load_script_context(anchor):
    """Read optional JFL.CAC/LBL.CAC metadata without modifying either file."""
    context = {
        "jfl_path": None,
        "lbl_path": None,
        "script_paths": {},
        "script_ids_by_name": {},
        "labels": [],
        "labels_by_id": {},
    }
    jfl_path = find_auxiliary(anchor, "JFL.CAC")
    if jfl_path:
        raw = decode_cac_blob(jfl_path.read_bytes())
        context["jfl_path"] = jfl_path
        slot_size = 47
        if len(raw) % slot_size:
            raise ValueError(f"JFL.CAC decompressed size {len(raw)} is not divisible by {slot_size}")
        for index in range(len(raw) // slot_size):
            slot = raw[index * slot_size:(index + 1) * slot_size]
            name = slot.split(b"\0", 1)[0]
            if not name:
                continue
            path_text = name.decode("cp932", errors="strict").replace("\\", "/")
            path_text = path_text.removeprefix("./")
            context["script_paths"][index] = path_text
            base = Path(path_text).name.casefold()
            context["script_ids_by_name"].setdefault(base, index)
    lbl_path = find_auxiliary(anchor, "LBL.CAC")
    if lbl_path:
        raw = decode_cac_blob(lbl_path.read_bytes())
        context["lbl_path"] = lbl_path
        if len(raw) % 8:
            raise ValueError(f"LBL.CAC decompressed size {len(raw)} is not divisible by 8")
        for label_id in range(len(raw) // 8):
            script_id, offset = struct.unpack_from("<II", raw, label_id * 8)
            if script_id == 0 and offset == 0 and label_id != 0:
                continue
            # Slot zero is a valid reference in this build; other all-zero rows
            # are unused and are omitted.
            if script_id == 0 and offset == 0 and label_id == 0:
                context["labels"].append((label_id, script_id, offset))
            elif script_id or offset:
                context["labels"].append((label_id, script_id, offset))
        context["labels_by_id"] = {label_id: (script_id, offset)
                                   for label_id, script_id, offset in context["labels"]}
    return context
