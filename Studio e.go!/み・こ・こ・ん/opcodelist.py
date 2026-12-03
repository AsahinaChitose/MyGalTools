"""Opcode truth table for this project's Studio e.go! SCR VM.

The definitions here are cross-checked against vm_analysis.md.
This module intentionally contains no fallback/unknown-byte handler.
"""
from __future__ import annotations

# Presentation aliases of PUSH_STRING, derived from the consuming host call.
TEXT_PUSH_KINDS = {
    "PUSH_NAME": "speaker",
    "PUSH_CHAPTER": "chapter",
    "PUSH_CHOICE": "choice",
    "PUSH_NOTICE": "notice",
    "PUSH_TEXT_FORMAT": "format",
}

# Main opcode byte -> declarative encoding and VM-facing name.
OPCODES = {
    0x00: {"mnemonic": "PUSH", "length": "variant", "operands": ["push_subopcode", "variant_payload"]},
    0x01: {"mnemonic": "POP", "length": 1, "operands": []},
    0x02: {"mnemonic": "OP", "length": "variant", "operands": ["operator_subopcode", "optional_cast_type"]},
    0x03: {"mnemonic": "END_SCRIPT", "length": 1, "operands": []},
    0x04: {"mnemonic": "JUMP", "length": 5, "operands": ["u32_jump_table_index"]},
    0x05: {"mnemonic": "JUMP_IF_FALSE", "length": 5, "operands": ["u32_jump_table_index"]},
    0x06: {"mnemonic": "JUMP_IF_TRUE", "length": 5, "operands": ["u32_jump_table_index"]},
    0x07: {"mnemonic": "JUMP_IF_EQUAL", "length": 5, "operands": ["u32_jump_table_index"]},
    0x08: {"mnemonic": "JUMP_SYMBOL", "length": "2 + nul_terminated_string_length", "operands": ["symbol_name"]},
    0x09: {"mnemonic": "TAILCALL_SCRIPT", "length": "1 + two_nul_terminated_strings", "operands": ["script_path", "entry_name"]},
    0x0A: {"mnemonic": "CALL_SCRIPT", "length": "1 + two_nul_terminated_strings", "operands": ["script_path", "entry_name"]},
    0x0B: {"mnemonic": "TEXT_COMMAND", "length": "1 + nul_terminated_string_length", "operands": ["command_text"]},
    0x0C: {"mnemonic": "CALL_HOST", "length": 6, "operands": ["u32_native_id", "u8_argument_count"]},
}

# PUSH extension byte -> semantic mnemonic, payload encoding, and size.
PUSH_SUBOPCODES = {
    0x06: {"mnemonic": "PUSH_I32", "payload": "s32le", "length": 4},
    0x09: {"mnemonic": "PUSH_F32", "payload": "f32le", "length": 4},
    0x0A: {"mnemonic": "PUSH_STRING", "payload": "cstring", "length": "variable"},
    0x0B: {"mnemonic": "INDEX_GLOBAL", "payload": "u32le", "length": 4},
    0x0C: {"mnemonic": "INDEX_LOCAL", "payload": "u32le", "length": 4},
}

# OP extension byte -> user-facing mnemonic. Values not present are invalid.
OP_SUBOPCODES = {
    0x00: "POST_INCREMENT",
    0x01: "POST_DECREMENT",
    0x02: "PRE_INCREMENT",
    0x03: "PRE_DECREMENT",
    0x04: "UNARY_PLUS",
    0x05: "UNARY_MINUS",
    0x06: "LOGICAL_NOT",
    0x07: "BITWISE_NOT",
    0x08: "CAST",
    0x09: "MULTIPLY",
    0x0A: "DIVIDE",
    0x0B: "MODULO",
    0x0C: "ADD",
    0x0D: "SUBTRACT",
    0x0E: "SHIFT_LEFT",
    0x0F: "SHIFT_RIGHT",
    0x10: "LESS_THAN",
    0x11: "GREATER_THAN",
    0x12: "LESS_EQUAL",
    0x13: "GREATER_EQUAL",
    0x14: "EQUAL",
    0x15: "NOT_EQUAL",
    0x16: "BITWISE_AND",
    0x17: "BITWISE_XOR",
    0x18: "BITWISE_OR",
    0x1C: "ASSIGN",
    0x1D: "MULTIPLY_ASSIGN",
    0x1E: "DIVIDE_ASSIGN",
    0x1F: "MODULO_ASSIGN",
    0x20: "ADD_ASSIGN",
    0x21: "SUBTRACT_ASSIGN",
    0x22: "SHIFT_LEFT_ASSIGN",
    0x23: "SHIFT_RIGHT_ASSIGN",
    0x24: "BITWISE_AND_ASSIGN",
    0x25: "BITWISE_OR_ASSIGN",
    0x26: "BITWISE_XOR_ASSIGN",
}

# Loader sub_4374C0 explicitly accepts only selector 1 in its CAST branch.
# The interpreter has paths for 1..9, but its loader acceptance for 2..9 is
# not safe to claim, so the editing tool is deliberately strict.
SAFE_CAST_TYPES = {0x01}

JUMP_OPCODES = {0x04, 0x05, 0x06, 0x07}
STRING_OPCODES = {0x08, 0x09, 0x0A, 0x0B}
