"""AdvSys_T SCD instruction definitions for the S_RYOUKI build.

See vm_analysis.md for the dispatcher, layout, and operand evidence.
"""
from dataclasses import dataclass


@dataclass(frozen=True)
class Opcode:
    number: int
    handler: int
    mnemonic: str
    schema: str
    description: str
    length: int = 8


# Schema alphabet: v=value, r=destination, j=local entry, x=external entry,
# w=word, b=byte, s=resource C string, f=script C string, c=counted text,
# g=packed glyph, q=comparator, h=flag mode, t=display C string.
# A terminal letter followed by * repeats to the record's operand count.
# '-' has no payload.
TABLE = """\
01 425100 TEXT              c          Append counted text to the dialogue buffer
0A 4251B0 JMP               j          Jump through current module entry table if nonzero
0B 4251D0 SWITCH_JMP        vj*        Select a local entry using a value as the index
0C 4252D0 JMP_SCRIPT        fx         Load a script and jump to its numbered entry
0D 4253A0 JMP_IF_INPUT      vj         Test engine input status and branch
0E 4253F0 CALL              jv*        Call local entry and write optional arguments to variables starting at 6000
0F 425480 SWITCH_CALL       vj*        Select a local call target using an index
10 4255D0 CALL_SCRIPT       fxv*       Load a script and call an entry with optional arguments
11 425710 CALL_SYSTEM       xv*        Call an entry in SYSTEM with optional arguments
12 4257C0 RET               -          Return via dynamic call stack and restore caller module
13 425880 JMP_COMPARE       vqvj       Compare unsigned values and branch to a local entry
14 425940 UPDATE_FLAGS      hw*        Clear set or toggle the indicated flag words
15 4259A0 JMP_FLAGS         vjw*       Conditionally branch or continue based on flag words
16 425AC0 CALL_FLAGS        vjw*       Conditionally call an entry based on flag words
17 425C30 SET_VAR           rv         Assign a value to a variable
18 425C80 SET_VAR_RANDOM    rv*        Assign a randomly selected value from the list
19 425D80 SET_VAR_INDEXED   rvv*       Assign a list value selected using modulo indexing
1A 425EB0 ADD_VAR           rv         Add to a variable
1B 425F20 SUB_VAR           rv         Subtract from a variable
1C 425F90 MUL_VAR           rv         Multiply a variable
1D 426000 DIV_VAR           rv         Divide a variable
1E 426080 MOD_VAR           rv         Calculate variable remainder
1F 426100 OR_VAR            rv         Bitwise OR into a variable
20 426170 AND_VAR           rv         Bitwise AND into a variable
21 4261E0 RANDOM_VAR        rv         Assign a bounded random result
24 426230 WAIT              vv         Set a timer and optionally wait on it
25 4262A0 WAIT_EVENT        vv         Wait on an engine event selected by mode
26 426360 CLEAR_TIMER       -          Clear the current timer state
27 426370 SET_TIMER         v          Set a timer without the wait opcode's flags
28 426380 AUDIO_PLAY_SLOT   vv         Play or stop by audio ID and slot
29 426400 AUDIO_SLOT_CTL    vv         Change audio slot state or playback
2A 4264A0 PLAY_VOICE        s          Play named voice cue
2B 426580 AUDIO_LOAD_SLOT   vsvv       Load or stop a named stream in an audio slot
2C 426640 AUDIO_PLAY_NAMED  sv         Play a named sound with an explicit numeric parameter
2D 426700 PLAY_MOVIE        s          Play a named movie
31 4267A0 READ_LOCAL_TIME   rrrrrr     Store local year month day hour minute and second
32 426980 INPUT_ENABLE      v          Change script input enable state
33 4269A0 INPUT_MODE        v          Set engine input mode
34 4269C0 INPUT_CONFIG      vv         Set input state using two values
35 4269F0 READ_MOUSE_POS    rr         Store current mouse X and Y through two variables
36 426A70 DRAW_MODE         v          Select script drawing or display mode
37 426AC0 SET_COLOR         vvvv       Define a colour slot from three channel values
38 426B10 DEFINE_TEXTBOX    vvvvvvvvvv Define a text box and its drawing parameters
39 426BB0 DEFINE_TEXT_REGION vvvvvvvv  Configure text region and drawing parameters
3A 426C30 DEFINE_TEXT_AREA  vvvvvv     Set text drawing area and geometry
3B 426C80 TEXTBOX_SHOW      vv         Show text box with transition
3C 426D30 TEXTBOX_HIDE      vv         Hide text box with transition
3D 426DD0 TEXTBOX_CLEAR     vv         Clear the selected text box
3E 426D90 TEXTBOX_STYLE     vv         Update a text box style word
3F 426E40 TEXTBOX_SCROLL    vv         Update text box scroll geometry
40 426E60 TEXTBOX_COLORS    vvvv       Apply three configured colours to a text box
41 426EB0 SET_KINSOKU       vg*        Set opening or closing line-break prohibition glyph list
42 426F30 REGISTER_TEXT_ALIAS vtt      Register paired strings with a mode guard
43 427060 TEXT_NAMED_CONFIG vsv        Configure a named text subsystem item
44 427140 DEFINE_MENU_BOX   vvvvvvvv   Set choice UI drawing configuration
45 4271B0 SELECT_JMP        vrj*       Add numbered destinations and open the choice UI
46 4272E0 CHOICE_TEXT       wjc        Queue counted selection text and a target gated by a flag
47 427370 SHOW_QUEUED_CHOICES vvvr     Display queued choices with window settings and output variable
48 427560 CHOICE_UI_CONFIG  vvvvvvvvvvv Configure choice-window drawing
49 427600 SELECT_INDEXED    vrvvvv     Display an indexed choice UI and branch via its selection
4A 4276D0 SHOW_TEXT         v          Render the accumulated dialogue buffer and wait according to mode
4B 427990 REQUEST_STATE_1   -          Set main-loop request state to 1
4C 4279A0 REQUEST_STATE_2   -          Set main-loop request state to 2
4D 4279B0 REQUEST_STATE_3   -          Set main-loop request state to 3
4E 4279C0 YIELD_VM          v          Set the dispatcher yield flag and update the event mask
4F 427A40 EVAL_UNUSED       v          Evaluate an operand and call a no-op
50 427A50 SET_EFFECT_TIMER  vvv        Update delay and display event flags
51 427B30 DISPLAY_PAIR      vv         Update display control values
52 427BC0 COLOR_EFFECT      vv         Apply a colour effect with two values
53 427C60 IMAGE_SLOT_CTL    vvv        Change an image slot and transition state
54 427C90 LOAD_IMAGE        vs         Load a named image into a slot
55 427D20 LOAD_IMAGE_EX     vsv        Load a named image with an extra evaluated value
58 427DB0 IMAGE_REGION      vvvvvvv    Configure an image region with a colour slot
59 427E30 IMAGE_BLEND       vvvvvvvv   Blend configured image regions
5A 427EC0 IMAGE_REGION_EX   vvvvvvvvvv Update extended image region drawing parameters
5B 427F70 IMAGE_BLEND_EX    vvvvvvvvvv Apply extended image blending parameters
5C 428020 IMAGE_RECT        vvvvvvvv   Configure an image rectangle
5D 4280A0 DEFINE_UI_ELEMENT vvvvvvvv   Configure an interactive screen element
5E 428140 UI_ELEMENT_CTL    vv         Change two values for an interactive screen element
5F 428160 RESET_UI_ELEMENTS -         Reset interactive screen elements
60 428170 MUSIC_CONTROL     vv         Apply a two-value music control
62 4281A0 JMP_RESOURCE_TEST vsj        Branch after testing for a named image or sound resource
64 4282C0 LOAD_STAGE_SCRIPT sfv*       Load named stage resources and the associated SCD
65 4284D0 UNLOAD_STAGE      -          Fade out and unload current stage resources
66 428560 REBUILD_STAGE     -          Recreate stage state and actor objects
67 428820 DEFINE_SPRITE     wwwwwwwwww Define sprite sheet and bounds
68 4287E0 DEFINE_ANIMATION  ww*        Define animation slot and frame-duration pairs ending in duration 65535
69 428800 DEFINE_ACTOR      wwwwww     Bind an actor slot to a sprite definition and initial attributes
6A 428840 DEFINE_ACTOR_SCRIPT wfww    Bind actor metadata to a script and numbered event
6B 4250E0 DEFINE_ACTOR_STATIC www      Stage prefix actor metadata consumed by the stage scanner
6C 4250E0 STAGE_MARKER      -          Stage prefix marker consumed without reading parameters
6D 4250E0 STAGE_LOAD_IMAGE  wsww       Stage prefix image preload plus retained compiler words
6E 4288D0 SHOW_ACTOR_IF     vvvvvvvvw* Show actor when time and flag conditions match
6F 428A00 MOVE_ACTOR        vvvv       Move actor and set optional travel time
70 428A70 ROTATE_ACTOR      vvvv       Change actor facing or movement orientation
71 428AE0 SHOW_STAGE        -          Activate stage and position camera, with an unused speculative operand read
72 428B40 POSITION_ACTOR    vvvvvvv    Set actor position and pose fields
73 428BD0 ACTOR_ACTION      vvv        Set actor action or special animation
74 428C70 CLEAR_ACTORS      -          Reset actor state
75 428C80 ACTOR_MOTION      vvv        Set timed actor motion parameters
76 428D20 ACTOR_STATE       vvv        Update actor state parameters
77 428D50 STAGE_MODE        v          Set stage mode or reset to mode three
78 428D70 SET_STAGE_TILESET s          Load the named stage tile/room asset
79 428CC0 ACTOR_VISIBLE     vv         Toggle actor visibility
7A 428760 RESUME_STAGE      -          Restore normal stage display and run state
7C 429F10 RECAP_BEGIN       vvvvvv     Begin a recap entry with display metadata
7D 429F70 RECAP_TITLE       c          Copy a counted recap title to a fixed title slot
7E 429FA0 RECAP_TEXT        c          Register a counted recap line
7F 429FD0 RECAP_SHOW        -          Run recap display and close its UI
80 429FE0 RECAP_CLOSE       -          Close recap UI in mode one
82 428E40 LOAD_DISPLAY      svv        Load named screen image with transition settings
83 4290C0 BLEND_DISPLAY     svvv       Blend a named screen image with parameters
84 429970 FADE_DISPLAY      vvv        Fade the current display with mode and duration
85 429A50 SET_GAME_TIME     vv         Set in-game hour and minute
86 429A70 ADD_GAME_TIME     vv         Advance time and fire scheduled script if due
87 429B40 JMP_TIME_RANGE    vvvvj      Branch when game time is in range
88 429BA0 SET_TIME_EVENT    vvfx       Schedule a script and entry at a game time
89 429C30 SCAN_STAGE_EVENT  -          Scan stage data and dispatch a matching external event
8A 429C40 JMP_RANDOM        j*         Choose a random entry from the list
8B 429D20 SET_MISC_WORD     v          Set engine miscellaneous state word
8C 429270 DISPLAY_LAYER     vvvvv      Load or transition a configured display layer
8D 429420 CALL_SYSTEM_MENU  vvv        Store three menu parameters and call SYSTEM entry 5000
8E 429480 LOAD_DISPLAY_ASSET svv       Load named display asset and apply transition
8F 429820 LOAD_OVERLAY      s          Load a named display overlay
90 4298D0 DISPLAY_LAYER_EX  vvvv       Load an extended display layer
91 429710 DISPLAY_TRANSITION vvv*      Perform transition with two used values and compiler extra value
92 429D60 OPEN_OPTIONS      -          Open the engine options dialog
93 429DC0 DISPLAY_DELAY     v          Wait on a timed display change
94 429E30 DRAW_LABEL        vvvt       Draw a NUL-terminated string using given style or position values
"""
# c uses the instruction subfield as a byte length and lives in the text pool.
OPCODES = {}
for row in TABLE.splitlines():
    number, handler, mnemonic, schema, description = row.split(maxsplit=4)
    number = int(number, 16)
    OPCODES[number] = Opcode(number, int(handler, 16), mnemonic, schema, description)
BY_NAME = {op.mnemonic: op for op in OPCODES.values()}

# sub_424E40. The other tag bits are compiler flags ignored by the reader.
VALUE_VARIANTS = {
    0: "imm8", 1: "imm16", 2: "var8", 3: "var16",
    4: "imm8", 5: "imm16", 6: "ind8", 7: "ind16",
}
# sub_424F00 returns immediately on non-variable tags, without consuming them.
DEST_VARIANTS = {2: "dst8", 3: "dst16", 6: "dstvar8", 7: "dstvar16"}
COMPARISONS = ("GT", "GE", "EQ", "LE", "LT", "NE")
FLAG_MODES = ("CLEAR", "SET", "TOGGLE")
HEADER_SIZE = 24
DEFAULT_ENCODING = "cp932"
FORMAT = "Advsys_T.SCD.1"

# Typed references share the same pool. CHOICE_TEXT only queues a reference.
REF_KINDS = {"s": "ResourceRef", "f": "ScriptRef", "t": "StringRef"}
COUNTED = {0x01: "TextRef", 0x46: "ChoiceRef", 0x7D: "TitleRef", 0x7E: "TextRef"}


class SCDFormatError(ValueError):
    pass


def operand_schema(op, count):
    """Return the physical operand sequence for the compiler's record subfield."""
    form = op.schema
    if op.number in COUNTED:
        return form
    if form == "-":
        form = ""
    if form.endswith("*"):
        prefix, repeated = form[:-2], form[-2]
        minimum = len(prefix)
        if op.number in {0x0B, 0x0F, 0x18, 0x19, 0x68, 0x6E, 0x8A}:
            minimum += 1
        if not minimum <= count <= 0x7FFF:
            raise SCDFormatError(f"{op.mnemonic} invalid operand count {count}")
        if op.number == 0x68 and count % 2 == 0:
            raise SCDFormatError("DEFINE_ANIMATION expects slot and frame/duration pairs")
        if op.number == 0x91 and count not in (2, 3):
            raise SCDFormatError("DISPLAY_TRANSITION expects two or three operands")
        return prefix + repeated * (count - len(prefix))
    if len(form) != count:
        raise SCDFormatError(f"{op.mnemonic} expects {len(form)} operands, got {count}")
    return form


def value_type(tag, destination=False):
    if destination:
        return DEST_VARIANTS.get(tag & 7, 'no_dst16' if tag & 1 else 'no_dst8')
    return VALUE_VARIANTS[tag & 7]
