# AdvSys_T SCD 虚拟机分析

本分析针对 `exe/S_RYOUKI.EXE` 及 `DATA_unpack` 的 598 个脚本。地址为 IDA 伪代码和汇编使用的 PE 虚拟地址。参考 `exe/S_RYOUKI.c` 和 `exe/S_RYOUKI.asm`。下表的助记符为本项目命名。未找到编译器原名。

## 文件布局和执行

| 位置 | 类型 | 含义 | 证据 |
|---|---|---|---|
| 0x00 | u32 | 指令数 | `4145E0` 的舞台前缀迭代 |
| 0x04 | u32 | 指令表文件偏移 | `42A1B0` | 
| 0x08 | u32 | 参数区文件偏移 | `42A1B0` |
| 0x0C | u32 | 文本池文件偏移 | `40C0A0`，`42A1B0`，`4145E0` |
| 0x10 | u32 | 入口数 | `429FF0` |
| 0x14 | u32 | 入口表文件偏移 | `429FF0` |
| 指令表 | 每条 `u16 opcode, u16 metadata, u32 offset` | 普通条目为参数区相对偏移。`01` 为文本池相对偏移 | `42A287` 的间接调用及 `425100` |
| 参数区 | 顺序拼接的操作数 | 含动态宽度数值、裸 u16 和文本池相对 u32 | `424E40`、`424F00`、`424EB0` |
| 文本池 | 顺序拼接的 NUL 结尾槽 | 尺寸由下一段起点确定。计数字符串另存长度 | `425100`、`4194F0`、`408540`、`408590` |
| 入口表 | 每条 `i16 entry_id, i16 instruction_index` | 跳转键及目标指令序号 | `429FF0` |

头和数值均为 little-endian，记录大小固定为 8。调度器以序号作 PC，按 `script + code_start + PC * 8` 取指令，通常递增 PC。入口 ID 先由 `429FF0` 查表，结果才是下一条指令的序号。数值为零的分支在对应 handler 中可禁用跳转。调用通过 `424F90` / `425480` / `425AC0` 保存调用者的脚本、入口状态和 PC，`RET` 用运行时栈恢复，后续调度沿原记录前进。VM 主要使用变量区、标志位和引擎状态。调用栈专用于控制流。没有被操作数寻址的通用数据栈。动态目标保留 `var`/`ind` 形式。

本批文件均从 24 开始紧密排列指令表，随后是参数区、文本池和入口表。入口表恰好抵达 EOF。参数指针对非 TEXT 记录单调递增或持平。无参数记录保留当前参数游标，因而可和下一条或段尾共享地址。舞台前缀加载器 `4145E0` 直接处理 `67` 至 `6D`，其中 `6B`–`6D` 在主调度器会走无效指令 handler。没有附加字节对齐，观察到奇数地址及无间隔的连续记录。`40C0A0` 直接使用 `40BD90` 提供的 SCD 数据，本批解封后的 SCD 无进一步加密或压缩层。

`01`、`46`、`7D`、`7E` 的记录 metadata 是文本长度，长度不包括池槽最后一个 NUL。`01` 可含内部 NUL，游戏将它作为换行处理。`46` 入队时把额外终止符一起复制，`45`/`47` 打开选择 UI。`7D` 复制到 24 字节的标题槽，允许至多 23 字节。`7E` 保存回顾段落的地址及长度。`94` 用 NUL 终止的标签字符串。资源和脚本名是通过同一个池解析的 NUL 终止符号。`409FC0` 对脚本和部分资源名中的 `@` 进行运行时编号填充。

`417F90` 的文本更新路径分发 ASCII 控制语法，命令细节见 `416F00`–`417EE0`。本批普通对话有 `00` 和 `09` 控制字节。依规范用 `{{00}}`、`{{09}}`，语义 `\n` 等价于本游戏的对话换行字节 `00`。`01` 中的 `!`、`#`、`%`、`$`、`@`、`<`、`>` 等语法保留。CP932 由引擎字符处理及全部文本槽可解码性确认。`41` 存储动态数值操作数形式的字形码，常量是大端拼写的双字节正文字符，handler 在写字形数组时交换两字节。组装改编码时也转换这些常量。三个 `FB82` 厂商别名经 CP932 解码为 U+FA1B，Python 默认编码为 `EE65`，工具用占位符记录原字节。

## 参数格式与子类型

指令分发没有独立 sub-opcode 字节。数值 tag、模式参数和 arity 变体由具体 handler 决定。`opcodelist.py` 的 `operand_schema` 和 `VALUE_VARIANTS` 定义边界。下表的 `*` 表示重复至参数个数。`c` 是计数字符串，`01` 用记录自身偏移，其余用参数区的 u32。`s/f/t` 为资源符号、脚本符号或显示字符串的 u32 池指针。`w/b` 是裸 u16/u8，`v/r/j/x/q/h/g` 属同一数值编码并分别标注值、写入目标、当前脚本入口、外部入口、比较模式、标志模式和字形。

| tag & 7 | `v`（`424E40`） | `r`（`424F00`） | 参数总长 |
|---|---|---|---|
| 0 / 4 | 立即数 | 无目的变量 | 2 |
| 1 / 5 | 立即数 | 无目的变量 | 3 |
| 2 | 变量读取 | 变量 ID | 2 |
| 3 | 变量读取 | 变量 ID | 3 |
| 6 | 间接变量读取 | 从变量取目的 ID | 2 |
| 7 | 间接变量读取 | 从变量取目的 ID | 3 |

无目的变量时运行时读取函数返回 -1 且不推进自己的光标。样本中此类参数仍由原编译器落盘，汇编明确保留。高位 tag 位按原值回写。`13` 比较模式 0–5 为 `GT/GE/EQ/LE/LT/NE`，`14` 的 0–2 为 `CLEAR/SET/TOGGLE`。`15/16` 的模式 0 要求所有 flag 置位，1 要求所有 flag 清零，2 要求任一 flag 置位，3 要求任一 flag 清零。条件不触发时由调度器继续下一条。任意运行时选择器仍可以经合法数值变体表达。`71` 的 handler 读取后丢弃一个数值，样本记录的 metadata 为 0 且无自己的参数空间。`6E` 在第八个带 tag 参数之后读裸条件标志，0 提前结束。样本有一个 `w` 终止项。`91` 的样本包含两个使用的参数和第三个编译器参数，第三个保留。

## Opcode 表

每条指令的 `byte_pattern` 为首个 u16 little-endian 值，表中数字为该 u16 的十六进制写法。固定长度为 8 字节。参数变体由上文及格式列说明。处理地址来自 `0042A287` 引用的 `004624A8` 分发表。表内 129 个定义包含主调度有效指令以及舞台加载器另有语义的三项。分发表有 246 槽，未定义指令槽走 `4250E0` 的非法指令报错路径。

| Opcode | 助记符 | 参数格式 | IDA handler | 操作 |
|---|---|---|---|---|
| `01` | `TEXT` | `c` | `00425100` | Append counted text to the dialogue buffer |
| `0A` | `JMP` | `j` | `004251B0` | Jump through current module entry table if nonzero |
| `0B` | `SWITCH_JMP` | `vj*` | `004251D0` | Select a local entry using a value as the index |
| `0C` | `JMP_SCRIPT` | `fx` | `004252D0` | Load a script and jump to its numbered entry |
| `0D` | `JMP_IF_INPUT` | `vj` | `004253A0` | Test engine input status and branch |
| `0E` | `CALL` | `jv*` | `004253F0` | Call local entry and write optional arguments to variables starting at 6000 |
| `0F` | `SWITCH_CALL` | `vj*` | `00425480` | Select a local call target using an index |
| `10` | `CALL_SCRIPT` | `fxv*` | `004255D0` | Load a script and call an entry with optional arguments |
| `11` | `CALL_SYSTEM` | `xv*` | `00425710` | Call an entry in SYSTEM with optional arguments |
| `12` | `RET` | `-` | `004257C0` | Return via dynamic call stack and restore caller module |
| `13` | `JMP_COMPARE` | `vqvj` | `00425880` | Compare unsigned values and branch to a local entry |
| `14` | `UPDATE_FLAGS` | `hw*` | `00425940` | Clear set or toggle the indicated flag words |
| `15` | `JMP_FLAGS` | `vjw*` | `004259A0` | Conditionally branch or continue based on flag words |
| `16` | `CALL_FLAGS` | `vjw*` | `00425AC0` | Conditionally call an entry based on flag words |
| `17` | `SET_VAR` | `rv` | `00425C30` | Assign a value to a variable |
| `18` | `SET_VAR_RANDOM` | `rv*` | `00425C80` | Assign a randomly selected value from the list |
| `19` | `SET_VAR_INDEXED` | `rvv*` | `00425D80` | Assign a list value selected using modulo indexing |
| `1A` | `ADD_VAR` | `rv` | `00425EB0` | Add to a variable |
| `1B` | `SUB_VAR` | `rv` | `00425F20` | Subtract from a variable |
| `1C` | `MUL_VAR` | `rv` | `00425F90` | Multiply a variable |
| `1D` | `DIV_VAR` | `rv` | `00426000` | Divide a variable |
| `1E` | `MOD_VAR` | `rv` | `00426080` | Calculate variable remainder |
| `1F` | `OR_VAR` | `rv` | `00426100` | Bitwise OR into a variable |
| `20` | `AND_VAR` | `rv` | `00426170` | Bitwise AND into a variable |
| `21` | `RANDOM_VAR` | `rv` | `004261E0` | Assign a bounded random result |
| `24` | `WAIT` | `vv` | `00426230` | Set a timer and optionally wait on it |
| `25` | `WAIT_EVENT` | `vv` | `004262A0` | Wait on an engine event selected by mode |
| `26` | `CLEAR_TIMER` | `-` | `00426360` | Clear the current timer state |
| `27` | `SET_TIMER` | `v` | `00426370` | Set a timer without the wait opcode's flags |
| `28` | `AUDIO_PLAY_SLOT` | `vv` | `00426380` | Play or stop by audio ID and slot |
| `29` | `AUDIO_SLOT_CTL` | `vv` | `00426400` | Change audio slot state or playback |
| `2A` | `PLAY_VOICE` | `s` | `004264A0` | Play named voice cue |
| `2B` | `AUDIO_LOAD_SLOT` | `vsvv` | `00426580` | Load or stop a named stream in an audio slot |
| `2C` | `AUDIO_PLAY_NAMED` | `sv` | `00426640` | Play a named sound with an explicit numeric parameter |
| `2D` | `PLAY_MOVIE` | `s` | `00426700` | Play a named movie |
| `31` | `READ_LOCAL_TIME` | `rrrrrr` | `004267A0` | Store local year month day hour minute and second |
| `32` | `INPUT_ENABLE` | `v` | `00426980` | Change script input enable state |
| `33` | `INPUT_MODE` | `v` | `004269A0` | Set engine input mode |
| `34` | `INPUT_CONFIG` | `vv` | `004269C0` | Set input state using two values |
| `35` | `READ_MOUSE_POS` | `rr` | `004269F0` | Store current mouse X and Y through two variables |
| `36` | `DRAW_MODE` | `v` | `00426A70` | Select script drawing or display mode |
| `37` | `SET_COLOR` | `vvvv` | `00426AC0` | Define a colour slot from three channel values |
| `38` | `DEFINE_TEXTBOX` | `vvvvvvvvvv` | `00426B10` | Define a text box and its drawing parameters |
| `39` | `DEFINE_TEXT_REGION` | `vvvvvvvv` | `00426BB0` | Configure text region and drawing parameters |
| `3A` | `DEFINE_TEXT_AREA` | `vvvvvv` | `00426C30` | Set text drawing area and geometry |
| `3B` | `TEXTBOX_SHOW` | `vv` | `00426C80` | Show text box with transition |
| `3C` | `TEXTBOX_HIDE` | `vv` | `00426D30` | Hide text box with transition |
| `3D` | `TEXTBOX_CLEAR` | `vv` | `00426DD0` | Clear the selected text box |
| `3E` | `TEXTBOX_STYLE` | `vv` | `00426D90` | Update a text box style word |
| `3F` | `TEXTBOX_SCROLL` | `vv` | `00426E40` | Update text box scroll geometry |
| `40` | `TEXTBOX_COLORS` | `vvvv` | `00426E60` | Apply three configured colours to a text box |
| `41` | `SET_KINSOKU` | `vg*` | `00426EB0` | Set opening or closing line-break prohibition glyph list |
| `42` | `REGISTER_TEXT_ALIAS` | `vtt` | `00426F30` | Register paired strings with a mode guard |
| `43` | `TEXT_NAMED_CONFIG` | `vsv` | `00427060` | Configure a named text subsystem item |
| `44` | `DEFINE_MENU_BOX` | `vvvvvvvv` | `00427140` | Set choice UI drawing configuration |
| `45` | `SELECT_JMP` | `vrj*` | `004271B0` | Add numbered destinations and open the choice UI |
| `46` | `CHOICE_TEXT` | `wjc` | `004272E0` | Queue counted selection text and a target gated by a flag |
| `47` | `SHOW_QUEUED_CHOICES` | `vvvr` | `00427370` | Display queued choices with window settings and output variable |
| `48` | `CHOICE_UI_CONFIG` | `vvvvvvvvvvv` | `00427560` | Configure choice-window drawing |
| `49` | `SELECT_INDEXED` | `vrvvvv` | `00427600` | Display an indexed choice UI and branch via its selection |
| `4A` | `SHOW_TEXT` | `v` | `004276D0` | Render the accumulated dialogue buffer and wait according to mode |
| `4B` | `REQUEST_STATE_1` | `-` | `00427990` | Set main-loop request state to 1 |
| `4C` | `REQUEST_STATE_2` | `-` | `004279A0` | Set main-loop request state to 2 |
| `4D` | `REQUEST_STATE_3` | `-` | `004279B0` | Set main-loop request state to 3 |
| `4E` | `YIELD_VM` | `v` | `004279C0` | Set the dispatcher yield flag and update the event mask |
| `4F` | `EVAL_UNUSED` | `v` | `00427A40` | Evaluate an operand and call a no-op |
| `50` | `SET_EFFECT_TIMER` | `vvv` | `00427A50` | Update delay and display event flags |
| `51` | `DISPLAY_PAIR` | `vv` | `00427B30` | Update display control values |
| `52` | `COLOR_EFFECT` | `vv` | `00427BC0` | Apply a colour effect with two values |
| `53` | `IMAGE_SLOT_CTL` | `vvv` | `00427C60` | Change an image slot and transition state |
| `54` | `LOAD_IMAGE` | `vs` | `00427C90` | Load a named image into a slot |
| `55` | `LOAD_IMAGE_EX` | `vsv` | `00427D20` | Load a named image with an extra evaluated value |
| `58` | `IMAGE_REGION` | `vvvvvvv` | `00427DB0` | Configure an image region with a colour slot |
| `59` | `IMAGE_BLEND` | `vvvvvvvv` | `00427E30` | Blend configured image regions |
| `5A` | `IMAGE_REGION_EX` | `vvvvvvvvvv` | `00427EC0` | Update extended image region drawing parameters |
| `5B` | `IMAGE_BLEND_EX` | `vvvvvvvvvv` | `00427F70` | Apply extended image blending parameters |
| `5C` | `IMAGE_RECT` | `vvvvvvvv` | `00428020` | Configure an image rectangle |
| `5D` | `DEFINE_UI_ELEMENT` | `vvvvvvvv` | `004280A0` | Configure an interactive screen element |
| `5E` | `UI_ELEMENT_CTL` | `vv` | `00428140` | Change two values for an interactive screen element |
| `5F` | `RESET_UI_ELEMENTS` | `-` | `00428160` | Reset interactive screen elements |
| `60` | `MUSIC_CONTROL` | `vv` | `00428170` | Apply a two-value music control |
| `62` | `JMP_RESOURCE_TEST` | `vsj` | `004281A0` | Branch after testing for a named image or sound resource |
| `64` | `LOAD_STAGE_SCRIPT` | `sfv*` | `004282C0` | Load named stage resources and the associated SCD |
| `65` | `UNLOAD_STAGE` | `-` | `004284D0` | Fade out and unload current stage resources |
| `66` | `REBUILD_STAGE` | `-` | `00428560` | Recreate stage state and actor objects |
| `67` | `DEFINE_SPRITE` | `wwwwwwwwww` | `00428820` | Define sprite sheet and bounds |
| `68` | `DEFINE_ANIMATION` | `ww*` | `004287E0` | Define animation slot and frame-duration pairs ending in duration 65535 |
| `69` | `DEFINE_ACTOR` | `wwwwww` | `00428800` | Bind an actor slot to a sprite definition and initial attributes |
| `6A` | `DEFINE_ACTOR_SCRIPT` | `wfww` | `00428840` | Bind actor metadata to a script and numbered event |
| `6B` | `DEFINE_ACTOR_STATIC` | `www` | `004145E0 / 004250E0` | Stage prefix actor metadata consumed by the stage scanner |
| `6C` | `STAGE_MARKER` | `-` | `004145E0 / 004250E0` | Stage prefix marker consumed without reading parameters |
| `6D` | `STAGE_LOAD_IMAGE` | `wsww` | `004145E0 / 004250E0` | Stage prefix image preload plus retained compiler words |
| `6E` | `SHOW_ACTOR_IF` | `vvvvvvvvw*` | `004288D0` | Show actor when time and flag conditions match |
| `6F` | `MOVE_ACTOR` | `vvvv` | `00428A00` | Move actor and set optional travel time |
| `70` | `ROTATE_ACTOR` | `vvvv` | `00428A70` | Change actor facing or movement orientation |
| `71` | `SHOW_STAGE` | `-` | `00428AE0` | Activate stage and position camera, with an unused speculative operand read |
| `72` | `POSITION_ACTOR` | `vvvvvvv` | `00428B40` | Set actor position and pose fields |
| `73` | `ACTOR_ACTION` | `vvv` | `00428BD0` | Set actor action or special animation |
| `74` | `CLEAR_ACTORS` | `-` | `00428C70` | Reset actor state |
| `75` | `ACTOR_MOTION` | `vvv` | `00428C80` | Set timed actor motion parameters |
| `76` | `ACTOR_STATE` | `vvv` | `00428D20` | Update actor state parameters |
| `77` | `STAGE_MODE` | `v` | `00428D50` | Set stage mode or reset to mode three |
| `78` | `SET_STAGE_TILESET` | `s` | `00428D70` | Load the named stage tile/room asset |
| `79` | `ACTOR_VISIBLE` | `vv` | `00428CC0` | Toggle actor visibility |
| `7A` | `RESUME_STAGE` | `-` | `00428760` | Restore normal stage display and run state |
| `7C` | `RECAP_BEGIN` | `vvvvvv` | `00429F10` | Begin a recap entry with display metadata |
| `7D` | `RECAP_TITLE` | `c` | `00429F70` | Copy a counted recap title to a fixed title slot |
| `7E` | `RECAP_TEXT` | `c` | `00429FA0` | Register a counted recap line |
| `7F` | `RECAP_SHOW` | `-` | `00429FD0` | Run recap display and close its UI |
| `80` | `RECAP_CLOSE` | `-` | `00429FE0` | Close recap UI in mode one |
| `82` | `LOAD_DISPLAY` | `svv` | `00428E40` | Load named screen image with transition settings |
| `83` | `BLEND_DISPLAY` | `svvv` | `004290C0` | Blend a named screen image with parameters |
| `84` | `FADE_DISPLAY` | `vvv` | `00429970` | Fade the current display with mode and duration |
| `85` | `SET_GAME_TIME` | `vv` | `00429A50` | Set in-game hour and minute |
| `86` | `ADD_GAME_TIME` | `vv` | `00429A70` | Advance time and fire scheduled script if due |
| `87` | `JMP_TIME_RANGE` | `vvvvj` | `00429B40` | Branch when game time is in range |
| `88` | `SET_TIME_EVENT` | `vvfx` | `00429BA0` | Schedule a script and entry at a game time |
| `89` | `SCAN_STAGE_EVENT` | `-` | `00429C30` | Scan stage data and dispatch a matching external event |
| `8A` | `JMP_RANDOM` | `j*` | `00429C40` | Choose a random entry from the list |
| `8B` | `SET_MISC_WORD` | `v` | `00429D20` | Set engine miscellaneous state word |
| `8C` | `DISPLAY_LAYER` | `vvvvv` | `00429270` | Load or transition a configured display layer |
| `8D` | `CALL_SYSTEM_MENU` | `vvv` | `00429420` | Store three menu parameters and call SYSTEM entry 5000 |
| `8E` | `LOAD_DISPLAY_ASSET` | `svv` | `00429480` | Load named display asset and apply transition |
| `8F` | `LOAD_OVERLAY` | `s` | `00429820` | Load a named display overlay |
| `90` | `DISPLAY_LAYER_EX` | `vvvv` | `004298D0` | Load an extended display layer |
| `91` | `DISPLAY_TRANSITION` | `vvv*` | `00429710` | Perform transition with two used values and compiler extra value |
| `92` | `OPEN_OPTIONS` | `-` | `00429D60` | Open the engine options dialog |
| `93` | `DISPLAY_DELAY` | `v` | `00429DC0` | Wait on a timed display change |
| `94` | `DRAW_LABEL` | `vvvt` | `00429E30` | Draw a NUL-terminated string using given style or position values |

## 使用方式

在汉化目录执行以下命令。单文件的 `-o` 可指定完整文件名，也可指向已有目录。目录输入递归处理，输出保留子目录结构。

```powershell
python disassembler.py DATA_unpack/AKIR01A.SCD -o AKIR01A.asm.txt --encoding cp932
python assembler.py AKIR01A.asm.txt -o AKIR01A.rebuild.SCD --encoding cp932
python disassembler.py DATA_unpack -o SCD_asm --encoding cp932
python assembler.py SCD_asm -o SCD_gbk --encoding gbk
```

单文件默认输出 `<basename>.asm.txt` 或 `<basename>.rebuild`。目录默认在输入目录旁生成 `<目录名>_asm` 或 `<目录名>_rebuild`。汇编器查找 `*.asm.txt` 和 `asm.txt`，反汇编器查找 `*.SCD`，扩展名大小写均可。两工具接受多个路径，可由 Python 文件关联传入拖放参数。汇编省略 `--encoding` 时使用 `.encoding`，手写 ASM 省略该字段时使用 CP932。语义文件始终是 UTF-8。

- 对话使用 `TEXT TextRef ID "正文"`，选择肢使用 `CHOICE_TEXT flag target ChoiceRef ID "文本"`。`CHOICE_TEXT` 只恢复选择队列条目。`RECAP_TITLE`、`RECAP_TEXT` 及 `DRAW_LABEL` 分别保留对应的文本来源。
- `.pool` 的 `.slot` 规定文本物理顺序。文本 ID 由原偏移派生，语法把它当作符号，重新布局后偏移按当前声明计算。同一个 ID 的任一引用可编辑，汇编器相对于共享槽的原文摘要识别修改并统一生成槽内容。修改成两个不同内容会报冲突。需要两份内容时，在 `.pool` 增加一条新 `.slot`，并把相应引用改为新 ID。
- `.entry` 的数字是引擎查表键，行末标签是目标指令。指令增删或移动时，目标指令索引由标签重新生成。保留跨脚本所用的入口编号。`ScriptRef` 指示模块，`external_N` 是该模块的引擎查表键。`CALL_SYSTEM` 的模块是固定的 SYSTEM。`@` 模板和变量入口在运行时求值，保留源值。
- 双引号内可以使用 `\"`、`\\`、`\{` 和 `{{XX}}` 或 `{{XX:YY}}`。对话里的 `\n` 生成内部 `00` 换行。槽最后的 NUL 自动补齐。变长编码后更新各条计数、池指针和段偏移。裸 `.byte` 只用于边界确认后的不透明数据。本批文本池没有间隙。数值操作数形如 `imm16:100` 或 `var16:50`，附加 `[0xNN]` 可显式保留非默认 tag。
- `--encoding gbk` 处理全部文本槽和静态字形，包括未编辑的内容。控制占位符仍以字节写回。可解码的 CP932 厂商别名在切换编码时作为对应字符重新编码。不支持的字符按文本 ID、行号和 Unicode 码位报错，批处理继续处理其他脚本，失败时退出码为 1。
- 原始大小和 SHA-256 写入 ASM。语义内容与源编码均维持原值时，汇编器自动校验原始大小和 SHA-256。遇到错误的单个输出不会被写入。回滚可以直接重新使用 `DATA_unpack` 的对应 `.SCD`。

## 验证记录

- 原样本 598 个脚本，235,335 条记录、9,373 个入口和 88 种样本 opcode。整库按文件名升序拼接 `ASCII 文件名 + NUL + 原始 SHA-256 的 32 字节`，对结果求 SHA-256 为 `cb3b5c428b9fe22b2c4dda9fe5bfdb709352a47bd4a5fb194d1eb9a7677b9072`。
- CP932 对整库执行目录反汇编和目录回编。598 / 598 逐字节相同，并逐文件比较 SHA-256。`AKIR01A.SCD` 的 SHA-256 为 `a6dbd9d1d0adc2f69f29bfa8ee4c5155b0f384bd50b37012b7a08c4650c48701`。
- 合成 `asm.txt` 样例分别测试不改动逐字节回编和 GBK 变长编辑。修改一处共享引用后，两处按同一槽写入，后续选择肢池指针平移。插入一条指令后，入口表索引从 6 变为 7。未编辑的文本和字形也按 GBK 重新编码，回读内容一致。
- 对真实样本 `GEKI0105.SCD` 进行了 GBK 变长测试。将一条 57 字节正文改为 28 字节的测试文本，回读命中新文本，文件长度按差值更新，入口表逐项一致。
- 目录 GBK 试验成功 305 个。使用 GBK 重反汇编并逐一比较所有成功文件的文本、资源引用和字形。其余 293 个原文脚本含 GBK 不可表示字符，原样本涉及 `U+30FB`（`・`）、`U+266A`（`♪`）、`U+FA1B`（`福`）、`U+FF7C`（`ｼ`）、`U+FF85`（`ﾅ`）。
- 21 个原脚本存在 43 个查不到本地入口的常量引用。分布为 `15` 33 处、`87` 2 处、`13` 1 处、`0B` 7 处。示例 `AKIR01A.SCD` 的 `loc_00598` 使用入口 3900，当前脚本的入口表缺少该键。工具以 `.unresolved` 和警告保留这些原值。编辑中新引入的未声明符号报错。动态入口和运行时条件分支属于游戏运行验证范围。
- 负例覆盖未知 opcode、非法入口目标、未声明跳转、无效字节占位符、禁止的字符串转义、共享文本冲突和 GBK 编码错误。多文件参数与嵌套目录默认命名通过。游戏内显示、资源调用和 GBK 字库兼容性尚未实测。
