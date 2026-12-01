# ANOS4 脚本 VM

## 文件布局与 IDA 证据

适用于本目录 `unpacked_scr` 中 `ANOS4.EXE` 所加载的版本。`sub_415F70` 调用 PAK 读取和 `COMP` 解压，当前目录已经完成预处理。

| 文件 | 布局 |
| --- | --- |
| `COMMAND.BIN` | 4 字节一条。低 8 位是操作码，高 24 位是 `PARAM.BIN` 从文件开头计的绝对偏移。`sub_4160F0` 读取，正常推进 4 字节。`sub_423710` 主分派，`sub_4228E0`、`sub_424280` 和 `sub_424670` 用于回溯、预扫和等待处理。 |
| `PARAM.BIN` | 参数与后缀表达式按物理顺序紧密存储。多个指令共享记录，部分指令只读取记录前缀或仅共享定位值。`COMMAND` 与 `CONDITION` 的引用集合定义本样本所有记录边界。 |
| `CONDITION.BIN` | `u32` 数量，后接每条 4 个 `u32`。分别为 IF 指令地址、条件为假时跳过的分支标记地址、跳转结束标记地址、`PARAM` 表达式地址。`sub_421040` 和 `sub_417320` 将分支标记地址加 4 作为实际下一条 PC。`sub_4228E0` 回溯使用三个地址。 |
| `SCENE.BIN` | `u32` 数量，随后每条为场景键、关联场景键两个 C 串，再加进入 PC、结束标记 PC、状态字三个 `u32`。`sub_422ED0` 查场景键并装载进入 PC。 |
| `FLAG.BIN` | `u32` 数量及同数量的 C 串，原序决定 flag 索引。 |
| `TUTORIAL.BIN` | `u32` 组数，每组为标题 C 串及 `u32` 条目数；每条固定 5 个 C 串。条目第 1 串是由 `sub_421F40` 建表、被 `OPEN_ANOS_FLAG` 查询的 CP932 内部键，不能按显示编码翻译/重编码；第 2–5 串是显示字段。组标题目前在 GBK 测试中出现疑似乱码，另列为未解决的 UI 编码点。 |
| `CMPLDATE.BIN` | 6 个 `u32`，对应编译年月日时分秒。 |
| `ANOS4.CFG` | 文本配置，按原行保存 CR/LF 和最后一行是否换行。 |

加载表见 `ANOS4.c` 的 `COMMAND.BIN` 到 `CMPLDATE.BIN` 连续调用。数值均小端，本样本无额外对齐、帧首魔数或脚本校验字段。参数记录分割基于 VM 引用和类型规则，无法解释的字节报错。文本按 C 串字段读取，不扫描二进制里的可打印区间。脚本入口为 `COMMAND` 文件偏移 0，地址单位为字节。终点指令允许引用 `PARAM` 尾边界。`GOTO_SCENE` 使用字符串键，由场景表解析间接跳转。

## 操作码及参数

指令编码统一为 `u8 opcode + u24 param_offset`。`opcodelist.py` 中每行给出操作码、助记符、入参格式、IDA handler、语义，下列记号与本节末尾的表对应。`-` 表示引擎不消费该指针处的字段，指针本身仍关联真实参数记录。重叠引用以读满整个区间的合法格式为准。`0E` 的回溯特殊处理涉及共享的多种参数记录，主循环按默认分支跳过。`48` 的末尾参数标记由样本边界确认，主 handler 只读字符串。`21` 和 `2B` 的参数形状由样本边界和相邻指令证实，主分派本身只执行显示状态操作。`07` 的参数可以是场景键，也可以指向参数区末端。`2F` 的运行时数值读取，以及样本中与场景跳转共享字符串的情形单独建模。

- `s` 为 NUL 结尾字符串，只有显示文本按 `--encoding` 编解码。`a` 是素材或图层键，固定 CP932。`k` 是 ANOS 内部变量、场景或标识名，固定 CP932，不能随显示文本改成 GBK。`SET_WINDOW_LABEL` 的 `nss` 字段虽然语法记为 `s`，但本作中是与场景键对应的控制标签，固定保留 CP932；JSON 注入器忽略该类翻译。`FLAG.BIN` 中的 flag 名和配置文件也固定 CP932。TUTORIAL 每条的第 1 串为 CP932 查询键；后 4 串及组标题按显示文本处理（组标题经 GBK 实测疑似仍有 UI 渲染问题）。
- `n` 为有类型立即数。`sub_416150` / `sub_4161B0` 读 `u8` 类型。`1`、`2` 再读 `i32`，保留原类型区别。`0`、`3`、`4` 无附加字节。`3`、`4` 在 `sub_419400` 等图形 handler 触发不同默认选项。`c` 使用相同的物理格式，数值转为 CONDITION 标签。
- `e` 为 `sub_420A60` 执行的后缀式，表达式以 `00 END` 结束，此时栈深必须为 1。`01 CONST i32`、`05 VAR cstr`、`06 FLAG cstr`、`07 FLAG_MARK cstr`、`08 CHOICE_EQ u32 u8` 各压栈一个值。`0D NOT` 取一项。`09 ADD`、`0A SUB`、`0B MUL`、`0C DIV`、`0E OR`、`0F AND`、`10 EQ`、`11 NE`、`12 GT`、`13 GE`、`14 LT`、`15 LE`、`16 BIT_AND`、`17 BIT_OR`、`18 BIT_XOR` 各取两项并压入结果。`02`、`03`、`04` 与超出表范围的值进入错误路径。
- 原文件中不具备此次 VM 语义的未实现主分派孔位按未知 opcode 报错。部分已实现但样本未使用的 handler 来自静态反编译，验证记录按实际样本覆盖区分。

主分派通过全局游戏状态与显式 PC 执行，表达式另用临时操作数栈。指令流与参数数据分离。每个文本字段的物理起点由指令的参数偏移及前序字段确定。后缀表达式的内部 C 串和外部 `PARAM` 文本使用同样的 NUL 终止规则。共享记录内联显示的副本使用同一个 `p_` 标签。汇编时先确认共享记录的最终内容并按原物理顺序建立 `PARAM`，再重定位指令、分支和场景标签。

下表的匹配掩码为 `word & 0xFF`，其余 24 位为参数引用。主指令没有额外的内联子操作码。`n`、`c` 的类型字节和 `e` 的子指令有各自的解码表。助记符为按 IDA 行为命名。

| Opcode | 助记符 | 指令字节数 | 参数格式 | IDA handler | 样本次数 | 行为 |
| --- | --- | ---: | --- | --- | ---: | --- |
| `0x00` | `NOP` | 4 | `-` | `0x00423710` | 0 | Continue dispatch |
| `0x01` | `END_GAME` | 4 | `n` | `0x00416220` | 3 | End the current game flow |
| `0x02` | `CLEAR_WINDOW` | 4 | `-` | `0x00416250` | 2 | Reset the display window |
| `0x03` | `SET_WINDOW_VISIBLE` | 4 | `n` | `0x00416270` | 0 | Toggle window visibility |
| `0x04` | `SET_WINDOW_PAIR` | 4 | `nn` | `0x004162B0` | 1 | Set two window parameters |
| `0x05` | `SET_WINDOW_LABEL` | 4 | `nss` | `0x004183F0` | 1 | Set a numbered pair of window labels |
| `0x06` | `UPDATE_WINDOW` | 4 | `-` | `0x00416300` | 2 | Update window state |
| `0x07` | `SCENE_STOP` | 4 | `k` / `-` | `0x00423710` | 251 | Stop at scene boundary or end of script |
| `0x08` | `IF` | 4 | `c` | `0x00421040` | 5275 | Evaluate condition and select branch |
| `0x09` | `ELSE` | 4 | `c` | `0x00417320` | 1 | Skip to the end of the condition |
| `0x0A` | `END_IF` | 4 | `c` | `0x004228E0` | 5275 | Locate condition markers during reverse traversal |
| `0x0B` | `SCENE_ENTRY` | 4 | `k` | `0x00418510` | 252 | Declare a scene key |
| `0x0C` | `GOTO_SCENE` | 4 | `k` | `0x00422ED0` | 503 | Resolve a scene key and assign its entry PC |
| `0x0E` | `REWIND_STOP` | 4 | `-` | `0x00424670` | 37 | Stop forward-wait traversal at a history boundary |
| `0x0F` | `SET_MAP_PIN` | 4 | `nna` | `0x00424670` | 43 | Read map coordinates and image key during wait traversal |
| `0x10` | `RESET_TEMP_FLAGS` | 4 | `-` | `0x00416F10` | 0 | Clear transient flag bits and tracking list |
| `0x11` | `RESET_WAIT_MODE` | 4 | `-` | `0x00423710` | 0 | Clear both wait mode fields |
| `0x12` | `SET_WAIT_MODE` | 4 | `n` | `0x00416320` | 0 | Set wait mode from the argument |
| `0x13` | `SET_VARIABLE` | 4 | `ke` | `0x004210A0` | 2 | Assign an evaluated expression to a named variable |
| `0x14` | `ADD_VARIABLE` | 4 | `kn` | `0x004186A0` | 14 | Add a value to a named variable |
| `0x15` | `SET_FLAG` | 4 | `k` | `0x004187C0` | 587 | Set the named flag |
| `0x16` | `CLEAR_FLAG` | 4 | `k` | `0x00418880` | 2664 | Clear the named flag |
| `0x17` | `ADD_VARIABLE_ALT` | 4 | `kn` | `0x004186A0` | 3 | Alternate additive variable update |
| `0x18` | `SET_FLAG_ALT` | 4 | `k` | `0x004187C0` | 103 | Alternate set-flag command |
| `0x19` | `CLEAR_FLAG_ALT` | 4 | `k` | `0x00418880` | 0 | Alternate clear-flag command |
| `0x1A` | `OPEN_ANOS_FLAG` | 4 | `k` | `0x00418940` | 198 | Update named flag and ANOS tracking state |
| `0x1B` | `CLOSE_ANOS_FLAG` | 4 | `k` | `0x00418A20` | 69 | Update named flag and clear ANOS tracking state |
| `0x1D` | `RANDOMIZE_VARIABLE` | 4 | `knn` | `0x00418590` | 0 | Assign random value in the specified range |
| `0x1E` | `HISTORY_MARK` | 4 | `-` | `0x00423710` | 13128 | Compiler history marker skipped by forward dispatch |
| `0x1F` | `HISTORY_TEXT_MARK` | 4 | `-` | `0x00424670` | 16614 | Mark a text boundary for reverse traversal |
| `0x20` | `TEXT` | 4 | `ns` | `0x00418EA0` | 16927 | Display text and track its read ID |
| `0x21` | `RUBY_BEGIN` | 4 | `ns` | `0x004301C0` | 9 | Mark start of the base text for a ruby span |
| `0x22` | `RUBY_TEXT` | 4 | `s` | `0x00418FC0` | 9 | Draw ruby text over the marked span |
| `0x23` | `TEXT_WAIT` | 4 | `-` | `0x00416360` | 16591 | Advance text history and optionally wait |
| `0x24` | `TEXT_WAIT_SKIP` | 4 | `-` | `0x004164E0` | 13080 | Advance text history and skip the next command |
| `0x25` | `SET_TEXT_WAIT_MODE_2` | 4 | `-` | `0x00416520` | 0 | Set display wait mode 2 |
| `0x26` | `SET_TEXT_WAIT_MODE_3` | 4 | `-` | `0x00416540` | 0 | Set display wait mode 3 |
| `0x28` | `WAIT_DURATION` | 4 | `n` | `0x004163C0` | 202 | Wait for the specified duration |
| `0x29` | `CHOICE_BEGIN` | 4 | `n` | `0x00416560` | 23 | Begin choice interface and set its group |
| `0x2A` | `CHOICE_ITEM` | 4 | `nn` | `0x004165A0` | 82 | Register a choice item |
| `0x2B` | `CHOICE_SHOW` | 4 | `n` | `0x004165F0` | 23 | Display the choices and wait |
| `0x2C` | `CHOICE_HANDLER` | 4 | `nn` | `0x00416610` | 82 | Handle a choice item selection |
| `0x2D` | `RESET_TEXT_WINDOW` | 4 | `-` | `0x004163F0` | 1 | Reset text window and display controls |
| `0x2E` | `RESET_WINDOW_CHANNEL` | 4 | `n` | `0x00416430` | 3 | Reset a selected window channel |
| `0x2F` | `RESET_HISTORY` | 4 | `n` / `k` | `0x00416480` | 2 | Conditionally reset text history |
| `0x30` | `RESET_NAMED_STATE` | 4 | `k` | `0x00423000` | 4 | Clear state for a named scene object |
| `0x31` | `CHECK_NAMED_RANGE` | 4 | `knn` | `0x00418AE0` | 3 | Check a named state against a range |
| `0x32` | `CHECK_NAMED_RANGE_ALT` | 4 | `knn` | `0x00418C30` | 0 | Alternate named-state range check |
| `0x33` | `COPY_NAMED_STATE` | 4 | `kk` | `0x00418D60` | 0 | Use a pair of named-state keys |
| `0x34` | `SHOW_BACKGROUND` | 4 | `annnnn` | `0x00419070` | 44 | Set background and transition parameters |
| `0x35` | `SET_DISPLAY_TRANSITION` | 4 | `nnnnnn` | `0x00419220` | 343 | Apply display transition parameters |
| `0x36` | `SHOW_LAYER` | 4 | `aannnnnannnnnn` | `0x00419400` | 7639 | Create or update an image layer |
| `0x37` | `REMOVE_LAYER` | 4 | `annn` | `0x00419810` | 1360 | Remove or transition an image layer |
| `0x38` | `COMMIT_DISPLAY` | 4 | `-` | `0x0040F620` | 424 | Process pending display updates |
| `0x39` | `WAIT_DISPLAY` | 4 | `nnn` | `0x00416660` | 417 | Apply timing to pending display changes |
| `0x3A` | `APPLY_DISPLAY_EFFECT` | 4 | `nnnnn` | `0x00416710` | 86 | Apply a display effect or transition |
| `0x3B` | `APPLY_WINDOW_EFFECT` | 4 | `nn` | `0x004167F0` | 0 | Apply a window transition |
| `0x3C` | `MOVE_LAYER` | 4 | `annnnn` | `0x004199A0` | 317 | Move a named layer |
| `0x3D` | `UPDATE_LAYER` | 4 | `ann` | `0x00419B10` | 10 | Change a named layer property |
| `0x3E` | `SCALE_LAYER` | 4 | `annnnnn` | `0x00419C10` | 8 | Apply layer transform parameters |
| `0x3F` | `TRANSITION_LAYER` | 4 | `ann` | `0x00419DB0` | 4 | Transition a named layer or the display |
| `0x40` | `SHOW_LAYER_ALT` | 4 | `aannnnnannnnnn` | `0x00419400` | 0 | Alternate layer creation command |
| `0x41` | `UPDATE_LAYER_PAIR` | 4 | `ann` | `0x00419EC0` | 1 | Apply two values to a named layer |
| `0x42` | `SET_LAYER_TRANSFORM` | 4 | `annnnnn` | `0x00419FC0` | 721 | Set a named layer transform |
| `0x43` | `CLEAR_NAMED_DISPLAY` | 4 | `a` | `0x0041A1A0` | 0 | Clear a named display object |
| `0x44` | `START_SNOW` | 4 | `aannnna` | `0x0041A240` | 0 | Start the snow effect with named resources |
| `0x45` | `STOP_SNOW` | 4 | `an` | `0x0041A460` | 0 | Stop the named snow effect |
| `0x46` | `SET_EFFECT_TRANSFORM` | 4 | `annnnnn` | `0x0041A540` | 0 | Change named effect parameters |
| `0x48` | `PLAY_BGM` | 4 | `a` / `an` | `0x0041A6C0` | 51 | Play a named track on the BGM channel |
| `0x49` | `HISTORY_MARK_ALT` | 4 | `-` | `0x00423710` | 0 | Skip marker in forward dispatch |
| `0x4A` | `SET_SOUND_PAIR` | 4 | `nn` | `0x0041A7B0` | 50 | Change two sound handling parameters |
| `0x4B` | `PLAY_SOUND` | 4 | `annn` | `0x0041A8C0` | 386 | Start a sound and optionally wait |
| `0x4C` | `WAIT_SOUND` | 4 | `a` | `0x0041AA60` | 57 | Wait for the named sound |
| `0x4D` | `AUDIO_MARK` | 4 | `-` | `0x00423710` | 0 | Skip audio marker in forward dispatch |
| `0x4E` | `PLAY_SOUND_WAIT` | 4 | `ann` | `0x0041AB40` | 3 | Start sound and optionally yield to a wait object |
| `0x4F` | `SET_WINDOW_SOUND` | 4 | `ann` | `0x0041ACB0` | 0 | Pass named sound and two values to the window |
| `0x50` | `REQUEST_WINDOW_SOUND` | 4 | `a` | `0x0041ADB0` | 0 | Pass a named sound to the window |
| `0x51` | `SET_HISTORY_LIMIT` | 4 | `n` | `0x00417430` | 0 | Increase history boundary |
| `0x52` | `RESET_COUNTER` | 4 | `-` | `0x00423710` | 0 | Clear VM state counter and yield |
| `0x53` | `UPDATE_VARIABLE_STATE` | 4 | `k` | `0x0041AE50` | 0 | Update state for a named variable |
| `0x54` | `SET_STRING_PAIR` | 4 | `ss` | `0x0041AF10` | 0 | Store a pair of strings in VM state |
| `0x55` | `UPDATE_VARIABLE_STATE_ALT` | 4 | `k` | `0x0041AF70` | 0 | Update state for a named variable in alternate mode |
| `0x56` | `SET_TEXT_DISPLAY_MODE` | 4 | `n` | `0x00416870` | 6 | Set text display option |
| `0x57` | `MOVE_DISPLAY_OBJECT` | 4 | `annnnnn` | `0x0041B030` | 126 | Change named display coordinates and timing |
| `0x58` | `READ_DISPLAY_PROPERTY` | 4 | `ak` | `0x0041B1D0` | 0 | Store display property in a named variable |
| `0x59` | `TRANSFORM_DISPLAY_OBJECT` | 4 | `annnnnnn` | `0x0041B310` | 197 | Change named display transform |
| `0x5A` | `READ_LAYER_PROPERTY` | 4 | `ak` | `0x0041B4C0` | 1 | Store a layer property in a variable |
| `0x5B` | `MODIFY_SOUND` | 4 | `annn` | `0x0041B600` | 3 | Modify named sound parameters |
| `0x5C` | `READ_SOUND_PROPERTY` | 4 | `ak` | `0x0041B730` | 0 | Store named sound query result in a variable |
| `0x5D` | `MODIFY_SOUND_EXTENDED` | 4 | `annnn` | `0x0041B880` | 0 | Modify named sound with four parameters |
| `0x5E` | `SET_LAYER_IMAGE` | 4 | `aannn` | `0x0041B9D0` | 12 | Swap named layer image or resource |
| `0x5F` | `BUTTON_MARK` | 4 | `-` | `0x00423710` | 26 | Skip button marker in forward dispatch |
| `0x60` | `DEFINE_BUTTON` | 4 | `annannnn` | `0x0041BB60` | 26 | Set up named button and resource |
| `0x61` | `DEFINE_BUTTON_ALT` | 4 | `annannnn` | `0x0041BDA0` | 0 | Alternate named button setup |
| `0x62` | `MODIFY_NAMED_SOUND` | 4 | `annn` | `0x0041BFE0` | 0 | Set three parameters of named audio object |
| `0x63` | `READ_AUDIO_PROPERTY` | 4 | `ak` | `0x0041C110` | 0 | Store audio query result in a variable |
| `0x64` | `SET_DISPLAY_CHANNEL` | 4 | `annnnnn` | `0x0041C260` | 4 | Set six values for named display channel |
| `0x65` | `READ_DISPLAY_CHANNEL` | 4 | `ak` | `0x0041C3F0` | 4 | Store display channel value in a variable |
| `0x66` | `SET_DISPLAY_CHANNEL_ALT` | 4 | `annnnnn` | `0x0041C530` | 1 | Alternate six-value display update |
| `0x67` | `READ_DISPLAY_CHANNEL_ALT` | 4 | `ak` | `0x0041C6C0` | 2 | Store alternate display value in a variable |
| `0x68` | `SET_OBJECT_TRANSFORM` | 4 | `annnnnnnn` | `0x0041C800` | 0 | Set eight transform values for a named object |
| `0x69` | `READ_OBJECT_TRANSFORM` | 4 | `ak` | `0x0041CA10` | 0 | Store object transform query in a variable |
| `0x6A` | `SET_OBJECT_MOTION` | 4 | `annnnnnnn` | `0x0041CB50` | 1 | Set eight motion values for a named object |
| `0x6B` | `READ_OBJECT_MOTION` | 4 | `ak` | `0x0041CD40` | 1 | Store object motion query in a variable |
| `0x6C` | `SET_NAMED_AUDIO_A` | 4 | `annnnn` | `0x0041CE80` | 0 | Set five parameters of a named audio object |
| `0x6D` | `READ_NAMED_AUDIO_A` | 4 | `ak` | `0x0041CFF0` | 0 | Store named audio query A in a variable |
| `0x6E` | `SET_NAMED_AUDIO_B` | 4 | `annnnn` | `0x0041D140` | 0 | Set five parameters of a named audio object in alternate mode |
| `0x6F` | `READ_NAMED_AUDIO_B` | 4 | `ak` | `0x0041D2B0` | 0 | Store named audio query B in a variable |

## 工具用法

从工程根目录运行，工具仅依赖 Python 3.10 或更新版本的标准库。

```powershell
python disassembler.py unpacked_scr -o unpacked_scr_asm_newlines --encoding cp932
python asm_json.py extract --src unpacked_scr_asm_newlines -o unpacked_scr_json --encoding cp932
python asm_json.py inject --src unpacked_scr_asm_newlines --json unpacked_scr_json -o translated_asm --encoding gbk
python assembler.py translated_asm -o rebuilt_gbk --encoding gbk
```

目录反汇编输出五份 UTF-8 `*.asm.txt`。`COMMAND.BIN.asm.txt` 包含 `COMMAND.BIN`、`PARAM.BIN`、`CONDITION.BIN` 和 `SCENE.BIN`，其余四个文件各有一份。拖放文件或目录时省略 `-o`。单文件反汇编的默认输出在同目录，命名为 `<原文件名>.asm.txt`。单份汇编的默认输出在同目录，命名为 `<原文件名>.rebuild`。目录默认生成同级的 `_asm` 或 `_rebuild` 目录。单份 VM 汇编也同时输出它的三个依赖文件。若 `-o` 路径为已存在的目录，输出使用该目录和原始成员名。若指向具体文件，则该文件接收 `.primary` 指定的成员，其他依赖输出到同目录。已有且内容不同的输出文件会报错。

常用文本字段包括 `TEXT`、`RUBY_BEGIN` 正文、`RUBY_TEXT` 读音、带可见 `s` 字段的 VM 命令，以及 `TUTORIAL.BIN` 中的组名和 `TOPIC` 显示字段。`.source` 保存零突变校验值。新增 `asm_json.py` 以稳定 `id`、`pre_jp`、`message` 导出 UTF-8 JSON；同名 `.json.meta.json` 保存源 SHA-256、汇编字符串位置、首尾空白、原分页数和共享参数引用。`pre_jp` 不应翻译或改动；缺失或空的 `message` 回退至 `pre_jp`。

`ANOS4.EXE` 的 `sub_4319D0` 将正文中的单字节 ASCII 控制码作为字体/颜色等格式设置处理，因此反汇编把已确认的首字符格式码（`B/G/H/I/M/R/S/U/W/Y`）移到 `.text_layout`，汇编时逐段恢复。满足严格连续模式的文本仍按原规则折叠：紧接的指令必须是 `TEXT_WAIT`、`HISTORY_TEXT_MARK`、`TEXT`，三条引用同一参数记录；文本读 ID 连续、格式码相同、参数独占，且不在分支、场景或 `TEXT_WAIT_SKIP` 目标。含不透明字节占位符等不安全边界不合并。

现在折叠后的 `TEXT` 在每个原始分页处写入 ASM 字符串换行符 `\n`，而非把分页边界丢掉。例如：

```text
loc_000824:
    TEXT "「ここに乗っているやつら、よく聞け！　お前たち\nは人質だ。これからこのバスで直接、議事堂に乗り\n込んで国に要求を行う！」"
```

这里的 `\n` 是 ASM 内的逻辑分页标记，不是引擎字符串里的 LF 字节。汇编器按显式换行逐页映射回 `.text_layout` 的原始 `PART`；少于原页数时移除末尾空页，超过原页数时自动追加 `TEXT_WAIT`、`HISTORY_TEXT_MARK` 与新的 `TEXT` 记录，并分配新的参数和文本 ID。页数增加不再警告或阻止汇编。译文单页超过 23 个全角显示单位仍给出位置警告；JSON 注入器按最多 23 全角单位自动折行。宽度核算中全角/宽字符计 1、半角字符计 0.5，`{{XX}}` 占位符按一个全角字符计。破折号 `—` 和省略号 `…` 每个计一个全角字。

该重建元数据允许未修改文本精确往返；不要删改 `.text_layout` 中的恢复字段。若手工编辑 ASM，只改 `.commands` 中 `TEXT` 的引号字符串，保留其中 `\n` 分页标记；其他可编辑字符串由 JSON 工具定位并替换。

内联参数位置的摘要用于识别共享记录的哪一处显示内容被编辑。编辑字符串时保留原摘要。一处改动应用到每个同 `p_` 标签的引用。若多处改为不同内容，会报告冲突。拆分共享记录时选用未占用且按顺序排列的 `p_` 标签，并用 `new` 代替摘要。

`--encoding gbk` 只重编码显示文本（TEXT/RUBY、历史显示标签、教程标题与正文）。VM 内部 `k` 键、`a` 素材键、SET_WINDOW_LABEL 的场景控制标签、FLAG 名与配置行均保留 CP932，避免运行时查找键因编码变化失配。GBK 中 `・` 和 `♪` 分别使用 `·` 和 `※`，汇编会报告数量。其他无法编码的字符会报出字符和行号。GBK 产物如需继续反汇编，应指定 `--encoding gbk`。未显式指定汇编编码时采用 `.encoding` 声明。

## 实测结果

| 验收项 | 结果 |
| --- | --- |
| 原样 CP932 往返 | 8 个文件全部逐字节一致，`--original` 回封后 `anos4scr.pak` 整包一致。 |
| VM 覆盖 | 104,400 条指令、70 个样本主操作码、49,508 个完整参数记录、5,275 条条件记录与 252 个场景。模型包含当前 EXE 分派的 108 个操作码，表中未出现的分支覆盖来自静态分析。 |
| 未编辑文本刷成 GBK | 对照 16,989 个 `s` 字段、4,410 个 `k` 字段、表达式中的字符串和全部场景键。固定素材编码的 26,287 个 `a` 字段按 CP932 核对。样本中 `・` 及 `♪` 分别替换 340 次和 7 次。 |
| 编辑与重定位 | 伸长一条文本，只改同一共享记录的一个显示副本，插入指令后逐项校验所有条件和场景的 PC。本轮混合编码 GBK 样包再次反汇编并汇编，8 个文件逐字节一致；回封再解包逐项一致。游戏内尚待实测。 |
| 错误路径 | 未知二进制操作码输出偏移和原始上下文并中止。未知助记符、无效分支标签与共享参数的不同改动均被拒绝。 |
| 合并文本视图 | 16,927 条原始 `TEXT` 指令折叠为 13,570 条可编辑正文，3,357 条连续续段保存在 `.text_layout`；每个原分页现以 ASM `\n` 明示。新 ASM CP932 汇编的 8 个成员均逐字节一致。 |
| 合并文本编辑 | JSON 注入以 23 个全角单位折行；新增页自动补充等待/历史标记和唯一文本 ID，不再发页数警告；单页超宽仍警告。 |
| 短译文处理 | 将示例改为短句后，汇编器删除空的末尾续段；再反汇编仍为一条文本，没有空白续页；原文未编辑时包括原有空段仍逐字节保留。 |
| 显式分页与 ASM/JSON | 用 `\n` 保留原页边界；5 个 ASM 文件导出 14,065 条文本记录，未修改 JSON→ASM 逐字节一致；CP932 汇编回建的 8 个脚本文件均与原文件 SHA-256 一致。 |
| 分页容量与宽度诊断 | 人工测试将原单页扩为三页，新增页自动汇编；反汇编后重汇编逐字节一致。单页超 23 全角字仍有宽度警告。 |
| 游戏测试 | CP932 标签恢复包已由用户确认可正常开始游戏；混合编码 GBK 包通过字节往返和封包验证，待实机验证。 |


## 2026-12-01 — TUTORIAL 查找键与 GBK 运行实测

- 根因定位：`TUTORIAL.BIN` 每条记录的第 1 个 C 串被 `sub_427900` 送入 `sub_421CC0` / `sub_421F40` 建表；`OPEN_ANOS_FLAG` handler `sub_418940` 用同一 CP932 字符串查该表。此前 GBK 汇编错误地把所有 5 个 TOPIC 字段都转为 GBK，导致 `ＡＮＯＳ`（参数字节 `82 60 82 6D 82 6E 82 72`）无法匹配已转码的条目键，OPEN 更新落入缺失键哨兵，造成交互卡住且“記”词条不出现。
- 修改 `disassembler.py`：TUTORIAL 的 TOPIC 首字段用固定 CP932 读写语义；其余字段仍使用选择的显示编码。修改 `assembler.py`：新增 `--tutorial-key-reference <原版CP932 TUTORIAL.BIN或解包目录>`；GBK 汇编时按组/条目序号恢复原 CP932 首字段，其他显示字段仍编码为 GBK。GBK TUTORIAL 汇编未提供该参考时明确报错，防止再次生成失效索引。
- 新增 `diagnostics/gbk_tutorial_keys_fix/restore_tutorial_keys.py` 及两份隔离诊断包。对旧的 GBK 直达包只恢复 103/103 个 TOPIC 首字段，7 个其余解压成员保持不变，输出 SHA-256 `a5370960fc73c2f5a9c295b61960f0af73a6a15204a0defd04b201fa6cdb046a`。对当前 `unpacked_scr_asm_cn` 全量 GBK 重建，同样恢复 103 个 CP932 查找键，输出 `diagnostics/gbk_tutorial_keys_fix/full/anos4scr.pak` SHA-256 `d4941a471fce12de5264177ece8a0a4d58b8186e5aa8a3b6b65a32f6b0f8b1ca`。原始 PAK、EXE、ASM/JSON 和用户存档均未覆盖。
- 结构校验：修复前后组数、主题数、组标题和 4 个显示字段保持一致，仅 103 个 lookup key 改为原 CP932；PAK 解包回读 8/8 成员验证。用新反汇编器读取修复包的 TUTORIAL，再用 `--tutorial-key-reference` 汇编，`TUTORIAL.BIN` 25,043 字节逐字节一致。普通原版 CP932 工具回归：8/8 `.source` SHA-256 均匹配，ASM→BIN bit-perfect。
- 游戏实测（本机隔离副本，`ANOS4_GBK.EXE` SHA-256 `027acb2a78a4d5af905790aa0b75680a002fadb891972d0a0fbd1d9e6e5b7234`）：修复键的 GBK 直达包能启动、显示目标对白、执行 `OPEN_ANOS_FLAG` 后出现“記”入口，能打开 `ＡＮＯＳ` 条目并显示中文正文，关闭词条后对白继续至下一句；全量 GBK 包亦能从标题进入剧情并连续推进多句。
- 已知未完全验收项：全量包词条列表左上组标题在画面中仍疑似乱码（`TUTORIAL.BIN` 组标题路径），需要另行定位该 UI 字段的实际解码路径；这不影响本轮复现的 OPEN_ANOS_FLAG 卡点修复，但暂不宣称所有教程列表 UI 均完好。游戏窗口此刻由用户接管，遵从手动操作优先规则，不继续注入按键。


## 2026-12-01 — GBK 构建回归与跨 TEXT 检测

- `0x48` 的 `sub_41A6C0` 把曲名传给 `sub_42DF70` 的 `BGM` 通道。反汇编以 `PLAY_BGM a/an` 输出资源键。汇编兼容旧 `HISTORY_LABEL s/sn`，根据 `.source` 和原参数指纹恢复被翻译的曲名。GBK 汇编同时从脚本同目录的原版 `anos4scr.pak` 恢复 `TUTORIAL.BIN` 首字段。`--original-script-reference` 可指定同版原 PAK 或解包目录，`--tutorial-key-reference` 继续支持单独指定教程参考。
- `sub_416360` 和 `sub_4164E0` 调用 `sub_42FF70` 推进正文行。未换行且引号未闭合时，经过已确认只影响演出的指令，下一条 `TEXT` 延续列数。全角空格开头从第一个空格重新计宽。JSON 行的拆分和 VM 页面列数独立。RUBY 注音与基底指令本身不占正文列，显示基底的 `TEXT` 计一次。
- `python asm_json.py check-layout --src unpacked_scr_asm_cn -o diagnostics/cross_text_layout_report.md` 生成只读清单。清单给出跨槽溢出行、ASM 行号和保持各槽字序的 23 字重排行建议。
- `python GBK.py exe/ANOS4.EXE -o <新路径>` 默认生成包含 A1A1 空格、RUBY 底字和注音红色、ASCII 罗马音及既有菜单汉化的完整 EXE。输出 SHA-256 `bce7e70323b13de05f34357c4ecf81aa717c6e48718657a8203c0ed7ea3a941f`，逐字节匹配游戏目录的已测试 EXE。
