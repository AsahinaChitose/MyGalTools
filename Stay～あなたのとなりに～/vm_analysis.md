# STAY .JAM VM / 字节码分析

## 结论与证据范围

- **样本**：当前目录版本 `DATA/*.JAM` 共 79 个，大小 299–13,771 字节。开始前 `DATA` 与 `汉化/DATA` 的 83 个 `.JAM/.CAC/.DAT` 文件名、大小及 SHA-256 一致。原始目录只读。
- **宿主/运行时**：STAY.exe 的 IDA 9.5 伪 C/ASM 为 `汉化/exe/STAY.c`、`STAY.asm`；`RecReadScript.dll` 副本 93/93 函数反编译，输出 `汉化/exe/RecReadScript.c/.asm`；`ReFreeze.dll` 副本用于 CAC 只读解码分析。
- **证据来源**：`STAY.exe` 的 `sub_402C30` 事件分发 switch、`sub_404130` 条件跳过/记录消费逻辑，及 `REC_READ_SCRIPT::Get_DWORD/Get_Character/Open_Script`。跨脚本表由 `sub_402430`、`sub_403FA0`、`sub_404570`、`sub_404600` 证实。
- **引擎判断**：自有顺序事件/记录 VM，不直接套用历史引擎案例。`.JAM` 没有已观察到的压缩头或加密层；运行时直接 `ReadFile` 并从字节 0 读取命令。
- **状态**：结构识别及 79 个样本的解析、重组零突变通过；没有启动游戏做运行时显示/选择项实测。`SEEN31a.JAM` 有一个未闭合条件记录，偏移 `0x3583`，控制流意图未知。

## 全案例预检

|检查|本项目观察/处理|
|---|---|
|案例匹配|没有直接匹配的历史引擎；按通用检查表从当前 EXE/DLL 与 `.JAM` 证据建立规则。|
|压缩/加密|`.JAM` 直接读取；未见压缩/加密。外部 `.CAC` 有 `CAC\0` + 展开长度 + ReFreeze 位流压缩，工具只读解码用于符号解析。|
|编码/文本|CP932 字节；`Get_Character` 以 CR/LF 分行并消费一个终止字节。`MESSAGE` 有字节长度字段。|
|跳转/指针|无本地 PC 相对跳转。`SCRIPT_JUMP` 用 JFL 表索引；`JUMP_LABEL/CALL_LABEL` 用 LBL 表索引。工具以稳定符号 ID 表示。|
|选择肢/控制码|`CHOICE` 有选项计数及多条 line；`MESSAGE` 内的 D/d/P/p/R/r 是运行时控制字符，汇编中以字节占位符呈现。|
|对齐/尾部|DWORD 可在非 4 字节边界读写，不插入对齐。79/79 样本末尾有四个零字节，以 `.byte` 保留。|
|校验和|未发现 `.JAM` 校验字段。CAC 重压缩/写回不在本工具范围内。|
|未知/验证|opcode `0x11` 的消费方式只由 skip routine 证实，样本未出现；一个 IF 未闭合。以 IDA 静态交叉引用、79 个样本完整消费及往返哈希验证。|

## 文件布局与读取规则

1. 无单独 JAM 文件头。事件流从 offset `0` 开始，每条记录以 **little-endian u32 opcode** 开始；u32 字段同为小端。字符串可使后续 opcode 落在任意字节边界，不做隐式对齐。
2. `Get_DWORD` 仅在 `pos + 4 < file_size` 时取值并前进 4 字节（边界检查含 `>=`，正好到 EOF 的最终 DWORD 不会被读取）。当前 79 个样本都以四个零字节结束；它们作为不透明尾部保留，不虚构 opcode 0。
3. `Get_Character(dst, max)` 最多复制 `max` 字节，在首个 `0x0A` 或 `0x0D` 停止，消费正文与一个终止符。汇编文本显式写 `{{0A}}`/`{{0D}}`。当前样本使用单个 LF/CR。
4. opcode `0x07`：物理字段为 DWORD speaker/type、DWORD byte length、正文行；运行时 `Get_Character` 最大长度为 length+2。79 个样本中声明长度均等于终止符前的原文字节数。汇编按指定目标编码重新计算长度。
5. opcode `0x08`：两个 DWORD 设置值、DWORD option count、count 条 line。语义 ASM 显示两个参数及重复 `OPTION "...{{0A}}"` 行；汇编器由选项数回填 count。
6. `MESSAGE` 正文中 `D/d`、`P/p`、`R/r` 在 `sub_4066F0` 分别触发换行/分页/结束处理。因此反汇编把这些字节显示为 `{{44}}`、`{{64}}`、`{{50}}`、`{{70}}`、`{{52}}`、`{{72}}`，避免被当作普通译文；汇编还原为相同字节。
7. `{{XX:YY}}` 表示需原样保留的多字节不可见/私有字符；单字节写作 `{{XX}}`。反斜线及引号用 `\\`、`\"`。asm 文件为 UTF-8。CP932 的 `81 40` 解码为 U+3000，在 ASM 中直接显示为全角空格，汇编时按所选编码写回。

## 外部 `.CAC/.DAT` 关系

- STAY 启动初始化从游戏根目录读取 `JFL.CAC`（展开 192,465 字节）和 `LBL.CAC`（展开 32,760 字节）。JFL 表为 4,095 个 47 字节脚本路径槽；LBL 表为 4,095 个 `(script_id, byte_offset)` u32 对。
- CAC 使用 ReFreeze 位流 LZ 压缩。工具只读展开，以把 `script_00006`、`label_00000` 等稳定 ID 显示成外部符号/目标路径；不修改或重新压缩 CAC。
- `DATA/JFL.CAC`、`DATA/LBL.CAC` 与根目录同名文件不是相同表；EXE 初始化读取根目录版本。对当前样本，根 `LBL.CAC` 的 ID 0 指向脚本表 ID 108、offset 0；根 `JFL.CAC` 的 ID 108 是 `DATA/TCOUNTER.JAM`。79 个样本共有 305 条 `CALL_LABEL`，全部使用 label ID 0；未发现直接 `JUMP_LABEL`。因此常规文本编辑不会移动当前唯一外部标签；若编辑使 TCOUNTER 中 `label_00000` 不在原 byte offset，汇编器会拒绝输出并要求外部 LBL 重定位。
- `FN.dat` 由图形模式的 `R_LoadDataFromFile` 读取，不参与 JAM 记录解码。`LBL.DAT` 未出现在脚本读取/分发链中；其完整用途未确认，但当前反汇编/往返不依赖它。

## opcode 长度与格式表

除特别注明外，字段均为 little-endian u32；`lineN` 表示最多 N 字节、以 CR/LF 终止且终止符计入上限。`counted_line` 的线上格式省略物理长度，由汇编器按编码字节数重算。语义名称是本项目基于代码行为取的助记名，不宣称是官方命名。

|opcode|助记名|物理字段/长度|静态证据与语义摘要|
|---:|---|---|---|
|`01`|`IMAGE_LOAD`|u32, line260|`sub_403290`，载入图像资源。|
|`02`|`HISTORY_MARK`|无|`sub_403380`，保存当前对话状态。|
|`03`|`DRAW_SPRITE`|9×u32|`sub_403400`；其中 4 个连续 DWORD 为 RECT。|
|`04`|`DISPLAY_EFFECT`|u32|`sub_4034E0`。|
|`05`|`TEXT`|line260|`sub_403610`。|
|`06`|`TEXT_RESET`|line260|`sub_403640`。|
|`07`|`MESSAGE`|u32, u32 长度, counted_line|`sub_403690`；长度为字节数。|
|`08`|`CHOICE`|u32, u32, u32 数量, count×line260|`sub_403910`。|
|`09`|`VAR_ARITH`|4×u32|`sub_403A00`；变量、操作、RHS 模式及值/索引。|
|`0A`|`FLAG_SET`|2×u32|`sub_403B10`。|
|`0B`|`VAR_FROM_FLAG`|3×u32|`sub_403B80`。|
|`0C`|`BGM_PLAY`|2×u32|`sub_403C00`。|
|`0D`|`SE_PLAY`|line260, u32|`sub_403DC0`。|
|`0E`|`SCRIPT_JUMP`|script_ref(u32)|`sub_403FA0`；索引 JFL.CAC。|
|`0F`|`IF_TEST`|4×u32|`sub_404010`；条件失败时由 `sub_404130` 跳过至 END_IF。|
|`10`|`END_IF`|无|`sub_402C30` 对其无载荷继续分发；`sub_404130` 将其用作条件跳过终止符。|
|`11`|`TEXT_RECT`|line4095, 4×u32|`sub_404130` 的 skip 分支；主 handler `sub_404380` 只 yield，样本未见。|
|`12`|`CAPTURE_INPUT`|3×u32|`sub_4043A0`；写入输入状态变量。|
|`13`|`WAIT_TICKS`|u32|`sub_404440`。|
|`15`|`SET_RECT_A`|4×u32|`sub_404490`。|
|`16`|`SET_RECT_B`|4×u32|`sub_404500`。|
|`18`|`JUMP_LABEL`|label_ref(u32)|`sub_404570`；索引 LBL.CAC。|
|`19`|`CALL_LABEL`|label_ref(u32)|`sub_404600` 后调用 jump helper；保存返回脚本与偏移。|
|`1A`|`RETURN`|无|`sub_404650`。|
|`1B`|`DISPLAY_RESET`|无|`sub_404ED0`。|
|`1C`|`MUSIC_CONTROL`|u32|`sub_403D20`。|
|`1D`|`SET_SCENE_VALUE`|u32|`sub_404710`。|
|`1E`|`SET_TEXT_MODE`|u32|`sub_404740`。|
|`1F`|`SET_WAIT_MODE`|u32|`sub_404770`。|
|`20`|`SET_SCROLL_MODE`|2×u32|`sub_4047A0`。|
|`21`|`BACKGROUND_LOAD`|line260|`sub_404850`。|
|`22`|`SET_DIALOG_VALUE`|u32|`sub_404910`。|
|`23`|`SET_LAYOUT_VALUE`|u32|`sub_404940`。|
|`24`|`SE_STOP`|u32|`sub_403F00`。|
|`25`|`SET_PARAM_A`|u32|`sub_404CE0`。|
|`26`|`SET_PARAM_B`|u32|`sub_404D10`。|
|`27`|`SCRIPT_ABORT`|无|`sub_404D40`。|
|`28`|`SET_INVERSE_MODE`|u32|`sub_404D80`；内部值为 3 减参数。|
|`29`|`SET_SAVE_PARAMS`|2×u32|`sub_404810`。|
|`2A`|`SAVE_MENU`|无|`sub_404DB0`。|
|`81`|`CHOICE_BEGIN`|无|`sub_404970`。|
|`82`|`CHOICE_END`|无|`sub_404B20`。|

主 dispatcher 没有 `0x14`、`0x17` handler；当前样本扫描未遇到这两个值作为已对齐记录起点。出现未登记 opcode 时工具停止并打印文件偏移及相邻原始上下文；不会静默重同步。

## 样本统计与验收

- `DATA/*.JAM`：79/79 完整消费；共 15,012 条语义记录；样本共出现 28 种已登记 opcode。计数详表可由工具定义及验证脚本复现。
- 条件结构：183 个 `0x10` 终止符、184 个 `0x0F` 测试。除 `SEEN31a.JAM` offset `0x3583` 一个未闭合 IF 外，其余配对。工具仍保留原记录；这一个结构异常不等于代码流字节未解析。
- 零突变：CP932 反汇编 UTF-8 → 按 `.encoding cp932` 汇编，79/79 SHA-256 与原文件相同。输出在 `汉化/JAM_rebuild`，输入 `DATA` 未改。
- **已知限制**：未做游戏内运行测试；`0x11` 在样本中未出现；未闭合 IF 的运行语义未确认；汇编器不重写 JFL/LBL CAC（当前已证实的 label 0 在 TCOUNTER offset 0，移动时会 fail-closed）。GBK override 对每一个普通文本字段均严格重新编码；GBK 不可表示的字符会报错，不做有损替换。非文本占位字节保持原值。
