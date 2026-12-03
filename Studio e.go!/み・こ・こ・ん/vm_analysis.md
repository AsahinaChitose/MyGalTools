# Studio e.go! `SCR ` VM 分析定义（v1）

> 本文是本项目 `.scr` 反汇编与汇编工具的格式真值源。结论只适用于当前工作区 `game01/script/*.scr` 与 `exe/mikokon.exe`；不可外推到 Studio e.go! 的其他游戏/版本。

## 1. 分析对象与证据

- 游戏版本：当前工作区样本，发行版本号未知；脚本头部版本字段在 321/321 个文件中均为 `1`。
- VM：由 `exe/mikokon.exe` 的 IDA 9.5 导出伪 C/汇编确认。核心函数：
  - `sub_4378D0 @ 0x4378D0`：读取 `SCR ` 文件并按顺序加载各区段；
  - `sub_4374C0 @ 0x4374C0`：从代码区起始扫描到末尾，检查 opcode/sub-opcode 并构建运行时辅助索引；
  - `sub_4385F0 @ 0x4385F0`：解释执行主 opcode、typed stack 值和控制流；
  - `sub_4319B0 @ 0x4319B0`：按多字节字符串名查找符号并返回代码区偏移；
  - `sub_431F30 @ 0x431F30`：解码变量/局部变量引用操作数；
  - `sub_42F3E0 @ 0x42F3E0`：执行主 opcode `0x0C` 调用的宿主命令。
- 原始脚本：`game01/script/*.scr`，321 个文件；清单 `scripts/scr_source_manifest.sha256` 复核 321/321 匹配。
- 可信度：文件布局、指令长度/合法 opcode、跳转表与符号记录为高；运行时文本特殊控制串的具体显示含义、global/pre 数据更高层用途为部分未知，工具只保留其语义可证的字节/记录形式。

## 2. VM 架构与解码约定

- 基于栈的字节码 VM。指令操作 typed value stack；可见运行时值至少包括整数值、浮点值、字符串值、变量引用。`0x00/0x0B` 与 `0x00/0x0C` 使用栈顶索引表达式构造可写变量引用。
- 所有整数/长度/表项均为 little-endian。
- `pc` 是**代码区起始处为 0 的字节偏移**，不是文件绝对偏移；指令无自动对齐。
- 变长边界只由已知操作数格式判定：C 字符串以第一个 `00` 终止；固定宽度数值按下表消费。任何未知主码、子码、非法 cast 类型或截断字段都必须报错并给出代码偏移，禁止通用吞字节重同步。
- 文本/符号字符串作为 ANSI 多字节 C 字符串由运行时处理；当前日文样本的字符串均可严格 CP932 解码，CP932 是工具默认值但可由 CLI 覆盖。
- 未发现 `.scr` 内层压缩或加密：加载器对文件直接读取并按 `SCR ` 头解析；本结论不替代 PAK0 外层分析。

## 3. 文件布局

文件无文件尾补充区；321/321 个样本均由以下连续字段精确消费到 EOF。各 section size 是字节数。

| 顺序 | 字段 | 编码/含义 | 证据与边界 |
|---|---|---|---|
| 1 | magic | 4 字节 ASCII `SCR ` | `sub_4378D0` 比较 DWORD `0x20524353`；磁盘字节为 `53 43 52 20` |
| 2 | revision/reserved | u32 | 加载器跳过此字段、不验证；当前样本全部为 1，汇编器原样保留 |
| 3 | global_size | u32 | 后续 global 数据的字节数 |
| 4 | global_data | `global_size` 字节 | 加载器复制进运行时 global 数据数组；当前样本大小均为 0 或 204，均 4 字节对齐 |
| 5 | pre_size | u32 | 后续 pre 数据的字节数 |
| 6 | pre_data | `pre_size` 字节 | 加载器复制进运行时数组；当前样本大小均为 0 或 4，均 4 字节对齐；更高层用途未知 |
| 7 | code_size | u32 | 后续字节码区字节数 |
| 8 | code | `code_size` 字节 | `sub_4374C0` 与 `sub_4385F0` 的指令流 |
| 9 | jump_size | u32 | jump table 字节数，当前均为 4 的倍数 |
| 10 | jump_table | `jump_size / 4` 个 u32 | 每项是代码区内的绝对字节偏移；不是 PC 相对位移 |
| 11 | symbol_size | u32 | 后续符号记录区字节数 |
| 12 | symbols | `symbol_size` 字节 | 重复记录：CP932 C 字符串名（含 NUL）+ u32 代码区偏移；无额外记录长度字段 |

Global/pre/jump 表的长度在当前样本均为 4 字节对齐。工具需按 size 保留；若遇非 4 字节尾部，应以 `.byte` 显式保存，不得静默丢弃。文件各区段之间没有额外填充。

### 符号与目标约束

- 符号表记录名由 `sub_4319B0` 进行多字节不区分大小写匹配，值是代码区偏移。
- 主 opcode `0x08` 的内联名字引用符号表；所有 11 条样本引用均能找到对应项。
- 321 个脚本中的 1080 个符号目标均落在真实指令起始位置。
- 3198 个 jump table 项均落在真实指令起始位置或恰好等于 `code_size`（允许代码末尾目标）。所有 3207 条 `0x04`–`0x07` 引用索引均在表范围内。
- 改变代码长度时，必须由标签重算 jump table 项与 symbol offset；指令中的 jump operand 本身是 table index，保持固定宽度。

## 4. 主 Opcode 完整表

主 opcode 是一个 u8。长度包含 opcode 本身。所有多字节数值为 little-endian。

| opcode | 语义名 | 长度/操作数 | 解释行为/佐证 |
|---|---|---|---|
| `00` | `PUSH` | 由 sub-op 决定，见第 5 节 | 压入立即值，或从栈顶动态索引构造 global/local 变量引用 |
| `01` | `POP` | 1 | 丢弃栈顶一个值；空栈时报错 |
| `02` | `OP` | 2；cast 变体为 3 | sub-op 表达一元、二元、比较、位操作和复合赋值，见第 6 节 |
| `03` | `END_SCRIPT` | 1 | 结束当前脚本执行/上下文；调用脚本结束处理函数 `sub_421CD0` 后返回 |
| `04` | `JUMP` | 5：u32 `jump_index` | 无条件跳转到 `jump_table[jump_index]` |
| `05` | `JUMP_IF_FALSE` | 5：u32 `jump_index` | 弹出/检查栈顶；假值跳转，真值顺序执行下一条 |
| `06` | `JUMP_IF_TRUE` | 5：u32 `jump_index` | 真值跳转，假值顺序执行下一条；解释器和扫描器均有该分支，但 321 个当前脚本中未出现 |
| `07` | `JUMP_IF_EQUAL` | 5：u32 `jump_index` | 比较栈顶两个值相等时跳转；由 `sub_435DF0` 处理比较 |
| `08` | `JUMP_SYMBOL` | `2 + strlen(name)`：NUL 结尾 CP932 名称 | 名称查找符号表并将 PC 设为该符号偏移 |
| `09` | `TAILCALL_SCRIPT` | opcode + 两个 NUL 结尾字符串：path、entry | 结束当前执行上下文后加载/转交到指定脚本入口；字符串次序由样本调用（如 `siraha_1`, `top`）确认 |
| `0A` | `CALL_SCRIPT` | opcode + 两个 NUL 结尾字符串：path、entry | 加载/调用指定脚本入口而不先走 `0x09` 的当前上下文结束分支；空 path/`*` 按当前脚本路径处理 |
| `0B` | `TEXT_COMMAND` | opcode + NUL 结尾字符串 | 交给 `sub_429620`/文本处理路径；字符串可能含运行时控制串，工具仅编码保真，不推断私有控制串的显示语义 |
| `0C` | `CALL_HOST` | 6：u32 `native_id` + u8 `argc` | 从栈取 `argc` 个参数，调用 `sub_42F3E0(native_id, args)`；静态 dispatcher 支持 ID `0..39` |

`0x06` 与 cast 变体在样本中无使用。`0x06` 有扫描器和解释器分支支持；cast selector 2..9 虽有解释器分支，但加载器扫描器会 abort，按未知接受性处理，不作为安全汇编目标。当前脚本统计见第 8 节。

## 5. `PUSH` 子 Opcode（主码 `00`）

编码为 `00 <sub-op> <payload>`。除 `0A` C 字符串外，其余 payload 为固定 4 字节。

| sub-op | 语义名 | 操作数 | 解释行为 |
|---|---|---|---|
| `06` | `PUSH_I32` | s32 | 读取 little-endian 32 位整数 |
| `09` | `PUSH_F32` | IEEE-754 binary32 | 读取 little-endian 32 位浮点数 |
| `0A` | `PUSH_STRING` | CP932 C 字符串 | 压入内嵌字符串，NUL 不显示在 ASM，由汇编器补回 |
| `0B` | `INDEX_GLOBAL` | u32 `base_index` | 要求栈顶索引值；将它与 base index 相加并替换为 global 变量引用 |
| `0C` | `INDEX_LOCAL` | u32 `base_index` | 要求栈顶索引值；与当前 frame local base 和 base index 相加，替换为 local 变量引用 |

其他 push sub-op 不被扫描器/解释器接受。`INDEX_GLOBAL/LOCAL` 的 4 字节 base 是变量地址描述符的一部分；不是另一个完整指令或字符串索引。

## 6. `OP` 子 Opcode（主码 `02`）

sub-op 位于主码之后。`08` 额外带一个 u8 cast type；其他合法子码没有额外 operand。二元运算按栈中左值/右值顺序执行，并把结果留在栈上；复合赋值要求左操作数为可写引用。

| sub-op | 语义名 | 栈行为/证据 |
|---|---|---|
| `00` | `POST_INCREMENT` | 变量引用加一，表达式结果为旧值 |
| `01` | `POST_DECREMENT` | 变量引用减一，表达式结果为旧值 |
| `02` | `PRE_INCREMENT` | 变量引用加一 |
| `03` | `PRE_DECREMENT` | 变量引用减一 |
| `04` | `UNARY_PLUS` | 一元正号/数值转换 |
| `05` | `UNARY_MINUS` | 数值取负 |
| `06` | `LOGICAL_NOT` | 数值零判断，输出布尔型整数 |
| `07` | `BITWISE_NOT` | 整数按位取反 |
| `08` | `CAST` | 后随 u8 `cast_type`，本解释器路径可分派 1..9；但加载器扫描函数对 selector 2..9 会进入 `abort()`，当前证据仅证明 selector 1 可通过加载器 |
| `09` | `MULTIPLY` | `*` |
| `0A` | `DIVIDE` | `/` |
| `0B` | `MODULO` | `%` |
| `0C` | `ADD` | `+` |
| `0D` | `SUBTRACT` | `-` |
| `0E` | `SHIFT_LEFT` | `<<` |
| `0F` | `SHIFT_RIGHT` | `>>` |
| `10` | `LESS_THAN` | `<` |
| `11` | `GREATER_THAN` | `>` |
| `12` | `LESS_EQUAL` | `<=` |
| `13` | `GREATER_EQUAL` | `>=` |
| `14` | `EQUAL` | `==` |
| `15` | `NOT_EQUAL` | `!=` |
| `16` | `BITWISE_AND` | `&` |
| `17` | `BITWISE_XOR` | `^` |
| `18` | `BITWISE_OR` | `|` |
| `1C` | `ASSIGN` | `=`，写回引用目标 |
| `1D` | `MULTIPLY_ASSIGN` | `*=` |
| `1E` | `DIVIDE_ASSIGN` | `/=` |
| `1F` | `MODULO_ASSIGN` | `%=` |
| `20` | `ADD_ASSIGN` | `+=` |
| `21` | `SUBTRACT_ASSIGN` | `-=` |
| `22` | `SHIFT_LEFT_ASSIGN` | `<<=` |
| `23` | `SHIFT_RIGHT_ASSIGN` | `>>=` |
| `24` | `BITWISE_AND_ASSIGN` | `&=` |
| `25` | `BITWISE_OR_ASSIGN` | `|=` |
| `26` | `BITWISE_XOR_ASSIGN` | `^=` |

合法集合为 `00..18` 与 `1C..26`。`19..1B`、`27` 以及更大值被解释器/扫描器的默认错误分支拒绝。表中二元算术/比较/位运算由 `sub_434910` 至 `sub_4365B0` 等运行时 helper 逐项交叉确认；复合赋值由 `sub_4367B0`–`sub_436CB0` 先执行相应运算再写回变量引用。

Cast 的 wire operand selector 由运行时 `sub_433F50` 分派 1..9；然而加载器的静态扫描 `sub_4374C0` 对 selector 2..9 执行 `abort()`，因而目前只能确认 selector 1 是可安全加载的合法形式。selector 2..9 属于解释器存在分支、但加载器接受性未知/疑似不可用的变体；本工具应对其报错而非宣称可用。当前 321 个脚本没有 cast 指令。

## 7. 字符串、符号、对齐与重定位

- 所有字符串字段都以 NUL 结尾；NUL 是字段终止符，不属于可编辑文本。`strlen`/`CharNextA`/多字节比较调用与样本字节共同支持 CP932。字符串字段包括 `PUSH_STRING`、`JUMP_SYMBOL` 名称、脚本路径/入口名、`TEXT_COMMAND` 和 symbol table 名。
- 文本以 UTF-8 的 asm 视图存储。按选择的 `--encoding` 对字符串字段解码/编码；assembler 指定 `--encoding gbk` 时，必须把 asm 中**每一个**字符串字段（包括未修改文本和符号名）严格重新编码为 GBK，再追加 NUL。不可编码字符必须报错，不可静默回退 CP932 或替换。
- 全角空格 U+3000 在 ASM 中按字符显示，CP932 字节为 `81 40`，GBK 字节为 `A1 A1`。
- asm 字符串内的换行/控制/不可打印字节用 `{{XX}}` 或 `{{XX:YY}}` 表达；CR/LF 使用 `{{0D}}`、`{{0A}}`。占位符按字节还原；不允许在 asm 生成 `\xNN` 或原始 hex 转储注释。
- `global_data`、`pre_data`、jump table、symbol table 物理上独立；字符串内容仍必须在指令引用点可读内联显示。重复符号由稳定逻辑 ID 关联，符号目标和 jump table 目标由标签表示。
- 代码区没有对齐填充；变长字符串会使后续代码偏移改变。assembler 必须按指令顺序重算 code labels，再回填 jump table u32 目标与 symbol table u32 目标。
- `CALL_HOST` 的 `native_id` 和 `argc` 是字节码操作数，不是独立物理段；其参数值在执行时从 VM stack 消费。所有 0..39 的宿主 ID 在 `sub_42F3E0` 都有 dispatcher 分支，当前样本观测到其中 27 个 ID。

## 8. 可翻译字面量与宿主调用

`sub_4385F0` 的主码 `0C` 按压栈顺序向 `sub_42F3E0` 传参。`PUSH` 子码 `06`、`09`、`0A` 压入值，`0B`、`0C` 以栈顶为下标，用变量引用替换栈顶。`OP 00..08` 替换栈顶，其他已定义的二元 `OP` 用一个结果替换两个输入。反汇编在同一基本块内追踪宿主参数，仅当对应实参是直接字符串常量时才赋予下列别名。别名均汇编回 `00 0A`，后面的宿主调用、参数顺序和其他指令保持原样。

| ASM | 宿主消费者 | 语义与证据 |
| --- | --- | --- |
| `PUSH_NAME` | `1` 的参数 0 | 写入 `byte_500B90`，由 `sub_4295C0` 绘制。空串清除人名，`#` 和 `*` 开头会走名称查表或动态名称分支。 |
| `PUSH_CHAPTER` | `35` 的参数 0 | `sub_41F700` 写入存档场景标题。样本均带 `*`，在 `0x43127F` 跳过 `*` 后作为无变参的格式串使用。 |
| `PUSH_CHOICE` | `31` / `32` 的所有参数，`33` 的参数 0 | `31` / `32` 遍历文字并创建按钮；`33` 处理 `!`、`*`、`+` 前缀，再注册单项。`34` 消费分支符号名。 |
| `PUSH_NOTICE` | `0` 的子命令 `11` 的参数 1 | 经 `sub_41FEC0` 转换后交给 `sub_4204B0` 显示。 |
| `PUSH_TEXT_FORMAT` | `39` 的参数 0 | `vsprintf` 后送入 `sub_429620`，样本唯一格式为 `%d`。 |
| `TEXT_COMMAND` | 主码 `0B` | 正文经 `sub_429620`、`sub_4295C0` 绘制。`sub_4284E0 @ 0x428C6E` 读取 `{正文/注音}`。宿主 `2` / `30` 清除当前人名。 |

人名缓冲区 `0x500B90` 到下一数据项 `0x500BD0` 相距 64 字节。无参数章节标题格式化后由 `sub_41F700` 从 `0x4FE280` 写入，下一字符串从 `0x4FE2C0` 开始。译文注入最多允许 63 字节的对应内容，留一字节写 NUL。格式化提示的 `%d` 与章节 `%%` 语法按各自宿主参数约束校验。

## 9. 当前样本交叉验证结果

只读结构扫描器使用本文件所列长度规则对 321 个原始脚本运行；扫描器逻辑与 `sub_4374C0` 的主/子码分支逐项对照。

- 321/321：`SCR ` magic、revision 1、区段长度到 EOF、全部指令边界无剩余字节；源 SHA-256 清单 321/321 匹配。
- 总计 321,311 条指令；未知主码/子码、截断指令、非法 jump index：0。
- 主码计数：`00` 85,752；`01` 100,556；`02` 1,473；`03` 148；`04` 1,725；`05` 1,359；`06` 0；`07` 123；`08` 11；`09` 407；`0A` 74；`0B` 30,568；`0C` 99,115。
- push 子码计数：`06` 27,080；`09` 888；`0A` 57,591；`0B` 189；`0C` 4。
- OP 子码样本计数（未出现的合法子码仍由静态解释器分支支持）：`04` 2；`05` 30；`06` 2；`0A` 8；`0C` 22；`0D` 11；`13` 1,273；`14` 74；`15` 5；`1C` 46。cast 子码 `08` 当前样本未出现。
- 1080 个 symbol records 可完整解析；11 个 `JUMP_SYMBOL` 引用全部解析成功；符号目标非指令起始位置：0。
- 3198 个 jump table 项、3207 条 jump 引用均合法；目标既非指令边界也非 `code_size`：0。
- 所有已解析字符串与 symbol names 均严格 CP932 解码成功。
- 唯一出现 global_data 的脚本为 `global.scr`（204 字节，51 个零 dword）；唯一出现 pre_data 的脚本为 `0106_sat02.scr`（4 字节，零 dword）。其用途按运行时复制行为保留，不影响字节码解码。

## 10. 工具实现约束

`opcodelist.py` 是 `disassembler.py` 与 `assembler.py` 的唯一指令格式来源。反汇编必须覆盖全文件并对未知/非法值 fail-fast；不得把未知字节当通用 `.byte` 跳过。汇编器只接受本文定义的语义指令、标签、区域记录和占位符，严格校验标签、符号 ID、jump table 索引、段字段和文本编码。

需要验收：逐个反汇编/汇编全部 321 个样本并比较 SHA-256；检查标签目标和原区段长度；另用 `--encoding gbk` 做可编码样本，确认所有未修改字符串均输出 GBK 字节；所有 QA 产物与原文件分目录保存。


## 11. 工具 ASM 语法与重定位契约

工具按以下文本顺序生成/读取每个 ASM：`.format`、`.encoding`、`.source`、`.revision`、`.global_data/.end_global_data`、`.pre_data/.end_pre_data`、`.jump_table/.end_jump_table`、`.symbols/.end_symbols`、`.code/.end_code`。代码标签独立成行，标签前空一行；数据区用分组 `.byte` 保留原样。

- 跳转表记录：`.jt <index>, <code_label>`。索引必须从 0 连续排列，所有原表项（包括未引用项）都保留。
- 符号记录：`.symbol sym_0000, "name", <code_label>`。稳定 ID 是 ASM 逻辑引用，不写入二进制；重汇编按原记录顺序恢复 NUL 结尾名称和 u32 目标。
- 分支：`JUMP <code_label>, jt=<index>`，条件分支同理。`jt` 保存原始表槽引用；汇编时该槽的目标采用代码指令内联标签，未被指令引用的槽采用 `.jt` 定义。一个槽若被引用到互相冲突的标签则拒绝汇编。
- 名称跳转：`JUMP_SYMBOL @sym_0000, "name"`。内联名字与对应 `.symbol` 名称必须同步一致，防止代码名称和物理符号表发生分歧。
- 字符串占位符 `{{HH}}` 表示单字节；可读字符按 `--encoding` 严格编码，终止 NUL 由汇编器自动追加。操作数字段中不允许手工嵌入终止 NUL。
- `PUSH_F32` 以可读浮点数呈现；NaN 使用 `bits:0xXXXXXXXX` 保留 IEEE-754 payload。所有标签地址在变长字符串编码后统一重算。

命令接口：

```text
python disassembler.py <脚本文件或目录> [-o <输出目录或文件>] [--encoding cp932]
python assembler.py <asm.txt 或目录> [-o <输出文件/目录>] [--encoding gbk]
```

多文件拖放/命令行也接受多个 positional inputs；批量时 `-o` 按输出目录解释。汇编默认使用 `.source` 记录的原文件名；缺省时从 ASM 文件名派生 `.scr` 文件名。已有输出默认不覆盖，显式 `--force` 才允许覆盖。
