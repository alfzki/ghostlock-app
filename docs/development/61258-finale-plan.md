# 6.12.58 vivo X300 Pro 通往 working-config 的终局计划（路线图）

**状态：纯路线图，不含任何代码改动。任何执行批次开始前，必须由用户逐条显式下令。**

- 基线：`e032c88` + 未提交 T3–T14/P-alt/Q1/Q2/R1/decoy/Q3–Q3c/Q4 工作树；现行二进制 sha `ce686eae`；profile `1b0c9200`（自门禁 -09 未变；注：offset 审计后 `slide_loggers_0_1` 按 extractor 地面真值修正为 39002368，GLK1 现为 `e9fdd07a…`，门禁 -25 起以新 sha 为准，-09…-24 归档原文不动）；门禁 -10…-24 全归档，零 panic。
- 父文档：`docs/development/61258-fdgraph-real-inject-plan.md`；内核依据：v6.12 @ `adc21867`（无 `pipe_buf_merge`、字节落页、`vmsplice`-GIFT 匿名页可、shrink 只释 640B 数组且先建后释）。

## 0. 现状与终点定义

**现状**：投递 plumbing 全绿且 10 轮门禁安全（24.5k 图、480 分离、gift、probe、decoy、lifecycle）；`chain_hit` 从未触发；reclaim 未被证实——三个直接观测通道已穷尽（staging 先天不能写、spray_pages 非法解引用、slabinfo 本机不可读）。

**Working-config 定义**（五条，逐条可判定）：
1. W1：`/sys/fs/selinux/enforce` 首字节 `!= '1'`（重试一次），冷机可复现。
2. W2：uid 0 凭证证据（uid readout）。
3. W3：seccomp 路径走通（注意：adb/shell 无 seccomp filter 会跳过 W3，故必须 app-surface 真机跑）。
4. KernelSU 模块经 `ksud` 加载成功。
5. profile 标 supported + 文档（README/`SUPPORTED_DEVICES` + ZH 同步）+ 门禁归档 + 原子提交已 push。

## 1. Phase A — reclaim 实证（当前唯一 blocker，三选一入口）

- **A1 逐增量硬编码门禁 ×2**（只需 `0x100` 与 `0x122`；`0x108` 已有门禁 -15…-18 数据）：每批**只改默认增量常数一行**，host/NDK/lint/`cmp_disasm` 全门后各跑一轮冷机门禁，比 `chain_hit`/`marker_changed` 行为。**任一 divergent 即选中增量，直接进 Phase B**；若三增量全零行为，则增量变量被排除，进 A3。贵（2 轮冷机）但决定性。
- **A2 buddyinfo 差分**（弱信号，不单独占批次，附带在 A1 门禁内采集）：shrink 前后 `/proc/buddyinfo` 空闲计数差；只能佐证、不能定罪；若 buddyinfo 同样不可读则此条作废。
- **A3 载体/边重审**（仅当 A1 全零时）：重推内核实际遍历的边与 `list_entry` 落点演算，纯 host 只读分析；输出 Batch Q' 新机制 + 可证伪观测。零设备风险。

## 2. Phase B — 首写落点 → W1

- **B1**：reclaim 已证 + 增量已选后，触发直到 `chain_hit=1` 且 `bit4=1`（delay 阶梯、轮数上限、decoy 时序变体——每次只动一个）。
- **B2**：enforce 翻转验收（失败重试一次）→ W1 PASS 门禁归档。
- 若 `chain` 有而 `bit4` 无：回查 `CAN_MERGE` 语义（合并门是 `CAN_MERGE`-only，`ops` 身份无关——重审结论）。

## 3. Phase C — W2 + W3

- W2：cred 改写证据链（uid readout 为准，不采信自读回）。
- W3：seccomp 路径，**必须** app-surface 真机（adb/shell 跳过 W3，做门禁等于没做）。

## 4. Phase D — KernelSU 模块加载

- `ksud` 路径加载模块，取加载成功证据；失败则按模块侧日志单独立项（不碰攻击链）。

## 5. Phase E — supported 标记 + 收尾

- profile 定稿：wire 保持 v2 不动；若确需新字段，先改 schema 节，绝不就地起 v3。
- 文档：README/`SUPPORTED_DEVICES` + ZH 同步；全部 PASS 门禁归档。
- 最终全门重跑一遍（host/NDK/lint/`cmp_disasm` + 冷机复现）。
- 原子提交拆分 + push（`git-master` 流程：`type(scope): summary`，英文语义式）。

## 6. 每批通用门禁与停止规则

- host 全绿 + NDK 零警告 + lint-tidy 0 + `cmp_disasm`（`LAYOUT-SHIFT` 注解可过，`SHAPE`/语义 `OPERAND-DIFF` 即停）。
- 真机：冷启动 + `tools/gate_preflight.py` 6/6 + 单 route + 固定 CPU 对 + KernelSU 未加载。
- `KERNEL-PANIC-01`：单次 panic/hang 只记录，同构建复现 + 冷机复跑才归因。
- staging 自读回永不算成功；`chain 0` 永远诚实记录。
- 未经用户显式命令，不开新批次；未经要求不 commit/push。

## 7. 可能杀死 campaign 的诚实清单

- 遍历边从我们的图位置不可达（A3 若证实）→ 需新图构造或换 route（select_stack/tcp 已证伪，故等于重开机制研究）。
- 本机 slab 合并致 640B 归类错位且无法绕行（A2/buddyinfo + BTF 缺失下难以独立验证）。
- production 加固超出 v6.12 主线语义（`F_SETPIPE_SZ` 行为、BTF 不可读已见；若 `vmsplice` 被策略限制则 gift 路径死亡）。
- 每条杀死条件都配检测法：只接受门禁证据，不接受推测。

## 8. 命令表（用户逐条下令， agent 不得自发）

- `ulw: start Phase A1` —— 逐增量硬编码门禁 ×2。
- `ulw: start Phase A2` —— buddyinfo 附带采集（通常并入 A1 门禁）。
- `ulw: start Phase A3` —— 载体重审（host 只读）。
- `ulw: start Phase B/C/D/E` —— 依序推进，各自独立门禁。
