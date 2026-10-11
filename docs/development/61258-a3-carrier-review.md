# A3 载体/边重审：host 只读结论与 Q′ 候选（待评审，不得直接实施）

**状态：host 只读分析；不含攻击路径代码改动。任何 Q′ 实施批次需用户另行显式下令。**

- 基线：`e032c88` + 未提交 T3–T14/P-alt/Q1/Q2/R1/decoy/Q3–Q3c/Q4 工作树；A1 首增量（`0x100`）已在 host 隔离为形状无影响。
- 地面真值：v6.12 `adc21867`（`pipe_buffer` 40B；`pipe_resize_ring` 只释 640B 数组且先建后释；`vmsplice`-GIFT 匿名页可、GIFT 槽无 `CAN_MERGE`）。
- 参考实现地面真值（`preload.so` 指令级 + 成功日志）：`fake_fllink = base | 0x108`；`fllink` 边（`epitem + 0x50`）；240 路 `write(fd_table[i])` 全长；`pread64` 按槽偏移回读；`enforce != '1'` 为唯一验收。

## 1. 当前代码中与“增量无关、必为零”的三处断线（host 可判定）

1. **`chain_hit` 按构造恒为假**：`FdGraphRoute::execute()` 第 1282 行 `bool chain_hit = false;` 后，delay 循环内没有任何赋值把它变真；`fd_graph_pipe_observed_diagnostic()` 的返回值在第 1334–1337 行被 `(void)` 丢弃。`PIPE_OBSERVED` 恒 `ESPIPE`（OQ1 已证）⇒ 即使 helper 未来能命中，本轮也永远 `chain 0`。**这与毒化增量无关；A1 三增量全零是被代码保证的，不是内核回答。**
2. **`marker_changed` 观测的是用户态 staging**：`fd_graph_stage_genmark0()` 把 68 份 `GENMARK0` 写进 staging；循环第 1343–1350 行又从同一 staging 读回。内核从未被给予该页（gift 只给 drain 管环，且 GIFT 槽按 pipe.c:537 永不合并）。readback-plan 已明示此为自证预言。**staging 通道先天不能证明 reclaim。**
3. **`spray_pages[].page_addr` 存的是 fd 号，不是页地址**：`fd_graph_spray_reoccupier_kernel()` 第 603 行把 `write_fd`（小整数 fd）`reinterpret_cast` 成指针存入 `page_addr`；而 `fd_graph_observe_reoccupier_marker()` 把它当 `const uint8_t*` 解引用（第 635–643 行）。host 上即非法解引用；设备上该 helper 根本未被调用（execute 内无调用点）。**spray_pages 通道是死代码 + 类型混淆。**

结论：三个直接观测通道已穷尽是事实，但其中两个是“我们自己把线剪断了”，不是“内核不给信号”。A1 若在不断线的情况下跑，结果才有资格被解读为增量变量的回答。

## 2. 边与毒化值的重审（host 只读，不改代码）

- **边**：参考实现投毒的是 `fllink`（`epitem + 0x50` 的 file-items hlist 边），不是 `rdllink`。real-inject-plan §1.2 的“`ep_send_events` 只走 `rdllink`”是对 `epoll_wait` 遍历的正确陈述，但参考实现的劫持发生在**文件注销/释放路径**（`EPOLL_CTL_DEL event=NULL` 摘链 + `close_after_trigger=1` 顺序硬约束），走的正是 `fllink`/`hlist_del_rcu` 路径。把 `base | 0x108` 搬到 `rdllink + 0x18` 上（当前 `fd_graph_make_fake_rdllink`），劫的是另一条边的另一个字段——host 可判定为**边错位**，不需要真机。
- **毒化值**：`0x100 = LIST_POISON1`（`list_del` 写 `next`）、`0x122 = LIST_POISON2`（写 `prev`）、`0x108 = LIST_POISON1 + 8`（`list_entry(fllink − 0x50 + 8)` 落点演算）。三值各有归属，不是三个可互换的“增量档”。逐增量硬编码门禁测的是“哪个毒值落在可遍历边上”，前提是边正确。
- **`0x166` 窗**：参考实现是喷入后在**被回收槽内**偏移 `0x166` 读回 bit4（`can_merge`），不是 staging `slot + 0x166` 自读。当前第 1340 行 `slot_data[0x166]` 读的是 staging 固定偏移——host 可判定为**对象错位**（staging ≠ 被回收槽）。

## 3. Q′ 候选（单变量，各自独立门禁；实施前需用户逐条下令）

| 候选 | 单变量改动 | 可证伪观测（诚实零值亦为答案） | 若命中 |
|---|---|---|---|
| Q′-W1 | 接线 `PIPE_OBSERVED` 返回值 → `chain_hit`/`bit4_hit`（仅赋值，不改 helper、不改判据） | `RACE` 行 `chain` 是否仍全零 / `PIPE_OBSERVED` 是否仍全 `ESPIPE` | 若 `chain` 翻动但 `ESPIPE` 依旧 ⇒ 信号源不是 pread，需另找载体读回 |
| Q′-W2 | 把 `fake_rdllink` 构造改回 `fllink` 相对（`base | delta`，与参考同形），probe 与落点同改 | `KNOWN_PAGE`/`chain` 行为 vs A1-0x100 | 任一 divergent ⇒ 边假设被证伪/证实，直接进 Phase B |
| Q′-W3 | `spray_pages[].page_addr` 停止存 fd（存真实映射或删除该字段 + 未调用 helper），host 先行 | host `native-host-tests` + ASAN（如可用）不再触非法解引用语义 | 清除死代码后再谈 reclaim 观测通道设计 |
| Q′-W4 | `slot_data[0x166]` 自读改為仅日志 `STAGING_SELFREAD`（不参与 `round_success`；本已不参与，但需正名） | 日志口径不再把 staging 读回误作 bit4 | 为 Phase B 的“真实槽读回”腾出判据位置 |

顺序建议：Q′-W1 → Q′-W2 → Q′-W3 → Q′-W4。每批 host/NDK/lint/`cmp_disasm` 全门（Q′-W1/W2 触攻击路径，需真机门禁才算验证；但**用户已推迟 adb**，故 host 门先行存档，设备门禁待命）。

## 4. 对 A1 的影响

A1-0x100 的 host 门已全绿（host tests 全过；NDK 零警告；lint 0；同 worktree `0x108` vs `0x100` 六攻击函数 IDENTICAL）。但按 §1.1，A1 的真机 `chain` 对比在接线前**无权回答增量问题**——若直接跑，三个增量必全零，会被误读为“增量变量被排除”，实际排除的是断线。因此建议：A1 真机门禁推迟到 Q′-W1 接线之后再跑（或与 Q′-W1 合批，单变量仍为“接线”，增量保持 `0x100`）。
