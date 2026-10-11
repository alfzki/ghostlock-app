# L1 着陆机制设计：fill → drain → shrink（待评审，不得直接实施）

**状态：纯设计文档。L 级（攻击关键路径时序），实施前须用户评审并逐条下令。**

- 终点：finale-plan §0 五条 working-config（W1 enforce 翻转 / W2 uid 0 / W3 seccomp / D KSU / E supported），当前零真机证据。
- 前置结论：A1（增量）host 隔离无形状差；A2（buddyinfo）被门禁 -11 证伪（本机不可读，`before=-1 after=-1` ×15，不重做）；A3（边重审）输出 Q′-W1…W4 已全落盘 host 全绿；Q4（slabinfo）被门禁 -24 证伪（production 拒绝）。
- 门禁 -11 §说明.3（仍有效）：“关闭‘找信号’方向；下一批只做‘造着陆’：OQ2 交错 + 触发变体，单变量、冷启动门禁。”本文即该下一批的设计。

## 1. 缺口（host 可判定，非推测）

当前 reclaim 环时序（`FdGraphRoute::execute` `:1058-1191`）：建管（空环）→ expand 128K → drain（空环读出 0 字节，`:1152`）→ shrink（释 640B 数组）→ spray（32 个外部新管环）。被释放的 640B 数组里**从未进过我们的一字节**：

1. pipe write 的落点是 `buf->page`（页内容），不是 `pipe_buffer` 结构体数组——`write()` 永远写不到 `pipe->bufs[]` 本体（v6.12 `pipe.c`，OQ  grounded）。
2. spray 用的 32 根新管道，其 `bufs` 数组是**新分配**的 640B（`:594` re-expand），与被释放的那块只是同 slab 类、没有“把旧内容搬过去”的语义——slab 复用给的是**地址**，不是内容。
3. 因此即使 slab 复用命中，被重占的 640B 里也没有 fake 指针/GENMARK0/can_merge——`chain` 的零是机制性零，不是时序性零。delay 阶梯扫 10 档全零与此时一致。

结论：缺的不是“更准的时序/增量”，是**让被释放 chunk 在释放前先装进受控字节**的一步（real-inject-plan 修正 A 的 fill → drain → shrink → spray——当前实现丢了 fill）。

## 2. L1 单变量改动（只做 fill 一件事）

**插入点（行号以 `fd_graph_route.cpp#B726` 实测，实施前重读校准）**：

1. **写端持有期延长**（`:1122-1128`）：删除或后移 `reclaim_write_array` 的 close 循环（`:1125-1127`）至 `:1154`（`DRAIN_SUMMARY` 之后）；`delete[] reclaim_write_array` 同步后移。`drain_read_array` 回收点（`execute()` 末）不动。
2. **fill 块插入**（`:1150` Q3 注释块内、`(1) Drain-first` `:1151-1154` 之前），新增 `(0) Fill-first` 步：

```cpp
    // (0) Fill-first (L1): seed controlled bytes into reclaim ring pages
    // BEFORE drain, so the freed 640B bufs array has hosted our content.
    // Fill payload: merge-payload staged bytes (bit4 + ops match) reused
    // from fd_graph_stage_merge_payload layout, NOT a new construction.
    for (uint32_t i = 0; i < slot_count; i++) {
        // poll POLLOUT gate (same pattern as :1296 payload loop — never block)
        // write full 8-byte value per slot; short-write => abandon pipe (log FILL_SHORT)
    }
    pr_info("fd_graph: FILL_SUMMARY pipes_filled=%u total_bytes=%u\n", ...);
```

3. **drain 复用**：`(1)` 步不变（`:1152` `fd_graph_drain_reclaim_pipes`），fill 后 drain 应读出非零（`DRAIN_SUMMARY total_bytes > 0` 即 fill 落地；仍全零 = fill 未进环，停本批）。

关键约束（违反任一条即停本批）：

- fill 写的是**页内容**（经 `buf->page`），期望的残留载体是**被释放 `bufs` 数组槽位里的 `page` 指针**（`pipe_buffer.page`，偏移 0x00）——fill 内容要能影响的是“页里有什么”，而 `page` 指针本身由内核在 `alloc_page` 时填。L1 的诚实目标不是一次写进指针，而是**验证“fill → drain → shrink 后，shrink 释放的 640B 与 fill 存在可观测关联”**（观测手段见 §3；若无关联，L1 即证伪 fill 假设，停）。
- `reclaim_write_array` 生命周期延长：fill+drain 用完才 close（RAII 审查：close 点后移仍在 `execute()` 作用域内，无跨轮持有；disarm/destroy 不变）。
- 不碰：probe/delta、staging 读数口径、spray、触发循环、判据、lifecycle。单变量 = 仅 fill+drain 顺序 + 写端持有期。
- **Falsification bar（必须有一条可判死）**：若 `FILL_SUMMARY total_bytes == DRAIN_SUMMARY total_bytes == 0`（fill 写不进环）或 `SHRINK_SUMMARY pipes_ebusy == slot_count`（fill 后环满到缩不动），L1 假设死，停批归档，不追加变量。

## 3. 可证伪观测（诚实零值亦为答案）

- 主观测：shrink 前后 reclaim 环的 `F_GETPIPE_SZ` 回读 + `DRAIN_SUMMARY total_bytes`（fill 应使 drain 读出非零；若仍全零，fill 未落地，停）。
- 辅观测：`RACE` 行 `chain`/`marker` 是否出现**任一非零轮**（Q′-W1 接线后零值诚实；任一 divergent 即进 Phase B）。
- 止损：`EBUSY` 率、short-write/abandon 率较门禁 -23…-24 基线恶化 → 回退（fill 压力过大）。

## 4. 验证矩阵（沿用 finale-plan §6）

host 全绿 + NDK 零警告 + lint 0 + `execute()` 单符号对比（fill 为新调用序列，预期 +N 指令但零分支结构变化；`SHAPE` 即停并逐条核查）+ 冷启动门禁（`gate_preflight` 6/6、单 route、固定 CPU、KSU 未加载）+ 门禁归档。`KERNEL-PANIC-01` 纪律不变。

## 5. 与 profile 的关系

wire v2 不动，不新增字段（fill 内容来自既有 merge-payload 构造或 GENMARK0 常量，profile 侧零改动）。profile `e9fdd07a`（slide_loggers_0_1 修正后；旧 `1b0c9200` 作废）保持有效；supported 标记仍须等 W1 真机 PASS（Phase E），不在本批。
