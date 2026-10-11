# 61258 Phase A2 — `/proc/buddyinfo` 差分观测设计（design-only，未实施）

**状态：纯设计文档。本批次零代码改动（见 §(d)），实施须用户逐条下令（finale-plan §8：`ulw: start Phase A2`）。**

依据：
- `61258-fdgraph-readback-plan.md` §2 E1（A/B 快照：GRAPH_READY 后取 A、expand 完成后取 B，记 `free_before/free_after/delta`；符号/量级不作成功解读）、§4 验证矩阵（buddy 罐装向量行）、§5（停止条件）；
- `61258-finale-plan.md` Phase A2：「buddyinfo 差分（弱信号，不单独占批次，附带在 A1 门禁内采集）……只能佐证、不能定罪；若 buddyinfo 同样不可读则此条作废」；
- Q4 slabinfo 探针（`fd_graph_route.cpp:652-803` + `fd_graph_route.h:315-325`）为**镜像模板**；
- `PROFILE-61258-24-20261005-q4-slabinfo-FAIL.md`：`/proc/slabinfo` 本机不可读（production 拒绝），全轮 `found=0 active=0` + `UNAVAILABLE` —— slabinfo 观测通道在本设备死亡，buddyinfo 为剩余弱通道候选（gate -24 结论行原文：「(a) buddyinfo 差分（弱）」）。

---

## (a) 插入点设计（镜像 Q4 slabinfo 模式；行号为本会话实测锚点，实施前需重读校准）

### (a.1) 头文件 `src/core/route/fd_graph_route.h`

**插入位置**：第 **325** 行（`fd_graph_slab_reclaim_probe_parse` 声明结尾 `);`）之后、第 326 空行 / 第 **327** 行 `class FdGraphRoute final {` 之前 —— 紧跟 Q4 声明块，仍在 `namespace ghostlock::route::fd_graph` 内。

**新增内容**（命名逐字镜像 Q4）：

```cpp
/* A2: buddyinfo free-page differential probe via /proc/buddyinfo.
 * Sums free-page counts across all nodes/zones/orders (0..10) of
 * /proc/buddyinfo. Returns {available, free_pages} where free_pages is
 * -1 = unavailable (missing/unreadable/structurally invalid input),
 * 0 = readable but zero, >=0 = total free pages.
 * Missing/unreadable file => available=false (graceful, log UNAVAILABLE,
 * never abort). Pure read-only /proc reads + string parsing; no kernel
 * writes; no new syscalls beyond open/read/close (fopen/fread).
 * Diagnostic-only — never gates success; chain honest; weak-signal-only
 * (page-level granularity cannot convict 640B slab reclaim, only
 * corroborate). Host-testable: canned buddyinfo vectors (multi-zone sum,
 * missing-file, malformed-line, empty-file), zero syscalls. */
struct FdGraphBuddyInfoProbeResult {
    bool available = false;
    long free_pages = -1;  // -1 unavailable; 0 empty; >=0 Σ (zones x orders 0..10)
};

[[nodiscard]] FdGraphBuddyInfoProbeResult fd_graph_buddyinfo_probe() noexcept;

// Internal: parse buddyinfo from a string buffer (for host testing, zero syscalls).
// Returns same result struct. Does not log.
[[nodiscard]] FdGraphBuddyInfoProbeResult fd_graph_buddyinfo_probe_parse(
    const char *buddyinfo_data, size_t len) noexcept;
```

**布局静态断言**（逐字镜像 Q4 Test 8 的形式 —— 全限定类型、`==` 精确值、无 `#if` 守卫，`fd_graph_route_test.cpp:1056-1059` 原文同构）：

```cpp
        // Test 8: Struct layout (compile-time)
        static_assert(sizeof(ghostlock::route::fd_graph::FdGraphBuddyInfoProbeResult) == 16);
        static_assert(offsetof(ghostlock::route::fd_graph::FdGraphBuddyInfoProbeResult, available) == 0);
        static_assert(offsetof(ghostlock::route::fd_graph::FdGraphBuddyInfoProbeResult, free_pages) == 8);
```

**LP64-only caveat（与 Q4 的实质差异，Q4 形式的适用前提）**：`== 16` 仅在 LP64 成立（`long` 8B + `bool` 7B padding）。Q4 的 `== 8` 之所以能照抄 Q4 原形直接 `==`，是因为 `bool`+`uint32_t` 在 LP64/LP32 下**都是 8B**（ABI 无关）；本结构含 `long`，LP32 下 `long` 4B → 结构变 8B、`offsetof(free_pages)` 变 4 —— `sizeof` 与 `free_pages` 两条 `==` 断言都会翻。因此若项目将来引入任何 32 位构建目标，这两条断言必须先以 `#if defined(__LP64__)` 守卫，或改写为不锁死值的形式（`static_assert(sizeof(...) >= 8)` + 仅保留 `offsetof(available) == 0`）。当前仓库无 32 位 ABI —— Android 仅 `arm64-v8a`（`app/build.gradle.kts:140` `include("arm64-v8a")`、`src/CMakeLists.txt:18` `arm64-v8a`），host 测试为 x86_64，均为 LP64，故照 Q4 无守卫 `==` 形式直接断言安全。

**命名映射**：readback-plan §4 的向量名 `read_buddy_free_total` 对应本设计的 `fd_graph_buddyinfo_probe_parse`（Q4 命名风格优先，语义一一对应；`free_pages == read_buddy_free_total` 的返回值口径）。

### (a.2) 实现 `src/core/route/fd_graph_route.cpp`

**插入位置**：第 **803** 行（`fd_graph_slab_reclaim_probe` 收尾 `}`）之后、第 **805** 行 `} // namespace ghostlock::route::fd_graph` 之前（即第 804 空行处起新块）。两个函数按 Q4 顺序排列：先 `_parse`（可 host 测试、零系统调用、不打日志），后 `probe`（fopen/fread + 日志）。

**`fd_graph_buddyinfo_probe_parse(const char *buddyinfo_data, size_t len)` 语义契约**：

| 输入 | `available` | `free_pages` |
|---|---|---|
| `buddyinfo_data == nullptr`（缺失/不可读文件等价） | `false` | `-1` |
| `len == 0` 且指针非空（空文件） | `true` | `0` |
| `len > 0` 但 0 条有效 Node 行（结构无效） | `false` | `-1` |
| `len > 0` 且 ≥1 条有效行 | `true` | 有效行求和（畸形行跳过、不扣分） |

**行处理规则**（镜像 Q4 的 `strtok_r` 骨架：`memcpy` 到 `new (std::nothrow) char[len + 1]` 可写副本，`delete[]` 成对，分配失败直接返回 `{false, -1}`；与 `fd_graph_route.cpp:661-666` 同形）：

1. 按 `\n` 切行；空行跳过（Q4 `674-679` 同形）。
2. 行首 token ≠ `"Node"` → 整行跳过（defensive：buddyinfo 本身无 header，但吞掉任何垃圾行）。
3. 按 `" \t"` 分词；要求 ≥4 个 token 且 `t[0]=="Node"`、`t[2]=="zone"`（内核格式 `Node %d, zone %8s`，`mm/vmstat.c`）——不满足即视为畸形行跳过。
4. 第 5 个 token 起为计数尾部：仅接受**整体**被 `strtoul` 消费的数字 token（`endptr` 落在 `'\0'` 且首字符 isdigit），累计至多 **11** 个（v6.12 arm64 `MAX_ORDER=11` → order 0..10；第 12 个及以后忽略，防损坏尾部爆炸）；≥1 个数字才算有效行，否则跳过。
5. 行和累入 `long` 总计；结束时 `有效行==0 → {false, -1}`，否则 `{true, total}`。

**`fd_graph_buddyinfo_probe()` 骨架**（镜像 Q4 `769-803` 的三段失败降级；差异点已注明）：

```cpp
FdGraphBuddyInfoProbeResult fd_graph_buddyinfo_probe() noexcept {
    FdGraphBuddyInfoProbeResult result{};
    FILE *fp = fopen("/proc/buddyinfo", "r");
    if (!fp) {  // 镜像 Q4:772-776
        pr_info("fd_graph: BUDDYINFO phase=unavailable available=0 free=-1 (UNAVAILABLE)\n");
        return result;                       // {false, -1}
    }
    // readback-plan §3 生命周期：栈上 8 KiB 读缓冲（非 Q4 的堆 fread 缓冲）；
    // buddyinfo 上限 = nodes×zones×~90B，本机 <1 KiB，8 KiB 足够且零堆。
    char buf[8192];
    size_t n = fread(buf, 1, sizeof(buf) - 1, fp);
    fclose(fp);                              // open/read/close 同作用域成对（Q4:796）
    if (n == 0) return FdGraphBuddyInfoProbeResult{true, 0};   // 空文件 → 0（plan §4 向量口径）
    if (n >= sizeof(buf) - 1) {              // 恰好填满 → 无法证明解析完整，诚实降级
        pr_info("fd_graph: BUDDYINFO phase=unavailable available=0 free=-1 (UNAVAILABLE)\n");
        return FdGraphBuddyInfoProbeResult{false, -1};
    }
    buf[n] = '\0';
    result = fd_graph_buddyinfo_probe_parse(buf, n);
    if (!result.available)                   // 结构无效 → UNAVAILABLE（镜像 Q4 三处日志语义）
        pr_info("fd_graph: BUDDYINFO phase=unavailable available=0 free=-1 (UNAVAILABLE)\n");
    return result;
}
```

与 Q4 的两处**有意差异**（均须在实施时保留）：
- Q4 把 `fsize <= 0` 记为 UNAVAILABLE（`:783-787`）；A2 把**空文件记为 0、缺失记为 -1** —— readback-plan §4 向量契约明示「缺失文件 → -1、空文件 → 0」，计数文件的 0 是诚实读数。
- 读缓冲用栈 8 KiB（readback-plan §3「零新增：栈上 8 KiB 读缓冲」），Q4 用堆 `fread` 缓冲；`_parse` 内的可写副本仍照抄 Q4（`strtok_r` 需要可变副本），作用域内 new/delete 成对，**零新增全局/成员/线程/fork 生命周期**（plan §3 不变）。

### (a.3) 三个采样调用点（镜像 Q4 三段，日志 phase 一一对应）

| phase | 插入位置 | 语义（Q4 对位） | E1 对位 |
|---|---|---|---|
| `baseline` | `fd_graph_route.cpp` 第 **1032** 行（slab baseline 块 `}`）之后、第 1034 行 `const uint32_t slot_count = 0xf0;` 之前 | GRAPH_READY 后首采样（Q4 `:1028-1032` 同位） | E1 快照 **A** |
| `dip` | 第 **1167** 行（slab dip 块 `}`）之后、`// (3) Spray …` 注释（≈1169）之前 | shrink 释放 240×640B 数组之后（Q4 `:1163-1167` 同位） | E1 之外的附加台阶采样点 |
| `recovery` | 第 **1184** 行（slab recovery 块 `}`）之后、第 1186 行起的 Q1 tracker 注释（`MARKER_OBSERVE` pr_info 在 1190）之前 | spray 重建之后（Q4 `:1180-1184` 同位） | E1 快照 **B** |

每处形如（三处仅 phase 字面量不同）：

```cpp
    // A2: buddyinfo probe - baseline (after GRAPH_READY)  [= E1 snapshot A]
    {
        auto buddy_baseline = fd_graph_buddyinfo_probe();
        pr_info("fd_graph: BUDDYINFO phase=baseline available=%d free=%ld\n",
                buddy_baseline.available, buddy_baseline.free_pages);
    }
```

**日志行格式（全集）**：

```
fd_graph: BUDDYINFO phase=baseline  available=%d free=%ld
fd_graph: BUDDYINFO phase=dip      available=%d free=%ld
fd_graph: BUDDYINFO phase=recovery available=%d free=%ld
fd_graph: BUDDYINFO phase=unavailable available=0 free=-1 (UNAVAILABLE)   ← probe 内部，镜像 Q4 三处 :774/:785/:792
```

- `%ld` 配 `long`、`size_t` 比较显式转换 —— readback-plan §4 lint 行口径。
- `free_before/free_after/delta`（E1）由**日志行离线相减**得出（`baseline`↔`recovery` 为 A↔B，`dip` 供台阶核对），代码内不新增任何 delta 状态成员。
- 三处采样均为只读 `/proc` + 日志；`available=0 free=-1` 时流程**继续**（UNAVAILABLE 优雅降级、永不 abort、永不进判据）。

### (a.4) host 测试插入点

`src/core/tests/fd_graph_route_test.cpp` 第 **1060** 行（Q4 罐装向量块收尾 `}`）之后、第 **1062** 行 `puts("fd_graph_route_test: ok");` 之前，新增独立 `{ … }` 块（A2: `fd_graph_buddyinfo_probe_parse` — host vectors for canned buddyinfo），**不修改既有任何断言**（见 §(d)）。

---

## (b) host 测试向量表（镜像 Q4 罐装向量：多区求和 / 缺失文件 / 畸形行 / 空文件）

| # | 向量名 | 罐装输入（逐字） | 期望 |
|---|---|---|---|
| 1 | **normal multi-zone sum** | 见下方 V1（3 条 Node 行：DMA、DMA32、Normal） | `available == true`，`free_pages == 5555`（66 + 726 + 4763） |
| 2 | **missing-file** | `fd_graph_buddyinfo_probe_parse(nullptr, 0)` | `available == false`，`free_pages == -1` |
| 3 | **malformed-line** | 见下方 V3（1 条无数字尾的 Node 行 + 1 条合法行） | `available == true`，`free_pages == 100`（畸形行被跳过，合法行照常求和） |
| 4 | **empty-file** | `fd_graph_buddyinfo_probe_parse("", 0)` | `available == true`，`free_pages == 0` |
| 5 | non-Node 垃圾行跳过 | `"kernel junk line\n"` + V1 的 Normal 行 | `available == true`，`free_pages == 4763` |
| 6 | 尾部 >11 个数字截断 | `"Node 0, zone Normal 1 1 1 1 1 1 1 1 1 1 1 9999 9999\n"` | `free_pages == 11`（只加前 11 个） |
| 7 | 全畸形（len>0、0 条有效行） | `"not a node line\n"` | `available == false`，`free_pages == -1` |
| 8 | 结构布局（编译期） | — | `static_assert(sizeof == 16)`；`offsetof(available)==0`；`offsetof(free_pages)==8` |
| 9 | 真 `/proc/buddyinfo` 宽容存在性断言 | `fd_graph_buddyinfo_probe()` | 仅断言 `free_pages >= -1` 且不崩溃（readback-plan §4：真文件只作存在性宽容断言；**不校验具体值**，机器相关） |

**V1（期望求和 5555）**：

```
Node 0, zone      DMA      1      2      3      4      5      6      7      8      9     10     11
Node 0, zone    DMA32     11     22     33     44     55     66     77     88     99    110    121
Node 0, zone   Normal   1000   900   800   700   600   400   200   100    50    12     1
```

逐行核对（显式加法；本会话独立复算 `python3` 累加序列一致）：

- **DMA** = 1+2+3+4+5+6+7+8+9+10+11 = **66**（闭式 11×12/2 = 66）。
- **DMA32** = 11+22+33+44+55+66+77+88+99+110+121，逐步累加：11 → 33 → 66 → 110 → 165 → 231 → 308 → 396 → 495 → 605 → **726**（闭式 11×(1+…+11) = 11×66 = 726，两法同值）。
- **Normal** = 1000+900+800+700+600+400+200+100+50+12+1，逐步累加：1000 → 1900 → 2700 → 3400 → 4000 → 4400 → 4600 → 4700 → 4750 → 4762 → **4763**。
- **合计** = 66 + 726 = 792；792 + 4763 = **5555**。

**V3（畸形行向量）**：

```
Node 0, zone   BrokenZone
Node 0, zone      Normal    10    20    30    40
```

首行 4 个 token 但 0 个数字尾 → 畸形跳过；次行 10+20+30+40 = **100**。

Q4 对位关系（`fd_graph_route_test.cpp:984-1060`）：向量 1↔Q4 Test 1/2（命中求和）、向量 2↔Test 3（缺失）、向量 3↔Test 4（畸形跳过）、向量 4↔Test 5（空）、向量 8↔Test 8（布局断言）；Q4 Test 6/7（顺序无关/首匹配）在 buddy 语义下由「全行求和」天然覆盖，不单设向量。

---

## (c) 为什么 buddyinfo 只能是弱信号（weak-signal-only）

1. **粒度错配**：buddyinfo 计的是 zone×order 的**空闲页**（4 KiB 页级、全 zone 汇总）；我们的目标是 kmalloc-768 slab 里的**一个 640B** `pipe->bufs` 数组。单个 640B 对象的 alloc/free **根本不触碰 buddy 计数** —— slab 页归 slab cache 所有，只有整页向分配器 acquire/release 时 buddy 才动。buddyinfo 永远看不见「640B 换手」本身。
2. **delta 被自身 workload 淹没**：两快照之间我们制造了 24k epoll fd + 240 管道×2 级 + 150 fork 的正常消耗（readback-plan §2 E1 原文）→ 预期「大幅负 delta」。该 delta 归因于整体操作，**不是** shrink 单变量的效应，更与 reclaim 成功与否无关（E1 口径：符号/量级**不作任何成功解读**，只证明观测通道活着）。
3. **反向不可归因**：`free` 回升可来自 kswapd、compaction、他进程回收 —— 同样不能归因于我们的 shrink/spray。
4. **对比 slabinfo**：Q4 的 slabinfo 至少还是对象级（640B 类 `active_objects`），仍非我们那个对象；且 gate -24 已证本机 `/proc/buddyinfo` 之外的 slabinfo **无数据源**（production 拒绝读取，全轮 `UNAVAILABLE`）。buddyinfo 通常 world-readable，故是「还剩什么」意义上的候选，不是「更强」的信号。
5. **结论口径**：buddyinfo 只能**佐证（corroborate）** —— 例如 `baseline→dip` 出现与 shrink 时序吻合的负向台阶，说明采样点/探针真实捕获了系统级状态变化；**不能定罪（convict）** reclaim。永不进入 `round_success` / `chain_hit` / `bit4` 判据，`chain 0` 永远诚实记录；finale-plan A2 原文「只能佐证、不能定罪；若 buddyinfo 同样不可读则此条作废」——`available=0` 即此条作废，不复读、不重试升级。

---

## (d) 非冲突声明（本批次未触碰的行/区域）

**本批次产物 = 本 `.md` 文件唯一新增；零 src/ 编辑。** 实施时的插入点（§(a)）目前**仅存在于本文档**，未落到任何 `.cpp/.h`。

`git status --short -- src`（本会话实测，批次前后不变）：

```
 M src/core/route/fd_graph_route.cpp
 M src/core/route/fd_graph_route.h
 M src/core/support/native_resource.cpp
 M src/core/support/native_resource.hpp
 M src/core/tests/fd_graph_route_test.cpp
 M src/core/tests/native_resource_test.cpp
```

上述 6 个 `M` 全部为**并行工作流/既往未提交批次**状态，非本批次产生（本批次对该目录无任何写操作）。

明确未触碰的行/区域及理由：

- **竞争环 `fd_graph_route.cpp:1279-1375`** —— 归 race-loop `obs_result` 接线工作流所有。细分：`delays[]` 阶梯 1279、`chain_hit/bit4_hit` 声明 1282-1283、payload 写环、**Q'-W1 接线块 1331-1343**（`obs_result` 赋值 `chain_hit/bit4_hit/chain_hits/bit4_hits`）、genmark 观测、`RACE` 行、`round_success` 分支。**理由**：并行 worker 正在编辑该接线段（可能外加一条测试断言）；A2 的三个采样插入点全部 ≤1184 行，与 1279+ 物理不重叠，设计即规避冲突。
- **`fd_graph_route.cpp:1376-1379`**（`RACE_SUMMARY`）及其后 decoy unlink/teardown —— 非 A2 范围。
- **`fd_graph_route_test.cpp:984-1060`**（Q4 罐装向量块）与 **1062 行 `puts`** —— 并行工作流可能改其中一条断言；A2 测试块设计为 1060 之后**整块新增**，不修改任何既有断言。
- **全部既有 `.cpp/.h` 行**（含 §(a) 所列插入锚点）—— 本批次不实施，只记录设计。
- 另：未触碰 `build/`（未重建）、未执行任何 adb/设备动作、未 commit/push、未修改任何既有文档。

---

## (e) A1-0x100 证据包摘要（只读观测，未重建）

**常数**：`src/core/route/fd_graph_route.h:18`
`inline constexpr uint64_t kFdGraphDefaultPoisonDelta = 0x100ULL;`（17 行注释：单变量批次；`0x108` 为 gate -15 基线）。消费点：`h:47` `fd_graph_make_fake_fllink` 默认参数、`h:142` `FdGraphDeltaProbeResult::selected_delta`。

**二进制对**（本会话 `sha256sum` 实测）：

| 角色 | 路径 | sha256 前 8 | mtime |
|---|---|---|---|
| 参考（0x108） | `build/native/ghostlock.a1-ref-0x108` | `ce686eae` ✅与给定一致 | 2026-10-05 13:23 |
| A1（0x100） | 给定路径 `build/native/ghostlock`，实测内容在 **`build/native/ghostlock.a1-0x100`** | `f2965013` ✅与给定一致 | 2026-10-05 13:21 |

⚠ 观测差异（如实记录，**内容已确认**）：**当前** `build/native/ghostlock` 的 sha256 前 8 = `3580a787`（mtime 14:09，晚于 A1 归档）—— 经读回核对，该二进制对应的工作树**已含 Q'-W1 接线 hunk**（`fd_graph_route.cpp:1331-1343`：`obs_result` → `chain_hit/bit4_hit/chain_hits/bit4_hits` 赋值，第二工作流的 race-loop 修改），即它是 A1 之后携带并行工作流改动的重建产物，**不是** A1 证据件本身，不能再与 `a1-ref-0x108` 配对解读。故 A1 证据对（0x108 ref ↔ 0x100）实际取 `ghostlock.a1-ref-0x108` × `ghostlock.a1-0x100`；给定叙述中的 `f2965013` 与 `a1-0x100` 归档件逐字匹配。`ce686eae…` 全串亦与 gate -24 归档记录（`ce686eaed279aaed…`）同前缀一致。

**cmp_disasm 同 worktree — PASS（本会话只读实测）**：

```
python3 tools/cmp_disasm.py build/native/ghostlock.a1-ref-0x108 build/native/ghostlock.a1-0x100
→ IDENTICAL (strict): owner_thread / waiter_thread / consumer_thread /
  run_main_route_threads / do_kernel5_fake_lock_route / do_one_write（6/6）
→ STALE: multicast_owner_worker、multicast_waiter_worker（两侧均缺）
→ RESULT: PASS（exit 0）
```

结论：同 worktree 下 `0x100` ↔ `0x108` 攻击函数形状零差异 → A1「只改默认增量常数一行」的单变量前提成立，`LAYOUT-SHIFT`/`SHAPE-DIFF` 为 0。

**host / NDK / lint 状态（不重建，按树状态如实记录）**：

| 项 | 观测 | 判定 |
|---|---|---|
| host 测试 | 只读执行**已预构建**的 `build/host-test/fd_graph_route_test`（mtime 14:09，含并行工作流当前树内容）→ `fd_graph_route_test: ok`，exit 0。全量 `make -C src native-host-tests` 按约束未重跑 | 单套通过 = 已观测；**整套 = UNCONFIRMED** |
| NDK 构建 | `build/native/ghostlock` 存在、mtime 14:09 → 至少完成过一次链接；无构建日志留存 | 产物存在 = 已观测；**零警告 = UNCONFIRMED** |
| lint-tidy | 树内无 lint 日志/产物 | **UNCONFIRMED** |
| git 状态 | HEAD `250f314`（`docs(61258): device gates 15-17 reports`）+ 未提交工作树（上列 6 个 src `M` + 本新增 `.md`） | 已观测 |
| 设备门禁 | 无 adb/设备动作；门禁 -10…-24 归档状态引自 finale-plan §0；gate -24 判 **FAIL**，其结论行给出「buddyinfo 差分（弱）」为下一步候选 | 引用既有归档，本批次未复验 |
