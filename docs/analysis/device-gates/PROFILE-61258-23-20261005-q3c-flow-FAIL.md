# PROFILE-61258-23-20261005 — Q3c 重跑：投递流恢复，`chain` 仍诚实零值（FAIL）

- **日期**：2026-10-05（单轮主跑，自主退出）
- **设备**：`10AFAL1TD7002HB`（vivo V2514）
- **内核**：`6.12.58-android16-6-gff10eaa8f8a4-ab15575650-4k`
- **构建**：`e032c88` + 未提交工作树（R1 + decoy + Q3/Q3a + Q3b + Q3c 持有 drain 读者），二进制 sha256 `b936a488a7d2ba9fe4e848cc37b803493869c275e1ef655f8c20d3ba4c3fe968`（短 `b936a488a7d2ba9f`，已核对设备侧一致）
- **profile**：GLK1 v2，2226 B，sha256 `1b0c9200c43f70b6d6394061c4ebbdc96868bbb1a8b541d19bf8a76650785a03`（自门禁 -09 未变）
- **改动**（相对门禁 -22 的 `d98eec76`，单点即 Q3c）：drain 读端持有至 `execute()` 末统一回收；gift 失败补诊断行。
- **原始证据**：`logs/gate-20261005-122241-q3c-readers/`（`native.log` 969553 B + 两 sha + commit）

## 门禁前置（`tools/gate_preflight.py` 6/6 PASS，冷启动 8.83 s）

设备唯一、KernelSU 未加载、`uname -r` 精确匹配、`RLIMIT_NOFILE` 32768、锁屏状态仅记录。

## 结果

| 项 | 值 |
|---|---|
| 进程终态 | exit 1（自主）✅ |
| `PAYLOAD_WRITE_ABANDON` | **0 行** ✅（EPIPE 瘟疫消除，Q3c 生效） |
| `payload_writes ok=240 total=240` ×140（14 轮attempt × 10 delay 档） | ✅ 投递流完全恢复 |
| `DRAIN_OK` ×3360 / `SHRINK_OK` ×3360 / `GIFT_FILL` ×14 / `decoy_unlink` ×14 | ✅ |
| `RACE_SUMMARY tries=10 pipe_fill_hits=2400 chain_hits=0` ×14 | 诚实零值 ✅ |
| `chain_hit=1` / `bit4=1` / `marker_changed=1` | **0 行**（全程零信号） |
| 第 15 attempt | kernelsnitch heap spray 连败（`prepare_kernel_page retry 4/4` → `heap spray failed`，前路由阶段，与 Q3c 无关，单次未归因） |
| `route_done` ×28 / `threads joined` | ✅ |
| W1 全程 | → `Write 1 failed`，`enforce state=0` |
| SELinux / panic | Enforcing（预期内）/ **无**（8.83 s → 66.15 s 连续） |

**判定：FAIL**（W1 未完成）。Q3c 目标达成：管路 plumbing 全通（drain→shrink→spray→gift→240-write→decoy→回收），无挂起、无 EPIPE、无崩溃。剩余缺口回到原语有效性：`marker_changed` 仍全零——在投递流恢复的前提下仍无回收实证，说明重占（或其观测）仍是第一 blocker；毒化增量仍是第二。

## 门槛

- host tests（含空管回归）/ NDK 零警告 / lint-tidy 0 findings（Q3c worker 内门禁）
- `cmp_disasm`：`LAYOUT-SHIFT`-only；0 `SHAPE-DIFF`
- 冷启动 + `tools/gate_preflight.py`：6/6
- 设备侧二进制 sha 与本地一致（`b936a488a7d2ba9f`）

## 下一步

二选一：(a) 查 marker 零信号（重占是否发生 vs 观测是否对准——`tmp_page` 回声排除可能过严，或 spray 页本就无标记）；(b) 逐增量硬编码门禁 ×3（默认增量是当前唯一未动变量）。在此之前不得标 supported。
