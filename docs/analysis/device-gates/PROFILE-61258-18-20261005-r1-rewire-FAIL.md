# PROFILE-61258-18-20261005 — R1 接线修复回归门（调用全恢复，`chain` 仍诚实零值，FAIL）

- **日期**：2026-10-05（单轮主跑）
- **设备**：`10AFAL1TD7002HB`（vivo V2514）
- **内核**：`6.12.58-android16-6-gff10eaa8f8a4-ab15575650-4k`
- **构建**：`e032c88` + 未提交工作树（R1：把 T6/T7/T9/P-alt/Q1 全部调用接回 `execute()` + `reclaim/drain` 回归成员 RAII；Q2 gift 块逐行保留），二进制 sha256 `586c01d12e45d82d941016dca04dabd9f8ada209c548052b625750b1d11b9e51`（短 `586c01d12e45d82d`，已核对设备侧一致）
- **profile**：GLK1 v2，2226 B，sha256 `1b0c9200c43f70b6d6394061c4ebbdc96868bbb1a8b541d19bf8a76650785a03`（自门禁 -09 未变）
- **改动**（相对门禁 -17 的 `8ed70465`，纯接线修复零新逻辑）：`reclaim/drain` 原始局部数组改回成员 `BulkFdArrayOwner`（分配点单次 `new[]` + 空检，移交后零手工 `close/delete`）；`GRAPH_READY` 后接回 `epoll_probe`；GENMARK0 改调 helper；`fake_fllink` 改调参数化 helper，`KNOWN_PAGE` 恢复 base/candidate/delta 三段式；P-alt `probe_deltas` + `NO_DELTA` 回退接回；merge-payload 调用接回；240-write 后接回 `pread64` 回读；RACE 环改用 tracker 语义。门禁 -17 的 gift 块与 W 门/重试/decoy…/fork/enforce 路径逐行不动。
- **原始证据**：`logs/gate-20261005-110554-r1-rewire/`（`native.log` 329543 B + 两 sha + commit）

## 门禁前置（`tools/gate_preflight.py` 6/6 PASS，冷启动 8.75 s）

设备唯一、KernelSU 未加载、`uname -r` 精确匹配、`RLIMIT_NOFILE` 32768、锁屏状态仅记录。插机时 uptime 593 s，reboot 后 8.75 s 通过。

## 结果

| 项 | 值 |
|---|---|
| 进程终态 | exit 1（自主）✅ |
| `EPROBE_DELTA ×36`（每轮三增量） | 全 `n=0`（与门禁 -16 同形，仍无区分）✅ |
| `KNOWN_PAGE base/candidate_delta/selected_delta/fake_fllink` ×12 | ✅（三段式回归） |
| `NO_DELTA` ×12 | ✅（回退路径回归） |
| `GIFT_FILL slots=4 bytes=16384` ×12 | ✅（Q2 保持） |
| `PIPE_OBSERVED` ×3840 | ✅（从门禁 -17 的 0 行恢复，全 `ESPIPE` 诚实） |
| `RACE round=9 delay_us=64 chain_hit=0 bit4=0 marker_changed=0` | ✅ |
| `RACE_SUMMARY tries=10 pipe_fill_hits=2400 chain_hits=0` | 诚实零值 ✅ |
| `redirect mode=zero_byte_redirect` ×12 / `route_done` ×24 | ✅ |
| decoy 相关行 | 0 行（与门禁 -15/-16/-17 一致；树内无 decoy 代码——pre-existing 缺口，非 R1 范围，另起触发批次） |
| W1 全程 | 15/15 跑完 → `Write 1 failed`，`enforce state=0` |
| SELinux / panic | Enforcing（预期内）/ **无**（8.75 s → 70.78 s 连续） |

**判定：FAIL**（W1 未完成，符合预期）。R1 目标达成：接线全恢复且行为与门禁 -15/-16 同形 + gift 保持，设备安全（无崩溃、无挂起、自主退出）。

## 门槛

- host tests / NDK 零警告 / lint-tidy 0 findings（R1 worker 内门禁）
- `cmp_disasm` 真基线：`LAYOUT-SHIFT`-only（成员增长所致偏移；0 `SHAPE-DIFF`）
- 冷启动 + `tools/gate_preflight.py`：6/6
- 设备侧二进制 sha 与本地一致（`586c01d12e45d82d`）

## 下一步

decoy 缺失是 pre-existing（门禁 -15 起即 0 行）；`chain` 仍待 Batch Q（reclaim 实证）与逐增量硬编码门禁。在此之前不得标 supported。
