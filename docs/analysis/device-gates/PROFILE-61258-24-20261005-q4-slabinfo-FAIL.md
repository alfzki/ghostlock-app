# PROFILE-61258-24-20261005 — Q4 首跑：slabinfo 在本机不可用，reclaim 仍未证（FAIL）

- **日期**：2026-10-05（单轮主跑，自主退出）
- **设备**：`10AFAL1TD7002HB`（vivo V2514）
- **内核**：`6.12.58-android16-6-gff10eaa8f8a4-ab15575650-4k`
- **构建**：`e032c88` + 未提交工作树（R1 + decoy + Q3/Q3a/Q3b/Q3c + Q4 slabinfo 探针），二进制 sha256 `ce686eaed279aaed66d36e2059dc5a7406cbea209af4f24cfe74b0c00af296ad`（短 `ce686eaed279aaed`，已核对设备侧一致）
- **profile**：GLK1 v2，2226 B，sha256 `1b0c9200c43f70b6d6394061c4ebbdc96868bbb1a8b541d19bf8a76650785a03`（自门禁 -09 未变）
- **改动**（相对门禁 -23 的 `b936a488`，单变量即 Q4）：三处只读采样（GRAPH_READY 后 baseline、shrink 后 dip、spray 后 recovery），读 `/proc/slabinfo` 取 640B 类 `active_objects`；缺失/不可读则 `UNAVAILABLE` 优雅降级；诊断专用。
- **原始证据**：`logs/gate-20261005-125113-q4-slabinfo/`（`native.log` 889182 B + 两 sha + commit）

## 门禁前置（`tools/gate_preflight.py` 6/6 PASS，冷启动 8.66 s）

设备唯一、KernelSU 未加载、`uname -r` 精确匹配、`RLIMIT_NOFILE` 32768、锁屏状态仅记录。

## 结果

| 项 | 值 |
|---|---|
| 进程终态 | exit 1（自主）✅ |
| `SLAB_RECLAIM phase=baseline/dip/recovery found=0 active=0` + `UNAVAILABLE` | 全轮 ✅（探针活着，数据源不存在） |
| `/proc/slabinfo` | **本机不可读**（production build 拒绝）——该观测通道在此设备上死亡 |
| `RACE_SUMMARY tries=10 … chain_hits=0` ×13 | 诚实零值 ✅ |
| `chain_hit=1` / `marker_changed=1` | 0 行 |
| 第 15 attempt | kernelsnitch heap spray 连败（前路由阶段，与 Q4 无关；门禁 -23 同形再现一次，仍单次未归因） |
| `route_done` ×26 / `threads joined` | ✅ |
| W1 全程 | → `Write 1 failed`，`enforce state=0` |
| SELinux / panic | Enforcing（预期内）/ **无**（8.66 s → 66.47 s 连续） |

**判定：FAIL**（W1 未完成）。Q4 回答了一个否定问题：slabinfo 这条路在此 production 机上不存在——reclaim 是否发生仍是开放问题（staging 观测先天不能、spray_pages 观测非法、slabinfo 观测无源）。剩余可用通道：buddyinfo 差分（弱），或端到端实证（逐增量硬编码门禁比 `chain` 行为——贵但决定性）。

## 门槛

- host tests（含 canned slabinfo 向量）/ NDK 零警告 / lint-tidy 0 findings（Q4 worker 内门禁）
- `cmp_disasm`：`LAYOUT-SHIFT`-only；0 `SHAPE-DIFF`
- 冷启动 + `tools/gate_preflight.py`：6/6
- 设备侧二进制 sha 与本地一致（`ce686eaed279aaed`）

## 下一步（STOP 后待用户定夺）

(a) buddyinfo 差分（弱信号）；(b) 逐增量硬编码门禁 ×3（贵但决定性）；(c) 重审毒化载体。在此之前不得标 supported。
