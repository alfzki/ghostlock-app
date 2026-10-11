# PROFILE-61258-19-20261005 — decoy 门禁（`EPOLL_CTL_DEL` 触发后摘链）：15/15 干净执行（FAIL）

- **日期**：2026-10-05（单轮主跑）
- **设备**：`10AFAL1TD7002HB`（vivo V2514）
- **内核**：`6.12.58-android16-6-gff10eaa8f8a4-ab15575650-4k`
- **构建**：`e032c88` + 未提交工作树（R1 接线 + decoy 批），二进制 sha256 `3b437b8c95cf53677bfa87a189d53135d700313899b1b5c1bab5a116f5b71bec`（短 `3b437b8c95cf5367`，已核对设备侧一致）
- **profile**：GLK1 v2，2226 B，sha256 `1b0c9200c43f70b6d6394061c4ebbdc96868bbb1a8b541d19bf8a76650785a03`（自门禁 -09 未变）
- **改动**（相对门禁 -18 的 `586c01d1`，单变量即 decoy）：RACE 环后、epoll-fd 回收前调 `EPOLL_CTL_DEL` 摘 decoy 对（`close_after_trigger` 序），记 `decoy_unlink child= base= rc= errno=`（门禁 -14 口径）；`rc!=0` 只记不判。
- **原始证据**：`logs/gate-20261005-111533-decoy/`（`native.log` 397193 B + 两 sha + commit）

## 门禁前置（`tools/gate_preflight.py` 6/6 PASS，冷启动 8.71 s）

设备唯一、KernelSU 未加载、`uname -r` 精确匹配、`RLIMIT_NOFILE` 32768、锁屏状态仅记录。插机时 uptime 533 s，reboot 后 8.71 s 通过。

## 结果

| 项 | 值 |
|---|---|
| 进程终态 | exit 1（自主）✅ |
| `decoy_unlink child=9 base=8 rc=0 errno=29` | 15/15 ✅（`rc=0`；errno 29 = `ESPIPE` 残留，无害） |
| `EPROBE_DELTA` ×45 / `KNOWN_PAGE` ×15 / `NO_DELTA` ×14 | ✅（回退默认保持） |
| `GIFT_FILL` ×15 / `PIPE_OBSERVED` ×4800（全 `ESPIPE`） | ✅ |
| `RACE_SUMMARY tries=10 pipe_fill_hits=2400 chain_hits=0` ×15 | 诚实零值 ✅ |
| `route_done` ×30 / `threads joined` | ✅ |
| W1 全程 | 15/15 跑完 → `Write 1 failed`，`enforce state=0` ×15 |
| SELinux / panic | Enforcing（预期内）/ **无**（8.71 s → 74.29 s 连续） |

**判定：FAIL**（W1 未完成，符合预期）。decoy 通路 15/15 干净执行回收，无崩溃、无挂起——触发链拼图补齐一块。

## 门槛

- host tests / NDK 零警告 / lint-tidy 0 findings（decoy worker 内门禁）
- `cmp_disasm` 真基线：`LAYOUT-SHIFT`-only；0 `SHAPE-DIFF`
- 冷启动 + `tools/gate_preflight.py`：6/6
- 设备侧二进制 sha 与本地一致（`3b437b8c95cf5367`）

## 下一步

回 Batch Q3（shrink→spray 定序 + 同尺寸重占，`marker_changed=1` 为判据），再逐增量硬编码门禁。在此之前不得标 supported。
