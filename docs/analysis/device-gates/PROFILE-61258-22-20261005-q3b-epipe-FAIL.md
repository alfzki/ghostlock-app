# PROFILE-61258-22-20261005 — Q3b 首跑：drain 读端被关导致全轮 EPIPE 弃投（FAIL）

- **日期**：2026-10-05（单轮主跑，自主退出）
- **设备**：`10AFAL1TD7002HB`（vivo V2514）
- **内核**：`6.12.58-android16-6-gff10eaa8f8a4-ab15575650-4k`
- **构建**：`e032c88` + 未提交工作树（R1 + decoy + Q3 + Q3a + Q3b 真 480 分离 + 防挂写），二进制 sha256 `d98eec7618df1544a0e61813d1d7bbe8ec0d487fa86294bb635f1e8e12c9a724`（短 `d98eec7618df1544`，已核对设备侧一致）
- **profile**：GLK1 v2，2226 B，sha256 `1b0c9200c43f70b6d6394061c4ebbdc96868bbb1a8b541d19bf8a76650785a03`（自门禁 -09 未变）
- **改动**（相对门禁 -21 的 `40668285`，Q3b 三件套）：drain/reclaim 真分管（各 240）；投递写 `POLLOUT` 门控 + 短写弃轮；内核侧 spray + marker 接被追踪页。
- **原始证据**：`logs/gate-20261005-120915-q3b-split/`（`native.log`，`PAYLOAD_WRITE_ABANDON` ×150）

## 门禁前置（`tools/gate_preflight.py` 6/6 PASS，冷启动 8.8 s）

设备唯一、KernelSU 未加载、`uname -r` 精确匹配、`RLIMIT_NOFILE` 32768、锁屏状态仅记录。

## 结果

| 项 | 值 |
|---|---|
| 进程终态 | exit 1（自主）✅ |
| `PAYLOAD_WRITE_ABANDON pipe=0 written=-1 errno=32` | 每轮首写即弃（`errno=32 EPIPE`） |
| `payload_writes ok=0 total=240` / `pipe_fill_hits=0` | 全弃，无一写入 |
| `RACE round` / `PIPE_OBSERVED` / `GIFT_FILL` | 0 行（弃轮 `continue` 跳过其后全部；gift 因同因静默失败） |
| `RACE_SUMMARY tries=10 … chain_hits=0` / `route_done` ×30 | 诚实零值 ✅ |
| W1 全程 | 15/15 跑完 → `Write 1 failed`，`enforce state=0` |
| SELinux / panic | Enforcing（预期内）/ **无**（8.8 s → 62.92 s 连续；**挂起已消除**，POLLOUT 门控生效） |

**判定：FAIL**（零投递）。

## 根因（host 代码复核，单轮未归因）

Q3b 建管循环末尾把 drain 读端当"无用伴随 fd"全部 `close`——无读者管道的 `write()` 按设计返回 `EPIPE`（读端关闭≠空管可写；与"空管阻塞"是对称的两面）。连带伤害两处：(1) `vmsplice` 同样因无读者失败且 helper 静默返回（无 `GIFT_FILL_FAILED` 行）；(2) 弃轮 `continue` 跳过其后 `RACE`/`PIPE_OBSERVED`，致零信号。修法（Q3c，单点）：drain 读端持有至 `execute()` 末统一回收；gift 失败补诊断行。

## 门槛

- host tests / NDK 零警告 / lint-tidy 0 findings（Q3b worker 内门禁）
- `cmp_disasm`：`LAYOUT-SHIFT`-only（worker 内门禁）
- 冷启动 + `tools/gate_preflight.py`：6/6
- 设备侧二进制 sha 与本地一致（`d98eec7618df1544`）

## 下一步

Q3c（drain 读端持有 + gift 失败行）→ 同条件重跑门禁。在此之前不得标 supported。
