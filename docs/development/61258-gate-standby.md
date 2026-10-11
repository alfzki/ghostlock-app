# 61258 冷机门禁待命包（A1+Q′W1 合批，adb 推迟中——未执行）

**状态：待命记录。adb/device 动作按用户要求推迟；本文件只记录“解禁后第一跑”的输入与判据，不构成门禁证据。父计划：`61258-finale-plan.md` §1/§6；设计输入：`61258-a3-carrier-review.md`（Q′W1 接线）、`61258-l1-landing-design.md`（下一步）。**

## 输入（解禁时重验 sha）

| 件 | 路径 | sha256（本轮实测） |
|---|---|---|
| native（含 A1-0x100 + Q′-W1…W4） | `build/native/ghostlock` | `5d8b0e25…`（= `ghostlock.qw34-host` 存档；native 不含 profile 字节，不受 slide_loggers 修正影响） |
| profile GLK1 v2 | `build/kernel-profiles/6.12.58-…-4k.bin` | `e9fdd07a…`（slide_loggers_0_1 修正后；golden 已同步，旧 `1b0c9200…` 作废） |
| HOCON 源 | `app/src/main/assets/kernel_profiles/6.12.58-…-4k.conf` | `c8299bf8…`（slide_loggers_0_1 = 39002368，extractor 地面真值） |

## 前置（`tools/gate_preflight.py` 6/6，缺一即停）

冷启动（uptime < 120s）+ 设备唯一 + KernelSU 未加载 + `uname -r` 精确 `6.12.58-android16-6-gff10eaa8f8a4-ab15575650-4k` + `RLIMIT_NOFILE` ≥ 24736 + 单 route fd_graph + 固定 CPU 对。

## 期望读数（Q′-W1 接线后首次具备回答资格）

- `KNOWN_PAGE … selected_delta=0x100` + `NO_DELTA`（probe 未切档，P-alt 结论延续）。
- `PIPE_OBSERVED`：预期仍全 `ESPIPE`（OQ1 地面真值）；若任一 `bytes>0` → `chain` 翻动 → 直接进 Phase B（divergent 即选中）。
- `RACE … chain_hit=0`：诚实零值（接线后零值 = helper 的诚实回答，不再是丢弃保证）。
- `enforce state=0` + Enforcing + 无 panic：FAIL 但安全（预期内）。

## 附录：profile 六域审计结论（host 只读，门禁执行前已闭环）

| 域 |  verdict | 依据 |
|---|---|---|
| offset 8 项 | 全合 | extractor 报告逐字段对拍；仅 `slide_loggers_0_1` 漂移 8B，已按地面真值修正为 39002368（golden `e9fdd07a…`） |
| task_struct 15 项 | 全合 | 报告对拍，含 `cred=2304`/`seccomp=2504` |
| fd_graph 几何 16 项 | 全合 | `static_layout` 双源印证，BAD=0 |
| cred 节 | 自洽 | caps 48..88 < 136，security 128+8=136 精确收尾，与 `target.h` 一致 |
| 剩余节 | 全合 | fallback none / collisions=8 / phys 对 / vr_guard 默认关闭皆有据 |
| 双侧一致 | 逐字同 | RouteKind + 16 键名 + 三元组，测试锁定 |
| GLK1 字节 | 落盘验讫 | 2226B 内修正值在位、旧值无残留；W1 别名 `0xffffff80027c6960` 逐位一致 |

## 归档要求（执行轮补）

`Download/ghostlock-debug-log/<时间>/`（`*.log.txt` + `profile.conf` + `profile.bin`）→ `docs/analysis/device-gates/PROFILE-61258-25-*`（PASS/FAIL 同等模板，含 commit/两 sha/计数表）。
