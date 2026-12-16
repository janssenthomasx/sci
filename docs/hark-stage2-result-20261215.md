# sci 第二阶段候选 + 漏洞修复 结果记录 — 2026-12-15

- 作者：Hark（代 janssenthomasx），第一轮写于 2026-12-15 23:40 CST 前后（数值读于 2026-12-15 22:00 – 2026-12-16 00:00 CST）；第二轮（§0）写于 2026-12-16 00:00 – 02:4x CST。
- 诊断（为什么慢、分组、编制、并入门禁）：同目录 `docs/hark-stage2-diagnosis-20261215.md`。
- 原始证据：`/workspace/work/stage2-evidence/`（下文 `E/`）。宿主 Linux aarch64，2 核，Zig 0.17.0，LLVM 14。
- 上游 `layola13/*` 只读；本记录所有提交只推到 `janssenthomasx/*` 的新分支，未动 main/master，未 force push。

## R4. 第三轮收尾 / 第四轮起点（2026-12-16 11:xx CST）

### R4.1 本节新增读数
- sci `12aa3d0c`（P0-C `p0c_shallow_take`）门禁全绿：单元 578/19/579/579 失败集 ∅；ReleaseFast 763 s；默认语料 1935/57、逐文件差异 0、新拒 ∅；strict 0/1935。**`p0c_shallow_take` 已关。**
- sa_plugin_sla `26f74e33`（P0-E `mem::forget` 解构 mpsc 别名）已关，门禁见 R3.3。
- strict 重测（`E/bin/p0ctake/sa --strict-text`，1992 文件，544 s）：

| 首拒因 | 文件数 |
|---|---|
| `MissingStrictTextPermit (declaration)` | 1500 |
| `MissingStrictTextPermit (explicit_terminator)` | 434 |
| `MissingStrictTextPermit (empty)` | 1 |
| 默认即拒的错误类（UndefinedMacro 42、UnknownRegister 5、ForbiddenSyntax 3、MemoryLeak 2、其余各 1） | 57 |
| **准入（默认接受的 1935 中）** | **0** |

### R4.2 各 strict 项的确切阻塞
- **项 2 可失败借用**（`E/entry/fbok.sa`）：`fallibleDomain`（`src/verifier/text_effects.zig:3920`）只认「单个标量参数 + (heap,drop) 对 + 一个 call/`?` 相邻对且实参是标量参数」；fbok 形状 `alloc → store → call @peek(&parcel) → !parcel → ?quoted → return` 中有 `store`、借用实参 `&parcel`、`!` 夹在 call 与 `?` 之间，三处都不在域内 → `fallible_contract` 拒。另需：被调者收据 `Receivers.readProof` 仅认非可失败返回（`pointerFormal` 排除 `return_fallible`），可失败只读叶无收据；commit 期 `gate.question` / `mergeQuestion` 要求 `adjacent` 窗口与 `ScalarPair` 逐字段相等，没有借用变体。
- **declaration 门**（`src/verifier/text_schedule.zig:1969`）：每个声明都必须有 ExitPlan；sa_std 引入的 extern / 无体声明与 `@test` 声明没有计划 → 1500 个文件首拒于此。需要一个「无体/extern」计划变体，被 ledger、收据计数、commit 全部消费者识别，且调用它的点只能按签名保守处理。
- **explicit_terminator**：块以隐式落空结束 → 434 个文件。需要逐类证明安全的隐式落空。

### R4.3 sa_plugin_sla `test_unit_async_thread_pool` 挂起 — 已查明的部分
- 用 `sa test` 运行且未装策略时，时间门（`Instant::now`）静默返回 0 → 以 1 ms 轮询等待「经过时间 ≥ N」永不成立 → 无限循环（`E/tpool/blockon-nopolicy.txt` 空输出即挂起）。
- `SA_POLICY_ALLOW_ALL=1` 下仓内 3 个用例 3/3 通过（`E/tpool/allowall.txt`），block_on 最小例通过（`E/tpool/blockon-allow.txt`）。
- 计数驱动的轮询（不依赖时钟，`E/tpool/test_zz_tp_count.sla`）无论有无策略都 `PANIC 9900`（rc=44）：future 从未变为 Ready，原因未查明。

### R4.4 既有 MemoryLeak（sa_plugin_sla，前后均失败，非本轮引入）
- `test_unit_text_mpsc_channel_destructure_drop`：`roundtrip()` 中 match 臂内 `return` 时 Result 外壳寄存器未退役（`tmp_80`）。
- `test_unit_def_xlvi_chan_select_text`、`test_unit_go_select_tail`：chan select 路径同为 `MemoryLeak`。

## R3. 第三轮（2026-12-16 09:00 – 11:xx CST）— 逐项结果、门禁与开放清单

本节为第三轮新增，置于最前；§0（第二轮）与 §1 起（第一轮）原样保留。时间均为 CST（UTC+8；`git log` 显示的是 UTC）。所有「后」读数来自本轮重建的二进制：sci 为 `E/bin/<label>/sa`（ReleaseFast），sa_plugin_sla 为 `zig-out/bin/sla`（Debug，`SCI_ROOT=sci-stage2`）。

### R3.1 逐项前 / 后

| 项 | 仓 / 提交 | 状态 | 前 | 后 | 回归测试 |
|---|---|---|---|---|---|
| C 后端 `?` 错误路径（第二轮旁见 1） | sci `6e43dddc` | **已关** | `build-c` 把 `x = ?q` 降为直接拷贝、无失败后继，extern 一律 trap；build-c 与 llvmc 在错误路径上语义不同 | 可失败直接调用记录状态影子（`sa_fstatus_cell`/`s<N>`），`?` 按状态分支（同 llvmc `try_early`）；`?` 不再被当死存储删除；可失败 extern 以 llvmc 线 ABI 弱链接宿主符号 | `tests/c_backend_fallible_err_path.sh`：前（`e3fcde49` 二进制）FAIL ok/err；后 PASS ok/err，build-c == llvmc |
| `constuse.sa` 后端不一致（第二轮旁见 2） | sci `c802cabe` | **已关** | `load HELLO+K`：check ok、run rc=0，llvmc `emit body failed … op 4` | `BuildState.operand()` 把常量名解析为其地址（与 `assignOperand`、C 路、解释器一致） | `tests/llvmc_const_operand.sh`：前 FAIL unused/used；后 PASS，原生 rc == run rc（0 与 101） |
| P0-C 浅克隆 SA 层：memcpy 后经副本 `transfer` | sci `38308619` | **本面已关** | `E/repro/p0c_shallow_clone.sa` 默认 `check ok` | `UseAfterMove`（新 `checkTransfer`，`src/verifier/slot_double_move.zig`）；ctl_ok / ctl_refill_between / ctl_two_fields 仍收 | slot_double_move 表新增 2 拒 + 3 对照：前 2 拒例被收（jobs=1/2 共 4 错），后全过 |
| P0-C 浅克隆 SLA clone 层 | sa_plugin_sla `9e8489c5` | **本面已关（仅回归守护）** | 5 种形状（字段/借用尾、分支 sink、`Vec<String>` 结构、`Vec<Vec>`）在 `f679695e` 已全过；仓内 cxlvii harness 4/4 ×10 字节一致 | 无代码改动，加测试锁定 | `tests/test_unit_p0c_clone_fresh_storage_shapes.sla` |
| P0-E 运行时 `PANIC 60911`（第二轮阻塞项） | sci `1f200008` | **已关** | aarch64 上 `sa_task` 返回 `ERR_UNSUPPORTED`，SLA 中任何 `Chan::new` 运行即 `PANIC: code=60911`，rc=111（`E/item5/probes-before.txt`）；sa_task 任务测试 1 过 45 跳过 | 新增 `src/runtime/sa_task_ctx_aarch64.s`（AAPCS64 switch/arm/resume），`t01.zig` 帧布局、`build/llvm.zig` 汇编、发现脚本接受 aarch64；e1/e2 探针 5 次 rc=0 | sa_task 任务测试 46/46（前 1 过 45 跳）；`tools/check-task-test-discovery.sh` 通过（`E/item5/`） |
| P0-E `mem::forget` 解构 mpsc 别名泄漏 | sa_plugin_sla `26f74e33` | **已关** | `E/p0e/m2c.sla`：TEXT 路 `MemoryLeak 1012`，寄存器 `tmp_0`（通道对象寄存器）；`mem::forget(rx)` 只遗忘别名寄存器 | `mem::forget(rx)` 同时遗忘通道对象寄存器（遗忘语义，不 `MPSC_FREE`），语句与表达式两种形式 | `tests/test_unit_p0e_mpsc_forget_alias.sla`（3 例，已接入 `tools/run_diag_checks.sh`）：前 rc=1 `MemoryLeak 1012`；后 3/3 |
| P0-C `p0c_shallow_take`（两次 `take` 后各自 `!`） | sci `12aa3d0c` | **已关** | 默认 `check ok` | `UseAfterMove`（从容器浅副本取出所有权槽）；`p0c_shallow_clone` 仍拒，ctl_ok / ctl_refill_between / ctl_two_fields 仍收（`E/logs/p0ctake-repro.txt`） | slot_double_move 表 2 拒 + 3 对照：前 4 错（2 例 × jobs 1/2），后全过（Debug 单元） |

### R3.2 sci 门禁读数

| 提交 | 单元 verifier / ownership_ledger / text_schedule / text_forward | 默认语料（1992） | 逐文件差异 / 新拒名集 |
|---|---|---|---|
| `6e43dddc` | 578 / 19 / 579 / 579，失败集 ∅ | 1935 / 57 | 0 / ∅ |
| `c802cabe` | 578 / 19 / 579 / 579，失败集 ∅ | 1935 / 57 | 0 / ∅ |
| `38308619` | 578 / 19 / 579 / 579，失败集 ∅ | 1935 / 57 | 0 / ∅ |
| `1f200008` | 578 / 19 / 579 / 579，失败集 ∅（`E/logs/unit-item5-*`）；ReleaseFast 构建 rc=0，823 s | 1935 / 57（`E/slacorpus/check-item5.tsv`，640 s） | 0 / ∅（vs item4，`E/cmp.sh item4 item5`） |
| `12aa3d0c` | 578 / 19 / 579 / 579，失败集 ∅（`E/logs/unit-p0ctake-*`，跑于提交前工作树＝该提交内容）；ReleaseFast 构建 rc=0，763 s（`E/logs/build-p0ctake.log`） | 1935 / 57（`E/slacorpus/check-p0ctake.tsv`）；strict 0 / 1935（`check-p0ctakestrict.tsv`，544 s） | 0 / ∅（vs item5，`E/logs/cmp-p0ctake.txt`） |

### R3.3 sa_plugin_sla 门禁读数（`26f74e33`）

| 检查 | 前 `9e8489c5` | 后 `26f74e33` |
|---|---|---|
| `tools/run_diag_checks.sh`（`SA=E/sawrap`） | 58 过 / 4 败（p0e 新块 + 3 个既有 workspace 文案检查：MissingDefaultMember、InvalidFormat、InvalidPath） | 59 过 / 3 败（同 3 个既有 workspace 检查） |
| 50 个既有含 mpsc/forget/channel/Chan 的测试 `sla test`（`E/logs/treg-item1-{before,after}.tsv`） | — | rc 与失败名集逐文件相同，0 差异 |

前后均失败的既有项（非本轮引入，列入开放）：`test_unit_text_mpsc_channel_destructure_drop` 在 `roundtrip()` 中 match 臂内 `return` 时 Result 外壳寄存器未退役（`MemoryLeak`，`tmp_80`）；`test_unit_def_xlvi_chan_select_text`、`test_unit_go_select_tail` 同为 `MemoryLeak`；`test_extern_ssh_server`、`test_extern_final_task` 网络相关失败；`test_unit_vec_index_assign` 1 例；`test_unit_go_async_interop` `now` 未定义。

### R3.4 验收门禁清单（第三轮）

| 门禁 | `6e43dddc` | `c802cabe` | `38308619` | `1f200008` | `12aa3d0c` | spsla `9e8489c5` | spsla `26f74e33` |
|---|---|---|---|---|---|---|---|
| 独立提交 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| 仓内测试 fail-before / pass-after | ✅ | ✅ | ✅ | ✅（1/45 跳 → 46/46） | ✅ | 守护（前后均过） | ✅ |
| 4 套单元失败集 ∅ | ✅ | ✅ | ✅ | ✅ | ✅ | 不适用 | 不适用；diag 无新败 |
| 默认语料 1935/57、新拒 ∅ | ✅ | ✅ | ✅ | ✅ | ✅ | 不适用 | 不适用；50 文件 0 差异 |
| strict：未证者仍拒 | ✅（未改 strict） | ✅ | ✅ | ✅ | ✅（实测 0/1935，分布与 `324ee4b8` 逐类相同） | — | — |
| 推送 + `ls-remote` | ✅ | ✅ | ✅ | ✅ `1f200008` | ✅ `12aa3d0c` | ✅ | ✅ `26f74e33` |

### R3.5 如实开放清单（第三轮中途）

1. `p0c_shallow_take`：**已关**（`12aa3d0c`，门禁见 R3.2 / R3.4）。
2. 项 2（可失败借用 strict 签发，`E/entry/fbok.sa`）：仍 `fallible_contract` 拒，未提交代码。
3. strict 准入率：`12aa3d0c` 重测 **0 / 1935**（declaration 1500 / explicit_terminator 434 / empty 1；其余 57 为默认即拒的错误类），与 `324ee4b8` 逐类相同（`E/slacorpus/strict-dist-p0ctake.txt`）。
4. sa_plugin_sla `test_unit_async_thread_pool` 挂起：根因未查。
5. sa_plugin_sla match 臂内 `return` 的 Result 外壳泄漏（R3.3 末段）：既有，未查。
6. 其余同 §0 / §4：SLA 前端提取链/闭包/`unwrap_or`、P1-C/D、P2-*、minims 不在沙箱、上游 main 在 Zig 0.17 不能构建。

推送核头（`git ls-remote`）：`janssenthomasx/sci` `stage2-hark-candidate-20261215` = `12aa3d0c`（本文档提交前）；`janssenthomasx/sa_plugin_sla` `stage2-hark-fix-20261215` = `26f74e334110c838e8217a3888a6070285253d1a`。

## 0. 第二轮（2026-12-16 00:00 – 02:4x CST）— 逐项结果与验收门禁

本节是第二轮新增；§1 起保留第一轮记录，表格已补第二轮列。所有「后」读数都是本轮重新构建的二进制（`E/bin/<label>/sa`，ReleaseFast，`dirty=0`）。

### 0.1 逐项状态

| 项 | 仓 / 提交 | 状态 | 前 | 后 | 证据 |
|---|---|---|---|---|---|
| 1 strict 首次原生发射凭证（两族） | sci `f5e3f23e` | **已关（已验证、已推送）** | `emitLlvmcInternal` / `emitLlvmcToArtifacts` 取 `verified: anytype`，发射端不验本轮许可；新测试 3 个在旧码上失败（`E/logs/item1-before-gate.log` 2 失败：缺许可未拒、默认令牌未绑定；`E/logs/item1-before-signature.log` 1 失败：签名仍为 anytype） | 发射入口改取 `EmitCredential` + 具体 `VerifyOk`，strict 需本模块许可在 `take()` 时铸的封印（活切片身份 + 值摘要），默认令牌在 strict 下被拒；单元 576/19/577/577 全过 | `E/logs/unit-item1-*`，`E/logs/cmp-fix2-item1.txt` |
| 2 可失败借用（fallible borrow）签发 | sci | **开放（未提交任何代码）** | strict 拒 `fallible_contract` | 未变 | 见 §0.4 |
| 3 strict 常量前置门 | sci `51397067` | **已关（已验证、已推送）** | 有 `@const` 表的模块一律 `constants` 拒（语料 1863/1935 卡在此门）；新测试在旧码上失败（`E/logs/item3-before.log`） | 惰性常量且无任何指令点名时放行；点名即 `constant_use` 位点缺口；`Permit.require/finish` 复检；交接哈希按值绑定常量表；默认校验不变；单元 577/19/578/578 全过 | `E/logs/item3-after.log`，`E/logs/unit-item3-*`，`E/logs/cmp-item1-item3.txt`，`E/slacorpus/strict-dist-item3.txt` |
| 4 错误路径清理（`?` 早返回泄漏） | sci `324ee4b8` | **已关（已验证、已推送）** | 默认模式 `check ok`；原生目标文件 + 失败 extern + malloc/free 计数：1000 次调用 malloc 1000 / free 0（`E/logs/item4-fb1-runtime-before.log`）；反汇编可见错误后继直接 `ret` | 默认与 strict 均 `EarlyReturnLeak`（check / build-obj / build-exe / cgu2 / run / test / build-c 全部拒，`E/logs/entry2-item4.txt`）；合法形（先 `!` 后 `?`）仍收，运行 1000/1000 释放、0 泄漏（`E/logs/item4-fb5-runtime-after.log`）；单元 578/19/579/579 全过 | `E/item4/`，`E/logs/item4-unit-before.log`（577 过 1 败），`E/logs/unit-item4-*` |
| G2 SLA 前端 move 记账（宏按值形参、Option/Result `unwrap`、模块 const 按值） | sa_plugin_sla `f679695e` | **本面已关（已验证、已推送）** | G2 诊断块 6 FAIL / 2 PASS（`E/logs/g2-diag-before.log`）；探针 `r_option_unwrap_twice` 运行输出空、`r_result_unwrap_twice` 运行 `free(): invalid pointer`、`r_macro_twice` 构建期 SA `UseAfterMove`、`r_const_string` 构建期 `StackEscape`（`E/logs/g2-before.tsv`） | 9/9 PASS（含新增「单次取用对照」check 与 test 两条，7/7 运行通过）（`E/logs/g2-diag-after.log`）；上述 4 个探针改为 check 期 `UseAfterMove`；7 个合法对照 check/build/run 全过且输出与前相同（`E/logs/g2-after.tsv`） | 既有 203 个含 unwrap/macro/const/Option/Result 的测试文件 `sla check` rc + 首错逐行比对 0 差异（`E/logs/g2-regress-{before,after}.tsv`）；运行旁测见 §0.3 |

推送核头（`git ls-remote`，读于 2026-12-16 CST，最终值见文末与最终报告）：
- `janssenthomasx/sci` `stage2-hark-candidate-20261215`：`51397067`（01:0x）→ `324ee4b8`（02:1x CST 推送，`ls-remote` = `324ee4b86e95ab21283d0feade239d6c45e48016`）→ 本文档提交。
- `janssenthomasx/sa_plugin_sla` `stage2-hark-fix-20261215`：`f679695e`（01:1x）。

### 0.2 sci 门禁读数（每项一行）

| 版本 | ReleaseFast 构建 | 单元 verifier / ownership_ledger / text_schedule / text_forward | 默认语料（1992） | 新拒名集 | strict 语料 |
|---|---|---|---|---|---|
| `f48ab381`（第一轮） | rc=0，982 s | 567 / 19 / 562 / 562 | 1935 / 57 | ∅（vs main） | 0 / 1992 |
| `f5e3f23e`（项 1） | rc=0，397 s | 576 / 19 / 577 / 577，失败集 ∅ | 1935 / 57 | ∅，逐文件差异 0 | 0 / 1992，逐文件差异 0 |
| `51397067`（项 3） | rc=0，1021 s | 577 / 19 / 578 / 578，失败集 ∅ | 1935 / 57 | ∅，逐文件差异 0（vs 项 1、vs main） | 0 / 1992；1863 个文件的首拒因变化（见 §0.5） |
| `324ee4b8`（项 4） | rc=0，893 s | 578 / 19 / 579 / 579，失败集 ∅ | 1935 / 57（vs main、vs 项 3 逐文件差异 0） | ∅ | 0 / 1992，逐文件差异 0（vs 项 3） |

项 4 语料读数说明：沙箱重启后第一次重跑 `E/pcorpus.sh item4` 约 9 s 即退出，全部行 rc=127——重启重置 `/usr`，`libLLVM-14.so.1` 符号链接丢失，`sa` 无法加载，而 `pcorpus.sh` 没有 source `sa-env.sh`（`E/logs/item4-corpus-rerun-note.txt`；坏结果留作 `E/slacorpus/check-item4{,strict}-badrun127.tsv`）。修正后用 `E/pchunk.sh` / `E/pdrive.sh`（先 source `sa-env.sh`，前台分块）重跑；合并后 1992 行、无 rc=124/127，对照见 `E/logs/cmp-item4.txt`、`E/logs/cmp-item4strict.txt`。二进制 `E/bin/item4/sa` 与 `sci-stage2/zig-out/bin/sa` 逐字节相同，构建于提交之后、工作树干净。

### 0.3 sa_plugin_sla G2 门禁读数

| 检查 | 前 `81bfd37b` | 后 `f679695e` |
|---|---|---|
| `tools/run_diag_checks.sh` G2 块（`E/g2_diag.sh`） | 6 FAIL / 2 PASS | 9 / 9 PASS |
| 7 个 `tests/test_error_g2_*.sla`（期望 `UseAfterMove`） | 6 个 check 通过（漏报） | 7 个全拒 |
| `tests/test_unit_g2_single_take.sla`（7 个合法单次取用，`sla test`） | 7/7 | 7/7 |
| 既有 203 文件 `sla check` | — | rc 与首错逐行相同，0 差异 |
| 既有含 `.unwrap()` 的 12 个单元测试 `sla test`（`E/logs/g2-rt-{before,after}.txt`） | 11/12 rc=0（48 个用例全过）；`test_unit_async_thread_pool` rc=124（300 s 超时，测试进程 0% CPU 挂起） | 同左，逐文件 rc 与 `test result` 行完全相同（11/12，48 例；`async_thread_pool` 同样 300 s 超时）——前后无差异，挂起为既有问题，非 G2 引入 |
| Debug 构建 | — | rc=0，79 s |

修正过程中发现并改掉的两处误伤（未进入提交前就已修正，记录在案）：
1. 第一版把 match 模式绑定（`Some(s) => sink(s)`，`is_const=true` 但拥有值）当成模块常量拒掉，`c_match_once` 对照被误拒 → 新增 `Symbol.is_module_const`，只对顶层 `const` 生效。
2. 第一版 `unwrap` 消费接收者后作用域出口不再释放 Option/Result 外壳，`c_option_unwrap_once` 构建期 SA `MemoryLeak` → 设 `match_shell_cleanup`，与 match 取出载荷后的外壳清理同一契约。
`unwrap_or` 等组合子：未改（`unwrap_or` 同时移动默认值，不属于「显然安全」）。

### 0.4 项 2（可失败借用）为何仍开、确切缺什么

- 现状：`src/verifier/text_effects.zig` `choose()` 对 `return_fallible` 一律走 `fallibleDomain`；`fallibleDomain`（:3920）只认「标量形参 + (heap,drop) 对 + 一个『标量实参 call → ?』相邻对」，调用方持有本地堆所有者、以 `&local` 借给可失败被调者的形状不在其中；`directPair`（:2520）显式排除 `return_fallible`。被调者侧（`fallible(&p: ptr)`）只有 `PendingReadExits` / `Input.capture`（`text_schedule.zig:934`、`:1019`）在「调用方自身也是借用形参」时成立。
- 要签发需同时新增：(a) 一个 receive plan：调用方 `alloc → store → call @f(&local) → !local → ?q → return q`；(b) 在 `?` 处对成功/失败两后继分别证明 local 已恰好释放一次（借用在调用返回时结束、无转移）；(c) 被调者 `CallProof` 收据：被调者对 `&p` 只读且不保留；(d) commit 期证据（`gate.question` / `committedEndpoint`）与上述计划逐指令对齐。四件都要在 strict 证明框架内写，且每轮验证需 ReleaseFast 构建 ~15–17 min + 双语料 ~25 min。
- 本轮选择：不提交任何未验证代码。项 4 的修复同时改变了该项的规范复现：`E/repro/p0a_fallible_borrow.sa`（`?` 之后才 `!parcel`）本身就是泄漏程序，现在默认模式即拒；项 2 的目标形状应改为「先 `!` 后 `?`」（`E/entry/fbok.sa`：默认收、运行无泄漏，strict 仍 `fallible_contract` 拒）。

### 0.5 strict 准入（前 / 后）

| 二进制 | 默认接受的 1935 个在 strict 下准入 | 首拒因分布（`MissingStrictTextPermit (<reason>)`） |
|---|---|---|
| `f48ab381` / `f5e3f23e` | 0 | constants 1863 / declaration 42 / explicit_terminator 29 / empty 1 |
| `51397067` | 0 | declaration 1500 / explicit_terminator 434 / empty 1 |
| `324ee4b8` | 0 | declaration 1500 / explicit_terminator 434 / empty 1（与项 3 逐文件相同；其余 57 为默认即拒的文件） |

解读：项 3 只移走了一道前置门，语料文件随即落到下一道门（多为 sa_std 引入的声明或 `@test` 声明、以及块未以显式终结符结束）；语料中几乎每个文件都点名了字符串常量，即使越过 declaration 也会落在 `constant_use`。**strict 准入率仍为 0/1935**，不能说项 3 提高了准入率；它只让「只有惰性常量」的模块（`E/entry/constperm.sa`）可以 strict 构建。

### 0.6 入口 × 要求（`E/entry2_probe.sh`，`E/logs/entry2-item4.txt`；二进制 `324ee4b8`）

「已证」= 本轮有 fail-before/pass-after 测试或运行证据；「部分」= 有证据但覆盖面有已知缺口；「未做」= 本轮没有改，或入口在 strict 下直接 `UnsupportedStrictTextMode`。

| 入口（`--strict-text`） | strict 可用 | 准入许可（`requireFor`） | 首次发射凭证（项 1） | 惰性常量（项 3） | 可失败借用（项 2） | `?` 错误路径清理（项 4，默认模式也生效） |
|---|---|---|---|---|---|---|
| `check` | 是 | 已证 | 不适用（不发射） | 已证（constperm 收、constuse 拒 `constant_use`） | 未做（fbok 拒 `fallible_contract`） | 已证（fb1 `EarlyReturnLeak`） |
| `build-obj`（本机） | 是 | 已证 | 已证 | 已证 | 未做 | 已证 |
| `build-exe`（CGU 1） | 是 | 已证 | 已证 | 已证 | 未做 | 已证 |
| `build-exe`（`SA_CGU_SEQ_SHARDS=2`） | 是 | 已证 | 已证 | 已证 | 未做 | 已证 |
| `build-lib --kind static` | 是 | 已证（lin 收） | 部分（同一发射入口；未单独写 build-lib 的凭证测试） | 未单独探 | 未做（`.sai` 不支持 `u64!` 返回） | 不适用（契约拒 `u64!`） |
| `build-lib --kind shared` | 否：`UnsupportedStrictTextMode` | — | — | — | — | 默认模式：契约拒 `u64!` |
| `build-obj --target x86_64-linux-gnu` | 否：`UnsupportedStrictTextMode` | — | — | — | — | 已证（默认模式拒） |
| `run` / `test` / `build-c`（及 `build-js/wasm/asm`、`daemon`，第一轮读数） | 否：`UnsupportedStrictTextMode` | — | — | — | — | 已证（默认模式 `run`/`test`/`build-c` 拒 fb1） |

旁见（默认模式，非本轮项目，列为新开放项）：
- C 后端不降级 `?`：`sa build-c fb1.sa` 生成的 C 中 `?quoted` 变为直接取值（`E/item4/` 中探针；第一轮二进制 `bin/item1`），错误从不传播——这是独立于项 4 的语义缺陷。现在 fb1 在 check 期即被拒，但「先 `!` 后 `?`」的合法形 `build-c` 仍 rc=0，其 C 产物同样丢掉错误路径。
- `constuse.sa`（`load HELLO+0 as u8` 后不用）默认 `check ok` 但 llvmc `emit body failed … op 4`，`run` 却 rc=0：后端之间不一致，违反「check 过即能构建」。

### 0.7 验收门禁清单

| 门禁 | 项 1 | 项 3 | 项 4 | G2 | 项 2 |
|---|---|---|---|---|---|
| 独立提交 | ✅ `f5e3f23e` | ✅ `51397067` | ✅ `324ee4b8` | ✅ `f679695e` | — |
| 仓内回归测试 fail-before / pass-after | ✅ | ✅ | ✅（577 过 1 败 → 578 全过） | ✅（6 FAIL → 9/9） | — |
| 4 套 sci 单元失败集为空 | ✅ | ✅ | ✅ | 不适用（sla 仓）；203 文件 check 0 差异 | — |
| 默认语料 1935/57、新拒 ∅ | ✅ | ✅ | ✅ | 不适用 | — |
| strict：未证者拒，默认不变 | ✅ | ✅ | ✅（strict 同拒） | 不适用 | 仍拒（安全侧） |
| 推送 + `ls-remote` 核头 | ✅ | ✅ | ✅ | ✅ | — |
| 状态 | 已关 | 已关 | 已关 | 本面已关 | **开放** |

---

## 1. 分支与提交

### 1.1 sci — `janssenthomasx/sci` 分支 `stage2-hark-candidate-20261215`

| 提交 | 时间（CST） | 内容 |
|---|---|---|
| `86be567b` | 2026-12-15 21:30:32 | merge：dot `d6d895b2`（`dot-sci-read-trajectory`，179 提交）并入 main `ac1f9f29`（merge-base `5af05ba3`，main 侧 16 提交）。重叠文件见 `E/merge.txt`。 |
| `f48ab381` | 2026-12-15 22:50:51 | verifier：同一容器槽被两次交给 owning 形参即拒（P0-A/B/C 的 SA 兜底层）。`src/verifier/slot_double_move.zig` +804，`verify_body.zig` +3（钩子），`verifier.zig` +4（测试导入）。 |
| `9f792aa6` / `cf50ff02` | 2026-12-15 23:34 / 23:48 | docs：第一轮诊断与结果文档。 |
| `f5e3f23e` | 2026-12-16 00:03 | 项 1：strict 首次原生发射需本轮凭证（`EmitCredential` + 具体 `VerifyOk`）。 |
| `51397067` | 2026-12-16 00:28 | 项 3：strict 放行无指令点名的惰性模块常量。 |
| `324ee4b8` | 2026-12-16 01:11 | 项 4：`?` 早返回时仍 Active 的所有者报 `EarlyReturnLeak`（默认与 strict 同生效）。 |
| （本文档提交） | 见 `git log` | docs：第二轮结果合并（§0）与诊断更新。 |

首推送 2026-12-15 23:08 CST：`git ls-remote` → `f48ab38190f4c82201b37705428e8f326da839ce refs/heads/stage2-hark-candidate-20261215`。文档提交后的头见本仓 `git log -1` 与最终报告。

### 1.2 sa_plugin_sla — `janssenthomasx/sa_plugin_sla` 分支 `stage2-hark-fix-20261215`（基于上游 master `0679f0f5`）

| 提交 | 内容 |
|---|---|
| `c37d1ba4` | P1-A：`v.iter().map(f).collect<Vec<T>>()` 由 CodegenError 改为正确降级（`src/codegen.zig` +21，`tests/test_unit_p1a_vec_map_collect.sla` 4 例） |
| `b059b539` | P1-B：顶层 `const NAME: String` 读取与 `&NAME` 改为经栈上 Vec 头（cap=0）读常量字节（`src/codegen.zig` +52/−1，`tests/test_unit_p1b_const_string.sla` 3 例） |
| `81bfd37b` | P1-B（本轮新发现）：`String == / !=` 由比较头指针改为 STR_EQ 比较内容（`src/codegen.zig` +38，`tests/test_unit_p1b_string_eq.sla` 4 例） |
| `f679695e` | 第二轮 G2：宏按值形参、Option/Result `unwrap`、模块 const 按值——同一拥有值至多取一次（check 期 `UseAfterMove`）；见 §0.1、§0.3 |

`git ls-remote` → `81bfd37bf09b03f12cade5168cc7b92778dd634f refs/heads/stage2-hark-fix-20261215`（2026-12-15 23:5x CST）；第二轮后 → `f679695e`（2026-12-16 01:1x CST，最终值见文末）。

注意：简报写的基点是 sci `5af05ba3` / sa_plugin_sla `cfb0882f`；本轮按交接用的是现头 main `ac1f9f29` / master `0679f0f5`。

## 2. 测试表

### 2.1 构建（`zig build -Doptimize=ReleaseFast`，清 `.zig-cache zig-out .sa_cache`）

| 版本 | rc | 秒 | 证据 |
|---|---|---|---|
| main `ac1f9f29` | **1** | 202 | `std/Io/net.zig:1286: 'Io.net.Stream.ReadResult' cannot be destructured`，引用自 `src/cli/daemon.zig:301`（`E/logs/build-main.log`） |
| main + daemon.zig 取自 `5abfa153`（仅对照，未提交） | 0 | 1117 | `E/logs/build-main2.log` |
| dot `d6d895b2` | 0 | 989 | `E/logs/build-dot.log` |
| 候选 `86be567b` | 0 | 913 | `E/logs/build-cand.log` |
| 修复 `f48ab381` | 0 | 982 | `E/logs/build-fix2.log`，`dirty=0` |

### 2.2 单元（`E/unit.sh <label> <repo> Debug`，`zig test -lc -ODebug --dep sio -Mroot=<root> -Msio=src/sa_io.zig`）

| 套件 | main `ac1f9f29` | dot `d6d895b2` | 候选 `86be567b` | 修复 `f48ab381` |
|---|---|---|---|---|
| verifier（`src/verifier.zig`） | rc=0，0 tests | rc=0，564/564 | rc=0，564/564 | rc=0，**567/567** |
| ownership_ledger | 文件不存在 | 19/19 | 19/19 | 19/19 |
| text_schedule | 文件不存在 | 560/560 | 560/560 | 562/562 |
| text_forward | 文件不存在 | 560/560 | 560/560 | 562/562 |

失败名集：四列全部为 ∅。

### 2.3 slot_double_move 钩子开/关（`E/slot_test.sh`，2026-12-15 23:1x CST，v2 = `f48ab381` 源）

测试 `slot double move: same container slot handed to two owning parameters is rejected`，21 例 × jobs{1,2}：9 例应拒、12 例应收（对照）。

| 变体 | rc | 错例数 | 失败名集 |
|---|---|---|---|
| 钩子开（`E/logs/slot-v2-hook.log`） | 0 | 0 | ∅（`All 562 tests passed.`） |
| 钩子关（把 `verify_body.zig:1010` 注释掉，`E/logs/slot-v2-nohook.log`，测后 `git checkout` 复原） | 1 | 18 | {raw load twice then two sinks, take twice then two sinks, interleaved read/sink twice, both copies in one call, shallow memcpy then both slots sunk, slot read copied to another binding before both sinks, one slot read copied twice into two sinks, across linear jmp/label twice, read through second slot copy after sink} × jobs{1,2} |

即 9 个拒例在钩子关时全部被默认校验器放行，钩子开时全部拒（`UseAfterMove`），12 个对照钩子开时全部仍收。

### 2.4 复现矩阵（`E/repro_matrix.sh v2 <sa>` → `E/repro-matrix-v2.tsv`；默认收时再 build-exe + 运行）

修复前（dot 头 / 候选，`E/repro-run-3.txt`）：`p0a_raw_to_sink_twice`、`p0a_take_to_sink_twice` 默认 `check ok`，运行 `free(): double free detected in tcache 2`，rc=134。

修复后（`f48ab381`）：

| 输入 | 默认 | strict | 运行 |
|---|---|---|---|
| p0a_raw_to_sink_twice / p0a_take_to_sink_twice / p0a_same_call_twice / p0a_interleaved_twice / p0a_across_block_twice | `UseAfterMove`（容器槽二次移出） | 同 | — |
| p0a_move_twice / p0a_double_free / p0a_uaf | `UseAfterMove`（原有） | 同 | — |
| p0a_raw_to_sink_once / p0a_take_once | ok | `MissingStrictTextPermit`（direct_call / local_producer） | rc=0 |
| ctl_ok / ctl_refill_between / ctl_two_fields | ok | `MissingStrictTextPermit` | rc=0 |
| p0a_container_double_take / p0a_take_twice / p0a_raw_free_then_owner / p0c_shallow_take（两次 raw load 后各自 `!`） | ok | `MissingStrictTextPermit` | rc=0，无 glibc 报错 —— v2 判为非双释，故不拒 |
| p0c_shallow_clone（memcpy 后 transfer 进副本，再 `!d` `!c`） | ok | `MissingStrictTextPermit` | rc=0 —— 未触发检测，但不能据此称安全，**P0-C SA 层仍开** |
| p0a_fallible_borrow | ok | `MissingStrictTextPermit (fallible_contract)` | build-exe 链接失败（无 `main`，为库形，预期） |
| p0a_free_borrow（`b = &v; !b; !v`） | ok | ok | rc=0；`!b` 为借用结束而非释放，非缺陷 |

### 2.5 语料（本地 Rust sla `5a26bb9` 语料生成的 1992 个 `.sa`；`E/slacorpus/`）

| 二进制 / 模式 | 接受 | 拒 | 相对对照 | 证据 |
|---|---|---|---|---|
| main `ac1f9f29`+daemon 补丁，默认 | 1935 | 57 | — | `E/slacorpus/check-main.tsv` |
| 候选 `86be567b`，默认 | 1935 | 57 | vs main：差异 0 | `E/slacorpus/check-base.tsv` |
| 修复 `f48ab381`，默认 | 1935 | 57 | vs `86be567b`：差异 0；vs main：差异 0；**新拒名集 ∅** | `E/slacorpus/check-fix2.tsv` |
| 修复 `f48ab381`，`--strict-text` | 0 | 1992 | 默认接受的 1935 个全部拒证：constants 1863 / declaration 42 / explicit_terminator 29 / empty 1 | `E/slacorpus/check-fix2strict.tsv`，`E/slacorpus/strict-dist-fix2.txt` |

默认拒的 57 个（三版相同）：UndefinedMacro 42、UnknownRegister 5、ForbiddenSyntax 3、MemoryLeak 2、UseAfterMove 1、StackEscape 1、PhiStateConflict 1、InteriorPtrEscape 1、CapabilityMismatch 1。

### 2.6 `tools/check_strict_text.py`

| 命令 | rc | 摘录 |
|---|---|---|
| `--sa <f48ab381> --stage2 --check-only` | 0 | `stage2: 17 matched job pairs` / `passed 38 groups; no generated target executed`（`E/logs/strict-fix2.log`） |
| `--sa <f48ab381> --baseline <main> --check-only` | 0 | `passed 4 groups`（`E/logs/strict-fix2-vs-main.log`） |
| `--sa <main> --stage2 --check-only` | 1 | `UnexpectedArgument SA-CLI-014`：main 无 `--strict-text`，预期（`E/logs/strict-main.log`） |

### 2.7 sa_plugin_sla（`sla test <file> --test-backend sa --no-cache`，`SCI_ROOT=sci-stage2`，`SA_PLUGIN_DEV=1`，`SLA_NO_FRESHNESS_CACHE=1`）

| 测试 | 修复前 | 修复后 |
|---|---|---|
| `tests/test_unit_p1a_vec_map_collect.sla` | rc=1，`Codegen Error: … error.CodegenError`（`E/logs/spsla-p1a-before-sa.log`） | rc=0，4/4（`E/logs/spsla-p1a-after-sa.log`；含 P1-B 后复跑 4/4，`E/logs/spsla-p1a-with-p1b.log`） |
| `tests/test_unit_p1b_const_string.sla` | 干净 `c37d1ba4` 构建：rc=1，`llvmc backend: emit body failed in _saasm_test_105 instruction 1 op 7`（`E/logs/spsla-p1b-before-sa.log`） | rc=0，3/3（`E/logs/spsla-p1b-after-sa.log`） |
| 探针 `println("{} {}", NAME, len(NAME))` | 输出 ` 0`（`E/logs/spsla-p1b-probe-before.log`） | 输出 `abc 3` |
| 探针 `name_len(&NAME)` | build：`emit body failed in saasm_main instruction 1 op 7` | 输出 `3` |
| 旁测 `test_unit_def2_string_param_literal` / `test_unit_def6_string_rebind` | — | 3/3、6/6 |
| `tests/test_unit_p1b_string_eq.sla` | `b059b539`：rc=1，2/4，失败名集 {equal text in two Strings is equal (panic 7701), empty Strings are equal (panic 7731)}（`E/logs/spsla-streq-before-sa.log`） | rc=0，4/4（`E/logs/spsla-streq-after-sa.log`） |
| 旁测：12 个含 String `==/!=` 的既有测试文件（`E/logs/spsla-streq-regress-list.txt` 前 12 行） | 失败名集见 `E/logs/spsla-streq-failnames-before.txt`（18 行：decl_dns_query / http_proxy_* / net_service 网络类 panic，branch_merge_balance MemoryLeak，均为既有） | 失败名集与修复前**逐行相同**（`diff` 空，`E/logs/spsla-streq-failnames-after.txt`）；另 28 个文件本轮未跑 |

SAB 后端按简报 §4.6 封存未测（P1-A 曾见 `UnsupportedSabDirectFeature`，`E/logs/spsla-p1a-after-sab.log`）。

## 3. 修复说明（前 / 后）

### 3.1 sci `f48ab381` — 容器槽二次移出（SA 兜底，不变量 5）
- 位置：`src/verifier/slot_double_move.zig`（新）；钩子 `src/verifier/verify_body.zig:1010`：
  ```zig
  // Same container slot handed to two owning parameters (P0-A/B).
  if (@import("slot_double_move.zig").check(vb, item, inst_idx)) |r| return r;
  ```
- 规则：同一容器槽（`load c+off as ptr` / `take`）读出的值，在槽未被重新填充前，第二次交给 owning 形参（`^x`）即报 `UseAfterMove: owned value read from this container slot was already moved out of the same slot`。跨线性 jmp/label 生效；重新 store/transfer 填槽后重置；只 `!` 不算移出（v2 收窄，依据：运行 rc=0、无 glibc 报错）。
- 前：`check ok` + 运行 `double free detected` rc=134。后：check 拒。默认语料新拒 0（§2.5）。

### 3.2 sa_plugin_sla `c37d1ba4` — P1-A map→collect
- 前：check 过、build `CodegenError`（违反不变量 6）。后：正确降级，find==3、max==3、空 Vec 正确。

### 3.3 sa_plugin_sla `b059b539` — P1-B const String
- 根因：`src/codegen.zig` `emitTopLevelConstDecl` 发 `@const NAME = utf8:"abc"`（原始字节），而 String 使用点 `EXPAND STRING_BUF_AS_STR tmp, NAME` 把它当 Vec 头读；`&NAME` 发 `ptr_add NAME, 0`。
- 修：`genGlobalStringBufConst` 在读取点/取址点就地造栈上 Vec 头（ptr=常量，len=字面量字节长，cap=0），被局部同名遮蔽时不介入；无类型字符串常量（Str）不改。
- 前：打印空、len 0、`&NAME` 构建失败。后：`abc 3`、`3`。

### 3.4 sa_plugin_sla `81bfd37b` — String `==/!=`
- 根因：两个 owned String 的二元 `==`/`!=` 落到通用标量路径，发 `ne a, b`（头指针比较）；Vec 早有内容比较规则（`genVecEqualityExpr`，cxliv），String 没有。
- 修：`genStringEqualityExpr` 两侧 `STRING_BUF_AS_STR` 后 `STR_EQ`，`!=` 为 `ne eq, 1`，接在两处二元表达式入口的 Vec 规则之前。
- 前：equal text → 「ne」。后：「eq」；4/4。

## 4. 家族关闭状态（如实）

按简报 §4「八步」口径，下表「已关」均只指**所列表面**；同族 fuzz、90 minims、现头双后端都未完成，所以没有一个家族满足完整八步关闭。

| 家族 | 状态 | 说明 |
|---|---|---|
| P0-A/B SA 兜底（容器槽 → owning 形参两次） | 本面已关 | §2.3、§2.4；sci `f48ab381` |
| P0-A/B SLA 前端 move 记账：宏按值形参、Option/Result `unwrap`、模块 const 按值（G2） | 本面已关 | 第二轮 `f679695e`，§0.3 |
| P0-A/B/D SLA 前端 move 记账：其余（提取链、闭包、`unwrap_or` 等组合子） | 开放 | 未改；minims 不在沙箱 |
| P0-C 浅克隆（SA 层：memcpy+transfer+双 `!`） | 本面已关（第三轮） | sci `38308619`；`p0c_shallow_take` 见 §R3 |
| P0-C 浅克隆（SLA clone 深拷贝） | 开放 | 未改 |
| P0-E defer/channel/mpsc | 本面已关（第三轮） | 运行时 `PANIC 60911` 由 sci `1f200008`（aarch64 sa_task 上下文）关闭；`mem::forget` 解构别名泄漏由 sa_plugin_sla `26f74e33` 关闭；见 §R3 |
| P1-A Vec map→collect | 本面已关 | `c37d1ba4`；skip/take+adapter、bytes/keys/values、VecDeque 未做 |
| P1-B const String | 本面已关 | `b059b539`；其余 P1-B 项（数组载荷步长、宏赋值丢失、format 临时缓冲早释）未做 |
| P1-B 新发现：String `==/!=` 比较头指针 | 本面已关 | `81bfd37b`；复现 `E/slaprobe/string_ne_two_locals.sla`；`&String` 与 `String` 混比、`str` 与 `String` 混比未覆盖 |
| P1-C / P1-D / P2-A / P2-B / P2-C / P2-D | 开放 | 本轮未动 |
| strict-text：两族首次发射凭证（项 1） | 已关 | 第二轮 `f5e3f23e`；`build-lib --kind static` 未单独写凭证测试（部分） |
| strict-text：惰性常量前置门（项 3） | 已关 | 第二轮 `51397067`；点名常量仍落 `constant_use` |
| `?` 早返回泄漏（项 4，默认模式） | 已关 | 第二轮 `324ee4b8` |
| strict-text：可失败借用（项 2） | **开放** | 未提交代码；§0.4 |
| 新发现：C 后端丢 `?` 错误路径 | 已关（第三轮） | sci `6e43dddc` |
| 新发现：`constuse.sa` 后端不一致（check ok / llvmc emit 失败 / run rc=0） | 已关（第三轮） | sci `c802cabe` |
| strict 准入率 | **0 / 1935** | 分布见 §0.5 |
| sa_plugin_sla `test_unit_async_thread_pool` 运行挂起 | **开放（既有）** | `81bfd37b` / `f679695e` 两侧均 300 s 超时；§0.3 |

## 5. 阻塞项

1. **minims（90 份）与 34 份 check-reject 对照不在沙箱**：简报路径 `/media/vdb/soundness-audit/minims/` 在本机不存在（仅有名单 `E/minims-index.json`）。因此「修复后 34 对照仍拒、诊断不退化」本轮无法验证；以 1992 文件语料零新拒代替，**不等价**。
2. ~~channel 运行时 `PANIC 60911`~~：第三轮已解除（sci `1f200008`）。
3. **主线构建**：上游 main `ac1f9f29` 在 Zig 0.17 不能构建；main 对照二进制是加了本地补丁的（未提交）。
4. 宿主为 aarch64，dot 文档的 x86-64 读数（如 `--normal-exit` 观测）不能在此复现。

## 6. strict 拒证分布（摘要）

第一轮：默认接受的 1935 个语料文件在 `--strict-text` 下准入 0 个；1863 个（96.3%）卡在 `constants` 前置门（`src/verifier/text_schedule.zig:1775`），尚未进入 23 种 Requirement。详见诊断文档 §3.3。

第二轮（项 3 / 项 4 后）：准入仍 **0 / 1935**；首拒因 declaration 1500 / explicit_terminator 434 / empty 1（§0.5，`E/slacorpus/strict-dist-item4.txt`）。
