# sci 第二阶段候选 + 漏洞修复 结果记录 — 2026-12-15

- 作者：Hark（代 janssenthomasx），第一轮写于 2026-12-15 23:40 CST 前后（数值读于 2026-12-15 22:00 – 2026-12-16 00:00 CST）；第二轮（§0）写于 2026-12-16 00:00 – 02:4x CST；第三 / 四轮见 §R3 / §R4；第五 / 六轮（§R6，含全轮逐项总表与开放清单）写于 2026-12-16 13:5x CST。
- 诊断（为什么慢、分组、编制、并入门禁）：同目录 `docs/hark-stage2-diagnosis-20261215.md`。
- 原始证据：`/workspace/work/stage2-evidence/`（下文 `E/`）。宿主 Linux aarch64，2 核，Zig 0.17.0，LLVM 14。
- 上游 `layola13/*` 只读；本记录所有提交只推到 `janssenthomasx/*` 的新分支，未动 main/master，未 force push。

## R14 / R15. 第十四 / 十五轮状态（2026-12-16 21:05 CST，配额不足，提前收尾）

`E/` = `/workspace/work/stage2-evidence/`。本节是简短状态，不是完整读数。

### 推送位置
- sci 候选分支 `stage2-hark-candidate-20261215`：仍为 `1b546e50`（本轮没有门禁全过的新提交）。
- sci WIP 分支 `stage2-hark-wip-20261216`：`82d8a035`（R14：经洗过的指针 / 普通实参释放的调用消耗其根）+ `4bfad8d5`（R15：洗过的地址只在本块内跟踪）+ 本文档提交。
- sa_plugin_sla 候选分支 `stage2-hark-fix-20261215`：`8fbac4b1..abad6235`（`a00f5073`、`abad6235`），门禁已过（见下）。
- sa_plugin_sla WIP 分支 `stage2-hark-wip-20261216`：`c1afb0b4`（R15：被覆盖的标量结构绑定先释放旧堆单元）。
- `5ab4a949`（llvmc is_malloc）仍只在本地 `park/r12-llvmc-is-malloc`，未推送。

### 已完成的门禁
- `82d8a035`：4 套单元 Debug 全过（ownership_ledger 19 / text_forward 598 / text_schedule 598 / verifier 597，`E/logs/unit-r15u-*`）；m2 / m4 在 MALLOC_CHECK_=3 下运行修好（`E/logs/r14-m-runtime.txt`）。**默认语料没过**：r14a 1914 / 78，相对 r13b 新拒 21 个（`E/logs/cmp-r14a.txt`），全部 PhiStateConflict，全部是 SLA 智能指针释放惯用法（Arc/Rc/Box：`u = add s, 0`，只在最后一个引用的路径上经第二个拷贝释放，汇合后 `^s`）。定性：误拒，汇合后的 `^s` 没有原生效果，不是双重释放。
- `4bfad8d5`（修上面的误拒，洗过的地址在每个标签处清空）：修前单测失败（`E/logs/r15-xblock-before.log`，phi_state_conflict），修后 phi provenance 19 / 19（`E/logs/r15-xblock-after.log`）；4 套单元全过（19 / 599 / 599 / 598，`E/logs/unit-r15a-*`）。
- sa_plugin_sla 批量测试：头 `abad6235` 与基线 `8fbac4b1` 失败集相同 {161, 316}（`E/logs/spsla-bt-{head-abad,base-8fbac}.tsv`），没有变大 → 已推送到候选分支。
- `c1afb0b4`：生成文本里覆盖写之前先释放（`@sla__ow_loop` 中 `sa_mem_free` 从 1 个变 2 个）；MALLOC_CHECK_=3 下 ow 1 / 1、copied 3 / 3；300 万次覆盖峰值 RSS 95212 KB → 6444 KB（`E/logs/r15-slot-evidence.txt`，`E/wip/r15/`）。

### 未完成的门禁（还在跑或没开始）
- `4bfad8d5`：ReleaseFast 构建与默认语料（`E/chain_r15a.sh` → `E/logs/build-r15a.log`、`E/logs/cmp-r15a.txt`）在配额截止时还在跑。必须 1935 / 57 且新拒 ∅，才能把 `82d8a035`+`4bfad8d5` 推进候选分支。
- `c1afb0b4`：plugin_tests 新单测还没在批量测试里跑过；sa_plugin_sla 批量测试 / 1019 全量没有跑。
- 第 3 项（在 r14 树上挑入 `5ab4a949` 做运行时对照：rtc13 回归清单、treg 137、sci 196、RSS）：没有开始。
- 第 5 项（1019 全量扫描 `E/sweep13.sh`）：没有开始。

### 开放项
1. 洗过的地址跨块释放不跟踪（`4bfad8d5` 的代价）：与 R14 之前相同，没有比 r13b 更差；完整做法是汇合时的「可能已释放」状态。
2. `5ab4a949` 落地前要先做运行时对照（第 3 项）；SLA 按值聚合 ABI（§R13.8-1）还没改。
3. Copy 结构的覆盖写仍然泄漏（`c1afb0b4` 有意保守）；带拥有字段的 deep_struct 绑定自身的单元在覆盖时是否释放还没核实。
4. strict 准入 0 / 1935；branch_contract 按约没动（等用户）。

## R13. 第十三轮（2026-12-16 18:4x – 20:xx CST）— 六个 spsla 新拒逐行定性与修复、5ab4a949 运行时回归（暂存不推）、推送

本节置于最前，覆盖 §R12 之后的一切。时间 CST；`git log` 为 UTC。`E/` = `/workspace/work/stage2-evidence/`。

### R13.0 一句话结论
- 已推送的 R9–R11 在 sa_plugin_sla 测试上造成 6 个新的 `sa check` 拒绝：**4 个是真问题**（SLA 代码生成把 sret 栈槽地址经 `result = h` 带出函数，非 sret 版本直接返回悬空指针），在 sa_plugin_sla `abad6235` 修复；**2 个是校验器误拒**，在 sci `90080321`（lxxii）与 `01b19922`（sse）修复。六个测试现在全部 `check ok`；其中 4 个运行通过，另 2 个的运行失败与 R9 之前的旧二进制完全相同（环境：live 代理线程 / SSE 桩），带桩时 sse 3 / 3 通过。
- rtc12（MALLOC_CHECK_=3）发现 **R12 的 `5ab4a949`（llvmc：调用返回 / 移动的拥有者带 is_malloc）引入运行时回归**：sa_plugin_sla treg 抽样 137 个里 12 个从全过变为 `free(): invalid pointer` / `double free` / panic。根因是 SLA 的按值聚合传参约定与 SA 语义不一致、此前被「调用返回的拥有者从不原生释放」掩盖（§R13.3）。`5ab4a949` 已从本地分支摘下（保存在本地分支 `park/r12-llvmc-is-malloc`），**未推送**；去掉它的 r13b 上这 12 个全部恢复。代价：§R11.6-1 的泄漏（调用返回的拥有者不释放）继续开放。
- 推送：sci `29358b88..01b19922`（`7a1ef949`、`90080321`、`01b19922`），sa_plugin_sla `8fbac4b1..abad6235`（`a00f5073`、`abad6235`），见 §R13.7。

### R13.1 六个新拒逐行定性（第 1 项）
复现：`sla build tests/<t>.sla --out /tmp/nr/<t>.sa`（sla `8fbac4b1`，`SCI_ROOT=E/sw/root`），拒绝原文 `E/logs/r12-newrej-*.txt`。

| 测试 | 拒绝 | 起因提交 | 逐行 | 定性 | 修复 |
|---|---|---|---|---|---|
| decl_http_proxy_dial / dial_proxy / tunnel / live（同一函数） | StackEscape `^h` | sci `a254de28`（R9：sret 结果是其栈槽的视图） | `@sla__proxy_connect_exchange`：`tmp_7655 = stack_alloc 8`；`tmp_7654 = call @sla__proxy_read_head__sret(tmp_7655, ..)`；`h = tmp_7654`；`store result+0, h as ptr`；`^h`；循环后 `tmp_7686 = load result+0 as ptr`；`return tmp_7686` | **真问题**。非 sret 版本返回指向本帧（已死）栈槽的指针；sret 版本把栈地址写进内存槽（帧内仍活，运行时侥幸正确，但同样是栈地址外流）。源：sa_std `http/client/http_proxy.sla:1623` `let h = proxy_read_head(..); .. result = h;` | sa_plugin_sla `abad6235`（代码生成） |
| decl_sse_http | InteriorPtrEscape `call @sa_http_client_sse_free(tmp_3670)` | sci R9（`a254de28` 起 sret 结果是视图；拒绝在 r9c 出现） | `tmp_3526 = stack_alloc 16`；`opened = call @sla__open_stream__sret(tmp_3526, ..)`；`tmp_3670 = load opened+8 as ptr`；`call @sa_http_client_sse_free(tmp_3670)` | **误拒**。读出的是存放在调用方自己栈槽里的句柄值，与 `load tmp_3526+8 as ptr`（一直允许）完全相同；不是从别的拥有者借来的内部地址 | sci `01b19922` |
| def_lxxii_cast_return | BorrowConflict `!target`（Locked_Read） | sci `ef04b182`（R10：原样返回的视图借用实参） | `tmp_7 = call @sla__ret_direct(target)`；`got = tmp_7`；`tmp_8 = ne got, target`；…；`!target`；`!got`，此后 `got` 不再被读 | **误拒**（按第 1 项给定的语义：拥有者释放使原样返回的视图失效，之后读视图才报错） | sci `90080321` |

### R13.2 修复
1. **sci `90080321` — 释放拥有者结束它的原样返回视图**（`src/verifier/collect_metadata.zig` `invalidatePassThroughViews`；`verify_body_ctx.zig` 新增 `pass_views` / `dead_views`；登记点 `verify_body_arms_call_return.zig`（普通 / 可失败两处）与 `verify_body_arms_assign_branch.zig`（视图移动 `b = a` 继承登记））。
   - `!x` 时若 `x` 的**每一个**锁都来自原样返回视图（及其移动），则这些视图变为 consumed：之后任何读（`load`、作实参）报 UseAfterMove（dang.sa 仍拒，从 BorrowConflict 变为 UseAfterMove），视图自身的 `!v` 恰好一次为空操作，第二次仍报错。还有其它借用（`& x`、FFI 借用）时仍报 BorrowConflict。
   - 后端：死视图的 `!v` 不改变状态（before = consumed），R10 的逐释放证据为假，不会 `free`。
   - 测试「text body: releasing the owner ends its pass-through view」（真实文本路径 `verifyInput(…, true)`）：修前 1 / 16 败（`unexpected trap borrow_conflict`），修后 16 / 16。断言 7 条：lxxii 形状接受；释放后读视图拒；双 `!v` 拒；死视图作实参拒；另有 `& h` 时仍拒；移动后的视图同样被结束（接受）且读之仍拒。
   - `sa check`：lxxii `.sa` BorrowConflict → ok；`E/wip/r9/dang.sa` 仍拒（UseAfterMove）。
2. **sci `01b19922` — 经「本帧栈槽视图」读出的指针不是内部指针**（`verify_body_arms_alloc_borrow.zig` `armLoad`）：源为非 FFI 视图、其 origin 是本帧 `stack_alloc` 时，`load .. as ptr` 与直接从槽读相同，不加 InteriorPtr。经堆拥有者的借用、经 FFI 借用读出的指针不变。测试「text body: a load through a view of the own stack slot is not interior」：修前 interior_ptr_escape，修后过；堆借用对照仍拒。`sa check` sse `.sa`：InteriorPtrEscape → ok。
3. **sa_plugin_sla `abad6235` — 被整值赋给另一绑定的 let 不走调用方栈槽 sret 路径**（`src/codegen.zig` `copied_out_bindings`，与 `8fbac4b1` 的「被重新赋值的 let」同一处判定）：`x = h` / `x = ^h` 的源 `h` 走普通堆调用路径，`result` 拿到的是堆拥有者。新测试 `tests/test_unit_sret_copied_out_binding.sla`（与 `proxy_connect_exchange` 同形）：修前 StackEscape `^h`（sa r13b + sla `8fbac4b1`，`E/logs/r13-copied-before.txt`），修后 3 / 3（MALLOC_CHECK_=3，`E/logs/r13-proxy-after.txt`）。

### R13.3 rtc12：r11 → r12a 运行时对照（第 2 项）与 `5ab4a949` 处置
- 脚本 `E/rtc12.sh`（glibc `libc_malloc_debug.so.0`，`MALLOC_CHECK_=3`，`MALLOC_PERTURB_=165`），比较 `E/cmp12.py`。
  - sci 抽样 196 个 `sa test`：r11 196 / 196 rc 0，r12a 196 / 196 rc 0，失败集与崩溃签名零差异（`E/logs/rtc12-sci-{r11,r12a}.tsv`）。
  - sa_plugin_sla treg 137 个：r11 rc0 92 / rc1 45 → r12a 80 / 57；14 个有差异（`E/logs/rtc12-treg-*.tsv`，清单 `E/rtc13-regress-list.txt`）。其中 12 个从全过变为失败：decl_ip_prefix_core（7 × `free(): invalid pointer`）、reg1_ip（7）、reg2_ip_prefix_c（4）、reg2_ipv6_value（4）、decl_ni_helpers（2）、def_r4_select_completion_loss、def_sab_map_fresh_call_key、def_set_remove_str、def_text_idx_callret_leak、lxviii_hashmap_keys、map_keys_result_vec（panic 值错）、go_select_tail（SIGSEGV）；reg2_net_sys 7 → 8 败；variadic_define 两边都 3 败、panic 列表不同。
- 归因：r12a = `5ab4a949` + `7b18b1a7`。去掉 `5ab4a949` 的 r13b 上重跑这 14 个：与 r11 逐项一致（`E/logs/rtc12-r13-{r11,r13b}.tsv`），所以回归全部来自 `5ab4a949`。
- 根因（以 reg1_ip「construction and conversion」为例，`E/wip/r13/`）：IR 对照（`llvm-dis`）该测试函数 r11 0 个 `free`、r12a 4 个。其一：`tmp_5735 = call @sla__ipv6_from_segments(..)`；`tmp_5736 = call @sla__ip_addr_from_ipv6__sret(tmp_5737, tmp_5735)`；`!tmp_5735`。被调函数 `@sla__ip_addr_from_ipv6__sret(__sla_sret_out: ptr, addr: ptr)` 自己 `tmp_3418 = add addr, 0`；`call @sa_mem_free(^tmp_3418)`。即 SLA 的按值聚合约定是「被调方释放」，而形参在 SA 签名里是非 `^` 的借用，调用方对临时值仍发 `!arg`。`5ab4a949` 之前调用返回的拥有者没有 is_malloc，调用方的 `!` 从不原生释放，于是双重释放被掩盖。
- **SA 层的健全性缺口（新发现，长期存在）**：`sa check` 接受「被调方经 `add addr, 0` 别名释放非 `^` 形参，调用方再 `!` 释放」。最小复现 `E/wip/r13/m2.sa`：r7b 与 r13b 都 `check ok`，运行都 `free(): double free detected in tcache 2`（调用方是本函数 `alloc`，is_malloc 一直为真，所以与 `5ab4a949` 无关）；`m1.sa`（调用方改 `^t`）正常。
- 处置：`5ab4a949` 摘下不推（本地 `park/r12-llvmc-is-malloc`）。要让它落地，需要先让 SLA 的按值聚合形参在 SA 里声明为 `^`（调用方 `^arg`），再在校验器里把「借用形参的 `add` 别名不可释放」收紧；两步都会大面积改变 sa_plugin_sla 生成代码与默认语料，本轮未做（§R13.8-1）。

### R13.4 门禁（第 3 项）
- 4 套单元（Debug，`01b19922`）：ownership_ledger 19 / text_forward 596 / text_schedule 596 / verifier 595，全过，失败集 ∅（`E/logs/unit-r13-*`）。
- ReleaseFast：`rc=0 secs=831`（`E/logs/build-r13b.log`；构建时两处提交的改动尚未提交，`dirty=7`，提交内容与构建树逐字相同，见 `git diff` 为空）→ `E/bin/r13b/sa`。
- 默认语料（vs r12a）：r13b 1935 / 57，逐文件差异 0，新拒 ∅（`E/logs/cmp-r13b.txt`，`E/slacorpus/check-r13b.tsv`）。
- 六个 spsla 测试（sa r13b + sla `abad6235`，MALLOC_CHECK_=3）：dial 2 / 2、dial_proxy 1 / 1、tunnel 3 / 3、lxxii 6 / 6；sse `check ok`，无桩时 2 败（panic 66402 / 66422，与 r7b 旧二进制相同），带 `tests/decl_sse_http/sse_stub.py` 3 / 3（`E/logs/r13-sse-fixture.txt`）；live `check ok`，6 个 live 用例运行失败（exit 190–230 即 panic 629xx），与 r7b 旧二进制完全相同，无分配器错误。
- sa_plugin_sla `zig build test`（`a00f5073`+`abad6235`）：见 §R13.6。

### R13.5 第 4 项：1019 全量对照
见 §R13.6（本节写于对照进行中，结果在其后补充）。

### R13.6 后补读数（写于 2026-12-16 19:5x CST，第十四轮开始时）
- sa_plugin_sla `zig build test`（`a00f5073`+`abad6235`）：第十三轮放到后台的那次运行在沙箱重启时被中断（`E/logs/spsla-ut-full13.log` 为空、无 `.done`），第十四轮开始时重跑；结果与推送见 §R14。
- 1019 全量对照（§R13.5）：第十三轮未启动，移到第十四轮第 6 项（`E/sweep13.sh`）。
- 其余第十三轮读数已在 §R13.1–§R13.4 给出；没有在本节之后才得到的新数值。

### R13.7 推送与远端
- sci `janssenthomasx/sci` `stage2-hark-candidate-20261215`：`29358b88..01b19922`；`git ls-remote` → `01b19922ac4b5ed5ebd8fb752e6b952505e34bef`。注意：R12 的 `7b18b1a7` 在摘下 `5ab4a949` 时变基为 `7a1ef949`（内容相同，父提交不同；两者都未曾推送）。本文档提交在其后另推。
- sa_plugin_sla：见最终报告（`zig build test` 通过后推送）。

### R13.8 如实开放 / 阻塞（第十三轮末）
1. **SLA 按值聚合约定 × SA 借用语义**（§R13.3）：被调方释放非 `^` 形参，SA 校验器不报；调用方 `!` 临时值时在原生层是双重释放。`5ab4a949`（修 §R11.6-1 泄漏）因此暂存。阻塞在 SLA 代码生成的 ABI 改动（形参 `^` + 调用方 `^arg`）之后才能收紧校验器。证据 `E/wip/r13/m2.sa`、`E/logs/rtc12-treg-*.tsv`。
2. **调用返回的拥有者不原生释放**（§R11.6-1）：继续开放（同上原因）。
3. **赋值槽泄漏**：`proxy_connect_exchange` 里 `result` 的初值（`proxy_head(..)` 的堆值）在被覆盖时不释放，结尾 `load result` 得到 raw 指针、`!` 不释放；`abad6235` 让 `h` 也走堆，因此每次命中 `result = h` 的调用多泄漏 8 字节。只泄漏、不越界；属代码生成的整值赋值语义（覆盖前不释放旧值），本轮未改。
4. strict 准入 0 / 1935；branch_contract 按约未动（待用户）。
5. 后端仍非逐路径所有权位（§R10.7-2）：开放（降级）。

## R12. 第十二轮（2026-12-16 18:1x – 18:4x CST）— 多实参别名视图、thread_pool 跨线程 poll、调用返回拥有者的 is_malloc（后被摘下）

### R12.1 sci `7b18b1a7`（变基后 `7a1ef949`）— 可能返回多个实参之一的视图：只有一个可锁拥有者时借用它，否则拒绝
- `r = call @pick(h1, h2, c)` 的结果是视图，但 R10 只在恰好一个别名实参时加锁，两拥有者的视图谁都不借，释放其一后经视图读是读后释放（§R10.7-1）。现在收集所有别名实参的可锁 origin：恰好一个（含同一拥有者两次、拥有者旁边是 raw / 标量 / untracked）→ 借用它；两个以上 → BorrowConflict「call result may alias more than one owned argument」。`^arg` 移交不变。
- 测试「text body: a view of several aliased arguments locks or rejects」：修前败（`E/logs/r12-alias-before.log`），修后 4 / 4（`E/logs/r12-alias-after.log`）。最小复现 `E/wip/r12/alias/amb.sa`。默认语料 1935 / 57，逐文件差异 0（该形状在语料里不出现）。
### R12.2 sci `5ab4a949`（未推送，已摘下）— 调用返回 / 移动的拥有者在定义处带 is_malloc
- call / assign 降级按校验器自己的键（文本路径为槽位）查 delta，修 §R11.6-1：`handoff` 等循环 RSS 81 MB → 6.5 MB，IR 中 `free` 恢复（`E/logs/r12-rt-{r11,r12a}.txt`；9 个用例 MALLOC_CHECK 全部 rc 0）。单元：4 套全过（`E/logs/unit-r12b-*`）；默认语料零差异。
- 但它把一大类「只泄漏」变成「会释放」，正如 §14.2 预告的那样需要运行时语料对照；R13 的 rtc12 显示 12 个 sa_plugin_sla 测试因此双重释放 / 释放非法指针（§R13.3），故摘下。
### R12.3 sa_plugin_sla `a00f5073` — 异步状态机在 `future<T>` 形参上保留 poll 函数
- thread_pool 跨线程 `task::poll`：`tests/test_unit_async_thread_pool.sla`（换为 taskpoll 版本）0 / 3 → 3 / 3；`test_unit_async_future_param_task_poll.sla` 1 / 3 → 3 / 3（`E/logs/r12-tp-{before,after}-*.txt`）；MALLOC_CHECK_ 下 r11 与 r12a 均 3 / 3（`E/logs/r12-tp-after-mc-*`）。异步子集 50 个文件 old / new 对照（`E/logs/sw12-async-*.tsv`）：两边均 rc0 47 / rc1 3，零差异。

## R11. 第十一轮（2026-12-16 17:3x – 18:1x CST）— 移交形状、后端释放证据键修复、推送

本节置于最前，覆盖 §R10 之后的一切。时间 CST；`git log` 为 UTC。`E/` = `/workspace/work/stage2-evidence/`。

### R11.0 一句话结论
- §R10 结尾的门禁失败（r10 默认语料 1933 / 59，新拒 {217, 247}）已关：两者是**同一形状**的误拒，`9f96708b` 修复后两者恢复接受。默认语料 r11 1935 / 57，逐文件差异 0，新拒 ∅（`E/logs/cmp-r11.txt`，`E/slacorpus/check-r11.tsv`）。
- 第 3 项（`a2da9de4` 是否导致泄漏）的答案是**是**：`a2da9de4` 让文本路径上**每一个**用户 `!h` 都不再 `free`（循环 20000 × 1 MiB：RSS 81 MB，r9c 6.5 MB）。根因是证据查找用了错误的寄存器键；`43d8ddd7` 修复，RSS 回到 6.5 MB。§R10.4 原文「不会泄漏，只会在不一致时泄漏」的判断对这一处不成立，已在 §R10.4 更正。
- 推送：sci `c03c6401..` 本轮四个提交 + 本文档提交已推送（§R11.1）；sa_plugin_sla 未变。

### R11.1 推送与远端
- sci `janssenthomasx/sci` `stage2-hark-candidate-20261215`：`c03c6401..43d8ddd7` 于 2026-12-16 18:0x CST 推送（默认语料门禁通过之后）——`ef04b182`、`2670b8be`、`a2da9de4`（§R10）、`9f96708b`、`43d8ddd7`（§R11）；`git ls-remote` → `43d8ddd780fe86f216168d503ff4c7bca6b1a66c refs/heads/stage2-hark-candidate-20261215`。本文档提交在其后另行推送（头见最终报告）。
- sa_plugin_sla `janssenthomasx/sa_plugin_sla` `stage2-hark-fix-20261215`：`git ls-remote` → `8fbac4b1aed94ef3b7688db9cf8caaf29bca5fff`（未变）。

### R11.2 sci `9f96708b` — `r = call @f(x); ^x` 是移交，不是借用
- 逐行核对（第 1 项）：
  - w/217 `m.sa` 265–266 行：`tmp_74 = call @sla__sort_insert(tmp_68)` / `^tmp_68`；r10 报 `BorrowConflict … ^tmp_68 … expected Active, actual Locked_Read`（报告行号 317 / expanded 249 是展开后的计数）。
  - w/247 `m.sa` 385–386 行：`tmp_109 = call @sla__sort_insert(tmp_103)` / `^tmp_103`；r10 报 `^tmp_103 … Locked_Read`（报告「line 438」是展开计数，不是源文件第 438 行；源文件 438 行附近是 `sa_fmt` 打印序列，与此无关）。同一文件 404–405、423–424 行的 `sort_select` / `sort_bubble` 也是同一形状。
  - 结论：**同一形状**——SLA 按值传数组的惯用法：`alloc 40` + 逐字段 `store`，把缓冲区交给返回同一指针的被调函数，随即 `^x` 放弃。R10 `ef04b182` 让结果成为借用 `x` 的视图，于是紧随的 `^x` 撞上读锁。
- 修：调用指令的**下一条**恰是 `^arg`，且 `arg` 是普通堆拥有者（活、无视图 / FFI 借用 / untracked / 内部指针 / 已消费 / 锁位，非栈、非帧地址、非 raw、非标量）时，结果取被调函数的返回状态（拥有者），不建 origin 锁（`handsOffArgument`，`src/verifier/verify_body_arms_call_return.zig`，不可失败与可失败两处）。只有「紧随的 `^arg`」移交；视图活着时 `!h` 仍报 BorrowConflict，移交得到的结果若被丢弃仍报退出泄漏。
- 测试「phi provenance: text body: a pass-through call followed by ^arg hands the owner over」（`src/verifier/tests_phi_provenance.zig`）：走普通文本体路径（`verifyInput(…, ordinary_text = true)`，`text_borrow_params = true`）。上一轮的单元测试用 `verify()`（`text_borrow_params = false`，锁根本不生效），修前修后都过，不能作为门禁；本轮重写。前：`a2da9de4` 上 `unexpected trap borrow_conflict`，1 / 4 败（`E/logs/r11-ho-before.log`）→ 后 4 / 4（`E/logs/r11-ho-after.log`）。三个断言：移交被接受；移交后丢弃结果报错（结果确是拥有者）；`!h` 后经视图读仍报错（R10 dang 不回退）。
- 最小复现 `E/wip/r11/ho.sa`：r9c `check ok`，r10 BorrowConflict（`^h`），r11 `check ok`。

### R11.3 sci `43d8ddd7` — 后端释放证据按校验器自己的寄存器键查找（第 3 项）
- 证据（`E/logs/r11-leak-rss.txt`，`E/wip/r11/rt/`）：`leak.sa`（R10 留下的 RSS 用例）不能作证——`churn` 的 `alloc`/`store`/`free` 无外部可见效果，LLVM 整段删除，r9c 与 r10 的 IR 里都没有 `free`，RSS 都是 6.5 MB。本轮改用让指针逃逸到 `sa_print_bytes(&h, 0)` 的三个循环（20000 × 1 MiB，`sa build` 后直接运行，`RUSAGE_CHILDREN` 取峰值；对照：C 程序同规模不释放 80.9 MB、释放 6.5 MB）：

  | 用例 | r9c | r10（`a2da9de4`） | r11（`43d8ddd7` 树） |
  |---|---|---|---|
  | `plain`：`alloc; print(&h); !h` | 6.5 MB，循环内 1 个 `free` | **81.3 MB，0 个 `free`** | 6.5 MB，1 个 `free` |
  | `viewread`：`r = call @mk(h); load r; !r; print(&h); !h` | 6.5 MB，1 | **81.3 MB，0** | 6.5 MB，1 |
  | `handoff`：`r = call @mk(h); ^h; print(&r); !r` | 81.3 MB，0（旧泄漏） | 校验拒绝（R10 误拒） | 81.3 MB，0（见 R11.6-1） |

  直线代码同样：`E/wip/r11/rt/s1–s3.sa`（main 里 / 普通函数里 / 分支里的 `alloc; print; !h`）在 r10 的 IR 里用户 `free` 全部消失（只剩 std 的 2 个），r9c 有 3 个。
- 根因：`a2da9de4` 用 `state.regGlobalId(operand)` 去查校验器的逐指令 delta，但普通文本路径上校验器以**函数槽位**为键（`vb.state[item.operands[0].reg]`；`text_schedule.zig` 900 行 `edit.reg == view.slot` 亦为槽位）。查不到 → 无证据 → `in->is_malloc = false` → shim 的 `regs[r].is_malloc && in->is_malloc` 恒假。单元测试手工构造的 delta 用了全局 id，与真实校验器输出不一致，所以没发现。
- 修：直接用写在指令上的操作数作键（文本路径为槽位，通用路径为全局 id，正是校验器索引 `vb.state` 用的值）。shim 仍要求两把钥匙，故本修复后的 `free` 集合 ⊆ r9c 的 `free` 集合：不会引入新的双重释放。
- 测试「R11: a text-body release of an owner carries the verifier's owner evidence」（`src/emit_llvm_llvmc/tests_dce_modes_prune_std_and_user_funct.zig`）：真跑文本校验器，取其 `!h` / `!r` 行降级：`!h` 必须带证据、`!r`（原样返回视图）不得带。前 `9f96708b` 败（`E/logs/r11-relkey-before.log`）→ 后过（`E/logs/r11-relkey-after.log`）。R10 的合成测试改用校验器真实使用的槽位键。运行：`E/u_emit.sh <log> R1`（带 `src/emit_llvm_llvmc_stub.c`；不加过滤时「llvmc backend can construct and write bitcode in memory」在桩上必败，修前修后相同，与本改动无关）。

### R11.4 门禁
- 4 套单元（Debug）：`9f96708b` ownership_ledger 19 / text_forward 593 / text_schedule 593 / verifier 592 全过（`E/logs/unit-r11a-*`）；`43d8ddd7` 同（`E/logs/unit-r11b-*`）。失败集 ∅。
- ReleaseFast：`rc=0 secs=828 head=9f96708b7b23265eee8897ef597cadd62f196cb8 dirty=2`（`E/logs/build-r11.log`）。说明：构建期间 `43d8ddd7` 的两处改动尚未提交（dirty=2）——二进制已包含 `assign_operand.zig` 的修复（md5 与提交一致，`E/wip/r11/assign_operand.md5`），测试文件不进二进制；所以 r11 二进制 = `43d8ddd7` 的源码树。后端改动不影响 `sa check`。
- 默认语料（vs r9c）：r11 1935 / 57，逐文件差异 0，新拒 ∅（`E/logs/cmp-r11.txt`，`E/slacorpus/check-r11.tsv`）；217 / 247 恢复 `ok`。

### R11.5 第 6 项
未做。预算用在第 1–5 项，以及第 3 项中发现并修复的 `a2da9de4` 回归（R11.3）。视图别名多实参的 origin 锁、thread_pool 跨线程 `task::poll`、sa_plugin_sla 1019 全量对照均留到下一轮；另新增开放项 R11.6-1（调用返回拥有者的原生释放）。

### R11.6 如实开放 / 阻塞（第十一轮末）
1. **调用返回的拥有者在文本路径上从不原生释放（r9c 起即如此，非本轮引入）**：`r = call @mkf()`（被调 `alloc` 后返回）再 `!r`，r9c / r10 / r11 的 IR 里都没有对应 `free`（`E/wip/r11/rt/s4.sa`；`handoff` 行同理）。原因（推断，依据代码阅读，未单独验证）与 R11.3 同类：`call` / `assign` 降级时用全局 id（`symbols.findId` / `regGlobalId`）查 delta 设定寄存器的 `is_malloc`，文本路径上 delta 以槽位为键，查不到。读数：用户 `free` 个数（std 基线 2）s1–s3 r9c 3 / r10 2 / r11 3，s4 三者均 2（`E/logs/r11-leak-rss.txt`）。修法相同（按校验器键查），但会让一大类此前只泄漏的寄存器开始被 `free`；需要先做语料级**运行时**对照（不仅 `sa check`）再落地。本轮未改，开放。
2. 视图别名多个实参时无 origin 锁（§R10.7-1）：开放。
3. 后端仍非逐路径所有权位（§R10.7-2）：开放（降级）；R11.3 说明「两把钥匙」的第二把本身也需要测试覆盖到真实校验器输出。
4. strict 准入 0 / 1935；branch_contract 按约未动（范围决定待用户）。
5. thread_pool 跨线程 `task::poll`、sa_plugin_sla 1019 全量对照：见 R11.5。

## R10. 第十轮（2026-12-16 16:3x – 17:3x CST）— R9 推送（本轮自身门禁未过，见 §R11）、视图生命周期、可失败原样返回、后端逐释放证据

本节置于最前，覆盖 `c03c6401`（R9 文档）之后的一切。时间 CST；`git log` 为 UTC。`E/` = `/workspace/work/stage2-evidence/`。

### R10.0 一句话结论
- R9 的三处健全性修复（`a254de28` / `97926d0c` / `f0b5d3b9`）在默认语料门禁通过（1935 / 57，逐文件差异 0，新拒 ∅，`E/logs/cmp-r9c.txt`）后推送；R9 文档（§R9、诊断 §12）以 `c03c6401` 推送。
- 本轮新关三处（R9.7 开放清单 1–3）：
  1. `ef04b182`：原样返回的视图**借用**它可能别名的实参——`dang.sa`（`!h` 后经视图读）现报 BorrowConflict；栈视图的本地复制 `b = a; !b` 是「视图移动」，不再误报 StackEscape（R10.2）。
  2. `2670b8be`：可失败返回 `-> ptr!` 同样做别名摘要，`? r` 解包得到视图而非新鲜拥有者（R10.3）。
  3. `a2da9de4`：原生后端的 `free` 改为「校验器逐释放证据 ∧ 后端写序标志」双重条件——后端不再能在校验器未见拥有者的路径上释放（R10.4）。
- 门禁：**未过**——三处合入后 r10 默认语料 1933 / 59，新拒 {217, 247}（`E/logs/cmp-r10.txt`），因此本轮未推送；在 §R11 修复后与 §R11 的两处提交一起推送。
- strict（r9c，R9 头）：准入 0 / 1935，分布与 r7b 逐文件相同（§R9.6）；branch_contract 按约未动。

### R10.1 推送与远端
本轮未推送（门禁未过）。`ef04b182` / `2670b8be` / `a2da9de4` 与 §R11 的提交一并推送，远端头见 §R11.1。

### R10.2 sci `ef04b182` — 视图借用它可能别名的实参
- 缺口（R9.7-2）：`a = call @mk(h)` 的结果是视图但没有 origin，生命周期与 `h` 无关：`h = alloc; a = call @mk(h); !h; v = load a+0` 被接受（悬垂读，`E/wip/r9/dang.sa`，`E/bin/r9c/sa check` → `check ok`，`E/logs/r10-rt-check-r9c.txt`）。
- 上轮半成品（`E/wip/r9-origin-lock-wip.diff`）只在调用点加了 origin 锁，结果 `b = a` 在栈视图上报 StackEscape：`consumeSourceValue(.assignment)` 用 `isStackAllocated` 判帧，而视图经 origin 指向 `stack_alloc` 即为真，把「本地复制视图」当成「把栈分配移出函数」。
- 修：
  - 调用点：摘要恰好命中**一个**实参时，结果对该实参（若实参本身是视图则对其根）建立共享借用（`passThroughOrigin`：标量、raw、untracked、已消费者不加锁）。`!a` 结束视图、锁计数减一；`!h` 在视图活着时报 BorrowConflict。
  - `consumeSourceValue`：`use == .assignment` 且源是非 raw / 非标量 / 非 untracked 的视图时，跳过帧判定——`armAssign` 随即让目标对同一 origin 重新借用（`97926d0c`），帧来源经 origin 保留，所以 `return b` 仍报 StackEscape，按 move 传参仍被拒。
- 测试（`src/verifier/tests_phi_provenance.zig`）：「a pass-through view keeps its argument borrowed」（dang、经复制的 dang、正序对照）与「a local copy of a stack view is a view move, not an escape」（`cp` 接受、`leak` 报 StackEscape）。前：`f0b5d3b9` 上 2 / 11 败（`E/logs/r10-lock-before.log`）→ 后 11 / 11（`E/logs/r10-lock-after.log`）。说明：前测里 `leak` 在单元级 `verify()` 中被接受，而 `sa check` CLI 在 r9c 上已报 StackEscape（`E/wip/r10/rt/leakonly.sa`）——CLI 路径另有帧检查；本提交让两条路径一致。
- `sa check`（r10 二进制）：cp.sa → StackEscape; dang.sa → BorrowConflict; dbl.sa → check ok; leak.sa → check ok; leakonly.sa → StackEscape; st.sa → PhiStateConflict; st2.sa → PhiStateConflict; straight.sa → check ok; un3.sa → PhiStateConflict（`E/logs/r10-rt-check-r10.txt`；r9c 上 dang.sa 为 check ok，`E/logs/r10-rt-check-r9c.txt`）

### R10.3 sci `2670b8be` — 可失败的原样返回
- 缺口（R9.7-3）：`return_alias.compute` 跳过 `-> ptr!`；`r = call @mk(s); a = ? r` 的 `a` 是新鲜 Active：`return a`（栈槽逃逸）、`!a; !h`（双重释放）、与真分配汇合都被接受。
- 修：摘要包含可失败函数，函数体内经 `?` 传播别名；调用点把被别名的实参记在可失败寄存器上（`VerifyBodyCtx.fallible_alias`，每函数清空、每次被调用重新定义时覆盖 / 移除）；`armTry` 在解包时让载荷成为视图——借用该实参、保留帧标志，与不可失败情形（`a254de28`、`ef04b182`）完全一致。
- 测试「a fallible pass-through payload is a view of its argument」（栈逃逸报 StackEscape、汇合报 PhiStateConflict、`!a` 结束视图被接受）：前 `ef04b182` 败（`E/logs/r10-fallible-before.log`）→ 后过（`E/logs/r10-fallible-after.log`）。

### R10.4 sci `a2da9de4` — 原生释放需要校验器的逐释放证据
- 缺口（R9.7-1，诊断 §12.1）：shim 的 `free` 只看寄存器的 `is_malloc`，它由定义指令按**块书写顺序**写入，不按路径；释放指令本身带的 `is_malloc` 恒为 false 且被忽略。校验器里任何一条「两侧不一致却合并」的补丁都会变成某条路径上对错误地址的 `free`。
- 修：
  - `assign_operand.zig`：`.release` 的 `is_malloc` = `releaseFreesOwner(delta, reg)`——校验器在该释放点记录的 before 状态（已在所有入边上合并；拥有者与视图 / untracked 汇合在那里已是 PhiStateConflict）是活的拥有者，且无 BorrowView / FfiBorrow / Untracked / InteriorPtr 位。该寄存器没有被这次释放改变（普通非拥有者）则无证据。
  - `emit_llvm_llvmc_shim.c`：`if (regs[r].is_malloc && in->is_malloc)` 才 `free`。两者不一致时只会泄漏，不会释放外来地址。
  - 这是「校验器把每个释放点的是否 malloc 作为证据交给后端」那条修法；后端按 SSA phi 生成逐路径位（彻底方案）未做。
- 测试「R10: release lowering carries per-release owner evidence」（拥有者 / 不可变拥有者 → 释放；视图、FFI 借用、untracked、内部指针、无变更 → 不释放）：前 `2670b8be` 败（拥有者被降为 `is_malloc=false`，`E/logs/r10-release-before.log`）→ 后过（`E/logs/r10-release-after.log`）。该测试不在 4 套单元里，用 `zig test … src/emit_llvm_llvmc_stub.c --dep sio -Mroot=<含 tests_dce_modes_prune_std_and_user_funct.zig 的根>` 单跑。
- 原生「仍然释放」的证据（防止证据缺失造成全面泄漏）：**本轮的判断有误，§R11.3 更正**：`a2da9de4` 用全局 id 查校验器 delta，而文本路径的 delta 以槽位为键，证据永远查不到，文本路径上所有用户 `!h` 都不再 `free`（20000 × 1 MiB 循环 RSS 81 MB，r9c 6.5 MB）。R10 留下的 `E/wip/r10/rt/leak.sa` 不能作证（无外部可见效果，LLVM 整段删除 alloc/free）。`43d8ddd7` 修复。

### R10.5 门禁
- 4 套单元（Debug，ownership_ledger / text_forward / text_schedule / verifier）：`ef04b182` 19 / 591 / 591 / 590（`E/logs/unit-r10a-*`），`2670b8be` 19 / 592 / 592 / 591（`unit-r10b-*`），`a2da9de4` 同（`unit-r10c-*`），失败集 ∅。
- ReleaseFast：rc=0 1069 s，头 `a2da9de4`，dirty=0（`E/logs/build-r10.log`）
- 默认语料（vs r9c）：1933 / 59，逐文件差异 2，新拒 {217, 247}（`E/logs/cmp-r10.txt`）——门禁失败；两者同形状，§R11.2 修复。
- 说明：三处提交各自单元前败后过；ReleaseFast 与语料是在三者合并后的头上跑一次（预算），若出现新拒会按报错定位到具体提交。

### R10.6 第 6 项（预算允许时）
未做（预算用于第 1–5 项）。

### R10.7 如实开放 / 阻塞（第十轮末）
1. 视图别名多个实参（摘要命中 ≥2 个参数）时不建立 origin 锁：仍是视图（不会被释放、不能与拥有者汇合），但与任一实参之间没有生命周期约束。单 origin 的锁模型表达不了「借用多个」；语料里未见此形状。开放。
2. 原生后端仍不按 SSA phi 生成逐路径所有权位；现在的保证是「释放需要校验器证据」，最坏情形是泄漏而非错误释放。开放（降级）。
3. strict 准入 0 / 1935；branch_contract 按约未动（范围决定待用户）。
4. thread_pool 跨线程 `task::poll`、constant_use（124）、sa_plugin_sla 1019 文件全量对照：见 R10.6。
5. 测试运行器 fs / time 默认策略：待上游决定。

## R9. 第九轮（2026-12-16 15:3x – 17:xx CST）— SA 健全性缺口关闭（三处）、parseFromSlice 审计、8fbac4b1 推送

本节置于最前，覆盖 `c9f7e656`（R8 文档）之后的一切。时间 CST；`git log` 为 UTC。`E/` = `/workspace/work/stage2-evidence/`。

### R9.0 一句话结论
- **SA 校验器健全性缺口（R8.4）已关闭，并顺带发现、关闭了同一类的另外两处**——三处都是「校验器接受、原生后端 `free` 一个不归它管的地址」：
  1. `a254de28`：被调者可能原样返回自己的（非 move）指针参数时，调用结果不再是新鲜拥有者，而是该实参的**视图**（R9.2）。
  2. `97926d0c`：`b = a` 复制一个视图时，`b` 继承视图状态，**不再铸出拥有者**（R9.3）。这正是 SLA 旧 `broadcast` 形状（`E/wip/r8-phi/r8b.sa`）仅靠 (1) 抓不住的那一步。
  3. `f0b5d3b9`：堆拥有者与 untracked 指针（`-> *ptr` 结果）在汇合点**不再合并**（原补丁只为标量设计），否则原生代码在 untracked 路径上 `free` 栈地址（R9.4，新复现 `E/wip/r9/un3.sa`）。
- 默认语料：三处修复合入后（`f0b5d3b9`）1935 / 57，逐文件差异 0，**新拒 ∅**（`E/logs/cmp-r9c.txt`）。strict：准入仍 0 / 1935，分布逐文件不变（§R9.6）。
- sa_plugin_sla `8fbac4b1`（sret 栈槽）宽回归无回归，已推送（R8.4「宽回归」）。
- 运行时其余 `parseFromSlice*` 默认借用站点（实际 19 处，不止 10 处）逐一审计：**无同类缺陷，无代码改动**（R9.5）。
- strict 首拒因 branch_contract：本轮未改，列为阻塞（R9.6）。

### R9.1 推送与远端
- sci `janssenthomasx/sci` `stage2-hark-candidate-20261215`：`c9f7e656..f0b5d3b9` 于 2026-12-16 16:4x CST 推送（默认语料门禁通过之后）；`git ls-remote` → `f0b5d3b944a5ecc3bcf32ff34e23100891d6570e refs/heads/stage2-hark-candidate-20261215`。本文档提交之后的头见 §R10。
- sa_plugin_sla `janssenthomasx/sa_plugin_sla` `stage2-hark-fix-20261215`：`git ls-remote` → `8fbac4b1aed94ef3b7688db9cf8caaf29bca5fff`（未变）。

### R9.2 sci `a254de28` — 「原样返回参数」的调用结果是视图，不是拥有者
- 缺口（R8.4 已描述）：校验器把任何 `-> ptr`（move / by-value 返回）调用结果当新鲜 Active 拥有者。被调者可以返回自己的非拥有指针参数，于是调用方对同一地址持有两个「拥有者」：
  - `h = alloc; a = call @mk(h); !a; !h` 被接受（双重释放；`c856e16f` 的 `E/bin/r7b/sa check` 通过，`E/wip/r9/dbl.sa`）；
  - `s = stack_alloc; a = call @mk(s); return a` 被接受（栈地址逃逸）；
  - 汇合后 `!a`（`E/wip/r8-phi/phi3.sa`）被接受，原生 `free(): invalid pointer`。
- 修：
  - `src/verifier/return_alias.zig`（新）：逐签名的 may-alias 摘要——某个 `return` 可能交出哪些非 move 的指针参数：直接返回、经复制 / 指针算术 / cast、经嵌套的「原样返回」调用（不动点，≤16 轮，每体两遍以覆盖循环携带的复制）。只对 `-> ptr` 且非 borrow / raw / 可失败返回、非 extern 的函数计算。过近似只会把拥有者降为视图，不会新增接受。
  - 调用点（`verify_body_arms_call_return.zig`）：摘要命中时结果为 `Active|BorrowView`；释放它只是结束视图——原生后端的 `is_malloc` 取自校验器的 after 状态（`emit_llvm_llvmc/assign_operand.zig` 167–176 行：含 0x10 即非 malloc），所以不再发 `free`。若被别名的实参是帧地址（栈槽），结果保留帧标志，`return` 它报 StackEscape。
  - `mergeJoinMask`（`const_trap.zig`）：一条路径是拥有者、另一条是视图时不再按 `left & right` 合成 Active，而报 PhiStateConflict。
- 测试 `src/verifier/tests_phi_provenance.zig`（已挂入 `src/verifier.zig` 的 test 块）：前 3 败 / 4（`E/logs/r9-phi-before.log`，修复源码 stash 掉、测试保留，head `c9f7e656`）→ 后全过。
- `sa check`：`phi3.sa` 现报 PhiStateConflict（寄存器 `a`，L_TWO 路径 Composite vs Active）；`straight` / `dbl` 仍接受且原生通过。说明：直线形状的原生「通过」在修复前后都不能证明安全——LLVM 会消掉未被观察的 malloc/free 对；证据在校验器 delta 与后端 `is_malloc` 的取值关系上，而不在运行结果上。

### R9.3 sci `97926d0c` — 复制视图就是移动视图
- 缺口：`armAssign` 对 `b = a` 先结束视图 `a`，再把 `b` 设为普通 Active。任何视图（原样返回的结果、借用）复制一次就重新变成拥有者。SLA 修前生成的 `broadcast = tmp_2015 ... !broadcast; broadcast = alloc 24` 正是此形状：仅有 R9.2 时 `r8b.sa` 仍 `check ok`。
- 修：目标继承源的视图状态；有 origin 的视图对该 origin 重新借用（结束源时 origin 锁计数减一，此处加一，总数不变）。
- 测试「copying a view moves the view」：在 `a254de28` 上败（`E/logs/r9-viewcopy-before.log`）→ 后过。

### R9.4 sci `f0b5d3b9` — 拥有者不与 untracked 指针汇合（本轮新发现）
- 缺口：`mergeJoinMask` / `snapshotStatesCompatible` 的「Active ↔ Untracked」补丁本为标量（一条路径立即数、另一条 op 结果）设计，但对指针同样放行；标签处取第一个前驱的状态。复现 `E/wip/r9/un3.sa`：untracked 块在前时 `sa check` 通过，`sa test` 的 not-taken 用例 `free(): invalid pointer`（signal 6，`E/bin/r9a/sa`）；块序相反（`un2.sa`）时原生只是泄漏——同一程序的安全性取决于块的书写顺序。
- 修：`ownerJoinsUntracked`——每条前向 / 回边上，Active 一侧既无 ephemeral-scalar 也无 raw-pointer 标志（真正的拥有者）而另一侧 Untracked，报 PhiStateConflict。标量照旧汇合（对照用例保留）。
- 测试「an owner never joins an untracked pointer」（两种块序 + 标量对照）：在 `97926d0c` 上败（`E/logs/r9-untracked-before.log`）→ 后过。

### R9.4a 三处修复的门禁
- 4 套单元（Debug）：`a254de28` 19 / 586 / 587 / 587（`E/logs/unit-r9phi-*`），`97926d0c` 19 / 587 / 588 / 588（`unit-r9b-*`），`f0b5d3b9` 19 / 588 / 589 / 589（`unit-r9c-*`；日志里的 head 是提交前的父提交，源码即为该提交内容），全部通过、失败集 ∅。
- ReleaseFast：`a254de28` rc=0 788 s（`E/logs/build-r9a.log`，dirty=0）；`f0b5d3b9` rc=0 791 s（`E/logs/build-r9c.log`，dirty=0）。
- 默认语料（vs `c856e16f` 即 r7b）：`a254de28` 1935 / 57，逐文件差异 0，新拒 ∅（`E/logs/cmp-r9a.txt`，646 s）；`f0b5d3b9`（含三处）1935 / 57，逐文件差异 0，新拒 ∅（`E/logs/cmp-r9c.txt`；`E/slacorpus/check-r9c.tsv`）。
- strict：准入 0 / 1935，首拒因分布与 r7b 逐文件相同（`E/logs/cmp-r9cstrict.txt`，§R9.6）。

### R9.5 运行时其余 `parseFromSlice*` 默认借用站点审计（无改动）
- 实际站点 19 处（`parseFromSlice` 15、`parseFromSliceLeaky` 5，含 `sa_tls_shaped.zig` 3 处 `Parsed(Profile)`、`core_util` / `w02` 的 `[]const []const u8`、`json_util`），不止 R8.3 列的 10 处。
- 判据：借用只在「文档或其切片活得比输入久」时危险。逐一确认：输入均为调用期间由调用者持有的参数；文档均为函数局部（`defer deinit` 或函数局部 arena）；逃出函数的一律复制（`dupe` / `concat` / `join` / `Stringify.valueAlloc` / 追加到输出缓冲）或交给会复制的 OpenSSL setter。唯一把文档交还调用者的 API 是已修的 `sa_json_parse`。
- 逐站点表：`E/wip/r9-parse-audit.md`。残余提示：`sa_tls_shaped` 的 `Effective` 按设计借用 `Parsed(Profile)`，只在 `doConnect*` 复制它保留的一切时才安全；将来给 `ShapedHandle` 增加字段须 dupe。

### R9.6 strict 首拒因（r9c）
| 首拒因 | r9c（`f0b5d3b9`） | r7b（`c856e16f`） |
|---|---:|---:|
| `permit:branch_contract` | 1101 | 1101 |
| `permit:loop_invariant` | 202 | 202 |
| `permit:result_binding` | 191 | 191 |
| `permit:constant_use` | 124 | 124 |
| `permit:declaration` | 79 | 79 |
| `permit:scalar_contract` | 74 | 74 |
| `permit:formal_effect` | 63 | 63 |
| `permit:local_producer` | 46 | 46 |
| `error[UndefinedMacro]` | 42 | 42 |
| `permit:direct_call` | 34 | 34 |
| `permit:explicit_terminator` | 20 | 20 |
| `error[UnknownRegister]` | 5 | 5 |
| `error[ForbiddenSyntax]` | 3 | 3 |
| `error[MemoryLeak]` | 2 | 2 |
| `error[StackEscape]` | 1 | 1 |
| `error[UseAfterMove]` | 1 | 1 |
| `permit:empty` | 1 | 1 |
| `error[PhiStateConflict]` | 1 | 1 |
| `error[CapabilityMismatch]` | 1 | 1 |
| `error[InteriorPtrEscape]` | 1 | 1 |
| `TOTAL` | 1992 | 1992 |

准入 **0 / 1935**；与 r7b 逐文件相同（`E/logs/cmp-r9cstrict.txt`：per-file diff 0，新拒 ∅）。来源 `E/slacorpus/strict-dist-r9c.txt`（623 s）。

branch_contract 本轮未动、列为阻塞：现计划只证明一种分支形状（单个整数标量参数、至多一个堆令牌与一个共享视图、两个后继），语料中的函数几乎都是一般 CFG。放宽它需要一般 CFG 的逐路径出口证明（ExitPlan 事件序列、交接哈希都要随之扩展），或由上游声明 strict 只覆盖一个子集——这是范围决定，不是一个可以「放开」的门（诊断 §11.4、§12.3）。

### R9.7 如实开放 / 阻塞（第九轮末）
1. **原生后端 `is_malloc` 仍不按路径**：三处校验器修复让校验器不再接受会触发它的形状（凡汇合处两侧所有权不一致都报冲突），但后端本身仍按书写顺序累积。若将来校验器再出现一处「两侧不一致却合并」的补丁，原生代码会再次 `free` 错误地址。根治是后端按 SSA phi 生成逐路径所有权位，或校验器把每个释放点的「是否 malloc」作为证据交给后端。开放。
2. 视图与其被视对象之间没有生命周期约束：`h = alloc; a = call @mk(h); !h; load a` 仍被接受（视图无 origin 锁——摘要只知道「可能返回参数 i」，不建立借用）。这是悬垂读，不是错误释放；`.borrow` 返回的调用结果同样如此。开放，修法是对命中摘要的结果以对应实参为 origin 建立共享借用（会改变 SLA `__sret` 调用方的锁序，须逐文件测语料）。
3. 可失败返回（`-> ptr!`）不做摘要：`?` 解包后的结果仍按拥有者处理。语料中未见「可失败地原样返回参数」的形状；开放。
4. strict 准入 0 / 1935；branch_contract 阻塞（R9.6）。
5. thread_pool 跨线程 `task::poll`、项 1 可失败借用、constant_use、sa_plugin_sla 1019 文件全量对照：本轮预算放在三处健全性修复上，未动。
6. 测试运行器 fs / time 默认策略：待上游决定。

## R8. 第七 / 第八轮（2026-12-16 14:1x – 16:xx CST）— d5404975 之后的全部变化

本节置于最前，覆盖 `09ddd758`（R5/R6 文档）之后的一切。时间 CST；`git log` 为 UTC。`E/` = `/workspace/work/stage2-evidence/`。

### R8.0 一句话结论
- 新关（已推送）：strict 项 4 `L_ENTRY`（sci `d5404975`）；strict 项 2b 可失败 extern 头（`bf615a6f`）；`std_num_macro_surface` 测试缺陷（`499ec172`）；sa_std SSE 把出错传输读成正常结束（`3975370c`）；**sa_json 文档借用调用者缓冲区的 use-after-free**（`c856e16f`，`reg2_net_sys` panic 25329 的根因）；sa_plugin_sla 测试夹具（`ecf6c4fb`）；**sla 的 sa_std 解析顺序**（`ec2b4b33`，见 R8.5）。
- 新关（第九轮已推送，见 R8.7）：sa_plugin_sla **sret 栈槽被释放**（`8fbac4b1`，`reg2_net_sys` 的 SIGABRT / SIGSEGV 根因）。`reg2_net_sys`（允许全部策略）9 过 5 败 → **14 / 14**。
- 新发现、开放：**SA 校验器 + 原生后端的健全性缺口**——经一次「把栈指针参数原样返回」的调用洗过的栈地址，在校验器里是活的拥有者，汇合后释放被接受，原生代码 `free` 栈地址（R8.4，最小复现 `E/wip/r8-phi/phi3.sa`）。sa_plugin_sla 侧的触发形状已由 `8fbac4b1` 消除，SA 侧未修。
- **strict 准入仍为 0 / 1935。** `d5404975` 把 explicit_terminator 1685 → 20，首拒因变为 branch_contract 1054；`c856e16f` 上 1101（R8.6）。

### R8.1 sci `d5404975` — strict 项 4：在 intern 之前丢弃未被引用的入口标签
- 根因：SLA 前端在 `@func` 头后紧跟一个无人引用的 `L_ENTRY:`；strict 出口计划把它读成终结符之前的汇合点 → explicit_terminator。第五轮的两次尝试（flattener 发射后删指令 / 校验器侧规范化）都因 `collectMetadata` 依赖 flattener 的 intern 顺序而失败（诊断 §10.3）。
- 修：在任何一行被 intern 之前，从扫描行中移除该标记，flattener 的符号 id 与校验器按序重 intern 保持一致。保守保留：同体任何其它行以 token 形式点名的标签、任何宏 / `#def` / `#npm_bind` 拼写的名字、含 INCLUDE 或未分类行的体、宏 / `[REP]` / `[IF]` 区内的头、`@test` / `@extern` 等其它头。`#loc` 不受影响。
- 测试：3 个 flattener 计数测试更新；新 flattener 测试锁定保留的形状。4 套单元在 `d5404975` 上 19 / 583 / 583 / 582 全过（`E/logs/unit-r7b-*-Debug.log`——该标签下的日志实际 head 为 `d5404975`，第八轮的单元见 `unit-r8a-*`）。
- 门禁：ReleaseFast rc=0，820 s（`E/logs/build-r7a.log`，`dirty=0`）；默认语料 1935 / 57，逐文件差异 0，新拒 ∅（vs `d0d66bb0`，`E/logs/cmp-r7a.txt`，770 s）；strict 595 s，分布见 R8.6。已推送（第七轮）。

### R8.2 sci 第七轮本地提交（本轮随 `c856e16f` 一并推送）
- `bf615a6f` strict 项 2b：可失败 extern 头（`-> T!`）同样走免认领无体计划——该计划对被调者不作任何断言、永不作接收者或链接目标，每个调用点仍需自己的调用方计划，所以可失败结果对头本身不改变任何事。仍在 strict 之外：只有 extern 的模块、重复 extern 头、variadic / ffi-wrapper / ignored / should_panic 头、以及任何调用点（调用方对可失败 extern 结果 `?` 解包仍拒，已钉住）。测试：无体 extern 分派测试新增 3 个准入 + 3 个拒绝的可失败头用例，旧校验器上失败（`E/logs/r7-item2b-before-ts.log` → `r7-item2b-after-ts.log`）。
- `499ec172` `sa_std num nonzero narrow and platform macros`：测试本身的缺陷——在两次被拒的 `NONZERO_I8_NEW`（值 0、128）写过 `nz_i8` 槽之后才读符号，槽里是 128，`panic 128`（`L_FAIL_I8_SIGN`），被 `d0d66bb0` 之前的退出码别名掩盖。改为在合法的 −7 存入后立即读。前 17 过 1 败 → 后 18 / 0（`E/logs/r7-numsurface-{before,after}.log`）。
- `3975370c` sa_std `sse.sla`：`sse_parser_feed_http_sse` 把 poll 的 done 标志只当「非零 = 完成」，而它是 0 进行中 / 1 正常完成 / 2 出错完成（curl 退出码非 0：拒绝连接、传输失败）。拒绝连接于是读成 `done=true, status 0`，与空的正常流无法区分。现在无剩余字节且标志为 2 时返回 status 2、`done=false`；标志 1 不变，缓冲字节仍先排空。sa_plugin_sla `test_unit_decl_sse_http`「feed refused surfaces error」前 2 / 3（panic 66432）→ 后 3 / 3（带夹具，`E/logs/r7-sse-{before,after}-fixture.log`）。
- sa_plugin_sla `ecf6c4fb`：随测试附上它点名的 127.0.0.1:18237 夹具 `tests/decl_sse_http/sse_stub.py`。在新 sci 上复验 3 / 3（`E/logs/r8-sse-fixture-newsci.log`；在 sa_plugin_sla 目录内用 `ec2b4b33` 的 sla 同样 3 / 3）。

### R8.3 sci `c856e16f` — sa_json 文档借用调用者缓冲区（use-after-free）
- 根因（已确认）：`sa_json_parse` 的快速 DOM 与 `std.json`（默认 `.alloc_if_needed`）都把无转义的键和字符串**切片指向调用者的输入**。sa_std `net_interfaces` / `ni_collect_addresses` 在 `sa_json_parse` 之后立即 `sa_fs_read_buffer_free` 释放读缓冲，此后每次键查找都读已释放内存：`sa_json_object_get(doc, "entries")` 失败（`reg2_net_sys` `panic 25329`；探针 `panic 62004`，`E/logs/r7-net-json.log`）。这是 sa_std 运行时的真实内存安全缺陷，任何「解析后释放输入」的调用者都受影响。
- 修：快速路径先把输入复制进文档自己的 arena 再解析；`std.json` 回退路径与 Windows 孪生实现（`sa_std_windows/w08.zig`）改用 `.allocate = .alloc_always`。代价：每次解析一次 memcpy。
- 测试：`src/runtime/sa_std/json.zig`「sa_json_parse document owns its bytes」——把文档复制进堆缓冲、解析、`@memset` 覆写并释放缓冲，再查 `entries` 与字符串值（两种文档形状）。前：`sa_json_object_get` 返回 3（失败，`E/logs/stdunit-r8-json-before.log`）；后：通过（`E/logs/stdunit-r8-json-after.log`）。`zig build sa-std-unit` 其余 26 个失败 / 崩溃为本沙箱的环境缺失（fs watch、pty、tree-sitter、ssh、ICU、loopback 网络等），前后集合逐项相同（`E/logs/stdunit-r8-preexisting-fails.txt`）。
- 未改、已列出：运行时里另有 10 处 `std.json.parseFromSlice(.., .{})`（`sa_http2.zig`、`sa_http_client/sse_events.zig`、`sa_policy.zig`、`sa_std/chat_norm.zig`、`sa_std/chat_resp.zig`）。它们在函数内解析、使用、释放，不把文档交给调用者；本轮未逐一审计是否有切片逃出输入的生命周期。
- 门禁：4 套单元 19 / 583 / 583 / 582，失败集 ∅（`E/logs/unit-r8a-*`）；ReleaseFast rc=0，863 s（`E/logs/build-r7b.log`，`head=c856e16f`，`dirty=0`，含 `bf615a6f` / `499ec172` / `3975370c`）；默认语料 1935 / 57，逐文件差异 0，新拒 ∅（vs `d5404975`，`E/logs/cmp-r7b.txt`）；strict 见 R8.6。
- 推送：`git ls-remote` → `c856e16f5d43f38e298ef9ccd5b048f14dddd9d4 refs/heads/stage2-hark-candidate-20261215`。

### R8.4 `reg2_net_sys` 的 SIGABRT / SIGSEGV：sret 栈槽被释放（sa_plugin_sla `8fbac4b1`）+ SA 健全性缺口（开放）
- json 修复后，`reg2_net_sys`（`SA_POLICY_ALLOW_ALL=1`）10 过 4 败，4 个都是 `net_interface_addresses*` / `ni_collect_addresses` / `ni_parse_entry` 的 `signal 6`「double free or corruption (out)」（`E/logs/r8-reg2-after-allow.log`）。逐步缩小：只在 lo / IPv6 条目（没有 `broadcast`）上失败。
- SLA 层根因：`let broadcast: IpAddr = ip_addr_from_ipv4(0);` 走 sret 调用路径，`broadcast` 绑定到**调用者帧内的 `stack_alloc` 槽**；`broadcast = b` 只在 match 臂里执行，生成 `!broadcast; broadcast = alloc 24`。跳过该臂的路径上 `broadcast` 仍是栈槽，函数末尾的 `!broadcast` 被原生后端编成 `free(栈地址)`（生成代码见 `E/wip/r8-phi/r8b.sa` 7840 行起）。
- 修（`8fbac4b1`，`src/codegen.zig`）：凡在函数内被整体重新赋值的 `let` 绑定（`collectAssignedBindings`）不再走 sret 栈槽，改走普通堆调用路径。新测试 `tests/test_unit_sret_reassigned_binding.sla`：前 2 过 2 败（signal 6，`E/logs/r8-sret-before.log`）→ 后 4 / 4（`E/logs/r8-sret-after.log`）。`reg2_net_sys`：允许全部策略 **14 / 14**（`E/logs/r8-reg2-after2-allow.log`）；无策略 7 过 7 败，全部是测试运行器不授予 fs 造成的（诊断 §10.4，`E/logs/r8-reg2-after2-nopolicy.log`）。
- 宽回归：**已完成，无回归。** 137 文件在正确 sa_std（`ec2b4b33` 的解析顺序）下用 `8fbac4b1` 的 sla 重跑（`E/logs/sweep-treg-r8-after.tsv`，无策略，`sweep.sh treg-r8-after`），对照 `treg-r4i3-after-{0,1}.tsv`（`E/treg_cmp.py`）：rc 0 → 非 0：∅；失败计数增长：∅；`test_unit_decl_http_proxy_core`、`test_unit_reg2_proxy` 由败转过；`reg2_net_sys` 3 过 11 败 → 7 过 7 败（剩余 7 个均为无策略下的 fs 拒绝）。比较器标出的 3 个「新失败名」（`extern_tls_config` / `extern_tls_shaped` / `reg2_net_sys`）都是基线 tsv 把失败名列表截断在 300 字符造成的（新 sweep 截断在 400），失败计数前后相同（6/5、1/17）或减少。注意基线是旧 sa_std 下的读数，所以这是「旧二进制 + 旧 sa_std」对「新二进制 + 新 sa_std」，不是只隔离 `8fbac4b1`。据此推送 `8fbac4b1`（第九轮）。
- **SA 层健全性缺口（开放，未修）**——最小复现 `E/wip/r8-phi/phi3.sa`（`E/bin/r7b/sa`，`E/wip/r8-phi/phi3-run-r7b.txt`）：
  ```
  @mk(out: ptr) -> ptr:          ; 原样返回一个按值 ptr 参数
      return out
  @phi_mix2(take: u8) -> u64:
      s = stack_alloc 24
      a = call @mk(s)              ; 校验器：a 是新鲜的拥有者（Active）
      br take -> L_ONE, L_TWO
  L_ONE:  !a ; a = alloc 24 ; jmp L_JOIN
  L_TWO:  jmp L_JOIN
  L_JOIN: !a ...                   ; 接受；原生代码在 L_TWO 路径上 free(栈地址)
  ```
  `sa check` 通过；`sa test`：straight / phi taken 通过，phi not taken `free(): invalid pointer`（signal 6）。两层原因：(1) 校验器把任何 `-> ptr` 调用结果当新鲜拥有者，不知道被调者返回的是它的（栈）参数——两条路径在汇合点都是 Active（`mergeJoinMask(1, 1)`）；(2) 原生后端的 `is_malloc` 按线性指令顺序、与路径无关，`L_ONE` 的 `alloc` 之后，`L_JOIN` 的释放在所有路径上都发 `free`。直线形状没有崩溃只是因为 LLVM 内联后删掉了对 alloca 的 free，不是因为它被证明安全。
  - fail-before 单元用例已写好但未提交（没有修复就不能提交一个失败的门禁）：`E/wip/r8-phi/tests_phi_provenance.zig`（在 `c856e16f` 上 1 败、对照 1 过，`E/logs/r8-phi-before.log`）。
  - 修复设计（未实施）：被调者返回摘要（「返回第 i 个参数 / 返回非拥有指针」），调用方把这类结果标为非拥有（视图 / raw），从而 `!a` 只结束视图、汇合「拥有者 vs 非拥有者」报 PhiStateConflict；后端对「既有 malloc 定义、又有非 malloc 定义」的寄存器改用逐路径的所有权位（或干脆拒绝）。须对默认语料逐文件验证新拒——SLA 的 `__sret` 变体全部「返回自己的参数」，摘要必须把它们判为非拥有，否则默认语料会大面积新拒。

### R8.5 sla 的 sa_std 解析顺序：此前所有 sa_plugin_sla 读数用的是旧 sa_std（sa_plugin_sla `ec2b4b33`）
- 发现：`resolveSaStdImport` 先在每一级祖先目录找 `sa_std` 与 `sci/sa_std`，之后才看 `SA_STD_DIR` / `SCI_ROOT`。沙箱里 `/workspace/work/sci`（`f28c8085`，比候选分支落后 543 个提交）恰好是 `/workspace/work/spsla-stage2` 的兄弟目录，于是**在 `/workspace/work` 下运行的每一个 sa_plugin_sla 测试都从旧 sci 读 sa_std**，而运行时库来自 `SCI_ROOT=sci-stage2`。两棵 sa_std 有 17 个文件不同、2 项只在新树中（`alloc/vec.sa`、`core/cell/arc.sa`、`core/ptr/ptr.sa`、`crypto/ct.sa`、`db/core/{mysql_client,postgres}.sai`、`db/probes`、`db/storage/plugin_sqlite.sa`、`encoding/json_dom_sa.sa`、`http/server/http_server.sai`、`http/url.sla`、`io/file/fs.sai`、`io/io.sai`、`net/{tls_client,ws_client}.sai`、`os/process.sai`、`sse.sla`、`status.sla`、`string/string/string.sai`）。只在新树里存在的文件（如 `net_info.sla`）才落到 `SCI_ROOT`，形成新旧混用。
- 受影响的历史读数：第一至第七轮所有在 `/workspace/work/spsla-stage2` 内运行的 `sla test` 读数——G2 门禁、`treg-r4i3-*` 137 文件宽回归、R6.4 被别名掩盖的失败清单、`sweep-spsla-cand-*`。第七轮的 `3975370c` 已改为从 `/tmp` 副本运行验证。
- 修（`ec2b4b33`，`src/plugin_imports.zig`）：顺序改为 `SA_STD_DIR` → 项目自己的祖先 `sa_std`（vendored std 或 sci 树本身）→ `SCI_ROOT` → 祖先 `sci/sa_std` 猜测 → 旧的兜底。顺带修了 `SA_STD_DIR` 字符串的泄漏。单元用例（过滤 `sa_std import`）：旧顺序 1 过 1 败（陈旧的兄弟树胜出，`E/logs/spsla-ut-r8-resolver-before.log`）→ 新 2 / 2（`E/logs/spsla-ut-r8-resolver-after.log`）。
- 复查：`decl_sse_http` 3 / 3（`/tmp` 与仓内两种运行方式）；`reg2_net_sys` 用正确 sa_std 重读（R8.4）；137 文件宽回归在正确 sa_std 下重跑（R8.4「宽回归」）。1019 文件全量对照未跑（R8.8）。

### R8.6 strict 首拒因分布（默认接受的 1935 + 默认即拒 57 = 1992）

| 首拒因 | `d0d66bb0`（r5b） | `d5404975`（r7a） | `c856e16f`（r7b） |
|---|---|---|---|
| permit:branch_contract | 0 | 1054 | 1101 |
| permit:loop_invariant | 0 | 202 | 202 |
| permit:result_binding | 0 | 191 | 191 |
| permit:constant_use | 122 | 124 | 124 |
| permit:declaration | 127 | 127 | 79 |
| permit:scalar_contract | 0 | 74 | 74 |
| permit:formal_effect | 0 | 63 | 63 |
| permit:local_producer | 0 | 46 | 46 |
| error[UndefinedMacro] | 42 | 42 | 42 |
| permit:direct_call | 0 | 33 | 34 |
| permit:explicit_terminator | 1685 | 20 | 20 |
| error[UnknownRegister] | 5 | 5 | 5 |
| error[ForbiddenSyntax] | 3 | 3 | 3 |
| error[MemoryLeak] | 2 | 2 | 2 |
| error[InteriorPtrEscape] | 1 | 1 | 1 |
| error[CapabilityMismatch] | 1 | 1 | 1 |
| error[StackEscape] | 1 | 1 | 1 |
| error[UseAfterMove] | 1 | 1 | 1 |
| permit:empty | 1 | 1 | 1 |
| error[PhiStateConflict] | 1 | 1 | 1 |
| ACCEPT（strict 准入） | 0 | 0 | 0 |
| TOTAL | 1992 | 1992 | 1992 |

解读：`d5404975` 让 1665 个文件越过 explicit_terminator，绝大多数落到下一道门——一般分支（branch_contract，当前计划只认「单标量参数 + 至多一个堆令牌 + 两后继」的分支形状）、循环不变式、结果绑定。`c856e16f`（含 `bf615a6f` 项 2b）上 declaration 127 → 79：48 个只因可失败 extern 头被拒的文件越过 declaration，其中 47 个落到 branch_contract（1054 → 1101），1 个落到 direct_call（33 → 34）；其余各行与 r7a 相同。r7b strict 跑完 1992 / 1992，858 s（`E/logs/pdrive-r7bstrict.log`，`E/slacorpus/strict-dist-r7b.txt`）。 **准入仍 0 / 1935。** strict 的工作量随程序形状数增长这一判断（诊断 §10.3）继续成立：每个新门都只把文件推到下一个门。

### R8.7 推送与远端
第九轮 `git ls-remote`（2026-12-16 15:4x CST）：
- sci `refs/heads/stage2-hark-candidate-20261215` → `c856e16f5d43f38e298ef9ccd5b048f14dddd9d4`（代码头；本节所在的文档提交在其上，见最终 ls-remote）。
- sa_plugin_sla `refs/heads/stage2-hark-fix-20261215` → `8fbac4b1aed94ef3b7688db9cf8caaf29bca5fff`（`ec2b4b33..8fbac4b1`，快进，无强推）。
- 上游 `layola13/*` 只读，未推送；未触碰 main / master。

### R8.8 如实开放 / 阻塞（第八轮末）
1. **SA 健全性缺口（R8.4）**：经调用洗过的栈指针被当作拥有者、汇合后释放被接受、原生 `free` 栈地址。开放，设计见 R8.4；sa_plugin_sla 已知的触发形状已消除。优先级最高。
2. **strict 准入 0 / 1935**；新首拒因 branch_contract 1101（r7a 1054），constant_use 124。项 3（constant_use）本轮未动：正确的修法是给「只读点名常量」建计划（常量是只读静态数据，读 / 以只读借用传给只读叶可证明安全，任何写、move、release 仍拒），需要和 ExitPlan / 交接哈希一起设计，不是删门。
3. **sa_plugin_sla 1019 文件全量新旧对照**未跑：串行每文件 10–60 s，单个二进制估计 3–6 h，本轮预算放在 R8.3 / R8.4 的内存安全修复与文档上。在跑之前，R6.4 的被掩盖失败清单只能视为「在旧 sa_std 下的读数」。
4. **thread_pool 跨线程 `task::poll` 永不 Ready**：本轮未动（诊断 §10.2）。
5. **项 1 可失败借用 strict 许可**：本轮未动，设计 `E/wip/item1-fallible-borrow-design.md`。
6. 运行时其余 10 处 `parseFromSlice` 默认借用未审计（R8.3）。
7. 测试运行器 fs / time 默认策略：待上游决定（`reg2_net_sys` 无策略 7 / 7 败皆因此）。

## R6. 第五 / 第六轮（2026-12-16 11:xx – 2026-12-16 13:5x CST）— e7dd543d 之后的全部变化

本节置于最前，覆盖 `e7dd543d`（R4 文档）之后的一切：sci `e8cacadb`、`d0d66bb0`，sa_plugin_sla `30a02889`、`73b36144`，以及两项阻塞（strict 项 4 `L_ENTRY`、项 1 可失败借用）。本节的「项 N」沿用第五轮简报编号（项 1 = 可失败借用读，即 §0 的「项 2」；项 2a = extern 头声明计划；项 3 = match/select 臂内 `return` 泄漏；项 4 = `L_ENTRY` 入口标记）。时间 CST；`git log` 为 UTC。

### R6.0 一句话结论
- 新关：strict 项 2a（`e8cacadb`）、sa_plugin_sla match/select 臂内 `return` 泄漏（`30a02889`）、**panic 退出码别名**（`d0d66bb0`，native panic 码 ≡ 128 mod 256 时退出 0、`sa test` 把它读成通过）。
- `d0d66bb0` 揭示了此前被别名掩盖的真实失败（R6.4 清单），其中 `test_unit_async_thread_pool` 的 3/3「通过」是假象：有界版与 `task::poll` 版在新 sci 上都 `panic 9600`（R6.5）。
- 阻塞：项 4 `L_ENTRY`（两次尝试，均未提交）、项 1 可失败借用（设计 400–700 行，未实施）。
- **strict 准入仍为 0 / 1935**，这一点没有变。

### R6.1 sci `e8cacadb` — 项 2a：无体 extern 头的免认领计划
- 改动：`src/verifier/text_effects.zig` +12，`src/verifier/text_schedule.zig` +99/−5。`@extern` 头选一个 bodiless ExitPlan：无事件、无收据、无本地终结，永不作接收者或链接目标；walk 让它空闲，只含此类头的 worker 段不记终结，commit 检查类型化头无变化。仍在 strict 之外：只有 extern 的模块、可失败 extern、重复 extern 头（同一 `.sai` 引入两次）、以及任何调用 extern 的点。
- 前 / 后：新单元用例在 `12aa3d0c` 上失败（`E/logs/r4-bodiless-before.log`：2 过 1 败 `TestExpectedEqual`），后 4 套单元 579 / 19 / 580 / 580 全过（`E/logs/unit-r4bodiless3-*`）。
- 一次被门禁拦下的版本：v1（`1e307b7e`，未推送）默认语料 3 个新拒（文件 1677 / 1747 / 1750，`E/logs/cmp-r4bodiless-v1-3newrej.txt`），根因是同一 `.sai` 重复引入的 extern 头；v3 把重复头留在 strict 之外后新拒归零。
- 门禁：ReleaseFast rc=0，827 s（`E/logs/build-r4bodiless3.log`，`dirty=0`）；默认语料 1935 / 57，逐文件差异 0，新拒 ∅（vs `12aa3d0c`，`E/logs/cmp-r4bodiless3.txt`，675 s）；strict 855 s。
- strict 首拒因分布（`E/slacorpus/strict-dist-r4bodiless3.txt`）：

| 首拒因 | `12aa3d0c` | `e8cacadb` |
|---|---|---|
| `MissingStrictTextPermit (explicit_terminator)` | 434 | **1685** |
| `MissingStrictTextPermit (declaration)` | 1500 | **127** |
| `MissingStrictTextPermit (constant_use)` | 0 | **122** |
| `MissingStrictTextPermit (empty)` | 1 | 1 |
| 默认即拒的错误类（UndefinedMacro 42、UnknownRegister 5、ForbiddenSyntax 3、MemoryLeak 2、StackEscape / UseAfterMove / PhiStateConflict / CapabilityMismatch / InteriorPtrEscape 各 1） | 57 | 57 |
| **准入（默认接受的 1935 中）** | **0** | **0** |

  解读：1373 个文件越过了 declaration 门，随即落到下一道门（主要是 explicit_terminator，其次是点名字符串常量的 `constant_use`）。准入率没有提高。

### R6.2 sa_plugin_sla `30a02889` — 项 3：match / select 臂内 `return` 退役臂内临时值
- 根因（match）：scrutinee 是拥有的临时值（call / match / if 结果）时，臂内 `return` 在合并标签之前离开函数，而外壳在合并标签处才退役（REG2-D3）→ `MemoryLeak: live registers remain at function exit`。修：codegen 维护一个打开的拥有型 scrutinee 外壳栈，`return` 路径从内到外释放，永不释放被返回的寄存器；嵌套函数体从空栈开始。
- 根因（select）：臂内 `return` 跳过了合成 `__sel` handles / ops / slots 数组的块出口退役（检查器看不到这些 let）。修：lowerer 把它们追加到臂体内所有可达 `return` 的清理列表；recv 臂绑定别名到槽区时保留槽数组。
- 测试（`26f74e33` 上失败 → 后通过，`E/logs/r4i3-newtests.txt`）：`tests/test_unit_match_arm_return_scrutinee_shell.sla` rc=1 `MemoryLeak` → 6/6；`tests/test_unit_select_arm_return_retires_arrays.sla` rc=1 `MemoryLeak` → 4/4。
- 宽回归（137 文件，`E/logs/treg-r4i3-{before,after}-{0,1}.tsv`）：无 rc 0→1，先前能编译的文件失败集无增长。5 个文件结果变化：
  - 3 个转为通过（R4.4 列为既有泄漏的三项均关）：`test_unit_def_xlvi_chan_select_text` 2/2、`test_unit_go_select_tail` 2/2、`test_unit_text_mpsc_channel_destructure_drop` 1/1。
  - 2 个由「编译期 MemoryLeak」变为「能编译、运行有失败」——**不是回归，是此前被编译错误挡住的既有运行失败露出**：
    - `test_unit_fallible_extern_payload_direct`：1 过 2 败。
    - `test_unit_reg2_net_sys`：无策略 3 过 11 败（panic 25308 / 25313 / 25322 / 25329 / 25351 / 25352 / 25364 等）；`SA_POLICY_ALLOW_ALL=1` 下 9 过 5 败（`E/fsprobe/reg2-policy.txt`）。
  - fs 策略解释：`sla test` 运行器默认不授予 fs / time 能力；在基线二进制上用探针 `E/fsprobe/test_fsprobe.sla` 同样读到 fs 拒绝（`E/fsprobe/probe-baseline.txt`），所以无策略下的大部分失败是运行器策略造成的，与 `30a02889` 无关。
  - 允许全部策略后仍失败的 5 个是 `reg2_net_sys` 的**真实缺陷**：1 个 `panic 25329`、3 个 SIGSEGV、1 个 SIGABRT。未修，列入开放。
- `tools/run_diag_checks.sh`：59 过 / 3 败（同 3 个既有 workspace 文案检查），无新败。

### R6.3 sci `d0d66bb0` — panic 退出码别名；`sa test` 不再把 panic 读成通过；时钟被拒时说一次
- 发现过程：`test_unit_async_thread_pool` 无策略挂起，`SA_POLICY_ALLOW_ALL=1` 下 3/3「通过」。两种读数都错。
- 三处修改（`src/emit_llvm_llvmc_shim.c`、`src/test_result.zig`、`src/runtime/sa_std/time.zig`）：
  1. llvmc 原生 panic 退出码原为 `code + 128` 截断到 8 位 → 凡 `code ≡ 128 (mod 256)` 的 panic 退出 0（`panic(9600)`：9600+128 = 9728 = 38·256）。现为 `128 + (code & 0x7f)`，与解释器、Zig 降级器一致，永不为 0。
  2. `sa test` 以前把退出 0 判为通过，即使 stderr 有 PANIC；现在 panic 一律判失败。
  3. 无策略授予 time 时 `sa_time_instant_ns / unix_s / unix_ms` 静默返回 0；现在每进程首次被拒时在 stderr 打一行 `[sa-policy] time denied`，值仍为 0（策略不变）。
- 测试 fail-before / pass-after：
  - `tests/panic_exit_status.sh`：前（`e8cacadb` 二进制，`E/logs/panic-exit-before.txt`）FAIL p9600（解释器 128 / 原生 0）、FAIL p9601（129 / 1）、FAIL alias（`sa test` rc=0）、FAIL time（诊断 0 次）；后（`E/bin/r5b/sa` = `d0d66bb0`，`E/logs/panic-exit-after.txt`）PASS p9600（128 == 128）、PASS p9601（129 == 129）、PASS alias（rc=1）、PASS time（1 次），脚本 rc=0。
  - `src/test_result.zig`「a panic that exited 0 is still a failure」：前 8 过 1 败（`E/logs/unit-tr-before.log`），后 9/9（`E/logs/unit-tr-after.log`）。
- 门禁：4 套单元 579 / 19 / 580 / 580，失败集 ∅；ReleaseFast rc=0，1323 s（`E/logs/build-r5b.log`，`head=d0d66bb0`，`dirty=0`）；默认语料 1935 / 57，逐文件差异 0，新拒 ∅（vs `e8cacadb`；rc=124/127 行 0；800 s，与 sweep 并发）（`E/logs/cmp-r5b.txt`）；strict 0 / 1992（默认接受的 1935 全部拒），首拒因分布与 `e8cacadb` 逐类相同、逐文件差异 0（`E/logs/cmp-r5bstrict.txt`，701 s）（`E/slacorpus/strict-dist-r5b.txt`）。
- 推送：默认语料门禁通过后推送，`git ls-remote` → `d0d66bb0742837f15cea19d788f1d92dd69aca94 refs/heads/stage2-hark-candidate-20261215`。

### R6.4 `d0d66bb0` 揭示的、此前被别名掩盖的失败（前通过 / 后失败）
方法：`E/sweep.sh` 逐文件串行运行（无策略，sci 为 `sa test`，sa_plugin_sla 为 `sla test`），前读数为 `e8cacadb` 二进制（`E/logs/sweep-sci-before.tsv`、`E/logs/sweep-spsla-cand-before.tsv`），后读数为 `d0d66bb0` 二进制（`E/logs/sweep-sci-after.tsv`、`E/logs/sweep-spsla-cand-after.tsv`）。对照表：`E/logs/masked-failures-r6.tsv`。

| 仓 | 文件 | 用例 | 前（`e8cacadb`） | 后（`d0d66bb0`） | 后读数 panic 码 / 退出码 | 判定 |
|---|---|---|---|---|---|---|
| sci | tests/unit_framework/std_num_macro_surface.sa | sa_std num nonzero narrow and platform macros | PASS（rc=0） | FAIL（rc=1） | panic 128（`L_FAIL_I8_SIGN`，:2253）→ 退出码 128；旧映射 (128+128)&0xff = 0 | 被掩盖的真实失败：i8 sign 宏检查不成立 |
| spsla | tests/test_unit_decl_sse_http.sla | decl sse http feed refused surfaces error | PASS | FAIL | panic 66432 → 退出码 128；旧映射 66560&0xff = 0 | 被掩盖的真实失败（同文件另 2 例前后均败：panic 66413 / 66427） |
| spsla | tests/test_unit_async_thread_pool.sla | async future moves across thread and resumes / async task pool two threads plus main / async task pool four threads plus main | PASS 3/3（前读数为当时工作树的 task::poll 版） | FAIL 0/3 | 工作树 `73b36144` 有界版：无策略 panic 9601（退出码 129）；ALLOW_ALL 下 panic 9600（128）；task::poll 版同样 panic 9600（`E/tpool/r7/run-d0d66bb0.txt`）；旧映射 9728&0xff = 0 | 被掩盖的真实失败（R6.5） |

覆盖范围与判读规则：
- sci：`E/sci-test-list.txt` 全部 662 个文件逐个 `sa test`；非零 rc 文件 59（前）→ 60（后），唯一新增即上表第 1 行；没有任何文件由失败变通过或失败集变化（`E/logs/masked-raw-r6.tsv`）。
- sa_plugin_sla：只跑了别名候选 `E/spsla-alias-candidates.txt` 36 个文件（按「panic 码 ≡ 128 mod 256 的路径」预筛）；**全量 1019 个文件（`E/spsla-test-list.txt`）本轮预算内未跑**，所以 sa_plugin_sla 侧清单可能不完整。
- 判读：旧映射 `(code + 128) & 0xff` 只在 `code ≡ 128 (mod 256)` 时为 0，所以「真被掩盖」的失败必须在后读数里出现这样的 panic 码；上表 3 项都满足。`test_smoke1_fs.sla` 在差异脚本里出现 2 行（`sa_fs_file_close` 等），核对后为假阳性：前后均 rc=1，其后读数中唯一退出码 128 的用例是 panic 51200（≡ 0 mod 256，旧映射同为 128，前后都是失败），差异来自前读数失败名列被截断到 400 字符（`E/logs/masked-test_smoke1_fs-after.log`）。

这些都是**真实的既有失败**，不是 `d0d66bb0` 引入的：它们以前 panic 时退出码恰好是 0（或 `sa test` 忽略了 stderr 的 PANIC），被读成通过。

### R6.5 sa_plugin_sla `test_unit_async_thread_pool` — 根因与当前状态
- 第一层（已关）：无策略时时钟恒 0 → 纯时间驱动的轮询永不结束（挂起）。`73b36144` 把 block_on 循环同时以 4000 次轮询为界，零时钟 `panic 9601`，预算耗尽 `panic 9600`；`d0d66bb0` 让运行时在时钟被拒时打一行诊断。
- 第二层（已关）：`panic 9600` 的原生退出码是 0，所以 `SA_POLICY_ALLOW_ALL=1` 下 3/3「通过」是假象（R6.3）。
- 第三层（**开放，真实缺陷**）：`FUTURE_READY_POLL_STATE` 读的是 ReadyFuture 的状态字，而带 `future::defer_ready` await 的 `async fn` 返回的是状态机，没有东西驱动它，所以永不 Ready（计数驱动的 `PANIC 9900` 早就是真实读数）。改用 `task::new` / `task::poll` 驱动的版本（`E/wip/thread_pool-taskpoll.sla`）在 `e8cacadb` 上「3/3 通过」，在 `d0d66bb0` 上同样 `panic 9600`、3 败——那个 3/3 也是别名假象。
- 新 sci 实测（`E/tpool/r7/run-d0d66bb0.txt`）：

| 版本 | 无策略 | `SA_POLICY_ALLOW_ALL=1` |
|---|---|---|
| 有界（`73b36144`） | 0/3，`panic 9601` ×3，退出码 129，`time denied` 诊断 | 0/3，`panic 9600` ×3，退出码 128 |
| `task::poll`（未提交） | 0/3，`panic 9600` ×3 | 0/3，`panic 9600` ×3 |

- 处理：`task::poll` 版**没有**真正通过，按规则不提交（保存在 `E/wip/thread_pool-taskpoll.sla`）；sa_plugin_sla 工作树已还原该文件。`73b36144` 只改测试（把挂起变成快速、可读的失败），已推送（R6.7）。跨线程移动后 async 状态机不前进的原因未查明，列为开放。

### R6.6 阻塞项（未提交任何代码）
**项 4 `L_ENTRY` 入口标记挡住 strict 计划**（`E/wip/item4-BLOCKED.md`）
- 尝试 A：在 flattener 丢弃未被引用的入口标签（`E/wip/0001-flattener-drop-an-unreferenced-entry-label-after-a-f.patch`，本地提交 `abe1cb15`，未推送、已 reset）。4 套单元全绿（19 / 582 / 582 / 581，更新了 3 个 flattener 计数测试并重映射 `FunctionSig.entry_inst_idx`），但 ReleaseFast 构建失败：sa_std `growvec.sa` 的 `sa_mem_set` → `UnknownRegister val`（`E/logs/build-r5.log`）。
- 根因：校验器 `collectMetadata`（`src/verifier/collect_metadata.zig` ~96–200，`.label => symbols.intern(...)`）按指令顺序从原始文本重新 intern 符号，而操作数携带的是 flattener 的符号 id。flattener 已 intern 标签名之后再丢弃该标签指令，后续所有 id 偏移 1 → 下一个函数的形参解析到错误 id。**最小复现**：两个函数、第一个带 `L_ENTRY:`（`/tmp/i4/v.sa` 探针，zig 探针打印 `TRAP unknown_register 1007`）。
- 尝试 B：只在校验器侧规范化（`E/wip/item4-entry-marker-wip-r5.diff`）。新 strict 用例 `MissingTextValueDelta`（text_schedule 单元）失败：value-delta / ledger 消费者同样以标签位置为键。
- 正确做法需二选一：flattener 在 intern 之前丢弃（要在展开后的体上前看标签引用），或让校验器不再依赖 intern 顺序。两者都不小。工作树已还原到 `d0d66bb0`（干净）。其它草稿：`E/wip/item4-flattener-{wip,v2,v3}.diff`、`E/wip/item4-entry-marker-wip.diff`。

**项 1 可失败借用读的 strict 许可**（`E/wip/item1-fallible-borrow-design.md`，`E/entry/fbok.sa`）
- 今天被拒的原因：`ExitPlan.choose` 把所有 `return_fallible` 声明送进 `fallibleDomain`（`text_effects.zig` ~3930），它只认 (heap,drop) 对 + 一个实参为标量形参的 call / `?` 对。
- 需要改的 6 层（每层都要 fail-before / pass-after 单元用例）：Receivers（`pointerFormal` / `readProof` / 收据表加 `fallible` 读边）；选择（被调者 `.receive{read_offset, fallible}`、调用者 `.send` Link 带 `fallible = {question_at, payload_slot}`）；`obligation()`；`ExitCoverage.advance` 的 `.question` 臂（现硬连 `plan.adjacent`）；路由（`route(.success_or_early_exit)` 只接受 `.scalar_unwrap`）；commit（strict 收尾循环、Handoff、`stableDispositionSite`）。估算 400–700 行，本轮未实施。须保持拒的反例：`?` 先于 `!`、双 `!`、被调者非只读叶、伪造收据、非可失败被调者配调用者 `?`。

### R6.7 推送与核头（`git ls-remote`）
- `janssenthomasx/sci` `stage2-hark-candidate-20261215`：`e8cacadb` → `d0d66bb0742837f15cea19d788f1d92dd69aca94`（本轮推送，默认语料门禁之后）→ 本文档提交（见文末 / 最终报告）。
- `janssenthomasx/sa_plugin_sla` `stage2-hark-fix-20261215`：`30a02889` → `73b3614447644f9d809be84cc21f6557907a9421`（本轮推送）。`task::poll` 版未提交。
- 两仓均为 fast-forward，未动 main / master，未 force；上游 `layola13/*` 只读。

### R6.8 全轮逐项总表（commit、前 / 后、门禁）

| 轮 | 项 | 仓 / 提交 | 状态 | 前 | 后 | 门禁（单元 / 默认语料 / strict / 推送） |
|---|---|---|---|---|---|---|
| 1 | P0-A/B SA 兜底：同一容器槽两次交给 owning 形参 | sci `f48ab381` | 本面已关 | `p0a_*_twice` check ok，运行 double free rc=134 | `UseAfterMove` | 567/19/562/562 ∅ / 1935/57 新拒 ∅ / 0/1992 / ✅ |
| 1 | P1-A `map→collect` | spsla `c37d1ba4` | 本面已关 | build `CodegenError` | 4/4 | — / — / — / ✅ |
| 1 | P1-B 顶层 `const String` | spsla `b059b539` | 本面已关 | 打印空、`&NAME` 构建失败 | `abc 3`、3/3 | — / — / — / ✅ |
| 1 | P1-B `String ==/!=` 比头指针 | spsla `81bfd37b` | 本面已关 | 2/4（panic 7701/7731） | 4/4；12 文件失败名集逐行相同 | — / — / — / ✅ |
| 2 | strict 首次原生发射凭证 | sci `f5e3f23e` | 已关 | 3 个新测试失败 | `EmitCredential` + 具体 `VerifyOk` | 576/19/577/577 ∅ / 1935/57 差异 0 / 0/1992 / ✅ |
| 2 | strict 惰性常量前置门 | sci `51397067` | 已关 | 有 `@const` 即拒（1863 文件卡此） | 惰性常量放行，点名落 `constant_use` | 577/19/578/578 ∅ / 1935/57 差异 0 / 0/1935 / ✅ |
| 2 | `?` 早返回泄漏（默认模式） | sci `324ee4b8` | 已关 | malloc 1000 / free 0 | `EarlyReturnLeak`；合法形 1000/1000 释放 | 578/19/579/579 ∅ / 1935/57 差异 0 / 0/1935 / ✅ |
| 2 | G2：宏 / `unwrap` / const 按值多次取用 | spsla `f679695e` | 本面已关 | 诊断 6 FAIL / 2 PASS | 9/9；203 文件 check 0 差异 | — / — / — / ✅ |
| 3 | C 后端丢 `?` 错误路径 | sci `6e43dddc` | 已关 | build-c 与 llvmc 错误路径不同 | 一致 | 578/19/579/579 ∅ / 1935/57 差异 0 / — / ✅ |
| 3 | llvmc 常量操作数（`constuse.sa`） | sci `c802cabe` | 已关 | llvmc `emit body failed op 4` | 原生 rc == run rc | 同上 / 同上 / — / ✅ |
| 3 | P0-C SA 层：浅副本后 `transfer` | sci `38308619` | 本面已关 | check ok | `UseAfterMove` | 同上 / 同上 / — / ✅ |
| 3 | P0-E aarch64 `sa_task` 上下文（`PANIC 60911`） | sci `1f200008` | 已关 | 任务测试 1 过 45 跳 | 46/46 | 同上 / 1935/57 差异 0 / — / ✅ |
| 3 | P0-C clone 形状守护 | spsla `9e8489c5` | 守护 | 前后均过 | 加测试 | — / — / — / ✅ |
| 3 | P0-E `mem::forget` 解构 mpsc 别名 | spsla `26f74e33` | 已关 | `MemoryLeak 1012` | 3/3；diag 58/4 → 59/3 | — / 50 文件 0 差异 / — / ✅ |
| 4 | P0-C `p0c_shallow_take` | sci `12aa3d0c` | 已关 | check ok | `UseAfterMove` | 578/19/579/579 ∅ / 1935/57 差异 0 / 0/1935 / ✅ |
| 5 | strict 项 2a extern 头免认领计划 | sci `e8cacadb` | 已关（面） | 新单元 1 败；declaration 1500 | 579/19/580/580；declaration 127 | ∅ / 1935/57 差异 0 / 0/1935 / ✅ |
| 5 | match / select 臂内 `return` 泄漏（项 3） | spsla `30a02889` | 已关 | 2 新测试 `MemoryLeak` | 6/6、4/4；3 既有泄漏文件转过 | — / 137 文件无 0→1 / — / ✅ |
| 5/6 | panic 退出码别名 + `sa test` + 时钟拒绝诊断 | sci `d0d66bb0` | 已关 | panic_exit_status 4 FAIL；test_result 1 败 | 4 PASS；9/9 | 579/19/580/580 ∅ / 1935/57 差异 0 新拒 ∅ / 0/1935，分布不变 / ✅ `d0d66bb0` |
| 5/6 | thread_pool 测试：有界 block_on | spsla `73b36144` | 测试改动（挂起 → 快速失败） | 无策略挂起 300 s | 9601 / 9600 快速失败（真实） | — / — / — / ✅ `73b36144` |
| 5 | strict 项 4 `L_ENTRY` | — | **阻塞** | — | 两次尝试未提交 | — |
| 5 | strict 项 1 可失败借用读 | — | **阻塞** | `fallible_contract` 拒 | 设计 400–700 行 | — |

### R6.9 如实开放 / 阻塞清单（替代 R3.5）
1. **strict 准入 0 / 1935**（`e8cacadb` 实测，`d0d66bb0` 复测见 R6.3）。首拒因 explicit_terminator 1685 / declaration 127 / constant_use 122 / empty 1。没有任何文件通过 strict。
2. **strict 项 4 `L_ENTRY`**：阻塞（R6.6），需 flattener 前看或校验器去 intern 顺序依赖。
3. **strict 项 1 可失败借用读**：阻塞（R6.6），未实施。
4. **`test_unit_async_thread_pool`**：async 状态机跨线程不前进，`panic 9600`（真实），开放。
5. **R6.4 列出的此前被掩盖的失败**：均为既有真实失败，逐个未查。
6. **`test_unit_reg2_net_sys` 真实缺陷**：允许全部策略后仍 5 败（panic 25329、3 × SIGSEGV、1 × SIGABRT）；`test_unit_fallible_extern_payload_direct` 1 过 2 败。
7. **测试运行器 fs / time 策略**：`sla test` / `sa test` 默认不授予 fs / time，依赖它们的测试在无策略下必败；`d0d66bb0` 只让时钟拒绝可见，没有改策略。是否给测试运行器默认授予只读 fs / time，属于策略决定，开放。
8. 其余沿用 R3.5 / §4：SLA 前端提取链 / 闭包 / `unwrap_or`、P1-C/D、P2-*、minims 不在沙箱、上游 main 在 Zig 0.17 不能构建、宿主 aarch64。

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
