# sci 第二阶段（strict-text）诊断 — 2026-12-15

- 作者：Hark（代 janssenthomasx 执行），写于 2026-12-15 23:15 CST 起，数值在 2026-12-16 00:00 CST 前后补齐（见各节「读数时间」）；2026-12-16 02:4x CST 按第二轮结果更新 §1.3、§1.4、新增 §1.6、§2、§5、§8（第二轮逐项读数见结果文档 §0）。
  - 第二轮提交：`f5e3f23e`（项 1）、`51397067`（项 3）、`324ee4b8`（项 4）；sa_plugin_sla `f679695e`（G2）。
  - 第三轮（2026-12-16 09:00 – 11:xx CST）提交：sci `6e43dddc`（C 后端 `?`）、`c802cabe`（llvmc 常量操作数）、`38308619`（P0-C SA 层 transfer）、`1f200008`（aarch64 sa_task，解 `PANIC 60911`）；sa_plugin_sla `9e8489c5`（P0-C clone 守护测试）、`26f74e33`（P0-E `mem::forget` 别名）。逐项读数见结果文档 §R3；本文 §1.6、§8 已按第三轮更新，新增 §9。
  - 第四至六轮提交：sci `12aa3d0c`（P0-C `p0c_shallow_take`）、`e8cacadb`（strict 项 2a 无体 extern 头）、`d0d66bb0`（panic 退出码别名 / `sa test` 判定 / 时钟拒绝诊断）；sa_plugin_sla `30a02889`（match / select 臂内 `return` 泄漏）、`73b36144`（thread_pool 测试有界化）。阻塞：strict 项 4 `L_ENTRY`、项 1 可失败借用读。逐项读数与全轮总表见结果文档 §R6；本文 §8 已按第六轮重写，新增 §10。
- 载体：本仓分支 `stage2-hark-candidate-20261215`（fork `janssenthomasx/sci`）。
  - `ac1f9f29` = 上游 `layola13/sci` main 头（2026-12-15 读取）。
  - `d6d895b2` = dot 分支头 `dot-sci-read-trajectory`（最后提交 2026-12-15 19:38:28 CST）。
  - `86be567b` = 合并提交（2026-12-15 21:30:32 CST），父 `ac1f9f29` + `d6d895b2`。
  - `f48ab381` = 本轮 SA 层修复（2026-12-15 22:50:51 CST），`src/verifier/slot_double_move.zig`。
- 宿主：Linux **aarch64**（链接器报 `/usr/lib/gcc/aarch64-linux-gnu/14/.../crt1.o`），2 核 7 GiB，Zig 0.17.0（`/workspace/tools/zig-0.17.0-nosve`），LLVM 14。dot 文档里的读数是 x86-64 宿主，两边读数不可直接合并。
- 全部原始证据：`/workspace/work/stage2-evidence/`（下文简称 `E/`）。
- 漏洞与性能分开写（§2 漏洞/正确性，§3 性能/进度），每条给 file:line + 摘录 + 复现。

---

## 0. 结论先行

1. **第二阶段慢，主因是架构，其次是验证方法，再次是分母不清；切片本身不是主因。**
   - 架构：strict-text 是一套与默认校验器并行的「证明→许可」系统，只在一个入口（原生文本路）收票；每多一种合法形状就要多一种 Requirement 证明。工作量随「程序形状数」线性增长，没有收敛点。
   - 方法：「证不出就拒」只作用于 opt-in 的 `--strict-text`，**不降低生产默认模式的缺陷数**。dot 三天 179 个提交里 0 个提交标题指向简报 P0/P1 家族；P0-A 双取在 dot 头的默认模式下 check ok 且运行时 double free（rc=134）。
   - 分母：23 种 `Requirement.Kind` 是证明种类，不是待关缺陷清单。语料实测：默认接受的 1935 个文件在 strict 下准入 **0** 个，其中 1863 个（96.3%）卡在 Requirement 之前的 `constants` 前置门（§3.3）。没有「做完 N 种即第二阶段结束」的定义。
2. **候选可以并入 main，但只作为「默认模式零新拒 + strict 仍实验性」并入**，并须先过 §5 的最小门禁。理由之一：上游 main `ac1f9f29` 在 Zig 0.17 上**构建失败**（`src/cli/daemon.zig:44`），候选（含 dot `5abfa153`）构建通过。
3. **人员：混合编制最快。** dot 继续 strict-text 但冻结新增 Requirement 种类、先补两族首次发射凭证；召回成员负责 SLA 前端 move 记账（P0-A/B/D，同根、须串行、须设计判断）；CB 机械段做 P1 各面（一面一测、fail-before/pass-after）与语料/反向误拒 harness。
4. **第六轮补充：strict 准入至今仍为 0 / 1935**（每关一道门，文件落到下一道门，§10.3）；另发现门禁本身曾把 panic 读成通过（退出码别名，`d0d66bb0` 已修，§10.1），此前的「通过」读数须按 §R6.4 复核。

---

## 1. 证据清单（命令、rc、摘录）

### 1.1 合并与构建

| 项 | 命令 | rc | 摘录 / 证据文件 |
|---|---|---|---|
| main `ac1f9f29` 构建 | `zig build -Doptimize=ReleaseFast` | 1 | `std/Io/net.zig:1286:23: error: type 'Io.net.Stream.ReadResult' cannot be destructured` … `daemonCommandUnix: src/cli/daemon.zig:301`（`E/logs/build-main.log`） |
| main + 本地补丁（取 dot `5abfa153` 的 daemon.zig） | 同上 | 0 | `secs=1117 local-patch=daemon.zig-from-5abfa153`（`E/logs/build-main2.log`）—— 仅用于对照，未提交 |
| dot `d6d895b2` | 同上 | 0 | `secs=989`（`E/logs/build-dot.log`） |
| 合并 `86be567b` | 同上 | 0 | `secs=913`（`E/logs/build-cand.log`） |
| 修复 `f48ab381` | 同上（清 `.zig-cache zig-out .sa_cache`） | 0 | `secs=982 dirty=0 slot_sha=79bb793a757a238d`（`E/logs/build-fix2.log`） |

`src/cli/daemon.zig:44`（候选，已修）：
```zig
const result = stream.readWithControl(sio.io(), &bufs, &.{}) catch return;
const n = result.data_len;
```
main 同处：`const n = stream.read(sio.io(), &bufs) catch return;` —— Zig 0.17 的 `read` 返回命名 `ReadResult`，不能再当整数用。

dot 分支规模（`git log 5af05ba3..d6d895b2`，merge-base `5af05ba3`）：
- 179 提交，作者全部 `Hwa Boehm`；按日 2026-12-13：35、12-14：108、12-15：36。
- 标题前缀：`verifier:` 113、`docs:` 9、`text:` 7、`cli:` 7、`test(verifier):` 6 …
- `git log --format=%s 5af05ba3..d6d895b2 | grep -ciE "P0|P1|minim|double.?free|use.?after|shallow|macro"` → **0**。
- `git diff --shortstat 5af05ba3 d6d895b2 -- src/verifier src/verifier.zig` → `14 files changed, 18945 insertions(+), 405 deletions(-)`（净 +18540；交接里写的「+18749」本轮未能复现，以此实测为准）。全仓 `47 files, +21412/−620`。
- 新文件行数：`text_effects.zig` 10550、`text_schedule.zig` 3359、`ownership_ledger.zig` 1383、`text_forward.zig` 542。

### 1.2 strict 准入点与入口清单

准入（收票）只有两处，都在原生文本路：
- `src/cli/compile_core.zig:55-58`
  ```zig
  fn borrow(self: *const NativeModule, options: *const CompileOptions) !*const CompileOk {
      try self.admission.requireFor(self.product.flat.instructions, &self.product.verified, options.strict_text);
  ```
- `src/cli/compile_core.zig:416-418`（`consumer == .text_native and options.strict_text != null` 时 `requireFor`）。
- 其它 consumer：`src/cli/compile_core.zig:192` `if (consumer != .text_native and options.strict_text != null) return error.UnsupportedStrictTextMode;`；`src/cli.zig:45-49` 只放行 `check / build_obj / build_exe / build_lib`；`src/cli/types.zig:138` 非 static 库拒。

入口实测（`E/entrypoint-probe.txt`，二进制 = 候选 ReleaseFast）：

| 命令 + `--strict-text` | rc | 结果 |
|---|---|---|
| `sa check lin.sa` | 0 | `check ok … strict_text=true` |
| `sa build-obj lin.sa` | 0 | — |
| `sa build-lib --kind shared` | 1 | `UnsupportedStrictTextMode` |
| `sa build-obj --target x86_64-linux-gnu` | 1 | `UnsupportedStrictTextMode` |
| `sa test` / `run` / `build-js` / `build-c` / `build-wasm` / `build-asm` / `daemon` | 1 | `UnsupportedStrictTextMode` |
| `build-exe perm.sa`（CGU 1 / 2 分片） | 0 | 产物 `x.sa.bc` / `x_cgu_0.o x_cgu_1.o` |
| `build-exe compat.sa`（CGU 1 / 2） | 1 | `MissingStrictTextPermit … (result_binding, flattened instruction index 4)` |

### 1.3 首次发射未验凭证（两族）——第二轮已关（`f5e3f23e`）

> **状态（2026-12-16）：已关。** 两个发射入口改取 `EmitCredential` + 具体 `VerifyOk`；strict 下需本模块许可在 `take()` 时铸的封印（活切片身份 + 值摘要），默认令牌在 strict 下被拒。新测试 3 个旧码失败、新码通过；单元四套失败集 ∅；默认语料 1935/57 新拒 ∅。残留：`build-lib --kind static` 走同一发射入口但未单独写凭证测试（部分）。以下为第一轮原始诊断，保留。

`src/emit_llvm_llvmc/emit_llvmc_internal.zig:44`
```zig
pub fn emitLlvmcInternal(allocator: std.mem.Allocator, verified: anytype, def_dict: ?*const flattener.DefDict, ...
```
`src/emit_llvm_llvmc/emit_llvmc_internal.zig:354`
```zig
pub fn emitLlvmcToArtifacts(allocator: std.mem.Allocator, verified: anytype, def_dict: ...
```
`verified: anytype` 意味着发射端在类型上不要求「本轮许可」；dot 自己的结果文档 `docs/strict-text-stage2-result.zh-CN.md:428` 也写「两族实际首次发射必须各自验证本轮凭证，此节未接」。即 strict 的「拒」只在 `NativeModule.borrow` 一处兑现，发射函数本身不检查。

### 1.4 可失败借用未签发——仍开放；`?` 错误路径泄漏（项 4）已关

> **状态（2026-12-16）：**
> - **项 4（`?` 早返回泄漏）已关**，`324ee4b8`。第一轮复现 `E/repro/p0a_fallible_borrow.sa` 本身在 `?` 之后才 `!parcel`，失败后继直接 `ret`，所有者仍 Active——是泄漏程序。运行证据：原生目标文件 + 失败 extern + malloc/free 计数，1000 次调用 malloc 1000 / free 0（`E/logs/item4-fb1-runtime-before.log`）。修复后默认与 strict 均报 `EarlyReturnLeak`，check / build-obj / build-exe / cgu2 / run / test / build-c 全拒（`E/logs/entry2-item4.txt`）；合法形「先 `!` 后 `?`」仍收，运行 1000/1000 释放（`E/logs/item4-fb5-runtime-after.log`）；单元 577 过 1 败 → 578/19/579/579 全过；默认语料 1935/57、新拒 ∅（vs main、vs 项 3 逐文件差异 0）。
> - **项 2（可失败借用的 strict 签发）仍开放**，未提交代码。目标形状改为 `E/entry/fbok.sa`（先 `!` 后 `?`：默认收、运行无泄漏、strict 仍 `fallible_contract` 拒）。缺的四件（receive plan、`?` 两后继各证恰好一次释放、被调者只读不保留收据、commit 期证据对齐）见结果文档 §0.4。以下为第一轮原始诊断。

- `src/verifier/text_effects.zig:3916-3919`：`fallibleDomain` 注释「This selects a domain; no proof comes from parsing.」
- `src/verifier/text_schedule.zig:1178-1181`：`CheckReadBody` 注释「Nothing here can discharge a path or issue a permit. An unsupported operation is a position with unknown effect.」
- 复现 `E/repro/p0a_fallible_borrow.sa`：默认 `check ok`；strict `MissingStrictTextPermit … (fallible_contract, flattened instruction index 0)`（`E/repro-matrix-v2.tsv`）。

### 1.5 「证不出就拒」≠ 生产少缺陷

`E/repro/ctl_ok.sa`（平凡合法程序）：
```
@main() -> i32:
    v = alloc 8
    store v+0, 7 as u64
    x = load v+0 as u64
    !v
    return 0
```
默认 `check ok`，build+run rc=0；strict `MissingStrictTextPermit … (local_producer, flattened instruction index 2)`。

dot 头 / 合并头（修复前）默认模式，`E/repro-run-3.txt`、`E/repro-cand-1.txt`：
```
p0a_raw_to_sink_twice check: check ok: instructions=14 ...
free(): double free detected in tcache 2
p0a_raw_to_sink_twice run_rc=134
p0a_take_to_sink_twice check: check ok ...
free(): double free detected in tcache 2
p0a_take_to_sink_twice run_rc=134
```
同一输入 strict 下被拒，但原因是 `local_producer` / `direct_call` 未证（与 ctl_ok 同一原因），**不是**因为识别出双释。即 strict 拒掉的是「没证过的一切」，合法与非法同拒；默认生产路照旧放过 double free。这条是本诊断最关键的一点。

### 1.6 第二轮新发现（默认模式，均开放）

1. **（第三轮已关：sci `6e43dddc`）C 后端丢掉 `?` 错误路径。** `sa build-c fb1.sa` 生成的 C 中 `?quoted` 被降为直接取值，失败值从不向上传播（`E/item4/` 探针）。项 4 后 fb1 在 check 期即拒，但合法形（先 `!` 后 `?`）`build-c` 仍 rc=0，其 C 产物同样没有错误分支。这是独立于项 4 的语义缺陷：C 后端与 llvmc 后端对同一已验证程序给出不同语义。
2. **（第三轮已关：sci `c802cabe`）`E/entry/constuse.sa` 后端不一致。** 模块内 `load HELLO+0 as u8` 后不使用：默认 `check ok`，llvmc `emit body failed … op 4`（build 失败），而 `run` rc=0。违反「check 通过即能构建」，且三条路径（check / llvmc / run）对同一输入三种结论。
3. 工具侧（非编译器缺陷，记录在案）：沙箱重启会重置 `/usr`，`libLLVM-14.so.1` 链接丢失后 `sa` 全部 rc=127；任何语料/运行脚本必须先 source `/workspace/tools/sa-env.sh`，并检查结果中没有 rc=127 行（`E/logs/item4-corpus-rerun-note.txt`）。

---

## 2. 漏洞 / 正确性（与性能分开）

| 家族 | 层 | 本轮状态 | 证据 |
|---|---|---|---|
| P0-A/B SA 兜底：同一容器槽两次交给 owning 形参 | sci verifier | **本分支已关（SA 层，sink 路径）** | `f48ab381`；9 个拒例 hook 开 0 错、hook 关 18 错（9 例×jobs 1/2）；见结果文档 |
| P0-A SA 兜底：同槽两次 raw load 后各自 `!` | sci verifier | 判为非缺陷（v2 收窄） | build+run rc=0、无 glibc double free（`E/repro-matrix-v2.tsv`：`p0a_container_double_take`、`p0a_take_twice`、`p0a_raw_free_then_owner`）|
| P0-C 浅克隆后双深释（SA 层） | sci verifier | **开放** | `p0c_shallow_clone.sa` 默认 check ok、run rc=0（未触发 glibc 检测 ≠ 安全）；单元例「shallow memcpy then both slots sunk」已拒，「memcpy 后 transfer 进新容器再双 `!`」未覆盖 |
| P0-A/B/D SLA 前端 move 记账 | sa_plugin_sla | 开放 | 简报 §2；本轮未改 |
| P0-E channel/defer | sa_plugin_sla + runtime | **阻塞** | `e1_chan_send_string` / `e2_defer_send_string` 运行 `PANIC: code=60911`（`E/probe-master-1.tsv`） |
| P1-A Vec map→collect | sa_plugin_sla | **本分支已关（该面）** | `c37d1ba4`，before rc=1 CodegenError / after 4/4 |
| P1-B const String 打印空 | sa_plugin_sla | **本分支已关（该面）** `b059b539` | 前：`c1_const_string` 输出 ` 0`（期望 `abc 3`）；根因 `src/codegen.zig:6286`（上游 master `0679f0f5` 行号）发 `@const NAME = utf8:"abc"`（原始字节），使用点 `EXPAND STRING_BUF_AS_STR tmp_0, NAME` 把原始字节当 Vec 头读。后：`abc 3` |
| P1-B 新发现：String `==/!=` 比较头指针 | sa_plugin_sla | **本分支已关（该面）** `81bfd37b` | 前：两局部 `"abc"` 比较打印 `ne`（`ne a, b`）；后 4/4 |
| strict 两族首次发射凭证（项 1） | sci strict | **已关** `f5e3f23e` | §1.3 |
| strict 惰性常量前置门（项 3） | sci strict | **已关** `51397067`（点名常量仍 `constant_use` 拒） | 结果文档 §0.1 |
| `?` 早返回所有者仍 Active（项 4，默认模式泄漏） | sci verifier | **已关** `324ee4b8` | §1.4 |
| strict 可失败借用签发（项 2） | sci strict | **开放** | §1.4，结果文档 §0.4 |
| SLA 前端 move：宏按值形参 / `unwrap` / 模块 const（G2） | sa_plugin_sla | **本面已关** `f679695e` | 结果文档 §0.3 |
| C 后端丢 `?` 错误路径 | sci build-c | **开放（新）** | §1.6 |
| `constuse.sa` check ok / llvmc 失败 / run rc=0 | sci 后端 | **开放（新）** | §1.6 |

---

## 3. 为什么第二阶段慢（排序 + 证据）

### 3.1 第一：架构
- 两套校验器并存：默认校验器（生产）+ strict（opt-in）。strict 的单位是「Requirement 种类」，`src/verifier/text_effects.zig:1328-1353` 共 23 种：
  `declaration, fallible_contract, explicit_terminator, trailing_block, formal_effect, direct_call, calculation_contract, calculation_operands, result_binding, scalar_contract, local_producer, field_pair, fresh_binding, disjoint_move, loop_invariant, branch_contract, split_owner, split_loan, successors, explicit_block, separate_exit, predecessor, joint_exit`。
- 每种合法程序形状都需要一条专门证明（例：`tools/check_strict_text.py` 的 `flat_fee(value) -> 7` 被注释为「not an invalid program」，但仍在证明范围外）；所以产出 = 提交数线性增长（3 天 179 提交、验证器 +18945 行），而覆盖面增长取决于形状数，没有封顶。
- 收票只在一处（§1.2），发射端不收票（§1.3），其它 9 个入口直接 `UnsupportedStrictTextMode`。所以即便某天证明全了，「生产路必须带票」这件事也还没开始。

### 3.2 第二：验证方法
- 进度用「`check_strict_text.py --stage2` 跑了多少组」衡量（dot 文档 `:320`「LLVM 开 100 组 / 关 28 组」，`:402`「140 组 / 38 组」），这是 harness 规模，不是缺陷关闭数。
- 简报验收要求「家族关闭八步」（最小复现→根因→修复→fail-before/pass-after→同族 fuzz→反向误拒→现头复验→提交号），dot 的提交没有一条对应家族（§1.1 的 0/179）。
- 「证不出就拒」在默认模式不生效（§1.5），因此方法本身不会让生产 double free 消失。

### 3.3 第三：分母不清
- 23 种 Requirement 是证明种类而不是剩余工作；语料上实际卡在哪几种，才是第二阶段分母。
- 实测（语料 = 本地 Rust sla `5a26bb9` 语料生成的 1992 个 `.sa`，`E/slacorpus/`）：strict 模式拒证原因分布见下表（`E/slacorpus/check-fix2strict.tsv`，读数时间见表头）。

读数时间：2026-12-15 23:30–23:50 CST，二进制 `f48ab381` ReleaseFast，`E/corpus_check_full.sh fix2strict <sa> --strict-text` → `E/slacorpus/check-fix2strict.tsv`，汇总 `E/slacorpus/strict-dist-fix2.txt`。分母 = 默认模式接受的 1935 个文件：

| strict 拒证原因（`MissingStrictTextPermit (…)`） | 文件数 | 占比 | 属于 |
|---|---|---|---|
| `constants` | 1863 | 96.3% | 准入前置 Gap（`text_schedule.zig:1775` `if (constants.len != 0) return origin.outside(.constants);`），不在 23 种 Requirement 里 |
| `declaration`（指令 0） | 42 | 2.2% | Gap `.declaration` 或 Requirement `declaration`（两者同名，消息无法区分） |
| `explicit_terminator`（指令 1） | 29 | 1.5% | 23 种 Requirement 之一 |
| `empty` | 1 | 0.05% | 前置 Gap |
| **准入（strict ok）** | **0** | **0%** | — |

默认拒的 57 个文件在 strict 下给出与默认相同的错误（UndefinedMacro 42、UnknownRegister 5 …），strict 未新增也未减少拒绝面。

含义：真实程序几乎全部带 `@const`（sa_std 的 `utf8:` 字符串常量），在进入任何 Requirement 证明之前就被 `constants` 前置门拒掉；23 种 Requirement 在语料上只被触到 1 种（explicit_terminator，29 个文件）。所以第二阶段的实际分母不是「23 种 Kind」，而是「先放行带常量的模块」这一道前置门 + 其后真正会遇到的那几种 Kind；在前置门打开之前，按 Kind 计的进度对真实程序的准入率是 0。

### 3.4 第四：切片
- 单个提交粒度小、可审，本身不是瓶颈；问题是切片沿「证明种类」切而不是沿「缺陷家族」切（§3.2）。

### 3.5 性能（与漏洞分开）
- 构建：ReleaseFast 全量 913–1117 s（2 核 aarch64），单元四套 Debug 合计约 60 s。
- 语料 `sa check` 1992 文件：基线一遍约 29 min（2026-12-15 22:00–22:29 CST，单进程串行，`timeout 60`/文件）。
- P2-A（九阶 adapter 链 300–600 s）在 sa_plugin_sla 前端，本轮未测，不在本仓。

---

## 4. 家族分组、可并行性与顺序

| 组 | 家族 | 仓 / 层 | 依赖 | 能否并行 |
|---|---|---|---|---|
| G1 SA 兜底 | P0-A/B/C 的 SA 层（不变量 5） | sci `src/verifier/` | 无 | 先行；与 G3/G5 并行 |
| G2 前端 move 记账 | P0-A 提取链、P0-B 宏、P0-D 闭包、P2-B 误拒 | sa_plugin_sla 类型检查/codegen | 同根（caller→宏参→展开→回写），G1 作兜底 | **组内串行**，一人负责 |
| G3 lowering/codegen 面 | P1-A 迭代器、P1-B const String、P1-C codegen、P1-D 借用元素双释（`isFormatStringType` 剥借用） | sa_plugin_sla `src/codegen.zig` | 彼此独立（一面一处） | **可并行**，机械 |
| G4 运行时/通道 | P0-E defer/channel/mpsc | sa_plugin_sla + sci runtime | 先解 `PANIC 60911` | 阻塞中 |
| G5 性能 | P2-A 编译时间 | sa_plugin_sla | 需 profile | 独立 |
| S strict-text | 两族首次发射凭证、可失败借用 | sci | 与漏洞家族无依赖 | 独立轨道 |

顺序：G1 → G2 → G4；G3、G5、S 并行。
工程约束：sa_plugin_sla 的构建写 `SCI_ROOT/artifacts/sa_std`，与 sci 构建共享产物目录，同一机器上两仓构建必须串行（本轮已如此执行）。

## 5. 候选能否并入 main + 最小门禁

可以并入，条件是 strict 维持 opt-in/实验性，并且过以下门禁（全部可在本仓复现）：
1. Zig 0.17 `zig build -Doptimize=ReleaseFast` rc=0（main 当前 rc=1）。
2. 单元四套 Debug 全过：`verifier` / `ownership_ledger` / `text_schedule` / `text_forward`（`E/unit.sh`）。
3. 默认模式语料：candidate 相对 main 的新拒名集 = ∅（比名字集，不比计数）。
4. `slot_double_move` 测试：hook 开 0 错；hook 关必须失败（证明测试有效）。
5. strict 语料准入率（§3.3：0/1935）与入口表（§1.2）写进发布说明，strict 标为实验性：除 `check/build-obj/build-exe/build-lib(static)` 本机外全部 `UnsupportedStrictTextMode`；发射端未收票（§1.3）。
6. 分支推送 + `git ls-remote` 核头；不直接动 main。

### 5.1 第二轮验收门禁清单（读于 2026-12-16 02:4x CST）

| 门禁 | 项 1 `f5e3f23e` | 项 3 `51397067` | 项 4 `324ee4b8` | G2 `f679695e` | 项 2 |
|---|---|---|---|---|---|
| 1. ReleaseFast 构建 rc=0 | ✅ 397 s | ✅ 1021 s | ✅ 893 s | Debug ✅ 79 s | — |
| 2. 单元四套失败集 ∅ | ✅ 576/19/577/577 | ✅ 577/19/578/578 | ✅ 578/19/579/579 | 不适用；G2 诊断块 9/9 | — |
| 回归测试 fail-before / pass-after | ✅ | ✅ | ✅ | ✅ | — |
| 3. 默认语料新拒名集 ∅（1935/57） | ✅ | ✅ | ✅ | 不适用；203 文件 check 0 差异 | — |
| 4. slot_double_move 钩子开/关 | 第一轮 ✅（未改动） | 同 | 同 | 不适用 | — |
| 5. strict 准入率与入口表写入 | 0/1935 | 0/1935 | 0/1935（分布 declaration 1500 / explicit_terminator 434 / empty 1） | 不适用 | strict 仍拒（安全侧） |
| 6. 推送 + `ls-remote` 核头 | ✅ | ✅ | ✅ | ✅ | — |
| 结论 | 已关 | 已关 | 已关 | 本面已关 | **开放** |

## 6. 最快编制

**混合**：
- dot：继续 S 轨，但冻结新增 Requirement 种类，先做 §1.3 两族首次发射收票（把 `verified: anytype` 换成带本轮许可的具体类型）和 §1.4 可失败借用签发；把进度口径从「组数」换成「入口×种类」覆盖表。
- 召回成员：G2（需要设计判断、同根、必须一个人串起来）。
- CB 机械段：G3 每面一段（一面一回归测试、fail-before/pass-after、默认语料零新拒），以及语料/反向误拒 harness 入仓。
- 理由：§1.1 的 0/179 说明单人 dot 的产出不落在家族上；G3 是本轮已验证可机械推进的（P1-A 一面 21 行 codegen + 47 行测试）。

## 7. 默认模式 main vs 候选 语料对照（读数 2026-12-15 23:16–23:40 CST）

| 二进制 | 接受 | 拒 | 证据 |
|---|---|---|---|
| main `ac1f9f29`（+ 本地 daemon 补丁） | 1935 | 57 | `E/slacorpus/check-main.tsv` |
| 候选修复前 `86be567b` | 1935 | 57 | `E/slacorpus/check-base.tsv` |
| 候选修复后 `f48ab381` | 1935 | 57 | `E/slacorpus/check-fix2.tsv` |

逐文件 join（`rc` 与首条错误文本）：main vs `f48ab381` 差异 0 行（`E/slacorpus/diff-main-vs-fix2.tsv` 为空）；`86be567b` vs `f48ab381` 差异 0 行。拒绝名集三者相同（`comm -3` 输出 0 行），新拒名集 = ∅。

## 8. 如实开放清单（2026-12-16 第六轮，替代第三轮版本）

已关（第三轮起）：C 后端 `?`（`6e43dddc`）；`constuse.sa` 后端不一致（`c802cabe`）；P0-C SA 层经浅副本 transfer（`38308619`）；P0-E 运行时 `PANIC 60911`（`1f200008`）；P0-E `mem::forget(rx)` 解构别名泄漏（sa_plugin_sla `26f74e33`）；P0-C `p0c_shallow_take`（`12aa3d0c`）；strict 项 2a 无体 extern 头（`e8cacadb`）；match / select 臂内 `return` 泄漏（sa_plugin_sla `30a02889`，原 §8-6 三个文件转为通过）；panic 退出码别名与 `sa test` 判定（`d0d66bb0`）。

仍开放 / 阻塞：
1. **strict 准入 0 / 1935**：首拒因 explicit_terminator 1685 / declaration 127 / constant_use 122 / empty 1（`e8cacadb`）。
2. **strict 项 4 `L_ENTRY`**：阻塞——校验器依赖 flattener intern 顺序（§10.3），两次尝试均未提交。
3. **strict 项 1（原「项 2」）可失败借用读**：阻塞——6 层设计，400–700 行，未实施。
4. **sa_plugin_sla `test_unit_async_thread_pool`**：真实失败 `panic 9600`，async 状态机跨线程不前进（§10.2）。
5. **`d0d66bb0` 揭示的此前被掩盖的失败**：结果文档 §R6.4，逐个未查。
6. **`test_unit_reg2_net_sys` 真实缺陷**（允许全部策略后 panic 25329、3 × SIGSEGV、1 × SIGABRT）；`test_unit_fallible_extern_payload_direct` 1 过 2 败。
7. **测试运行器 fs / time 策略**：待定（§10.4）。
8. 其余：P0-C SLA clone 其它形状未审；SLA 前端提取链 / 闭包 / `unwrap_or`；P1-C/D、P2-*；minims 90 份不在沙箱；上游 main 在 Zig 0.17 不能构建；宿主 aarch64。

## 9. 第三轮诊断要点

- `PANIC 60911` 的根因不是通道记账而是平台：`sa_task` 只有 x86_64 上下文汇编，aarch64 上 `init` 返回 `ERR_UNSUPPORTED`，所有经 sa_task 的通道在合法单发送上即 panic；任务测试在 aarch64 上 45/46 被跳过，掩盖了这一点。补齐 AAPCS64 上下文后 46/46 通过。教训：门禁里的「跳过」必须计数并解释，否则平台缺口会被读成「通过」。
- P0-E 的 `mem::forget` 泄漏属于「别名寄存器 vs 对象寄存器」记账：scope-exit 经别名退役对象，而 forget 把别名标为已消费，跳过了这条路径。同族的 match 臂内 `return` 外壳泄漏（§8-6）是另一条出口路径上的同型缺口。
- 每项门禁成本（本机 2 核 aarch64）：sci ReleaseFast 构建约 14 min，默认语料约 11 min，4 套单元约 3 min；sa_plugin_sla Debug 构建约 1.5 min。

## 10. 第五 / 第六轮诊断要点（2026-12-16 13:5x CST）

逐项读数见结果文档 §R6。本节只写诊断层面的结论。

### 10.1 退出码别名：门禁本身会撒谎
- llvmc 原生 panic 退出码曾为 `(code + 128) & 0xff`，凡 `code ≡ 128 (mod 256)` 退出 0；`sa test` 只看退出码，于是 `panic(9600)` 被记为通过（`d0d66bb0` 修，`tests/panic_exit_status.sh` 前 4 FAIL / 后 4 PASS）。
- 后果：`test_unit_async_thread_pool` 在 `SA_POLICY_ALLOW_ALL=1` 下的 3/3「通过」、`task::poll` 版本的 3/3「通过」都是假象；修后两者都是 `panic 9600`。前通过 / 后失败的完整清单见结果文档 §R6.4（sci 1 例、sa_plugin_sla 别名候选中 2 个文件 4 例）。
- 教训（与 §9「跳过必须计数」同类）：门禁的「通过」须同时核对 stderr 的 PANIC / 信号，不能只读退出码；退出码映射必须有 fail-before 测试锁定。

### 10.2 thread_pool 的三层
1. 无策略时时钟恒 0，纯时间驱动的等待挂起（运行器策略问题；`73b36144` 改为有界，`d0d66bb0` 打出 `time denied`）。
2. 退出码别名把 `panic 9600` 读成通过（`d0d66bb0`）。
3. 真实缺陷（开放）：`FUTURE_READY_POLL_STATE` 只读 ReadyFuture 的状态字，带 `defer_ready` await 的 `async fn` 是没人驱动的状态机，永不 Ready；改用 `task::poll` 在跨线程形状下同样不 Ready（`panic 9600`，`E/tpool/r7/run-d0d66bb0.txt`）。原因未查明。

### 10.3 strict：每关一道门，文件就落到下一道门
- `51397067` 移走 constants 门：1863 个文件落到 declaration / explicit_terminator。
- `e8cacadb` 给无体 extern 头免认领计划：declaration 1500 → 127，explicit_terminator 434 → 1685，新出现 constant_use 122。
- **准入仍 0 / 1935。** 这直接印证 §0 的判断：strict 的工作量随程序形状数增长，在每个文件都需要「隐式落空安全」与「点名常量」两类证明之前，准入率不会离开 0。
- 项 4 `L_ENTRY` 的阻塞暴露了一个结构性耦合：校验器 `collectMetadata` 依赖 flattener 的 intern 顺序（`src/verifier/collect_metadata.zig` ~96–200）。任何在 flattener 之后删改标签的变换都会让符号 id 错位（最小复现：两个函数、第一个带 `L_ENTRY:` → `UnknownRegister`）。这是 strict 之外也应修的脆弱点。
- 项 1 可失败借用读需要 6 层同时改（约 400–700 行），属于设计工作，不是机械段（`E/wip/item1-fallible-borrow-design.md`）。

### 10.4 测试运行器策略决定了一批「失败」的含义
- `sla test` / `sa test` 默认不授予 fs / time。`30a02889` 让 `test_unit_reg2_net_sys`、`test_unit_fallible_extern_payload_direct` 从编译期泄漏变为可运行，露出的失败大多是 fs 拒绝（基线二进制上探针同样被拒，`E/fsprobe/probe-baseline.txt`）。
- 允许全部策略后 `reg2_net_sys` 仍 5 败：`panic 25329`、3 × SIGSEGV、1 × SIGABRT——真实缺陷，开放。
- 是否给测试运行器默认授予（只读）fs / time 是策略决定，需上游拍板；在此之前，凡依赖 fs / time 的测试读数必须注明策略。

### 10.5 每项门禁成本（本机 2 核 aarch64，第五 / 六轮读数）
sci ReleaseFast 构建 827–1323 s；默认语料 675 s（并发时更长）；strict 语料 855 s；4 套单元约 3 min；sa_plugin_sla 137 文件宽回归约 40 min。

## 11. 第七 / 第八轮诊断要点（2026-12-16 16:xx CST）

逐项读数见结果文档 §R8。

### 11.1 两个内存安全缺陷都藏在「先释放、后使用」的跨层约定里
- sa_json：API 没有写明文档是否借用输入；运行时实现选择借用（零拷贝），sa_std 调用者选择解析后立即释放。两边各自合理，合起来就是 use-after-free。修法放在运行时（文档拥有自己的字节），因为调用者无法看见这个约定，而一次 memcpy 远便宜于每个调用者都要记住它（`c856e16f`）。
- sret：SLA 把结构体返回值放进调用者帧的栈槽以省一次 `alloc`；整体重新赋值时又换成堆分配。只要赋值只在一条路径上，汇合后的同一个寄存器就一半是栈、一半是堆。SLA 侧修在生成端（`8fbac4b1`）。
- 两者共同的教训：这类缺陷在 `sa check` 下全部「check ok」，只在原生运行、而且只在特定数据（无 broadcast 的 lo / IPv6 条目）下才崩。门禁必须包含真实运行（并注明策略），不能只看校验通过。

### 11.2 SA 校验器自己的缺口（开放）
- 校验器假定 `-> ptr` 的调用结果是新鲜拥有者；被调者可以原样返回一个（指向调用者栈的）按值指针参数。于是「栈地址」在调用方变成「拥有者」：直线形状下 `!a` 被当作释放接受（原生代码能否崩取决于 LLVM 是否删掉对 alloca 的 free），汇合形状下必崩（`E/wip/r8-phi/phi3.sa`）。
- 原生后端的 `is_malloc` 是按线性指令顺序累积的逐寄存器标志，不按路径；它与校验器的拥有者模型只在「每个寄存器的来源唯一」时一致。
- 这是「SA 作为信任根」意义上的健全性缺陷：SLA 修掉一个触发形状不等于缺口关闭。修复需要被调者返回摘要 + 汇合规则 + 后端逐路径所有权（结果文档 §R8.4），并须证明 SLA 的全部 `__sret` 变体在新规则下仍被接受。

### 11.3 测量本身被环境污染：祖先目录里的旧 sa_std
- sla 解析 `sa_std/*` 时先找祖先目录里的 `sci/sa_std`，后看 `SCI_ROOT`。沙箱里旧的 `/workspace/work/sci` 恰好是兄弟目录，导致第一至第七轮的 sa_plugin_sla 测试读数都用了落后 543 个提交的 sa_std（17 个文件不同），而运行时库来自候选分支——新旧混用。
- 这与 §9「跳过必须计数」、§10.1「退出码会撒谎」同属一类：门禁的输入必须可追溯。`ec2b4b33` 让显式配置优先于兄弟目录猜测；在那之前的 sa_plugin_sla 读数应视为「旧 sa_std 下的读数」。

### 11.4 strict：explicit_terminator 门打开后
- `d5404975` 之后 explicit_terminator 1685 → 20，首拒因按形状散开：branch_contract 1054（`c856e16f` 上因项 2b 再 +47 → 1101）、loop_invariant 202、result_binding 191、constant_use 124 等（结果文档 §R8.6）。准入仍 0。
- branch_contract 的现计划只认一种分支（单个整数标量参数、至多一个堆令牌与一个共享视图、两个后继），而语料里的函数几乎都有一般分支。这不是一个可以「放开」的门：要么为一般 CFG 建立逐路径的出口证明，要么 strict 只覆盖一个明确声明的子集。这是需要上游决定的范围问题。

## 12. 第九轮诊断要点（2026-12-16 17:xx CST）

逐项读数见结果文档 §R9。

### 12.1 校验器与原生后端之间的「所有权合同」只有一根线
- 原生后端不自己推导所有权：一个寄存器在释放点是否 `free`，取决于定义它的那条指令在校验器 delta 里的 after 状态（无 BorrowView / FfiBorrow / Untracked / InteriorPtr 位即 malloc），并按**书写顺序**逐寄存器累积，不按路径。
- 因此校验器里的每一条「宽松合并」补丁都直接变成原生代码里的一次可能的错误 `free`：汇合处只要两侧来源不同（堆 vs 视图、堆 vs untracked），后写的那一侧就决定了所有路径上的行为。本轮三处修复（`a254de28`、`97926d0c`、`f0b5d3b9`）都是在校验器里把「两侧不一致」改回冲突，而不是在后端打补丁。
- 同一个程序是否崩溃取决于基本块的书写顺序（`un2.sa` 只泄漏、`un3.sa` 崩溃），这说明「跑过了」在这里不是证据；直线形状的原生通过也常常只是 LLVM 删掉了未被观察的 malloc/free 对。

### 12.2 「拥有者」的三个来源都可以被洗
- 调用结果（被调者原样返回参数）、复制（`b = a` 把视图变成拥有者）、汇合（拥有者 ∧ untracked → untracked，再在后端变回拥有者）。修掉任意一个都不够：SLA 旧的 `broadcast` 形状同时用了前两个，只修第一个时 `r8b.sa` 仍 `check ok`。
- 剩下的同类缺口：视图与被视对象之间没有生命周期约束（`dang.sa`：先 `!h` 后读 `a` 被接受），以及后端 `is_malloc` 本身不按路径。前者是悬垂读，后者是潜在的错误释放，前提是校验器再出现一条宽松合并。

### 12.3 strict 的边界没有变化
- 三处修复只收紧默认模式的接受集合，语料逐文件无变化（结果文档 §R9.4a），strict 分布见 §R9.6。branch_contract 仍是范围问题：要么一般 CFG 的逐路径出口证明，要么上游声明 strict 子集。

## 13. 第十轮诊断要点（2026-12-16 17:3x CST）

逐项读数见结果文档 §R10。

### 13.1 「视图」现在有三个必要属性，缺一个就是一个洞
- 不被释放（`!v` 只结束视图，原生不 `free`）——R9 `a254de28`；
- 不与拥有者汇合（PhiStateConflict）——R9 `a254de28` / `f0b5d3b9`；
- 活得不比被视对象久（对 origin 的共享借用）——R10 `ef04b182`，可失败载荷同样（`2670b8be`）。
- 第三点此前缺失，是因为原样返回的结果只知道「可能是参数 i」，没有把它登记成借用；上一轮的半成品加了借用却让「复制视图」撞上帧检查。根因是 `consumeSourceValue` 把 `b = a` 一律当成「移动 a 所指的东西」，而对视图来说复制只是把借用从一个寄存器搬到另一个，帧来源由 origin 保留。分清这两种「移动」后，锁与帧检查不再互相打架。

### 13.2 后端与校验器的合同从「一根线」变成「两把钥匙」
- 原来：定义指令的 after 状态 → 后端按写序累积的 `is_malloc` → 决定 `free`。校验器每条宽松合并都直接变成错误释放。
- 现在：释放点还要校验器在该点（已合并所有入边）的 before 状态证明「活的拥有者」。两把钥匙都在才 `free`；不一致只会泄漏。
- 仍不是逐路径的后端：若校验器在某处合并错（把视图当拥有者合并），第二把钥匙也会错。彻底方案是后端按 phi 生成逐路径位或校验器给出逐路径释放计划；本轮没有做，作为降级后的开放项保留。

### 13.3 strict 的边界没有变化
- 本轮只收紧默认模式；strict 准入仍 0 / 1935（r9c 读数，§R9.6）。branch_contract 按约未动。
- constant_use（124 个首拒）：strict 计划对「函数体里点名模块常量」整体拒绝（`text_schedule.zig` 1974–1977 行：没有为常量操作数建计划）。124 个文件中 73 个还有分支，即使放开常量也大多会落到 branch_contract；放开它需要 ExitPlan 把常量作为不可变、非拥有的操作数建模，是计划层的扩展，不是一个门。

## 14. 第十一轮诊断要点（2026-12-16 18:1x CST）

逐项读数见结果文档 §R11。

### 14.1 单元门禁必须走真实路径
- R10 的两处「前败后过」都有一部分不在真实路径上：`handsOffArgument` 的单元测试走 `verify()`（`text_borrow_params = false`，锁不生效，修前修后都过）；`a2da9de4` 的测试手工构造 delta，键空间与校验器真实输出不同。两处都在语料 / 运行时才暴露。
- 本轮两条新测试都从源文本出发走 `sa check` / `sa build` 实际使用的文本体路径（`verifyInput(…, true)`），并直接降级校验器产出的行。以后后端证据类测试都应这样写。

### 14.2 寄存器键空间是后端与校验器之间的隐性合同
- 校验器在普通文本路径上按函数槽位索引 `vb.state`，delta 的 `reg` 也是槽位；通用路径上是全局 id。指令操作数与 delta 永远同一键空间。
- 后端 `BuildState.regGlobalId` 是为符号名查找设计的，把它用在 delta 查找上就跨了键空间。`release` 已修（R11.3）；`call` / `assign` 的 `is_malloc` 推导仍跨键空间，是「调用返回的拥有者从不释放」的同类根因（§R11.6-1），修之前需要运行时语料对照，因为它把「只会泄漏」变成「会释放」。

### 14.3 RSS 用例要能被优化器看见
- 无外部可见效果的 `alloc`/`free` 对会被 LLVM 整段删除，此时「RSS 不涨」什么也证明不了。用例里让指针逃逸（`sa_print_bytes(&h, 0)`），并检查 IR 里 `free` 的个数，再配一个同规模不释放的 C 对照，确认量具灵敏。


## 15. 第十二轮诊断要点（2026-12-16 18:4x CST）

逐项读数见结果文档 §R12。

### 15.1 「一个视图一个 origin」决定了多实参别名的处理方式
- 视图只有一个 origin 槽，所以「可能是 h1 也可能是 h2」的结果无法同时借用两者。可选的只有：恰好一个可锁拥有者时借用它，否则拒绝。拒绝是保守的；若语料里出现这一形状，正确的扩展是 origin 集合，而不是挑一个借用。
### 15.2 后端 is_malloc 的键修复是对的，但它是一个「会释放」的改动
- `5ab4a949` 本身没有键错误；它暴露的是上游约定问题（§16.2）。这再次说明：凡是把「只泄漏」变成「会释放」的后端改动，单元 + 语料 `sa check` 都不够，必须有 MALLOC_CHECK 下的运行时语料对照，再决定是否落地。

## 16. 第十三轮诊断要点（2026-12-16 20:xx CST）

逐项读数见结果文档 §R13。

### 16.1 新拒的分类方法
- 先看拒绝起点的生成代码是否在运行时真的错：proxy 的非 sret 版本返回指向死帧的指针，是真问题，修在代码生成；sse 读出的值与直接读栈槽完全相同，lxxii 的视图在拥有者释放后从未被读，都是校验器过严，修在校验器，并用反例测试（经视图读、双释放、作实参、另有借用）证明没有放松到不安全。
- 「视图」的第四个属性（§13.1 的补充）：拥有者先释放时，视图不阻止释放而是随之失效；失效的视图只能被 `!` 一次，不能再读。这比 BorrowConflict 更贴近 SLA 生成代码的释放顺序（先释放源、后结束结果）。
### 16.2 SLA 按值聚合约定与 SA 借用语义不一致
- SLA 让被调函数释放按值传入的聚合（`t = add addr, 0; sa_mem_free(^t)`），而 SA 签名里该形参是非 `^` 的借用；对临时实参，调用方又发 `!arg`。SA 校验器不追踪「借用形参的 `add` 别名」的所有权，因此既不拒被调方的释放，也不拒调用方的释放：`E/wip/r13/m2.sa` 是一个被 `sa check` 接受的双重释放（r7b 起即如此）。
- 此前它多数时候不出事，只因为调用返回的拥有者在原生层从不释放（§R11.6-1）。修泄漏（`5ab4a949`）就会让这些地方变成双重释放。正确顺序：先改 SLA ABI（聚合形参 `^`，调用方 `^arg`），再收紧校验器（借用形参的派生指针不可释放），最后落地 `5ab4a949`。三步都需要 sa_plugin_sla 全量运行时对照。
### 16.3 strict 的边界没有变化
- strict 准入仍 0 / 1935；branch_contract 按约未动。
