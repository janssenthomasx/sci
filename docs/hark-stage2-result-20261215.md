# sci 第二阶段候选 + 漏洞修复 结果记录 — 2026-12-15

- 作者：Hark（代 janssenthomasx），写于 2026-12-15 23:40 CST 前后，数值读于 2026-12-15 22:00 – 2026-12-16 00:00 CST。
- 诊断（为什么慢、分组、编制、并入门禁）：同目录 `docs/hark-stage2-diagnosis-20261215.md`。
- 原始证据：`/workspace/work/stage2-evidence/`（下文 `E/`）。宿主 Linux aarch64，2 核，Zig 0.17.0，LLVM 14。
- 上游 `layola13/*` 只读；本记录所有提交只推到 `janssenthomasx/*` 的新分支，未动 main/master，未 force push。

## 1. 分支与提交

### 1.1 sci — `janssenthomasx/sci` 分支 `stage2-hark-candidate-20261215`

| 提交 | 时间（CST） | 内容 |
|---|---|---|
| `86be567b` | 2026-12-15 21:30:32 | merge：dot `d6d895b2`（`dot-sci-read-trajectory`，179 提交）并入 main `ac1f9f29`（merge-base `5af05ba3`，main 侧 16 提交）。重叠文件见 `E/merge.txt`。 |
| `f48ab381` | 2026-12-15 22:50:51 | verifier：同一容器槽被两次交给 owning 形参即拒（P0-A/B/C 的 SA 兜底层）。`src/verifier/slot_double_move.zig` +804，`verify_body.zig` +3（钩子），`verifier.zig` +4（测试导入）。 |
| （本文档提交） | 见 `git log` | docs：本结果文档与诊断文档。 |

首推送 2026-12-15 23:08 CST：`git ls-remote` → `f48ab38190f4c82201b37705428e8f326da839ce refs/heads/stage2-hark-candidate-20261215`。文档提交后的头见本仓 `git log -1` 与最终报告。

### 1.2 sa_plugin_sla — `janssenthomasx/sa_plugin_sla` 分支 `stage2-hark-fix-20261215`（基于上游 master `0679f0f5`）

| 提交 | 内容 |
|---|---|
| `c37d1ba4` | P1-A：`v.iter().map(f).collect<Vec<T>>()` 由 CodegenError 改为正确降级（`src/codegen.zig` +21，`tests/test_unit_p1a_vec_map_collect.sla` 4 例） |
| `b059b539` | P1-B：顶层 `const NAME: String` 读取与 `&NAME` 改为经栈上 Vec 头（cap=0）读常量字节（`src/codegen.zig` +52/−1，`tests/test_unit_p1b_const_string.sla` 3 例） |
| `81bfd37b` | P1-B（本轮新发现）：`String == / !=` 由比较头指针改为 STR_EQ 比较内容（`src/codegen.zig` +38，`tests/test_unit_p1b_string_eq.sla` 4 例） |

`git ls-remote` → `81bfd37bf09b03f12cade5168cc7b92778dd634f refs/heads/stage2-hark-fix-20261215`（2026-12-15 23:5x CST）。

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
| P0-A/B/D SLA 前端 move 记账（提取链、宏、闭包） | 开放 | 未改；minims 不在沙箱 |
| P0-C 浅克隆（SA 层：memcpy+transfer+双 `!`） | 开放 | `p0c_shallow_clone` 默认仍收 |
| P0-C 浅克隆（SLA clone 深拷贝） | 开放 | 未改 |
| P0-E defer/channel/mpsc | **阻塞** | `e1_chan_send_string`、`e2_defer_send_string` 运行 `PANIC: code=60911`（`E/probe-master-1.tsv`），根因未定位 |
| P1-A Vec map→collect | 本面已关 | `c37d1ba4`；skip/take+adapter、bytes/keys/values、VecDeque 未做 |
| P1-B const String | 本面已关 | `b059b539`；其余 P1-B 项（数组载荷步长、宏赋值丢失、format 临时缓冲早释）未做 |
| P1-B 新发现：String `==/!=` 比较头指针 | 本面已关 | `81bfd37b`；复现 `E/slaprobe/string_ne_two_locals.sla`；`&String` 与 `String` 混比、`str` 与 `String` 混比未覆盖 |
| P1-C / P1-D / P2-A / P2-B / P2-C / P2-D | 开放 | 本轮未动 |
| strict-text：两族首次发射凭证、可失败借用 | 开放 | 见诊断 §1.3、§1.4 |

## 5. 阻塞项

1. **minims（90 份）与 34 份 check-reject 对照不在沙箱**：简报路径 `/media/vdb/soundness-audit/minims/` 在本机不存在（仅有名单 `E/minims-index.json`）。因此「修复后 34 对照仍拒、诊断不退化」本轮无法验证；以 1992 文件语料零新拒代替，**不等价**。
2. **channel 运行时 `PANIC 60911`**：P0-E 在合法单发送上即 panic，需先定位运行时再谈 defer 记账。
3. **主线构建**：上游 main `ac1f9f29` 在 Zig 0.17 不能构建；main 对照二进制是加了本地补丁的（未提交）。
4. 宿主为 aarch64，dot 文档的 x86-64 读数（如 `--normal-exit` 观测）不能在此复现。

## 6. strict 拒证分布（摘要）

默认接受的 1935 个语料文件在 `--strict-text` 下准入 0 个；1863 个（96.3%）卡在 `constants` 前置门（`src/verifier/text_schedule.zig:1775`），尚未进入 23 种 Requirement。详见诊断文档 §3.3。
