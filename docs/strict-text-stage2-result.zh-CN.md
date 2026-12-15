# RESULT｜普通文本 SA：第二阶段安全门核对

第 1–4 节留存原核对版 `8725c6d3`。第 5 节单列 `5ea766c2` 本机交付前复核与交付后的源码追踪。

**阶段二仍未全面通过。** 这里记录的是一次编译之内，哪些动作有可核对的静态证明，哪些入口实际要求并消费该证明。默认模式继续接受原有合法兼容程序。明确请求 `--strict-text` 后，缺证必须拒绝，不允许尝试兼容模式。没有运行生成物，也没有把局部证据换算为缺陷关闭率。

- 源码：[核对版本](https://github.com/layola13/sci/commit/8725c6d312082d2f4d9e476c10fd71a059ab39ce) `8725c6d312082d2f4d9e476c10fd71a059ab39ce`，树 `10751e69a32b91c13aa50afdb8056f13d6344906`。
- 对照：[直接前版](https://github.com/layola13/sci/commit/8e048205281b4bc16145e9ce6bcb7b2ce1089941) `8e048205281b4bc16145e9ce6bcb7b2ce1089941`。相同 Linux x86-64 主机、Zig 0.17.0、LLVM 14 开/关、相同版本参数；编译与产物对照均固定在这两份源码，不以本文的后续文档提交充当已测编译器。
- **已观察严格**：本范围有合法正控，取得或消费本轮严格凭证。**已观察兼容**：有合法正控经默认校验接受，但没有该凭证。**无证据**：没有相应入口或整类的实测，不推断通过、拒绝或存在缺陷。下表“完整”只指所列子域的静态责任，不指任意 SA 程序。

## 1. 谁取得证明，谁消费

|实际入口与消费端|本版证据|必须停止或不能据以签证的情形|
|---|---|---|
|普通文本 [check](https://github.com/layola13/sci/blob/8725c6d312082d2f4d9e476c10fd71a059ab39ce/src/cli/check.zig#L124) → [verifyForCheckRequest](https://github.com/layola13/sci/blob/8725c6d312082d2f4d9e476c10fd71a059ab39ce/src/verifier/free_annotated_slice.zig#L626-L643) → [Admission.requireFor](https://github.com/layola13/sci/blob/8725c6d312082d2f4d9e476c10fd71a059ab39ce/src/verifier/text_schedule.zig#L200-L220)|已观察严格；已观察兼容。冷、暖均重新走验证。这里只消费校验凭证，不产出机器码。|显式严格缺证应诊断 `MissingStrictTextPermit`；不能拿默认 verdict 命中当本轮凭证。|
|主机 `build-obj` / `build-exe`，含各自的 `--incremental`；`NativeJob` 消费模块，见[逐单元发射准入](https://github.com/layola13/sci/blob/8725c6d312082d2f4d9e476c10fd71a059ab39ce/src/verifier/free_annotated_slice.zig#L645-L658)和[真实 CLI 产物对照](https://github.com/layola13/sci/blob/8725c6d312082d2f4d9e476c10fd71a059ab39ce/tools/check_strict_text.py#L64-L145)|已观察严格；已观察兼容。测的是各次输出及拒绝时的输出目录，不是缓存安全或指令执行。|任一声明缺证就不能签整模块；拒绝时不得出现新产物，也不得改写已在输出目录里的产物。|
|主机 `build-lib --kind static`：[NativeJob 与 unit.take](https://github.com/layola13/sci/blob/8725c6d312082d2f4d9e476c10fd71a059ab39ce/src/cli/build_lib.zig#L183-L217) → 原生发射，匹配同次导出合同|已观察严格；已观察兼容。核对静态库、头文件和输出集合。|不允许用其它单元的凭证代替该库。共享库、跨平台链接不在此证据内。|
|[选择与合批](https://github.com/layola13/sci/blob/8725c6d312082d2f4d9e476c10fd71a059ab39ce/src/verifier/text_schedule.zig#L435-L530) → [Permit.require](https://github.com/layola13/sci/blob/8725c6d312082d2f4d9e476c10fd71a059ab39ce/src/verifier/text_schedule.zig#L256-L268)，由上述入口使用|已观察严格；[兼容原因](https://github.com/layola13/sci/blob/8725c6d312082d2f4d9e476c10fd71a059ab39ce/src/verifier/text_schedule.zig#L910-L996)有单独的来源证据。输入、注解和签名是同一次验证的活切片。|旧的成功标志、计数、其它模块、缺失的正文、预检通过或单独的 `text_schedule_complete` 都不是凭证。|
|既有兼容路线：合法但不在绑定合同内的常量返回、非所选计算、未配对的声明等|已观察兼容，见[样例](https://github.com/layola13/sci/blob/8725c6d312082d2f4d9e476c10fd71a059ab39ce/tools/check_strict_text.py#L21-L41)与[选择规则](https://github.com/layola13/sci/blob/8725c6d312082d2f4d9e476c10fd71a059ab39ce/src/verifier/text_schedule.zig#L312-L361)。|未取得严格凭证不等于程序非法。兼容记录只能解释该次结果，不能在严格检查失败后补发证明。|
|部分迁移：缓存与旧产物|上面列出的 CLI 观察到默认缓存冷热行为及严格拒绝；对象与可执行文件还测了增量编译。|旧文件存在、缓存键相同或源码重新验证都不能独立证明某份历史输出。没有给旧产物补签凭证。|
|未接本严格模式：解释运行、ASM、C/JS、Wasm、共享库、测试执行和受影响测试选择|无上述严格消费实证。|不能根据相同源码已能通过普通文本检查，推断另一条生成或执行路径已消费凭证。|
|本次范围外：非普通文本、外部及未知预制品、跨平台链接|无本轮证据。|需要自己的输入来源、平台合同与消费证据；不得继承本次的主机文本结论。|

## 2. 已签子域的责任如何对账

[正文预检与最终验证](https://github.com/layola13/sci/blob/8725c6d312082d2f4d9e476c10fd71a059ab39ce/src/verifier/free_annotated_slice.zig#L734-L788)分开。已签普通正文依次进行 [typed 动作与本轮账本提交](https://github.com/layola13/sci/blob/8725c6d312082d2f4d9e476c10fd71a059ab39ce/src/verifier/verify_body.zig#L937-L960)、[逐声明封账](https://github.com/layola13/sci/blob/8725c6d312082d2f4d9e476c10fd71a059ab39ce/src/verifier/text_effects.zig#L4140-L4153)、[按原输入顺序合批](https://github.com/layola13/sci/blob/8725c6d312082d2f4d9e476c10fd71a059ab39ce/src/verifier/text_schedule.zig#L576-L614)，再核对实际注解和调用依赖。任一步缺证都不能因另一条路径成功而领证。

|实际义务|已经完整静态核对的有界子域|可核的失败条件；不可外推的部分|
|---|---|---|
|直线数值与资源：[逐动作分区](https://github.com/layola13/sci/blob/8725c6d312082d2f4d9e476c10fd71a059ab39ce/src/verifier/text_effects.zig#L1147-L1189)、[提交点](https://github.com/layola13/sci/blob/8725c6d312082d2f4d9e476c10fd71a059ab39ce/src/verifier/text_effects.zig#L3565-L3586)、[普通对照](https://github.com/layola13/sci/blob/8725c6d312082d2f4d9e476c10fd71a059ab39ce/src/verifier/text_schedule.zig#L1102-L1244)|已观察严格。申请、直接借用/结束、移动、释放，以及已选定宽值的复制、字段存取、计算和终值，每处有且只有一份本轮记录。零增量也是一份，移动不释放根，结束视图不结清根。|[抽象核对](https://github.com/layola13/sci/blob/8725c6d312082d2f4d9e476c10fd71a059ab39ce/src/verifier/text_effects.zig#L5434-L5483)要求缺失、重复、错源或错增量不能消费。不是赋值拼写或状态位看起来相似就能判作复制。没有通用指针、动态字段、再借用或任意数值运算的证明。|
|显式前向分叉：[独立出口](https://github.com/layola13/sci/blob/8725c6d312082d2f4d9e476c10fd71a059ab39ce/src/verifier/text_effects.zig#L1380-L1410)与[共同出口](https://github.com/layola13/sci/blob/8725c6d312082d2f4d9e476c10fd71a059ab39ce/src/verifier/text_effects.zig#L1488-L1553)|已观察严格。两出口各自核对；共享出口保留同根及可证明的同一直接借用，或按路径分别保留互斥异根。|缺任一前驱或拿最后一次返回代两次即不能签。不把两个不同对象合成一个；[普通双臂正控](https://github.com/layola13/sci/blob/8725c6d312082d2f4d9e476c10fd71a059ab39ce/src/verifier/text_schedule.zig#L1246-L1381)不覆盖复杂控制流。|
|单回边：[原试算](https://github.com/layola13/sci/blob/8725c6d312082d2f4d9e476c10fd71a059ab39ce/src/verifier/ownership_ledger.zig#L695-L723) → [本轮合批](https://github.com/layola13/sci/blob/8725c6d312082d2f4d9e476c10fd71a059ab39ce/src/verifier/text_effects.zig#L1767-L1791)|已观察严格。只在单显式、无嵌套回边下检查原根、试算内短期取得/释放、直接视图的建立/结束和实际两个后继。|错试算、缺边、遗留临时义务不能用原根替代。[具体正控](https://github.com/layola13/sci/blob/8725c6d312082d2f4d9e476c10fd71a059ab39ce/src/verifier/text_schedule.zig#L1383-L1426)不等于任意循环或运行时跨轮复用。|
|相邻 `?`：[独立早退及成功路径](https://github.com/layola13/sci/blob/8725c6d312082d2f4d9e476c10fd71a059ab39ce/src/verifier/text_effects.zig#L1834-L1857)|已观察严格。限已签的单按值标量叶及相邻拆包，[本轮两端](https://github.com/layola13/sci/blob/8725c6d312082d2f4d9e476c10fd71a059ab39ce/src/verifier/text_schedule.zig#L1427-L1463)分别结算。|成功路径不能补早退证明。未触发运行时失败；不推及异常、取消或拥有型返回。|
|同模块直接调用：[依赖计划](https://github.com/layola13/sci/blob/8725c6d312082d2f4d9e476c10fd71a059ab39ce/src/verifier/text_effects.zig#L2309-L2386)、[真实终结](https://github.com/layola13/sci/blob/8725c6d312082d2f4d9e476c10fd71a059ab39ce/src/verifier/text_effects.zig#L4018-L4074)|已观察严格。已选受领释放、只读不保留、两笔独立责任、一次透明转发；[同批正控](https://github.com/layola13/sci/blob/8725c6d312082d2f4d9e476c10fd71a059ab39ce/src/verifier/text_schedule.zig#L1465-L1650)。|不能以调用者代签被调用者、交接代释放、本地槽号相同代跨函数同一责任。外部、间接、递归、多层任意图及结果别名无通用证明。|

## 3. 仍须单列的验收族

下列七项**均没有整族严格实证**。这里只区分已有局部证据与没有覆盖的责任，不以样本名、成功次数或邻近指令代验。未执行这些原始审计输入。

|类别|已有局部证据|尚无证据|
|---|---|---|
|minims|无整套对照|每个原始条目与真实生产入口、期望、组合及结果的对应|
|pair_move|同函数局部移动有严格正控|多成员、别名和路径交错的一致性|
|容器|[调度分类](https://github.com/layola13/sci/blob/8725c6d312082d2f4d9e476c10fd71a059ab39ce/src/verifier/text_schedule.zig#L18-L50)明确区分转移与完整证明|容器接收、嵌套持有和深层清理的完整责任|
|闭包|无整族实证|捕获、逃逸、调用与销毁|
|async|无整族实证|挂起、恢复、取消和资源归属|
|select|无整族实证|选中与未选中分支的责任结算|
|MPSC|无整族实证|发送、接收、关闭与并发释放|

## 4. 可复核结果与停止线

- 本地编译器构建：LLVM 开、关各 3/3 步。定向 Zig 单测 Debug、ReleaseSafe 各 59/59（含测试装载项，非 59 个缺陷）。[抽象收据测试](https://github.com/layola13/sci/blob/8725c6d312082d2f4d9e476c10fd71a059ab39ce/src/verifier/text_effects.zig#L5434-L5483)独立于目标程序。
- 直线合规对照：`route_by_basic + route_by_copy`、`route_by_fee + route_by_flat`、`pack + weigh`、`quote + pack`，均为已有[普通值](https://github.com/layola13/sci/blob/8725c6d312082d2f4d9e476c10fd71a059ab39ce/src/verifier/text_schedule.zig#L726-L760)和[移动正控](https://github.com/layola13/sci/blob/8725c6d312082d2f4d9e476c10fd71a059ab39ce/src/verifier/text_schedule.zig#L1157-L1192)。每组按 jobs=1/2、直接前版/本版、默认/严格检查，LLVM 开关合计 64 次 check；有 LLVM 时 32 次 build-obj。每组每种 jobs 下，四份输出中的三份分别对第一份的对象和 bitcode 做完整字节哈希比较，共 48 对一致。
- [随仓脚本](https://github.com/layola13/sci/blob/8725c6d312082d2f4d9e476c10fd71a059ab39ce/tools/check_strict_text.py#L125-L169)另计：LLVM 开 24/24 组，关 4/4 组（仅 check）。显式运行，不是平台 CI。兼容对照默认合法，显式严格冷暖均拒绝，错误原因为 `result_binding`，指令索引为 4（不是行号）。脚本检查指定输出目录，不声称编译器没有写缓存。
- 复核条件：同工具链、版本参数、主机链接器和标准库，使用独立可写工作目录。下列环境变量分别指向两个版本的可信编译器和工作目录，命令只调用编译器：

```sh
python3 tools/check_strict_text.py --sa "$SA_ON" --baseline "$PARENT_ON" --work-dir "$WORK"
python3 tools/check_strict_text.py --sa "$SA_OFF" --baseline "$PARENT_OFF" --work-dir "$WORK" --check-only
```

**不得合并口径：** 本表没有执行生成物，没有验证运行时正确性、后端实际清理/分配失败、宿主权限与运行时原子性。没有为此固定提交作 Linux 或 Windows 平台 CI 通过声明。只要仍有要求中的入口或整类没有实证，就不把阶段二写成全面通过；更不能把它当成后续正式验收。

## 5. 后续核对：通过准入后，谁拿着本轮证据？

本节固定在 [5ea766c2](https://github.com/layola13/sci/commit/5ea766c24f36f4356efc069b023d3048e9dd0911)，树 `aee01f36ea3e83e6b53ac2527223a6a991e1a67b`；直接对照 [881f901b](https://github.com/layola13/sci/commit/881f901bbe14fa7e8f4edb0bf97d51051f93e8d6)。**三条入口共用一个交付前检查点；交付后没有单一的凭证消费点。** 这不是对生成器实际执行了哪些清理的判断。

1. [领取模块](https://github.com/layola13/sci/blob/5ea766c24f36f4356efc069b023d3048e9dd0911/src/cli/compile_core.zig#L53-L101)时，`NativeInput.take` 内的 `NativeModule.borrow` 仍有原输入、声明、注解及 `Admission`。[同批身份](https://github.com/layola13/sci/blob/5ea766c24f36f4356efc069b023d3048e9dd0911/src/verifier/text_schedule.zig#L323-L336)是必要条件。仅当[每个声明都有直线分区](https://github.com/layola13/sci/blob/5ea766c24f36f4356efc069b023d3048e9dd0911/src/verifier/text_schedule.zig#L534-L547)且[合批与依赖完成](https://github.com/layola13/sci/blob/5ea766c24f36f4356efc069b023d3048e9dd0911/src/verifier/text_schedule.zig#L595-L604)，才附加[内容核对](https://github.com/layola13/sci/blob/5ea766c24f36f4356efc069b023d3048e9dd0911/src/verifier/text_schedule.zig#L232-L248)：原指令、签名与槽映射、按序符号名和完整注解（包括逐点增量）。不一致报 `WrongTextHandoff`。摘要只补充同批核对，不能替代任一声明的证明，也不是历史产物的证明。
2. 已获严格准入的[双出口及混合正控](https://github.com/layola13/sci/blob/5ea766c24f36f4356efc069b023d3048e9dd0911/src/verifier/text_schedule.zig#L1368-L1408)仍需原有逐路径证明，但其**整模块**标为 `other_plans`，不作上面的附加值核对。这不是兼容路线。兼容输入仍领不到严格凭证。
3. `take` 返回的是 `*const CompileOk`，不含 `Admission`。[实际 VerifyOk](https://github.com/layola13/sci/blob/5ea766c24f36f4356efc069b023d3048e9dd0911/src/verifier/reg_state_change.zig#L26-L69)保留注解、稀疏增量、函数签名和符号表。顶层只读指针不等于所有嵌套切片均为深只读。[编译单元生命周期](https://github.com/layola13/sci/blob/5ea766c24f36f4356efc069b023d3048e9dd0911/src/cli/types.zig#L174-L217)中，exe 在返回前释放原指令数组和包标识；obj/static 的原数组随单元销毁。不能在 exe 发射时再读原数组或重走依赖它的摘要。

|入口|交付后首次发射的实参及去向|
|---|---|
|[普通 obj](https://github.com/layola13/sci/blob/5ea766c24f36f4356efc069b023d3048e9dd0911/src/cli/build_exe.zig#L479-L504) / [静态库](https://github.com/layola13/sci/blob/5ea766c24f36f4356efc069b023d3048e9dd0911/src/cli/build_lib.zig#L199-L219)|按值传 `owned.verified`，底层切片仍属同一单元。[emitLlvmcToArtifacts](https://github.com/layola13/sci/blob/5ea766c24f36f4356efc069b023d3048e9dd0911/src/emit_llvm_llvmc/emit_llvmc_internal.zig#L355-L390)独立读取签名、符号和注解。|
|[普通 exe](https://github.com/layola13/sci/blob/5ea766c24f36f4356efc069b023d3048e9dd0911/src/cli/build_exe.zig#L388-L395)|同一单元的 `owned.verified` 经 [ToFile](https://github.com/layola13/sci/blob/5ea766c24f36f4356efc069b023d3048e9dd0911/src/emit_llvm_llvmc/emit_llvmc_internal.zig#L622-L627) → [emitLlvmc](https://github.com/layola13/sci/blob/5ea766c24f36f4356efc069b023d3048e9dd0911/src/emit_llvm_llvmc/emit_llvmc_internal.zig#L347-L353) → [emitLlvmcInternal](https://github.com/layola13/sci/blob/5ea766c24f36f4356efc069b023d3048e9dd0911/src/emit_llvm_llvmc/emit_llvmc_internal.zig#L45-L88)。不是上行的函数体。|
|[增量 exe](https://github.com/layola13/sci/blob/5ea766c24f36f4356efc069b023d3048e9dd0911/src/cli/build_exe.zig#L124-L141) / 增量 obj|[按函数](https://github.com/layola13/sci/blob/5ea766c24f36f4356efc069b023d3048e9dd0911/src/cli/build_exe.zig#L805-L852)读取注解和签名，仍传整份 `compiled.verified` 和任务号；`ToObject` 进入 `Internal`。增量 obj 还另发整模块 bitcode。|
|分片 exe（本次只读源码）|[工作项](https://github.com/layola13/sci/blob/5ea766c24f36f4356efc069b023d3048e9dd0911/src/cli/build_exe.zig#L207-L241)借用[相同 verified 地址](https://github.com/layola13/sci/blob/5ea766c24f36f4356efc069b023d3048e9dd0911/src/cli/build_exe.zig#L258-L264)，解引用后经 `ToObject` 传入分片号，[完成汇合](https://github.com/layola13/sci/blob/5ea766c24f36f4356efc069b023d3048e9dd0911/src/cli/build_exe.zig#L306-L335)后才释放单元。小例指定 jobs=2 不等于触发[模块分片](https://github.com/layola13/sci/blob/5ea766c24f36f4356efc069b023d3048e9dd0911/src/cli/build_exe.zig#L174-L190)。|

**本机复核。** 与第 4 节相同工具链，重建直接前版和本版，LLVM 开/关各 3/3 步。本版定向单测 Debug、ReleaseSafe 各 60/60，含[纯状态错配](https://github.com/layola13/sci/blob/5ea766c24f36f4356efc069b023d3048e9dd0911/src/verifier/text_schedule.zig#L1122-L1170)；显式随仓脚本分别 24/24、4/4。以下两组复用该脚本的 `exercise`，只在本地调用时改用下列正控，不改脚本。jobs=1 用默认优化，jobs=2 加 `--release-fast`；每个配置分别比较严格冷、默认、严格暖、直接前版默认的输出集合与完整文件哈希。文件比较次数不是独立程序数。

- 全直线：[route_by_basic 和 route_by_copy](https://github.com/layola13/sci/blob/5ea766c24f36f4356efc069b023d3048e9dd0911/src/verifier/text_schedule.zig#L798-L817)，exe 另带普通零返回 main。obj/exe/static 共 6 组，66 对文件相同。
- 直线与分支混合：obj/static 用 `quote + service_fee`（基本分支先），exe 用 `service_fee + main`（加急分支先），均为上面的双出口正控。加测增量 obj/exe，共 10 组，90 对文件相同。
- 仅计编译器进程墙钟时间：上述两份 obj 输入，`--strict-text --json --jobs 1`，同一目录，每版各预热一次，再交替先后做六对。前版 → 本版中位数（毫秒）：全直线 check 58.30 → 58.28，build-obj 91.24 → 87.51；混合 check 56.34 → 56.25，build-obj 85.31 → 83.63。各项本版更慢分别为 2、3、3、2 对。启动与调度噪声在内，**不能判定提速或零开销**。

**最小后续接口（未实现）。** 在原单元交付时产生仅在本次任务存活的内部借用视图，绑定活的签名、符号与注解、任务和允许的分片范围；让两条发射路径共用同一只读核对，禁止用裸 `VerifyOk` 补发凭证。不得依赖已释放的原文或已销毁的计划。仅在验证器里重复计算摘要不能证明交付后的消费，更不能证明后端释放次序、失败路径或运行时效果。此节无运行或平台 CI 结论。

**本机非增量 obj / static 的最小接点（未实现）。** 上表第一行的两个调用者分别在 `build_exe.zig:500`、`build_lib.zig:217` 调用 `emitLlvmcToArtifacts`。发射器收到的是按值传入的 `VerifyOk`，不是本轮任务或收据；两处都需在调用者侧、原单元仍存活时核对真实传入的视图。最小方案是让同一内部借用绑定本次领取的单元、请求种类和静态库的导出合同，在发射前核对这份 `VerifyOk` 的来源与内容，随后直接用已核视图传参；不把原指令或 `Admission` 传进生成器。仅当整个模块已有直线凭证时才适用这项额外核对，不符应停止，不以裸值或再次领取替代。没有修改任一调用者，也没有把 exe、分片、增量或混合模块计入这项证明。

## 6. 严格合批的逐点核账（与发射消费分开）

代码 [eb6c43ec](https://github.com/layola13/sci/commit/eb6c43ecd86ad15059c425b0e4775bb4caafeac1)，树 `6eaa867ff7c11e02fd5f5307986b4393401e5be7`；直接前版 [b0b29205](https://github.com/layola13/sci/commit/b0b29205cfab3b363a2fcd8859bc9ea659b32581)。本节只改验证器的 [合批判定](https://github.com/layola13/sci/blob/eb6c43ecd86ad15059c425b0e4775bb4caafeac1/src/verifier/text_schedule.zig#L541-L604)。逐条按同一声明还原操作数，并核对原指令后，复用 [已有分类](https://github.com/layola13/sci/blob/eb6c43ecd86ad15059c425b0e4775bb4caafeac1/src/verifier/text_effects.zig#L74-L88) 和 [同一结构约束](https://github.com/layola13/sci/blob/eb6c43ecd86ad15059c425b0e4775bb4caafeac1/src/verifier/text_schedule.zig#L340-L350)：

- 每个声明区间的首项必须是声明，后续不能再有声明。[声明](https://github.com/layola13/sci/blob/eb6c43ecd86ad15059c425b0e4775bb4caafeac1/src/verifier/verify_body.zig#L672-L684)和[标签](https://github.com/layola13/sci/blob/eb6c43ecd86ad15059c425b0e4775bb4caafeac1/src/verifier/verify_body.zig#L699-L736)的注解均须零步、空增量。标签处恢复的是前驱状态，不是新执行的资源动作。
- [可执行指令](https://github.com/layola13/sci/blob/eb6c43ecd86ad15059c425b0e4775bb4caafeac1/src/verifier/verify_body.zig#L937-L961)即使没有改动寄存器也必须记一步。[流式合批](https://github.com/layola13/sci/blob/eb6c43ecd86ad15059c425b0e4775bb4caafeac1/src/verifier/free_annotated_slice.zig#L190-L203)与[剩余批次合并](https://github.com/layola13/sci/blob/eb6c43ecd86ad15059c425b0e4775bb4caafeac1/src/verifier/free_annotated_slice.zig#L381-L395)都复制了步数与增量；合并后，位置与角色必须对应；同样的总步数不等于同一份逐点记录。声明位置不符报 `WrongTextDeclaration`，结构增量或步数不符报 `WrongTextStructure`。处置义务仍单独由原计划核对。
- 先前仅直线分区在这里单独检查声明增量。现在全直线和含分支的严格模块都核对以上条件；[最终附加值核对](https://github.com/layola13/sci/blob/eb6c43ecd86ad15059c425b0e4775bb4caafeac1/src/verifier/text_schedule.zig#L607-L616)仍限全直线。含双出口的严格混合模块仍为 `other_plans`，必须有每条路径的原证明。兼容输入没有新增凭证。

**仅编译和纯状态。** 沿用第 4 节工具链重建两版，LLVM 开、关各 3/3；本版 Debug 和 ReleaseSafe 定向单测各 61/61，含[位置与增量的抽象对照](https://github.com/layola13/sci/blob/eb6c43ecd86ad15059c425b0e4775bb4caafeac1/src/verifier/text_schedule.zig#L1134-L1149)。显式运行 `tools/check_strict_text.py` 对比直接前版，LLVM 开 24/24，关时仅 check 4/4。另以直线程序做 64 次 check、32 次 obj 构建，48 对文件逐字相同；沿用第 5 节的 [混合双出口正控](https://github.com/layola13/sci/blob/eb6c43ecd86ad15059c425b0e4775bb4caafeac1/src/verifier/text_schedule.zig#L1397-L1439) 做普通 obj、static 各两种配置，54 对文件逐字相同。文件对不等于程序数；这些结果不证明交付后实际消费、清理策略、运行时行为或平台 CI。

## 7. 一次复跑本机准入矩阵（第二阶段，非运行时验收）

下表是编译器基线 [fd2f1f1d](https://github.com/layola13/sci/commit/fd2f1f1dc02d667d05060727492b9a3f721d08e2)，树 `466a3b5e6a0723e1ba55ede51109baef5039e4a6` 的历史结果。复跑旧范围使用[未加多参组的脚本](https://github.com/layola13/sci/blob/8c582e9a327527b27ad138d3dc25063b6d888c41/tools/check_strict_text.py)；[当前脚本](../tools/check_strict_text.py)要求第 7.2 节的编译器。按第 4 节准备同一工具链的可信编译器及空闲工作目录，显式运行：

```sh
python3 tools/check_strict_text.py --stage2 --sa "$SA_ON" --baseline "$PARENT_ON" --work-dir "$WORK"
python3 tools/check_strict_text.py --stage2 --sa "$SA_OFF" --baseline "$PARENT_OFF" --work-dir "$WORK" --check-only
```

|编译入口|已签正控（复用普通[直线和分支](https://github.com/layola13/sci/blob/fd2f1f1dc02d667d05060727492b9a3f721d08e2/src/verifier/text_schedule.zig#L1280-L1444)、[单回边、相邻问号和直接调用](https://github.com/layola13/sci/blob/fd2f1f1dc02d667d05060727492b9a3f721d08e2/src/verifier/text_schedule.zig#L1564-L1672)）|新增 jobs=1/2 配对数|
|---|---|---:|
|`check`|direct（同模块直接借用和定宽存取）、move（局部所有者移动）、mixed（标量与独立双出口）、loop（单回边）、transfer（内部接手释放）、read（内部只读）、question（标量叶与相邻 `?`）|7|
|`build-obj`|同上七组|7|
|`build-exe`、静态 `build-lib`、增量 obj/exe|每入口一组 mixed；exe 含普通 main，静态库按实际导出生成合同|4|

原冒烟矩阵保留默认/严格、严格拒绝与输出目录不变检查。原生冒烟的 jobs=2 同时启用 ReleaseFast，**不**拿它与 jobs=1 比字节。新矩阵每对用相同路径、相同源码、相同优化、独立新建的项目目录，先比较每边严格首编、默认、严格复编、前版默认，再比较两边。check 核对严格标记、verdict 冷暖及 token/指令数；构建核对完整输出文件相对名与 SHA-256，不比较缓存目录或宣称构建命中。任一处不符即停止。

本机显式回归：LLVM 开 18 对、合计 60 组（原 24 + 36），关时仅 check 7 对、合计 18 组（原 4 + 14）。一组是一份源码、一个入口和一档 jobs 的多次调用，不是缺陷数、程序数或 CI 状态。未执行产物，未触发运行时失败。

**清理处置核对的先后顺序（尚未完成）：** 先区分同根实际释放、仅结束视图和交接给另一持有者，在汇合或调用处保留各路径的真实处置；再看第 5 节所列领取后至首次发射的实际视图能否逐单元对应。该边界现在没有统一消费凭据，不能由产物相等代证。之后才可另核对后端实际记录和退出次序。本文不为第 3 节七类、其它入口、运行时或平台 CI 补签。

### 7.1 同函数多参数整数投影（[同型输入版脚本](https://github.com/layola13/sci/blob/e7641d81b3ef940271439c020d385c6637b2ff8f/tools/check_strict_text.py)，历史结果）

用第 7 节相同命令。被测编译器 `SA_ON` / `SA_OFF` 是 [d301b0df](https://github.com/layola13/sci/commit/d301b0dfc33288284e24b14a28275b0a0e58c58b)，树 `009d0b63189eb2ff908b44f17bd3d4cb277fb0d5`；`PARENT_ON` / `PARENT_OFF` 是直接前版 [8c582e9a](https://github.com/layola13/sci/commit/8c582e9a327527b27ad138d3dc25063b6d888c41)，树 `deeeda632eb763914d7b6f8a6dba423bf0059d25`。前版的 `src/`、`build.zig` 与第 9.1 节的 `d5a17107` 完全相同，本次复用其同工具链二进制。这里不改变编译器或 CI。

同一函数内先[限定按值同型整数](https://github.com/layola13/sci/blob/d301b0dfc33288284e24b14a28275b0a0e58c58b/src/verifier/text_effects.zig#L4198-L4251)，再[冻结所有输入并逐槽核对终值](https://github.com/layola13/sci/blob/d301b0dfc33288284e24b14a28275b0a0e58c58b/src/verifier/text_effects.zig#L4328-L4410)。未返回的输入也要与本次声明、类型和实际状态一致。每个未签对照单独编译，不能让第一个未证点遮住下一个。

|新增模块|默认模式（两版）|`d301b0df` 显式严格模式|
|---|---|---|
|`project`：分别取首参、次参、三参中间值或该值的一层新局部副本|通过|整模块通过|
|`different-width`：`u64, u32` 返回第二个 `u32`|通过|拒证 `scalar_contract`，指令 0|
|`different-sign`：`u32, i32` 返回第二个 `i32`|通过|拒证 `scalar_contract`，指令 0|
|`unrelated-literal`：两个 `i32` 输入返回常量 7|通过|拒证 `result_binding`，指令 1|

指令从 0 开始计入声明。拒证必须是 `MissingStrictTextPermit`，严格首编、默认通过后的严格复编都核对；原生构建另核对暖缓存下空输出目录。拒证前后输出目录及成员的文件身份、时间、大小和内容摘要必须不变。前版只作默认模式对照，不要求它签发新范围的凭证。

新增组只测非增量 `check`、本机 obj、exe 和静态库，同一路径、同优化分别对照 jobs=1/2；原增量组不变。实测 LLVM 开新增 16 对，合计 **34 对、92 组**；关时仅 check 新增 4 对，合计 **11 对、26 组**。四组合法源码默认均与前版相符；`project` 的严格冷暖与默认结果一致。检查比较 token/指令数，构建比较输出集合与逐文件 SHA-256。这是纯数值的入口与返回证明，不涉及多参数调用、算术、资源或跨函数别名，也不是目标运行、阶段通过或平台 CI。

### 7.2 每个输入按自己的类型核对（当前 `--stage2`）

同一函数可有不同宽度和符号的定宽整数输入。**被选中的原值或其一层新副本必须与返回类型完全相同**。其余形参只能保留各自的入口类型与 `active` 状态，不能用另一个同宽值代替。选择时记录声明类型，终结时再逐槽核对本次真实绑定与状态。逻辑值 `i1`（含 `bool`）、转换、算术、资源及跨函数传参都没有借此扩大严格范围。

被测 [verifier](../src/verifier/text_effects.zig#L4188-L4309) 和[矩阵](../tools/check_strict_text.py#L49-L81)的 Git blob 分别为 `cf51748e90ba0d4331f06e2d49a0cddffc48b2bb` 和 `d79b9d4bf82abad4c4d68aab2822b2163d96862a`。直接前版 [e7641d81](https://github.com/layola13/sci/commit/e7641d81b3ef940271439c020d385c6637b2ff8f) 的编译器源码及构建入口与第 7.1 节的 `d301b0df` 相同。用第 7 节命令与同工具链前版默认模式比较：

- `different-width`、`different-sign` 保持原输入，严格冷暖从拒证转为通过；新增 `typed-copy` 从 `(u64, i32, u32)` 取第二个值的一层副本返回 `i32`。三组均核对 jobs=1/2 的 check、非增量 obj、exe 与静态库。默认检查计数、生成物文件集合及字节均与前版一致。`unrelated-literal` 仍在指令 1 具名拒证，输出目录不变。
- LLVM 开合计 **38 对、100 组**，关时仅 check **12 对、28 组**。定向 Zig 测试 Debug、ReleaseSafe 各 12/12（含装载项），用[纯状态](../src/verifier/text_effects.zig#L5350-L5401)区分选错槽、返回类型不符、未选输入与冻结记录不符和逻辑值。
- 另对 `typed-copy` 以 `-g` 和 jobs=1 生成对象及 bitcode，前版默认和本版严格逐字相同。IR 从第二参数经本地副本返回 32 位原值；LLVM 的 `i32` 本身不能证明符号，源类型由声明与上述逐槽证明核对。不执行目标，不据此推断多参数调用、运行时、平台 CI 或阶段通过。

### 7.3 不带 `?` 的普通内部按值调用：缺少跨声明的来源凭证

只读对照 [b8d78d4f](https://github.com/layola13/sci/commit/b8d78d4fe9e22cf207c1988c7dd954c71da0d6b7)。第 7.2 节能证明**叶函数自身**返回了哪个整数值，不能据此证明某次调用返回了调用方的哪一个实参。这里说的是同一模块内无资源、无运算的普通直接调用，不含 `?`。未扩签、未新增调用样例或运行结果。

|环节|已有依据|不能据此推出|
|---|---|---|
|叶内的值|[逐槽冻结及终结](https://github.com/layola13/sci/blob/b8d78d4fe9e22cf207c1988c7dd954c71da0d6b7/src/verifier/text_effects.zig#L4337-L4436)核对当前声明、原输入、唯一返回值与其余活槽。[一层复制](https://github.com/layola13/sci/blob/b8d78d4fe9e22cf207c1988c7dd954c71da0d6b7/src/verifier/text_forward.zig#L200-L217)提交时保存新绑定。|[本地终结收据](https://github.com/layola13/sci/blob/b8d78d4fe9e22cf207c1988c7dd954c71da0d6b7/src/verifier/text_effects.zig#L938-L954)只带本批、签名、指令片段与终点；没有独立交付所选原形参序号和复制来源。|
|调用现场|[实参解析与逐项检查](https://github.com/layola13/sci/blob/b8d78d4fe9e22cf207c1988c7dd954c71da0d6b7/src/verifier/verify_body_arms_call_return.zig#L67-L170)校验参数个数、前缀与可读性；[目标槽初始化](https://github.com/layola13/sci/blob/b8d78d4fe9e22cf207c1988c7dd954c71da0d6b7/src/verifier/verify_body_arms_call_return.zig#L263-L298)可标为标量。|可读、同宽或标量标志都不是实参到形参的精确类型与位置凭证。不能从返回类型反推选中来源。|
|依赖与合批|[普通调用选路](https://github.com/layola13/sci/blob/b8d78d4fe9e22cf207c1988c7dd954c71da0d6b7/src/verifier/text_effects.zig#L3117-L3123)使用[资源合同](https://github.com/layola13/sci/blob/b8d78d4fe9e22cf207c1988c7dd954c71da0d6b7/src/verifier/text_effects.zig#L1995-L2028)；现有[标量叶合同](https://github.com/layola13/sci/blob/b8d78d4fe9e22cf207c1988c7dd954c71da0d6b7/src/verifier/text_effects.zig#L341-L354)和[两端配对](https://github.com/layola13/sci/blob/b8d78d4fe9e22cf207c1988c7dd954c71da0d6b7/src/verifier/text_effects.zig#L2800-L2849)只用于可失败的单输入叶与相邻 `?`。[最终合批](https://github.com/layola13/sci/blob/b8d78d4fe9e22cf207c1988c7dd954c71da0d6b7/src/verifier/text_schedule.zig#L625-L641)在逐条核对后按依赖顺序解析。|依赖顺序本身不产生新边。普通本地叶没有这类边收据，不能套用资源接管或可失败结果的凭证。|

**更新至 [4f8b3e53](https://github.com/layola13/sci/commit/4f8b3e534390df9112f6e9c95f6ace7bdb8e97d0)：仅测试构建能观察独立叶的来源，调用链仍未证。** [确认复制](https://github.com/layola13/sci/blob/4f8b3e534390df9112f6e9c95f6ace7bdb8e97d0/src/verifier/text_effects.zig#L3649-L3672)时取真实源、目的与位置，[终结封存](https://github.com/layola13/sci/blob/4f8b3e534390df9112f6e9c95f6ace7bdb8e97d0/src/verifier/text_effects.zig#L4160-L4176)后才有[原形参序号、符号、类型与终值槽](https://github.com/layola13/sci/blob/4f8b3e534390df9112f6e9c95f6ace7bdb8e97d0/src/verifier/text_effects.zig#L938-L1015)。[三项普通叶对照](https://github.com/layola13/sci/blob/4f8b3e534390df9112f6e9c95f6ace7bdb8e97d0/src/verifier/free_annotated_slice.zig#L1004-L1044)以 j1/j2 核对直返和一层副本。它们没有调用者；这不是普通调用的验收。

**为什么不能把现有记录直接拼成同批调用证明（本次只读）：**

1. **实参映射只在调用现场可见。** [armCall](https://github.com/layola13/sci/blob/4f8b3e534390df9112f6e9c95f6ace7bdb8e97d0/src/verifier/verify_body_arms_call_return.zig#L67-L81) 持有已解析调用和本批目标声明；[逐实参循环](https://github.com/layola13/sci/blob/4f8b3e534390df9112f6e9c95f6ace7bdb8e97d0/src/verifier/verify_body_arms_call_return.zig#L141-L170)的 `arg_idx` 是形参位置，`arg_id` 是调用方当前槽。[readCheck](https://github.com/layola13/sci/blob/4f8b3e534390df9112f6e9c95f6ace7bdb8e97d0/src/verifier/collect_metadata.zig#L481-L499)检查可读性，不记录这个槽的原始定义，也不对照两端精确类型。返回时解析对象释放。[工作线程交付](https://github.com/layola13/sci/blob/4f8b3e534390df9112f6e9c95f6ace7bdb8e97d0/src/verifier/reg_state_change.zig#L109-L121)和[两段合并共用的 Walk.merge](https://github.com/layola13/sci/blob/4f8b3e534390df9112f6e9c95f6ace7bdb8e97d0/src/verifier/text_schedule.zig#L701-L723)只带注解、计量和检查范围状态，不带这个映射。
2. **被调叶在同一批也没有签证。** 普通非资源调用不满足[已有接收规则](https://github.com/layola13/sci/blob/4f8b3e534390df9112f6e9c95f6ace7bdb8e97d0/src/verifier/text_effects.zig#L2055-L2090)。[调用选路](https://github.com/layola13/sci/blob/4f8b3e534390df9112f6e9c95f6ace7bdb8e97d0/src/verifier/text_effects.zig#L3170-L3185)若先遇到此缺口即报告 `direct_call`；[模块选路](https://github.com/layola13/sci/blob/4f8b3e534390df9112f6e9c95f6ace7bdb8e97d0/src/verifier/text_schedule.zig#L415-L457)在分配本地收据前已返回兼容。[只有严格模块才挂载 exit_plans](https://github.com/layola13/sci/blob/4f8b3e534390df9112f6e9c95f6ace7bdb8e97d0/src/verifier/free_annotated_slice.zig#L763-L784)，兼容模式也[不为这种调用登记接收者](https://github.com/layola13/sci/blob/4f8b3e534390df9112f6e9c95f6ace7bdb8e97d0/src/verifier/collect_metadata.zig#L160-L178)。所以即便叶单独可签，同批[只读观察点](https://github.com/layola13/sci/blob/4f8b3e534390df9112f6e9c95f6ace7bdb8e97d0/src/verifier/free_annotated_slice.zig#L890-L906)也没有该叶的来源可读。

**下一步的必要条件：** 先在同一次验证中同时保留两端证据，再谈接线。调用方须从真实入参初始化追踪到按次序解析的槽与对应形参，逐位核准声明、符号、精确类型、未重绑；被调方须独立完成同批叶终结。只有选中形参映射到唯一实参、结果为新槽且实际返回消费该槽，才能讨论调用证明。错批、错序、错型、缺终结都须保持未证。现有记录不足，不从名字或裸注解重建、不另验一次叶来补齐、不改准入。

### 7.4 结构决策：同批旁观，不发证（设计，未实现）

**只研究一条边：** 同模块普通直线函数把自己的定宽按值整型形参传给一个内部叶，叶直接返回所选形参或它的一层同型副本，调用方原样返回新结果。无转换、运算、资源、外部调用、递归或 `?`。下图以 [f1c876f9](https://github.com/layola13/sci/commit/f1c876f97ed062164dd813690d47bbeb060e6e7f) 为准；虚线是将来仅在测试构建、同一次验证内可观察的值，不是第二条准入通道。

```text
Selection.choose ── strict ──→ 原 ExitPlan、真实正文和调用 DAG ──→ 原 Permit
       │
       └─ compatibility ──→ 原正文检查 ──→ 原 finish ──→ 兼容原因，不发 Permit
                              ┆               ┆
                  同批 worker 各写自己的格     ┆ 仅在原决定已完成后读
                   ├─ 调用点 + 调用方终结 ────┤
                   └─ 叶的实际终结 ──────────┴→ 一致 / 未证（当批销毁）
```

**两条不可突破的约束。** [兼容收口](https://github.com/layola13/sci/blob/f1c876f97ed062164dd813690d47bbeb060e6e7f/src/verifier/text_schedule.zig#L530-L554)要求 `exit_plans` 为空，即使调度完整也只能绑定诊断；[严格请求](https://github.com/layola13/sci/blob/f1c876f97ed062164dd813690d47bbeb060e6e7f/src/verifier/text_schedule.zig#L265-L284)遇兼容必须报 `MissingStrictTextPermit`，不重试。[严格收口](https://github.com/layola13/sci/blob/f1c876f97ed062164dd813690d47bbeb060e6e7f/src/verifier/text_schedule.zig#L625-L641)只接受本批所有动作及依赖已经核准的计划。候选既不是 `ExitPlan`、`CallProof` 或 `Authority`，也没有转换成这些类型的操作；不写入 `VerifyOk`、`Admission`、接收者表、缓存或发射输入。无论候选是否一致，原检查错误、默认结果和严格缺证均不变。

|同批时间点|最小观察内容与停止线|
|---|---|
|[选路、预检和调度](https://github.com/layola13/sci/blob/f1c876f97ed062164dd813690d47bbeb060e6e7f/src/verifier/free_annotated_slice.zig#L763-L796)|不改选路，不在预检写样本。只在测试请求下为**这一次**正式正文验证预留两个按声明分开的单写格。以活批次、本次原输入片段、声明序号和声明内指令偏移定位，不用线程号、完成次序或文本名字。新批从空开始，常规构建无观察存储。|
|[形参初始化](https://github.com/layola13/sci/blob/f1c876f97ed062164dd813690d47bbeb060e6e7f/src/verifier/text_effects.zig#L4411-L4434)与[真实调用点](https://github.com/layola13/sci/blob/f1c876f97ed062164dd813690d47bbeb060e6e7f/src/verifier/verify_body_arms_call_return.zig#L141-L170)|两端分别核对其当前声明、原形参、槽、符号、精确类型和未重绑事实。在已解析的 `arg_idx` 处保存调用方原输入对应的当前槽与目标声明该位置形参的对应关系，逐位置恰一次；不可把形参序号当实参槽号，也不能仅核选中的一位。只在本次调用检查及真实增量都通过后确认该记录。|
|[正文提交](https://github.com/layola13/sci/blob/f1c876f97ed062164dd813690d47bbeb060e6e7f/src/verifier/verify_body.zig#L937-L960)与[叶的原值投影](https://github.com/layola13/sci/blob/f1c876f97ed062164dd813690d47bbeb060e6e7f/src/verifier/text_effects.zig#L939-L1015)|叶必须用自身本轮真实终结，若为副本还须有同一源和该次已提交复制。调用方须有未占用新槽变为有效结果、同槽在唯一返回时被消费的两条实证，符号与精确类型匹配。叶选中第 k 个形参，只能关联**该调用**第 k 个实参的原始来源。任何一端无记录都不推断另一端。|
|[合批与签名转移](https://github.com/layola13/sci/blob/f1c876f97ed062164dd813690d47bbeb060e6e7f/src/verifier/free_annotated_slice.zig#L798-L824)|原决定成功后才核对两格，按现有[作用域比对](https://github.com/layola13/sci/blob/f1c876f97ed062164dd813690d47bbeb060e6e7f/src/verifier/text_effects.zig#L2814-L2839)要求核实批次、转移后的真实签名、源片段和终止位置，再把实际增量与合批注解对照。不得保留已释放的解析对象、旧签名头或 worker 局部指针。注解只能核对，不能反造映射。|

**为什么先停在设计。** 当前[入口冻结](https://github.com/layola13/sci/blob/f1c876f97ed062164dd813690d47bbeb060e6e7f/src/verifier/text_forward.zig#L114-L148)依赖已选计划，[调用边界](https://github.com/layola13/sci/blob/f1c876f97ed062164dd813690d47bbeb060e6e7f/src/verifier/text_forward.zig#L176-L186)不会自动保留跨调用的来源；[叶观察点](https://github.com/layola13/sci/blob/f1c876f97ed062164dd813690d47bbeb060e6e7f/src/verifier/free_annotated_slice.zig#L890-L904)只读严格结果。现有 DAG 的[排序](https://github.com/layola13/sci/blob/f1c876f97ed062164dd813690d47bbeb060e6e7f/src/verifier/text_effects.zig#L2348-L2386)可提供先决顺序，[解析](https://github.com/layola13/sci/blob/f1c876f97ed062164dd813690d47bbeb060e6e7f/src/verifier/text_effects.zig#L2429-L2469)却要求已绑定的真实收据，并非通用观察器。后续只考虑复用正式 worker 的同一次已核动作和终结，必要时抽出不带签发能力的共有比对；不把候选插入正式 DAG，不放松原检查。不另扫调用语法、不再跑一次叶、不另建图或第二套终结规则。若不能在保持原判定的前提下取得这些事实，结果就停在**未证**。

**可证伪条件（待验，不是测试结果）。** 同一合法输入调换声明顺序或使用 j1/j2，按各自当批声明归一后应指向相同业务输入；不跨批拼接。纯状态中任一端缺失、重复、过期、位置互换、类型或符号不符、目标重绑、终结或增量不符，都只能得到未证。即使两格一致，若严格请求变成成功、兼容原因消失、默认产物改变，或证据可跨批读取，也应判方案不合格。本节只做源码核对，不新增支持，不声称编译、运行或平台验收通过。

## 8. 处置证明在哪里结束？

只读核对 [2388244a](https://github.com/layola13/sci/commit/2388244ab8a6c4d840edb34ca02b3db01f98f46c)（树 `a383bb3800916fa8f7ef007bbf220ecb4591a26e`）的既有严格域。**SA 能核对一条路径该由谁结清；本机编译器领取的注解不是一张已经执行的释放清单。** 下文的“释放”仅指已证的语义动作。

### 8.1 从责任到终结

[正文](https://github.com/layola13/sci/blob/2388244ab8a6c4d840edb34ca02b3db01f98f46c/src/verifier/verify_body.zig#L937-L960)先取得本次类型状态差分，再提交动作、记录端点和后继，最后写注解。[账本](https://github.com/layola13/sci/blob/2388244ab8a6c4d840edb34ca02b3db01f98f46c/src/verifier/ownership_ledger.zig#L40-L58)里的 `pending` 指接收证据不足、责任未结，**不是**“验证通过但目标尚未执行”。同一验证会话内，持有槽及其代次标识一份绑定，资源根只在本次声明的作用域内比对。区分三种去向：

- **释放根**：[Post.confirm](https://github.com/layola13/sci/blob/2388244ab8a6c4d840edb34ca02b3db01f98f46c/src/verifier/text_effects.zig#L4672-L4716)要求当前持有者确实在本地结清；[合批配对](https://github.com/layola13/sci/blob/2388244ab8a6c4d840edb34ca02b3db01f98f46c/src/verifier/text_effects.zig#L1274-L1316)核对对应根和持有代、没有活视图，才移除该责任。局部移动只更换持有槽和代次，根仍有责任。
- **结束视图**：必须匹配建立时的父根、持有代和视图代；[结束借用](https://github.com/layola13/sci/blob/2388244ab8a6c4d840edb34ca02b3db01f98f46c/src/verifier/ownership_ledger.zig#L353-L366)只退该视图。尚有兄弟视图时，根的掩码可以不变。不能只认 `!` 的拼写、增量条数或一个 consumed 位。
- **移交**：[handed 与 released 分列](https://github.com/layola13/sci/blob/2388244ab8a6c4d840edb34ca02b3db01f98f46c/src/verifier/ownership_ledger.zig#L311-L330)。调用者交给形参不是本地释放，接收方须有单独的处置依据；只读访问不接管。下表不把一般指针返回或容器深清理列为已签。

|已签路径|本次所见的静态证据|不能由它推出|
|---|---|---|
|普通返回、显式分支|[逐动作核对](https://github.com/layola13/sci/blob/2388244ab8a6c4d840edb34ca02b3db01f98f46c/src/verifier/text_effects.zig#L1352-L1396)按本地角色比对实际稀疏增量；[分开返回](https://github.com/layola13/sci/blob/2388244ab8a6c4d840edb34ca02b3db01f98f46c/src/verifier/text_effects.zig#L1400-L1427)分别绑定释放、标签、终结与结果；[共同出口](https://github.com/layola13/sci/blob/2388244ab8a6c4d840edb34ca02b3db01f98f46c/src/verifier/text_effects.zig#L1531-L1619)分别核前驱。同根可带已证明的同一视图；异根按互斥路径处理。|不能用最后一个出口代替另一个，也不能把两条互斥路径当作顺序释放两次。|
|单标量叶及相邻 `?`|[早退](https://github.com/layola13/sci/blob/2388244ab8a6c4d840edb34ca02b3db01f98f46c/src/verifier/text_effects.zig#L3831-L3865)在成功值引入前核前缀；[合批切点](https://github.com/layola13/sci/blob/2388244ab8a6c4d840edb34ca02b3db01f98f46c/src/verifier/text_effects.zig#L1835-L1869)要求该前缀无挂账；[两端收据](https://github.com/layola13/sci/blob/2388244ab8a6c4d840edb34ca02b3db01f98f46c/src/verifier/text_effects.zig#L2823-L2852)另核成功值和末返回。|成功后才有的处置不能补早退。未触发失败、异常或取消。|
|单显式回边|[回边](https://github.com/layola13/sci/blob/2388244ab8a6c4d840edb34ca02b3db01f98f46c/src/verifier/ownership_ledger.zig#L709-L722)确认本次试算与头状态一致。[短期动作](https://github.com/layola13/sci/blob/2388244ab8a6c4d840edb34ca02b3db01f98f46c/src/verifier/text_effects.zig#L1661-L1718)携带试算号；[合批](https://github.com/layola13/sci/blob/2388244ab8a6c4d840edb34ca02b3db01f98f46c/src/verifier/text_effects.zig#L1788-L1829)逐对核短期取得与释放、建立与结束视图，再核稳定根和出口。|一次试算不是实际迭代；同一分配指令不代表下一轮仍是同一对象。|
|本模块普通调用|[接收正文](https://github.com/layola13/sci/blob/2388244ab8a6c4d840edb34ca02b3db01f98f46c/src/verifier/text_effects.zig#L2893-L2933)分别证明交付者与释放叶，或出借者与观察叶；[只读路径](https://github.com/layola13/sci/blob/2388244ab8a6c4d840edb34ca02b3db01f98f46c/src/verifier/text_effects.zig#L2670-L2702)由原持有者结清。[依赖签收](https://github.com/layola13/sci/blob/2388244ab8a6c4d840edb34ca02b3db01f98f46c/src/verifier/text_effects.zig#L2372-L2409)按实际调用边检查，[转发与连续调用](https://github.com/layola13/sci/blob/2388244ab8a6c4d840edb34ca02b3db01f98f46c/src/verifier/text_effects.zig#L2720-L2750)分别核内层接手、前一笔实例。|跨函数不能按相同的本地编号配对，更没有外部、递归或任意别名的证明。|

### 8.2 最后共同证据点与下一步

1. **可核的最后一处。** [签名移交后](https://github.com/layola13/sci/blob/2388244ab8a6c4d840edb34ca02b3db01f98f46c/src/verifier/free_annotated_slice.zig#L788-L806)，[Selection.finish](https://github.com/layola13/sci/blob/2388244ab8a6c4d840edb34ca02b3db01f98f46c/src/verifier/text_schedule.zig#L557-L644)能同时看见真实声明、原指令、合并后的注解、各路径收据和调用依赖。第 7 节的编译正控覆盖代表性路径，不能替代内部每条收据的检查。
2. **退出验证时，临时角色凭据不随结果返回。** [作用域退出](https://github.com/layola13/sci/blob/2388244ab8a6c4d840edb34ca02b3db01f98f46c/src/verifier/free_annotated_slice.zig#L752-L754)会[释放临时计划](https://github.com/layola13/sci/blob/2388244ab8a6c4d840edb34ca02b3db01f98f46c/src/verifier/text_schedule.zig#L372-L383)。[VerifyOk](https://github.com/layola13/sci/blob/2388244ab8a6c4d840edb34ca02b3db01f98f46c/src/verifier/reg_state_change.zig#L20-L57)带签名、符号等；每条注解只有基础指令、寄存器变化（槽、前后掩码）和步数，不带根令牌、视图代、前驱选择或调用签收链。[Permit](https://github.com/layola13/sci/blob/2388244ab8a6c4d840edb34ca02b3db01f98f46c/src/verifier/text_schedule.zig#L323-L336)核对同批活切片；全直线另有[内容对照](https://github.com/layola13/sci/blob/2388244ab8a6c4d840edb34ca02b3db01f98f46c/src/verifier/text_schedule.zig#L232-L247)，不能回推出已经销毁的角色收据。
3. **后续优先级，未实现。** 先在第 1 点尚有完整证据时，评估能否只读导出“声明内根与持有代、具体路径或调用边、处置角色、对应注解”的最小对照；不要从裸注解反推。再解决第 5 节 `take` 后至首次发射间缺少统一消费证据的问题，不能跨生命期持有旧计划。最后才有依据独立核对后端实际清理记录及出口次序。若只能重复比较同一掩码、摘要或文件字节，应停止，不能把它记成新增清理证明。

本节没有改验证器、发射入口或清理策略，没有执行产物、故障试验或平台 CI；不作阶段完成结论。

### 8.3 为什么不能用预选表证明两个根互不影响

**结论：保持 `disjoint_move`。** 本节只读核对 [7c768571](https://github.com/layola13/sci/commit/7c7685715a895de3de8a8b32155cd814318511db)（树 `b1ce09605d6990f24fc432b0cc1c6f30ce309063`）。[选择计划](https://github.com/layola13/sci/blob/7c7685715a895de3de8a8b32155cd814318511db/src/verifier/free_annotated_slice.zig#L764-L784)发生在[正文验证](https://github.com/layola13/sci/blob/7c7685715a895de3de8a8b32155cd814318511db/src/verifier/free_annotated_slice.zig#L799-L811)前。[预选表](https://github.com/layola13/sci/blob/7c7685715a895de3de8a8b32155cd814318511db/src/verifier/text_effects.zig#L4675-L4719)以扁平符号记录生产者类别：`heap` 带长度，`relocated` 不带原根，`direct_view` 不带父根。它能认出新名字，不能证明资源相异。账本要到[实际取得与移动](https://github.com/layola13/sci/blob/7c7685715a895de3de8a8b32155cd814318511db/src/verifier/ownership_ledger.zig#L274-L310)时才签发根令牌和每次持有代；移动换持有代，不换根。

|已有动作|本轮类型验证的依据|合批时实际保留的依据|
|---|---|---|
|建立、结束直接视图|[核对根和视图的变化](https://github.com/layola13/sci/blob/7c7685715a895de3de8a8b32155cd814318511db/src/verifier/text_effects.zig#L5308-L5361)，由[提交后事实](https://github.com/layola13/sci/blob/7c7685715a895de3de8a8b32155cd814318511db/src/verifier/text_effects.zig#L5235-L5252)确认父根、持有代、视图代。结束视图不释放父根。|[逐根配对](https://github.com/layola13/sci/blob/7c7685715a895de3de8a8b32155cd814318511db/src/verifier/text_effects.zig#L1652-L1694)要求当前持有者和当初打开的视图相符。仍有兄弟视图时，根的状态位可以不变。|
|普通定宽字段写入、读取|[IntegerField](https://github.com/layola13/sci/blob/7c7685715a895de3de8a8b32155cd814318511db/src/verifier/text_effects.zig#L638-L659)核对声明内的持有代、令牌、范围、偏移和类型。[ScalarAccess](https://github.com/layola13/sci/blob/7c7685715a895de3de8a8b32155cd814318511db/src/verifier/text_effects.zig#L4976-L5069)还核对当前无借用及本轮先写后读；中间只保留受支持的已核纯数值复制。|[ValueDelta](https://github.com/layola13/sci/blob/7c7685715a895de3de8a8b32155cd814318511db/src/verifier/text_effects.zig#L1548-L1588)保留原指令位置和零或一次寄存器编辑，[合批](https://github.com/layola13/sci/blob/7c7685715a895de3de8a8b32155cd814318511db/src/verifier/text_schedule.zig#L589-L608)核对本次声明、注解与收据。零编辑的写入也得有记录，但这张收据本身没有保留字段根令牌和持有代。|

[正式动作分类](https://github.com/layola13/sci/blob/7c7685715a895de3de8a8b32155cd814318511db/src/verifier/text_schedule.zig#L18-L33)已经区分视图与数值访问。[预选的共同限制](https://github.com/layola13/sci/blob/7c7685715a895de3de8a8b32155cd814318511db/src/verifier/text_effects.zig#L4737-L4790)则把建立视图和字段读写都记入 `access_at`；结束视图与释放根在正文按[实际绑定](https://github.com/layola13/sci/blob/7c7685715a895de3de8a8b32155cd814318511db/src/verifier/text_effects.zig#L197-L206)区分。预选执行到这一限制时，若函数同时出现移动与上述任一访问，报告两者首次出现位置中较后的一处，不发严格凭证。只拆开记录位置不会增加证据。

[已有抽象测试](https://github.com/layola13/sci/blob/7c7685715a895de3de8a8b32155cd814318511db/src/verifier/text_effects.zig#L6697-L6771)验证了两个独立根在两种动作顺序下各自结清，并拒收错根、旧代或重复凭据。该测试由账本签发两个根，未经过预选、类型掩码或发射；不能反推一段文本具备这个前提。

**下一个独立验收点（尚未实现）。** 仅对已签直线定宽字段，在[原提交点](https://github.com/layola13/sci/blob/7c7685715a895de3de8a8b32155cd814318511db/src/verifier/text_effects.zig#L4045-L4067)保留已核字段的按值身份，让对应写、读各自核对本声明仍在账的同根、同槽、同代、无活视图，再核同一字段。若相同掩码和偏移能让另一根或旧代的收据通过，即未达标。不能从裸注解反造身份，也不能借此开放移动与访问组合。本节未编译组合源、未执行目标或新增运行时验收。

## 9. 已签混合模块的交付核对与编译成本

本节更新第 5 节在旧版本观察到的直线限制。**现在只要是本轮已签模块，直线和混合都核交付内容；仍只核到 `check` 或原生单元的 `take()`。** 不是先算摘要再给模块签证。所有路径、声明、注解与调用依赖[先通过原验证](https://github.com/layola13/sci/blob/d5a17107e53d649d6cc5aa04ec4addf776264169/src/verifier/text_schedule.zig#L627-L641)，再[按序封存](https://github.com/layola13/sci/blob/d5a17107e53d649d6cc5aa04ec4addf776264169/src/verifier/text_schedule.zig#L184-L247)原指令、函数签名及槽映射、符号名序列和合批注解。领取时[先核三组活切片，再核内容](https://github.com/layola13/sci/blob/d5a17107e53d649d6cc5aa04ec4addf776264169/src/verifier/text_schedule.zig#L321-L335)。这是签发和领取两个时点，不据此删去任一检查；没有证明额外的重复扫描。

[混合正控及抽象配对](https://github.com/layola13/sci/blob/d5a17107e53d649d6cc5aa04ec4addf776264169/src/verifier/text_schedule.zig#L1422-L1489)使用同样声明、两种分支排列。两份各自获签；同一正控在 jobs=1/2 的封存值一致。只在抽象配对中取另一份的值，保留本轮切片，返回 `WrongTextHandoff`，不回退；兼容模块仍无严格凭证。第 8 节所说的[只读处置投影](https://github.com/layola13/sci/blob/d5a17107e53d649d6cc5aa04ec4addf776264169/src/verifier/free_annotated_slice.zig#L855-L980)现在可在测试构建中观察局部释放、结束视图、直接移交和相邻 `?` 的前后缀；它不是发射接口。

### 9.1 同条件小样本

- A = [直接前版](https://github.com/layola13/sci/commit/a5a4859eeda39b36ae6fd0d1f7dad9f5ff8b94a0) `a5a4859e`，树 `48612828b6ae3c8de1eb5d90b0bf544ea7b1a629`。B = [本版](https://github.com/layola13/sci/commit/d5a17107e53d649d6cc5aa04ec4addf776264169) `d5a17107`，树 `e23ef2c84e3bd5c66f8a1691798c77d00a4be90c`。两树只差 `src/verifier/text_schedule.zig`；同一 Linux x86-64 主机、Zig 0.17.0、LLVM 14、Debug 编译器、版本参数 `0.0.1-64f1454` 和同一标准库，产物默认优化。
- 直接取随仓 [STAGE2](https://github.com/layola13/sci/blob/d5a17107e53d649d6cc5aa04ec4addf776264169/tools/check_strict_text.py#L48-L77) 的 `direct`（直线：route_by_basic + route_by_copy）和 `mixed`（混合：quote + service_fee）。两版使用相同的绝对工作路径和同名 `orders.sa`，串行执行 `sa check orders.sa --json --jobs 1 --strict-text` 或 `sa build-obj orders.sa --json --jobs 1 -o out/orders.o --strict-text`。
- 每个输入和命令先各跑一轮 A、B 预热，不计入。正式 8 对，奇数轮 AB、偶数轮 BA，每两轮轮换四组的起始组。每版每轮先在全新项目和私有展开缓存目录跑一次（冷），保留缓存再跑一次（暖），随后把整目录移开。每次对象编译开始时输出目录都为空。这里的冷暖不指系统页缓存或机器冷启动。
- 共 128 次正式调用。从启动子进程前到收完输出计墙钟毫秒，含进程、调度、校验及适用的发射开销，不含输入准备、输出归档或比对。差值逐对算 B−A 再取中位数，**不等于**下表两个独立中位数相减；范围包含全部 8 对，未剔除离群值。

|输入|命令|项目缓存|A 中位|B 中位|配对差中位|配对差范围|B 更慢|
|---|---|---|---:|---:|---:|---:|---:|
|直线|check|冷|61.56|59.98|-1.29|-5.27 至 +19.84|2/8|
|直线|check|暖|57.93|58.28|-0.98|-36.91 至 +26.46|3/8|
|直线|build-obj|冷|90.55|90.16|-2.20|-22.76 至 +8.03|2/8|
|直线|build-obj|暖|90.04|85.46|-4.38|-14.03 至 +14.13|1/8|
|混合|check|冷|58.07|59.24|-0.12|-111.72 至 +8.30|4/8|
|混合|check|暖|55.63|56.38|-0.30|-4.45 至 +56.11|3/8|
|混合|build-obj|冷|87.58|89.97|+2.68|-20.16 至 +13.36|5/8|
|混合|build-obj|暖|84.78|89.43|+3.51|-1.99 至 +13.79|6/8|

64 次 `check` 均为严格成功，冷 32 次 verdict 未命中、暖 32 次命中，令牌数/指令数各自一致（直线 30/14，混合 24/11）。64 次对象编译均有新对象和 bitcode；按同输入、轮次、冷热逐对比较共 64 对文件，内容逐字相同。对象编译没有提供同样的命中报告，不把暖目录说成复用旧产物。

**解读：** 混合对象编译有变慢迹象（冷 +2.68、暖 +3.51 毫秒），混合检查的配对中位差接近零。所有组都出现正、负差，直线对照也有波动。不能把端到端差值直接归因于摘要，也不能认定零开销、提速或推断大工程表现。没有运行任何生成物；没有测量 `take()` 后的发射实参、后端清理、运行时或平台 CI，未据此判定阶段完成。

## 10. 普通出口的最小静态验收（第三阶段准备，非阶段通过）

**拟议的最小接口，不是已上线的能力。** 本节沿用第 8 节的角色定义，不再从操作码猜所有权。范围仅限已严格签证的当次普通文本。现有[最后共同观察点](https://github.com/layola13/sci/blob/d5a17107e53d649d6cc5aa04ec4addf776264169/src/verifier/free_annotated_slice.zig#L809-L826)是 `Selection.finish` 和调用依赖都成功以后、[释放计划](https://github.com/layola13/sci/blob/d5a17107e53d649d6cc5aa04ec4addf776264169/src/verifier/text_schedule.zig#L370-L381)以前。现在只有测试构建在这里读样本。

1. **谁持有。** 若将来需要贯穿发射，建议由 [NativeResult.ok](https://github.com/layola13/sci/blob/d5a17107e53d649d6cc5aa04ec4addf776264169/src/verifier/free_annotated_slice.zig#L626-L631) 连同已核单元移交一张只读期望表，接收的原生模块负责其存活与一次释放；[Admission.strict.Permit](https://github.com/layola13/sci/blob/d5a17107e53d649d6cc5aa04ec4addf776264169/src/verifier/text_schedule.zig#L321-L335) 只绑定本轮的表，不能单独延长其生命。每行至少保留单元与声明、路径或调用边、注解序号、声明内根令牌及持有代、角色。结束视图另带视图槽和代，移交另带目标声明、形参与边次序。只复制值，不保留工作账本或原文指针，不写入缓存。缺行、重行、错代、错边或未签证都是未证，不能解释成无需清理。
2. **何处核对。** 先在本轮严格准入后确认这些期望与合批注解对应，再由同一单元在交付时绑定任务与实际传入视图。第 5 节所述 `take()` 后至首次发射的统一消费证据仍缺，裸 `VerifyOk`、内容摘要或一份相同的对象都不能补造它。待消费链可证后，才有条件按同一键比对生成器实际处置记录与退出次序；移交不是释放，结束视图不能替根结清。本次没有新增该接口或改写清理策略。

### 10.1 可独立复跑的一条正控

本次只检验第 7 节 `direct` 正控的第一个普通出口 `route_by_basic`。语义期望取自[独立的验证器测试](https://github.com/layola13/sci/blob/d5a17107e53d649d6cc5aa04ec4addf776264169/src/verifier/free_annotated_slice.zig#L1016-L1034)：`parcel` 是根，`ticket` 是它的直接视图，先结束视图、后释放根、正常返回原数值 `weight`。下列观察来自另一次合法编译，不声称测试收据已随产物传递。

```sh
python3 tools/check_strict_text.py --normal-exit --sa "$SA_ON" --baseline "$PARENT_ON" --work-dir "$WORK"
```

这是[脚本](../tools/check_strict_text.py)的独立可选模式，不能与 `--stage2` 或 `--check-only` 合用。仅使用第 9 节的两个可信编译器、可写工作盘、Linux x86-64、GNU readelf 和 Zig 0.17.0 的 Clang 22.1.8。每版各以 jobs=1/2、同一路径和默认优化先严格检查，再 `build-obj --strict-text -g`。只要求普通成功路径：

- **值来源。** 对 `.sa.bc` 用 Zig Clang 在关闭额外 LLVM 优化步骤后输出文本视图。该读取会规范化 IR（包括目标三元组），不是原始字节证明。按该函数的调试局部声明区分三个槽，沿申请返回值的非空后继，逐条匹配实际值：取得结果写入根槽，视图从根槽复制，唯一一次 `free` 的实参来自随后重新加载的**根槽**，正常返回值另从参数槽加载。不依赖调试行号、函数外的同名调用或全模块次数。
- **原始对象。** 另对未改动的 `.o` 用 `readelf -WSrs` 限定该函数在 `.text` 内的符号区间，核对其中分配与释放重定位恰各一次、先申请后释放。重定位只能佐证调用位置，不能证明实际参数、运行顺序或执行次数。
- **停止条件。** 缺所需结构、实参来源不明、释放来自视图、正常块存在额外操作、返回值不符、重定位或输出集合不符即停止该观察。格式或优化改变也可能让结构不可见；不能把未证直接报成清理错误，更不能仅因缺少调用就报通过。

**结果。** 两版各两组均符合，4 组的对象和 bitcode 各自的完整 SHA-256 一致，观察前后两文件哈希不变。不带 `-g` 的本机默认对照在该函数内看不到这对调用，不用于证明处置。没有链接或执行该目标，没有测试失败分配、异常或取消；没有验证其它出口、平台 CI 或后端账本完整性。

### 10.2 连续两次调用：谁负责释放？

**只看两份已签正控。** 对照 [ad457d97](https://github.com/layola13/sci/commit/ad457d97d6c8d685f10288eea28379975408e4d5) 与 [f8fa960c](https://github.com/layola13/sci/commit/f8fa960cb231c7cb8007be418da860f60a083551)（树 `b063e4bf565cd24b5c53a70013979feb3e6edb60`）。[测试构建的采样时点](https://github.com/layola13/sci/blob/f8fa960cb231c7cb8007be418da860f60a083551/src/verifier/free_annotated_slice.zig#L824-L840)仍在正式判定和两端[签收](https://github.com/layola13/sci/blob/f8fa960cb231c7cb8007be418da860f60a083551/src/verifier/text_effects.zig#L2826-L2844)之后。每笔取[持有时记录的实际根、代和角色](https://github.com/layola13/sci/blob/f8fa960cb231c7cb8007be418da860f60a083551/src/verifier/text_effects.zig#L2926-L2949)，按本次调用边与[终结及合批增量](https://github.com/layola13/sci/blob/f8fa960cb231c7cb8007be418da860f60a083551/src/verifier/text_effects.zig#L2975-L3007)对应。[只读投影](https://github.com/layola13/sci/blob/f8fa960cb231c7cb8007be418da860f60a083551/src/verifier/free_annotated_slice.zig#L950-L997)只返回该处应有的处置；缺凭据或问到非处置位置均无记录，不能据此推断无需释放。第一笔标量保留，返回的是第二笔标量。这不是用调用次数或最后的槽状态推断释放。

|[既有普通文本](https://github.com/layola13/sci/blob/f8fa960cb231c7cb8007be418da860f60a083551/src/verifier/free_annotated_slice.zig#L1251-L1330)|验证器应有的处置（函数头为 0）|本机正常路径的独立静态观察|
|---|---|---|
|`deposit_pair → credit`|第 2、4 条各交接不同根，目标形参相同、调用序号不同。调用方无本地释放；叶函数第 1 条为本地释放。|调用方两次分配，依次把各自的结果传给 `credit`。叶的 `free` 来自其形参。限定各自符号范围后，调用方有两处 `malloc`、零处 `free` 重定位，叶仅一处 `free`。这是共用的静态代码位置，不是执行次数。|
|`price_pair → inspect_fee`|第 3、7 条只读调用不交接；第 4、8 条在调用方各结清原根。叶函数只读取值。|沿每次分配的非空后继，先把参数写入当前根，将该根传给只读叶，再由调用方释放同一根。叶只加载并返回。调用方的重定位按地址为 `malloc, free, malloc, free`，叶无分配或释放重定位。|

**复核条件。** 使用表中链接的 `transfers`、`visits` 原文（叶在前，末尾换行），按 10.1 同一工具链、路径和默认优化，分别以 `--strict-text` 检查并生成对象。两版 × 两份输入 × jobs=1/2 × 带或不带 `-g` 共 16 组；仅在相同输入和调试选项内比较，两版及两个 jobs 的对象和 bitcode 都逐字一致。带 `-g` 可见调试局部、持有槽及两笔结果的回存；不带时这些中间槽已消去，IR 中仍能沿两个不同的分配结果跟到调用实参、相应处置和第二笔返回。对照读取 `.sa.bc` 的 Clang 规范化视图与 `.o` 内 `.rela.text` 的符号区间，不用全模块计数；任一来源链、终结值或符号范围不明都只能判未证。这里不要求不同路径或机器复现相同调试文件哈希。

**边界。** Debug / ReleaseSafe 各 20 项定向验证通过；另按第 7 节显式跑 `--stage2`，LLVM 开 100 组、关 28 组。上述 16 组是独立的静态观察，不计入脚本矩阵。第二阶段仍缺第 5 节所述 `take` 到首次发射的统一绑定、未迁移的入口及尚无完整两端责任链的普通调用。第三阶段可并行准备的是比较这些处置期望与真实清理记录，不能从 IR 或裸注解恢复根令牌。本次未将采样引入常规构建、未更改准入或生成、未执行产物、未测异常和分配失败，也不代表平台 CI 或阶段通过。

### 10.3 两道独立的硬门（此版均未贯通）

|要验收的边界|此版实际可见|最短的后续验收与停止线|
|---|---|---|
|普通内部纯值调用的两端责任|已有[本地叶真实来源](https://github.com/layola13/sci/blob/f8fa960cb231c7cb8007be418da860f60a083551/src/verifier/text_effects.zig#L1293-L1314)。[调用现场](https://github.com/layola13/sci/blob/f8fa960cb231c7cb8007be418da860f60a083551/src/verifier/verify_body_arms_call_return.zig#L148-L175)看得见形参序号与调用方的实际槽，但此处的对照采样只在测试构建中。[`PlainValue`](https://github.com/layola13/sci/blob/f8fa960cb231c7cb8007be418da860f60a083551/src/verifier/text_effects.zig#L3275-L3298)仍是模型；[普通选路](https://github.com/layola13/sci/blob/f8fa960cb231c7cb8007be418da860f60a083551/src/verifier/text_effects.zig#L3666-L3680)未为这种边签证。|先限同模块唯一普通叶直接返回原整数形参；在原选路预定两端，以同批真实解析逐位核对符号、槽、类型与未重绑事实。调用方还须证成新结果槽、该槽唯一原值返回及其余输入不转移；两端经正式正文与合批后，由原依赖图核对所选实参。缺项不能用测试观察、签名猜测、`?` 或资源移交代替；通用边界不改。|
|本机领取后的首次发射|[当次内容核对](https://github.com/layola13/sci/blob/f8fa960cb231c7cb8007be418da860f60a083551/src/verifier/text_schedule.zig#L233-L246)已含严格直线和混合，实际[准入凭证](https://github.com/layola13/sci/blob/f8fa960cb231c7cb8007be418da860f60a083551/src/verifier/text_schedule.zig#L321-L335)仍需本次输入。领取后的路径仅沿用第 5 节钉版记录，本次不追加发射端验证。|在原单元存活时把任务、导出合同、签名、符号、注解和分片范围绑定到同次只读借用。两族发射必须共同核对实际传入视图，分片汇合后才释放。不能回读已释放的正文，也不能由裸 `VerifyOk`、旧缓存或相同产物补发凭证。缺任一路则不得声称统一消费。|

二者可分别核对，但不能互相代证。今后有实现时，应在同一冻结源码和工具链上合并做正常编译差分，分开报告是否取得严格准入、是否在首次发射实际消费、是否仅有静态产物观察。

### 10.4 普通整数直调：一条边，两端同批签收

[本次实现](https://github.com/layola13/sci/commit/770dc972cd46bd8a6fb16fd0c84963d7c3bb3812) 相对 [§10.3 基线](https://github.com/layola13/sci/commit/01df2a18c8b716ce76fa17e6d614f4c335c1d961) 只新增一种可获严格凭证的内部调用。调用方把全部定宽整数形参按值逐个传给同模块普通叶，可以换序，不可重复或遗漏；叶直接返回一项原形参，调用方把唯一新结果原样返回。每批至多一条这样的边，非递归、非可失败。叶含副本、转换、算术、外部或间接调用，以及资源交接，不由此合同签证。默认兼容策略和通用 `boundary` 未改。

1. **先选两端，再核正文。** [调用方预选](https://github.com/layola13/sci/blob/770dc972cd46bd8a6fb16fd0c84963d7c3bb3812/src/verifier/text_effects.zig#L2575-L2618)核对签名、形参排列、结果位；[同批连边](https://github.com/layola13/sci/blob/770dc972cd46bd8a6fb16fd0c84963d7c3bb3812/src/verifier/text_effects.zig#L2628-L2645)只接受既有的原参直返叶计划。预选不是签证。
2. **当场取数。** [armCall](https://github.com/layola13/sci/blob/770dc972cd46bd8a6fb16fd0c84963d7c3bb3812/src/verifier/verify_body_arms_call_return.zig#L148-L179)在正常读检查后，将每个实参按真实位置交给[当前形参与入口快照对照](https://github.com/layola13/sci/blob/770dc972cd46bd8a6fb16fd0c84963d7c3bb3812/src/verifier/text_effects.zig#L4053-L4101)。[结果增量](https://github.com/layola13/sci/blob/770dc972cd46bd8a6fb16fd0c84963d7c3bb3812/src/verifier/text_effects.zig#L4355-L4369)只能是一个新槽的建立与一次返回。[调用方终结](https://github.com/layola13/sci/blob/770dc972cd46bd8a6fb16fd0c84963d7c3bb3812/src/verifier/text_effects.zig#L4836-L4873)还要求其他输入留在原有状态，不能借用另一条调用的收据。
3. **合批后签收。** [依赖图](https://github.com/layola13/sci/blob/770dc972cd46bd8a6fb16fd0c84963d7c3bb3812/src/verifier/text_effects.zig#L2941-L2976)先认本批叶真实终结，再核调用方；[来源反查](https://github.com/layola13/sci/blob/770dc972cd46bd8a6fb16fd0c84963d7c3bb3812/src/verifier/text_effects.zig#L3460-L3506)用双向位置映射、两边实际签名、终值槽和合并后的增量定位原实参。缺项不回退；[纯状态对照](https://github.com/layola13/sci/blob/770dc972cd46bd8a6fb16fd0c84963d7c3bb3812/src/verifier/text_effects.zig#L6436-L6495)覆盖缺调用方收据、重复签收、过期批次、位置或类型错配等。兼容采样不参加签发。

**实测。** Linux x86-64，Zig 0.17.0，同工具链直接前版。[仓内合法订单输入](https://github.com/layola13/sci/blob/770dc972cd46bd8a6fb16fd0c84963d7c3bb3812/src/verifier/free_annotated_slice.zig#L1089-L1119)中，叶选第 1 形参，实际对应调用者第 2 形参 `price`。声明先后互换、`--jobs 1/2`，均由正式签收取得零基序号 1；测试观察项为空。Debug / ReleaseSafe 定向测试各 32/32，两项构建各 3/3。

|编译对照|结果|
|---|---|
|显式运行 `tools/check_strict_text.py --stage2` 并指定同工具链前版 `--baseline`|LLVM 开：100 组、38 对 jobs；LLVM 关并加 `--check-only`：28 组、12 对 jobs。|
|另用上述原输入复用脚本的 `exercise`，两种声明顺序 × 两种 jobs × check / obj / static / exe × 前后版|共 32 组，不计入上一行。旧版严格冷暖 16 组均明确未签 `direct_call`，新版严格冷暖 16 组均通过。前后版默认均通过。|
|同输入、同入口比较产物（不跨声明顺序比较）|按声明顺序和入口分 22 个文件角色，逐一复核 220 份文件 SHA-256，严格冷暖、默认及前版默认一致。|

这不是通用调用支持。没有运行目标，不据此推断运行时清理、平台 CI 或实际并行调度；§10.3 的首次发射消费仍未证明，阶段二未完成。

**随仓复跑。** 在本节所用的编译器 `770dc972` 和基线 `01df2a18` 上，用更新后的脚本合并核对两个普通输入，不另起验收通道。`SA` / `PREV` 是同工具链、同构建参数的一对可执行文件，`WORK` 是已有的可写工作目录；LLVM 关时换成对应的另一对并追加 `--check-only`。

```sh
python3 tools/check_strict_text.py --sa "$SA" --baseline "$PREV" --work-dir "$WORK" --stage2
```

- `plain-call`：上述换序订单，调用者写在叶前。默认、严格冷启动和严格暖启动均通过。
- `plain-call-copy`：只把叶改成先把 `base` 复制到局部整数，再返回该副本。默认合法；严格冷暖均须给出 `MissingStrictTextPermit`、`direct_call`、指令 1。拒绝时核对已有输出不变且空输出目录仍为空。单独能核实局部复制，不等于已核实跨调用的副本来源。

新增输入只测非增量，check / obj / static / exe 均以相同路径和优化参数配对 `--jobs 1` 与 `--jobs 2`，用 `--baseline` 核对直接前版默认结果。合并后 LLVM 开 **116 组、46 对 jobs**；LLVM 关加 `--check-only` **32 组、14 对 jobs**。包含原矩阵，不与上表相加。

**何时能重估余量。** 先固定普通调用中必须获证和允许明确拒证的边界，再确认是否能在两族首次发射入口共同核对同轮、同单元凭证及实际视图。第一条调用已获证，但两处发射不能靠其中一处或字节相等代验；这两项边界未定前，不能用本节用例数外推阶段工期。

### 10.5 同批调用共同准入：原形参与终值槽分开核实

[本版](https://github.com/layola13/sci/commit/34201ac74f0fe8729697e409304b5169bce150ec) 对照 [1f3d4281](https://github.com/layola13/sci/commit/1f3d4281059d27a46de55e1d00c5c46eddd78a7c)。**§10.4 的副本拒证是前版结果。现在允许的是叶内的一次同型副本，不是调用者复制调用结果。**

[共同入口](https://github.com/layola13/sci/blob/34201ac74f0fe8729697e409304b5169bce150ec/src/verifier/text_effects.zig#L2947-L3008)只处理本次依赖图中尚未签收的节点。调用必须已有相应角色的被调端收据；有前一笔时，它必须属于本图且指向同一接收者。两端仍以[实际正文、转移后签名和唯一终结](https://github.com/layola13/sci/blob/34201ac74f0fe8729697e409304b5169bce150ec/src/verifier/text_effects.zig#L3418-L3443)为准，不按名称或出现次数推断。[抽象对照](https://github.com/layola13/sci/blob/34201ac74f0fe8729697e409304b5169bce150ec/src/verifier/text_effects.zig#L6481-L6499)区分尚未出具、内容相同但不在本图、已消费这几种状态。

|合同|在共用准入条件以外，仍要核什么|
|---|---|
|普通整数直调|[叶自身](https://github.com/layola13/sci/blob/34201ac74f0fe8729697e409304b5169bce150ec/src/verifier/text_effects.zig#L1197-L1231)证明哪个原形参被选中，以及哪一个槽最终被返回。直接返回时二者同槽；叶内复制时另核源操作数、新槽建立和实际返回。[调用方](https://github.com/layola13/sci/blob/34201ac74f0fe8729697e409304b5169bce150ec/src/verifier/text_effects.zig#L3493-L3540)只用原形参序号反查实参，不能拿叶内副本槽当参数。|
|已有相邻 `?`|[两端证明](https://github.com/layola13/sci/blob/34201ac74f0fe8729697e409304b5169bce150ec/src/verifier/text_effects.zig#L3558-L3592)仍需要可失败签名、早退和成功各自的记录，不能借用普通整数边。|
|接管、只读和透明转发|[效果证明](https://github.com/layola13/sci/blob/34201ac74f0fe8729697e409304b5169bce150ec/src/verifier/text_effects.zig#L3646-L3699)仍区分被调方实际处置和不接管的只读。转发要追溯原叶及中间那次交接；共用准入不把交接本身当成释放。|

[换序原值与副本](https://github.com/layola13/sci/blob/34201ac74f0fe8729697e409304b5169bce150ec/src/verifier/free_annotated_slice.zig#L1089-L1128)两种声明顺序、两种 jobs 均由正式凭证定位调用者的 `price`；测试采样未参与。[随仓对照](https://github.com/layola13/sci/blob/34201ac74f0fe8729697e409304b5169bce150ec/tools/check_strict_text.py#L82-L102)沿用 §10.4 命令和同工具链直接前版：Debug / ReleaseSafe 定向各 32/32，两构建各 3/3；LLVM 开 124 组（50 对 jobs），关 34 组（15 对）。新脚本包含旧组，不累加。check、obj、static、exe 的普通原值和叶副本均经严格冷暖准入；调用者另复制结果时默认合法，严格仍报 `MissingStrictTextPermit / direct_call` 指令 1，未改写输出。

只新增这一条既有按值合同中的来源证明。多条普通纯值调用、调用者复制结果、任意层转发、外部或间接调用均不据此获证。首次发射凭证消费仍按 §10.3 单列，未运行目标或核对平台 CI，不能由此判定整个阶段完成。

### 10.6 多个调用者共用一个叶，与同一调用者连续调用是两件事

[159954eb](https://github.com/layola13/sci/commit/159954ebc647b753141c29592fdaad9df6263bda) 放开的是**同一模块中多个相互独立的调用者，各自只做一次普通整数直调**。同一调用者连续两次直调仍未获证。以下前半是这次实现和实测，后半仅是源码核对，不增加准入范围。

[准备依赖图](https://github.com/layola13/sci/blob/159954ebc647b753141c29592fdaad9df6263bda/src/verifier/text_effects.zig#L2777-L2834)时按本批叶声明编号只留一份叶依赖。每个调用者有自己的节点、实参位置表和逆向表切片。[合批签收](https://github.com/layola13/sci/blob/159954ebc647b753141c29592fdaad9df6263bda/src/verifier/text_effects.zig#L2968-L3039)时先认真实叶终结，再查本节点是否尚未消费、调用者编号和两张表的切片是否都与预定范围一致，最后核该调用自己的新结果及返回。[抽象对照](https://github.com/layola13/sci/blob/159954ebc647b753141c29592fdaad9df6263bda/src/verifier/text_effects.zig#L6576-L6630)特意使两端局部编号和实参内容相同：换用另一调用者的切片仍不能完成整批，已消费的第一处也不能再签。

**复跑增量。** 以 [340a8733](https://github.com/layola13/sci/commit/340a873359c1a8fffd9d71aa7a85fed7956e1a77) 为同工具链基线，沿用 §10.4 的命令。[共享叶订单](https://github.com/layola13/sci/blob/159954ebc647b753141c29592fdaad9df6263bda/tools/check_strict_text.py#L91-L107)中，前版 `check --strict-text` 两种 jobs 都在第二个调用者的声明处拒证（`call_link`，零基位置 5）。本版[正式签收后读出的输入序号](https://github.com/layola13/sci/blob/159954ebc647b753141c29592fdaad9df6263bda/src/verifier/free_annotated_slice.zig#L1141-L1167)分别为 1、0；另用不同参数数目的独立调用夹在两者之间，原对应关系保持。调用者复制结果的对照仍是默认合法、严格拒证（`direct_call`，位置 1）。

|相同配置对照|前版矩阵|本版矩阵|本版多出的组|
|---|---:|---:|---|
|LLVM 开|124 组 / 50 对 jobs|132 组 / 54 对 jobs|check、obj、exe、静态 lib 各 2 组|
|LLVM 关，`--check-only`|34 组 / 15 对 jobs|36 组 / 16 对 jobs|check 2 组|

原组结果均保留，不能把两版组数相加。新增组只测非增量；jobs 1/2 同条件，检查指标及对应编译产物在严格冷暖、默认和前版默认间一致。Debug / ReleaseSafe 定向各 32/32，LLVM 开关构建各 3/3。没有执行生成物，不代表实际并行度或平台 CI。

**同一调用者连续两笔普通整数直调：暂不放行。** 可以复用同一张图和终值核对，但缺少在同一正文内逐笔证明的中间状态。第一笔**调用收据已消费**与第一笔**整数结果仍有效**必须同时成立。

|核对处|已有两笔资源调用|普通整数调用缺少什么|
|---|---|---|
|预选和定位|[调用游标](https://github.com/layola13/sci/blob/159954ebc647b753141c29592fdaad9df6263bda/src/verifier/text_effects.zig#L2479-L2518)沿实际指令分割相邻窗口，查新槽和最后返回。|[当前纯值计划](https://github.com/layola13/sci/blob/159954ebc647b753141c29592fdaad9df6263bda/src/verifier/text_effects.zig#L2586-L2628)只接受声明、一次调用、一次原值返回。切片能隔开不同调用者，却没有同一声明内的逐调用点身份。|
|现场和出口|[前缀核账](https://github.com/layola13/sci/blob/159954ebc647b753141c29592fdaad9df6263bda/src/verifier/text_effects.zig#L4842-L4902)在同一账本核前一笔结果仍有效，[合批投影](https://github.com/layola13/sci/blob/159954ebc647b753141c29592fdaad9df6263bda/src/verifier/text_effects.zig#L3193-L3233)另查它之后没有改写，末笔才被返回。|[实参现场](https://github.com/layola13/sci/blob/159954ebc647b753141c29592fdaad9df6263bda/src/verifier/text_effects.zig#L4129-L4168)要求尚无局部结果；[终结增量](https://github.com/layola13/sci/blob/159954ebc647b753141c29592fdaad9df6263bda/src/verifier/text_effects.zig#L4422-L4436)只记录一次新建和同一槽的返回。[整数出口](https://github.com/layola13/sci/blob/159954ebc647b753141c29592fdaad9df6263bda/src/verifier/text_effects.zig#L5273-L5350)能区分未返回的有效整数和已返回的槽，但仅凭终态不能证明首结果来自哪次调用，或它是否在第二次调用中被读取。|
|前驱与结果来源|图中 `earlier` 要求同一接收者及已签的资源移交或只读收据，[连续声明核对](https://github.com/layola13/sci/blob/159954ebc647b753141c29592fdaad9df6263bda/src/verifier/text_effects.zig#L3440-L3446)还要求不同资源根和持有代。|普通整数没有资源根或持有代。[当前来源反查](https://github.com/layola13/sci/blob/159954ebc647b753141c29592fdaad9df6263bda/src/verifier/text_effects.zig#L3525-L3571)要求结果槽由这一次调用建立并在紧邻返回中消费，不能作为首笔保留收据。|

**下一次验收条件（设计，未执行）。** 先限同一私有叶，两个同型按值原参。两次分别按相反排列读这两个原参，叶只选第一项，各自建立新结果，只返回第二笔。应由同一计划将每笔绑定到真实调用位置、各自实参窗口、原形参来源和结果槽；第二笔须核首笔确实已签且结果仍有效，出口须证明首结果没有再被使用或改写、第二个结果恰好返回一次。不能只凭“没有改写”推断“没有读取”：两次实际参数都必须来自原形参。缺前驱、窗口互换、重复占用结果、拿首结果给下一笔、终值错配均应在抽象状态中拒证。没有这些事实就不复用资源角色或另开通道。

首次发射仍只沿用 §10.3 的只读结论：两个发射入口均须核实本批实际交付视图；本次没有实施或验证该消费，产物一致不能替代它。阶段二仍未通过。

### 10.7 单个调用者的有序纯值边：能复用作用域，不能复用每笔都返回的假设

**结论：现有生产路径仍只签单边。** [抽象对照](https://github.com/layola13/sci/blob/c1bc4f692df8194714681e7e5cc978fc2cdf478a/src/verifier/text_effects.zig#L9097-L9231)只联用了现有依赖排序、窗口归属和整数分区。八个反向状态的终态分区均成立，联合条件均不成立。前驱签收是测试假设，两个节点都没有 worker 终结记录；这不是一次新程序的编译证据。

生产代码里有两个名字相近、作用不同的事实。[matchesScope / bind](https://github.com/layola13/sci/blob/c1bc4f692df8194714681e7e5cc978fc2cdf478a/src/verifier/text_effects.zig#L3450-L3475) 检查 `terminal` 是否是**这个函数的最后一条原指令**，将本批签名、正文和注解绑定。多笔可以共用这个锚点。[PlainValue.origin](https://github.com/layola13/sci/blob/c1bc4f692df8194714681e7e5cc978fc2cdf478a/src/verifier/text_effects.zig#L3495-L3572) 检查 `returned` 是否是**本笔新结果被返回消费的增量**。只有末笔有它。简单改成可空会混淆“有证据表明结果仍有效”和“没收到证据”。

以下是单次迁移的实施顺序，不是分步放行。每步沿用同一 `Selection` 和依赖图，任一步缺证都不得发行严格凭证。

1. **先分开作用域和结果用途。** 保留唯一函数出口及[声明封口](https://github.com/layola13/sci/blob/c1bc4f692df8194714681e7e5cc978fc2cdf478a/src/verifier/text_effects.zig#L5076-L5088)，不追加第二个出口。把每笔的真实调用点、目标声明、结果槽/符号/类型和创建增量与其用途一起保存。用途必须二选一：前笔有已核的留存证据；末笔有唯一的返回增量。单边就是只有末笔。先在原单边保留所有检查，不启用新路由。
2. **在原图分配实例。** [当前分配器](https://github.com/layola13/sci/blob/c1bc4f692df8194714681e7e5cc978fc2cdf478a/src/verifier/text_effects.zig#L2777-L2834)按叶声明共享依赖，按调用者切片。将后者改为按同一调用者的真实指令位置切片，依次覆盖全部调用；每笔独占一个待签节点及两张实参表的对应范围。图中 `earlier` 指向紧邻的前一实例，不由数组位置、相同参数或任务顺序推断。仅限同一私有整数叶，禁止夹入别的动作、转交结果或进入另一种调用角色。
3. **在原 worker 留取证据。** [实参解析](https://github.com/layola13/sci/blob/c1bc4f692df8194714681e7e5cc978fc2cdf478a/src/verifier/verify_body_arms_call_return.zig#L141-L178)与[逐位读证](https://github.com/layola13/sci/blob/c1bc4f692df8194714681e7e5cc978fc2cdf478a/src/verifier/text_effects.zig#L4129-L4168)仍要求每笔实参都匹配冻结原参，而非上笔结果。把参数数目与结果槽号分开；每次目标必须确实新鲜。[提交次序](https://github.com/layola13/sci/blob/c1bc4f692df8194714681e7e5cc978fc2cdf478a/src/verifier/verify_body.zig#L945-L966)是 typed commit → `committedEndpoint` → [remember](https://github.com/layola13/sci/blob/c1bc4f692df8194714681e7e5cc978fc2cdf478a/src/verifier/text_forward.zig#L179-L193)。因此先保存本次唯一创建增量，再登记该结果；在下一现场核实前笔绑定仍相同且有效。不能提前假定当前结果已经登记。
4. **先闭合整份正文，再交付每笔。** [finish](https://github.com/layola13/sci/blob/c1bc4f692df8194714681e7e5cc978fc2cdf478a/src/verifier/text_effects.zig#L4904-L4939)先以 `localExit` 核所有原参和留存槽仍有效、只有末槽已消费，再核真实返回与唯一封口。此时才能把逐笔证据交给原节点，不传出 worker 局部表指针，不在叶尚未完成时替它作证。[签名移交](https://github.com/layola13/sci/blob/c1bc4f692df8194714681e7e5cc978fc2cdf478a/src/verifier/free_annotated_slice.zig#L804-L833)后按 `result.function_sigs` 复核，不能再解引用预选时的声明地址。
5. **只在同批签收。** [ready / resolve](https://github.com/layola13/sci/blob/c1bc4f692df8194714681e7e5cc978fc2cdf478a/src/verifier/text_effects.zig#L2968-L3039)按已核叶来源逐笔核对各自窗口、实际调用处的创建增量及用途。后笔必须看到同批、同调用者、同叶、确切前一位置已签的纯值来源和留存记录，不接受资源的 `.claimed`。末端只匹配一次真实返回；失败时前笔即便已内部解析，也不能向外提供半份许可。[模块准入](https://github.com/layola13/sci/blob/c1bc4f692df8194714681e7e5cc978fc2cdf478a/src/verifier/text_schedule.zig#L634-L649)仍以全图成功为必要条件。

**上线停止线。** 在正式现场能逐笔证明上述关系、合批能重新对应每条原指令及增量之前，不改变第 10.6 节的选域。不能靠末态推断期间没有读取，不能把测试假设写成正式前驱，也不能在严格核验中途降级。正式实现若可行，应一次交付并对照原有单边、独立调用者共享叶和默认兼容的合法产物；本节没有构造或编译新组合。

**阶段二仍有两项独立工作。** 一是让选中的正文从现场到最终签收完整对应；结果链、跨模块或间接调用等未证情形继续按原兼容边界处理。二是第 10.3 节的首次发射消费；调用证明不能替代两族真实发射入口的交付核对。本节不改变发射、缓存、默认行为或运行时清理。

### 10.8 两笔普通整数直调与只读借用：留存的是什么？

**数值结果。** 第 10.7 节是前版设计。[7402068b](https://github.com/layola13/sci/commit/7402068b295ba05b2e12263bd317fb41bb65d05d) 已按同一次 [worker 终结](https://github.com/layola13/sci/blob/7402068b295ba05b2e12263bd317fb41bb65d05d/src/verifier/text_effects.zig#L5031-L5078)和[依赖图签收](https://github.com/layola13/sci/blob/7402068b295ba05b2e12263bd317fb41bb65d05d/src/verifier/text_effects.zig#L3058-L3099)接通两笔。每笔只读原整数形参，调用同一私有叶，结果各用一个新槽。前笔仍有效，既没返回也不能用作后笔实参；只有末笔被返回消费。多个调用者仍只共享叶证明。[换序正控](https://github.com/layola13/sci/blob/7402068b295ba05b2e12263bd317fb41bb65d05d/tools/check_strict_text.py#L100-L112)对照 1198cea5，两种 jobs 的前版严格检查均拒证，本版严格冷暖与默认相符，默认对前版不变；调用者另复制结果仍严格拒证。显式 `--stage2` 覆盖 LLVM 开 140 组（58 对）、关 38 组（17 对），不累加历史组数。不能由槽仍有效推断一般结果链的来源。

**持有责任。** 本节随附的测试查询（`src/verifier/free_annotated_slice.zig`，Git blob `eac34fec38face16ed639ccaab063deb704d3a24`）只在原来[逐笔已核的只读调用](https://github.com/layola13/sci/blob/7402068b295ba05b2e12263bd317fb41bb65d05d/src/verifier/text_effects.zig#L3253-L3284)处确认 `no_disposition`。第 10.2 节的 `price_pair` 在第 3、7 条各只读一次，原持有者仍分别欠第 4、8 条的释放。查询逐笔核对同一根、持有代和调用边，不得交换。其余已有 `release`、`end_view`、`handoff` 仍是应做的处置；`?` 的已证成功后缀对早退仍属路径外。没取到对应收据就是 `unproved`，不能当作无需处置。

**证据分开。** 本节仅改测试查询，定向 Debug、ReleaseSafe 各 33/33。另对照 7402068b，按第 10.1 节 `--normal-exit` 以 jobs 1/2 静态核对的是普通直线正控的对象与 bitcode，四组一致；不是上面两笔调用的发射或运行证明。未执行生成物，首次发射消费仍停在第 10.3 节。

### 10.9 单笔普通整数直调：返回调用结果的一个局部副本

本节只改变[原运费对照](https://github.com/layola13/sci/blob/58c3524a27c38b8c594caa0562a73ae537fd87f0/tools/check_strict_text.py#L108-L115)所代表的严格准入。调用者把 `price, fee` 依次传入，叶选第一个形参，调用者将结果 `amount` 复制给新局部 `billed` 并返回。合批后仍应指向调用者第二个形参 `price`，而非任一局部槽。普通语法、默认兼容策略和通用调用边界不变。

1. **同一调用边。** [原计划](https://github.com/layola13/sci/blob/58c3524a27c38b8c594caa0562a73ae537fd87f0/src/verifier/text_effects.zig#L2612-L2629)把返回前两个动作都当作调用。本版为单次调用预定一个可选的紧邻复制点，不增加第二个实参窗口。只有当前调用产生的新槽能作源。
2. **先核调用方。** 在原 [typed 提交](https://github.com/layola13/sci/blob/58c3524a27c38b8c594caa0562a73ae537fd87f0/src/verifier/verify_body.zig#L945-L965)之后留存复制点、同型真实读源与新槽增量。原结果保持有效，只有副本在实际返回时从有效转为已消费。缺少终止时，不形成完整的本地收据。
3. **再核来源。** 本地完成不代表取得叶证明。原同批依赖图先核叶的实际终止与形参，再核调用者的实参位置、复制前后的实际操作数及最终注解；仅有相同类型或相同增量不足。纯状态核对覆盖缺叶和九种错配，均未取得调用来源。实现与对照见本节同提交 `src/verifier/text_effects.zig`，Git blob `989179560ed6a12d7a7a0f0f488e81f6a780b47a`。

**同工具链对照。** Linux x86-64，Zig 0.17.0。直接前版 `58c3524a` 对该输入在 jobs 1/2 下均默认接受，严格冷暖检查均拒证（`direct_call`，位置 1）。本版两种 jobs 均由正式签收取得下标 1；原脚本中该输入正文未变。Debug、ReleaseSafe 定向各 33/33。显式 `tools/check_strict_text.py --stage2 --baseline <前版>`，LLVM 开 140 组、58 对 jobs，关并加 `--check-only` 为 38 组、17 对。该输入在检查、本机非增量对象、可执行文件和静态库的严格冷暖与默认结果一致，默认与前版一致。

**未覆盖。** 不接两笔调用后的复制、多层复制、结果继续传参或参与计算、转换、资源和外部调用。本次未执行产物，不证明运行时行为、平台 CI 或首次发射消费；第 10.3 节的发射边界不变，第二阶段未完成。

### 10.10 显式检查：原始只读形参经转发调用后的本地 `?`

本节只补显式严格检查中兼容体的**未签发观察**。前版的按值调用能将实际新结果和早退位置连接，原始借用转发却只留下目标形参编号，不能单凭它关联早退或认定目标效果。

| 条目 | 本节的静态核对 | 不证明什么 |
|---|---|---|
| 调用与早退 | 从已检查的借用实参保存此读视图、真实目标声明和实际新建的可失败结果。合批时同时核本轮目标头和形参、调用的真实增量、以及载荷写入前的传播源；缺失或错位标为未证明。 | 不证明目标不保留、不移交或没有派生别名；不把调用方传播当作被调方自身失败。 |
| 成功写入与普通返回 | 早退切点从写入前的真实寄存器及责任账核验成功目标为空；仅有零状态掩码不够，因为成功写入会清除部分元数据。成功载荷仍由实际增量建立，普通返回消费的是同一槽和符号；该返回动作另取原始读形参的前后状态，与早退时的原视图核对。 | 普通返回不能替早退，也不能把两个本地出口当作两个已证明的被调方出口。 |
| 第二阶段剩余硬门 | 前两行只对既有兼容观察收紧错配拒证，默认行为和严格签发边界不变。 | 可失败借用仍未签发；`return!` 仍拒绝无消费目标；两族实际首次发射必须各自验证本轮凭证，此节未接。 |

这一段是源码约束，不是目标执行、后端清理或阶段通过的证据。构建状态需核对本次代码所在的准确提交。

### 10.11 正式同步只读边：要求只有一个实际标量结果变化

这一节与 §10.10 的未签观察分离。已有严格计划只接普通模块内的正常、同步只读叶：一份原持有根送出只读视图，目标返回独立标量，调用方继续负责原根。先由 worker 用真实定位后的调用操作数和 typed delta 核唯一的目标槽从空到有效，并核结果没有所有者、来源、锁或派生记录；合批再用同一条规则核已经与原指令对应的最终注解。除这笔结果写入外的任何变更均不计作该只读边的证据。目标独立正文、原调用方持有代及既有调用图核收仍保留。

同一独立标量判定也在被调叶实际读取之后、建立正式收据之前使用。只检查 `active` 掩码不足以区分独立标量与仍负责处置的值；由实际 typed 标志、来源和账本确认之后，普通返回才可用同一真实槽的既有收据。不从签名或返回掩码反推读取类型。

没有新增严格范围；可失败借用、未知别名、实际首次发射和运行时行为仍未验。编译状态以这份改动所在提交的普通 Linux 构建步骤为准。

### 10.12 正式分支：检查实际条件，再记后继

截至 d88c91e4，只读叶的绑定返回已由同一读取符号、槽和唯一 `active → consumed` 核对；借用视图跨读取与返回不变。常量返回只允许零增量，不视作消费。本节不重做该判定。

已选正式计划的普通 `br` 在提交真实后继收据前，用与既有同步只读边同一判定核实际条件：独立、有效、无锁或派生地址且没有本地所有权职责，只额外允许真实分支留下的条件标记。仅见历史 `EphemeralScalar` 位不够；无证仍拒，不进入合流或回边核收。兼容路线、跳转与不可签发的分支形态保持原状。不扩选域、ABI 或运行时语义。此节是源码约束，正式验收与准确提交的普通编译状态各自记录。

### 10.13 直接接管调用：核调用者的完整动作

只在既有正式单一拥有指针交给本模块接收叶、返回独立标量的直接调用路线工作。先用实际实参和本轮已选形参证明账本移交，并在写入目的之前确认实际旧槽已消费；同一次 worker 所生成的全份 typed 增量必须恰为源消费及另一全新标量结果的写入。结果必须来自真实目的操作数且不含来源、锁、派生或本地所有权；旧拥有者的合法不可变位不影响移交。缺任何一笔、无关槽变化或不明结果即拒。不将移交当作接收方释放，仍由原接收正文与同批依赖图独立证成。

未增加调用形态、公开 ABI、兼容路线或生成行为。此节不证明外部调用、可失败借用、两族首次发射或功能/安全验收；编译另按准确提交核对。

### 10.14 一层透明转发：内外两笔不能互证

只保留已选单层形态。直接接管调用的新增写集合限制绑定实际接收正文的明确形参释放和普通返回，而不从出边是否带 relay 标记推断。目标为转发正文时，外层调用沿用原有真实实参、权责移交与同批依赖验证，不新增写集合凭证，也不套用直接释放叶的限制。

内层在本轮已选转发正文的唯一直接调用处，从实际已登记的拥有形参取本地 holder，核它真正交给直接释放叶的当前形参，随后复用 §10.13 的唯一旧槽消费与真正标量结果写入检查。两个函数的根编号没有拿来互比；释放仍是叶自己的证据。不能正面确认直接释放叶时，不选择这道额外的内层限制，仍须由原选定图完成核收；这不发新凭证。已辨明并开始这道核验后，真实移交或整份增量不匹配仍直接失败，不回退。未开放更深转发、间接调用、未知别名、可失败借用或首次发射。普通编译只验证实现能构建，不代表合法转发行为或第二阶段已验收。

### 10.15 已签的按值 `?`：先核失败切点，再核成功值

现有失败出口仍在回填前核对原局部账本和所有 live 寄存器；普通返回和成功后缀的处置不能补这个前缀。签严格凭证的同一作用域内，封存早退之前用统一判定检查实际传播源是独立可失败标量，且成功目的槽从状态、标记、来源、锁、派生关系、对象范围及所有权账本各方面都确实为空。不得用会清除元数据的赋值使槽事后显得合格。

成功端仍在原 typed 增量核验和账本提交后，才用同一判定确认实际新载荷独立，且原传播源仍是独立可失败标量。原有早退和成功两边记录、末尾返回与合批依赖均不替换。不改变兼容路径、返回 ABI、签证范围或发射。只记录实现与普通编译状态，不是对运行时失败、可失败借用、首次发射或第二阶段的验收。

### 10.16 已签普通纯值调用：真实写入前后的独立性

唯一新槽的写入增量、原实参留存、一次同型复制及最终返回，仍由原 typed 提交和同批依赖图判定。这个增量只描述槽状态变化，不作为无来源或无借用的证明。

只在既有已选纯值调用方，以原计划识别实际调用结果和已支持的一层复制。写前用统一判定检查目的槽真正为空（含来源、锁、派生关系、已知范围和本地责任），避免赋值清理元数据后才认新鲜。复制的真实源也必须独立；原 typed 动作提交后，先检查源仍独立、结果或副本独立，再提交原有终结证据。没有新增签发路径，不改变默认兼容、ABI、发射或返回消费规则。普通编译不等于对合法输入的行为验收；可失败借用与两族首次发射仍未闭合。
