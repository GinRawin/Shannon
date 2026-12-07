# Shannon Java Source/Sink 类型解析与降噪修复开发文档

- 版本：V1.0（仅实现与工程验收）
- 目标仓库：<https://github.com/GinRawin/Shannon>，基于 `main` 当前 Java security candidates 实现。
- 目标规则基线：`jsec-5b46b3a7b0465dc3`，2146 条规则。
- 交付对象：负责实现的同事。本文件中的架构、默认值、分支行为、失败处理与验收条件均为确定规格；不得自行改为另一套静态分析方案。

## 1. 背景与目标

当前 CodeQL/Tai-e 规则库已经实际接入，但 Tree-sitter 只提供语法结构，原匹配器在无法确定方法接收者类型时直接降级为 `name_only`，导致 `Stream.map`、`Map.put`、`StringBuilder.append` 等普通调用被错误归为 SQL、SSRF、XSS Sink。诊断报告中 Injection/XSS/SSRF 的 Sink 裸名称匹配占比分别约为 96%/88%/93%。这些比例表示类型证据不足，不等同于逐条核实后的误报率。

本轮引入 **JavaParser + Symbol Solver** 提供成熟的 Java 方法、接收者类型和继承关系解析能力；保留 Tree-sitter 作为快速索引和降级通道；重构匹配器的类型证据准入与结果分流，以低开销向 Pre-Recon/Recon 提供高召回的有效候选。

成功标准不是把 `name_only` 删除干净，也不是让程序分析判断漏洞成立，而是：有证据的候选可优先提供给 Agent，尚未解析的调用不会被伪装成具体 Source/Sink，仍可按需访问，确定不匹配的规则不再产生错误候选。

### 1.1 非目标（禁止扩大范围）

- 不新增、删除或重新生成现有 2146 条生产规则；不按通用方法名禁用规则，不修改 `match_subtypes` 原始语义。
- 不实现自研 Java 类型系统、完整调用图、跨过程污点分析、漏洞检测或动态验证。
- 不编译目标项目，不执行目标 Maven/Gradle、Wrapper、插件、注解处理器、目标 JAR 或目标源码；运行时不下载目标依赖。
- 不修改 Explore、Vuln-Analysis、Exploit、Record、Report、已修复 P0 问题及工作流阶段。
- 不增加新的 Agent；不改变 `find_security_candidates` 的输入 schema、现有自动预取触发机制和关闭开关语义。
- 本轮不要求完整 Shannon 扫描、A/B 对照实验、真实漏洞召回率评估。仅要求可重复的 fixture、离线检索及工程回归测试。

## 2. 当前代码定位

| 文件 | 当前行为及本轮责任 |
|---|---|
| `apps/worker/src/services/java-security/matcher.ts` | `resolveReceiver` 对链式调用无法解析；`matchCall` 在类型未知时直接返回弱 `name_only`，同名不同包还可能因 `match_subtypes` 降级；`orderGroup` 类别轮询会让低置信度项抢占页位。本轮修复。 |
| `apps/worker/src/services/java-security/indexer.ts` | Tree-sitter 原始调用位置、变量、字段、import 索引。本轮保留，补充类型解析所需坐标。 |
| `apps/worker/src/services/java-security/types.ts` | `RawSite`、`RawIndexFile`、`MatchConfidence`、`CandidateStats` 等类型；本轮增加证据字段。 |
| `apps/worker/src/services/java-security/cache.ts` | 单次索引构建、single-flight、内容快照及磁盘缓存；本轮接入批量解析并完善缓存身份。 |
| `apps/worker/src/services/java-security/service.ts` | 查询、分页、cursor 校验；本轮主结果与未解析结果分流。 |
| `apps/worker/src/services/java-security/rules.ts` | 规则加载；本轮仅复用及必要的类名规范化，不修改规则数据。 |
| `apps/worker/src/ai/pi/security-candidates-tool.ts` | 工具输出、落盘、调用日志及自动预取；本轮接入分流输出和统计。 |
| `scripts/test-java-security-candidates.mjs` | 现有候选回归测试（含 T04、T23、T29–T31 等）；本轮更新与新增。 |
| `docs/java-security-rule-expansion.md`、`docs/java-security-candidates.md` | 同步新匹配契约及验收规则。 |
| `Dockerfile` | 当前 builder/runtime 分阶段构建；本轮将独立解析器和 JRE 集成至 Worker 镜像。 |

注意：当前 `main` 已实现子 Agent 的自动预取（`createSecurityCandidatesPrefetch`），不是早期仅依赖 Agent 自主调用的版本。必须保留该机制。

## 3. 固定架构与依赖

```text
Java 源码快照
  ├─ Tree-sitter：原始调用、注解、表达式、文件与行列
  └─ JavaParser + Symbol Solver：批量解析与规则名称相关的调用位置
        ├─ JDK
        ├─ 项目源码
        └─ 已存在的第三方依赖 JAR
              ↓
       类型证据与原始索引关联
              ↓
       现有 Matcher：规则匹配、保守常量过滤、去重
              ↓
       主候选（分页） + 未解析导航（独立工件）
              ↓
       原有工具 / 自动预取 / Pre-Recon / Recon
```

### 3.1 技术选型（固定）

- Java 库：`com.github.javaparser:javaparser-symbol-solver-core:3.28.2`，版本固定，不使用 `LATEST`。官方 README 和对应版本 Javadoc 已提供该版本的接口。
- 解析器自身使用 JDK 21 编译与运行；JavaParser 设置 `ParserConfiguration.LanguageLevel.BLEEDING_EDGE`，目标源文件不需要能够在 JDK 21 上成功编译。对于 JDK 21 不包含的 API 允许解析失败，不承诺覆盖所有 Java 版本。
- 新增独立 Maven 模块 `tools/java-security-symbol-resolver/`，仅用于构建 Shannon 自己的解析器，包含 `pom.xml`、Java 源码、测试和 README。用 Maven Shade Plugin 打包可执行 JAR；依赖 `jackson-databind` 用于 JSON，固定版本 `2.18.3`（构建时按项目依赖安全流程检查；发现阻断问题不得静默升级，记录并交负责人）。Maven 插件同样锁定具体版本，不使用浮动版本。采用 JavaParser 提供的 Apache-2.0 授权选项并补齐分发许可证及 NOTICE；第三方传递依赖同样列入声明。
- TypeScript 侧新增 `apps/worker/src/services/java-security/symbol-resolver.ts` 和 `symbol-dependencies.ts`，分别负责子进程协议和离线依赖收集。禁止在 TypeScript 中重做 JavaParser 已提供的语义推导。
- Docker 构建阶段构建解析器，运行阶段只复制成品 JAR 并提供 JRE 21；目标扫描不需要 Maven 可执行文件。安装方式以仓库现有 Wolfi 镜像可用 JDK/JRE 包为准，若无法安装必须明确构建失败，不得提交一个默认永远降级的镜像。允许独立 Java 构建阶段，最终运行环境以 `java -version` 和真实 smoke test 验证。
- 默认 JAR 路径 `/app/tools/java-security-symbol-resolver/java-security-symbol-resolver.jar`；本地开发通过配置覆盖绝对路径。不可从目标仓库中寻找或执行解析器 JAR。

参考：<https://github.com/javaparser/javaparser>；<https://javadoc.io/doc/com.github.javaparser/javaparser-symbol-solver-core/3.28.2/index.html>；<https://javadoc.io/doc/com.github.javaparser/javaparser-core/3.28.2/index.html>。

### 3.2 配置（固定默认值）

| 环境变量 | 默认值 | 行为 |
|---|---|---|
| `SHANNON_SECURITY_CANDIDATES_ENABLED` | `true`（原有） | false 时不注册工具、不预取、不建索引、不启动 Java 进程。 |
| `SHANNON_SECURITY_CANDIDATES_SYMBOL_SOLVER_ENABLED` | `true` | false 时仅使用修复后的 Tree-sitter 证据匹配；不得回到裸名称分类逻辑。 |
| `SHANNON_SECURITY_CANDIDATES_SYMBOL_SOLVER_JAR` | 上述固定路径 | 只接受 Shannon 配置指定的可信 JAR。 |
| `SHANNON_SECURITY_CANDIDATES_SYMBOL_TIMEOUT_MS` | `30000` | 单快照额外类型解析墙钟预算，包含依赖收集、子进程启动、解析及结果接收；范围 1000–120000。 |
| `SHANNON_SECURITY_CANDIDATES_SYMBOL_HEAP_MB` | `768` | JVM `-Xmx`，范围 256–2048；不是整个进程 RSS 的硬上限。 |
| `SHANNON_SECURITY_CANDIDATES_SYMBOL_MAX_JARS` | `512` | 可供分析的依赖 JAR 数量上限；超限须记录。 |

不新增 Agent 输入参数，不提供恢复旧版无类型 `name_only` 分类的开关。所有数值配置不合法时使用默认值并记录 warning。保留原扫描/索引预算及文件数量上限；类型解析预算是额外预算，不得乘以查询数量或规则数量。

## 4. JavaParser 接入实现

### 4.1 一次批处理，而非每条规则一个进程

1. `cache.ts` 取得原有源码清单并构建 Tree-sitter 索引。
2. 取生产规则集中所有 method_call 方法名与 constructor 类名的并集；只提交这些名称对应的调用点。名称集合只是解析工作量预筛选，不是安全判定。
3. 为同一源码与依赖快照仅运行一次解析器，五类查询共享结果；不允许在 `matchCall()`、单条规则或单次 Agent 查询中启动 Java 子进程。
4. TypeScript 负责发送绝对可信源根、允许读取的相对文件清单、各调用点唯一 ID、依赖 JAR 绝对路径；Java 只解析清单指定文件及类型解析所需的源码根。不自行全盘扫描。
5. Java 每个文件最多主动 parse 一次；Symbol Solver 内部按需加载源码不视为违规，但应复用 solver 与解析缓存。失败隔离到文件或调用点。
6. 解析每个调用点时分别尝试方法声明、接收者类型、参数签名及类型祖先，某项失败不丢掉其他已取得的证据。按文件和源码位置稳定处理。

核心依赖用法（示意，实际实现应通过固定版本编译测试）：

```java
CombinedTypeSolver solver = new CombinedTypeSolver();
solver.add(new ReflectionTypeSolver(true));
// 每个有效 source root 添加 JavaParserTypeSolver
// 每个已允许的依赖文件添加 JarTypeSolver
ParserConfiguration cfg = new ParserConfiguration()
    .setLanguageLevel(ParserConfiguration.LanguageLevel.BLEEDING_EDGE)
    .setSymbolResolver(new JavaSymbolSolver(solver));
JavaParser parser = new JavaParser(cfg);
// MethodCallExpr.resolve() / ObjectCreationExpr.resolve()
// MethodCallExpr.getScope().calculateResolvedType()
// ResolvedMethodDeclaration.declaringType(), getQualifiedSignature()
// ResolvedReferenceTypeDeclaration.getAncestors(false)
```

不得把目标 JAR 加到 JVM `-classpath`，不得使用 `Class.forName` 或 ClassLoader 加载目标依赖；只通过 `JarTypeSolver` 读取类型信息。JDK Reflection solver 限制为 JRE 类型。不能读取或执行目标配置中的命令、脚本和注解处理器。

### 4.2 源码根与依赖（无构建、无网络）

**源码根：** 从原扫描清单中解析 `package` 声明，以包路径后缀逆推源码根；无 package 的文件以所在目录为根。只接受目标根内真实存在的目录，规范化路径、去重并排序。只允许目标根内的文件，不跟随逃逸 symlink。保留多模块根。若多个根声明相同 FQCN，相关类型不得随 solver 顺序任意选择；检测冲突并将受影响证据标为不确定。

**JAR 收集顺序：**

1. 目标仓库中已存在的普通 `.jar` 文件：仅扫描原有目录遍历允许的范围，不跟随 symlink，不处理 fat JAR 内嵌嵌套 JAR，不将解析器自身 JAR 纳入目标类型池。
2. 从 `pom.xml` 的直接依赖、同项目父 POM/属性和 `dependencyManagement` 中提取能够完全确定的 GAV（含 classifier/type）；XML 解析禁用 DTD、外部实体和网络，禁止执行 Maven。可解析 `${...}` 仅限本项目明确属性，无法确定则跳过并记录。BOM、远程父 POM、profile 动态逻辑、传递依赖解析不在本轮实现范围。
3. 对上述已确定 GAV，查找当前运行环境本地 `~/.m2/repository` 与 `~/.gradle/caches/modules-2/files-2.1` 中对应的准确版本 JAR；允许以只读挂载提供缓存，不强制用户挂载。Gradle 项目仅识别静态字面量 `group:artifact:version` 声明，不执行 Groovy/Kotlin，不解析动态变量、version catalog 或构建逻辑；无法确定版本不猜测。允许使用显式本地路径的 JAR，但须仍位于允许根内。
4. 不在缓存里全局搜所有 JAR；不自动选最新版本；同一坐标不同内容的冲突 JAR 不任意选一个，跳过冲突并记 warning。相同 SHA-256 去重。按上述优先级、规范路径排序，超过 512 则截断并告知。

所有依赖选择、缺失与冲突都纳入诊断统计。没有本地依赖时，仍启用 JDK 与源码 solver，并执行第 6 节的源码证据降级。无需人工提供 classpath 才能运行。禁止在默认镜像中塞入未经验证版本的 Spring/MyBatis 等框架 JAR 来冒充目标真实依赖。

### 4.3 子进程安全、失败与预算

- Node 使用 `spawn`、参数数组、`shell:false`；禁止拼接 shell 命令。运行目录使用 Shannon 自己的可信临时目录，不使用目标目录执行程序。参数 `-Xmx768m -jar <trustedJar>`（按配置替换）。
- 子进程继承 Worker 现有非特权运行身份和隔离环境；清理 `JAVA_TOOL_OPTIONS`、`JDK_JAVA_OPTIONS`、`_JAVA_OPTIONS`、`CLASSPATH` 等可能影响 JVM 执行的环境变量。依赖 JAR 只读分析。
- 输入及输出采用 UTF-8；stdout 仅 JSONL，stderr 仅诊断。限制单行 256 KiB、总协议输出 64 MiB、stderr 64 KiB；超限标记 partial 并终止。未验证的记录不加入缓存。
- 到达总预算时停止工作，先 SIGTERM，最多 1 秒后 SIGKILL；保留已完整收到并校验的记录。结束后关闭管道并清理临时目录。进程崩溃、JRE/JAR 缺失、OOM、解析异常或协议错误均不得让整个 Shannon 工作流失败。
- 失败时主候选仍可由 Tree-sitter 的直接源码证据产生；未解析候选单独保存；禁止静默回退到原 `name_only` 分类。

## 5. 解析协议与位置关联

### 5.1 Tree-sitter 侧唯一锚点

保留现有候选输出的 `file/line/column` 语义。额外记录调用节点全范围、方法名称节点范围（构造器用类型名称节点范围）、`site_id`。`site_id` 由文件相对 POSIX 路径、原始节点起止 UTF-8 byte offset、节点 kind、方法/类型名的规范串 SHA-256 计算。不能以 `file:line` 作为关联键。

JavaParser 的 `Range` 是 1-based 行/列，列按 Java 字符位置表达；Tree-sitter 坐标须按实际使用的 binding 确认是字节还是 UTF-16。统一交换 **源文件 UTF-8 byte offset（起点含、终点不含）**：两侧都从同一份未经换行改写的原始源码构建转换表；校验 Unicode、CRLF、制表符及同一行多个调用的映射，避免将解析证据错误挂载给其他调用。JavaParser Unicode 转义或范围不一致时，宁可标记 unmatched，不做近邻猜测。保存源文件 SHA-256，解析前后不一致则拒绝该文件证据。

### 5.2 stdin 请求

一条 JSON（换行结尾），`protocol_version: 1`；`source_root`、`source_roots`、`jars` 由 TypeScript 构建并验证。

```json
{
  "protocol_version": 1,
  "source_root": "/target",
  "source_roots": ["/target/src/main/java"],
  "jars": [],
  "files": [{
    "file": "src/main/java/Example.java",
    "sha256": "<actual hex>",
    "sites": [{"site_id":"<actual hash>","kind":"call","name":"getForObject","name_start_byte":120,"name_end_byte":132,"node_start_byte":100,"node_end_byte":160}]
  }]
}
```

示例 offset 仅用于说明字段。Java 以 name range + kind + name 为第一匹配键，节点范围作唯一性复核；只有唯一对应时才回传类型证据。构造器和普通方法调用不能互相匹配。

### 5.3 stdout JSONL

每个目标调用点最多一条 site 记录，最后一条 summary（进程异常时可无 summary）。使用结构化字段，不依赖异常字符串来推断类型。

```json
{"kind":"site","site_id":"<hash>","file":"src/main/java/Example.java","file_sha256":"<hex>","status":"resolved","method_name":"getForObject","receiver_type":"org.springframework.web.client.RestTemplate","declaring_type":"org.springframework.web.client.RestTemplate","parameter_types":["java.lang.String","java.lang.Class","java.lang.Object[]"],"varargs":true,"return_type":"java.lang.Object","receiver_ancestors":[],"declaring_ancestors":[],"receiver_hierarchy_complete":false,"declaring_hierarchy_complete":false,"reason_codes":[]}
{"kind":"summary","requested":1,"emitted":1,"resolved":1,"partial":0,"unresolved":0}
```

`status` 只允许 `resolved | partial | unresolved`；缺失字段表示未知，不允许用 `java.lang.Object` 填充未知类型。`resolved` 表示成功解析方法或构造器声明及参数类型，并非所有祖先都可解析；`partial` 表示获得至少一项可靠类型证据；`unresolved` 表示无可靠语义证据。`parameter_types` 必须保留数组维度与 varargs 标志；类型变量不能猜成具体类型。

`receiver_ancestors`、`declaring_ancestors` 通过 Symbol Solver 逐级获取；只有每个父类/接口均成功解析且完整遍历时，才可将对应 `*_hierarchy_complete` 标记 true。异常时保留已证实的正向祖先，但不能使用不完整列表证明“不继承”。祖先数据按 FQCN 排序去重；循环/超深（64 层）标记 incomplete。构造器不继承。

`reason_codes` 固定集合：`missing_dependency`、`parse_error`、`unresolved_symbol`、`ambiguous_symbol`、`hierarchy_incomplete`、`position_unmatched`、`file_changed`、`unsupported_syntax`、`internal_error`；宿主另可记录 `timeout`、`process_error`、`protocol_error`、`disabled`。禁止把完整栈轨迹注入 Agent 上下文。

TypeScript 必须校验 JSON 字段、枚举、路径、hash、site_id 及重复记录。冲突记录不采信。没有记录的点标记 unknown；不因有成功记录就宣称所有位置都解析完毕。

## 6. 匹配算法（确定规格）

### 6.1 证据优先级

| 证据 | 匹配等级 | 主候选准入 |
|---|---|---|
| JavaParser 解析到匹配的声明类型和完整兼容签名 | `exact_signature` | 是 |
| 已确认声明/接收者/适用祖先类型，方法名匹配，签名未完全确定但无明确冲突 | `type_inferred` | 是 |
| JavaParser 未解析完整，但 Tree-sitter 可从当前接收者的声明、显式 import、全限定名等给出规则类型的直接证据 | `context_supported`（新增） | 是，低优先级 |
| 现有框架注解结构证据 | `structural` | 是（保留原有行为；明确包冲突不匹配） |
| 只有方法名，或继承/类型证据不足以支持该规则 | `name_only`（未解析导航） | 否 |
| 规则类型或签名已证实不相容 | 内部 verdict `mismatch` | 否；不作为普通候选，不作为该规则的未解析线索 |

上述等级仅表示 API/结构匹配强度，不是漏洞置信度。`name_only` 的输出角色统一为 `unclassified`，不得附会为具体 Source/Sink。

### 6.2 类型名规范化与三态匹配

- 规则和证据比较采用完整限定类型名。内部类统一 `$` 与 `.` 的表示（仅按已知嵌套类型或规则中的 `$` 规范化），泛型擦除用于类身份比较；数组维度保留，不能把 `T[]` 等同于 `T`。
- 禁止用同简单类名、变量命名、文件中出现某个 import、任意大写标识符、调用根对象或猜测的 `java.lang.*` 直接证明类型。JDK 隐式导入仅在实际 JDK solver 可证实或源码显式声明无歧义时成立。
- 使用 `match | mismatch | unknown` 内部判定；不得把 `resolve()` 抛异常等同于 mismatch，也不得把未知等同于 match。
- `rule.match.match_subtypes !== true`：已解析方法声明类型等于规则 owner 时允许匹配；若实际解析为另一个声明类型，则不以接收者简单名强行匹配该规则。源码直接声明为规则类型但方法无法解析时，可作为 `context_supported`；已解析的冲突信息优先，不能被源码降级覆盖。
- `match_subtypes === true`：规则 owner 等于已解析声明/接收者类型，或存在已证实的适用祖先，才可作为类型匹配；若继承列表完整且双方无匹配关系，判 mismatch；若祖先不完整且没有正向证据，判 unknown。声明类型与接收者不同的情况，应以已解析的方法声明、继承关系和规则敏感签名共同判断，避免将无关同名重载当成父类模型。
- 构造器只匹配实际实例化类型，不应用父类构造器模型到子类构造器调用；显式 `super(...)` 不是本轮新增的匹配种类。
- 规则未指定 class 的名称规则不得在普通类别搜索里仅凭方法名成为已分类候选；现有 annotation 规则走结构匹配分支。

### 6.3 方法签名与敏感参数

- 先按方法名筛选；若有 JavaParser 已解析的正式参数列表，用正式参数签名比较，不拿表达式实参个数错误排除 varargs。
- 规则中有完整签名时，规范化包名、数组、嵌套类型与泛型擦除后比较；仅有简单参数类型且缺乏足够信息时只能判未知。没有规则签名时，不可仅凭类名把结果标记 `exact_signature`。明确的重载不兼容才判 mismatch。
- 对于 `match_subtypes` 的覆盖关系，只有完整可确认的签名（或规则本身不约束重载）才认为继承/覆盖匹配已证明；模糊重载保持 `type_inferred` 且不做常量排除。
- 无语义证据时保留原有 arity 初筛，但无法判定 varargs 的规则不得仅因参数个数不同就把可能的调用标记为已证实 mismatch。敏感参数不越界才可参与常量计算；varargs 映射不确定时保留候选。
- 未知或不完整的规则签名、参数、类型继承信息均不得触发激进常量过滤。保留现有规则敏感位置语义，不重写 2146 条规则。

### 6.4 Tree-sitter 降级（有限、不得扩展为自研类型系统）

仅支持下列直接证据：局部变量/方法参数显式类型与明确 import；当前类字段及 `this.field` 显式类型与明确 import；`new FullyQualifiedType(...)` 或有明确 import 的类型；显式 FQCN 静态调用；同源包中无歧义的项目类型声明。对简单名与包名冲突，拒绝使用该证据。局部变量遮蔽字段时优先局部变量；当前索引不能证明作用域时标记 unknown。

链式返回类型、隐式调用、静态导入、`super`、`var`、继承、重载等优先交给 JavaParser；JavaParser 失败时不新增框架专用返回类型猜测表。尤其 `Runtime.getRuntime().exec(...)` 只有经 JDK solver 或其他明确接收者证据确认才作为已分类候选，不能因为链的起始类名大写而将后续接收者一律视为该类。

若 JavaParser 结果与降级证据冲突，优先使用可靠语义结果；语义数据本身冲突则标记 unknown 并记录。无法解析不意味着安全，不得忽略真实源码路径的独立 Agent 分析。

### 6.5 规则归因、去重与常量过滤

在 `collectClassified` 中先做类型准入，再做常量过滤，最后按现有候选位置去重。禁止先将所有裸名称规则放入组，再把其中一个有证据的结果提升置信度同时携带无证据规则 ID。

- 主候选 `rule_ids` 只包含实际有类型/结构证据支持的规则；未解析规则 ID 不混入主候选。
- 同位置、同角色、不同已证实类别应保留类别信息；为兼容 `category` 单值字段，主结果继续按 `role|file|line|column|function` 去重，新增可选 `matched_categories`（排序去重）；主 `category`、`reason`、`resolved_api` 来自同一条最高证据规则，平级按现有类别优先级再按 rule ID 排序，不允许使用第一条无关规则的 reason。
- 仅有确证的匹配和敏感位置、且现有规则明确允许时才执行原有常量过滤；`context_supported`、`name_only`、不完整签名/敏感位置不得排除。保留原有对可信 curated 规则的常量过滤行为：如果未指定签名但 JavaParser 已确认实际方法且敏感参数位置对该调用明确，可执行原有过滤；解析器不可用时保守保留。
- 同一位置多个已分类规则，只有每条匹配均允许过滤且所有敏感输入均可证明是常量，才删除该角色位置；任意 `never`、动态、未知或不支持的参数均保留。原有 `format_aware` 仅对已明确匹配的转换规则有效。不得使用未解析规则阻止或促成已分类规则的常量排除。
- 对确知被常量过滤的调用，显式函数查询不重新作为普通 `unclassified` 候选返回（保持既有语义）。常量过滤是候选筛选，不是安全裁决。

## 7. 结果分流、排序与工具契约

### 7.1 主结果

保持 `find_security_candidates` 输入 schema：`vulnerability_type`、`limit`、可选 `function_name`、可选 `cursor`。保持 `candidates`、`returned`、`has_more`、`next_cursor` 的含义和原有每页最多 100 条限制。

普通类别查询（没有 `function_name`）主结果只能包含 `exact_signature/type_inferred/structural/context_supported`，不能包含 `name_only` 或 `unclassified`。`returned` 只计主结果本页，不计未解析文件。主结果优先级固定：

1. Injection/XSS/SSRF：有类型证据的 Sink → 有类型证据的 Source/结构证据 → Transform/其他边界 → 所有 `context_supported`（内部仍按角色优先）。Auth/Authz：有类型或结构证据的 security_boundary/source → 其他有证据候选 → `context_supported`。
2. 同一优先级桶内按 `exact_signature`、`type_inferred`、`structural`（适用时）排序；同一等级才采用现有类别偏好与类别轮询，保证高置信候选不会被弱类别抢占。
3. 最后按文件路径、行、列、函数名、候选 ID 稳定排序。禁止按类别设置硬性淘汰上限；高召回通过分页实现。

更新 `SORT_VERSION`（由 1 升至 2 或当前值 +1），旧 cursor 必须返回 `invalid_cursor`，不得从第一页静默重启。

### 7.2 未解析候选：独立导航工件

对每个漏洞类别查询，收集可能与规则名称相关但类型或继承证据不足的调用点。去重键：`file|line|column|kind|function`，不按规则 ID 或角色重复输出。

- 同一调用点只保留一条未解析记录，字段：`file/line/column/function/code`、`role: unclassified`、`confidence: name_only`、`reason_codes`、`possible_rule_count`；内部可以保存排序后的 `possible_rule_ids` 供工程排查，但不把它们写成已匹配 `rule_ids`，不在 Agent 预览中展开大量猜测。
- 如果某位置已形成同类别的主候选，且另外还有未知规则，只在未解析文件中记录“其他未解析规则线索”并引用位置，不在主结果复制一条；无未知规则则不写入。明确 mismatch 的规则不计 possible_rule_count。
- 未解析候选单独写入 `.shannon/scratchpad/security-candidates/`，沿用现有查询命名函数，在扩展名前加 `_unresolved`，同一 snapshot + 类别/函数查询所有分页共享该文件，不带页 cursor；使用快照/查询短 hash 避免并发覆盖不同快照。以原子写入保证 prefetch 和工具调用一致。
- 独立文件包含该查询的全部未解析位置，不受主结果 limit 控制；最多 20,000 条且 32 MiB（先触及者为准），超限显式 `unresolved_truncated=true` 并记录总数/实际写入数。该上限是工件保护，不是主结果过滤。若命名或写入失败，warning 必须暴露，不能声称未解析结果已保存。
- 原始源码 excerpt 按现有 240 字符限制；文件头明确“仅导航线索，不是 Source/Sink 或漏洞结论”。未解析文件不进入正式报告，不注入自动预取的默认候选正文。

### 7.3 显式函数查询

- 简单函数名：保留原有导航用途，所有同名普通调用可以作为 `unclassified/name_only`，排在有证据主候选之后，使用原有分页。该模式是 Agent 主动点名搜索，不是类别级全量检索；不会将裸名称归类为 Sink。
- 完整限定 API：只返回已匹配类型及签名的候选和仍有可能属于该 API 的未知导航；已证实类型不匹配的调用不返回，未知结果仍为 `unclassified`。若规则库中没有该 API，按明确类型的调用导航或未知线索返回，绝不伪造规则 ID。
- 函数查询的未分类结果可进入其自身主分页，但不进入普通类别查询/自动预取；上述独立未解析工件规则仍适用。

### 7.4 工具输出与自动预取

扩展 `FindSecurityCandidatesOutput`（宿主内部）支持 `unresolved` 列表及统计，工具落盘层生成 `unresolved_results_file`。原有 `results_file` 路径和主文件格式保持兼容；增加以下摘要字段：

```text
status=complete
symbol_status=partial
results_count=35
classified_total=68
unresolved_total=126
unresolved_written=126
unresolved_truncated=false
results_file=.shannon/scratchpad/security-candidates/injection.txt
unresolved_results_file=.shannon/scratchpad/security-candidates/injection-<hash>_unresolved.txt
hint: 主结果为有证据候选；未解析文件仅供按需导航，不代表 Source/Sink。
```

数字仅为输出示意。预取保留 `MAX_SECURITY_CANDIDATES_PREFETCH_CHARS=12000`；只预取主结果的短摘要/预览或路径及未解析计数/路径，绝不把未解析正文自动注入子 Agent。原有自动预取类别选择机制、关闭行为、Agent 工具列表保持不变。必要说明放在工具描述和预取 block，不改专项 Agent 的 Prompt 主流程。

主结果文件写失败时按原有机制退回受限内联主结果，未解析文件写失败时只提示数量和 warning，不把未解析正文挤入主结果。分页游标和真实可访问结果路径照常提供。

## 8. 缓存与性能约束

- 在 `cache.ts` 构建单一不可变增强索引，复用已有 single-flight；并发预取和五类查询不重复启动解析器。解析器证据附于对应 `RawSite` 或以 `site_id` sidecar 持久化；统一选用 `RawSite.symbolEvidence`，不得两套并行真值。
- `INDEX_SCHEMA_VERSION` 由 1 升为 2 或当前值 +1，旧缓存不可作为新证据使用；缓存目录可沿用现有目录，必须验证 schema 与 manifest。
- snapshot identity 除原源码清单 SHA-256、规则 hash、扫描参数外，加入解析协议版本、解析器版本及 JAR SHA-256、JDK 版本/发行版、solver enabled、预算/heap/依赖上限、源码根列表、有效依赖清单及内容 SHA-256。依赖哈希/枚举计入 30 秒额外预算；若无法确定依赖身份，不复用磁盘类型证据，降级为 partial。新增源码、修改依赖、关闭 solver、切换 JAR/版本、调整参数都必须使旧增强缓存与 cursor 失效。
- 原有磁盘缓存可安全复用完整的增强索引。超时/崩溃的 partial 结果只在当次 Worker/快照内共享，不作为下次运行永久有效的完整增强缓存；如持久化诊断须显式 partial，后续新进程重新尝试。禁止在每次翻页或每类查询时重试失败的 Java 进程。
- 对所有源文件与依赖 path 进行规范化及越界检查；缓存不写入目标源码，不向目标构建文件写内容。仅使用现有 `.shannon` scratchpad/cache 和 Shannon 可信临时目录。
- `matcher.ts` 预建 method/constructor/annotation 名称到相关规则的映射，按调用点枚举相关规则，不再每条规则遍历所有调用点；维持匹配、去重和排序语义。不能因匹配次数减少而漏掉规则；完整测试覆盖旧/新索引。

## 9. 状态、统计及日志

保留既有 `status=complete|partial|unavailable|invalid_cursor` 语义，并新增 `symbol_status=complete|partial|unavailable|disabled`。源码扫描成功但个别调用无法解析是正常情况，`symbol_status=complete` 仅表示批处理正常结束，不表示所有类型已解析。超时、协议异常、依赖收集预算耗尽、文件解析失败等导致 `symbol_status=partial/unavailable`；总 status 应为 `partial`（如仍有可用 Tree-sitter 索引），并显式 warning。用户主动关闭 solver 时 `symbol_status=disabled`，总 status 按原扫描状态决定；工具关闭仍使用原有 unavailable 行为。

在 `CandidateStats`、service 返回和 `security_candidates_call` 工程日志中增加：

| 字段 | 统计单位与语义 |
|---|---|
| `symbol_requested_sites` / `symbol_resolved_sites` / `symbol_partial_sites` / `symbol_unresolved_sites` | 唯一调用点，全快照口径；无记录点计 unresolved；三者之和等于 requested。 |
| `symbol_ms` / `symbol_status` | 快照增强墙钟耗时与状态。 |
| `dependency_jars_used` / `dependency_missing` / `dependency_conflicts` | 已接受 JAR 数、缺失可识别依赖坐标数、冲突数。 |
| `classified_total` | 当前查询去重后主候选总数（显式函数查询另列 `unclassified_total`）。 |
| `unresolved_total` / `unresolved_written` / `unresolved_truncated` | 当前查询独立未解析唯一位置总数、实际落盘数及截断标志；written 由工具落盘层填写。 |
| `rejected_type_mismatch` / `rejected_signature_mismatch` | 被证实不匹配的 rule-site 对数，不等于位置数。 |
| `filtered_low_confidence` | 从普通分类流移出的弱 rule-site 对数，并不表示永久删除调用点。 |
| `matched_before_filter` / `filtered_constant` / `excluded_duplicates` | 保留字段；文档明确新的统计口径为通过类型准入后的规则匹配、常量过滤和候选去重，不与旧基线混比。 |
| `by_confidence` | 主候选去重后完整查询的各置信度分布；普通类别查询 name_only 必须为 0。 |

所有空返回及降级分支都给出一致默认统计，不伪造成功状态。日志保留原有 run/stage/child/query/rule hash 等字段，记录是否缓存命中；不把目标源码正文、依赖绝对路径、规则身份等新增工程信息强制注入 Agent prompt。工程日志与模型可见摘要分离。

## 10. 实施顺序（不得跳过）

### Step 1：先修正匹配与分流

修改 `matcher.ts/types.ts/service.ts/security-candidates-tool.ts`，先落实三态、禁止普通类别裸名称分类、显式函数导航、独立未解析工件、排序和统计。此步即使 JavaParser 还未接入，也不能把低置信度结果混入主结果。更新 T04 语义和新回归测试。

### Step 2：构建独立 Java 解析器

创建第 3 节指定模块，完成固定依赖、协议、源码根及离线 JAR 解析。用 fixture 验证真实解析输出；不得以 mock、硬编码返回类型表或只有 API 空壳充当完成。至少需要一个项目本地源码依赖和一个测试 JAR 证明 JarTypeSolver 路径有效（测试 JAR 使用本项目无害 fixture 预先构建，不编译扫描目标）。

### Step 3：接入增强索引与缓存

接入 `symbol-resolver.ts`、`symbol-dependencies.ts`、`indexer.ts`、`cache.ts`。测试 Unicode/CRLF、链式调用、签名、继承、缺依赖和超时。确保缓存及 cursor 身份正确，普通工具查询和预取共用一次解析。

### Step 4：Docker、文档与完整回归

使默认 Worker 镜像真实带有解析器和 JRE；构建镜像并执行真实 CLI/服务 smoke test；同步文档与许可证，运行专项测试及现有回归。不得只提交 Java 模块而不接入默认生产路径。

## 11. 验收测试（本轮仅实现测试）

新增 `scripts/test-java-security-symbol-resolver.mjs`（真实解析器集成测试），以及对应 fixture `scripts/fixtures/java-security-symbols/`。Java 单元测试放独立 Maven 模块。测试不得联网下载目标依赖；测试源码和 JAR 均为自有无害 fixture。各用例需断言位置、角色、置信度及正确 rule ID（或未分类的空 rule_ids），而非仅统计数量。

| ID | 场景 | 必须满足 |
|---|---|---|
| S01 | `List.stream().map(...)` | 不得命中 R2DBC SQL rule；真实 JDK 解析可确认 Stream。 |
| S02 | `Map.put/get(...)` | 不得成为 HTTP/SSRF Sink。 |
| S03 | `StringBuilder.append(...)` | 不得命中 Writer XSS rule。 |
| S04 | 本地 fixture `redis.opsForValue().set(...)` | 不得命中 OGNL rule。 |
| S05 | 本地 Repository `super.list(...)` | 不得命中 LDAP rule；无法解析时仅独立导航。 |
| S06 | JDBC `Statement.executeQuery` | 动态参数位置仍为真实已分类 Sink，规则 ID 正确。 |
| S07 | `this.client` 及局部变量遮蔽字段 | 按实际接收者匹配，不能误用被遮蔽字段。 |
| S08 | JDK `Runtime.getRuntime().exec(...)` 等链式 API 的静态源码 fixture | 通过真实 solver 获得接收者证据；测试只解析，不执行该调用。 |
| S09 | Servlet `response.getWriter().write(data)` | 通过已有 fixture JAR 或源码返回类型解析，保留正确 Writer Sink。 |
| S10 | 目标源码 getter 返回声明类型 | 后续链式调用正常分类，不依赖框架手工映射。 |
| S11 | 真实 R2DBC 同名 `map` 规则的类型匹配 fixture | 正确 owner 及签名可被召回，不因名称通用而删除。 |
| S12 | 两个不同包的同简单类名 | 不得跨包误匹配；无证据时不升级。 |
| S13 | `match_subtypes=true` 的已证明继承/实现 | 真实子类型调用可命中，保留原始模型。 |
| S14 | 类型不同且完整层次证明不继承 | 排除该规则，不产生它的 unresolved 归因。 |
| S15 | 缺失父类/接口导致层次不完整 | 不得错误判定 mismatch；未知位置保留为导航。 |
| S16 | 构造器、嵌套类 `$`/`.` | 正确识别类型；不把父类构造器模型继承给子类。 |
| S17 | 同名重载、零参数与不同签名 | 已解析冲突的重载不匹配，正确重载保留。 |
| S18 | varargs、数组及泛型 | 不因实际参数个数与正式参数数目不同漏掉匹配；未知参数不常量过滤。 |
| S19 | 缺失 Spring 类依赖但当前接收者显式声明且 import 匹配 | `context_supported` 主候选，不因为 solver 失败丢掉。 |
| S20 | 文件中有相关 import，但未知对象调用 `get()` | 不得仅凭文件 import 归为 Sink，进入未解析导航。 |
| S21 | 200+ 个未知同名调用和多个真实 Sink | 类别主结果没有 name_only；主候选不被挤出；未知文件按点去重。 |
| S22 | 显式简单函数名查询 | 同名未证明调用仍可导航，角色 unclassified、无 rule_ids，已分类排前。 |
| S23 | 完整 API 函数查询 | 已证实不相容的同名调用不返回，未知不能伪装成匹配。 |
| S24 | 规则冲突及多条规则匹配同一位置 | 主结果只有有证据 rule IDs；类别/原因一致，不被弱规则污染。 |
| S25 | 常量过滤 | 可信原有 fixture 的过滤仍生效；动态、unknown、context_supported、never 不能被错误过滤。 |
| S26 | 同一行多调用、中文/emoji、CRLF/tab、Unicode 转义 | 证据精确对应原位置；不能唯一对应则明确降级。 |
| S27 | 多模块源根、相同 FQCN 冲突 | 正确收集；歧义不任意解析为某一模块。 |
| S28 | 本地精确坐标 JAR / 缺失依赖 / 多版本 | 正确版本参与解析，缺失不阻塞，禁止网络和目标构建。 |
| S29 | JVM 缺失、JAR 缺失、进程失败、协议损坏、超时 | 工具可降级，状态/warning 真实，部分证据仍可用，无旧 name_only 污染。 |
| S30 | 五类并发查询、自动预取、翻页 | 同一快照仅一次解析进程；主工件/未解析工件独立，预取不注入未知正文。 |
| S31 | 修改源码、依赖内容、解析配置或版本 | 缓存失效，旧 cursor 拒绝；旧索引 schema 不复用。 |
| S32 | 相同输入重复运行、分页 | 顺序稳定、无重复/跳页；主结果计数不混入未解析工件。 |
| S33 | 未解析文件上限及写失败 | 真实截断/写失败 warning，主结果不受影响。 |
| S34 | 工具 disabled 与 solver disabled | 前者不启动任何索引/预取；后者仍安全降级，不恢复旧噪声逻辑。 |
| S35 | 默认生产镜像 | JRE/JAR 实际存在，真实 fixture 解析成功；目标目录无编译产物。 |
| S36 | 规则文件完整性 | 生产规则文件内容 hash 与修复前基线相同，2146 条原规则全部保留。 |

### 11.1 原有测试兼容

- 运行 `pnpm --filter @shannon/worker build`、`node scripts/test-java-security-importer.mjs`、`node scripts/test-java-security-candidates.mjs`、`node scripts/test-java-security-symbol-resolver.mjs`、独立 Java 模块 `mvn test`（仅构建 Shannon 自身模块，不是目标项目）。按仓库已有 CI 命令执行其余相关测试。
- 原 `docs/java-security-rule-expansion.md` T04 旧验收要求“同简单类名的弱匹配返回 name_only 并携带规则 ID”与新契约冲突。明确替换：保留 `match_subtypes` 标志；有正向继承证据则分类；类型未知则独立 unclassified 导航；确定不相容则排除。不得为通过旧 T04 而恢复错误准入。其他原有验收意图保持，置信度相关断言可根据新证据强度调整，并在交付说明中逐项列明。
- T23（缓存/cursor）、T29–T31（自动预取）、常量过滤、非 Java 项目、scratchpad、关闭开关与原规则导入回归必须通过。非 Java 项目不启动 Java 解析器。
- 不把报告中建议的 `name_only <= 5%` 当作唯一验收：普通类别主结果应严格为 0，而真正的正向类型用例必须保留；独立未解析结果比例不设人为淘汰阈值。
- 性能验收只检查预算、单次进程、无网络、缓存、降级机制是否按设计工作；不要求在任意目标项目上 30 秒内完整解析全部类型，不将该初始预算当成实测结论。

## 12. 交付清单

1. 上述代码与默认 Worker 镜像接入；规则 JSON 保持不变。
2. 解析器可执行 JAR 构建配置、固定版本、许可证及 README；不能只交未使用的 Java 模块。
3. 新的主结果、独立未解析工件、统计及真实解析日志示例（fixture 即可）。
4. S01–S36 逐项 PASS/FAIL 记录、原有测试运行命令及结果；列明旧测试调整及原因。
5. 更新 `docs/java-security-candidates.md` 和 `docs/java-security-rule-expansion.md`，明确现有高召回辅助定位、类型证据分流及限制。
6. 提交代码后给出 Git commit、变更文件列表、配置默认值和仍无法解析的场景说明。禁止将未实现的能力写成完成；阻断项应列明，不自行改用其他解析器。

## 13. 验收时必须明确的边界

本方案复用 JavaParser 类型解析，而非承诺获得 Java 编译器级完整语义。缺少第三方 JAR、多模块冲突、Lombok 生成方法、反射、复杂泛型、动态构建配置、框架代理及高版本 JDK API 可能导致未知。未知保留为导航，不作为安全结论。未解析工件有显式上限，因此不宣称无条件全量召回。此次技术规格中的 30 秒、768 MiB、512 JAR 等均是本轮确定的初始工程配置，尚未在真实目标项目上测量。依赖不完整时的实际解析成功率与新增漏洞效果留待后续单独评估。

## 附录：依据与代码链接

- 噪声诊断：2026-12-07《Java Source/Sink 候选噪声诊断报告（交付修复用）》，§1–§6；其中候选统计为所报告靶点数据，并非所有项目的通用结论。
- 当前匹配器：<https://github.com/GinRawin/Shannon/blob/main/apps/worker/src/services/java-security/matcher.ts>
- 当前索引器：<https://github.com/GinRawin/Shannon/blob/main/apps/worker/src/services/java-security/indexer.ts>
- 当前规则：<https://github.com/GinRawin/Shannon/blob/main/apps/worker/src/services/java-security/data/java-security-rules.json>
- 工具与预取：<https://github.com/GinRawin/Shannon/blob/main/apps/worker/src/ai/pi/security-candidates-tool.ts>
- JavaParser 官方文档：<https://github.com/javaparser/javaparser/blob/master/readme.md>
- JavaParser 3.28.2 API（类型祖先）：<https://javadoc.io/static/com.github.javaparser/javaparser-core/3.28.2/com/github/javaparser/resolution/declarations/ResolvedReferenceTypeDeclaration.html>
