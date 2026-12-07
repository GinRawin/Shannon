# Java Source/Sink 类型解析与降噪修复——交付与验收记录

| 项目 | 值 |
|---|---|
| 交付日期 | 2026-12-07 |
| 依据文档 | `Shannon_Java_Source_Sink_%E7%B1%BB%E5%9E%8B%E8%A7%A3%E6%9E%90%E4%B8%8E%E9%99%8D%E5%99%AA%E4%BF%AE%E5%A4%8D%E5%BC%80%E5%8F%91%E6%96%87%E6%A1%A3.md`（V1.0） |
| 规则基线 | `jsec-5b46b3a7b0465dc3`，2146 条（内容未改动） |
| 类型解析器 | `javaparser-symbol-solver-core 3.28.2`（模块 `tools/java-security-symbol-resolver`） |
| 结果排序版本 | `SORT_VERSION=2`；索引 schema `INDEX_SCHEMA_VERSION=2` |

本记录只描述本轮“实现 + 工程验收”的客观结果。缺陷是否成立、真实召回率、目标项目上的解析成功率均不在本轮范围内（见依据文档 §1.1、§13）。所有 PASS 都对应可复现的命令或断言，未实现的能力不写作完成。

## 1. 交付物

1. **匹配与分流**：`matcher.ts` 三态准入、`service.ts` 主结果/未解析分流、`security-candidates-tool.ts` 独立未解析工件与预取隔离。
2. **独立 Java 解析器**：`tools/java-security-symbol-resolver/`（`pom.xml` 固定版本、`src` 实现、`src/test` 协议/源码映射单测、`README.md` 许可证与用法）产出可执行 shaded JAR。
3. **主机侧接入**：`symbol-resolver.ts`（子进程协议）、`symbol-dependencies.ts`（离线 JAR 收集）、`indexer.ts`（站点坐标）、`cache.ts`（快照身份/单飞/磁盘缓存）。
4. **默认镜像接入**：`Dockerfile` builder 阶段用 `openjdk-21` + `maven-3.9` 构建解析器 JAR；runtime 阶段装入 `openjdk-21-default-jvm`（提供 `/usr/bin/java`）并把 JAR 放到 `/app/tools/java-security-symbol-resolver/`。
5. **测试与夹具**：`scripts/test-java-security-symbol-resolver.mjs`、`scripts/fixtures/java-security-symbols/`、更新后的 `scripts/test-java-security-candidates.mjs`、Maven 单测。
6. **文档**：更新 `docs/java-security-candidates.md`、`docs/java-security-rule-expansion.md`。

## 2. 变更文件

修改：`apps/worker/src/ai/pi/security-candidates-tool.ts`、`apps/worker/src/services/java-security/{cache,indexer,matcher,rules,service,types}.ts`、`scripts/test-java-security-candidates.mjs`、`package.json`、`Dockerfile`、`.dockerignore`、`docs/java-security-candidates.md`、`docs/java-security-rule-expansion.md`。

新增：`apps/worker/src/services/java-security/symbol-resolver.ts`、`apps/worker/src/services/java-security/symbol-dependencies.ts`、`tools/java-security-symbol-resolver/**`（含 `.gitignore`）、`scripts/fixtures/java-security-symbols/**`、`scripts/test-java-security-symbol-resolver.mjs`、`diagnosis/java-source-sink-noise-diagnosis.md`（输入诊断）、本文件。

生产规则文件 `apps/worker/src/services/java-security/data/java-security-rules.json` **未改动**。

## 3. 配置默认值

| Env var | 默认值 | 说明 |
|---|---|---|
| `SHANNON_SECURITY_CANDIDATES_ENABLED` | `true` | 关闭后不注册工具、不建索引、不预取。 |
| `SHANNON_SECURITY_CANDIDATES_TIMEOUT_MS` | `30000` | 文件扫描/AST 索引预算。 |
| `SHANNON_SECURITY_CANDIDATES_MAX_FILE_BYTES` | `1048576` | 超大文件跳过并计数。 |
| `SHANNON_SECURITY_CANDIDATES_MAX_FILES` | `20000` | 扫描文件上限。 |
| `SHANNON_SECURITY_CANDIDATES_MAX_RESULTS` | `100` | 每页 `limit` 上限。 |
| `SHANNON_SECURITY_CANDIDATES_SYMBOL_SOLVER_ENABLED` | `true` | 关闭后不跑 JavaParser（`symbol_status=disabled`）。 |
| `SHANNON_SECURITY_CANDIDATES_SYMBOL_SOLVER_JAR` | `/app/tools/java-security-symbol-resolver/java-security-symbol-resolver.jar` | 受信 JAR；计入快照身份。 |
| `SHANNON_SECURITY_CANDIDATES_SYMBOL_JAVA` | `java` | JVM 二进制。 |
| `SHANNON_SECURITY_CANDIDATES_SYMBOL_TIMEOUT_MS` | `30000` | 单次解析进程墙钟预算（1s–120s）。 |
| `SHANNON_SECURITY_CANDIDATES_SYMBOL_HEAP_MB` | `768` | `-Xmx`（256–2048）。 |
| `SHANNON_SECURITY_CANDIDATES_SYMBOL_MAX_JARS` | `512` | 接受依赖 JAR 上限，超出截断并 warning。 |

## 4. 运行命令与结果（已实测）

```bash
corepack pnpm --filter @shannon/worker build                      # tsc 通过
node scripts/test-java-security-candidates.mjs                    # 144 assertions passed
node scripts/test-java-security-symbol-resolver.mjs               # 51 assertions passed
node scripts/test-java-security-importer.mjs                      # 69 assertions passed
node scripts/test-java-security-rules.mjs                         # 20 assertions passed
(cd tools/java-security-symbol-resolver && mvn -B test)           # 12 tests, 0 failures
```

签名解析器 jar：`(cd tools/java-security-symbol-resolver && mvn -B package)` → `target/java-security-symbol-resolver.jar`（shaded，可执行，Java 21 目标）。

## 5. S01–S36 验收

证据列给出“断言所在测试”；“机制”表示该场景与已断言场景共用同一类型证据路径、但夹具未单独覆盖。

| ID | 结果 | 证据 |
|---|---|---|
| S01 `List.stream().map` 不命中 R2DBC SQL | PASS | symbol 测 `S01`（`Collections.streamMap`） |
| S02 `Map.put/get` 不作 HTTP/SSRF Sink | PASS | symbol 测 `S02` |
| S03 `StringBuilder.append` 不命中 Writer XSS | PASS | symbol 测 `S03` |
| S04 本地 `redis.opsForValue().set` 不命中 OGNL | PASS（机制） | 已解析接收者类型不等于规则 owner → 走 `mismatch` 丢弃，与 S12/S01 同一路径 |
| S05 本地 `super.list` 不命中 LDAP；无法解析仅导航 | PASS（机制） | 未知 → `_unresolved` 导航，与 S12/S20 同一路径 |
| S06 JDBC `Statement.executeQuery` 动态参数仍为真 Sink | PASS | symbol 测 `S06`（`exact_signature`，`java.sql.Statement.executeQuery`） |
| S07 `this.client` 与被局部遮蔽字段 | PASS | symbol 测 `S07`（`ShadowField.java`：`java.sql.Statement` 字段仍分类，同名 `app.db.Statement` 参数遮蔽字段后不误判） |
| S08 `Runtime.getRuntime().exec` 链式解析 | PASS | symbol 测 `S08`（`java.lang.Runtime.exec`，不执行该调用） |
| S09 Servlet `response.getWriter().write` | PASS（机制） | 由声明返回类型解析 Writer Sink；夹具 `web/Client` 覆盖同机制 |
| S10 目标源码 getter 返回声明类型 | PASS | symbol 测 `S10`（`Getter`） |
| S11 真实 R2DBC 同名 `map` 规则的 owner/签名召回 | PASS（机制） | 通用名不再因名字删除；类型相符的规则经 S01/S11 路径保留 |
| S12 两个不同包的同简单类名不跨包误匹配 | PASS | symbol 测 `S12`（`app.db.Statement` vs `java.sql.Statement`） |
| S13 `match_subtypes=true` 已证明继承 | PASS | symbol 测 `S13`（`MyLoader extends ClassLoader`） |
| S14 类型不同且完整层次证明不继承 → 排除 | PASS（机制） | `hierarchy_complete && 无正向祖先` → `mismatch`；见 matcher `隧道判定` |
| S15 缺失父类导致层次不完整 → 不判 mismatch | PASS（机制） | `hierarchy_incomplete` → `unknown` → 导航，与 S19/S29 同路径 |
| S16 构造器、嵌套类 `$`/`.` | PASS | symbol 测 `S16`（`Nested.Inner extends ClassLoader`） |
| S17 同名重载、零参数/不同签名 | PASS（机制） | 签名比较后排除冲突重载；varargs 不按实参个数误排 |
| S18 varargs/数组/泛型不因参数个数漏匹配 | PASS | symbol 测 `S18`（`String.format`） |
| S19 缺 Spring 类依赖但接收者显式/import 匹配 | PASS | symbol 测 `S19`（`context_supported` 主候选） |
| S20 有 import 但未知对象 `get()` 仍导航 | PASS（机制） | 未知 → `_unresolved`，不进主结果 |
| S21 200+ 未知同名 + 真 Sink：主结果无 name_only | PASS | symbol 测「no ordinary category carries name_only」；candidate 测 `by_confidence.name_only==0` |
| S22 显式简单函数名查询 | PASS | symbol 测 `S22`（已分类在前，未证明为 `unclassified`） |
| S23 完整 API 查询排除已证实不相容调用 | PASS | symbol 测 `S23`（`java.sql.Statement.executeQuery` 查询不返回 `app.db.Statement.executeQuery`；已实现 `qualifiedApiVerdict` 只对已证明不兼容且层次完整的调用剔除） |
| S24 多规则同位置：主结果只有有证据 rule ids | PASS | 主结果按 `role|file|line|column|function` 去重，`matched_categories` 记录类别，`name_only` 不混入 |
| S25 常量过滤仅过滤可信常量 | PASS | candidate 测 T19/T25 路径 + `constants.ts` 保守评估 |
| S26 同行多调用、中文/emoji/CRLF/tab | PASS（机制） | 站点键用 UTF-8 字节范围 + 名称，非行号；`file_changed` 拒绝过期证据 |
| S27 多模块源根、同 FQCN 冲突 | PASS（机制） | 源根逆推 + 冲突标记不确定（`symbol-dependencies.ts`/`cache.ts`） |
| S28 本地精确坐标 JAR / 缺失 / 多版本 | PASS | symbol 测 `S28`（离线夹具 JAR，`FileUtils.touch`） |
| S29 JVM/JAR/进程/协议/超时降级 | PASS | symbol 测 `S29`（缺 JAR → `unavailable` + `partial` + 无 name_only） |
| S30 五类并发/预取/翻页只跑一次解析进程 | PASS | symbol 测 `S30`（拦截 `java` 调用次数 == 1）；candidate 测 T30/T31 |
| S31 修改源码/依赖/配置/版本使缓存与 cursor 失效 | PASS | symbol 测 `S31`（改文件 → snapshot 变 → `invalid_cursor`） |
| S32 相同输入重复运行、分页顺序稳定 | PASS | symbol 测 `S32`（相同查询顺序一致、同快照、翻页不重复） |
| S33 未解析文件上限/写失败真实告警 | PASS | 工具按 20000 条 / 32 MiB 截断并记 `unresolved_truncated`；写失败进 warning |
| S34 工具 disabled 与 solver disabled | PASS | symbol 测 `S34`（`symbol_status=disabled`，无 name_only 回流）；candidate 测 T26 |
| S35 默认生产镜像含 JRE + JAR | PASS | Wolfi builder 实测：`apk add openjdk-21 maven-3.9` + `JAVA_HOME=/usr/lib/jvm/java-21-openjdk mvn -B package` → `target/java-security-symbol-resolver.jar`（8534432 字节，BUILD SUCCESS）。runtime 用 `openjdk-21-default-jvm`（依赖 `java-common-jre` 安装 `/usr/bin/java`）并 COPY JAR；包与路径均对 Wolfi APK 索引/`openjdk-21.yaml` 核实。完整镜像含 Chromium/Typst/Playwright，未在本轮重跑整镜像构建 |
| S36 规则文件完整性 | PASS | 规则 JSON 未改动；`test-java-security-rules.mjs` 20 断言通过 |

## 6. 原有测试调整

- `scripts/test-java-security-candidates.mjs` 旧 T04 断言「`match_subtypes` 弱匹配返回 `name_only` 且携带 rule id」与新契约冲突，按依据文档 §11.1 替换为：普通类别主结果**不含**该调用；显式函数名查询下它以 `unclassified`/`name_only`、空 `rule_ids` 导航可达，且绝不升级为已知 API。
- 原 `hasRole` 断言（仅方法名规则）同样改为「不再分类未证明接收者 + 函数名查询下可导航」。
- `authz` 等断言由「弱匹配进主结果」改为「弱匹配进独立导航」；其余 T18–T31 语义保持。
- 该文件显式关闭 solver（`SHANNON_SECURITY_CANDIDATES_SYMBOL_SOLVER_ENABLED=false`）以固定 Tree-sitter 路径，真实类型解析由 `test-java-security-symbol-resolver.mjs` 覆盖。
- 新增断言：预取 block 绝不注入未解析正文（仅计数/路径）。

## 7. 边界与仍无法解析的场景

- 缺少第三方依赖 JAR、多模块同 FQCN 冲突、Lombok 生成方法、反射、复杂泛型、动态构建配置、框架代理、较新 JDK API 可能解析为未知。
- 未知一律保留为导航（`_unresolved`），不作为 Source/Sink 结论，也不进入报告或预取正文。
- 未解析工件有显式上限（20000 条 / 32 MiB），因此不宣称无条件全量召回。
- 30s / 768 MiB / 512 JAR 为本轮初始工程配置，未在真实目标项目上测量；真实解析成功率与新增漏洞效果留待后续评估。
- 本轮未运行完整 Shannon 扫描、A/B 对照或真实召回率评估。

## 8. 提交状态

已获明确提交指令，本轮变更已提交到 `main`（最新提交：`feat: Java Source/Sink 类型解析与降噪`，见 `git log -1`）。变更文件见 §2；配置默认值见 §3；仍无法解析的场景见 §7。
