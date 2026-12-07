# Java Source/Sink 候选噪声诊断报告（交付修复用）

| 项目 | 值 |
|---|---|
| 报告日期 | 2026-12-07 |
| 代码位置 | `apps/worker/src/services/java-security/` |
| 规则数据 | `apps/worker/src/services/java-security/data/java-security-rules.json`（2146 条，ruleVersion `jsec-5b46b3a7b0465dc3`） |
| 复现靶点 | `/home/hjr/pentest20261104/模型中台/ai-media-fusion-platform-uat-volc` |
| 运行现场 | `/home/hjr/shannon/workspaces/ai-media-fusion-platform-uat-immotors-com_shannon-1796351502461/.shannon/scratchpad/security-candidates/` |

## 1. 结论摘要

`find_security_candidates` 在导入 CodeQL / Tai-e 外部 Source/Sink 模型后，候选列表被大量“只按方法名匹配”的误报淹没：

- 匹配器在**接收者类型无法解析**时退化为 `name_only`（只比方法名），而导入规则大量使用 `map` / `set` / `get` / `list` / `query` / `create` / `search` 这类通用方法名；
- 实测：注入类候选里 **96% 的 sink 是 name_only**；SSRF **93%**；XSS **88%**；
- 返回页硬上限 100 条，这些误报挤占了真候选（injection 页 57/100、ssrf 页 75/100、xss 页 45/100 是 name_only）。

**不是导入了错误数据**：外部模型本身是真实的，类别过滤（914 条 `unsupported_category`）与 `summaryModel`/`neutralModel` 排除都做对了。问题是这些模型依赖全程序类型解析，而本匹配器只有静态索引 + 名字回退，两者能力不匹配。修复应落在**匹配器层**，不要回退导入内容。

## 2. 根因

### 2.1 匹配器的降级逻辑

文件：`apps/worker/src/services/java-security/matcher.ts`

```ts
function matchCall(site, file, rule) {                        // matcher.ts:283
  if (rule.match.method !== site.methodName) return undefined;
  if (rule.match.arity !== undefined && rule.match.arity !== site.argCount) return undefined;
  const ruleClass = rule.match.class;
  if (ruleClass === undefined) return { confidence: 'name_only' };                 // :287
  const resolved = resolveReceiver(file, site);
  if (resolved === undefined) return { confidence: 'name_only', weak: true };      // :290  <-- 关键
  ...
  if (resolved.simple === ruleClass) {
    if (resolved.fqcn !== undefined && resolved.fqcnGuessed !== true) {
      return rule.match.match_subtypes === true
        ? { confidence: 'name_only', weak: true } : undefined;                     // :304
    }
    ...
  }
}
```

两个问题点：

1. **`:290`**：只要调用点接收者类型解析失败，**任何**带 `class` 的规则都会退化为 `name_only`，仅凭裸方法名命中。靶点里 `allErrors.stream().map(...)`、`redisTemplate.opsForValue().set(...)`、`page.getList().stream().map(...)` 这类链式调用必然解析不出接收者类型，于是命中所有同名导入规则。
2. **`:304` / `:326`**：即使解析到**另一个类型**，只要规则带 `match_subtypes`，也降级为 `name_only`。

该降级本身是设计（`docs/java-security-rule-expansion.md` §T04：weak `name_only`, never promoted），但验收只验证了「能产生且不升级」，**没约束其数量对候选页的挤占**。

### 2.2 规则库规模

`apps/worker/src/services/java-security/data/java-security-rules.json`：

- 共 2146 条，**外部来源 1968 条**（CodeQL 1543、Tai-e 425），curated 仅 178 条。
- 外部规则**全部带 `class`（fqcn）** -> 全部可能走 `:290` 降级。
- **1129 条带 `match_subtypes`** -> 额外触发 `:304` 降级。
- 外部规则里 **466 条（23%）方法名是通用词**（`search` 108、`query` 44、`create` 38、`parse` 31、`get` 28、`put` 21、`post` 20 ...），curated 只有 28 条通用名。

### 2.3 组合效应（本次实测）

| 类型 | 去重后候选总数 | name_only | 占比 | 交付页前 100 条里的 name_only |
|---|---:|---:|---:|---:|
| injection | 354 | 184 | 51% | 57 |
| xss | 331 | 160 | 48% | 45 |
| ssrf | 262 | 237 | 90% | 75 |

## 3. 具体出问题的 source/sink

### 3.1 按 类型 / role / category 的分布

| 类型 | role | category | 候选数 | 其中 name_only | 占比 |
|---|---|---:|---:|---:|---:|
| injection | source | remote_input | 144 | 135 | 93% |
| injection | sink | sql | 21 | 21 | 100% |
| injection | sink | path | 13 | 11 | 84% |
| injection | sink | expression | 10 | 10 | 100% |
| injection | sink | ldap | 4 | 4 | 100% |
| injection | source | http_request | 11 | 3 | 27% |
| injection | source | spring_binding | 146 | 0 | 0% |
| injection | transform | format | 5 | 0 | 0% |
| xss | source | remote_input | 144 | 135 | 93% |
| xss | sink | xss_output | 25 | 22 | 88% |
| xss | source | http_request | 11 | 3 | 27% |
| xss | source | spring_binding | 146 | 0 | 0% |
| xss | transform | format | 5 | 0 | 0% |
| ssrf | source | remote_input | 154 | 138 | 89% |
| ssrf | sink | url_request | 107 | 99 | 92% |
| ssrf | source | http_request | 1 | 0 | 0% |

结论：**sink 候选几乎全部是 name_only**（injection 48 个 sink 里 46 个、ssrf 107 里 99 个、xss 25 里 22 个）。注入分析真正要看的 sink 已被误报淹没。

### 3.2 会按裸方法名命中的规则清单（本次实测共 116 条）

按类别分布：{'remote_input': 40, 'url_request': 47, 'xss_output': 8, 'sql': 2, 'expression': 11, 'path': 1, 'http_request': 2, 'ldap': 5}；按来源分布：{'pascal-lab/Tai-e': 21, 'github/codeql': 86, 'shannon:curated': 9}。

| 命中次数 | 来源 | category | role | match_subtypes | 规则 API (fqcn.method) | rule_id |
|---:|---|---|---|---|---|---|
| 231 | pascal-lab/Tai-e | remote_input | source | - | `org.eclipse.jetty.http.HttpField.toString` | `upstream:a66a980a8ac6188c4564c36f` |
| 70 | github/codeql | url_request | sink | yes | `org.apache.hc.client5.http.async.methods.BasicHttpRequests.put` | `upstream:536b4cb36ed49cf23862a694` |
| 70 | github/codeql | url_request | sink | yes | `org.apache.hc.client5.http.async.methods.SimpleHttpRequests.put` | `upstream:043e563a2e8f05747890d255` |
| 70 | github/codeql | url_request | sink | - | `org.apache.http.client.methods.RequestBuilder.put` | `upstream:e01a1432b65d799936ff1c39` |
| 70 | github/codeql | url_request | sink | - | `org.springframework.http.RequestEntity.put` | `upstream:891305ce9b09aa77e420b828` |
| 70 | github/codeql | url_request | sink | - | `org.springframework.web.client.RestTemplate.put` | `upstream:fb11d66c463af02303434558` |
| 70 | shannon:curated | url_request | sink | - | `org.springframework.web.client.RestTemplate.put` | `shannon:url_request:org.springframework.web.client.RestTemplate.put` |
| 39 | github/codeql | remote_input | source | - | `org.apache.http.HttpEntity.getContent` | `upstream:9e6f440f97edff2a4adafa61` |
| 39 | pascal-lab/Tai-e | remote_input | source | - | `java.net.URL.getContent` | `upstream:5079461dcfe2644ac2dc8252` |
| 24 | github/codeql | remote_input | source | yes | `play.mvc.Http$RequestHeader.header` | `upstream:1d3b569fe8f5581a34e96725` |
| 24 | pascal-lab/Tai-e | remote_input | source | - | `org.eclipse.jetty.http.HttpFields.get` | `upstream:48153571ebe3ad9d448d5f16` |
| 24 | pascal-lab/Tai-e | remote_input | source | - | `org.eclipse.jetty.http.HttpFields.get` | `upstream:5a56c0b103d9c090271aa76f` |
| 22 | pascal-lab/Tai-e | xss_output | sink | - | `java.io.PrintWriter.append` | `upstream:740e9e5d323d7da256c53b29` |
| 22 | pascal-lab/Tai-e | xss_output | sink | - | `java.io.PrintWriter.append` | `upstream:9c22719a98aa464b080ee6ac` |
| 22 | pascal-lab/Tai-e | xss_output | sink | - | `javax.servlet.jsp.JspWriter.append` | `upstream:169e146b26416697520ed2a7` |
| 22 | pascal-lab/Tai-e | xss_output | sink | - | `javax.servlet.jsp.JspWriter.append` | `upstream:cf5a7b271fe9ef1923247598` |
| 22 | shannon:curated | xss_output | sink | - | `jakarta.servlet.jsp.JspWriter.append` | `shannon:xss_output:jakarta.servlet.jsp.JspWriter.append` |
| 22 | shannon:curated | xss_output | sink | - | `java.io.PrintWriter.append` | `shannon:xss_output:java.io.PrintWriter.append` |
| 22 | shannon:curated | xss_output | sink | - | `java.io.Writer.append` | `shannon:xss_output:java.io.Writer.append` |
| 22 | shannon:curated | xss_output | sink | - | `javax.servlet.jsp.JspWriter.append` | `shannon:xss_output:javax.servlet.jsp.JspWriter.append` |
| 21 | github/codeql | sql | sink | yes | `org.springframework.r2dbc.core.DatabaseClient$GenericExecuteSpec.map` | `upstream:0373cd78232926f27004db83` |
| 21 | github/codeql | sql | sink | yes | `org.springframework.r2dbc.core.DatabaseClient$GenericExecuteSpec.map` | `upstream:629f6bcab37853f321791422` |
| 13 | github/codeql | url_request | sink | - | `java.net.URL.getContent` | `upstream:06de137358c95b2d779bb342` |
| 12 | github/codeql | remote_input | source | yes | `jakarta.servlet.http.Part.getName` | `upstream:6f61d174fdd48e5e79e840fd` |
| 12 | github/codeql | remote_input | source | - | `javax.servlet.http.Cookie.getName` | `upstream:53ef649f14e0b90c44547799` |
| 12 | github/codeql | remote_input | source | - | `javax.servlet.http.Cookie.getValue` | `upstream:c712e51209037c5042d685aa` |
| 12 | github/codeql | remote_input | source | - | `javax.servlet.http.Part.getName` | `upstream:4f3257988cc23b6b27fc64a3` |
| 12 | github/codeql | remote_input | source | yes | `org.apache.commons.fileupload.FileItem.getName` | `upstream:fe3ec30c17d5870047ee0ace` |
| 12 | github/codeql | remote_input | source | yes | `org.apache.commons.fileupload.FileItemStream.getName` | `upstream:65feffb185d73502c4cb0e74` |
| 12 | github/codeql | remote_input | source | yes | `org.springframework.web.multipart.MultipartFile.getName` | `upstream:31ff02a0e496c4f0365c722c` |
| 12 | github/codeql | remote_input | source | - | `org.xmlpull.v1.XmlPullParser.getName` | `upstream:7408c2220c6461dcee99d256` |
| 12 | pascal-lab/Tai-e | remote_input | source | - | `java.net.HttpCookie.getName` | `upstream:375b96956389f8f895560a36` |
| 12 | pascal-lab/Tai-e | remote_input | source | - | `java.net.HttpCookie.getValue` | `upstream:e8b2ca25ff60f54a7d51c223` |
| 12 | pascal-lab/Tai-e | remote_input | source | - | `org.apache.struts2.dispatcher.Parameter.getValue` | `upstream:04a06a537fb43fad816f16b3` |
| 12 | pascal-lab/Tai-e | remote_input | source | - | `org.apache.wicket.protocol.http.servlet.ServletPartFileItem.getName` | `upstream:2b7110e085f226a12ada34d4` |
| 12 | pascal-lab/Tai-e | remote_input | source | - | `org.eclipse.jetty.http.HttpCookie.getName` | `upstream:acb1ee90b71ab68cf706c334` |
| 12 | pascal-lab/Tai-e | remote_input | source | - | `org.eclipse.jetty.http.HttpCookie.getValue` | `upstream:2f8bd480c17c08791d4a9fef` |
| 12 | pascal-lab/Tai-e | remote_input | source | - | `org.eclipse.jetty.http.HttpField.getName` | `upstream:69b917a246807d65cafcc016` |
| 12 | pascal-lab/Tai-e | remote_input | source | - | `org.eclipse.jetty.http.HttpField.getValue` | `upstream:1f8941de55c77ecdd29fe987` |
| 11 | github/codeql | expression | sink | yes | `ognl.enhance.ExpressionAccessor.get` | `upstream:7def0970a87fa1d8500992c1` |
| 11 | github/codeql | expression | sink | yes | `org.apache.commons.ognl.enhance.ExpressionAccessor.get` | `upstream:7c10eb9a797e8b66ca21a4e4` |
| 11 | github/codeql | url_request | sink | - | `org.apache.http.client.methods.RequestBuilder.get` | `upstream:66cf04d4b81de7c3c1b4bdc7` |
| 11 | github/codeql | url_request | sink | - | `org.springframework.http.RequestEntity.get` | `upstream:7da561f4937bbacf8fc1cb6a` |
| 11 | shannon:curated | path | sink | - | `java.nio.file.Paths.get` | `shannon:path:java.nio.file.Paths.get` |
| 9 | github/codeql | remote_input | source | yes | `android.webkit.WebView.getUrl` | `upstream:3cd7ac7fb5f13f10653d5219` |
| 9 | github/codeql | remote_input | source | yes | `io.micronaut.http.HttpRequest.getHeaders` | `upstream:810402ae805081cf7ba5d1f5` |
| 9 | github/codeql | remote_input | source | yes | `io.micronaut.http.multipart.CompletedFileUpload.getSize` | `upstream:38aff669491428632831d270` |
| 9 | github/codeql | remote_input | source | yes | `jakarta.ws.rs.container.ContainerRequestContext.getHeaders` | `upstream:2a8bf0d43c0ed422f992f837` |
| 9 | github/codeql | remote_input | source | yes | `javax.ws.rs.container.ContainerRequestContext.getHeaders` | `upstream:be5d163c3c2cb58d85501235` |
| 9 | github/codeql | remote_input | source | yes | `org.apache.commons.fileupload.FileItem.get` | `upstream:70dd35fb12a0e9f429d37c6f` |
| 9 | github/codeql | remote_input | source | - | `org.springframework.web.context.request.WebRequest.getDescription` | `upstream:0e07da7ebb51b235d7c744a8` |
| 9 | github/codeql | remote_input | source | yes | `play.mvc.Http$RequestHeader.getHeaders` | `upstream:54dd45a3e2f82c0e2695a036` |
| 9 | github/codeql | remote_input | source | yes | `ratpack.core.http.Request.getHeaders` | `upstream:f05b2728f7582bd68c4a8df4` |
| 9 | github/codeql | remote_input | source | yes | `ratpack.http.Request.getHeaders` | `upstream:ec4637abaef90c6d2f7be335` |
| 9 | pascal-lab/Tai-e | remote_input | source | - | `org.apache.wicket.protocol.http.servlet.ServletPartFileItem.get` | `upstream:d80b8f7d59c5db5e491950ad` |
| 8 | github/codeql | url_request | sink | yes | `org.apache.hc.client5.http.async.methods.BasicHttpRequests.get` | `upstream:126ec5a9e52ebcf92f0d0c5f` |
| 8 | github/codeql | url_request | sink | yes | `org.apache.hc.client5.http.async.methods.BasicHttpRequests.get` | `upstream:4da0cae467cbd9d736b8a547` |
| 8 | github/codeql | url_request | sink | yes | `org.apache.hc.client5.http.async.methods.SimpleHttpRequests.get` | `upstream:61b8d6482488c0c0b51a7fb2` |
| 8 | github/codeql | url_request | sink | yes | `org.apache.hc.client5.http.async.methods.SimpleHttpRequests.get` | `upstream:e32557214333aec3b1e4993b` |
| 8 | github/codeql | url_request | sink | yes | `org.apache.hc.client5.http.async.methods.SimpleRequestBuilder.get` | `upstream:38e378cf6f729b1bfd823bd0` |
| 8 | github/codeql | url_request | sink | yes | `org.apache.hc.client5.http.async.methods.SimpleRequestBuilder.get` | `upstream:b772dfeca05537e931eca682` |
| 8 | github/codeql | url_request | sink | yes | `org.apache.hc.client5.http.classic.methods.ClassicHttpRequests.get` | `upstream:004c8a27541a892da52ca343` |
| 8 | github/codeql | url_request | sink | yes | `org.apache.hc.client5.http.classic.methods.ClassicHttpRequests.get` | `upstream:a2a44f01e7325e766e376433` |
| 8 | github/codeql | url_request | sink | yes | `org.apache.hc.client5.http.fluent.Request.get` | `upstream:4322c536ef0e512640a728ad` |
| 8 | github/codeql | url_request | sink | yes | `org.apache.hc.client5.http.fluent.Request.get` | `upstream:57695b3c7c8d6d3fefe3f595` |
| 8 | github/codeql | url_request | sink | yes | `org.apache.hc.core5.http.io.support.ClassicRequestBuilder.get` | `upstream:1b95fe50bf5479d6f66bfb2f` |
| 8 | github/codeql | url_request | sink | yes | `org.apache.hc.core5.http.io.support.ClassicRequestBuilder.get` | `upstream:d9cfa44021c706900f067e25` |
| 8 | github/codeql | url_request | sink | yes | `org.apache.hc.core5.http.nio.support.AsyncRequestBuilder.get` | `upstream:23dfe8be437258d4772be6c6` |
| 8 | github/codeql | url_request | sink | yes | `org.apache.hc.core5.http.nio.support.AsyncRequestBuilder.get` | `upstream:ce0090cb4f2f0aeb35a6de63` |
| 8 | github/codeql | url_request | sink | yes | `org.apache.hc.core5.http.support.BasicRequestBuilder.get` | `upstream:0a437780ceed96ca59827b4d` |
| 8 | github/codeql | url_request | sink | yes | `org.apache.hc.core5.http.support.BasicRequestBuilder.get` | `upstream:83a176ad8f127fac2c900865` |
| 6 | github/codeql | remote_input | source | yes | `io.micronaut.http.multipart.CompletedFileUpload.getBytes` | `upstream:f8e5dfd3a2c032c417dc42b4` |
| 6 | github/codeql | expression | sink | yes | `ognl.enhance.ExpressionAccessor.set` | `upstream:115b582e5e62be0376650465` |
| 6 | github/codeql | expression | sink | yes | `org.apache.commons.ognl.enhance.ExpressionAccessor.set` | `upstream:6eeff38c9500c7313cd17798` |
| 6 | github/codeql | remote_input | source | yes | `org.springframework.web.multipart.MultipartFile.getOriginalFilename` | `upstream:59b126312f08b34aa2170426` |
| 6 | github/codeql | remote_input | source | yes | `play.mvc.Http$RequestHeader.headers` | `upstream:6b5cbf165f6f8743e7097f93` |
| 6 | shannon:curated | http_request | source | - | `jakarta.servlet.http.HttpServletRequest.getHeaders` | `shannon:http_request:jakarta.servlet.http.HttpServletRequest.getHeaders` |
| 6 | shannon:curated | http_request | source | - | `javax.servlet.http.HttpServletRequest.getHeaders` | `shannon:http_request:javax.servlet.http.HttpServletRequest.getHeaders` |
| 4 | github/codeql | expression | sink | - | `com.opensymphony.xwork2.ognl.OgnlReflectionProvider.getValue` | `upstream:cde9ae4c049bd8c2c1226d6d` |
| 4 | github/codeql | expression | sink | - | `com.opensymphony.xwork2.ognl.OgnlUtil.getValue` | `upstream:5d43767cd6485e492a455629` |
| 4 | github/codeql | expression | sink | - | `com.opensymphony.xwork2.ognl.OgnlValueStack.getValue` | `upstream:a63be8b87b677559e2d08092` |
| 4 | github/codeql | ldap | sink | yes | `javax.naming.Context.list` | `upstream:afe8e5b6d7e044828fad5b1f` |
| 4 | github/codeql | expression | sink | - | `ognl.Node.getValue` | `upstream:907e25a7830abbed8caf2c81` |
| 4 | github/codeql | expression | sink | - | `ognl.Ognl.getValue` | `upstream:9f72c614faec5d260ea9e70f` |
| 4 | github/codeql | expression | sink | yes | `org.apache.commons.ognl.Node.getValue` | `upstream:a53d64462f1a87a56d0f3792` |
| 4 | github/codeql | expression | sink | - | `org.apache.commons.ognl.Ognl.getValue` | `upstream:673d8c02b52545c1bcc0f4dd` |
| 4 | github/codeql | url_request | sink | yes | `org.apache.hc.client5.http.async.methods.BasicHttpRequests.post` | `upstream:0de39fe843bc5091fdf14bda` |
| 4 | github/codeql | url_request | sink | yes | `org.apache.hc.client5.http.async.methods.BasicHttpRequests.post` | `upstream:fa05de0e7288e67762d85cfc` |
| 4 | github/codeql | url_request | sink | yes | `org.apache.hc.client5.http.async.methods.SimpleHttpRequests.post` | `upstream:68279a36c089de3f9b247065` |
| 4 | github/codeql | url_request | sink | yes | `org.apache.hc.client5.http.async.methods.SimpleHttpRequests.post` | `upstream:abbb74da4cc216a98944c179` |
| 4 | github/codeql | url_request | sink | yes | `org.apache.hc.client5.http.async.methods.SimpleRequestBuilder.post` | `upstream:375872f38df9a15d7f50ce01` |
| 4 | github/codeql | url_request | sink | yes | `org.apache.hc.client5.http.async.methods.SimpleRequestBuilder.post` | `upstream:b0ed07a99df0a3808ce759cf` |
| 4 | github/codeql | url_request | sink | yes | `org.apache.hc.client5.http.classic.methods.ClassicHttpRequests.post` | `upstream:101832f5e5a482350f16113f` |
| 4 | github/codeql | url_request | sink | yes | `org.apache.hc.client5.http.classic.methods.ClassicHttpRequests.post` | `upstream:ee189378b0833aefc9a71014` |
| 4 | github/codeql | url_request | sink | yes | `org.apache.hc.client5.http.fluent.Request.post` | `upstream:2c42cd9563e637b4987557b2` |
| 4 | github/codeql | url_request | sink | yes | `org.apache.hc.client5.http.fluent.Request.post` | `upstream:82332b3fd7ed56c4f84e7ad1` |
| 4 | github/codeql | url_request | sink | yes | `org.apache.hc.core5.http.io.support.ClassicRequestBuilder.post` | `upstream:9292c3ea66eb56a4a990ae0d` |
| 4 | github/codeql | url_request | sink | yes | `org.apache.hc.core5.http.io.support.ClassicRequestBuilder.post` | `upstream:c1c6d3608768b67db1fef035` |
| 4 | github/codeql | url_request | sink | yes | `org.apache.hc.core5.http.nio.support.AsyncRequestBuilder.post` | `upstream:5b938d82d38049ccdb111066` |
| 4 | github/codeql | url_request | sink | yes | `org.apache.hc.core5.http.nio.support.AsyncRequestBuilder.post` | `upstream:840322e3edbdf4cc0b16b14a` |
| 4 | github/codeql | url_request | sink | yes | `org.apache.hc.core5.http.support.BasicRequestBuilder.post` | `upstream:7322a68ad0e09001c5f0b1c8` |
| 4 | github/codeql | url_request | sink | yes | `org.apache.hc.core5.http.support.BasicRequestBuilder.post` | `upstream:da7a8493f8ac004b282d8473` |
| 4 | github/codeql | url_request | sink | - | `org.apache.http.client.methods.RequestBuilder.post` | `upstream:dd79c9414369842e64da9a66` |
| 4 | github/codeql | url_request | sink | - | `org.springframework.http.RequestEntity.post` | `upstream:0555faaa7e8a742f0fe75dd9` |
| 4 | github/codeql | ldap | sink | yes | `org.springframework.ldap.LdapOperations.list` | `upstream:b94e51d5e048e04a66ce5a7c` |
| 4 | github/codeql | ldap | sink | yes | `org.springframework.ldap.core.LdapOperations.list` | `upstream:74faec38c91df7324b19c280` |
| 4 | pascal-lab/Tai-e | ldap | sink | - | `org.springframework.ldap.core.LdapOperations.list` | `upstream:a07edf8361f5073d5cacd66f` |
| 4 | pascal-lab/Tai-e | ldap | sink | - | `org.springframework.ldap.core.LdapTemplate.list` | `upstream:a09678c9559b58c43e57220d` |
| 3 | github/codeql | remote_input | source | yes | `org.springframework.web.multipart.MultipartFile.getBytes` | `upstream:1eddd525925b7eb530f086ad` |
| 3 | github/codeql | remote_input | source | yes | `play.mvc.Http$Request.body` | `upstream:32c8c3eaeb810106f274836b` |
| 3 | pascal-lab/Tai-e | remote_input | source | - | `java.net.DatagramPacket.getData` | `upstream:ccdcfd8cb186f5f429f39e80` |
| 3 | pascal-lab/Tai-e | remote_input | source | - | `java.net.HttpCookie.getVersion` | `upstream:b3df1546b5a53eca8835a6cc` |
| 1 | github/codeql | url_request | sink | yes | `okhttp3.Request$Builder.url` | `upstream:a2db21a3e127e8e00d264a07` |
| 1 | github/codeql | url_request | sink | yes | `play.libs.ws.StandaloneWSClient.url` | `upstream:9dc4a5ef5804730e2e323694` |
| 1 | github/codeql | url_request | sink | yes | `play.libs.ws.WSClient.url` | `upstream:1b0a373ede7493ef4544eb62` |
| 1 | shannon:curated | url_request | sink | - | `okhttp3.Request.Builder.url` | `shannon:url_request:okhttp3.Request.Builder.url` |

> `命中次数` 是该规则在本次靶点扫描中产生的 name_only 候选数；同一 API 可能被 curated 与 CodeQL 各声明一次，故出现同 API 两行。

### 3.3 典型误报样例（候选点 -> 命中规则）

- `src/main/java/com/immotors/ai/media/fusion/platform/base/exception/DvpGlobalExceptionHandler.java:103` — `allErrors.stream().map(err -> "[" + ((FieldError) err).getField() + " " + err.getDefault`
  - 判定: `[sink/sql]`, confidence=`name_only`
  - 命中规则: `org.springframework.r2dbc.core.DatabaseClient$GenericExecuteSpec.map`（来源 github/codeql, rule_id `upstream:0373cd78232926f27004db83`）
- `src/main/java/com/immotors/ai/media/fusion/platform/convertor/MaterialConvert.java:70` — `page.getList().stream().map(tmp -> { PageMaterialResDTO template = new PageMaterialResDT`
  - 判定: `[sink/sql]`, confidence=`name_only`
  - 命中规则: `org.springframework.r2dbc.core.DatabaseClient$GenericExecuteSpec.map`（来源 github/codeql, rule_id `upstream:0373cd78232926f27004db83`）
- `src/main/java/com/immotors/ai/media/fusion/platform/repository/CopyWritingServiceImpl.java:427` — `redisTemplate.opsForValue() .set(RedisEnum.COPY_WRITER_MATERIAL_LIST.getName().concat(ai`
  - 判定: `[sink/expression]`, confidence=`name_only`
  - 命中规则: `ognl.enhance.ExpressionAccessor.set`（来源 github/codeql, rule_id `upstream:115b582e5e62be0376650465`）
- `src/main/java/com/immotors/ai/media/fusion/platform/repository/CopyWritingServiceImpl.java:669` — `redisTemplate.opsForValue() .set(RedisEnum.COPY_WRITER_MATERIAL_LIST.getName().concat(ai`
  - 判定: `[sink/expression]`, confidence=`name_only`
  - 命中规则: `ognl.enhance.ExpressionAccessor.set`（来源 github/codeql, rule_id `upstream:115b582e5e62be0376650465`）
- `src/main/java/com/immotors/ai/media/fusion/platform/repository/impl/AigcCopyWritingArticleRepositoryImpl.java:38` — `super.list(query)`
  - 判定: `[sink/ldap]`, confidence=`name_only`
  - 命中规则: `org.springframework.ldap.core.LdapOperations.list`（来源 github/codeql, rule_id `upstream:74faec38c91df7324b19c280`）
- `src/main/java/com/immotors/ai/media/fusion/platform/repository/impl/AigcCopyWritingArticleRepositoryImpl.java:63` — `super.list(query)`
  - 判定: `[sink/ldap]`, confidence=`name_only`
  - 命中规则: `org.springframework.ldap.core.LdapOperations.list`（来源 github/codeql, rule_id `upstream:74faec38c91df7324b19c280`）
- `src/main/java/com/immotors/ai/media/fusion/platform/client/callback/StreamListener.java:51` — `this.aigcModelStreamStrategy.get(newType)`
  - 判定: `[sink/url_request]`, confidence=`name_only`
  - 命中规则: `org.apache.hc.client5.http.classic.methods.ClassicHttpRequests.get`（来源 github/codeql, rule_id `upstream:004c8a27541a892da52ca343`）
- `src/main/java/com/immotors/ai/media/fusion/platform/client/feignlog/FeignLogger.java:47` — `response.request().url()`
  - 判定: `[sink/url_request]`, confidence=`name_only`
  - 命中规则: `okhttp3.Request.Builder.url`（来源 shannon:curated, rule_id `shannon:url_request:okhttp3.Request.Builder.url`）
- `src/main/java/com/immotors/ai/media/fusion/platform/base/exception/DvpGlobalExceptionHandler.java:118` — `stringBuilder.append("[").append(paramName)`
  - 判定: `[sink/xss_output]`, confidence=`name_only`
  - 命中规则: `jakarta.servlet.jsp.JspWriter.append`（来源 shannon:curated, rule_id `shannon:xss_output:jakarta.servlet.jsp.JspWriter.append`）
- `src/main/java/com/immotors/ai/media/fusion/platform/base/exception/DvpGlobalExceptionHandler.java:194` — `sb.append(url, 0, index).append(name)`
  - 判定: `[sink/xss_output]`, confidence=`name_only`
  - 命中规则: `jakarta.servlet.jsp.JspWriter.append`（来源 shannon:curated, rule_id `shannon:xss_output:jakarta.servlet.jsp.JspWriter.append`）

这些匹配语义上都是错的：例如 `java.util.stream.Stream.map` 被当成 `DatabaseClient$GenericExecuteSpec.map`（SQL sink），`Map.put` 被当成 `RestTemplate.put`，`StringBuilder.append` 被当成 `JspWriter.append`。注意 **`shannon:curated` 规则同样会命中**，导入只是放大了问题。

## 4. 影响

1. **真候选被挤掉**：返回页硬上限 100 条（`service.ts` `clampLimit` 的 `Math.min(100, maxResults)`；`SHANNON_SECURITY_CANDIDATES_MAX_RESULTS` 默认 100）。name_only 占满前 100 条后，`exact_signature` / `type_inferred` 候选被截断在页外，agent 看不到。
2. **注入分析被带偏**：下游 agent 逐条核实这些 sink，浪费 token / 轮次，抬高误报率。
3. **预取块被压缩**：`security-candidates-tool.ts` 的 `MAX_SECURITY_CANDIDATES_PREFETCH_CHARS = 12000` 在有噪声时更易超限，超限后只给孩子 agent 一个文件路径而非内容。

## 5. 修复建议

### A. 匹配器层：限制 `name_only` 准入（推荐，改动最小）

给规则增加显式标志（如 `allow_name_only` / `name_only_safe`），在 `matcher.ts` 的 `:290`、`:304`、`:326` 三个降级分支加判断：**只有显式允许的规则才能在接收者类型解析不出时按名字命中**。导入规则默认不允许，curated 规则按需标注。

- 新增计数（如 `filtered_low_confidence`）写入 `stats`，便于观测与验收。
- 取舍：会丢掉一部分「类型没解析出来但其实是真 sink」的候选；建议加开关（如 `SHANNON_SECURITY_CANDIDATES_MIN_CONFIDENCE`）默认开启过滤、可回退。

### B. 导入层：收紧 `match_subtypes` 与通用方法名

在 `apps/worker/src/services/java-security/import/rules-importer.ts`（`draftForCodeqlRow` 中 `...subtypesRaw === true && { matchSubtypes: true }`）：

- 对通用方法名（`map/set/get/list/add/put/apply/run/call/read/write/query/append/parse/search/lookup/create/post/getText/...`）的导入规则不设 `matchSubtypes` 或直接拒收；
- 或仅对人工确认的容器类保留 `matchSubtypes`。

取舍：需重新生成 `java-security-rules.json`（走同一条 import pipeline 与 `upstream-rules.lock.json`），改动面比 A 大。

### C. 排序 / 分页层：误报不再抢占页位

- 在 `matcher.ts` 的 `orderGroup` 中把 `name_only` 统一排到所有类别之后，并对不在 `CATEGORY_PREFERENCES` 里的类别（`ldap` / `xpath` / `remote_input`）设总量上限；
- 或对每页限制 name_only 占比（例如 <= 10%）。

取舍：缓解而非根治；A 完成后可作为额外保险。

## 6. 验收标准

修复后用同靶点同命令复现（附录 A），应满足：

1. `injection` / `xss` / `ssrf` 的 name_only 占比显著下降（建议：sink 类 name_only <= 5%，或每页 name_only <= 10 条）。
2. 交付页前 100 条中 `exact_signature` + `type_inferred` 的 sink 比例上升。
3. 不破坏 `docs/java-security-rule-expansion.md` 的 T01-T28 既有验收用例（需回归该测试）。
4. 新增过滤计数在 `stats` 中可见。

## 附录 A：复现命令

```bash
cd /home/hjr/shannon
# 使用已构建的 dist 直接调用候选检索服务（无需启动整个流水线）
cat > /tmp/dump-cands.mjs <<'EOF'
import { findSecurityCandidates } from '/home/hjr/shannon/apps/worker/dist/services/java-security/index.js';
const srcDir = '/home/hjr/pentest20261104/模型中台/ai-media-fusion-platform-uat-volc';
for (const type of ['injection','xss','ssrf','auth','authz']) {
  const r = await findSecurityCandidates({ vulnerability_type: type, limit: 100 }, { sourceDir: srcDir });
  console.log(type, 'returned', r.returned, 'matched', r.stats.matched_before_filter, 'rule_version', r.rule_version);
  for (const c of r.candidates) console.log(' ', c.confidence, c.role + '/' + c.category, c.file + ':' + c.line, c.function);
}
EOF
node /tmp/dump-cands.mjs
```

参考基线（ruleVersion `jsec-5b46b3a7b0465dc3`）：`injection matched=553 returned=100`、`xss matched=595`、`ssrf matched=920`。

## 附录 B：规则计数（交叉核对）

| 指标 | 值 |
|---|---:|
| 规则总数 | 2146 |
| 外部来源规则 | 1968（CodeQL 1543 / Tai-e 425） |
| curated 规则 | 178 |
| 带 `match_subtypes` 的导入规则 | 1129 |
| 通用方法名的导入规则 | 466 |
| 本次实测产生 name_only 的规则 | 116 |
