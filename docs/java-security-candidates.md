# Java source/sink candidate retriever (`find_security_candidates`)

`find_security_candidates` is a **read-only navigation aid** for the Pre-Recon and Recon agents. It
uses a curated Java source/sink rule set plus a lightweight Tree-sitter AST scan, and a MyBatis
Mapper XML scanner, to return *possible* source, sink, transform, and security-boundary locations as
`file:line`. The agent still performs
the source reading, path tracing, and vulnerability judgement itself.

The complete candidate list for the requested page is written to a scratchpad file
(`<target>/.shannon/scratchpad/security-candidates/<vulnerability_type>[_<function>][_page-<hash>].txt`)
and the tool result reports its path plus a short preview. The agent reads or greps that file, so a
large page is never lost to the inline size cap.

The tool returns locations and evidence only. It never claims a confirmed vulnerability, never runs a
full data-flow/taint analysis, never compiles or runs the target, and never downloads rules at scan
time. It is registered only for the `pre-recon` and `recon` stages — no workflow phase, deliverable,
or Explore AST v3 code is changed.

## Contract

Input:

```ts
{
  vulnerability_type: 'injection' | 'xss' | 'ssrf' | 'auth' | 'authz'; // required
  limit: number;                          // required, 1..100
  function_name?: string;                 // optional, <= 256 chars; literal only, no regex
  cursor?: string;                        // optional, opaque next-page cursor
}
```

Output (inline to the agent): `status` (`complete | partial | unavailable | invalid_cursor`), a
`symbol_status` line, the `results_file` path, a `results_count` line, a short preview, `next_cursor`,
and `warnings`. The full result is the file at `results_file` (target-relative POSIX path), which
contains the header line plus every candidate on the page. Each candidate carries `role`,
`vulnerability_types`, `category`, `file` (source-root-relative POSIX path), `line`, `column`,
`containing_symbol`, `function`, `resolved_api`, `confidence`, `code`, `constant_state`, `reason`,
`rule_ids`, and the optional `matched_categories`. MyBatis XML candidates additionally carry
`candidate_source` (`mybatis_xml`), `mapper_namespace`, `statement_id`, `statement_type` and
`placeholder_expression`. If the artifact cannot be written, the tool falls
back to a capped inline list with a warning.

For an ordinary category query (`function_name` omitted) the page holds **only** candidates with type
or structural evidence (`exact_signature`, `type_inferred`, `context_supported`, `structural`); a
name-only call is never on a page. It is instead written to a second, independent navigation artifact
at `unresolved_results_file` (`<vulnerability_type>-<hash>_unresolved.txt`), together with
`unresolved_total`, `unresolved_written` and `unresolved_truncated` in the summary. That file is
**navigation only** — it is not a Source/Sink verdict, is never injected into a sub-agent prompt, and
never enters the report. See *Type resolution and result split* below.

### Function-name search

- No `function_name`: recall by vulnerability type from the rule set.
- Full API (`java.sql.Statement.executeQuery`): the receiver type is resolved when possible.
- Simple name (`executeQuery`): enumerates same-named calls. A call whose receiver type is resolved to
  the rule class is a classified match; a call whose receiver type is unproven is returned as
  `role: "unclassified"`, `confidence: "name_only"`.
- A project method absent from the dictionary (e.g. `executeSql`) is returned as `unclassified`.
- Language-specific API names are never auto-aliased (there is no `sprintf` → `String.format` bridge).
- A MyBatis XML candidate matches a simple `function_name` against its `statement_id` (or `<sql>`
  fragment id); a qualified name additionally requires the `mapper_namespace` to match exactly, so two
  Mappers that share a statement id are never conflated.

A function-name query may put its `unclassified` leads on its own page (that is its purpose: the agent
named the API). Those leads never appear in an ordinary category page and never reach the automatic
prefetch body. If a call was proven to be a *different* type, it is dropped from a fully-qualified API
query rather than shown as a possible match.

### Confidence tiers

Admission is decided by *evidence strength*, not by method name:

`exact_signature` (resolved declaring type + complete compatible signature) > `type_inferred`
(resolved receiver/declaring/ancestor type, method name matches, no contradiction) > `structural`
(existing framework annotation structure) > `context_supported` (not fully solved, but the
Tree-sitter index gives a direct, unambiguous receiver type from a declaration/import/FQCN) >
`name_only` (name alone — navigation, never classified).

A same-named call is never promoted to a well-known API. `name_only` never enters an ordinary
category page; it stays reachable as `unclassified` navigation (its own page for a function-name
query, the `_unresolved` artifact for a category query). Conversely a call proven *incompatible* with a
rule (`mismatch`) is dropped for that rule and is not written as its unresolved lead.

### Type resolution and result split

An optional, offline **JavaParser + Symbol Solver** pass (module
`tools/java-security-symbol-resolver`, pinned `javaparser-symbol-solver-core 3.28.2`) resolves the
declaring type, receiver type, parameter signature, varargs flag and (bounded) ancestor hierarchy for
each call site Tree-sitter already located and the rule set names. It runs **once per snapshot** as a
single trusted subprocess (`spawn`, `shell:false`, scrubbed environment, `-Xmx` heap cap, wall-clock
timeout); it never compiles or runs the target, never downloads target dependencies, never uses the
network, and never loads target classes — third-party JARs are read through `JarTypeSolver`, and
`~/.m2` / `~/.gradle` are consulted read-only for already-present dependency jars.

Evidence feeds the matcher's three-state decision: a resolved/compatible rule is classified, a
resolved-incompatible rule is dropped, and an unknown stays navigation. If the JVM, the JAR, the
process or the protocol is unavailable, the pass degrades to `symbol_status=partial|unavailable` with
a real warning and the Tree-sitter path keeps producing `context_supported`/navigation results — it
does not fall back to the old name-only classification.

## Automatic sub-agent prefetch (mandatory)

The tool is **mandatory, not optional**. For the Pre-Recon and Recon stages the host builds a
prefetch function alongside the tool (`createSecurityCandidatesPrefetch`) and hands it to the `task`
tool. Before a sub-agent's first turn, the host resolves the vulnerability classes relevant to that
sub-agent, runs one candidate page per class with the same code path the tool uses, and **prepends**
the result to the sub-agent's prompt as a `<security_candidates>` block. The block lists each
`results_file` path (plus a short preview, or only the paths when the block would exceed
`MAX_SECURITY_CANDIDATES_PREFETCH_CHARS`), so every sub-agent starts with the source/sink leads
instead of spending a turn discovering them. The tool stays registered for the sub-agent so it can
refine or paginate. The prefetch is best-effort: an infrastructure fault never throws and never
blocks the sub-agent.

The class set is resolved from the sub-agent's description + task prompt by role keywords, anchored so
`auth` never matches `authorization`/`authz`:

| Class | Example role keywords |
|---|---|
| `injection` | injection, inject, sql/sqli, command injection, rce, deserializ*, ssti, template injection, path traversal, lfi/rfi, xxe |
| `xss` | xss, cross-site scripting, dom, innerhtml, render context |
| `ssrf` | ssrf, server-side request, outbound/external/network request, http client |
| `auth` | authentication, auth, login, session, jwt, oauth, password, credential, token |
| `authz` | authoriz*, authz, access control, rbac, privilege, permission, idor, role |

A role with no matching keyword (for example "architecture scanner") prefetches **all five** classes,
so the mandatory step is never silently skipped. When `SHANNON_SECURITY_CANDIDATES_ENABLED=false` the
prefetch is a no-op, exactly like the tool. Each prefetched page emits the same §9
`security_candidates_call` record as a tool call; rule identity, snapshot id, and timings go only to
that record and are never injected into the model context.

## Conservative constant filtering

Filtering only ever *removes* a candidate that the rule itself permits removing, and only when the
sensitive input is provably constant. Evaluation folds literals, simple single-assignment locals, local
string concatenation, and constant `String.format`/`Formatter.format` results. Parameters, fields,
calls, branches, aliases, reflection, and cross-procedural values are `dynamic`/`unknown` and the
candidate is retained. Rules use `never`, `proven_constant_only`, or `format_aware` (`String.format`
with a constant format string that references no dynamic argument). `name_only` candidates are never
constant-filtered.

Examples that are retained: `stmt.executeQuery("..." + id)`, `request.getParameter("id")`,
`new ProcessBuilder("ping", host).start()`, `Runtime.getRuntime().exec(new String[]{"ping", host})`,
`out.write(userInput)`, `hasRole("ADMIN")`, `String.format("%s", userInput)`. Examples that are
filtered: `stmt.executeQuery("SELECT * FROM users")`, `out.write("<h1>Hello</h1>")`,
`String.format("123", userInput)`.

## Configuration

| Env var | Default | Meaning |
|---|---|---|
| `SHANNON_SECURITY_CANDIDATES_ENABLED` | `true` | When `false`, the tool is not registered and no index is built. |
| `SHANNON_SECURITY_CANDIDATES_TIMEOUT_MS` | `30000` | Time budget for the file scan and for the AST index. |
| `SHANNON_SECURITY_CANDIDATES_MAX_FILE_BYTES` | `1048576` | Files larger than this are skipped and counted. |
| `SHANNON_SECURITY_CANDIDATES_MAX_FILES` | `20000` | Upper bound on scanned **Java** files. Mapper XML uses an independent budget of `min(MAX_FILES, 5000)`; neither kind can starve the other. |
| `SHANNON_SECURITY_CANDIDATES_MAX_RESULTS` | `100` | Upper bound on `limit`. |
| `SHANNON_SECURITY_CANDIDATES_SYMBOL_SOLVER_ENABLED` | `true` | When `false`, no JavaParser pass runs (`symbol_status=disabled`); the Tree-sitter path still works. |
| `SHANNON_SECURITY_CANDIDATES_SYMBOL_SOLVER_JAR` | `/app/tools/java-security-symbol-resolver/java-security-symbol-resolver.jar` | Trusted resolver JAR; the value is part of the snapshot identity. |
| `SHANNON_SECURITY_CANDIDATES_SYMBOL_JAVA` | `java` | JVM binary used to spawn the resolver. |
| `SHANNON_SECURITY_CANDIDATES_SYMBOL_TIMEOUT_MS` | `30000` | Wall-clock budget for the single resolver pass (1s–120s). |
| `SHANNON_SECURITY_CANDIDATES_SYMBOL_HEAP_MB` | `768` | `-Xmx` heap for the resolver (256–2048). |
| `SHANNON_SECURITY_CANDIDATES_SYMBOL_MAX_JARS` | `512` | Upper bound on accepted dependency jars; the excess is truncated and warned. |

With the whole feature disabled, behavior is identical to before the change: no tool, no index, no
cache. With only the solver disabled, the Tree-sitter index still runs and `symbol_status=disabled`
is reported.

## Caching

The enhanced index is written under `<target>/.shannon/cache/security-candidates/v3/` (`index.json` +
`manifest.json`; index schema version 3). The `snapshotId` binds the per-file content SHA-256
manifest, the rule version hash, the scan parameters, the index schema version, and the symbol
identity (protocol version, resolver JAR SHA-256, JDK version/vendor, solver enabled, heap/timeout/
dependency budgets, the source-root list, and the accepted dependency JAR contents) — not Git HEAD
alone, so uncommitted edits, a dependency swap, a JAR/JDK change, a config change and a rule upgrade
all invalidate it. A `partial`/timed-out symbol pass is shared only within the current process and is
not persisted as a permanent complete enhancement. Within one process, concurrent Pre-Recon/Recon
calls (all five classes, prefetch and paging) share a single build **and a single resolver run**
(single-flight). Across processes, a fresh process re-hashes files and reuses the parsed index from
disk. Builds are idempotent, so the best-effort cross-process lock is only an optimization.

Cursors are opaque and bound to `snapshot_id + rule_version + query + sort_version` (sort version 3);
a cursor from a different snapshot or query returns `invalid_cursor` rather than silently restarting
at page one.

## Failure behavior

Infrastructure faults never fail the agent: a missing parser, an unreadable rule file, or a timeout
becomes `partial`/`unavailable` with a structured warning. A malformed rule file is reported, never
treated as an empty (clean) scan. An individual Java file that Tree-sitter cannot parse increments
`stats.parse_errors`, is named in `warnings`, and makes the result `partial` so partial coverage is never
reported as a clean `complete` scan. A Mapper XML file that is not well-formed — a parser `error` or
`fatalError`, even when the parser recovers a partial DOM — is never scanned: no candidate is emitted,
`mybatis_xml_parse_errors` is incremented, and the result becomes `partial`. Parser `warning`s are
retained in `warnings`. Eligible Mapper XML files the scan never read (per-file size limit, read/stat
failure, or the XML file-count budget) are counted in `mybatis_xml_files_skipped` and named with their
reason in `warnings`; any non-zero value also makes the result `partial`, so an unscanned XML file is
never silently reported as a clean scan and is never conflated with a parse error. A file whose `${`
positions cannot be mapped back to the raw XML source is counted in `mybatis_xml_position_failures`,
contributes no candidates, and likewise degrades the result to `partial`. A missing JVM, a missing resolver JAR, a crashed/over-budget
process or a broken protocol line surfaces as `symbol_status=partial|unavailable` with its reason
codes; `symbol_status=complete` means only that the batch finished, not that every type resolved.

## Rule set and provenance

The runtime loads `apps/worker/src/services/java-security/data/java-security-rules.json` (schema
version 1), currently 2146 rules (`ruleVersion` `jsec-5b46b3a7b0465dc3`). Every rule carries an
`origin` (`repository`, `commit`, `file`, `original_rule`, `license`). The set combines:

- **179 curated baseline rules** authored by this project (`repository: "shannon:curated"`), kept
  byte-identical in `data/java-security-rules.curated.json`.
- **1543 CodeQL rules** normalized from the pinned `github/codeql` Java models (MIT) at
  `089a29c62d9183de8634b2c243515c63f9f7002b`.
- **425 Tai-e rules** normalized from the pinned `pascal-lab/Tai-e` taint configuration
  (LGPL-3.0-only) at `407994d1efae8d31d844791057bb071b43693438`.

1968 rules carry an upstream origin; 1810 distinct upstream APIs are new relative to the baseline.
The separately built `local-with-fsb.json` (never committed) adds 336 Find Security Bugs rules.

### Expanding the rule set (build time, offline)

`apps/worker/src/services/java-security/import/rules-importer.ts` converts upstream models into the
normalized schema; `scripts/sync-java-security-rules.mjs` fetches the pinned commits, verifies every
input digest against `data/upstream-rules.lock.json`, imports, merges with the curated baseline, and
writes atomic artifacts. `scripts/audit-java-security-rules.mjs` re-checks provenance, id
uniqueness, parameter legality, category mapping, ledger reconciliation, and that the worker loads
exactly the audited file. The category whitelist is `data/upstream-kind-map.json`.

```bash
corepack pnpm --filter @shannon/worker build
mkdir -p "$HOME/.cache/shannon-rule-upstreams"
node scripts/sync-java-security-rules.mjs --init-lock \
  --workspace "$HOME/.cache/shannon-rule-upstreams" --out-dir /tmp/shannon-rules \
  --allow-license-mismatch taie
node scripts/sync-java-security-rules.mjs \
  --workspace "$HOME/.cache/shannon-rule-upstreams" --out-dir /tmp/shannon-rules \
  --allow-license-mismatch taie
node scripts/audit-java-security-rules.mjs \
  --lock apps/worker/src/services/java-security/data/upstream-rules.lock.json \
  --rules /tmp/shannon-rules/production.json \
  --report /tmp/shannon-rules/import-report.json
```

New imported rules default to `constant_filter: never`. Only a proven
`java.sql.Statement.executeQuery/executeUpdate/execute(String)` or
`java.io.PrintWriter.write/print(String)` with sensitive index `[0]` enables
`proven_constant_only`. Unconvertible upstream input (composite access paths, unknown categories,
missing indices, `...`-style signatures without a provable arity) is recorded as `unsupported` with a
reason code, never guessed.

The pinned commits' actual licence is checked at import time; a whole-repository mismatch blocks the
default import unless acknowledged with `--allow-license-mismatch <id>`.

See `docs/java-security-rule-expansion.md` for the counts, acceptance results and licence decisions.

## Coverage and known gaps

- **Java plus MyBatis Mapper XML.** Non-Java, non-Mapper-XML files are not scanned; a project with
  neither returns an empty, `complete` result and the agent falls back to the normal analysis flow.
- **MyBatis Mapper XML `${...}` sinks are covered (injection only).** The scanner recognizes a
  `<mapper>` root (by a non-empty `namespace` or a MyBatis mapper DOCTYPE), walks `<select>`/`<insert>`/
  `<update>`/`<delete>`/`<sql>` and their nested dynamic tags plus CDATA and `<selectKey>`, and reports
  every `${...}` string substitution as a structural SQL Sink. `#{...}` (PreparedStatement binding) is
  **not** a sink, and neither are XML comments, attributes, `<resultMap>` text or non-Mapper XML. `<include>`
  expansion, parameter Java types and data-flow are deliberately not analyzed — the agent does that by hand.
  Positions are mapped back from the DOM's decoded text to the raw source, so an entity (`&lt;`, `&amp;`,
  `&#60;`, `&#x3C;`, …) before `${` never shifts the reported line/column; LF, CRLF, Chinese text and
  CDATA are all handled, and a node that cannot be mapped exactly makes the file incomplete instead of
  mis-positioned.
- **MyBatis XML candidates never claim a vulnerability.** They are structural leads only; runtime
  controllability and whitelist validation are not analyzed.
- **No cross-procedure/trace analysis.** Only per-call positions are reported.
- **Bounded type resolution.** Type evidence comes first from the JavaParser/Symbol-Solver pass, then
  (when that is disabled or cannot resolve a site) from the Tree-sitter index: imports, explicit
  local/parameter/field declarations, constructors and unambiguous own-source types. Missing third-party
  jars, multi-module FQCN conflicts, Lombok, reflection, complex generics and framework proxies can
  leave a site unknown; unknown is kept as navigation, never guessed, and never classified as a
  Source/Sink.
- **Rule recall depends on the rule set**, not on a complete framework model. Absence of a candidate
  is not proof of absence.

## Tests

```bash
pnpm --filter @shannon/worker build
node scripts/test-java-security-candidates.mjs
node scripts/test-java-security-importer.mjs
node scripts/test-java-security-symbol-resolver.mjs   # builds the resolver first, see below
```

`test-java-security-importer.mjs` covers the T01-T17 conversion/merge acceptance cases.
`test-java-security-candidates.mjs` copies `scripts/fixtures/java-security/repo` and
`scripts/fixtures/java-security/upstream` into temporary directories and covers T04, T18-T23, T26,
T28, T29-T31 and the MyBatis XML cases (selector/statement/fragment/CDATA/`<selectKey>`
`${...}` sinks, `#{...}`/comment/attribute/`<resultMap>`/non-Mapper exclusions, exact `${` line/column
on LF/CRLF/Chinese/CDATA and before `&lt;`/`&amp;`/`&#60;`/`&#x3C;`/mixed entities, recoverable parser
`error`s and retained `warning`s, the MyBatis Public-ID-only mapper, oversized/unreadable/over-budget
XML that must not report `complete`, injection-only admission, unified `function_name` search, unified
sort/pagination and MyBatis XML cache invalidation) (SQL/command/XSS/SSRF/auth/authz retention and filtering, real upstream APIs matched
without a `function_name`, five-category pagination, cursor/rule-hash binding, concurrency, the
disable switch, sub-agent role→class resolution, and the automatic prefetch block including its
no-audit-leak guarantee). It disables the optional solver so the legacy Tree-sitter recall path stays
deterministic.

`test-java-security-symbol-resolver.mjs` exercises the real JavaParser/Symbol-Solver integration
against `scripts/fixtures/java-security-symbols/` (harmless own-source fixtures plus a small offline
fixture JAR — no target project is built, run, or downloaded). It asserts per-location role,
confidence and rule ids for the S01-S26 scenarios (JDK chain calls, imports, shadowing, same-simple-name
cross-package types, `match_subtypes`, constructors/nested classes, overloads, varargs, missing
dependencies→`context_supported`, unknown receivers, the unresolved artifact, the explicit
function-name queries, constant filtering and Unicode/CRLF positions). Build the resolver first:

```bash
(cd tools/java-security-symbol-resolver && mvn -B package)   # produces the shaded, offline JAR
mvn -B -f tools/java-security-symbol-resolver/pom.xml test    # Java unit/protocol tests
node scripts/test-java-security-symbol-resolver.mjs
```

`test-java-security-rules.mjs` covers T24, T25 and T27 against the pinned upstream checkouts.
