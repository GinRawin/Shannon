# Java source/sink candidate retriever (`find_security_candidates`)

`find_security_candidates` is a **read-only navigation aid** for the Pre-Recon and Recon agents. It
uses a curated Java source/sink rule set plus a lightweight Tree-sitter AST scan to return *possible*
source, sink, transform, and security-boundary locations as `xx.java:line`. The agent still performs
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

Output (inline to the agent): `status` (`complete | partial | unavailable | invalid_cursor`), the
`results_file` path, a `results_count` line, a short preview, `next_cursor`, and `warnings`. The full
result is the file at `results_file` (target-relative POSIX path), which contains the header line plus
every candidate on the page. Each candidate carries `role`, `vulnerability_types`, `category`, `file`
(source-root-relative POSIX path), `line`, `column`, `containing_symbol`, `function`, `resolved_api`,
`confidence`, `code`, `constant_state`, `reason`, and `rule_ids`. If the artifact cannot be written,
the tool falls back to the previous capped inline list with a warning.

### Function-name search

- No `function_name`: recall by vulnerability type from the rule set.
- Full API (`java.sql.Statement.executeQuery`): the receiver type is resolved when possible.
- Simple name (`executeQuery`): enumerates same-named calls. A call whose receiver type is resolved to
  the rule class is a classified match; a call whose receiver type is unproven is returned as
  `role: "unclassified"`, `confidence: "name_only"`.
- A project method absent from the dictionary (e.g. `executeSql`) is returned as `unclassified`.
- Language-specific API names are never auto-aliased (there is no `sprintf` → `String.format` bridge).

### Confidence tiers

`exact_signature` > `structural` > `type_inferred` > `name_only`. A same-named call is never promoted
to a well-known API: with only a method name and no type evidence it stays `name_only` (and is
`unclassified` during a function-name search).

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
| `SHANNON_SECURITY_CANDIDATES_MAX_FILES` | `20000` | Upper bound on scanned files. |
| `SHANNON_SECURITY_CANDIDATES_MAX_RESULTS` | `100` | Upper bound on `limit`. |

With the feature disabled, behavior is identical to before the change: no tool, no index, no cache.

## Caching

The index is written under `<target>/.shannon/cache/security-candidates/v1/` (`index.json` +
`manifest.json`). The `snapshotId` binds the per-file content SHA-256 manifest, the rule version hash,
the scan parameters, and the index schema version — not Git HEAD alone, so uncommitted edits and rule
upgrades both invalidate it. Within one process, concurrent Pre-Recon/Recon calls share a single build
(single-flight). Across processes, a fresh process re-hashes files and reuses the parsed index from
disk. Builds are idempotent, so the best-effort cross-process lock is only an optimization.

Cursors are opaque and bound to `snapshot_id + rule_version + query + sort_version`; a cursor from a
different snapshot or query returns `invalid_cursor` rather than silently restarting at page one.

## Failure behavior

Infrastructure faults never fail the agent: a missing parser, an unreadable rule file, or a timeout
becomes `partial`/`unavailable` with a structured warning. A malformed rule file is reported, never
treated as an empty (clean) scan. An individual Java file that Tree-sitter cannot parse increments
`stats.parse_errors`, is named in `warnings`, and makes the result `partial` so partial coverage is never
reported as a clean `complete` scan.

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

- **Java only.** Non-Java projects return an empty, `complete` result and the agent falls back to the
  normal analysis flow.
- **MyBatis mapper XML is not scanned in this revision.** XML `${...}` sinks are explicitly reported
  as a gap in `warnings`; the tool does not claim full Java SQL sink coverage.
- **No cross-procedure/trace analysis.** Only per-call positions are reported.
- **Heuristic type resolution.** Receiver types come from imports, local/parameter/field declarations,
  constructors, and a `java.lang` fallback; unresolvable receivers degrade to `name_only`.
- **Rule recall depends on the rule set**, not on a complete framework model. Absence of a candidate
  is not proof of absence.

## Tests

```bash
pnpm --filter @shannon/worker build
node scripts/test-java-security-candidates.mjs
node scripts/test-java-security-importer.mjs
```

`test-java-security-importer.mjs` covers the T01-T17 conversion/merge acceptance cases.
`test-java-security-candidates.mjs` copies `scripts/fixtures/java-security/repo` and
`scripts/fixtures/java-security/upstream` into temporary directories and covers T04, T18-T23, T26,
T28 and T29-T31 (SQL/command/XSS/SSRF/auth/authz retention and filtering, real upstream APIs matched
without a `function_name`, five-category pagination, cursor/rule-hash binding, concurrency, the
disable switch, sub-agent role→class resolution, and the automatic prefetch block including its
no-audit-leak guarantee). `test-java-security-rules.mjs` covers T24, T25 and T27 against the pinned
upstream checkouts.
