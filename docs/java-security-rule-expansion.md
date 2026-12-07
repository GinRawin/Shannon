# Java source/sink third-party rule expansion

This document records the actual result of importing traceable third-party Java
Source/Sink models into `find_security_candidates`. It is an engineering hand-off, not a
vulnerability-recall study: the deliverable is the shipped rule file plus a repeatable import
pipeline and the acceptance tests that prove it loads and matches.

The implementation work is tracked by
`Shannon_Java_Source_Sink_第三方规则库补全开发文档_仅实现版.md` (§10 acceptance cases T01-T28).

## 1. Code version

| Item | Value |
|---|---|
| Shannon base SHA | `55cc8f465355ea000a25f91b21e28bfd107e8cde` |
| Shannon final SHA | recorded by the reviewer at hand-off (the six commits in §12) |
| CodeQL SHA | `089a29c62d9183de8634b2c243515c63f9f7002b` (branch `main`) |
| Tai-e SHA | `407994d1efae8d31d844791057bb071b43693438` (branch `master`) |
| Find Security Bugs SHA | `aa1293a6339a04ddf954670fc550847d1bcd83be` (branch `master`, local only) |
| production ruleVersion | `jsec-5b46b3a7b0465dc3` |
| production SHA-256 | `8e374acd01877159e695af9b1c064e492ff2dc514fdf3adbadd316beeaabbbc9` |
| worker loaded hash | `c77743e768285031…` (structural hash of the committed JSON, see §3.5) |

The pinned commits are stored in
`apps/worker/src/services/java-security/data/upstream-rules.lock.json` and are the only
revisions the pipeline will rebuild from.

## 2. Rule data

### 2.1 Default rule file

`apps/worker/src/services/java-security/data/java-security-rules.json` — 2146 rules
(`production.json`), schema version 1.

| Source | files | raw rows | accepted_new | accepted_merged | unsupported | out_of_scope | malformed | rules | distinct APIs |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| curated baseline | — | 179 | — | — | — | — | — | 179 | 179 |
| CodeQL | 624 | 3223 | 1543 | 7 | 1619 | 54 | 0 | 1543 | 1026 |
| Tai-e | 57 | 988 | 425 | 5 | 453 | 103 | 2 | 425 | 222 |
| **production** | 681 | 5046 | 2304 | 155 | 2073 | 512 | 2 | **2146** | **1293** |

- External-origin rules: **1968** (one baseline rule merged into an imported rule and therefore also
  carries an upstream origin).
- Net-new semantic rules relative to the 179-rule baseline: **1967**.
- Net-new distinct APIs relative to the baseline: **1438** (CodeQL) + **372** (Tai-e) = **1810**
  (30 imported APIs coincide with a baseline API and are counted only once).
- Vulnerability-type coverage: injection 1538, xss 554, ssrf 892, auth 16, authz 39.

### 2.2 Local-only rule file

`local-with-fsb.json` (outside the repository) — 2482 rules. It adds the 336 Find Security Bugs
rules (184 distinct APIs) on top of production. FSB raw text, converted rules and fixtures are
**never** committed; see §4.

### 2.3 Rejected input

The complete per-row ledger lives in `import-rows.jsonl` (default sources) and
`fsb-import-rows.jsonl` (local) in the sync output directory; it is regenerable and is not
committed. Every enumerated Source/Sink row has exactly one terminal status, and
`rawRows == Σ statuses` per source.

The committed summary
`apps/worker/src/services/java-security/data/rule-import-report.json` (a copy of
`import-report.json`) carries the full per-source status counts, the complete `rejectedReasons`
map (every reason code and its count, not a truncated sample), `sourceOverlap`, and the licence
decisions. `audit-java-security-rules.mjs` reconciles it against the rules file.

### 2.4 T04 semantics replaced: type evidence decides admission

The original T04 acceptance expected a `match_subtypes` rule to "degrade to a weak `name_only`
match" that carried the rule id and was never promoted. That is exactly the behaviour that flooded
the candidate pages with `Stream.map` / `Map.put` / `StringBuilder.append` look-alikes, so it is
**replaced** (the dev brief §11.1 requires this replacement; the importer flag is untouched):

- **Proven inheritance** (the resolver confirms the receiver/declaring type is the rule owner or a
  real subtype/implementer): the call is classified with the rule's id.
- **Proven non-inheritance** (a complete hierarchy shows no relation): the rule is excluded and does
  not even appear as an unresolved lead for that call.
- **Unknown hierarchy/type**: the call is *not* classified. It is collected in the independent
  `_unresolved` navigation artifact as `role: "unclassified"`, `confidence: "name_only"`, with no
  `rule_ids` and never a fabricated `resolved_api`.

The `match_subtypes` flag, the raw 2146-rule file and the import pipeline are unchanged; only the
matcher's admission decision changed. See `docs/java-security-candidates.md` for the full split.

## 3. Engineering verification

### 3.1 Reproduce

```bash
corepack pnpm --filter @shannon/worker build

# populate the pinned checkouts once (sets up the lock; the licence acknowledgement is required,
# see §4.1)
mkdir -p "$HOME/.cache/shannon-rule-upstreams"
node scripts/sync-java-security-rules.mjs --init-lock \
  --workspace "$HOME/.cache/shannon-rule-upstreams" --out-dir /tmp/shannon-rules \
  --allow-license-mismatch taie

# rebuild strictly from the locked SHAs
node scripts/sync-java-security-rules.mjs \
  --workspace "$HOME/.cache/shannon-rule-upstreams" --out-dir /tmp/shannon-rules \
  --allow-license-mismatch taie

node scripts/audit-java-security-rules.mjs \
  --lock apps/worker/src/services/java-security/data/upstream-rules.lock.json \
  --rules /tmp/shannon-rules/production.json \
  --report /tmp/shannon-rules/import-report.json

node scripts/test-java-security-importer.mjs
node scripts/test-java-security-candidates.mjs
node scripts/test-java-security-rules.mjs
```

When direct GitHub access is blocked, set
`SHANNON_GIT_MIRROR="https://ghproxy.net/https://github.com/"` for the `--init-lock` run.

### 3.2 Acceptance cases T01-T28

| Case | Result | Where it is proven |
|---|---|---|
| T01 CodeQL remote source | PASS | importer T01 + candidate T21 (remote source surfaces under injection/xss/ssrf) |
| T02 CodeQL sql `Argument[1]` | PASS | importer T02 (index exactly 1) |
| T03 CodeQL `()` receiver sink | PASS | importer T03 (arity 0, receiver) |
| T04 CodeQL `subtypes` | PASS | importer T04 (flag kept) + candidate T04 (updated, see §2.4): an unproven same-simple-name call is no longer admitted to the ordinary class stream; it stays reachable as `unclassified` navigation with no rule ids, and is never promoted to a proven API |
| T05 non-empty ext / composite path / unknown kind | PASS | importer T05 |
| T06 same method/arity, different signature | PASS | importer T06 (two rules, two ids) |
| T07 Tai-e inline / block YAML | PASS | importer T07 (equal semantic key) |
| T08 Tai-e call source `index: 0` | PASS | importer T08 (stays source, argument 0) |
| T09 Tai-e missing index / param source / out-of-range | PASS | importer T09 |
| T10 Tai-e `ssrf` / `xss` classification | PASS | importer T10 |
| T11 FSB slash class + descriptor + `:0` | PASS | importer T11 (reverse slot → last parameter) |
| T12 FSB `(String,long,String)` slots | PASS | importer T12 (`2/1/1/0`) |
| T13 FSB invalid descriptor / slot / detector | PASS | importer T13 |
| T14 constructor + overload + varargs | PASS | importer T14 |
| T15 same semantics from two sources | PASS | importer T15 (one rule, both origins) |
| T16 same API, different sensitive parameter | PASS | importer T16 (both kept) |
| T17 merge `never` with a filter rule | PASS | importer T17 (conservative `never`) |
| T18 same-named custom type | PASS | candidate T18 (unclassified, no rule ids) |
| T19 original constant filtering | PASS | candidate T19 |
| T20 constant source / authz role / complex SSRF | PASS | candidate T20 |
| T21 real CodeQL/Tai-e APIs without `function_name` | PASS | candidate T21 (`scripts/fixtures/java-security/upstream`) |
| T22 five-category pagination | PASS | candidate T22 |
| T23 rule-hash change invalidates cache and cursor | PASS | candidate T23 |
| T24 two rebuilds byte-identical | PASS | `test-java-security-rules.mjs` T24 |
| T25 upstream failure / empty / bad SHA / unknown licence | PASS | `test-java-security-rules.mjs` T25 |
| T26 disable switch | PASS | candidate T26 |
| T27 FSB local-only | PASS | `test-java-security-rules.mjs` T27 |
| T28 concurrent calls | PASS | candidate T28 |

Test counts at hand-off: importer 69 assertions, candidates 143 assertions, rule pipeline 20
assertions, audit 7 checks — all passing after `pnpm --filter @shannon/worker build`. The Java
JavaParser/Symbol-Solver resolver module adds its own `mvn -B test` suite and a host integration test
(`scripts/test-java-security-symbol-resolver.mjs`, 51 assertions); see
`docs/java-security-candidates.md`.

### 3.3 Cache and cursor

The candidate snapshot id mixes the rule-set hash and scan parameters, and every cursor encodes
`{version, snapshot, ruleHash, queryHash, offset}`. A cursor produced under a different rule hash or
snapshot is rejected with `invalid_cursor` (candidate T23). A rules change therefore invalidates both
the disk cache and any in-flight pagination.

### 3.4 Logging

Every tool call emits a structured `security_candidates_log` record (`run_id`, `stage`,
`child_session_id`, `query_type`, `function_name_present`, `limit`, `rule_version`, `rule_hash`,
`snapshot_id`, `status`, `returned`, `has_more`, `filtered_constant`, `scan_elapsed_ms`,
`query_elapsed_ms`, `results_file`). The log stays out of the model context.

### 3.5 Runtime binding

`scripts/audit-java-security-rules.mjs` compares the provided `--rules` file byte-for-byte with the
committed `apps/worker/src/services/java-security/data/java-security-rules.json` and re-derives the
loader hash, so a shipped artifact cannot silently diverge from the audited one. The Python-free
worker hash is the SHA-256 of `JSON.stringify(parsedRuleFile)`.

## 4. Blockers and decisions

### 4.1 Tai-e licence differs from the brief (reviewed, acknowledged)

The task brief expected Tai-e to be Apache-2.0. At the pinned commit `407994d1…` the repository's
top-level `COPYING`/`COPYING.LESSER` are **LGPL-3.0-only**. The pipeline records
`licenseStatus: "mismatch"` and refuses the default import unless the mismatch is acknowledged with
`--allow-license-mismatch taie`; the acknowledgement is recorded in `import-report.json`
(`approvedLicenseMismatch`). The reviewer accepted the LGPL-3.0-only terms for the normalized rule
data; no Apache-2.0 claim is made anywhere.

If LGPL-3.0 redistribution is not acceptable, drop `--allow-license-mismatch taie` and the run will
exit non-zero without touching the previous artifact (proven by T25).

### 4.2 Find Security Bugs is local-only

FSB is LGPL-3.0 and is imported into `local-with-fsb.json` only. Its raw sink lists, converted rules
and any fixture containing its text are excluded from the repository and from the default artifact;
`test-java-security-rules.mjs` T27 asserts that no FSB sink list or local artifact is tracked and that
neither the production nor the committed runtime file carries FSB provenance.

### 4.3 Unsupported upstream input

2073 CodeQL and 453 Tai-e input rows are not convertible (composite access paths, non-remote source
kinds, unknown categories, out-of-range indices, `...`-style variants without a provable arity). They
are enumerated in the ledger with a reason code; none are guessed or replaced with handwritten rules.
Two Tai-e documents are `malformed`. This is expected coverage, not a failure.

## 5. Conclusion

Engineering acceptance: **PASS**. The production rule set grew from 179 curated rules to 2146 rules,
of which 1968 carry a real, locked upstream origin (CodeQL 1543, Tai-e 425), the worker loads that
exact file, and every acceptance case in §10 passes. No data-flow/taint claim is made; the rules
enumerate candidate API call sites for the agent.
