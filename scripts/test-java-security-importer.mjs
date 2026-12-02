/**
 * Offline test for the Java security rule importer.
 *
 * Run `pnpm --filter @shannon/worker build` first, then:
 *   node scripts/test-java-security-importer.mjs
 *
 * The first block preserves the original regression assertions; the T-blocks implement the
 * acceptance cases T01-T17 from Shannon_Java_Source_Sink_第三方规则库补全开发文档_仅实现版.md §10.
 */
import assert from 'node:assert/strict';
import { mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  importRules,
  mergeRuleSets,
  parseJvmDescriptor,
  fsbReverseSlotsToIndexes,
  semanticKey,
} from '../apps/worker/dist/services/java-security/import/rules-importer.js';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const upstreamFixtures = path.join(repoRoot, 'scripts', 'fixtures', 'java-security', 'upstream');
const formatFixture = (rel) => path.join(upstreamFixtures, 'formats', rel);
const readFixture = (rel) => readFile(formatFixture(rel), 'utf8');

let checks = 0;
const ok = (condition, message) => {
  assert.ok(condition, message);
  checks += 1;
};

const dir = await mkdtemp(path.join(tmpdir(), 'shannon-jsec-import-'));

const CODEQL = {
  repository: 'https://github.com/github/codeql',
  commit: '089a29c62d9183de8634b2c243515c63f9f7002b',
  license: 'MIT',
};
const TAIE = {
  repository: 'https://github.com/pascal-lab/Tai-e',
  commit: '407994d1efae8d31d844791057bb071b43693438',
  license: 'LGPL-3.0-only',
};
const FSB = {
  repository: 'https://github.com/find-sec-bugs/find-sec-bugs',
  commit: 'aa1293a6339a04ddf954670fc550847d1bcd83be',
  license: 'LGPL-3.0-only',
};
const codeqlInput = async (rel, file = rel) => ({
  path: `java/ql/lib/ext/${file}`,
  format: 'codeql',
  content: await readFixture(`codeql/${rel}`),
  ...CODEQL,
});
const taieInput = async (rel, file = rel) => ({
  path: file,
  format: 'taie',
  content: await readFixture(`taie/${rel}`),
  ...TAIE,
});
const taieInline = (file, content) => ({ path: file, format: 'taie', content, ...TAIE });
const fsbInput = async (rel, bugPattern) => ({
  path: `findsecbugs-plugin/src/main/resources/injection-sinks/${rel}`,
  format: 'fsb',
  content: await readFixture(`fsb/${rel}`),
  ...FSB,
  ...(bugPattern !== undefined && { bugPattern }),
});
const ruleFor = (result, cls, method, signature) =>
  result.rules.find(
    (rule) =>
      rule.match.class === cls &&
      rule.match.method === method &&
      (signature === undefined || rule.match.signature === signature),
  );

// =============================================================================================
// Original regression block (preserved unchanged)
// =============================================================================================
{
  const codeqlPath = path.join(dir, 'model.yml');
  await writeFile(
    codeqlPath,
    [
      'extensions:',
      '  - addsTo:',
      '      pack: codeql/java-all',
      '      extensible: sourceModel',
      '    data:',
      '      - ["java.net", "URL", True, "openConnection", "(...)", "", "ReturnValue", "remote", "manual"]',
      '  - addsTo:',
      '      pack: codeql/java-all',
      '      extensible: sinkModel',
      '    data:',
      '      - ["java.sql", "Statement", True, "executeQuery", "(String)", "", "Argument[0]", "sql-injection", "manual"]',
      '      - ["org.example", "Foo", True, "bar", "(...)", "", "ReturnValue.Element[0]", "sql", "manual"]',
    ].join('\n'),
    'utf8',
  );
  const taiePath = path.join(dir, 'taie.txt');
  await writeFile(
    taiePath,
    ['sinks:', '  - kind: call', '    method: "<java.lang.Runtime: java.lang.Process exec(java.lang.String)>"', '    index: 0'].join('\n'),
    'utf8',
  );

  const result = importRules([
    { path: 'model.yml', format: 'codeql', content: await readFile(codeqlPath, 'utf8'), repository: 'github/codeql', commit: 'test', license: 'MIT' },
    { path: 'sink/injection/java/rce/command.yml', format: 'taie', content: await readFile(taiePath, 'utf8'), repository: 'pascal-lab/Tai-e', commit: 'test', license: 'Apache-2.0' },
  ]);

  const sink = result.rules.find((rule) => rule.match.method === 'executeQuery');
  ok(sink !== undefined, 'codeql sink row is imported');
  ok(sink.sensitive.target === 'argument' && sink.sensitive.indexes?.[0] === 0, 'Argument[0] maps to argument 0');
  ok(sink.match.arity === 1, 'signature arity is derived');

  const source = result.rules.find((rule) => rule.match.method === 'openConnection');
  ok(source !== undefined && source.role === 'source', 'ReturnValue source is a return source');
  ok(source.sensitive.target === 'return', 'ReturnValue never maps to argument 0');

  ok(result.report.unsupported === 1, 'a composite ReturnValue.Element path is reported unsupported');
  ok(
    result.report.unsupportedExamples.some((example) => example.includes('ReturnValue.Element')),
    'the unsupported access path is exemplified',
  );

  const exec = result.rules.find((rule) => rule.match.method === 'exec');
  ok(exec !== undefined && exec.sensitive.indexes?.[0] === 0, 'tai-e index 0 maps to argument 0');

  ok(result.report.byRole.sink === 2 && result.report.byRole.source === 1, 'report counts roles');
  ok(result.report.parsedRules === result.rules.length, 'report counts parsed rules');

  const merged = mergeRuleSets(result.rules, [{ ...result.rules[0], id: 'merged:test', constant_filter: 'never' }]);
  ok(merged !== undefined, 'merge is deterministic');

  const again = importRules([
    { path: 'model.yml', format: 'codeql', content: await readFile(codeqlPath, 'utf8'), repository: 'github/codeql', commit: 'test', license: 'MIT' },
  ]);
  ok(
    JSON.stringify(again.rules.map((r) => r.id)) ===
      JSON.stringify(result.rules.filter((r) => r.origin[0]?.repository === 'github/codeql').map((r) => r.id)),
    'import is repeatable and deterministic',
  );
}

// =============================================================================================
// T01 - CodeQL `remote` source classifies as injection/xss/ssrf and is never filtered
// =============================================================================================
{
  const result = importRules([await codeqlInput('sources.model.yml')]);
  const remote = ruleFor(result, 'Feed', 'read');
  ok(remote !== undefined && remote.role === 'source', 'T01 CodeQL remote source is imported');
  ok(
    remote.category === 'remote_input' &&
      ['injection', 'xss', 'ssrf'].every((type) => remote.vulnerability_types.includes(type)),
    'T01 remote source carries injection/xss/ssrf',
  );
  ok(remote.constant_filter === 'never' && remote.sensitive.target === 'return', 'T01 remote source is never filtered');
  const localRows = result.ledger.filter((row) => row.input_kind === 'sourceModel' && row.status === 'out_of_scope');
  ok(localRows.length === 1 && localRows[0].reason_code === 'out_of_scope_source_kind', 'T01 non-remote source kinds are out of scope');
}

// =============================================================================================
// T02 - CodeQL sql / Argument[1] keeps index 1
// =============================================================================================
{
  const result = importRules([await codeqlInput('sinks.model.yml')]);
  const runner = ruleFor(result, 'QueryRunner', 'run');
  ok(runner !== undefined && runner.category === 'sql', 'T02 sql Argument[1] is imported');
  ok(runner.sensitive.target === 'argument' && runner.sensitive.indexes?.length === 1 && runner.sensitive.indexes[0] === 1, 'T02 sensitive index is exactly 1');
  ok(runner.match.arity === 2, 'T02 arity is derived from the signature');
}

// =============================================================================================
// T03 - CodeQL `()` receiver sink keeps arity 0
// =============================================================================================
{
  const result = importRules([await codeqlInput('sinks.model.yml')]);
  const cipher = ruleFor(result, 'Cipher', 'doFinal');
  ok(cipher !== undefined && cipher.match.arity === 0, 'T03 zero-argument receiver sink keeps arity 0');
  ok(cipher.sensitive.target === 'receiver' && cipher.sensitive.indexes === undefined, 'T03 Argument[this] maps to receiver');
}

// =============================================================================================
// T04 - CodeQL subtypes flag is preserved
// =============================================================================================
{
  const result = importRules([await codeqlInput('sinks.model.yml')]);
  const mapper = ruleFor(result, 'BaseMapper', 'select');
  ok(mapper !== undefined && mapper.match.match_subtypes === true, 'T04 match_subtypes is preserved');
  const runner = ruleFor(result, 'QueryRunner', 'run');
  ok(runner.match.match_subtypes === undefined, 'T04 the flag is absent when the model does not set it');
}

// =============================================================================================
// T05 - Non-empty ext / composite access path / unknown kind are rejected with reasons
// =============================================================================================
{
  const result = importRules([await codeqlInput('sinks.model.yml')]);
  const reasons = new Map(result.ledger.map((row) => [`${row.row_locator}`, row.reason_code]));
  const statusOf = (needle) => result.ledger.find((row) => row.detail === needle || row.reason_code === needle);
  ok(ruleFor(result, 'Ext', 'm') === undefined, 'T05 a non-empty ext row is dropped');
  ok([...reasons.values()].includes('non_empty_ext'), 'T05 non_empty_ext is recorded');
  ok(ruleFor(result, 'Composite', 'm') === undefined, 'T05 a composite access path is dropped');
  ok(statusOf('unsupported_access_path') !== undefined, 'T05 the composite path is recorded unsupported');
  ok(ruleFor(result, 'Unknown', 'm') === undefined, 'T05 an unknown kind is dropped');
  ok([...reasons.values()].includes('unsupported_category'), 'T05 the unknown category is recorded');
}

// =============================================================================================
// T06 - Same method/arity but different signatures are not merged
// =============================================================================================
{
  const result = importRules([await codeqlInput('sinks.model.yml')]);
  const overloads = result.rules.filter((rule) => rule.match.class === 'Over' && rule.match.method === 'call');
  ok(overloads.length === 2, 'T06 both overloads survive as distinct rules');
  ok(new Set(overloads.map((rule) => rule.match.signature)).size === 2, 'T06 signatures stay distinct');
  ok(new Set(overloads.map((rule) => rule.id)).size === 2, 'T06 the two overloads get different ids');
}

// =============================================================================================
// T07 - Tai-e inline and block forms produce the same canonical rule
// =============================================================================================
{
  const blockFile = 'src/main/resources/commonly-used-taint-config/sink/injection/java/rce/command.yml';
  const block = importRules([await taieInput('sinks-block.yml', blockFile)]);
  const inline = importRules([await taieInput('sinks-inline.yml', blockFile)]);
  const b = ruleFor(block, 'Run', 'run') ?? block.rules.find((r) => r.match.method === 'run');
  const i = inline.rules.find((r) => r.match.method === 'run');
  ok(b !== undefined && i !== undefined, 'T07 both YAML forms import');
  ok(semanticKey(b) === semanticKey(i), 'T07 inline and block YAML are semantically equal');
}

// =============================================================================================
// T08 - Tai-e call source with index 0 remains a source at argument 0
// =============================================================================================
{
  const file = 'src/main/resources/commonly-used-taint-config/source/injection/java/reverse.yml';
  const result = importRules([await taieInput('sources.yml', file)]);
  const src = result.rules.find((rule) => rule.match.method === 'read');
  ok(src !== undefined && src.role === 'source', 'T08 a call source stays a source');
  ok(src.sensitive.target === 'argument' && src.sensitive.indexes?.[0] === 0, 'T08 explicit source index 0 is honoured');
}

// =============================================================================================
// T09 - Tai-e missing index / param source / out-of-range are rejected (no default index)
// =============================================================================================
{
  const file = 'src/main/resources/commonly-used-taint-config/sink/injection/java/rce/command.yml';
  const result = importRules([await taieInput('reject.yml', file)]);
  const reasonCodes = result.ledger.map((row) => row.reason_code);
  ok(reasonCodes.includes('missing_index'), 'T09 a sink without index is rejected');
  ok(reasonCodes.includes('argument_index_out_of_range'), 'T09 an out-of-range index is rejected');
  ok(reasonCodes.includes('unsupported_source_kind'), 'T09 a param/field source is rejected');
  ok(result.rules.length === 0, 'T09 no default index is invented');
}

// =============================================================================================
// T10 - Tai-e ssrf / xss paths classify into their own categories
// =============================================================================================
{
  const ssrf = importRules([
    taieInline('src/main/resources/commonly-used-taint-config/sink/injection/java/ssrf/ssrf.yml', 'sinks:\n  - { kind: call, method: "<com.example.net: void fetch(java.lang.String)>", index: 0 }\n'),
  ]);
  const ssrfRule = ssrf.rules.find((rule) => rule.match.method === 'fetch');
  ok(ssrfRule !== undefined && ssrfRule.category === 'url_request' && ssrfRule.vulnerability_types.join() === 'ssrf', 'T10 ssrf path maps to ssrf/url_request');
  const xss = importRules([
    taieInline('src/main/resources/commonly-used-taint-config/sink/injection/java/xss/xss.yml', 'sinks:\n  - { kind: call, method: "<com.example.out: void emit(java.lang.String)>", index: 0 }\n'),
  ]);
  const xssRule = xss.rules.find((rule) => rule.match.method === 'emit');
  ok(xssRule !== undefined && xssRule.category === 'xss_output' && xssRule.vulnerability_types.join() === 'xss', 'T10 xss path maps to xss/xss_output');
}

// =============================================================================================
// T11 - FSB slash class + descriptor + reverse slot maps to the last parameter
// =============================================================================================
{
  const result = importRules([await fsbInput('reverse-slots.txt', 'SQL_INJECTION_JDBC')]);
  const rule = result.rules.find((r) => r.match.class === 'Repo' && r.match.method === 'run');
  ok(rule !== undefined && rule.match.package === 'com.example', 'T11 FSB slash class is dotted');
  ok(rule.sensitive.indexes?.length === 1 && rule.sensitive.indexes[0] === 1, 'T11 reverse slot 0 maps to the last parameter (index 1)');
  ok(rule.match.arity === 2 && rule.category === 'sql', 'T11 descriptor arity and category are correct');
}

// =============================================================================================
// T12 - FSB (String,long,String) descriptor slot mapping
// =============================================================================================
{
  const layout = parseJvmDescriptor('(Ljava/lang/String;JLjava/lang/String;)V');
  ok(layout !== undefined && layout.totalSlots === 4, 'T12 descriptor occupies four slots');
  ok(JSON.stringify(fsbReverseSlotsToIndexes(layout, [0])) === '[2]', 'T12 slot 0 -> param 2');
  ok(JSON.stringify(fsbReverseSlotsToIndexes(layout, [1])) === '[1]', 'T12 slot 1 -> param 1');
  ok(JSON.stringify(fsbReverseSlotsToIndexes(layout, [2])) === '[1]', 'T12 slot 2 -> param 1');
  ok(JSON.stringify(fsbReverseSlotsToIndexes(layout, [3])) === '[0]', 'T12 slot 3 -> param 0');
  ok(JSON.stringify(fsbReverseSlotsToIndexes(layout, [0, 1, 2, 3])) === '[0,1,2]', 'T12 combined slots collapse to unique params');
}

// =============================================================================================
// T13 - FSB invalid descriptor / invalid slot / unknown detector are rejected
// =============================================================================================
{
  const result = importRules([await fsbInput('invalid.txt', 'SQL_INJECTION_JDBC')]);
  const codes = result.ledger.map((row) => row.reason_code);
  ok(codes.includes('invalid_descriptor'), 'T13 a non-numeric slot token is an invalid descriptor');
  ok(codes.includes('invalid_slot'), 'T13 an out-of-range slot is rejected');
  ok(result.rules.length === 0, 'T13 no FSB rule defaults to parameter 0');
  const unmapped = importRules([await fsbInput('reverse-slots.txt', undefined)]);
  ok(unmapped.ledger.some((row) => row.reason_code === 'unknown_detector_mapping'), 'T13 an unmapped detector is reported');
  ok(unmapped.rules.length === 0, 'T13 an unmapped detector imports nothing');
}

// =============================================================================================
// T14 - Constructor, overload and varargs
// =============================================================================================
{
  const model = [
    'extensions:',
    '  - addsTo:',
    '      pack: codeql/java-all',
    '      extensible: sinkModel',
    '    data:',
    '      - ["com.example.build", "Thing", false, "<init>", "(String)", "", "Argument[0]", "sql-injection", "manual"]',
    '      - ["com.example.build", "Thing", false, "make", "(String)", "", "Argument[0]", "sql-injection", "manual"]',
    '      - ["com.example.build", "Thing", false, "make", "(String,String)", "", "Argument[0]", "sql-injection", "manual"]',
    '      - ["com.example.build", "Varargs", false, "call", "(...)", "", "Argument[0]", "sql-injection", "manual"]',
  ].join('\n');
  const result = importRules([{ path: 'java/ql/lib/ext/com.example.model.yml', format: 'codeql', content: model, ...CODEQL }]);
  const ctor = result.rules.find((rule) => rule.match.kind === 'constructor' && rule.match.class === 'Thing');
  ok(ctor !== undefined && ctor.match.method === undefined, 'T14 constructor rule has no method');
  ok(ctor.match.arity === 1 && ctor.sensitive.indexes?.[0] === 0, 'T14 constructor arity and index are correct');
  const overloads = result.rules.filter((rule) => rule.match.method === 'make');
  ok(overloads.length === 2, 'T14 overloads by arity are kept separate');
  const varargs = result.rules.find((rule) => rule.match.class === 'Varargs');
  ok(varargs !== undefined && varargs.match.arity === undefined && varargs.match.signature === '(...)', 'T14 varargs keeps the wildcard signature without guessing arity');
  ok(varargs.constant_filter === 'never', 'T14 an unknown varargs signature is never constant-filtered');
}

// =============================================================================================
// T15 - The same semantics from two sources yield one rule with both origins
// =============================================================================================
{
  const codeql = [
    'extensions:',
    '  - addsTo:',
    '      pack: codeql/java-all',
    '      extensible: sinkModel',
    '    data:',
    '      - ["com.example", "Dup", false, "m", "(java.lang.String)", "", "Argument[0]", "sql-injection", "manual"]',
  ].join('\n');
  const taie = 'sinks:\n  - { kind: call, method: "<com.example.Dup: void m(java.lang.String)>", index: 0 }\n';
  const result = importRules([
    { path: 'java/ql/lib/ext/com.example.model.yml', format: 'codeql', content: codeql, ...CODEQL },
    taieInline('src/main/resources/commonly-used-taint-config/sink/injection/java/sql/sql.yml', taie),
  ]);
  const dup = result.rules.filter((rule) => rule.match.class === 'Dup');
  ok(dup.length === 1, 'T15 the identical semantics collapse into one rule');
  ok(dup[0].origin.length === 2, 'T15 both origins are retained');
  ok(
    dup[0].origin.some((o) => o.repository.includes('codeql')) && dup[0].origin.some((o) => o.repository.includes('Tai-e')),
    'T15 the origins name both upstreams',
  );
}

// =============================================================================================
// T16 - The same API with different sensitive parameters keeps both rules
// =============================================================================================
{
  const model = [
    'extensions:',
    '  - addsTo:',
    '      pack: codeql/java-all',
    '      extensible: sinkModel',
    '    data:',
    '      - ["com.example", "Multi", false, "m", "(String,String)", "", "Argument[0]", "sql-injection", "manual"]',
    '      - ["com.example", "Multi", false, "m", "(String,String)", "", "Argument[1]", "sql-injection", "manual"]',
  ].join('\n');
  const result = importRules([{ path: 'java/ql/lib/ext/com.example.model.yml', format: 'codeql', content: model, ...CODEQL }]);
  const multi = result.rules.filter((rule) => rule.match.class === 'Multi');
  ok(multi.length === 2, 'T16 both sensitive parameters survive');
  ok(JSON.stringify(multi.map((r) => r.sensitive.indexes?.[0]).sort()) === '[0,1]', 'T16 each index is preserved');
}

// =============================================================================================
// T17 - Merging a filter rule with a `never` rule yields `never`
// =============================================================================================
{
  const base = {
    id: 'shannon:test:stmt',
    language: 'java',
    role: 'sink',
    vulnerability_types: ['injection'],
    category: 'sql',
    match: { kind: 'method_call', package: 'java.sql', class: 'Statement', method: 'executeQuery', arity: 1, signature: '(String)' },
    sensitive: { target: 'argument', indexes: [0] },
    constant_filter: 'proven_constant_only',
    reason: 'curated',
    origin: [{ repository: 'shannon:curated', commit: 'baseline', file: 'curated', original_rule: 'x', license: 'internal' }],
  };
  const incoming = {
    ...base,
    id: 'upstream:test:stmt',
    constant_filter: 'never',
    origin: [{ repository: 'https://github.com/github/codeql', commit: '0'.repeat(40), file: 'f', original_rule: 'y', license: 'MIT' }],
  };
  const merged = mergeRuleSets([base], [incoming]);
  ok(merged.length === 1 && merged[0].id === base.id, 'T17 the curated id is kept when keys collide');
  ok(merged[0].constant_filter === 'never', 'T17 the more conservative filter wins');
  ok(merged[0].origin.length === 2, 'T17 both origins are kept');
}

console.log(`java-security rule importer: ${checks} assertions passed`);
