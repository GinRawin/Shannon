/**
 * Real JavaParser/Symbol-Solver integration test for the Java security candidate retriever (§5–§11).
 *
 * Build the resolver first, then run:
 *   pnpm --filter @shannon/worker build
 *   (cd tools/java-security-symbol-resolver && mvn -B package)
 *   node scripts/test-java-security-symbol-resolver.mjs
 *
 * The only Java parsed here is the harmless fixture under scripts/fixtures/java-security-symbols,
 * plus a small offline fixture JAR. No target project is built, executed, or downloaded.
 */
import assert from 'node:assert/strict';
import { chmod, cp, mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

const jarPath =
  process.env.SHANNON_SECURITY_CANDIDATES_SYMBOL_SOLVER_JAR ??
  path.join(repoRoot, 'tools', 'java-security-symbol-resolver', 'target', 'java-security-symbol-resolver.jar');
try {
  await readFile(jarPath);
} catch {
  console.error(
    `symbol resolver JAR not found at ${jarPath}\n` +
      'Build it first: (cd tools/java-security-symbol-resolver && mvn -B package)',
  );
  process.exit(2);
}
process.env.SHANNON_SECURITY_CANDIDATES_SYMBOL_SOLVER_JAR = jarPath;
delete process.env.SHANNON_SECURITY_CANDIDATES_SYMBOL_SOLVER_ENABLED;

const {
  findSecurityCandidates,
  getSecurityIndex,
  loadSecurityCandidatesConfig,
  resetSecurityIndexCache,
} = await import('../apps/worker/dist/services/java-security/index.js');

const fixture = path.join(repoRoot, 'scripts', 'fixtures', 'java-security-symbols', 'repo');
const dir = await mkdtemp(path.join(tmpdir(), 'shannon-jsec-sym-'));
await cp(fixture, dir, { recursive: true });
const config = loadSecurityCandidatesConfig();

let checks = 0;
const ok = (condition, message) => {
  assert.ok(condition, message);
  checks += 1;
};

async function lineOf(baseDir, relative, needle) {
  const text = await readFile(path.join(baseDir, relative), 'utf8');
  const index = text.split('\n').findIndex((line) => line.includes(needle));
  assert.ok(index >= 0, `${relative} must contain ${needle}`);
  return index + 1;
}

const at = (candidates, relative, line) =>
  candidates.find((candidate) => candidate.file.endsWith(relative) && candidate.line === line);
const query = (input, baseDir = dir, cfg = config) =>
  findSecurityCandidates(input, { sourceDir: baseDir, config: cfg });

const collections = 'src/main/java/app/Collections.java';
const jdbc = 'src/main/java/app/Jdbc.java';
const commands = 'src/main/java/app/Commands.java';
const sameName = 'src/main/java/app/SameName.java';
const reloader = 'src/main/java/app/Reloader.java';
const nested = 'src/main/java/app/Nested.java';
const getter = 'src/main/java/app/Getter.java';
const fileUser = 'src/main/java/app/FileUser.java';
const webClient = 'src/main/java/app/web/Client.java';
const varargs = 'src/main/java/app/Varargs.java';
const shadowField = 'src/main/java/app/ShadowField.java';

const lines = {
  streamMap: await lineOf(dir, collections, 'names.stream().map'),
  mapPut: await lineOf(dir, collections, 'map.put(key'),
  mapGet: await lineOf(dir, collections, 'map.get(key)'),
  append: await lineOf(dir, collections, 'builder.append(value)'),
  jdbcExec: await lineOf(dir, jdbc, 'statement.executeQuery'),
  exec: await lineOf(dir, commands, 'exec("ping " + host)'),
  sameNameQuery: await lineOf(dir, sameName, 'statement.executeQuery(input)'),
  subtypeLoad: await lineOf(dir, reloader, 'loader.getResourceAsStream'),
  nestedLoad: await lineOf(dir, nested, 'inner.getResourceAsStream'),
  getterLoad: await lineOf(dir, getter, 'getLoader().getResourceAsStream'),
  fileTouch: await lineOf(dir, fileUser, 'FileUtils.touch(target)'),
  urlOpen: await lineOf(dir, webClient, 'new URL(target).openConnection'),
  restTemplate: await lineOf(dir, webClient, 'restTemplate.getForObject'),
  format: await lineOf(dir, varargs, 'String.format("%s and %s"'),
  fieldSink: await lineOf(dir, shadowField, 'field.executeQuery("SELECT " + input)'),
  shadowSink: await lineOf(dir, shadowField, 'field.executeQuery(input)'),
};

// --- §9: the resolver really ran and every requested site is accounted for ---------------------
{
  const handle = await getSecurityIndex(dir, config);
  ok(handle.stats.symbol.status === 'complete', 'the symbol pass completes on the fixture');
  ok(handle.stats.symbol.resolved > 0, 'at least one site is type-resolved');
  const required =
    handle.stats.symbol.resolved + handle.stats.symbol.partial + handle.stats.symbol.unresolved;
  ok(required === handle.stats.symbol.requested, 'requested = resolved + partial + unresolved');
  ok(handle.stats.symbol.jarsUsed >= 1, 'the offline fixture JAR is accepted');
  ok(handle.stats.symbol.missing === 0, 'no dependency is reported missing');
}

// --- S01/S02/S03: generic collection/string calls are never classified as Sinks ----------------
{
  const injection = await query({ vulnerability_type: 'injection', limit: 100 });
  const xss = await query({ vulnerability_type: 'xss', limit: 100 });
  const ssrf = await query({ vulnerability_type: 'ssrf', limit: 100 });
  ok(at(injection.candidates, collections, lines.streamMap) === undefined, 'S01 Stream.map is not a SQL sink');
  ok(at(injection.candidates, collections, lines.mapGet) === undefined, 'S02 Map.get is not an injection sink');
  ok(at(ssrf.candidates, collections, lines.mapPut) === undefined, 'S02 Map.put is not an SSRF sink');
  ok(at(xss.candidates, collections, lines.append) === undefined, 'S03 StringBuilder.append is not an XSS sink');
  ok(
    injection.stats.by_confidence.name_only === 0 &&
      xss.stats.by_confidence.name_only === 0 &&
      ssrf.stats.by_confidence.name_only === 0,
    'S01-S03 no ordinary category carries a name_only candidate',
  );
}

// --- S06/S08: real JDK sinks keep their dynamic argument and correct rule identity -------------
{
  const injection = await query({ vulnerability_type: 'injection', limit: 100 });
  const sql = at(injection.candidates, jdbc, lines.jdbcExec);
  ok(sql !== undefined && sql.category === 'sql', 'S06 a JDBC executeQuery is a SQL sink');
  ok(sql.confidence === 'exact_signature', 'S06 the JDBC sink is an exact signature match');
  ok(sql.resolved_api === 'java.sql.Statement.executeQuery', 'S06 resolved_api names the full JDK API');
  ok(sql.rule_ids.length >= 1, 'S06 the JDBC sink carries its rule id');

  const command = at(injection.candidates, commands, lines.exec);
  ok(command !== undefined && command.category === 'command', 'S08 Runtime.exec is a command sink');
  ok(command.confidence === 'exact_signature', 'S08 the command sink is an exact signature match');
  ok(command.resolved_api === 'java.lang.Runtime.exec', 'S08 resolved_api names java.lang.Runtime.exec');
}

// --- S10/S13/S16/S18: chains, subtypes, nested types and varargs resolve ----------------------
{
  const injection = await query({ vulnerability_type: 'injection', limit: 100 });
  ok(at(injection.candidates, getter, lines.getterLoad)?.confidence === 'exact_signature',
    'S10 a getter chain resolves without framework mapping');
  ok(at(injection.candidates, reloader, lines.subtypeLoad)?.confidence === 'exact_signature',
    'S13 an inherited match_subtypes method matches through proven ancestry');
  ok(at(injection.candidates, nested, lines.nestedLoad)?.confidence === 'exact_signature',
    'S16 a nested-type receiver resolves');
  ok(at(injection.candidates, varargs, lines.format)?.resolved_api === 'java.lang.String.format',
    'S18 a varargs signature resolves');
}

// --- S28: an offline dependency JAR drives resolution ------------------------------------------
{
  const injection = await query({ vulnerability_type: 'injection', limit: 100 });
  const touch = at(injection.candidates, fileUser, lines.fileTouch);
  ok(touch !== undefined && touch.category === 'path', 'S28 FileUtils.touch resolves from the fixture JAR');
  ok(touch.resolved_api === 'org.apache.commons.io.FileUtils.touch', 'S28 resolved_api names the JAR class');
  ok(touch.confidence === 'exact_signature', 'S28 the JAR signature matches exactly');
}

// --- S07: a parameter shadows the field, so the receiver uses the parameter's type --------------
{
  const injection = await query({ vulnerability_type: 'injection', limit: 100 });
  ok(at(injection.candidates, shadowField, lines.fieldSink) !== undefined,
    'S07 a java.sql.Statement field receiver is classified');
  ok(at(injection.candidates, shadowField, lines.shadowSink) === undefined,
    'S07 a shadowing app.db.Statement parameter is not misread as the field');
}

// --- S12/S22: same-simple-name and unproven calls stay unclassified navigation -----------------
{
  const byName = await query({ vulnerability_type: 'injection', limit: 100, function_name: 'executeQuery' });
  const classified = at(byName.candidates, jdbc, lines.jdbcExec);
  ok(classified !== undefined && classified.role === 'sink', 'S22 the proven JDK call is classified');
  const weak = at(byName.candidates, sameName, lines.sameNameQuery);
  ok(weak !== undefined && weak.role === 'unclassified', 'S12 a same-simple-name custom call is unclassified');
  ok(weak.rule_ids.length === 0 && weak.resolved_api === undefined, 'S12 it carries no rule id and no API');
  const injection = await query({ vulnerability_type: 'injection', limit: 100 });
  ok(at(injection.candidates, sameName, lines.sameNameQuery) === undefined,
    'S12 the custom Statement never appears in the ordinary category stream');
}

// --- S23: an explicit fully-qualified API excludes a proven-incompatible same-named call --------
{
  const byApi = await query({
    vulnerability_type: 'injection',
    limit: 100,
    function_name: 'java.sql.Statement.executeQuery',
  });
  ok(at(byApi.candidates, jdbc, lines.jdbcExec) !== undefined, 'S23 the real JDK API is returned');
  ok(
    at(byApi.candidates, sameName, lines.sameNameQuery) === undefined,
    'S23 a proven-different same-named call is excluded from the API query',
  );
}

// --- S19: a missing framework dependency but a proven receiver still classifies ----------------
{
  const ssrf = await query({ vulnerability_type: 'ssrf', limit: 100 });
  const rest = at(ssrf.candidates, webClient, lines.restTemplate);
  ok(rest !== undefined && rest.category === 'url_request', 'S19 RestTemplate is still an SSRF sink');
  ok(rest.confidence === 'context_supported', 'S19 it is a lower-priority context-supported match');
  ok(at(ssrf.candidates, webClient, lines.urlOpen)?.confidence === 'exact_signature',
    'S19 a real java.net.URL sink resolves exactly');
}

// --- S30: five concurrent queries share one snapshot and run the resolver once ------------------
{
  resetSecurityIndexCache();
  const wrapped = await mkdtemp(path.join(tmpdir(), 'shannon-jsec-java-'));
  const logFile = path.join(wrapped, 'java.log');
  const wrapper = path.join(wrapped, 'java');
  await writeFile(
    wrapper,
    `#!/usr/bin/env bash\nprintf '%s\\n' "$*" >> "${logFile}"\nexec "$(command -v java)" "$@"\n`,
    'utf8',
  );
  await chmod(wrapper, 0o755);
  process.env.JSEC_JAVA_LOG = logFile;
  const spied = { ...config, javaBin: wrapper };
  const fresh = await mkdtemp(path.join(tmpdir(), 'shannon-jsec-conc-'));
  await cp(fixture, fresh, { recursive: true });
  const results = await Promise.all(
    ['injection', 'xss', 'ssrf', 'auth', 'authz'].map((type) =>
      query({ vulnerability_type: type, limit: 20 }, fresh, spied),
    ),
  );
  ok(results.every((result) => result.status === 'complete'), 'S30 five concurrent queries all succeed');
  ok(new Set(results.map((result) => result.snapshot_id)).size === 1, 'S30 concurrent queries share a snapshot');
  const launches = (await readFile(logFile, 'utf8')).split('\n').filter((line) => line.includes('-jar')).length;
  ok(launches === 1, `S30 the resolver JVM starts exactly once (observed ${launches})`);
}

// --- S31: editing a source file invalidates the snapshot and rejects the old cursor -------------
{
  resetSecurityIndexCache();
  const before = await query({ vulnerability_type: 'injection', limit: 5 });
  const cursor = before.next_cursor;
  ok(typeof cursor === 'string', 'S31 the first page yields a cursor');
  const target = path.join(dir, jdbc);
  await writeFile(target, `${await readFile(target, 'utf8')}\n// edited for cache invalidation\n`, 'utf8');
  resetSecurityIndexCache();
  const after = await query({ vulnerability_type: 'injection', limit: 5 });
  ok(after.snapshot_id !== before.snapshot_id, 'S31 editing a source changes the snapshot id');
  const stale = await query({ vulnerability_type: 'injection', limit: 5, cursor });
  ok(stale.status === 'invalid_cursor', 'S31 an old cursor is rejected after the edit');
}

// --- S32: identical queries are stable and page boundaries do not repeat or skip ----------------
{
  resetSecurityIndexCache();
  const key = (candidate) => `${candidate.file}:${candidate.line}:${candidate.column}:${candidate.function}`;
  const first = await query({ vulnerability_type: 'injection', limit: 3 });
  const again = await query({ vulnerability_type: 'injection', limit: 3 });
  ok(
    first.candidates.map(key).join('|') === again.candidates.map(key).join('|'),
    'S32 the same query returns the same order',
  );
  ok(first.snapshot_id === again.snapshot_id, 'S32 the same inputs reuse one snapshot');
  if (first.has_more && first.next_cursor !== undefined) {
    const page2 = await query({ vulnerability_type: 'injection', limit: 3, cursor: first.next_cursor });
    const repeated = page2.candidates.filter((candidate) =>
      first.candidates.some((previous) => key(previous) === key(candidate)),
    );
    ok(repeated.length === 0, 'S32 the next page never repeats a previous candidate');
  } else {
    ok(first.candidates.length <= 3, 'S32 a single page stays within its limit');
  }
}

// --- S29: a missing resolver JAR degrades without restoring the old name-only noise -------------
{
  resetSecurityIndexCache();
  const broken = { ...config, symbolJarPath: path.join(dir, 'missing-resolver.jar') };
  const fresh = await mkdtemp(path.join(tmpdir(), 'shannon-jsec-nosym-'));
  await cp(fixture, fresh, { recursive: true });
  const result = await query({ vulnerability_type: 'injection', limit: 100 }, fresh, broken);
  ok(result.symbol_status === 'unavailable', 'S29 a missing JAR reports symbol_status=unavailable');
  ok(result.status === 'partial', 'S29 the scan degrades to partial but keeps Tree-sitter results');
  ok(result.stats.by_confidence.name_only === 0, 'S29 no name_only candidate reappears');
  ok(result.warnings.some((warning) => warning.includes('symbol resolver')), 'S29 the degradation is disclosed');
}

// --- S34: solver disabled is a clean, deterministic downgrade ----------------------------------
{
  const disabled = { ...config, symbolSolverEnabled: false };
  const result = await query({ vulnerability_type: 'injection', limit: 100 }, dir, disabled);
  ok(result.symbol_status === 'disabled', 'S34 solver disabled reports symbol_status=disabled');
  ok(result.status === 'complete', 'S34 the scan still completes from Tree-sitter evidence');
  ok(result.stats.by_confidence.name_only === 0, 'S34 name_only never returns to the main stream');
}

console.log(`java-security-symbol-resolver: ${checks} assertions passed`);
