/**
 * Offline fixture test for the Java source/sink candidate retriever.
 *
 * Run `pnpm --filter @shannon/worker build` first, then:
 *   node scripts/test-java-security-candidates.mjs
 *
 * The fixture repository under scripts/fixtures/java-security/repo is copied into a temporary
 * directory so the workspace cache never touches the checked-in fixtures. Assertions map onto the
 * acceptance cases in Shannon_Java_Source_Sink_Agent_Tool_开发实施文档.md (§6.4, §11.1, §11.2).
 */
import assert from 'node:assert/strict';
import { cp, mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  findSecurityCandidates,
  getSecurityIndex,
  loadRuleSet,
  loadSecurityCandidatesConfig,
  resetSecurityIndexCache,
} from '../apps/worker/dist/services/java-security/index.js';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const fixture = path.join(repoRoot, 'scripts', 'fixtures', 'java-security', 'repo');
const nonJavaFixture = path.join(repoRoot, 'scripts', 'fixtures', 'java-security', 'non-java');
const malformedFixture = path.join(repoRoot, 'scripts', 'fixtures', 'java-security', 'malformed');
const upstreamFixture = path.join(repoRoot, 'scripts', 'fixtures', 'java-security', 'upstream');
const shadow = 'src/main/java/app/ShadowUser.java';

const dir = await mkdtemp(path.join(tmpdir(), 'shannon-jsec-'));
await cp(fixture, dir, { recursive: true });
const nonJavaDir = await mkdtemp(path.join(tmpdir(), 'shannon-jsec-nonjava-'));
await cp(nonJavaFixture, nonJavaDir, { recursive: true });
const malformedDir = await mkdtemp(path.join(tmpdir(), 'shannon-jsec-malformed-'));
await cp(malformedFixture, malformedDir, { recursive: true });

async function lineOf(relative, needle) {
  const text = await readFile(path.join(dir, relative), 'utf8');
  const index = text.split('\n').findIndex((line) => line.includes(needle));
  assert.ok(index >= 0, `fixture ${relative} must contain ${needle}`);
  return index + 1;
}

function at(candidates, relative, line) {
  return candidates.find((candidate) => candidate.file.endsWith(relative) && candidate.line === line);
}

async function lineOfIn(baseDir, relative, needle) {
  const text = await readFile(path.join(baseDir, relative), 'utf8');
  const index = text.split('\n').findIndex((line) => line.includes(needle));
  assert.ok(index >= 0, `fixture ${relative} must contain ${needle}`);
  return index + 1;
}

const dao = 'src/main/java/app/UserDao.java';
const handler = 'src/main/java/app/Handler.java';
const ssrf = 'src/main/java/app/SsrfClient.java';

const lines = {
  sqlLiteral: await lineOf(dao, 'stmt.executeQuery("SELECT * FROM users")'),
  sqlConcat: await lineOf(dao, 'WHERE id=" + id'),
  sqlLocal: await lineOf(dao, 'stmt.executeQuery(sql)'),
  sqlFormatArg: await lineOf(dao, 'String.format("SELECT * FROM users WHERE id=%s", id)'),
  sqlSameName: await lineOf(dao, 'dao.executeQuery(input)'),
  sqlUnknown: await lineOf(dao, 'dao.executeSql(input)'),
  httpParamId: await lineOf(handler, 'request.getParameter("id")'),
  httpParamV: await lineOf(handler, 'request.getParameter("v")'),
  principal: await lineOf(handler, 'request.getUserPrincipal()'),
  isUserInRole: await lineOf(handler, 'boolean admin = request.isUserInRole("ADMIN")'),
  execDynamic: await lineOf(handler, 'exec("ping " + host)'),
  execConstant: await lineOf(handler, 'exec("ls")'),
  processBuilder: await lineOf(handler, 'new ProcessBuilder("ping", host).start()'),
  xssConstant: await lineOf(handler, 'out.write("<h1>Hello</h1>")'),
  xssDynamic: await lineOf(handler, 'out.write(v)'),
  formatConstant: await lineOf(handler, 'String.format("123", userInput)'),
  formatDynamic: await lineOf(handler, 'String.format("%s", userInput)'),
  formatUnknown: await lineOf(handler, 'String.format(dynamicFormat, userInput)'),
  hasRole: await lineOf(handler, 'security.hasRole("ADMIN")'),
  urlCtor: await lineOf(ssrf, 'new URL(target).openConnection()'),
  restTemplate: await lineOf(ssrf, 'restTemplate.getForObject(target, String.class)'),
};

// This legacy recall test drives the Tree-sitter evidence path deterministically, so it disables the
// optional JavaParser/Symbol-Solver pass; real type resolution is covered separately by
// scripts/test-java-security-symbol-resolver.mjs. With the solver off the snapshot reports
// symbol_status=disabled and the overall scan status is unchanged.
process.env.SHANNON_SECURITY_CANDIDATES_SYMBOL_SOLVER_ENABLED = 'false';
const config = loadSecurityCandidatesConfig();
const query = (input) => findSecurityCandidates(input, { sourceDir: dir, config });

let checks = 0;
const ok = (condition, message) => {
  assert.ok(condition, message);
  checks += 1;
};

// --- §6.4 / §11.1: SQL -----------------------------------------------------------------------
{
  const injection = await query({ vulnerability_type: 'injection', limit: 100 });
  ok(injection.status === 'complete', 'injection recall status is complete');
  ok(injection.stats.matched_before_filter >= injection.returned, 'matched count covers returned count');
  ok(at(injection.candidates, dao, lines.sqlLiteral) === undefined, 'fully constant SQL is filtered');
  const concat = at(injection.candidates, dao, lines.sqlConcat);
  ok(concat !== undefined, 'SQL concatenated with a parameter is retained');
  ok(concat.role === 'sink' && concat.category === 'sql', 'concatenated SQL is a sql sink');
  ok(concat.constant_state === 'dynamic', 'concatenated SQL is dynamic');
  ok(at(injection.candidates, dao, lines.sqlLocal) === undefined, 'single-assignment literal local passed to SQL is filtered');
  const formatted = at(injection.candidates, dao, lines.sqlFormatArg);
  ok(formatted !== undefined, 'String.format-derived SQL is retained as a transform');
  ok(
    injection.stats.filtered_constant >= 1,
    'at least one constant candidate was filtered',
  );
}

// --- §11.1: command --------------------------------------------------------------------------
{
  const injection = await query({ vulnerability_type: 'injection', limit: 100 });
  const exec = at(injection.candidates, handler, lines.execDynamic);
  ok(exec !== undefined && exec.category === 'command', 'dynamic command is retained');
  ok(at(injection.candidates, handler, lines.execConstant) === undefined, 'fully constant command is filtered');
  const pb = at(injection.candidates, handler, lines.processBuilder);
  ok(pb !== undefined && pb.category === 'command', 'ProcessBuilder construction is retained');
}

// --- §11.1: sources / XSS / SSRF / auth / authz ---------------------------------------------
{
  const injection = await query({ vulnerability_type: 'injection', limit: 100 });
  const source = at(injection.candidates, handler, lines.httpParamId);
  ok(source !== undefined && source.role === 'source', 'getParameter is a source even with a fixed key');
  ok(source.constant_state === 'not_applicable', 'source is never constant-filtered');

  const xss = await query({ vulnerability_type: 'xss', limit: 100 });
  ok(at(xss.candidates, handler, lines.xssConstant) === undefined, 'fixed HTML output is filtered');
  const xssDynamic = at(xss.candidates, handler, lines.xssDynamic);
  ok(xssDynamic !== undefined && xssDynamic.role === 'sink', 'dynamic output is retained');

  const ssrfResult = await query({ vulnerability_type: 'ssrf', limit: 100 });
  ok(at(ssrfResult.candidates, ssrf, lines.urlCtor) !== undefined, 'new URL(target) is an SSRF sink');
  ok(at(ssrfResult.candidates, ssrf, lines.restTemplate) !== undefined, 'RestTemplate call is an SSRF sink');

  const auth = await query({ vulnerability_type: 'auth', limit: 100 });
  ok(at(auth.candidates, handler, lines.principal) !== undefined, 'getUserPrincipal is an auth source');

  const authz = await query({ vulnerability_type: 'authz', limit: 100 });
  const role = at(authz.candidates, handler, lines.isUserInRole);
  ok(role !== undefined && role.role === 'security_boundary', 'isUserInRole is an authz boundary');
  // §6.1: a method-name-only rule (no package/class) can no longer classify an unproven receiver;
  // it must stay reachable as unclassified navigation instead of being dropped.
  const named = at(authz.candidates, handler, lines.hasRole);
  ok(named === undefined, 'a method-name-only rule no longer classifies an unproven receiver');
  const namedNav = await query({ vulnerability_type: 'authz', limit: 100, function_name: 'hasRole' });
  const navHit = at(namedNav.candidates, handler, lines.hasRole);
  ok(navHit !== undefined && navHit.role === 'unclassified', 'hasRole stays reachable as unclassified navigation');
  ok(navHit.rule_ids.length === 0 && navHit.confidence === 'name_only', 'hasRole navigation carries no rule ids');
}

// --- §6.4: String.format transform -----------------------------------------------------------
{
  const injection = await query({ vulnerability_type: 'injection', limit: 100 });
  ok(at(injection.candidates, handler, lines.formatConstant) === undefined, 'format with no referenced arg is filtered');
  const fmtDynamic = at(injection.candidates, handler, lines.formatDynamic);
  ok(fmtDynamic !== undefined && fmtDynamic.role === 'transform', 'format referencing a dynamic arg is retained');
  ok(fmtDynamic.constant_state === 'dynamic', 'format referencing a dynamic arg is dynamic');
  ok(at(injection.candidates, handler, lines.formatUnknown) !== undefined, 'runtime format string is retained');
}

// --- §11.1: function-name search -------------------------------------------------------------
{
  const byName = await query({ vulnerability_type: 'injection', limit: 100, function_name: 'executeQuery' });
  const strong = at(byName.candidates, dao, lines.sqlConcat);
  ok(strong !== undefined && strong.role === 'sink', 'type-resolved same-name call is a classified sink');
  ok(strong.resolved_api === 'java.sql.Statement.executeQuery', 'resolved_api names the full API');
  const weak = at(byName.candidates, dao, lines.sqlSameName);
  ok(weak !== undefined && weak.role === 'unclassified', 'unproven same-name call is unclassified');
  ok(weak.confidence === 'name_only' && weak.rule_ids.length === 0, 'unclassified match carries no rule ids');

  const custom = await query({ vulnerability_type: 'injection', limit: 100, function_name: 'executeSql' });
  const customHit = at(custom.candidates, dao, lines.sqlUnknown);
  ok(customHit !== undefined && customHit.role === 'unclassified', 'dictionary-absent method is unclassified');
  ok(customHit.confidence === 'name_only', 'dictionary-absent method is name_only');
}

// --- §7 / §11.1: deterministic pagination ----------------------------------------------------
{
  const full = await query({ vulnerability_type: 'injection', limit: 100 });
  const pageIds = [];
  let cursor;
  let guard = 0;
  for (;;) {
    const page = await query({ vulnerability_type: 'injection', limit: 3, ...(cursor ? { cursor } : {}) });
    assert.equal(page.status, 'complete');
    for (const candidate of page.candidates) pageIds.push(candidate.id);
    if (!page.has_more) break;
    cursor = page.next_cursor;
    guard += 1;
    assert.ok(guard < 100, 'pagination terminates');
  }
  ok(pageIds.length === full.candidates.length, 'paged traversal returns every candidate');
  ok(new Set(pageIds).size === pageIds.length, 'paged traversal never repeats a candidate');
  ok(
    JSON.stringify(pageIds) === JSON.stringify(full.candidates.map((c) => c.id)),
    'paged order matches the deterministic full order',
  );

  const first = await query({ vulnerability_type: 'injection', limit: 3 });
  const tampered = `${first.next_cursor.slice(0, -1)}${first.next_cursor.endsWith('A') ? 'B' : 'A'}`;
  const invalid = await query({ vulnerability_type: 'injection', limit: 3, cursor: tampered });
  ok(invalid.status === 'invalid_cursor', 'a mismatched cursor is rejected explicitly');
}

// --- §8: single-flight + cache reuse ---------------------------------------------------------
{
  resetSecurityIndexCache();
  const fresh = await mkdtemp(path.join(tmpdir(), 'shannon-jsec-conc-'));
  await cp(fixture, fresh, { recursive: true });
  const results = await Promise.all(
    Array.from({ length: 5 }, () => findSecurityCandidates({ vulnerability_type: 'injection', limit: 5 }, { sourceDir: fresh, config })),
  );
  ok(results.every((result) => result.status === 'complete'), '5 concurrent first requests all succeed');
  const ids = new Set(results.map((result) => result.snapshot_id));
  ok(ids.size === 1, 'concurrent requests share one snapshot');

  const firstHandle = await getSecurityIndex(fresh, config);
  const secondHandle = await getSecurityIndex(fresh, config);
  ok(firstHandle.index.snapshotId === secondHandle.index.snapshotId, 'index snapshot is stable');
}

// --- §11.2: non-Java project falls back cleanly ----------------------------------------------
{
  const result = await findSecurityCandidates({ vulnerability_type: 'injection', limit: 10 }, { sourceDir: nonJavaDir, config });
  ok(result.status === 'complete', 'non-Java project returns complete');
  ok(result.returned === 0 && result.candidates.length === 0, 'non-Java project returns no candidates');
  ok(result.stats.files_scanned === 0, 'non-Java project scans zero Java files');
}

// --- §5.3 / §11.3: MyBatis XML coverage gap is always disclosed --------------------------------
{
  const fresh = await findSecurityCandidates({ vulnerability_type: 'injection', limit: 5 }, { sourceDir: dir, config });
  const hasGap = (result) => result.warnings.some((warning) => warning.includes('MyBatis'));
  ok(hasGap(fresh), 'a cold query discloses the MyBatis XML coverage gap');

  const handle = await getSecurityIndex(dir, config);
  ok(handle.fromCache, 'the second index request is served from cache');
  ok(
    handle.warnings.some((warning) => warning.includes('MyBatis')),
    'a cache hit still discloses the MyBatis XML coverage gap',
  );
}

// --- §11.1: file errors degrade to partial without blocking the caller -----------------------
{
  const result = await findSecurityCandidates(
    { vulnerability_type: 'injection', limit: 10 },
    { sourceDir: malformedDir, config },
  );
  ok(result.status === 'partial', 'an unparsable file yields partial, not complete');
  ok(result.stats.parse_errors >= 1, 'the count of unparsable files is disclosed');
  ok(result.warnings.some((warning) => warning.includes('failed to parse')), 'the parser failure is disclosed');
}

// --- §12: disable switch ---------------------------------------------------------------------
{
  const disabled = await findSecurityCandidates(
    { vulnerability_type: 'injection', limit: 10 },
    { sourceDir: dir, config: { ...config, enabled: false } },
  );
  ok(disabled.status === 'unavailable', 'disabled feature returns unavailable');
  ok(disabled.candidates.length === 0, 'disabled feature returns no candidates');
}

// --- tool artifact: the full page is written to scratchpad, never lost to the inline cap -------
{
  const { createSecurityCandidatesTool, SECURITY_CANDIDATES_RESULTS_SUBDIR } = await import(
    '../apps/worker/dist/ai/pi/security-candidates-tool.js'
  );
  const toolDir = await mkdtemp(path.join(tmpdir(), 'shannon-jsec-tool-'));
  await cp(fixture, toolDir, { recursive: true });
  const tool = createSecurityCandidatesTool(toolDir);

  const direct = await query({ vulnerability_type: 'injection', limit: 100 });
  ok(direct.returned > 8, 'fixture page is larger than the inline preview');

  const result = await tool.execute('call-1', { vulnerability_type: 'injection', limit: 100 });
  const inline = result.content[0].text;
  ok(result.details?.results_file !== undefined, 'tool reports a results_file path');
  ok(
    result.details.results_file.startsWith(`${SECURITY_CANDIDATES_RESULTS_SUBDIR}/`),
    'results_file is a scratchpad-relative POSIX path',
  );
  const artifact = await readFile(path.join(toolDir, result.details.results_file), 'utf8');
  const artifactCandidates = (artifact.match(/^- /gm) ?? []).length;
  ok(artifactCandidates === direct.returned, 'the artifact lists every candidate on the page');
  ok(artifact.includes('status=complete'), 'the artifact keeps the header line');
  ok(!inline.includes('…(truncated)'), 'inline text is not truncated when the artifact is written');
  // The inline preview is capped to a fixed number of classified candidates; the artifact holds all.
  const inlineClassified = inline
    .split('\n')
    .filter((line) => line.startsWith('- ') && !line.includes('[unclassified')).length;
  ok(inlineClassified === Math.min(direct.returned, 8), 'inline preview caps the classified list');
  ok(artifactCandidates > inlineClassified, 'the artifact carries candidates cut from the inline preview');
  ok(inline.includes('results_file='), 'inline text points at the artifact');
  ok(inline.includes('hint:'), 'inline text tells the agent to read the artifact');
  ok(
    inline.includes(`…(+${direct.returned - 8} more candidate`),
    'inline preview discloses how many candidates live only in the artifact',
  );

  // A page far larger than the inline cap still lands whole in the file.
  const wide = await findSecurityCandidates({ vulnerability_type: 'xss', limit: 100 }, { sourceDir: toolDir, config });
  const wideTool = await tool.execute('call-2', { vulnerability_type: 'xss', limit: 100 });
  const wideArtifact = await readFile(path.join(toolDir, wideTool.details.results_file), 'utf8');
  ok(
    (wideArtifact.match(/^- /gm) ?? []).length === wide.returned,
    'a second query writes its own full artifact',
  );
  ok(wideTool.details.results_file !== result.details.results_file, 'each query page uses a distinct artifact name');

  // Unwritable artifact directory degrades to the capped inline list, never to an error.
  const blocker = path.join(toolDir, 'not-a-directory');
  await writeFile(blocker, 'x');
  const fallbackTool = createSecurityCandidatesTool(toolDir, { outputDir: blocker });
  const fallback = await fallbackTool.execute('call-3', { vulnerability_type: 'injection', limit: 100 });
  ok(
    fallback.details !== undefined && fallback.details.results_file === undefined,
    'a failed artifact write reports no results_file',
  );
  ok(
    fallback.content[0].text.includes('failed to write full result artifact'),
    'a failed artifact write is disclosed in the inline warnings',
  );
  ok(
    (fallback.content[0].text.match(/^- /gm) ?? []).length === direct.returned,
    'the inline fallback still lists every candidate that fits the inline cap',
  );
}


// --- T19: original constant filtering behaviour does not regress -------------------------------
{
  const injection = await query({ vulnerability_type: 'injection', limit: 100 });
  ok(at(injection.candidates, dao, lines.sqlLiteral) === undefined, 'T19 constant SQL is still filtered');
  ok(at(injection.candidates, dao, lines.sqlConcat) !== undefined, 'T19 dynamic SQL is retained');
  ok(at(injection.candidates, dao, lines.sqlFormatArg) !== undefined, 'T19 format-derived SQL is retained');
  ok(injection.stats.filtered_constant >= 1, 'T19 the constant count is non-zero');
}

// --- T20: constant sources / authz roles / complex SSRF are never dropped ----------------------
{
  const injection = await query({ vulnerability_type: 'injection', limit: 100 });
  const fixedKeySource = at(injection.candidates, handler, lines.httpParamId);
  ok(fixedKeySource !== undefined && fixedKeySource.role === 'source', 'T20 a source with a fixed key is kept');
  ok(fixedKeySource.constant_state === 'not_applicable', 'T20 a source is never constant-filtered');
  const authz = await query({ vulnerability_type: 'authz', limit: 100 });
  const fixedRole = at(authz.candidates, handler, lines.isUserInRole);
  ok(fixedRole !== undefined && fixedRole.role === 'security_boundary', 'T20 a fixed-role authz boundary is kept');
  const ssrfResult = await query({ vulnerability_type: 'ssrf', limit: 100 });
  ok(at(ssrfResult.candidates, ssrf, lines.restTemplate) !== undefined, 'T20 a complex SSRF sink is kept');
}

// --- T21: real upstream rules resolve without a function_name hint -----------------------------
{
  const upstreamDir = await mkdtemp(path.join(tmpdir(), 'shannon-jsec-upstream-'));
  await cp(upstreamFixture, upstreamDir, { recursive: true });
  const codeqlFile = 'src/main/java/app/CodeqlApis.java';
  const taieFile = 'src/main/java/app/TaieApis.java';
  const injection = await findSecurityCandidates({ vulnerability_type: 'injection', limit: 100 }, { sourceDir: upstreamDir, config });
  const sinkLines = [
    await lineOfIn(upstreamDir, codeqlFile, 'loader.getResourceAsStream(name)'),
    await lineOfIn(upstreamDir, codeqlFile, 'module.getResourceAsStream(name)'),
    await lineOfIn(upstreamDir, codeqlFile, 'FileUtils.touch(target)'),
  ];
  for (const line of sinkLines) {
    const candidate = at(injection.candidates, codeqlFile, line);
    ok(candidate !== undefined, `T21 CodeQL upstream rule resolves ${codeqlFile}:${line}`);
    ok(candidate.category === 'path', 'T21 the CodeQL sink is classified as path');
  }
  const sourceLines = [
    await lineOfIn(upstreamDir, taieFile, 'cookie.getComment()'),
    await lineOfIn(upstreamDir, taieFile, 'packet.getSocketAddress()'),
    await lineOfIn(upstreamDir, taieFile, 'wrapper.getParameterValues("a")'),
  ];
  for (const line of sourceLines) {
    const candidate = at(injection.candidates, taieFile, line);
    ok(candidate !== undefined && candidate.role === 'source', `T21 Tai-e upstream rule resolves ${taieFile}:${line}`);
    ok(candidate.category === 'remote_input', 'T21 the Tai-e source is classified as remote_input');
  }
  const xss = await findSecurityCandidates({ vulnerability_type: 'xss', limit: 100 }, { sourceDir: upstreamDir, config });
  ok(at(xss.candidates, taieFile, sourceLines[0]) !== undefined, 'T21 a remote source also surfaces under xss');
}

// --- T04 (updated): a match_subtypes rule must not classify an unproven receiver ----------------
// §6.1 / §11.1: without positive inheritance evidence a same-simple-name call is no longer admitted
// to the ordinary main stream as a name_only match; it stays reachable as unclassified navigation
// that carries no rule ids and is never promoted to a proven API.
{
  const loaderLine = await lineOf(shadow, 'loader.getResourceAsStream(name)');
  const injection = await query({ vulnerability_type: 'injection', limit: 100 });
  ok(at(injection.candidates, shadow, loaderLine) === undefined, 'T04 name_only never pollutes the class stream');
  const byName = await query({ vulnerability_type: 'injection', limit: 100, function_name: 'getResourceAsStream' });
  const nav = at(byName.candidates, shadow, loaderLine);
  ok(nav !== undefined, 'T04 the same-simple-name call stays reachable for a function_name query');
  ok(nav.role === 'unclassified' && nav.rule_ids.length === 0, 'T04 the navigable match carries no rule ids');
  ok(nav.confidence === 'name_only' && nav.resolved_api === undefined, 'T04 it is never promoted to a proven API');
}

// --- T18: a same-named custom type is not promoted to a known API ------------------------------
{
  const statementLine = await lineOf(shadow, 'stmt.executeQuery(input)');
  const byName = await query({ vulnerability_type: 'injection', limit: 100, function_name: 'executeQuery' });
  const shadowed = at(byName.candidates, shadow, statementLine);
  ok(shadowed !== undefined, 'T18 the same-named custom call is reported for a function_name query');
  ok(shadowed.role === 'unclassified' && shadowed.rule_ids.length === 0, 'T18 it matches no rule');
  ok(shadowed.resolved_api === undefined, 'T18 it is not claimed as java.sql.Statement.executeQuery');
}

// --- T22: all five categories paginate with no duplicate or loss, twice ------------------------
{
  for (const type of ['injection', 'xss', 'ssrf', 'auth', 'authz']) {
    const full = await query({ vulnerability_type: type, limit: 100 });
    const walk = async () => {
      const ids = [];
      let cursor;
      let guard = 0;
      for (;;) {
        const page = await query({ vulnerability_type: type, limit: 2, ...(cursor ? { cursor } : {}) });
        assert.equal(page.status, 'complete', `${type} page status`);
        assert.equal(page.returned, page.candidates.length, `${type} page has no silent truncation`);
        for (const candidate of page.candidates) ids.push(candidate.id);
        if (!page.has_more) return ids;
        cursor = page.next_cursor;
        guard += 1;
        assert.ok(guard < 100, `${type} pagination terminates`);
      }
    };
    const first = await walk();
    const second = await walk();
    ok(first.length === full.candidates.length, `T22 ${type} pagination visits every candidate`);
    ok(new Set(first).size === first.length, `T22 ${type} pagination never repeats`);
    ok(JSON.stringify(first) === JSON.stringify(full.candidates.map((c) => c.id)), `T22 ${type} paged order matches`);
    ok(JSON.stringify(first) === JSON.stringify(second), `T22 ${type} repeated paging is stable`);
  }
}

// --- T23: the cursor binds the rule hash and rejects a stale one -------------------------------
{
  const owner = loadRuleSet();
  const first = await query({ vulnerability_type: 'injection', limit: 3 });
  ok(first.rule_hash === owner.hash, 'T23 the result carries the live rule hash');
  ok(first.rule_version === owner.version, 'T23 the result carries the live rule version');
  ok(first.timings !== undefined && first.timings.scan_ms >= 0, 'T23 timings are reported');
  assert.ok(first.next_cursor !== undefined, 'fixture must have more than one page');
  const decoded = JSON.parse(Buffer.from(first.next_cursor, 'base64url').toString('utf8'));
  ok(decoded.r === owner.hash, 'T23 the cursor encodes the live rule hash');
  const staleRule = Buffer.from(JSON.stringify({ ...decoded, r: 'f'.repeat(64) }), 'utf8').toString('base64url');
  const staleResult = await query({ vulnerability_type: 'injection', limit: 3, cursor: staleRule });
  ok(staleResult.status === 'invalid_cursor', 'T23 a cursor from another rule hash is rejected');
  const staleSnapshot = Buffer.from(JSON.stringify({ ...decoded, s: 'snapshot-that-never-existed' }), 'utf8').toString('base64url');
  const staleSnapshotResult = await query({ vulnerability_type: 'injection', limit: 3, cursor: staleSnapshot });
  ok(staleSnapshotResult.status === 'invalid_cursor', 'T23 a cursor from another snapshot is rejected');
}

// --- T29-T31: automatic sub-agent prefetch (find_security_candidates is mandatory) -------------
{
  const { createSecurityCandidatesPrefetch, resolveSecurityCandidateTypes, SECURITY_CANDIDATES_RESULTS_SUBDIR } =
    await import('../apps/worker/dist/ai/pi/security-candidates-tool.js');

  // T29: role keywords resolve to the classes the sub-agent is expected to care about.
  ok(
    JSON.stringify(resolveSecurityCandidateTypes('SSRF external request tracer')) === JSON.stringify(['ssrf']),
    'T29 an SSRF tracer resolves to ssrf only',
  );
  ok(
    JSON.stringify(resolveSecurityCandidateTypes('xss and injection sink hunter')) ===
      JSON.stringify(['injection', 'xss']),
    'T29 an XSS/injection sink hunter resolves to injection and xss',
  );
  ok(
    JSON.stringify(
      resolveSecurityCandidateTypes(
        'security pattern hunter\nFind authentication flows, JWT handling, OAuth, RBAC and permission validators',
      ),
    ) === JSON.stringify(['auth', 'authz']),
    'T29 a security pattern hunter resolves to auth and authz',
  );
  ok(
    JSON.stringify(resolveSecurityCandidateTypes('authorization checker')) === JSON.stringify(['authz']),
    'T29 "authorization" never falls back to the bare auth pattern',
  );
  ok(
    JSON.stringify(resolveSecurityCandidateTypes('architecture scanner')) ===
      JSON.stringify(['injection', 'xss', 'ssrf', 'auth', 'authz']),
    'T29 a role with no vulnerability keyword prefetches every class (never skipped)',
  );

  // T30: the prefetch runs the tool, writes artifacts, and injects a compact block.
  const events = [];
  const prefetch = createSecurityCandidatesPrefetch(dir, {
    context: { run_id: 'run-1', stage: 'pre-recon' },
    log: (event) => events.push(event),
  });
  const ssrfBlock = await prefetch({ description: 'SSRF external request tracer', prompt: 'Trace all outbound requests.' });
  ok(typeof ssrfBlock === 'string' && ssrfBlock.includes('<security_candidates>'), 'T30 a Java sub-agent gets an injected block');
  ok(ssrfBlock.includes(`${SECURITY_CANDIDATES_RESULTS_SUBDIR}/ssrf.txt`), 'T30 the block points at the ssrf results_file');
  ok(ssrfBlock.includes('results_file='), 'T30 the block carries the tool result, not a re-derivation');
  ok(!ssrfBlock.includes('rule_version='), 'T30 the model-facing block never leaks the §9 rule identity');
  ok(!ssrfBlock.includes('snapshot_id='), 'T30 the model-facing block never leaks the §9 snapshot id');
  ok(
    !ssrfBlock.includes('unresolved_preview') && !ssrfBlock.includes('[unclassified/name_only]'),
    'T30 the prefetch never injects the unresolved navigation body (only counts/paths)',
  );
  ok(events.length === 1 && events[0].event === 'security_candidates_call', 'T30 the prefetch emits one §9 call record');
  ok(events[0].query_type === 'ssrf' && events[0].stage === 'pre-recon' && events[0].run_id === 'run-1', 'T30 the call record carries the prefetch context');
  const ssrfArtifact = await readFile(path.join(dir, `${SECURITY_CANDIDATES_RESULTS_SUBDIR}/ssrf.txt`), 'utf8');
  ok(ssrfArtifact.includes('status='), 'T30 the prefetched artifact is the same full page the tool writes');

  const broadBlock = await prefetch({ description: 'architecture scanner', prompt: 'Map the tech stack.' });
  // Count only the primary results_file, never the navigation-only unresolved_results_file.
  const broadFiles = broadBlock.match(/\bresults_file=/g) ?? [];
  ok(broadFiles.length === 5, 'T30 a keyword-less role prefetches all five classes');

  // T31: the disable switch turns the prefetch into a no-op.
  const previous = process.env.SHANNON_SECURITY_CANDIDATES_ENABLED;
  process.env.SHANNON_SECURITY_CANDIDATES_ENABLED = 'false';
  try {
    const disabledPrefetch = createSecurityCandidatesPrefetch(dir);
    const disabledBlock = await disabledPrefetch({ description: 'xss hunter', prompt: 'Find XSS.' });
    ok(disabledBlock === undefined, 'T31 a disabled feature prefetches nothing');
  } finally {
    if (previous === undefined) delete process.env.SHANNON_SECURITY_CANDIDATES_ENABLED;
    else process.env.SHANNON_SECURITY_CANDIDATES_ENABLED = previous;
  }
}

// --- T26: the disable switch keeps the original workflow ----------------------------------------
{
  const disabled = await findSecurityCandidates(
    { vulnerability_type: 'injection', limit: 10 },
    { sourceDir: dir, config: { ...config, enabled: false } },
  );
  ok(disabled.status === 'unavailable', 'T26 a disabled tool stays unavailable');
  ok(disabled.returned === 0 && disabled.candidates.length === 0, 'T26 a disabled tool returns nothing');
  ok(disabled.stats.files_scanned === 0, 'T26 a disabled tool does not build an index');
}

// --- T28: concurrent calls over the expanded rule set ------------------------------------------
{
  resetSecurityIndexCache();
  const widened = await mkdtemp(path.join(tmpdir(), 'shannon-jsec-wide-'));
  await cp(fixture, widened, { recursive: true });
  const types = ['injection', 'xss', 'ssrf', 'auth', 'authz'];
  const results = await Promise.all(
    Array.from({ length: 10 }, (_, index) =>
      findSecurityCandidates({ vulnerability_type: types[index % types.length], limit: 100 }, { sourceDir: widened, config }),
    ),
  );
  ok(results.every((result) => result.status === 'complete'), 'T28 concurrent mixed-category calls all succeed');
  ok(results.every((result) => result.returned === result.candidates.length), 'T28 no silent truncation under concurrency');
  ok(new Set(results.map((result) => result.snapshot_id)).size === 1, 'T28 concurrent calls share one snapshot');
  const sequential = await findSecurityCandidates({ vulnerability_type: 'injection', limit: 100 }, { sourceDir: widened, config });
  const concurrentInjection = results.find((result) => result.vulnerability_type === 'injection');
  ok(
    JSON.stringify(concurrentInjection.candidates.map((c) => c.id)) === JSON.stringify(sequential.candidates.map((c) => c.id)),
    'T28 concurrent results match the sequential result',
  );
}

console.log(`java-security-candidates: ${checks} assertions passed`);
