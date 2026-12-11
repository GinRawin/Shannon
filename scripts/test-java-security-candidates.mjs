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
import { access, chmod, cp, mkdir, mkdtemp, readFile, rm, symlink, writeFile } from 'node:fs/promises';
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

const mapperXml = 'src/main/resources/mapper/UserMapper.xml';
const commentXml = 'src/main/resources/mapper/CommentMapper.xml';
const nonMapperXml = 'src/main/resources/application.xml';

async function lineOfXml(baseDir, relative, needle) {
  const text = await readFile(path.join(baseDir, relative), 'utf8');
  const index = text.split(/\r\n|\r|\n/).findIndex((line) => line.includes(needle));
  assert.ok(index >= 0, `fixture ${relative} must contain ${needle}`);
  return index + 1;
}

function xmlCandidatesOf(candidates, { expr, statementId, statementType } = {}) {
  return candidates.filter(
    (c) =>
      c.candidate_source === 'mybatis_xml' &&
      (expr === undefined || c.placeholder_expression === expr) &&
      (statementId === undefined || c.statement_id === statementId) &&
      (statementType === undefined || c.statement_type === statementType),
  );
}

function xmlCandidate(candidates, filter = {}) {
  return xmlCandidatesOf(candidates, filter)[0];
}

/** A candidate's (line, column) must point at the `$` of `${...}` in the *raw* file, including CRLF. */
async function assertXmlPosition(baseDir, candidate, relative) {
  const text = await readFile(path.join(baseDir, relative), 'utf8');
  const lineText = text.split(/\r\n|\r|\n/)[candidate.line - 1];
  assert.ok(lineText !== undefined, `line ${candidate.line} of ${relative} must exist`);
  assert.equal(
    lineText[candidate.column - 1],
    '$',
    `candidate position ${relative}:${candidate.line}:${candidate.column} must be the start of ${candidate.placeholder_expression}`,
  );
}

async function pathExists(target) {
  try {
    await access(target);
    return true;
  } catch {
    return false;
  }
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

// --- MyBatis Mapper XML is now scanned (no stale coverage-gap warning) -------------------------
{
  const fresh = await findSecurityCandidates({ vulnerability_type: 'injection', limit: 5 }, { sourceDir: dir, config });
  const stale = (result) =>
    result.warnings.some((warning) => warning.includes('MyBatis') && /not enabled|not scanned|not supported/u.test(warning));
  ok(!stale(fresh), 'a cold query emits no "MyBatis XML not scanned" warning');

  const handle = await getSecurityIndex(dir, config);
  ok(handle.fromCache, 'the second index request is served from cache');
  ok(!stale(handle), 'a cache hit emits no stale MyBatis coverage-gap warning');
}

// --- T-XML-01..T-XML-16: MyBatis Mapper XML ${...} sinks ----------------------------------------
{
  const injection = await query({ vulnerability_type: 'injection', limit: 100 });
  const xml = xmlCandidatesOf(injection.candidates);
  ok(xml.length === 12, 'T-XML UserMapper produces 12 ${...} injection sinks');
  ok(injection.stats.mybatis_xml_candidates === 12, 'T-XML stats report 12 de-duplicated XML candidates');
  ok(injection.stats.mybatis_mapper_files === 2, 'T-XML stats report exactly 2 MyBatis mapper files');
  ok(injection.stats.mybatis_xml_files_scanned === 3, 'T-XML stats report all 3 checked XML files');
  ok(injection.stats.mybatis_xml_parse_errors === 0, 'T-XML fixtures parse without error');

  // T-XML-01 <select>
  const sel = xmlCandidate(injection.candidates, { expr: '${column}', statementId: 'searchUsers' });
  ok(sel !== undefined && sel.category === 'sql' && sel.role === 'sink' && sel.confidence === 'structural', 'T-XML-01 select ${column} is a structural sql sink');
  ok(sel.mapper_namespace === 'com.example.mapper.UserMapper' && sel.statement_type === 'select', 'T-XML-01 keeps namespace and statement type');
  ok(sel.function === 'com.example.mapper.UserMapper.searchUsers' && sel.containing_symbol === sel.function, 'T-XML-01 function is namespace.statementId');
  ok(sel.constant_state === 'unknown' && sel.rule_ids.length === 0, 'T-XML-01 has unknown constant state and no rule ids');
  ok(sel.reason.includes('${column}') && sel.reason.includes('PreparedStatement') && sel.reason.includes('not been analyzed'), 'T-XML-01 reason states string substitution without claiming SQLi');
  await assertXmlPosition(dir, sel, mapperXml);

  // T-XML-02 <insert>
  const ins = xmlCandidate(injection.candidates, { expr: '${table}', statementId: 'insertUser' });
  ok(ins !== undefined && ins.statement_type === 'insert', 'T-XML-02 insert ${table} is a sink');

  // T-XML-03 <update>
  const upd = xmlCandidate(injection.candidates, { expr: '${column}', statementId: 'updateUser' });
  ok(upd !== undefined && upd.statement_type === 'update', 'T-XML-03 update ${column} is a sink');

  // T-XML-04 <delete>
  const del = xmlCandidate(injection.candidates, { expr: '${condition}', statementId: 'deleteUser' });
  ok(del !== undefined && del.statement_type === 'delete', 'T-XML-04 delete ${condition} is a sink');

  // T-XML-05 <sql> fragment with two placeholders
  const frag = xmlCandidatesOf(injection.candidates, { expr: '${alias}', statementId: 'userColumns' });
  ok(frag.length === 2 && frag.every((c) => c.statement_type === 'sql_fragment'), 'T-XML-05 <sql> fragment yields two ${alias} sinks');
  ok(frag[0].column !== frag[1].column, 'T-XML-05 the two fragment placeholders keep distinct columns');

  // T-XML-06 <if>
  ok(xmlCandidate(injection.candidates, { expr: '${name}', statementId: 'findByCondition' }) !== undefined, 'T-XML-06 ${name} inside <if> is a sink');

  // T-XML-07 <foreach>
  ok(xmlCandidate(injection.candidates, { expr: '${id}', statementId: 'findByCondition' }) !== undefined, 'T-XML-07 ${id} inside <foreach> is a sink');

  // T-XML-08 CDATA
  const cdata = xmlCandidate(injection.candidates, { expr: '${id}', statementId: 'cdataUser' });
  ok(cdata !== undefined, 'T-XML-08 CDATA ${id} is a sink');
  await assertXmlPosition(dir, cdata, mapperXml);

  // T-XML-09 two placeholders in one text node
  const two = xmlCandidatesOf(injection.candidates, { statementId: 'searchByColumns' });
  ok(two.length === 2 && two[0].line === two[1].line, 'T-XML-09 one text node with two ${} yields two same-line sinks');

  // T-XML-10 nested <selectKey>
  const sk = xmlCandidate(injection.candidates, { expr: '${seq}', statementType: 'selectKey' });
  ok(sk !== undefined && sk.statement_id === 'insertUser', 'T-XML-10 <selectKey> ${seq} links to the outer insert id');

  // T-XML-11 #{...} is never a sink
  ok(xml.every((c) => !c.placeholder_expression.includes('#{')), 'T-XML-11 #{...} is never a ${...} sink');
  ok(xmlCandidatesOf(injection.candidates, { expr: '#{value}' }).length === 0, 'T-XML-11 #{value} produces no candidate');

  // T-XML-12..16 comment / attribute / include refid / resultMap / non-Mapper XML
  ok(
    injection.candidates.every((c) => !(c.candidate_source === 'mybatis_xml' && c.file.endsWith(commentXml))),
    'T-XML-12/13/14/16 comment, attribute, <include refid> and <resultMap> produce no XML sink',
  );
  ok(
    injection.candidates.every((c) => !(c.candidate_source === 'mybatis_xml' && c.file.endsWith(nonMapperXml))),
    'T-XML-15 a non-Mapper XML file is never scanned',
  );

  // T-XML: exact line. The multi-line statement must report the ${ line, not the <select> line.
  const expectedLine = await lineOfXml(dir, mapperXml, '${column} = #{value}');
  ok(sel.line === expectedLine, 'T-XML the reported line is the ${...} line, not the <select> line');
  ok(sel.line !== (await lineOfXml(dir, mapperXml, '<select id="searchUsers"')), 'T-XML position is not the statement start line');

  // T-XML: every XML candidate carries the full metadata set.
  ok(
    xml.every(
      (c) => c.candidate_source === 'mybatis_xml' && c.statement_type !== undefined && c.placeholder_expression !== undefined,
    ),
    'T-XML every candidate keeps candidate_source, statement_type and placeholder_expression',
  );
}

// --- T-XML: XML candidates only enter Injection -------------------------------------------------
{
  for (const type of ['xss', 'ssrf', 'auth', 'authz']) {
    const r = await query({ vulnerability_type: type, limit: 100 });
    ok(
      r.candidates.every((c) => c.candidate_source !== 'mybatis_xml') && r.stats.mybatis_xml_candidates === 12,
      `T-XML-query ${type} returns no XML candidates (stats still echo the XML count)`,
    );
  }
}

// --- T-XML: function_name matches statement id and namespace.statementId ------------------------
{
  const bySimple = await query({ vulnerability_type: 'injection', limit: 100, function_name: 'searchUsers' });
  ok(xmlCandidate(bySimple.candidates, { statementId: 'searchUsers' }) !== undefined, 'T-XML simple function_name matches the XML statement id');

  const byFull = await query({ vulnerability_type: 'injection', limit: 100, function_name: 'com.example.mapper.UserMapper.searchUsers' });
  ok(xmlCandidate(byFull.candidates, { statementId: 'searchUsers' }) !== undefined, 'T-XML full namespace.statementId matches');

  const fragById = await query({ vulnerability_type: 'injection', limit: 100, function_name: 'userColumns' });
  ok(xmlCandidatesOf(fragById.candidates, { statementId: 'userColumns' }).length === 2, 'T-XML a <sql> fragment matches by its simple id');

  const foreignNs = await query({ vulnerability_type: 'injection', limit: 100, function_name: 'com.other.OtherMapper.searchUsers' });
  ok(xmlCandidate(foreignNs.candidates, { statementId: 'searchUsers' }) === undefined, 'T-XML a foreign namespace never matches a statement id');
}

// --- T-XML: XML participates in unified sort/pagination & snapshot/cache invalidation -----------
{
  const full = await query({ vulnerability_type: 'injection', limit: 100 });
  ok(full.candidates.some((c) => c.candidate_source === 'mybatis_xml'), 'T-XML XML candidates join the unified ordered page');
  const pageIds = [];
  let cursor;
  let guard = 0;
  for (;;) {
    const page = await query({ vulnerability_type: 'injection', limit: 3, ...(cursor ? { cursor } : {}) });
    for (const candidate of page.candidates) pageIds.push(candidate.id);
    if (!page.has_more) break;
    cursor = page.next_cursor;
    guard += 1;
    assert.ok(guard < 100, 'XML pagination terminates');
  }
  ok(new Set(pageIds).size === pageIds.length, 'T-XML paged traversal never repeats a candidate');
  ok(JSON.stringify(pageIds) === JSON.stringify(full.candidates.map((c) => c.id)), 'T-XML XML candidates share the deterministic page order');
}

// --- T-XML: cache identity includes the XML content ---------------------------------------------
{
  const cacheDir = await mkdtemp(path.join(tmpdir(), 'shannon-jsec-xmlcache-'));
  await cp(fixture, cacheDir, { recursive: true });
  resetSecurityIndexCache();

  const first = await findSecurityCandidates({ vulnerability_type: 'injection', limit: 100 }, { sourceDir: cacheDir, config });
  const s1 = first.snapshot_id;
  const firstPage = await findSecurityCandidates({ vulnerability_type: 'injection', limit: 3 }, { sourceDir: cacheDir, config });
  ok(firstPage.next_cursor !== undefined, 'T-XML first snapshot has a next cursor');

  resetSecurityIndexCache();
  const again = await findSecurityCandidates({ vulnerability_type: 'injection', limit: 100 }, { sourceDir: cacheDir, config });
  ok(again.snapshot_id === s1, 'T-XML identical content keeps the same snapshot id');
  const handle = await getSecurityIndex(cacheDir, config);
  ok(handle.fromCache, 'T-XML a repeated scan is served from the disk cache');

  const mapperPath = path.join(cacheDir, mapperXml);
  const originalXml = await readFile(mapperPath, 'utf8');
  await writeFile(mapperPath, originalXml.replace('${condition}', '${condition2}'), 'utf8');
  resetSecurityIndexCache();
  const modified = await findSecurityCandidates({ vulnerability_type: 'injection', limit: 100 }, { sourceDir: cacheDir, config });
  ok(modified.snapshot_id !== s1, 'T-XML editing a ${...} changes the snapshot id');

  await rm(path.join(cacheDir, commentXml), { force: true });
  resetSecurityIndexCache();
  const deleted = await findSecurityCandidates({ vulnerability_type: 'injection', limit: 100 }, { sourceDir: cacheDir, config });
  ok(deleted.snapshot_id !== modified.snapshot_id, 'T-XML deleting a mapper changes the snapshot id');

  await writeFile(
    path.join(cacheDir, 'src/main/resources/mapper/ExtraMapper.xml'),
    '<mapper namespace="com.example.mapper.ExtraMapper"><select id="x">SELECT ${extra}</select></mapper>',
    'utf8',
  );
  resetSecurityIndexCache();
  const added = await findSecurityCandidates({ vulnerability_type: 'injection', limit: 100 }, { sourceDir: cacheDir, config });
  ok(added.snapshot_id !== deleted.snapshot_id, 'T-XML adding a mapper changes the snapshot id');
  ok(added.stats.mybatis_xml_candidates === 13, 'T-XML the added mapper contributes its ${...} candidate');

  const stale = await findSecurityCandidates(
    { vulnerability_type: 'injection', limit: 3, cursor: firstPage.next_cursor },
    { sourceDir: cacheDir, config },
  );
  ok(stale.status === 'invalid_cursor', 'T-XML a cursor from the old XML snapshot is rejected');

  ok(!(await pathExists(path.join(cacheDir, '.shannon/cache/security-candidates/v2'))), 'T-XML no v2 cache directory is used');
  ok(!(await pathExists(path.join(cacheDir, '.shannon/cache/security-candidates/v3'))), 'T-XML no v3 cache directory is used');
  const manifest = JSON.parse(await readFile(path.join(cacheDir, '.shannon/cache/security-candidates/v4/manifest.json'), 'utf8'));
  ok(manifest.indexSchemaVersion === 4, 'T-XML the manifest records index schema v4');
  ok(manifest.stats.coverageComplete === true, 'T-XML a persisted manifest records a complete scan');
}

// --- T-XML: XML parse failures and limits degrade without breaking the workflow -----------------
{
  const brokenDir = await mkdtemp(path.join(tmpdir(), 'shannon-jsec-xmlbroken-'));
  await cp(fixture, brokenDir, { recursive: true });
  await writeFile(
    path.join(brokenDir, 'src/main/resources/mapper/BrokenMapper.xml'),
    '<mapper namespace="m"><select id="s">SELECT ${x}</mapper>',
    'utf8',
  );
  resetSecurityIndexCache();
  const broken = await findSecurityCandidates({ vulnerability_type: 'injection', limit: 100 }, { sourceDir: brokenDir, config });
  ok(broken.status === 'partial', 'T-XML an unparsable Mapper XML yields partial');
  ok(broken.stats.mybatis_xml_parse_errors >= 1, 'T-XML the parse error is counted');
  ok(
    broken.warnings.some((warning) => warning.includes('is not well-formed') && warning.includes('was not scanned')),
    'T-XML the parse error is disclosed and the file is reported as unscanned',
  );
  ok(broken.candidates.every((c) => !c.file.endsWith('BrokenMapper.xml')), 'T-XML no candidate is emitted from a not-well-formed file');
  ok(broken.candidates.some((c) => c.candidate_source === 'mybatis_xml'), 'T-XML a bad file does not hide the good files\' candidates');
  ok(broken.stats.coverage_complete === false, 'T5 an XML parse error is a coverage gap');
  ok(
    broken.stats.incomplete_reasons.includes('xml_parse_error'),
    'T5 the XML parse error is named in the incomplete reasons',
  );
  // T6: the other, well-formed Mapper XML keeps its candidates even when a sibling fails to parse.
  ok(
    broken.candidates.some((c) => c.candidate_source === 'mybatis_xml' && c.placeholder_expression === '${column}'),
    'T6 a failing XML file does not hide a valid Mapper XML candidate',
  );

  // A *recoverable* parser `error` (no thrown exception) must still block the file end to end: the
  // recovered DOM is never scanned, so the result is partial and the file contributes no candidate.
  const recoverableDir = await mkdtemp(path.join(tmpdir(), 'shannon-jsec-xmlrecoverable-'));
  await cp(fixture, recoverableDir, { recursive: true });
  await writeFile(
    path.join(recoverableDir, 'src/main/resources/mapper/RecoverableMapper.xml'),
    'junk<mapper namespace="m"><select id="s">SELECT ${y}</select></mapper>',
    'utf8',
  );
  resetSecurityIndexCache();
  const recoverable = await findSecurityCandidates(
    { vulnerability_type: 'injection', limit: 100 },
    { sourceDir: recoverableDir, config },
  );
  ok(recoverable.status === 'partial', 'T-XML a recoverable XML error must not report complete');
  ok(recoverable.stats.mybatis_xml_parse_errors >= 1, 'T-XML the recoverable error is counted as a parse error');
  ok(
    recoverable.candidates.every((c) => !c.file.endsWith('RecoverableMapper.xml')),
    'T-XML a recovered (not well-formed) DOM contributes no candidate',
  );

  const noMapper = await findSecurityCandidates({ vulnerability_type: 'injection', limit: 10 }, { sourceDir: nonJavaDir, config });
  ok(noMapper.status === 'complete', 'T-XML a project without Mapper XML stays complete');
}

// --- T-XML: the tool surfaces MyBatis XML metadata ----------------------------------------------
{
  const { createSecurityCandidatesTool } = await import('../apps/worker/dist/ai/pi/security-candidates-tool.js');
  const toolDir = await mkdtemp(path.join(tmpdir(), 'shannon-jsec-xmltool-'));
  await cp(fixture, toolDir, { recursive: true });
  const tool = createSecurityCandidatesTool(toolDir);
  const res = await tool.execute('xml-call', { vulnerability_type: 'injection', limit: 100 });
  const inline = res.content[0].text;
  ok(res.details.mybatis_xml_candidates === 12, 'T-XML tool details expose the XML candidate count');
  const artifact = await readFile(path.join(toolDir, res.details.results_file), 'utf8');
  ok(artifact.includes('mapper_namespace=com.example.mapper.UserMapper'), 'T-XML results_file keeps the mapper namespace');
  ok(artifact.includes('expression=${column}') && artifact.includes('statement_id=searchUsers'), 'T-XML results_file keeps expression and statement id');
  ok(inline.includes('expression=${') && inline.includes('mapper_namespace='), 'T-XML the inline preview surfaces XML metadata');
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

  // T-XML: an injection sub-agent's prefetched artifact is the unified page, so it carries the
  // MyBatis Mapper XML `${...}` sinks along with the Java SQL candidates.
  const injectionBlock = await prefetch({ description: 'SQL injection sink hunter', prompt: 'Find SQL injection sinks.' });
  ok(typeof injectionBlock === 'string' && injectionBlock.includes('<security_candidates>'), 'T-XML an injection sub-agent gets a prefetch block');
  const injectionArtifact = await readFile(
    path.join(dir, `${SECURITY_CANDIDATES_RESULTS_SUBDIR}/injection.txt`),
    'utf8',
  );
  ok(
    injectionArtifact.includes('mapper_namespace=') && injectionArtifact.includes('statement_type='),
    'T-XML the prefetched injection artifact carries the MyBatis XML sinks',
  );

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

// --- T-XML §15.3: standalone scanner positions on LF / CRLF / Chinese / CDATA --------------------
{
  const { scanMyBatisMapperXml } = await import('../apps/worker/dist/services/java-security/mybatis-xml.js');
  // The candidate's (line, column) must point at the '$' of `${...}` in the raw text, whose line
  // endings may be LF or CRLF and whose line may contain multi-byte characters.
  const expectDollar = (label, xml) => {
    const candidate = scanMyBatisMapperXml('probe.xml', xml).candidates[0];
    ok(candidate !== undefined, `${label} placeholder is a sink`);
    if (candidate === undefined) return;
    const line = xml.split(/\r\n|\r|\n/)[candidate.line - 1];
    ok(line !== undefined && line[candidate.column - 1] === '$', `${label} position points at the placeholder start`);
  };
  expectDollar('T-XML-pos LF', '<mapper namespace="m">\n  <select id="s">\n    SELECT ${a}\n  </select>\n</mapper>');
  expectDollar('T-XML-pos CRLF', '<mapper namespace="m">\r\n  <select id="s">\r\n    SELECT ${a} FROM t\r\n  </select>\r\n</mapper>');
  expectDollar('T-XML-pos Chinese', '<mapper namespace="m">\n  <select id="s">\n    SELECT 中文 ${a} 汉字\n  </select>\n</mapper>');
  expectDollar('T-XML-pos CDATA-CRLF', '<mapper namespace="m">\r\n<select id="s"><![CDATA[\r\nSELECT ${a}\r\n]]></select>\r\n</mapper>');

  // --- Entity references must not shift the column: the raw source has `&lt;` (4 chars) where the
  // DOM decodes it to `<` (1 char), so a decoded-text offset would drift. Every case asserts the
  // reported column lands on the raw `$`. The placeholder expression itself stays the decoded text.
  const expectDollarExpr = (label, xml, expr) => {
    const candidate = scanMyBatisMapperXml('probe.xml', xml).candidates[0];
    ok(candidate !== undefined, `${label} placeholder is a sink`);
    if (candidate === undefined) return;
    const line = xml.split(/\r\n|\r|\n/)[candidate.line - 1];
    ok(line !== undefined && line[candidate.column - 1] === '$', `${label} column points at the raw placeholder \$`);
    ok(candidate.placeholder_expression === expr, `${label} keeps the decoded placeholder expression`);
  };
  expectDollarExpr(
    'T-XML-entity lt',
    '<mapper namespace="m"><select id="s">\n    SELECT * FROM users\n    WHERE age &lt; 18 AND ${column} = 1\n</select></mapper>',
    '${column}',
  );
  expectDollarExpr(
    'T-XML-entity amp',
    '<mapper namespace="m"><select id="s">\n    SELECT a &amp; ${column}\n</select></mapper>',
    '${column}',
  );
  expectDollarExpr(
    'T-XML-entity decimal',
    '<mapper namespace="m"><select id="s">\n    SELECT &#60; ${column}\n</select></mapper>',
    '${column}',
  );
  expectDollarExpr(
    'T-XML-entity hex',
    '<mapper namespace="m"><select id="s">\n    SELECT &#x3C; ${column}\n</select></mapper>',
    '${column}',
  );
  expectDollarExpr(
    'T-XML-entity mixed',
    '<mapper namespace="m"><select id="s">\n    SELECT &lt;&amp;&#60;&gt;&quot; ${column}\n</select></mapper>',
    '${column}',
  );
  expectDollarExpr(
    'T-XML-entity Chinese',
    '<mapper namespace="m"><select id="s">\n    SELECT 中文 &lt; 汉字 ${column} 结束\n</select></mapper>',
    '${column}',
  );
  expectDollarExpr(
    'T-XML-entity CRLF',
    '<mapper namespace="m">\r\n<select id="s">\r\nSELECT &lt; ${column}\r\n</select>\r\n</mapper>',
    '${column}',
  );

  // A text node with entities and a following CDATA section both hold placeholders; both must
  // position against the raw source, and CDATA keeps its own byte-identical offsets.
  const mixedNodes = scanMyBatisMapperXml(
    'mixed-nodes.xml',
    '<mapper namespace="m">\r\n<select id="s">SELECT &lt; ${a} <![CDATA[ AND ${b} ]]></select>\r\n</mapper>',
  );
  ok(mixedNodes.candidates.length === 2, 'T-XML entity+CDATA yields both placeholders');
  for (const candidate of mixedNodes.candidates) {
    const line = '<mapper namespace="m">\r\n<select id="s">SELECT &lt; ${a} <![CDATA[ AND ${b} ]]></select>\r\n</mapper>'.split('\r\n')[candidate.line - 1];
    ok(line !== undefined && line[candidate.column - 1] === '$', `T-XML entity+CDATA ${candidate.placeholder_expression} column points at the raw \$`);
  }

  // --- Parser error levels: a *recoverable* `error` (no thrown exception) still means the file is
  // not well-formed, so its recovered DOM must never be scanned and no candidate may be emitted.
  const recoverable = [
    ['T-XML-recoverable leading junk', 'junk<mapper namespace="m"><select id="s">SELECT ${a}</select></mapper>'],
    ['T-XML-recoverable trailing content', '<mapper namespace="m"><select id="s">SELECT ${a}</select></mapper>trailing'],
  ];
  for (const [label, xml] of recoverable) {
    const result = scanMyBatisMapperXml('recoverable.xml', xml);
    ok(result.candidates.length === 0, `${label} emits no candidate from a recovered DOM`);
    ok(result.stats.xml_parse_errors === 1, `${label} is counted as a parse error`);
    ok(
      result.warnings.some((warning) => warning.includes('not well-formed') && warning.includes('was not scanned')),
      `${label} is disclosed as unscanned`,
    );
  }
  // A non-allowlisted `warning` means the parser recovered a DOM that may not describe the mapper,
  // so the file is rejected: no candidate, counted as a warning (not an error), disclosed with the
  // path and the raw parser diagnostic. (An unquoted attribute `id=s` is the canonical trigger.)
  const warned = scanMyBatisMapperXml('warn.xml', '<mapper namespace="m"><select id=s>SELECT ${a}</select></mapper>');
  ok(warned.candidates.length === 0, 'T-XML-warning a warned file contributes no candidate from a recovered DOM');
  ok(warned.stats.xml_parse_warnings === 1, 'T-XML-warning the warning-rejected file is counted separately from errors');
  ok(warned.stats.xml_parse_errors === 0, 'T-XML-warning a warning is not mislabeled as a parse error');
  ok(
    warned.warnings.some((warning) => warning.includes('warning:')),
    'T-XML-warning the raw parser warning is retained, never silently dropped',
  );
  ok(
    warned.warnings.some((warning) => warning.includes('warn.xml') && warning.includes('produced parser warnings') && warning.includes('was not scanned')),
    'T-XML-warning the rejection names the file and the reason',
  );

  // A MyBatis mapper DOCTYPE alone identifies the file even without a namespace; no remote DTD is
  // fetched (an unknown host must not stall or fail the parse).
  const dtdOnly = scanMyBatisMapperXml(
    'dtd.xml',
    '<!DOCTYPE mapper PUBLIC "-//mybatis.org//DTD Mapper 3.0//EN" "http://mybatis.org/dtd/mybatis-3-mapper.dtd">\n<mapper>\n  <select id="s">SELECT ${a}</select>\n</mapper>',
  );
  ok(dtdOnly.stats.mapper_files_detected === 1 && dtdOnly.candidates.length === 1, 'T-XML a MyBatis mapper DOCTYPE alone identifies the mapper');
  ok(
    dtdOnly.candidates[0].mapper_namespace === undefined && dtdOnly.candidates[0].function === 's',
    'T-XML a DTD-only mapper keeps the statement id without inventing a namespace',
  );
  const remoteDtd = scanMyBatisMapperXml(
    'remote.xml',
    '<!DOCTYPE mapper PUBLIC "-//mybatis.org//DTD Mapper 3.0//EN" "https://example.invalid/mybatis-3-mapper.dtd">\n<mapper namespace="m"><select id="s">SELECT ${a}</select></mapper>',
  );
  ok(remoteDtd.candidates.length === 1, 'T-XML a remote Mapper DOCTYPE is parsed locally, never fetched');
  // The canonical MyBatis Public ID carries `//` before `DTD`, so a substring test for
  // `mybatis.org/DTD Mapper` would miss `-//mybatis.org//DTD Mapper 3.0//EN`. With the System ID
  // pointing at a local (non-existent on disk) DTD mirror, only the Public ID can identify it.
  const publicIdOnly = scanMyBatisMapperXml(
    'public-id-only.xml',
    '<!DOCTYPE mapper PUBLIC "-//mybatis.org//DTD Mapper 3.0//EN" "file:///opt/dtd/mapper.dtd">\n<mapper>\n  <select id="s">SELECT ${a}</select>\n</mapper>',
  );
  ok(
    publicIdOnly.stats.mapper_files_detected === 1 && publicIdOnly.candidates.length === 1,
    'T-XML the standard MyBatis Public ID alone identifies the mapper (local System ID, no fetch)',
  );

  // An unclosed `${` yields no candidate but is counted and disclosed; a bare <mapper> is not a mapper.
  const unclosed = scanMyBatisMapperXml('unclosed.xml', '<mapper namespace="m">\n  <select id="s">SELECT ${a</select>\n</mapper>');
  ok(unclosed.candidates.length === 0 && unclosed.stats.malformed_placeholders === 1, 'T-XML an unclosed placeholder yields no candidate and is counted malformed');
  ok(unclosed.warnings.some((warning) => warning.includes('incomplete MyBatis placeholder')), 'T-XML an unclosed placeholder is disclosed as a warning');
  const bareMapper = scanMyBatisMapperXml('bare.xml', '<mapper><select id="s">SELECT ${a}</select></mapper>');
  ok(bareMapper.candidates.length === 0 && bareMapper.stats.mapper_files_detected === 0, 'T-XML a bare <mapper> without namespace or DOCTYPE is not scanned');
}

// --- T-XML §15.6: excluded dirs, symlinks, size limit and the per-extension budget ---------------
{
  const mapper = (namespace, expression) =>
    `<mapper namespace="${namespace}"><select id="s">SELECT $\{${expression}}</select></mapper>`;

  const walkDir = await mkdtemp(path.join(tmpdir(), 'shannon-jsec-xmlwalk-'));
  await mkdir(path.join(walkDir, 'src/main/resources/mapper'), { recursive: true });
  await mkdir(path.join(walkDir, 'target'), { recursive: true });
  await mkdir(path.join(walkDir, 'node_modules/pkg'), { recursive: true });
  await writeFile(path.join(walkDir, 'src/main/resources/mapper/Good.xml'), mapper('good', 'good'), 'utf8');
  await writeFile(path.join(walkDir, 'target/Excluded.xml'), mapper('excluded', 'excluded'), 'utf8');
  await writeFile(path.join(walkDir, 'node_modules/pkg/Excluded2.xml'), mapper('excluded2', 'excluded2'), 'utf8');
  const outsideDir = await mkdtemp(path.join(tmpdir(), 'shannon-jsec-xmloutside-'));
  const outside = path.join(outsideDir, 'Linked.xml');
  await writeFile(outside, mapper('linked', 'linked'), 'utf8');
  await symlink(outside, path.join(walkDir, 'src/main/resources/Linked.xml'));

  resetSecurityIndexCache();
  const walked = await findSecurityCandidates({ vulnerability_type: 'injection', limit: 100 }, { sourceDir: walkDir, config });
  ok(walked.stats.mybatis_mapper_files === 1, 'T-XML excluded directories and symlinks add no mapper files');
  ok(xmlCandidatesOf(walked.candidates, { expr: '${good}' }).length === 1, 'T-XML a mapper under the source root is still scanned');
  ok(
    walked.candidates.every(
      (c) => c.placeholder_expression !== '${excluded}' && c.placeholder_expression !== '${excluded2}',
    ),
    'T-XML excluded directories are not scanned',
  );
  ok(walked.candidates.every((c) => c.placeholder_expression !== '${linked}'), 'T-XML symbolic links are not followed');

  // maxFileBytes skips an oversized XML file without failing the workflow.
  const sizeDir = await mkdtemp(path.join(tmpdir(), 'shannon-jsec-xmlsize-'));
  await mkdir(path.join(sizeDir, 'src/main/resources/mapper'), { recursive: true });
  await writeFile(
    path.join(sizeDir, 'src/main/resources/mapper/Big.xml'),
    '<mapper namespace="big"><select id="s">SELECT ${big}' + ' '.repeat(400) + '</select></mapper>',
    'utf8',
  );
  resetSecurityIndexCache();
  const small = await findSecurityCandidates(
    { vulnerability_type: 'injection', limit: 100 },
    { sourceDir: sizeDir, config: { ...config, maxFileBytes: 200 } },
  );
  ok(
    small.stats.mybatis_xml_files_scanned === 0 && small.stats.mybatis_xml_candidates === 0,
    'T-XML an oversized Mapper XML is skipped by maxFileBytes',
  );
  ok(small.stats.files_skipped >= 1, 'T-XML the skipped oversized XML file is counted');
  ok(small.status === 'partial', 'T-XML an oversized Mapper XML must not report a complete scan');
  ok(
    small.stats.mybatis_xml_files_skipped === 1,
    'T-XML the oversized Mapper XML is counted in the XML-specific skipped statistic',
  );
  ok(
    small.warnings.some(
      (warning) => warning.includes('mapper/Big.xml') && warning.includes('size limit') && warning.includes('not scanned'),
    ),
    'T-XML the skipped oversized XML file is named with its reason',
  );
  ok(small.stats.timeout === false, 'T8 an oversized XML yields partial without a timeout');
  ok(small.stats.coverage_complete === false && small.stats.scan_incomplete === true, 'T8 an oversized XML is a coverage gap');
  ok(
    small.stats.incomplete_reasons.includes('xml_file_too_large'),
    'T8 the size gap is named as a size gap, never as a timeout',
  );

  // An unreadable Mapper XML is skipped for a *read* reason, distinct from a syntax/parse error, and
  // still marks the scan partial instead of silently hiding a potential sink.
  if (process.getuid !== undefined && process.getuid() !== 0) {
    const unreadableDir = await mkdtemp(path.join(tmpdir(), 'shannon-jsec-xmlunread-'));
    await mkdir(path.join(unreadableDir, 'src/main/resources/mapper'), { recursive: true });
    await writeFile(path.join(unreadableDir, 'src/main/resources/mapper/Secret.xml'), mapper('secret', 'secret'), 'utf8');
    await chmod(path.join(unreadableDir, 'src/main/resources/mapper/Secret.xml'), 0o000);
    resetSecurityIndexCache();
    const unreadable = await findSecurityCandidates(
      { vulnerability_type: 'injection', limit: 100 },
      { sourceDir: unreadableDir, config },
    );
    ok(unreadable.status === 'partial', 'T-XML an unreadable Mapper XML must not report a complete scan');
    ok(
      unreadable.stats.mybatis_xml_files_skipped >= 1,
      'T-XML the unreadable Mapper XML is counted in the XML-specific skipped statistic',
    );
    ok(
      unreadable.stats.mybatis_xml_parse_errors === 0,
      'T-XML a read failure is not mislabeled as an XML parse error',
    );
    ok(
      unreadable.warnings.some((warning) => warning.includes('Secret.xml') && warning.includes('could not be read')),
      'T-XML the unreadable Mapper XML is named with its read reason',
    );
    ok(xmlCandidatesOf(unreadable.candidates, { expr: '${secret}' }).length === 0, 'T-XML an unreadable file contributes no candidate');
  }

  // The XML budget is independent of the Java budget: three Mappers but only two Java files, with
  // maxFiles=2, so Java still scans both files while the third Mapper is dropped.
  const limitDir = await mkdtemp(path.join(tmpdir(), 'shannon-jsec-xmlcap-'));
  await mkdir(path.join(limitDir, 'src/main/resources/mapper'), { recursive: true });
  await mkdir(path.join(limitDir, 'src/main/java/app'), { recursive: true });
  for (const name of ['A', 'B', 'C']) {
    await writeFile(path.join(limitDir, `src/main/resources/mapper/${name}.xml`), mapper(name.toLowerCase(), name.toLowerCase()), 'utf8');
  }
  await cp(path.join(fixture, dao), path.join(limitDir, dao));
  await cp(path.join(fixture, handler), path.join(limitDir, handler));
  resetSecurityIndexCache();
  const capped = await findSecurityCandidates(
    { vulnerability_type: 'injection', limit: 100 },
    { sourceDir: limitDir, config: { ...config, maxFiles: 2 } },
  );
  ok(capped.status === 'partial', 'T-XML hitting the per-extension budget marks the scan partial');
  ok(
    capped.stats.mybatis_xml_files_scanned === 2 && capped.stats.mybatis_mapper_files === 2,
    'T-XML at most the XML-specific budget of mapper files is scanned',
  );
  ok(xmlCandidatesOf(capped.candidates, { expr: '${c}' }).length === 0, 'T-XML the mapper beyond the XML budget is not scanned');
  ok(xmlCandidatesOf(capped.candidates, { expr: '${a}' }).length === 1, 'T-XML mappers within the XML budget are scanned');
  ok(capped.stats.files_scanned === 2, 'T-XML the XML cap does not reduce the Java file budget');
  ok(at(capped.candidates, dao, lines.sqlConcat) !== undefined, 'T-XML Java injection candidates survive an XML-dominant tree');
  ok(
    capped.stats.mybatis_xml_files_skipped === 1,
    'T-XML the Mapper XML dropped by the file-count budget is counted in the skipped statistic',
  );
  ok(
    capped.warnings.some((warning) => warning.includes('file-count budget')),
    'T-XML the XML file-count budget gap is disclosed',
  );
  ok(capped.stats.timeout === false, 'T9 hitting the file-count budget is not a timeout');
  ok(capped.stats.coverage_complete === false, 'T9 a file-count budget is a coverage gap');
  ok(
    capped.stats.incomplete_reasons.includes('xml_file_count_budget'),
    'T9 the budget gap is named as a file-count budget, not a timeout',
  );

  // The scan *time* budget must actually abort the walk: a large tree with a 1 ms budget ends the
  // traversal early and reports partial, rather than finishing as if coverage were complete. The
  // tree is large enough that the walk cannot finish inside the budget on any realistic machine.
  const budgetDir = await mkdtemp(path.join(tmpdir(), 'shannon-jsec-xmltimeout-'));
  await mkdir(path.join(budgetDir, 'src/main/resources/mapper'), { recursive: true });
  await mkdir(path.join(budgetDir, 'src/main/java/app'), { recursive: true });
  for (let i = 0; i < 400; i += 1) {
    await writeFile(path.join(budgetDir, `src/main/resources/mapper/M${i}.xml`), mapper(`m${i}`, `v${i}`), 'utf8');
    await writeFile(path.join(budgetDir, `src/main/java/app/C${i}.java`), `package app; class C${i} {}\n`, 'utf8');
  }
  resetSecurityIndexCache();
  const timedOut = await findSecurityCandidates(
    { vulnerability_type: 'injection', limit: 100 },
    { sourceDir: budgetDir, config: { ...config, timeoutMs: 1 } },
  );
  ok(timedOut.status === 'partial', 'T-XML a scan that hits its time budget returns partial, never complete');
  ok(
    timedOut.warnings.some((warning) => warning.includes('time budget')),
    'T-XML the time-budget stop is disclosed',
  );
  ok(timedOut.stats.timeout === true, 'T10 a real time overrun reports timeout=true');
  ok(
    timedOut.stats.incomplete_reasons.some((reason) => reason.endsWith('_timeout')),
    'T10 the timeout is reported through a real time-budget reason code',
  );
}


// =====================================================================================
// T1-T12: scan-coverage, cache-consistency and status-semantics regression (二次修复)
// Each scenario uses an isolated temporary directory and resets the in-process cache.
// =====================================================================================

const tinyMapper = (namespace, expression) =>
  `<mapper namespace="${namespace}"><select id="s">SELECT $\{${expression}}</select></mapper>`;
const tinyJava = 'package app; class A {}\n';
const cacheManifestPath = (base) =>
  path.join(base, '.shannon/cache/security-candidates/v4/manifest.json');

// --- T1: a first complete scan is complete and builds a reusable cache --------------------------
{
  const t1 = await mkdtemp(path.join(tmpdir(), 'shannon-jsec-t1-'));
  await mkdir(path.join(t1, 'src/main/resources/mapper'), { recursive: true });
  await mkdir(path.join(t1, 'src/main/java/app'), { recursive: true });
  await writeFile(path.join(t1, 'src/main/java/app/A.java'), tinyJava, 'utf8');
  await writeFile(path.join(t1, 'src/main/resources/mapper/A.xml'), tinyMapper('a', 'a'), 'utf8');
  resetSecurityIndexCache();
  const first = await findSecurityCandidates({ vulnerability_type: 'injection', limit: 100 }, { sourceDir: t1, config });
  ok(first.status === 'complete', 'T1 a first complete scan reports complete');
  ok(first.stats.coverage_complete === true && first.stats.scan_incomplete === false, 'T1 coverage is proven complete');
  ok(first.stats.incomplete_reasons.length === 0, 'T1 a complete scan has no incomplete reasons');
  ok(xmlCandidatesOf(first.candidates, { expr: '${a}' }).length === 1, 'T1 the mapper sink is found');
  await getSecurityIndex(t1, config); // ensure the first build persisted before observing a hit
  resetSecurityIndexCache();
  const handle = await getSecurityIndex(t1, config);
  ok(handle.fromCache, 'T1 a complete scan writes a reusable disk cache');
  ok(await pathExists(cacheManifestPath(t1)), 'T1 the v4 cache manifest exists');
}

// --- T2: a new oversized Mapper XML cannot be masked by the previous complete cache ------------
{
  const t2 = await mkdtemp(path.join(tmpdir(), 'shannon-jsec-t2-'));
  await mkdir(path.join(t2, 'src/main/resources/mapper'), { recursive: true });
  await mkdir(path.join(t2, 'src/main/java/app'), { recursive: true });
  await writeFile(path.join(t2, 'src/main/java/app/A.java'), tinyJava, 'utf8');
  await writeFile(path.join(t2, 'src/main/resources/mapper/A.xml'), tinyMapper('a', 'a'), 'utf8');
  const cfgT2 = { ...config, maxFileBytes: 512 };
  resetSecurityIndexCache();
  const before = await findSecurityCandidates({ vulnerability_type: 'injection', limit: 100 }, { sourceDir: t2, config: cfgT2 });
  ok(before.status === 'complete', 'T2 the baseline scan is complete and caches');
  ok(await pathExists(cacheManifestPath(t2)), 'T2 the baseline complete cache was written');

  // A new Mapper XML over maxFileBytes is skipped, so it never enters the snapshot file list.
  await writeFile(
    path.join(t2, 'src/main/resources/mapper/B.xml'),
    `<mapper namespace="b"><select id="s">SELECT $\{b}${' '.repeat(700)}</select></mapper>`,
    'utf8',
  );
  resetSecurityIndexCache();
  const after = await findSecurityCandidates({ vulnerability_type: 'injection', limit: 100 }, { sourceDir: t2, config: cfgT2 });
  ok(after.status === 'partial', 'T2 a new oversized Mapper XML is not masked by the old cache');
  ok(after.stats.coverage_complete === false, 'T2 the new gap makes coverage incomplete');
  ok(after.stats.mybatis_xml_files_skipped >= 1, 'T2 the oversized XML is counted as skipped');
  ok(after.stats.incomplete_reasons.includes('xml_file_too_large'), 'T2 the gap is named');
  ok(after.warnings.some((w) => w.includes('B.xml') && w.includes('not scanned')), 'T2 the new gap is disclosed with the file');
  const handleAfter = await getSecurityIndex(t2, cfgT2);
  ok(handleAfter.fromCache === false, 'T2 an incomplete scan does not reuse the previous complete cache');
}

// --- T3: repairing the gap re-confirms completeness; no incomplete cache is reused --------------
{
  const t3 = await mkdtemp(path.join(tmpdir(), 'shannon-jsec-t3-'));
  await mkdir(path.join(t3, 'src/main/resources/mapper'), { recursive: true });
  await mkdir(path.join(t3, 'src/main/java/app'), { recursive: true });
  await writeFile(path.join(t3, 'src/main/java/app/A.java'), tinyJava, 'utf8');
  await writeFile(path.join(t3, 'src/main/resources/mapper/A.xml'), tinyMapper('a', 'a'), 'utf8');
  await writeFile(
    path.join(t3, 'src/main/resources/mapper/B.xml'),
    `<mapper namespace="b"><select id="s">SELECT $\{b}${' '.repeat(700)}</select></mapper>`,
    'utf8',
  );
  const cfgT3 = { ...config, maxFileBytes: 512 };
  resetSecurityIndexCache();
  const broken = await findSecurityCandidates({ vulnerability_type: 'injection', limit: 100 }, { sourceDir: t3, config: cfgT3 });
  ok(broken.status === 'partial', 'T3 an incomplete scan is partial');
  ok(!(await pathExists(cacheManifestPath(t3))), 'T3 an incomplete scan writes no reusable cache');

  await rm(path.join(t3, 'src/main/resources/mapper/B.xml'), { force: true });
  resetSecurityIndexCache();
  const repaired = await findSecurityCandidates({ vulnerability_type: 'injection', limit: 100 }, { sourceDir: t3, config: cfgT3 });
  ok(repaired.status === 'complete', 'T3 removing the gap file restores a complete scan');
  ok(repaired.stats.coverage_complete === true, 'T3 completeness is re-confirmed, not assumed');
  ok(await pathExists(cacheManifestPath(t3)), 'T3 a repaired complete scan writes a reusable cache');
}

// --- T4: a parser warning rejects the file and yields partial ----------------------------------
{
  const t4 = await mkdtemp(path.join(tmpdir(), 'shannon-jsec-t4-'));
  await mkdir(path.join(t4, 'src/main/resources/mapper'), { recursive: true });
  await mkdir(path.join(t4, 'src/main/java/app'), { recursive: true });
  await writeFile(path.join(t4, 'src/main/java/app/A.java'), tinyJava, 'utf8');
  // WarnMapper has an unquoted attribute (id=s): the parser emits a `warning`, recovers a DOM.
  await writeFile(
    path.join(t4, 'src/main/resources/mapper/WarnMapper.xml'),
    '<mapper namespace="w">\n  <select id=s>SELECT ${warned}</select>\n</mapper>',
    'utf8',
  );
  await writeFile(path.join(t4, 'src/main/resources/mapper/OkMapper.xml'), tinyMapper('ok', 'ok'), 'utf8');
  resetSecurityIndexCache();
  const t4result = await findSecurityCandidates({ vulnerability_type: 'injection', limit: 100 }, { sourceDir: t4, config });
  ok(t4result.status === 'partial', 'T4 a parser warning must not report complete');
  ok(t4result.stats.mybatis_xml_parse_warnings >= 1, 'T4 the parser warning is counted');
  ok(t4result.stats.mybatis_xml_parse_errors === 0, 'T4 a warning is not mislabeled as an error');
  ok(t4result.stats.coverage_complete === false, 'T4 a parser warning is a coverage gap');
  ok(t4result.stats.incomplete_reasons.includes('xml_parse_warning'), 'T4 the warning gap is named');
  ok(
    t4result.warnings.some((w) => w.includes('WarnMapper.xml') && w.includes('warning')),
    'T4 the warning names the file and carries the parser diagnostic',
  );
  ok(
    t4result.candidates.every((c) => !c.file.endsWith('WarnMapper.xml')),
    'T4 the recovered DOM of the warned file contributes no candidate',
  );
  ok(
    t4result.candidates.some((c) => c.candidate_source === 'mybatis_xml' && c.placeholder_expression === '${ok}'),
    'T4 a valid sibling Mapper XML still contributes its candidate',
  );
}

// --- T5: error/fatalError never scans the recovered DOM (end-to-end) ---------------------------
{
  const t5 = await mkdtemp(path.join(tmpdir(), 'shannon-jsec-t5-'));
  await mkdir(path.join(t5, 'src/main/resources/mapper'), { recursive: true });
  await mkdir(path.join(t5, 'src/main/java/app'), { recursive: true });
  await writeFile(path.join(t5, 'src/main/java/app/A.java'), tinyJava, 'utf8');
  await writeFile(
    path.join(t5, 'src/main/resources/mapper/ErrMapper.xml'),
    '<mapper namespace="e"><select id="s">SELECT ${err}</mapper>',
    'utf8',
  );
  resetSecurityIndexCache();
  const t5result = await findSecurityCandidates({ vulnerability_type: 'injection', limit: 100 }, { sourceDir: t5, config });
  ok(t5result.status === 'partial', 'T5 a parse error reports partial');
  ok(t5result.stats.mybatis_xml_parse_errors >= 1, 'T5 the parse error is counted');
  ok(
    t5result.candidates.every((c) => !c.file.endsWith('ErrMapper.xml')),
    'T5 a recovered DOM of an error file contributes no candidate',
  );
}

// --- T7: a failed directory read is disclosed, does not stop other dirs, and is partial ---------
{
  const t7 = await mkdtemp(path.join(tmpdir(), 'shannon-jsec-t7-'));
  await mkdir(path.join(t7, 'src/main/resources/mapper'), { recursive: true });
  await mkdir(path.join(t7, 'src/main/resources/other'), { recursive: true });
  await mkdir(path.join(t7, 'src/main/java/app'), { recursive: true });
  await writeFile(path.join(t7, 'src/main/java/app/A.java'), tinyJava, 'utf8');
  await writeFile(path.join(t7, 'src/main/resources/mapper/Good.xml'), tinyMapper('good', 'good'), 'utf8');
  await writeFile(path.join(t7, 'src/main/resources/other/Other.xml'), tinyMapper('other', 'other'), 'utf8');

  // A directory read failure is hard to force portably (root ignores chmod), so a controlled
  // monkeypatch of fs.readdir fails exactly one subtree and delegates everything else.
  const fsMod = await import('node:fs/promises');
  const realReaddir = fsMod.default.readdir;
  const failSuffix = `${path.sep}other`;
  fsMod.default.readdir = async (dir, opts) => {
    if (typeof dir === 'string' && dir.endsWith(failSuffix)) {
      const error = new Object();
      error.code = 'EACCES';
      error.message = 'EACCES: permission denied (simulated)';
      throw error;
    }
    return realReaddir(dir, opts);
  };
  let t7result;
  try {
    resetSecurityIndexCache();
    t7result = await findSecurityCandidates({ vulnerability_type: 'injection', limit: 100 }, { sourceDir: t7, config });
  } finally {
    fsMod.default.readdir = realReaddir;
  }
  ok(t7result.status === 'partial', 'T7 a failed directory read makes the scan partial');
  ok(t7result.stats.timeout === false, 'T7 a directory read failure is not a timeout');
  ok(t7result.stats.coverage_complete === false, 'T7 a directory read failure is a coverage gap');
  ok(t7result.stats.incomplete_reasons.includes('directory_read_error'), 'T7 the directory gap is named');
  ok(
    t7result.warnings.some((w) => w.includes('could not read directory') && w.includes('not scanned')),
    'T7 the failed directory is disclosed as unscanned',
  );
  ok(
    xmlCandidatesOf(t7result.candidates, { expr: '${good}' }).length === 1,
    'T7 other directories are still scanned after one fails',
  );
  ok(
    xmlCandidatesOf(t7result.candidates, { expr: '${other}' }).length === 0,
    'T7 a subtree under the failed directory is not scanned',
  );
}

// --- T12: a complete scan's cache hit keeps the same candidates and coverage -------------------
{
  const t12 = await mkdtemp(path.join(tmpdir(), 'shannon-jsec-t12-'));
  await cp(fixture, t12, { recursive: true });
  resetSecurityIndexCache();
  const cold = await findSecurityCandidates({ vulnerability_type: 'injection', limit: 100 }, { sourceDir: t12, config });
  ok(cold.status === 'complete', 'T12 the cold scan is complete');
  const coldIds = cold.candidates.map((c) => c.id);
  const coldSnapshot = cold.snapshot_id;
  resetSecurityIndexCache();
  const cached = await findSecurityCandidates({ vulnerability_type: 'injection', limit: 100 }, { sourceDir: t12, config });
  ok(cached.status === 'complete', 'T12 a complete cache hit stays complete');
  ok(cached.snapshot_id === coldSnapshot, 'T12 the cache hit keeps the same snapshot');
  ok(cached.stats.coverage_complete === true, 'T12 the cache hit reports complete coverage');
  ok(
    JSON.stringify(cached.candidates.map((c) => c.id)) === JSON.stringify(coldIds),
    'T12 the cache hit returns identical candidates',
  );
  ok(cached.stats.mybatis_xml_candidates === 12, 'T12 the cache hit echoes the same XML candidate count');
  const handle = await getSecurityIndex(t12, config);
  ok(handle.fromCache, 'T12 the second index request is served from the cache');
}


console.log(`java-security-candidates: ${checks} assertions passed`);
