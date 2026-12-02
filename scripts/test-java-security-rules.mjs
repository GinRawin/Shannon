/**
 * Engineering acceptance for the pinned Java security rule pipeline: T24, T25 and T27.
 *
 *   pnpm --filter @shannon/worker build
 *   node scripts/test-java-security-rules.mjs
 *
 * T24 rebuilds the production artifact twice from the locked upstream commits and requires a
 * byte-identical result. T25 proves a failing or licence-blocked run never overwrites the previous
 * artifact and that an empty default source is reported as a failure. T27 proves the local-only
 * Find Security Bugs model is structurally loadable while its rules never reach the default or
 * committed artifacts.
 *
 * These tests need the pinned upstream checkouts. Populate them once with:
 *   mkdir -p "$HOME/.cache/shannon-rule-upstreams"
 *   node scripts/sync-java-security-rules.mjs --init-lock \
 *     --workspace "$HOME/.cache/shannon-rule-upstreams" --out-dir /tmp/shannon-rules \
 *     --allow-license-mismatch taie
 * Override the location with SHANNON_RULE_WORKSPACE.
 */
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { mkdtemp, readFile, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const SYNC = path.join(repoRoot, 'scripts', 'sync-java-security-rules.mjs');
const AUDIT = path.join(repoRoot, 'scripts', 'audit-java-security-rules.mjs');
const LOCK = path.join(repoRoot, 'apps/worker/src/services/java-security/data/upstream-rules.lock.json');
const CURATED = path.join(repoRoot, 'apps/worker/src/services/java-security/data/java-security-rules.curated.json');
const RUNTIME_RULES = path.join(repoRoot, 'apps/worker/src/services/java-security/data/java-security-rules.json');
const WORKSPACE = process.env.SHANNON_RULE_WORKSPACE ?? path.join(os.homedir(), '.cache', 'shannon-rule-upstreams');
const LICENSE_ACK = ['--allow-license-mismatch', 'taie'];

let checks = 0;
const ok = (condition, message) => {
  assert.ok(condition, message);
  checks += 1;
};

assert.ok(
  existsSync(path.join(WORKSPACE, 'codeql')) && existsSync(path.join(WORKSPACE, 'taie')) && existsSync(path.join(WORKSPACE, 'fsb')),
  `the pinned upstream workspace ${WORKSPACE} is missing; see this file's header to populate it`,
);

const sha256 = async (file) => createHash('sha256').update(await readFile(file)).digest('hex');

function runSync(outDir, extra = []) {
  return spawnSync('node', [SYNC, '--workspace', WORKSPACE, '--out-dir', outDir, ...extra], {
    cwd: repoRoot,
    encoding: 'utf8',
  });
}
function runAudit(args) {
  return spawnSync('node', [AUDIT, ...args], { cwd: repoRoot, encoding: 'utf8' });
}
async function writeSentinel(outDir) {
  const sentinel = 'SENTINEL-DO-NOT-OVERWRITE\n';
  await writeFile(path.join(outDir, 'production.json'), sentinel, 'utf8');
  return sentinel;
}

// =============================================================================================
// T24 - two rebuilds from the locked commits are byte-identical
// =============================================================================================
const out1 = await mkdtemp(path.join(os.tmpdir(), 'shannon-rules-a-'));
const out2 = await mkdtemp(path.join(os.tmpdir(), 'shannon-rules-b-'));
{
  const first = runSync(out1, LICENSE_ACK);
  ok(first.status === 0, `T24 the first rebuild succeeds (${first.stderr.trim()})`);
  const second = runSync(out2, LICENSE_ACK);
  ok(second.status === 0, `T24 the second rebuild succeeds (${second.stderr.trim()})`);
  ok(
    (await sha256(path.join(out1, 'production.json'))) === (await sha256(path.join(out2, 'production.json'))),
    'T24 production.json is byte-identical across two rebuilds',
  );
  ok(
    (await sha256(path.join(out1, 'local-with-fsb.json'))) === (await sha256(path.join(out2, 'local-with-fsb.json'))),
    'T24 the local artifact is byte-identical across two rebuilds',
  );
  ok(
    (await sha256(path.join(out1, 'import-rows.jsonl'))) === (await sha256(path.join(out2, 'import-rows.jsonl'))),
    'T24 the default ledger is byte-identical across two rebuilds',
  );
}

// =============================================================================================
// T25 - failures never overwrite the previous artifact, and empty sources fail loudly
// =============================================================================================
{
  const blocked = await mkdtemp(path.join(os.tmpdir(), 'shannon-rules-blocked-'));
  const sentinel = await writeSentinel(blocked);
  const noAck = runSync(blocked, []);
  ok(noAck.status !== 0, 'T25 an unacknowledged licence mismatch exits non-zero');
  ok(/licence mismatch blocks/.test(noAck.stderr), 'T25 the licence block is explicit');
  ok((await readFile(path.join(blocked, 'production.json'), 'utf8')) === sentinel, 'T25 a licence block never overwrites the artifact');

  const badLock = path.join(await mkdtemp(path.join(os.tmpdir(), 'shannon-rules-lock-')), 'bad.lock.json');
  const lock = JSON.parse(await readFile(LOCK, 'utf8'));
  const tampered = structuredClone(lock);
  tampered.upstreams[0].files[0].sha256 = 'f'.repeat(64);
  await writeFile(badLock, `${JSON.stringify(tampered, null, 2)}\n`, 'utf8');
  const corrupt = await mkdtemp(path.join(os.tmpdir(), 'shannon-rules-corrupt-'));
  const sentinel2 = await writeSentinel(corrupt);
  const badRun = runSync(corrupt, [...LICENSE_ACK, '--lock', badLock]);
  ok(badRun.status !== 0, 'T25 a wrong locked digest exits non-zero');
  ok(/digest/.test(badRun.stderr), 'T25 the digest mismatch is explicit');
  ok((await readFile(path.join(corrupt, 'production.json'), 'utf8')) === sentinel2, 'T25 a corrupt lock never overwrites the artifact');

  const emptyAudit = runAudit(['--lock', LOCK, '--rules', CURATED, '--report', path.join(out1, 'import-report.json')]);
  ok(emptyAudit.status !== 0, 'T25 a rules file with no default upstream rules fails the audit');
  ok(/contributes no rule/.test(emptyAudit.stderr), 'T25 the empty default source is named explicitly');
}

// =============================================================================================
// T27 - the local FSB model is loadable, but FSB rules never enter the default/committed artifacts
// =============================================================================================
{
  const localPath = path.join(out1, 'local-with-fsb.json');
  const local = JSON.parse(await readFile(localPath, 'utf8'));
  const hasFsb = (artifact) =>
    artifact.rules.some((rule) => rule.origin.some((origin) => origin.repository.includes('find-sec-bugs')));
  ok(hasFsb(local), 'T27 the local model contains Find Security Bugs rules');
  const localAudit = runAudit(['--lock', LOCK, '--rules', localPath, '--local']);
  ok(localAudit.status === 0, `T27 the local FSB model is structurally loadable (${localAudit.stderr.trim()})`);

  const production = JSON.parse(await readFile(path.join(out1, 'production.json'), 'utf8'));
  ok(!hasFsb(production), 'T27 the default production artifact contains no FSB rule');
  const committed = JSON.parse(await readFile(RUNTIME_RULES, 'utf8'));
  ok(!hasFsb(committed), 'T27 the committed runtime rules contain no FSB rule');

  const tracked = spawnSync('git', ['ls-files'], { cwd: repoRoot, encoding: 'utf8' }).stdout.split('\n').filter(Boolean);
  ok(!tracked.some((file) => file.includes('injection-sinks')), 'T27 no FSB sink list is tracked by git');
  ok(!tracked.some((file) => file.endsWith('local-with-fsb.json')), 'T27 the local FSB artifact is not tracked by git');
  const mentionsFsb = tracked.filter((file) => !file.startsWith('docs/') && !file.endsWith('.md'));
  ok(
    !mentionsFsb.some((file) => file.includes('data/java-security-rules.json') && hasFsb(committed)),
    'T27 the tracked runtime rules carry no FSB provenance',
  );
}

console.log(`java-security rule pipeline: ${checks} assertions passed`);
