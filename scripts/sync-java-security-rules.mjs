/**
 * Fixed entry point for fetching, verifying, importing, and generating the Java security rule set.
 *
 *   # First run: clone the three pinned upstreams, write the lock, then generate candidate artifacts.
 *   node scripts/sync-java-security-rules.mjs --init-lock --workspace "$HOME/.cache/shannon-rule-upstreams" --out-dir /tmp/shannon-rules
 *
 *   # Later runs: rebuild strictly from the locked commit SHAs (no silent upgrades).
 *   node scripts/sync-java-security-rules.mjs --workspace "$HOME/.cache/shannon-rule-upstreams" --out-dir /tmp/shannon-rules
 *
 * Behaviour:
 *   - `--init-lock` is only allowed when the lock file does not already exist.
 *   - Every run after that reuses the locked SHAs; a mismatch aborts non-zero instead of upgrading.
 *   - All intermediate artifacts are written to a temporary directory and only moved into
 *     `--out-dir` after every input has been verified. The committed production file is never
 *     overwritten by this script.
 *   - Find Security Bugs is imported for a local-only artifact and is never placed in the default
 *     production output.
 *
 * The network is touched only by `git` when a repository is missing or needs the locked commit.
 * Set SHANNON_GIT_MIRROR to a prefix (e.g. a proxy) used in front of https://github.com when direct
 * access is unavailable.
 */
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  importRules,
  mergeRuleSets,
  buildRuleSetArtifact,
} from '../apps/worker/dist/services/java-security/import/rules-importer.js';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const DATA_DIR = path.join(repoRoot, 'apps/worker/src/services/java-security/data');
const LOCK_PATH = path.join(DATA_DIR, 'upstream-rules.lock.json');
const CURATED_PATH = path.join(DATA_DIR, 'java-security-rules.curated.json');

const UPSTREAMS = [
  {
    id: 'codeql',
    repository: 'https://github.com/github/codeql',
    branch: 'main',
    license: 'MIT',
    expectedLicense: 'MIT',
    distribution: 'default',
    roots: ['java/ql/lib/ext'],
    licenseFiles: ['LICENSE', 'NOTICE'],
  },
  {
    id: 'taie',
    repository: 'https://github.com/pascal-lab/Tai-e',
    branch: 'master',
    license: 'LGPL-3.0-only',
    expectedLicense: 'Apache-2.0',
    distribution: 'default',
    roots: ['src/main/resources/commonly-used-taint-config'],
    licenseFiles: ['LICENSE', 'COPYING', 'COPYING.LESSER', 'NOTICE'],
  },
  {
    id: 'fsb',
    repository: 'https://github.com/find-sec-bugs/find-sec-bugs',
    branch: 'master',
    license: 'LGPL-3.0-only',
    expectedLicense: 'LGPL-3.0-only',
    distribution: 'local',
    roots: ['findsecbugs-plugin/src/main/resources/injection-sinks', 'findsecbugs-plugin/src/main/java'],
    licenseFiles: ['LICENSE', 'COPYING', 'NOTICE'],
  },
];

function parseArgs(argv) {
  const args = {
    initLock: false,
    workspace: process.env.HOME ? path.join(process.env.HOME, '.cache/shannon-rule-upstreams') : undefined,
    outDir: undefined,
    lock: LOCK_PATH,
    allowLicenseMismatch: [],
  };
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    const next = argv[i + 1];
    switch (token) {
      case '--init-lock': args.initLock = true; break;
      case '--workspace': args.workspace = next; i += 1; break;
      case '--out-dir': args.outDir = next; i += 1; break;
      case '--lock': args.lock = next; i += 1; break;
      case '--allow-license-mismatch': args.allowLicenseMismatch = (next ?? '').split(',').map((s) => s.trim()).filter(Boolean); i += 1; break;
      case '--help': case '-h': args.help = true; break;
      default:
        if (token && token.startsWith('--')) throw new Error(`unknown flag ${token}`);
    }
  }
  return args;
}

const HELP = `usage: node scripts/sync-java-security-rules.mjs [--init-lock] --workspace <dir> --out-dir <dir> [--lock <file>] [--allow-license-mismatch id[,id]]
  --init-lock   create the lock from the current upstream HEADs (only when no lock exists)
  --workspace   directory holding the codeql/taie/fsb clones
  --out-dir     directory for production.json, local-with-fsb.json and reports (never the repo)
  --allow-license-mismatch  acknowledge a whole-repository licence that differs from the expected
                            licence (recorded in the report) so its default import is not blocked
The lock pins each upstream commit SHA; later runs reuse it and refuse to upgrade.`;

function sha256String(text) {
  return createHash('sha256').update(text).digest('hex');
}

async function sha256File(file) {
  const buf = await fsp.readFile(file);
  return createHash('sha256').update(buf).digest('hex');
}

function git(args, cwd) {
  return execFileSync('git', args, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
}

function cloneUrl(repository) {
  const mirror = process.env.SHANNON_GIT_MIRROR;
  const url = `${repository}.git`;
  return mirror ? `${mirror}${url}` : url;
}

function ensureRepo(upstream, workspace, initLock) {
  const dir = path.join(workspace, upstream.id);
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(workspace, { recursive: true });
    process.stderr.write(`cloning ${upstream.id} (${upstream.branch})...\n`);
    git(['clone', '--depth', '1', '--filter=blob:none', '--sparse', '--branch', upstream.branch, cloneUrl(upstream.repository), dir], workspace);
  }
  // Always extend the sparse checkout so licence files used for the §3.3 audit are on disk,
  // even for clones created before this rule existed. Idempotent.
  git(['-C', dir, 'sparse-checkout', 'set', ...upstream.roots, ...(upstream.licenseFiles ?? [])], workspace);
  if (initLock) return git(['-C', dir, 'rev-parse', 'HEAD'], workspace);
  return undefined;
}

async function walk(dir, out) {
  let entries;
  try {
    entries = await fsp.readdir(dir, { withFileTypes: true });
  } catch {
    return out;
  }
  entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  for (const entry of entries) {
    const abs = path.join(dir, entry.name);
    if (entry.isDirectory()) await walk(abs, out);
    else if (entry.isFile()) out.push(abs);
  }
  return out;
}

/** Detect the licence family from a repository licence file's text, for the §3.3 audit. */
function detectLicense(text) {
  const head = text.split(/\r?\n/).slice(0, 30).join('\n');
  if (/GNU LESSER GENERAL PUBLIC LICENSE/i.test(head)) return 'LGPL-3.0-only';
  if (/GNU GENERAL PUBLIC LICENSE/i.test(head)) return 'GPL-3.0-only';
  if (/MIT License/i.test(head)) return 'MIT';
  if (/Apache License/i.test(head) && /Version 2\.0/i.test(head)) return 'Apache-2.0';
  return undefined;
}

async function enumerateUpstream(upstream, workspace) {
  const repoDir = path.join(workspace, upstream.id);
  const files = [];
  if (upstream.id === 'codeql') {
    const root = path.join(repoDir, 'java/ql/lib/ext');
    for (const abs of await walk(root, [])) {
      if (/\.model\.(json|ya?ml)$/.test(abs)) files.push(path.relative(repoDir, abs).split(path.sep).join('/'));
    }
  } else if (upstream.id === 'taie') {
    const root = path.join(repoDir, 'src/main/resources/commonly-used-taint-config');
    for (const abs of await walk(root, [])) {
      const within = path.relative(root, abs).split(path.sep).join('/');
      if (/^(source|sink)\/injection\/.*\.ya?ml$/.test(within)) {
        files.push(path.relative(repoDir, abs).split(path.sep).join('/'));
      }
    }
  } else {
    const sinkDir = path.join(repoDir, 'findsecbugs-plugin/src/main/resources/injection-sinks');
    const javaDir = path.join(repoDir, 'findsecbugs-plugin/src/main/java');
    for (const abs of await walk(sinkDir, [])) {
      if (abs.endsWith('.txt')) files.push(path.relative(repoDir, abs).split(path.sep).join('/'));
    }
    for (const abs of await walk(javaDir, [])) {
      if (abs.endsWith('.java')) files.push(path.relative(repoDir, abs).split(path.sep).join('/'));
    }
  }
  files.sort();
  const licenses = [];
  for (const name of upstream.licenseFiles ?? []) {
    const abs = path.join(repoDir, name);
    if (fs.existsSync(abs)) {
      const text = await fsp.readFile(abs, 'utf8');
      licenses.push({ path: name, sha256: await sha256File(abs), detected: detectLicense(text) });
    }
  }
  return { files, licenses };
}

/** Resolve FSB detector `loadConfiguredSinks("file", BUG_PATTERN)` bindings, constants included. */
function resolveFsbBugPatterns(detectorSources) {
  const map = new Map();
  for (const { content } of detectorSources) {
    const consts = {};
    for (const m of content.matchAll(/(?:static\s+final|final\s+static)\s+String\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*"([^"]*)"/g)) {
      consts[m[1]] = m[2];
    }
    for (const m of content.matchAll(/loadConfiguredSinks\(\s*"([^"]+)"\s*,\s*(?:"([^"]*)"|([A-Za-z_][A-Za-z0-9_]*))\s*\)/g)) {
      const file = m[1];
      const pattern = m[2] !== undefined ? m[2] : consts[m[3]];
      if (pattern === undefined) continue;
      if (!map.has(file)) map.set(file, new Set());
      map.get(file).add(pattern);
    }
  }
  return map;
}

async function readText(file) {
  return fsp.readFile(file, 'utf8');
}

async function buildLock(args) {
  const upstreams = [];
  const fetchedAt = new Date().toISOString();
  for (const spec of UPSTREAMS) {
    const commit = ensureRepo(spec, args.workspace, true);
    if (!commit || !/^[0-9a-f]{40}$/.test(commit)) {
      throw new Error(`could not resolve a 40-char commit for ${spec.id}`);
    }
    const { files, licenses } = await enumerateUpstream(spec, args.workspace);
    if (files.length === 0) throw new Error(`no files enumerated for ${spec.id}`);
    if (licenses.length === 0) throw new Error(`no licence file found for ${spec.id}`);
    const fileEntries = [];
    for (const rel of files) {
      fileEntries.push({ path: rel, sha256: await sha256File(path.join(args.workspace, spec.id, rel)) });
    }
    const detected = licenses.map((l) => l.detected).filter(Boolean);
    const licenseStatus =
      detected.length > 0 && detected.every((d) => d === spec.expectedLicense) ? 'verified' : 'mismatch';
    upstreams.push({
      id: spec.id,
      repository: spec.repository,
      branch: spec.branch,
      commit,
      license: spec.license,
      expectedLicense: spec.expectedLicense,
      licenseStatus,
      distribution: spec.distribution,
      roots: spec.roots,
      files: fileEntries,
      licenses,
    });
  }
  return { schemaVersion: 1, fetchedAt, generatedAt: fetchedAt.slice(0, 10), upstreams };
}

async function verifyAndLoadLock(args) {
  if (!fs.existsSync(args.lock)) {
    throw new Error(`lock ${args.lock} does not exist; run with --init-lock first`);
  }
  const lock = JSON.parse(await readText(args.lock));
  const byId = new Map(lock.upstreams.map((u) => [u.id, u]));
  for (const spec of UPSTREAMS) {
    const locked = byId.get(spec.id);
    if (!locked) throw new Error(`lock is missing upstream ${spec.id}`);
    const dir = path.join(args.workspace, spec.id);
    if (!fs.existsSync(dir)) {
      ensureRepo(spec, args.workspace, false);
    }
    if (!fs.existsSync(dir)) throw new Error(`upstream ${spec.id} is not available in ${args.workspace}`);
    let head = git(['-C', dir, 'rev-parse', 'HEAD'], args.workspace);
    if (head !== locked.commit) {
      try {
        git(['-C', dir, 'fetch', '--depth', '1', 'origin', locked.commit], args.workspace);
        git(['-C', dir, 'checkout', '--detach', locked.commit], args.workspace);
        head = git(['-C', dir, 'rev-parse', 'HEAD'], args.workspace);
      } catch (error) {
        throw new Error(`could not materialize locked commit ${locked.commit} for ${spec.id}: ${error.message}`);
      }
    }
    if (head !== locked.commit) throw new Error(`${spec.id} HEAD ${head} != locked ${locked.commit}`);
    for (const entry of locked.files) {
      const file = path.join(dir, entry.path);
      if (!fs.existsSync(file)) throw new Error(`${spec.id}:${entry.path} is missing`);
      const digest = await sha256File(file);
      if (digest !== entry.sha256) throw new Error(`${spec.id}:${entry.path} digest ${digest} != locked ${entry.sha256}`);
    }
    for (const entry of locked.licenses ?? []) {
      const file = path.join(dir, entry.path);
      if (!fs.existsSync(file)) throw new Error(`${spec.id}: licence file ${entry.path} is missing`);
      const digest = await sha256File(file);
      if (digest !== entry.sha256) throw new Error(`${spec.id}: licence ${entry.path} digest ${digest} != locked ${entry.sha256}`);
    }
  }
  return lock;
}

const FORMAT_BY_ID = { codeql: 'codeql', taie: 'taie', fsb: 'fsb' };

async function buildInputs(workspace, lock) {
  const inputs = [];
  const byId = new Map(lock.upstreams.map((u) => [u.id, u]));
  for (const spec of UPSTREAMS) {
    const locked = byId.get(spec.id);
    const dir = path.join(workspace, spec.id);
    if (spec.id === 'fsb') {
      const javaRels = locked.files.filter((f) => f.path.endsWith('.java'));
      const sinkRels = locked.files.filter((f) => f.path.endsWith('.txt'));
      const detectors = [];
      for (const rel of javaRels) detectors.push({ content: await readText(path.join(dir, rel.path)) });
      const patterns = resolveFsbBugPatterns(detectors);
      for (const rel of sinkRels) {
        const base = path.basename(rel.path);
        const found = patterns.get(base);
        const bugPattern = found && found.size === 1 ? [...found][0] : undefined;
        inputs.push({
          path: rel.path,
          format: 'fsb',
          content: await readText(path.join(dir, rel.path)),
          repository: spec.repository,
          commit: locked.commit,
          license: locked.license,
          ...(bugPattern !== undefined ? { bugPattern } : {}),
        });
      }
      continue;
    }
    const modelRels = spec.id === 'codeql'
      ? locked.files.filter((f) => /\.model\.(json|ya?ml)$/.test(f.path))
      : locked.files.filter((f) => /\.ya?ml$/.test(f.path));
    for (const rel of modelRels) {
      inputs.push({
        path: rel.path,
        format: FORMAT_BY_ID[spec.id],
        content: await readText(path.join(dir, rel.path)),
        repository: spec.repository,
        commit: locked.commit,
        license: locked.license,
      });
    }
  }
  return inputs;
}

function ledgerJsonl(ledger) {
  return `${ledger.map((row) => JSON.stringify(row)).join('\n')}\n`;
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.help) {
    process.stdout.write(`${HELP}\n`);
    return;
  }
  if (!args.workspace || !args.outDir) throw new Error('--workspace and --out-dir are required');
  if (args.initLock && fs.existsSync(args.lock)) {
    throw new Error(`lock ${args.lock} already exists; --init-lock may only create it once`);
  }

  let lock;
  if (args.initLock) {
    lock = await buildLock(args);
    await fsp.writeFile(args.lock, `${JSON.stringify(lock, null, 2)}\n`, 'utf8');
    process.stderr.write(`wrote lock ${args.lock}\n`);
  } else {
    lock = await verifyAndLoadLock(args);
  }

  const inputs = await buildInputs(args.workspace, lock);
  const result = importRules(inputs);
  const lockSha = sha256String(JSON.stringify(lock));
  const generatedAt = lock.generatedAt;

  const curated = JSON.parse(await readText(CURATED_PATH));
  const defaultIds = new Set(lock.upstreams.filter((u) => u.distribution === 'default').map((u) => u.id));
  const defaultFormats = new Set([...defaultIds].map((id) => FORMAT_BY_ID[id]));
  const defaultRules = result.rules.filter((rule) => defaultFormats.has(originFormatOf(rule)));
  const fsbRules = result.rules.filter((rule) => originFormatOf(rule) === 'fsb');
  // Preserve the deterministic (id-sorted) order of imported rules for byte-stable output.
  const productionRules = mergeRuleSets(curated.rules, defaultRules);
  const localRules = mergeRuleSets(productionRules, fsbRules);

  const ruleVersion = `jsec-${sha256String(`${JSON.stringify(productionRules)}\n${lockSha}`).slice(0, 16)}`;
  const productionArtifact = buildRuleSetArtifact(productionRules, ruleVersion, generatedAt);
  const localArtifact = buildRuleSetArtifact(localRules, `local-${ruleVersion}`, generatedAt);

  const licenseMismatches = lock.upstreams
    .filter((u) => u.licenseStatus !== 'verified')
    .map((u) => ({ id: u.id, expected: u.expectedLicense, actual: u.license }));

  // §3.3: a whole-repository licence that differs from the expected licence blocks that source's
  // default import until the lead acknowledges it explicitly with --allow-license-mismatch.
  const acknowledged = new Set(args.allowLicenseMismatch);
  const unacknowledged = licenseMismatches.filter((m) => !acknowledged.has(m.id));
  if (unacknowledged.length > 0) {
    throw new Error(
      `licence mismatch blocks the default import: ${JSON.stringify(unacknowledged)}. ` +
        `Re-run with --allow-license-mismatch ${unacknowledged.map((m) => m.id).join(',')} once the licence is reviewed.`,
    );
  }

  const productionHash = sha256String(`${JSON.stringify(productionArtifact, null, 2)}\n`);
  const productionStats = summarize(productionRules, curated.rules.length);
  const rejectedReasons = {};
  for (const row of result.ledger) {
    if (row.status !== 'unsupported' && row.status !== 'out_of_scope' && row.status !== 'malformed' && row.status !== 'license_unverified') {
      continue;
    }
    const reasons = (rejectedReasons[row.source] ??= {});
    const code = row.reason_code ?? row.status;
    reasons[code] = (reasons[code] ?? 0) + 1;
  }
  const curatedApis = new Set(curated.rules.map((rule) => apiKeyOf(rule)));
  const sourceOverlap = summarizeOverlap(productionRules, curatedApis);
  const report = {
    generatedAt,
    lockSha,
    ruleVersion,
    productionSha256: productionHash,
    production: productionStats,
    sourceOverlap,
    rejectedReasons,
    bySource: result.report.bySource,
    totals: result.report.totals,
    predicates: result.report.predicates,
    unsupportedExamples: result.report.unsupportedExamples,
    licenseMismatches,
    approvedLicenseMismatch: args.allowLicenseMismatch,
    upstreams: lock.upstreams.map((u) => ({ id: u.id, commit: u.commit, license: u.license, expectedLicense: u.expectedLicense, licenseStatus: u.licenseStatus, distribution: u.distribution, fileCount: u.files.length, licenses: u.licenses ?? [] })),
  };

  const defaultLedger = result.ledger.filter((row) => defaultFormats.has(row.source));
  const fsbLedger = result.ledger.filter((row) => row.source === 'fsb');

  const tmp = await fsp.mkdtemp(path.join(args.outDir, '.sync-'));
  try {
    await fsp.writeFile(path.join(tmp, 'production.json'), `${JSON.stringify(productionArtifact, null, 2)}\n`, 'utf8');
    await fsp.writeFile(path.join(tmp, 'local-with-fsb.json'), `${JSON.stringify(localArtifact, null, 2)}\n`, 'utf8');
    await fsp.writeFile(path.join(tmp, 'import-report.json'), `${JSON.stringify(report, null, 2)}\n`, 'utf8');
    await fsp.writeFile(path.join(tmp, 'import-rows.jsonl'), ledgerJsonl(defaultLedger), 'utf8');
    await fsp.writeFile(path.join(tmp, 'fsb-import-report.json'), `${JSON.stringify({ rules: fsbRules.length, ledgerRows: fsbLedger.length }, null, 2)}\n`, 'utf8');
    await fsp.writeFile(path.join(tmp, 'fsb-import-rows.jsonl'), ledgerJsonl(fsbLedger), 'utf8');
    for (const name of ['production.json', 'local-with-fsb.json', 'import-report.json', 'import-rows.jsonl', 'fsb-import-report.json', 'fsb-import-rows.jsonl']) {
      await fsp.rename(path.join(tmp, name), path.join(args.outDir, name));
    }
  } finally {
    await fsp.rm(tmp, { recursive: true, force: true });
  }

  process.stdout.write(
    `production: ${productionRules.length} rules (${productionStats.externalOriginRules} from upstream) ` +
      `ruleVersion=${ruleVersion} sha256=${productionHash.slice(0, 16)}\n`,
  );
  for (const [id, stats] of Object.entries(result.report.bySource)) {
    process.stdout.write(`  ${id}: files=${stats.files} raw=${stats.rawRows} imported=${stats.importedRules} api=${stats.apiCount}\n`);
  }
  if (licenseMismatches.length > 0) {
    process.stdout.write(`license mismatches: ${JSON.stringify(licenseMismatches)}\n`);
  }
}

function originFormatOf(rule) {
  const origin = rule.origin[0];
  if (!origin) return undefined;
  if (origin.repository.includes('codeql')) return 'codeql';
  if (origin.repository.includes('Tai-e')) return 'taie';
  if (origin.repository.includes('find-sec-bugs')) return 'fsb';
  return undefined;
}

/** Stable API identity used for overlap accounting. */
function apiKeyOf(rule) {
  const { package: pkg, class: cls, method, signature } = rule.match;
  return `${pkg ?? ''}.${cls ?? ''}${method ? `.${method}` : ''}${signature ?? ''}`;
}

/** Per default-source API counts including overlap with and novelty beyond the curated baseline. */
function summarizeOverlap(rules, curatedApis) {
  const bySource = {};
  for (const rule of rules) {
    const origin = rule.origin[0];
    if (!origin) continue;
    const id = originFormatOf(rule);
    if (id === undefined || id === 'fsb') continue;
    const entry = (bySource[id] ??= { apis: new Set(), overlap: new Set() });
    const key = apiKeyOf(rule);
    entry.apis.add(key);
    if (curatedApis.has(key)) entry.overlap.add(key);
  }
  const out = {};
  for (const [id, entry] of Object.entries(bySource)) {
    out[id] = {
      apis: entry.apis.size,
      curatedOverlapApis: entry.overlap.size,
      netNewApis: entry.apis.size - entry.overlap.size,
    };
  }
  return out;
}

function summarize(rules, baselineCount) {
  let external = 0;
  const types = {};
  const roles = {};
  const apis = new Set();
  for (const rule of rules) {
    const o = rule.origin[0];
    if (o && !o.repository.startsWith('shannon:')) external += 1;
    for (const t of rule.vulnerability_types) types[t] = (types[t] ?? 0) + 1;
    roles[rule.role] = (roles[rule.role] ?? 0) + 1;
    if (rule.match.class) apis.add(`${rule.match.package ?? ''}.${rule.match.class}.${rule.match.method ?? ''}`);
  }
  return {
    totalRules: rules.length,
    baselineRules: baselineCount,
    externalOriginRules: external,
    netNewRules: rules.length - baselineCount,
    apiCount: apis.size,
    byVulnerabilityType: types,
    byRole: roles,
  };
}

main().catch((error) => {
  process.stderr.write(`sync-java-security-rules: ${error.stack ?? error.message}\n`);
  process.exit(1);
});
