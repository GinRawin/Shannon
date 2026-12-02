/**
 * Audit the Java source/sink rule set for provenance, legality, mapping and reproducibility.
 *
 *   pnpm --filter @shannon/worker build
 *   node scripts/audit-java-security-rules.mjs \
 *     --lock apps/worker/src/services/java-security/data/upstream-rules.lock.json \
 *     --rules /tmp/shannon-rules/production.json \
 *     --report /tmp/shannon-rules/import-report.json
 *
 * The audit exits non-zero on the first failed invariant and prints every checked fact. It never
 * touches the network. `--kind-map` defaults to the committed `upstream-kind-map.json`. When the
 * provided `--rules` file is the default production artifact, the committed runtime rule file must
 * be byte-identical to it, and the worker's own rule hash must match the audited content; pass
 * `--local` to skip that runtime binding for the local-only (FSB) artifact.
 */
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const DATA_DIR = path.join(repoRoot, 'apps/worker/src/services/java-security/data');
const RUNTIME_RULES = path.join(DATA_DIR, 'java-security-rules.json');
const DEFAULT_KIND_MAP = path.join(DATA_DIR, 'upstream-kind-map.json');

const KNOWN_REPOSITORIES = new Set([
  'https://github.com/github/codeql',
  'https://github.com/pascal-lab/Tai-e',
  'https://github.com/find-sec-bugs/find-sec-bugs',
]);
const KNOWN_ROLES = new Set(['source', 'sink', 'transform', 'security_boundary']);
const KNOWN_TYPES = new Set(['injection', 'xss', 'ssrf', 'auth', 'authz']);
const KNOWN_KINDS = new Set(['method_call', 'constructor', 'annotation']);
const KNOWN_TARGETS = new Set(['argument', 'receiver', 'return', 'parameter', 'annotation', 'xml_body', 'none']);
const KNOWN_FILTERS = new Set(['never', 'proven_constant_only', 'format_aware']);
const TERMINAL_STATUSES = new Set([
  'accepted_new',
  'accepted_merged',
  'unsupported',
  'out_of_scope',
  'license_unverified',
  'malformed',
]);

function fail(message) {
  throw new Error(message);
}
function assert(condition, message) {
  if (!condition) fail(message);
}

function parseArgs(argv) {
  const args = {
    lock: path.join(DATA_DIR, 'upstream-rules.lock.json'),
    rules: undefined,
    report: undefined,
    kindMap: DEFAULT_KIND_MAP,
    local: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    const next = argv[i + 1];
    switch (token) {
      case '--lock': args.lock = next; i += 1; break;
      case '--rules': args.rules = next; i += 1; break;
      case '--report': args.report = next; i += 1; break;
      case '--kind-map': args.kindMap = next; i += 1; break;
      case '--local': args.local = true; break;
      case '--help': case '-h': args.help = true; break;
      default:
        if (token && token.startsWith('--')) fail(`unknown flag ${token}`);
    }
  }
  return args;
}

function sha256Bytes(buf) {
  return createHash('sha256').update(buf).digest('hex');
}

const HEX64 = /^[0-9a-f]{64}$/;
const HEX40 = /^[0-9a-f]{40}$/;

let checks = 0;
const note = (message) => {
  checks += 1;
  process.stdout.write(`ok  ${message}\n`);
};

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.help) {
    process.stdout.write(
      'usage: node scripts/audit-java-security-rules.mjs --lock <lock.json> --rules <rules.json> ' +
        '[--report <report.json>] [--kind-map <map.json>] [--local]\n',
    );
    return;
  }
  assert(args.rules !== undefined, '--rules is required');

  // ---------------------------------------------------------------- lock
  const lock = JSON.parse(await fsp.readFile(args.lock, 'utf8'));
  assert(lock.schemaVersion === 1, `lock schemaVersion ${lock.schemaVersion} != 1`);
  assert(Array.isArray(lock.upstreams) && lock.upstreams.length >= 2, 'lock must pin at least two upstreams');
  const lockedFiles = new Map(); // repository -> Set(file)
  const lockedCommits = new Map(); // repository -> commit
  const distributionById = new Map();
  for (const upstream of lock.upstreams) {
    assert(typeof upstream.id === 'string' && upstream.id.length > 0, 'upstream is missing id');
    assert(typeof upstream.repository === 'string', `${upstream.id} is missing repository`);
    assert(HEX40.test(upstream.commit), `${upstream.id} commit is not a 40-char SHA`);
    assert(Array.isArray(upstream.roots) && upstream.roots.length > 0, `${upstream.id} has no roots`);
    assert(Array.isArray(upstream.files) && upstream.files.length > 0, `${upstream.id} has no files`);
    assert(Array.isArray(upstream.licenses) && upstream.licenses.length > 0, `${upstream.id} records no licence file`);
    assert(['verified', 'mismatch'].includes(upstream.licenseStatus), `${upstream.id} has an unknown licenseStatus`);
    assert(['default', 'local'].includes(upstream.distribution), `${upstream.id} has an unknown distribution`);
    const seen = new Set();
    let previous;
    for (const entry of upstream.files) {
      assert(typeof entry.path === 'string' && entry.path.length > 0, `${upstream.id} file without a path`);
      assert(!path.isAbsolute(entry.path), `${upstream.id}:${entry.path} is an absolute path`);
      assert(HEX64.test(entry.sha256), `${upstream.id}:${entry.path} has a bad sha256`);
      if (previous !== undefined) assert(previous < entry.path, `${upstream.id} files are not sorted/unique at ${entry.path}`);
      previous = entry.path;
      assert(!seen.has(entry.path), `${upstream.id} lists ${entry.path} twice`);
      seen.add(entry.path);
    }
    lockedFiles.set(upstream.repository, seen);
    lockedCommits.set(upstream.repository, upstream.commit);
    distributionById.set(upstream.id, upstream.distribution);
  }
  note(`lock pins ${lock.upstreams.length} upstreams with sorted, digest-bearing file lists`);

  // ---------------------------------------------------------------- kind map
  const map = JSON.parse(await fsp.readFile(args.kindMap, 'utf8'));
  assert(map.schemaVersion === 1, `kind map schemaVersion ${map.schemaVersion} != 1`);
  const categoryTypes = new Map(); // category -> Set(types)
  for (const group of [map.sourceKinds, map.sinkKinds]) {
    for (const perSource of Object.values(group)) {
      for (const entry of Object.values(perSource)) {
        assert(Array.isArray(entry.vulnerability_types) && entry.vulnerability_types.length > 0, 'kind entry without types');
        const set = categoryTypes.get(entry.category) ?? new Set();
        for (const type of entry.vulnerability_types) set.add(type);
        categoryTypes.set(entry.category, set);
      }
    }
  }
  const mappedCategories = new Set(categoryTypes.keys());
  note(`kind map declares ${mappedCategories.size} categories`);

  // ---------------------------------------------------------------- rules
  const rulesBytes = await fsp.readFile(args.rules);
  const artifact = JSON.parse(rulesBytes.toString('utf8'));
  assert(artifact.schemaVersion === 1, `rules schemaVersion ${artifact.schemaVersion} != 1`);
  assert(Array.isArray(artifact.rules) && artifact.rules.length > 0, 'rules file has no rules');
  assert(typeof artifact.ruleVersion === 'string' && artifact.ruleVersion.length > 0, 'rules file has no ruleVersion');

  const ids = new Set();
  const byType = {};
  const originRepositoryCount = {};
  for (const [index, rule] of artifact.rules.entries()) {
    const where = `rule[${index}] ${rule.id ?? '<no id>'}`;
    assert(typeof rule.id === 'string' && rule.id.length > 0, `${where} is missing id`);
    assert(!ids.has(rule.id), `duplicate rule id ${rule.id}`);
    ids.add(rule.id);
    assert(rule.language === 'java', `${where} language is not java`);
    assert(KNOWN_ROLES.has(rule.role), `${where} has an unknown role ${rule.role}`);
    assert(KNOWN_KINDS.has(rule.match?.kind), `${where} has an unknown match.kind`);
    assert(Array.isArray(rule.vulnerability_types) && rule.vulnerability_types.length > 0, `${where} has no types`);
    for (const type of rule.vulnerability_types) {
      assert(KNOWN_TYPES.has(type), `${where} has an unknown type ${type}`);
      byType[type] = (byType[type] ?? 0) + 1;
    }
    assert(typeof rule.category === 'string' && rule.category.length > 0, `${where} has no category`);
    assert(KNOWN_FILTERS.has(rule.constant_filter), `${where} has an unknown constant_filter`);
    assert(typeof rule.reason === 'string' && rule.reason.length > 0, `${where} has no reason`);
    const arity = rule.match.arity;
    if (arity !== undefined) {
      assert(Number.isInteger(arity) && arity >= 0, `${where} has an invalid arity`);
    }
    assert(KNOWN_TARGETS.has(rule.sensitive?.target), `${where} has an unknown sensitive.target`);
    const indexes = rule.sensitive.indexes;
    if (indexes !== undefined) {
      assert(Array.isArray(indexes), `${where} has non-array sensitive.indexes`);
      const unique = new Set(indexes);
      assert(unique.size === indexes.length, `${where} repeats a sensitive index`);
      for (const idx of indexes) {
        assert(Number.isInteger(idx) && idx >= 0, `${where} has an invalid sensitive index`);
        if (rule.sensitive.target === 'argument' && typeof arity === 'number') {
          assert(idx < arity, `${where} index ${idx} is out of range for arity ${arity}`);
        }
      }
    }
    assert(Array.isArray(rule.origin) && rule.origin.length > 0, `${where} has no origin`);

    const external = rule.origin.filter((origin) => !String(origin.repository).startsWith('shannon:'));
    if (external.length > 0) {
      for (const origin of external) {
        assert(
          KNOWN_REPOSITORIES.has(origin.repository),
          `${where} cites an unknown upstream repository ${origin.repository}`,
        );
        assert(
          lockedCommits.get(origin.repository) === origin.commit,
          `${where} cites commit ${origin.commit} but the lock pins ${lockedCommits.get(origin.repository)}`,
        );
        const files = lockedFiles.get(origin.repository);
        assert(files?.has(origin.file), `${where} cites ${origin.file} which the lock does not pin`);
        assert(typeof origin.original_rule === 'string' && origin.original_rule.length > 0, `${where} lacks original_rule`);
        originRepositoryCount[origin.repository] = (originRepositoryCount[origin.repository] ?? 0) + 1;
      }
      assert(mappedCategories.has(rule.category), `${where} imported category ${rule.category} is not in the kind map`);
      const allowed = categoryTypes.get(rule.category);
      for (const type of rule.vulnerability_types) {
        assert(allowed.has(type), `${where} type ${type} is not allowed for category ${rule.category}`);
      }
    }
  }
  note(`all ${artifact.rules.length} rules have unique ids, legal params, and traceable provenance`);
  note(`vulnerability-type coverage: ${JSON.stringify(byType)}`);

  const defaultRepos = [];
  for (const upstream of lock.upstreams) {
    if (upstream.distribution === 'default') defaultRepos.push(upstream.repository);
  }
  for (const repository of defaultRepos) {
    assert(
      (originRepositoryCount[repository] ?? 0) > 0,
      `default upstream ${repository} contributes no rule in ${args.rules}`,
    );
  }
  note(`every default upstream contributes rules: ${JSON.stringify(originRepositoryCount)}`);

  // ---------------------------------------------------------------- report
  const fileSha = sha256Bytes(rulesBytes);
  if (args.report !== undefined) {
    const report = JSON.parse(await fsp.readFile(args.report, 'utf8'));
    for (const [source, stats] of Object.entries(report.bySource ?? {})) {
      const sum = Object.values(stats.statuses ?? {}).reduce((acc, n) => acc + n, 0);
      assert(sum === stats.rawRows, `${source} ledger raw ${stats.rawRows} != sum of statuses ${sum}`);
      for (const status of Object.keys(stats.statuses ?? {})) {
        assert(TERMINAL_STATUSES.has(status), `${source} has a non-terminal status ${status}`);
      }
      assert(stats.importedRules <= stats.rawRows, `${source} imported more rules than raw rows`);
    }
    const totalSum = Object.values(report.totals?.statuses ?? {}).reduce((acc, n) => acc + n, 0);
    assert(totalSum === report.totals?.rawInputs, `totals raw ${report.totals?.rawInputs} != sum ${totalSum}`);
    assert(
      report.production?.totalRules === artifact.rules.length,
      `report totalRules ${report.production?.totalRules} != ${artifact.rules.length}`,
    );
    assert(report.productionSha256 === fileSha, `report productionSha256 ${report.productionSha256} != file ${fileSha}`);
    note('import report ledger counts reconcile and match the rules file digest');
  } else {
    note('no --report supplied; skipped ledger reconciliation');
  }

  // ---------------------------------------------------------------- runtime binding
  if (!args.local) {
    const runtimeBytes = await fsp.readFile(RUNTIME_RULES);
    assert(
      sha256Bytes(runtimeBytes) === fileSha,
      `the worker rule file ${RUNTIME_RULES} is not byte-identical to ${args.rules}`,
    );
    const { loadRuleSet } = await import('../apps/worker/dist/services/java-security/index.js');
    const loaded = loadRuleSet();
    const structural = createHash('sha256').update(JSON.stringify(artifact)).digest('hex');
    assert(loaded.hash === structural, `worker hash ${loaded.hash} != audited structural hash ${structural}`);
    assert(loaded.version === artifact.ruleVersion, `worker version ${loaded.version} != ${artifact.ruleVersion}`);
    assert(loaded.rules.length === artifact.rules.length, 'worker loaded a different rule count');
    note(`worker loads the audited content (hash ${loaded.hash.slice(0, 16)}, ${loaded.rules.length} rules)`);
  } else {
    note('--local: skipped the committed runtime rule-file binding');
  }

  process.stdout.write(`audit-java-security-rules: ${checks} checks passed\n`);
}

main().catch((error) => {
  process.stderr.write(`audit-java-security-rules: FAILED\n${error.stack ?? error.message}\n`);
  process.exit(1);
});
