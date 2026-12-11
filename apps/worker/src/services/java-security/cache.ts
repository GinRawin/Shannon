// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * Snapshot identity, in-process single-flight, and a workspace-isolated disk cache.
 *
 * The snapshot binds the index to the *content* of the scanned files (per-file SHA-256), the rule
 * version, the scan parameters, the index schema version, and the symbol-resolution identity
 * (resolver JAR digest, JDK version, dependency JAR contents, budgets) — never to Git HEAD alone, so
 * uncommitted edits, dependency changes and rule upgrades all invalidate it. Concurrent callers in
 * one process share a single build *and a single resolver run*; a new process re-hashes cheaply and
 * reuses the parsed index from disk only when the symbol pass completed.
 */

import { createHash } from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import {
  type IndexResult,
  indexFiles,
  type ScanOptions,
  type ScanResult,
  type ScanSkipReason,
  type SkippedScanFile,
  scanSourceFiles,
} from './indexer.js';
import { MYBATIS_XML_PARSER_VERSION, MYBATIS_XML_SCANNER_VERSION, scanMyBatisMapperXml } from './mybatis-xml.js';
import { type LoadedRuleSet, loadRuleSet } from './rules.js';
import { collectDependencyJars } from './symbol-dependencies.js';
import {
  makeResolverWorkspace,
  type ResolverFileRequest,
  type ResolverRun,
  readJdkVersion,
  removeResolverWorkspace,
  resolverJarSha256,
  runSymbolResolver,
  SYMBOL_PROTOCOL_VERSION,
} from './symbol-resolver.js';
import {
  type FileIndexEntry,
  INDEX_SCHEMA_VERSION,
  type MyBatisXmlScanStats,
  type RawIndexFile,
  type RawSite,
  type SecurityCandidate,
  type SymbolReasonCode,
  type SymbolStatus,
} from './types.js';

const CACHE_SCHEMA_VERSION = 4;
const CACHE_RELATIVE_DIR = path.join('.shannon', 'cache', 'security-candidates', 'v4');
/** Hard upper bound on XML files checked, so MyBatis discovery can never dominate the scan. */
const XML_MAX_FILES = 5000;

const DEFAULT_SYMBOL_JAR = '/app/tools/java-security-symbol-resolver/java-security-symbol-resolver.jar';

export interface SecurityCandidatesConfig {
  readonly enabled: boolean;
  readonly timeoutMs: number;
  readonly maxFileBytes: number;
  readonly maxFiles: number;
  readonly maxResults: number;
  readonly symbolSolverEnabled: boolean;
  readonly symbolJarPath: string;
  readonly symbolTimeoutMs: number;
  readonly symbolHeapMb: number;
  readonly symbolMaxJars: number;
  /** JVM binary; `java` on PATH by default. */
  readonly javaBin: string;
}

export interface LoadConfigResult {
  readonly config: SecurityCandidatesConfig;
  readonly warnings: readonly string[];
}

function positiveInt(
  value: string | undefined,
  fallback: number,
  min: number,
  max: number,
  warnings: string[],
  name: string,
): number {
  if (value === undefined || value.trim() === '') return fallback;
  const parsed = Number.parseInt(value, 10);
  if (!Number.isFinite(parsed) || parsed < min || parsed > max) {
    warnings.push(`${name}=${value} is out of range [${min}, ${max}]; using default ${fallback}`);
    return fallback;
  }
  return parsed;
}

/** Read the feature's tunables from the environment, applying the documented defaults. */
export function loadSecurityCandidatesConfig(env: NodeJS.ProcessEnv = process.env): SecurityCandidatesConfig {
  return loadSecurityCandidatesConfigDetailed(env).config;
}

/** Variant that also returns the warnings produced while validating the environment. */
export function loadSecurityCandidatesConfigDetailed(env: NodeJS.ProcessEnv = process.env): LoadConfigResult {
  const warnings: string[] = [];
  const enabled = env.SHANNON_SECURITY_CANDIDATES_ENABLED !== 'false';
  const config: SecurityCandidatesConfig = {
    enabled,
    timeoutMs: positiveInt(
      env.SHANNON_SECURITY_CANDIDATES_TIMEOUT_MS,
      30_000,
      1,
      600_000,
      warnings,
      'SHANNON_SECURITY_CANDIDATES_TIMEOUT_MS',
    ),
    maxFileBytes: positiveInt(
      env.SHANNON_SECURITY_CANDIDATES_MAX_FILE_BYTES,
      1_048_576,
      1,
      64 * 1024 * 1024,
      warnings,
      'SHANNON_SECURITY_CANDIDATES_MAX_FILE_BYTES',
    ),
    maxFiles: positiveInt(
      env.SHANNON_SECURITY_CANDIDATES_MAX_FILES,
      20_000,
      1,
      1_000_000,
      warnings,
      'SHANNON_SECURITY_CANDIDATES_MAX_FILES',
    ),
    maxResults: positiveInt(
      env.SHANNON_SECURITY_CANDIDATES_MAX_RESULTS,
      100,
      1,
      1000,
      warnings,
      'SHANNON_SECURITY_CANDIDATES_MAX_RESULTS',
    ),
    symbolSolverEnabled: env.SHANNON_SECURITY_CANDIDATES_SYMBOL_SOLVER_ENABLED !== 'false',
    symbolJarPath: env.SHANNON_SECURITY_CANDIDATES_SYMBOL_SOLVER_JAR ?? DEFAULT_SYMBOL_JAR,
    symbolTimeoutMs: positiveInt(
      env.SHANNON_SECURITY_CANDIDATES_SYMBOL_TIMEOUT_MS,
      30_000,
      1_000,
      120_000,
      warnings,
      'SHANNON_SECURITY_CANDIDATES_SYMBOL_TIMEOUT_MS',
    ),
    symbolHeapMb: positiveInt(
      env.SHANNON_SECURITY_CANDIDATES_SYMBOL_HEAP_MB,
      768,
      256,
      2048,
      warnings,
      'SHANNON_SECURITY_CANDIDATES_SYMBOL_HEAP_MB',
    ),
    symbolMaxJars: positiveInt(
      env.SHANNON_SECURITY_CANDIDATES_SYMBOL_MAX_JARS,
      512,
      0,
      10_000,
      warnings,
      'SHANNON_SECURITY_CANDIDATES_SYMBOL_MAX_JARS',
    ),
    javaBin: env.SHANNON_SECURITY_CANDIDATES_SYMBOL_JAVA ?? 'java',
  };
  return { config, warnings };
}

export interface SymbolStats {
  readonly requested: number;
  readonly resolved: number;
  readonly partial: number;
  readonly unresolved: number;
  readonly ms: number;
  readonly status: SymbolStatus;
  readonly jarsUsed: number;
  readonly missing: number;
  readonly conflicts: number;
  readonly reasonCodes: readonly SymbolReasonCode[];
}

export interface IndexStats {
  readonly filesScanned: number;
  readonly filesSkipped: number;
  readonly parseErrors: number;
  /** True only when a real time budget was exceeded; coverage gaps are NOT reported here. */
  readonly timeout: boolean;
  /** True only when every scan stage completed with no coverage gap. */
  readonly coverageComplete: boolean;
  /** Machine-readable coverage-gap reasons; empty when {@link coverageComplete} is true. */
  readonly incompleteReasons: readonly string[];
  readonly symbol: SymbolStats;
  /** MyBatis Mapper XML files read and checked for this snapshot. */
  readonly mybatis_xml_files_scanned: number;
  /** MyBatis `<mapper>` files confirmed for this snapshot. */
  readonly mybatis_mapper_files: number;
  /** MyBatis Mapper XML parse failures (error/fatalError) for this snapshot. */
  readonly mybatis_xml_parse_errors: number;
  /** MyBatis Mapper XML files rejected because of a non-allowlisted parser warning. */
  readonly mybatis_xml_parse_warnings: number;
  /**
   * Eligible Mapper XML files that were not scanned (size limit, read/stat failure, or the XML
   * file-count budget). A non-zero value means XML coverage is incomplete.
   */
  readonly mybatis_xml_files_skipped: number;
  /**
   * Mapper XML files whose placeholder positions could not be mapped to the raw source; such files
   * contribute no candidates, so coverage is incomplete.
   */
  readonly mybatis_xml_position_failures: number;
  /** De-duplicated MyBatis XML `${...}` candidates in this snapshot. */
  readonly mybatis_xml_candidates: number;
}

export interface IndexHandle {
  readonly index: RawIndexFile;
  readonly stats: IndexStats;
  readonly warnings: readonly string[];
  readonly fromCache: boolean;
}

const EXCLUDED_DIRS: readonly string[] = [
  'target',
  'build',
  '.gradle',
  '.git',
  'node_modules',
  'vendor',
  '.shannon',
  'out',
  'dist',
  '.idea',
  '.mvn',
  '.settings',
  'generated-sources',
];

function scanOptions(config: SecurityCandidatesConfig): ScanOptions {
  // Java keeps its own budget; XML gets an independent, smaller budget so Mapper files can never
  // crowd out Java files (and vice versa).
  return {
    maxFileBytes: config.maxFileBytes,
    maxFiles: config.maxFiles,
    timeoutMs: config.timeoutMs,
    includedExtensions: ['.java', '.xml'],
    excludedDirs: EXCLUDED_DIRS,
    maxFilesPerExtension: {
      '.java': config.maxFiles,
      '.xml': Math.min(config.maxFiles, XML_MAX_FILES),
    },
  };
}

function scanParamsHash(config: SecurityCandidatesConfig): string {
  return createHash('sha256')
    .update(
      JSON.stringify({
        maxFileBytes: config.maxFileBytes,
        maxFiles: config.maxFiles,
        excluded: EXCLUDED_DIRS,
        mybatisXml: {
          extensions: ['.java', '.xml'],
          maxFiles: Math.min(config.maxFiles, XML_MAX_FILES),
          scannerVersion: MYBATIS_XML_SCANNER_VERSION,
          parserVersion: MYBATIS_XML_PARSER_VERSION,
        },
        symbol: {
          enabled: config.symbolSolverEnabled,
          jar: config.symbolJarPath,
          timeout: config.symbolTimeoutMs,
          heap: config.symbolHeapMb,
          maxJars: config.symbolMaxJars,
          protocol: SYMBOL_PROTOCOL_VERSION,
        },
      }),
    )
    .digest('hex');
}

interface Manifest {
  readonly schemaVersion: number;
  readonly indexSchemaVersion: number;
  readonly ruleVersion: string;
  readonly rulesetHash: string;
  readonly scanParamsHash: string;
  readonly snapshotId: string;
  readonly stats: IndexStats;
}

function cacheDirFor(sourceDir: string): string {
  return path.join(sourceDir, CACHE_RELATIVE_DIR);
}

async function readJsonFile<T>(filePath: string): Promise<T | undefined> {
  try {
    return JSON.parse(await fs.readFile(filePath, 'utf8')) as T;
  } catch {
    return undefined;
  }
}

async function writeAtomic(filePath: string, content: string): Promise<void> {
  const tmp = `${filePath}.tmp.${process.pid}.${Math.random().toString(36).slice(2)}`;
  await fs.writeFile(tmp, content, 'utf8');
  await fs.rename(tmp, filePath);
}

/** Best-effort cross-process lock; correctness does not depend on it (builds are idempotent). */
async function withBuildLock<T>(cacheDir: string, fn: () => Promise<T>): Promise<T> {
  const lockPath = path.join(cacheDir, 'build.lock');
  const staleMs = 60_000;
  const deadline = Date.now() + 30_000;
  let held = false;
  while (Date.now() < deadline) {
    try {
      const handle = await fs.open(lockPath, 'wx');
      await handle.writeFile(`${process.pid} ${new Date().toISOString()}`, 'utf8');
      await handle.close();
      held = true;
      break;
    } catch {
      try {
        const stat = await fs.stat(lockPath);
        if (Date.now() - stat.mtimeMs > staleMs) await fs.unlink(lockPath);
      } catch {
        // lock disappeared between attempts; retry immediately
      }
      await new Promise((resolve) => setTimeout(resolve, 150));
    }
  }
  try {
    return await fn();
  } finally {
    if (held) await fs.unlink(lockPath).catch(() => undefined);
  }
}

function snapshotIdFor(
  entries: readonly { relPath: string; sha256: string }[],
  xmlEntries: readonly { relPath: string; sha256: string }[],
  rulesetHash: string,
  paramsHash: string,
  symbolIdentity: string,
): string {
  const manifest = [...entries, ...xmlEntries]
    .map((entry) => `${entry.relPath}:${entry.sha256}`)
    .sort()
    .join('\n');
  return createHash('sha256')
    .update(
      `${manifest}\n${rulesetHash}\n${paramsHash}\n${symbolIdentity}\n${INDEX_SCHEMA_VERSION}\n${CACHE_SCHEMA_VERSION}`,
    )
    .digest('hex');
}

// --- Source roots --------------------------------------------------------------------------

/** Derive source roots from package declarations, keeping only real, in-tree directories. */
function deriveSourceRoots(
  sourceDir: string,
  entries: readonly FileIndexEntry[],
  absByRel: ReadonlyMap<string, string>,
): string[] {
  const resolvedSourceDir = path.resolve(sourceDir);
  const roots = new Set<string>();
  for (const entry of entries) {
    const abs = absByRel.get(entry.path);
    if (abs === undefined) continue;
    let root = path.dirname(abs);
    const parts = (entry.packageName ?? '').split('.').filter((part) => part.length > 0);
    for (let i = 0; i < parts.length; i += 1) root = path.dirname(root);
    const resolved = path.resolve(root);
    if (!(resolved === resolvedSourceDir || resolved.startsWith(`${resolvedSourceDir}${path.sep}`))) {
      root = path.dirname(abs);
    }
    roots.add(path.resolve(root));
  }
  return [...roots].sort();
}

// --- Symbol pass ---------------------------------------------------------------------------

const MAX_SITE_RECORDS_PER_FILE = 20_000;

function siteRequestName(site: RawSite): string | undefined {
  if (site.kind === 'call') return site.methodName;
  if (site.kind === 'constructor') return site.typeName?.slice(site.typeName.lastIndexOf('.') + 1);
  return undefined;
}

interface SymbolPassResult {
  readonly files: readonly FileIndexEntry[];
  readonly meta: SymbolStats & {
    readonly resolverVersion?: string;
    readonly jarSha256?: string;
    readonly jdkVersion?: string;
  };
  readonly warnings: readonly string[];
  readonly persistable: boolean;
}

async function runSymbolPass(
  sourceDir: string,
  entries: readonly FileIndexEntry[],
  absByRel: ReadonlyMap<string, string>,
  config: SecurityCandidatesConfig,
  ruleNames: { readonly methods: ReadonlySet<string>; readonly constructors: ReadonlySet<string> },
): Promise<SymbolPassResult> {
  const warnings: string[] = [];
  const empty: SymbolStats = {
    requested: 0,
    resolved: 0,
    partial: 0,
    unresolved: 0,
    ms: 0,
    status: 'disabled',
    jarsUsed: 0,
    missing: 0,
    conflicts: 0,
    reasonCodes: [],
  };

  if (!config.symbolSolverEnabled) {
    return { files: entries, meta: empty, warnings, persistable: true };
  }

  // Build the per-file request first: the resolver is only worth starting when at least one call site
  // is related to a rule name. A non-Java project, or one whose calls never touch a rule name, must
  // not spawn a JVM at all (§4.1, §11.1).
  const fileRequests: ResolverFileRequest[] = [];
  const submittedIds: string[] = [];
  const entryByPath = new Map(entries.map((entry) => [entry.path, entry]));
  for (const entry of entries) {
    const sites = entry.sites.filter((site) => {
      if (site.siteId === undefined) return false;
      if (site.kind === 'call') return site.methodName !== undefined && ruleNames.methods.has(site.methodName);
      if (site.kind === 'constructor') {
        const simple = site.typeName?.slice(site.typeName.lastIndexOf('.') + 1);
        return simple !== undefined && ruleNames.constructors.has(simple);
      }
      return false;
    });
    if (sites.length === 0) continue;
    const limited = sites.slice(0, MAX_SITE_RECORDS_PER_FILE);
    fileRequests.push({
      file: entry.path,
      sha256: entry.sha256,
      sites: limited.map((site) => ({
        site_id: site.siteId as string,
        kind: site.kind === 'constructor' ? 'constructor' : 'call',
        name: siteRequestName(site) ?? '',
        name_start_byte: site.nameStartByte ?? site.nodeStartByte ?? 0,
        name_end_byte: site.nameEndByte ?? site.nodeEndByte ?? 0,
        node_start_byte: site.nodeStartByte ?? 0,
        node_end_byte: site.nodeEndByte ?? 0,
      })),
    });
    for (const site of limited) submittedIds.push(site.siteId as string);
  }

  if (fileRequests.length === 0) {
    return { files: entries, meta: empty, warnings, persistable: true };
  }

  const jarSha = await resolverJarSha256(config.symbolJarPath);
  if (jarSha === undefined) {
    warnings.push(
      `symbol resolver JAR was not found at ${config.symbolJarPath}; type resolution disabled for this snapshot`,
    );
    return {
      files: entries,
      meta: { ...empty, status: 'unavailable', reasonCodes: ['process_error'] },
      warnings,
      persistable: false,
    };
  }

  const startedAt = Date.now();
  const dependencies = await collectDependencyJars(sourceDir, {
    maxJars: config.symbolMaxJars,
    excludedDirs: EXCLUDED_DIRS,
    timeoutMs: config.symbolTimeoutMs,
  });
  warnings.push(...dependencies.warnings);

  const jdkVersion = await readJdkVersion(config.javaBin);
  const workspace = await makeResolverWorkspace();
  let run: ResolverRun;
  try {
    run = await runSymbolResolver(
      {
        protocol_version: SYMBOL_PROTOCOL_VERSION,
        source_root: path.resolve(sourceDir),
        source_roots: deriveSourceRoots(sourceDir, entries, absByRel),
        jars: dependencies.jars,
        files: fileRequests,
      },
      {
        jarPath: config.symbolJarPath,
        heapMb: config.symbolHeapMb,
        timeoutMs: config.symbolTimeoutMs,
        workingDirectory: workspace,
        javaBin: config.javaBin,
      },
    );
  } finally {
    await removeResolverWorkspace(workspace);
  }
  warnings.push(...run.warnings);

  // Attach evidence to sites by site_id, rebuilding only the files that gained evidence.
  const evidenceBySite = run.records;
  const files: FileIndexEntry[] = [];
  for (const entry of entries) {
    let changed = false;
    const sites = entry.sites.map((site) => {
      if (site.siteId === undefined) return site;
      const evidence = evidenceBySite.get(site.siteId);
      if (evidence === undefined) return site;
      changed = true;
      return { ...site, symbolEvidence: evidence };
    });
    files.push(changed ? { ...entry, sites } : entry);
  }

  let resolved = 0;
  let partial = 0;
  let unresolved = 0;
  for (const siteId of submittedIds) {
    const evidence = evidenceBySite.get(siteId);
    if (evidence?.status === 'resolved') resolved += 1;
    else if (evidence?.status === 'partial') partial += 1;
    else unresolved += 1;
  }

  let status: SymbolStatus =
    run.status === 'complete' ? 'complete' : run.status === 'partial' ? 'partial' : 'unavailable';
  // A batch that finished but left sites unresolved is still a normal end of the pass.
  const unresolvedAll = submittedIds.length > 0 && resolved === 0 && partial === 0;
  if (status === 'complete' && unresolvedAll) status = 'partial';
  if (status !== 'complete') {
    warnings.push(`symbol resolution status=${status}; type evidence may be incomplete`);
  }

  const meta: SymbolPassResult['meta'] = {
    requested: submittedIds.length,
    resolved,
    partial,
    unresolved,
    ms: run.ms,
    status,
    jarsUsed: dependencies.used,
    missing: dependencies.missing,
    conflicts: dependencies.conflicts,
    reasonCodes: run.reasonCodes,
    ...(run.summary?.resolver_version !== undefined && { resolverVersion: run.summary.resolver_version }),
    jarSha256: jarSha,
    ...(jdkVersion !== undefined && { jdkVersion }),
  };
  void entryByPath;
  void startedAt;
  return { files, meta, warnings, persistable: status === 'complete' };
}

// --- MyBatis XML pass -----------------------------------------------------------------------

interface MyBatisXmlPassResult {
  readonly candidates: readonly SecurityCandidate[];
  readonly stats: MyBatisXmlScanStats;
  readonly warnings: readonly string[];
  readonly truncated: boolean;
  /**
   * Eligible Mapper XML files that the filesystem walk never delivered to this pass, grouped by
   * reason. A read failure here is distinct from a DOM parse failure in `stats.xml_parse_errors`.
   */
  readonly skipped: readonly SkippedScanFile[];
  /** True when {@link skipped} was capped by the walk and does not list every skipped XML file. */
  readonly skippedTruncated: boolean;
  /** Files delivered by the walk that could not be read at scan time (distinct from a DOM parse error). */
  readonly readFailures: number;
}

/** Human-readable wording for a skip reason, so warnings name the actual gap instead of a generic error. */
function xmlSkipReasonText(reason: ScanSkipReason): string {
  switch (reason) {
    case 'file_too_large':
      return 'exceeds the per-file size limit and was not scanned';
    case 'read_error':
      return 'could not be read and was not scanned';
    case 'stat_error':
      return 'could not be statted and was not scanned';
    case 'file_count_budget':
      return 'was beyond the MyBatis XML file-count budget and was not scanned';
    default:
      return 'was not scanned';
  }
}

/**
 * Read and scan each discovered XML file for MyBatis Mapper `${...}` sinks. A per-file failure (read
 * error or parse error) is recorded and skipped; it never fails the whole pass and never hides other
 * files' candidates. The pass honours the scan time budget and stops early with a `truncated` marker.
 *
 * `skippedFiles` are the eligible Mapper XML files the *filesystem walk* never delivered (size
 * limit, read/stat failure, or the per-extension budget). They are reported separately from DOM
 * parse failures so the caller can distinguish a syntax problem from an un-scanned file, and any
 * non-empty set means XML coverage is incomplete.
 */
async function runMyBatisXmlPass(
  xmlFiles: readonly { relPath: string; absPath: string }[],
  deadline: number,
  skippedFiles: readonly SkippedScanFile[],
  skippedTruncated: boolean,
): Promise<MyBatisXmlPassResult> {
  const candidates: SecurityCandidate[] = [];
  const warnings: string[] = [];
  let mapperFiles = 0;
  let parseErrors = 0;
  let parseWarnings = 0;
  let malformed = 0;
  let positionFailures = 0;
  let readFailures = 0;
  let scanned = 0;
  let truncated = false;

  const skipped = skippedFiles.filter((file) => file.extension === '.xml');
  if (skippedTruncated) {
    warnings.push('the list of skipped Mapper XML files was truncated; more XML files may be unscanned');
  }
  for (const file of skipped) {
    warnings.push(`MyBatis Mapper scan: XML file ${file.relPath} ${xmlSkipReasonText(file.reason)}`);
  }
  if (skipped.some((file) => file.reason === 'file_count_budget')) {
    warnings.push('the MyBatis XML file-count budget was reached; some Mapper XML files were not scanned');
  }

  for (const file of xmlFiles) {
    if (Date.now() > deadline) {
      truncated = true;
      warnings.push('MyBatis XML scan reached its time budget; XML results may be incomplete');
      break;
    }
    scanned += 1;
    let content: string;
    try {
      content = await fs.readFile(file.absPath, 'utf8');
    } catch (error) {
      readFailures += 1;
      warnings.push(
        `could not read MyBatis XML ${file.relPath} (${error instanceof Error ? error.message : String(error)}); it was not scanned`,
      );
      continue;
    }
    const result = scanMyBatisMapperXml(file.relPath, content);
    mapperFiles += result.stats.mapper_files_detected;
    parseErrors += result.stats.xml_parse_errors;
    parseWarnings += result.stats.xml_parse_warnings;
    malformed += result.stats.malformed_placeholders;
    positionFailures += result.stats.xml_position_failures;
    for (const candidate of result.candidates) candidates.push(candidate);
    for (const warning of result.warnings) warnings.push(warning);
  }

  const stats: MyBatisXmlScanStats = {
    xml_files_scanned: scanned,
    mapper_files_detected: mapperFiles,
    xml_parse_errors: parseErrors,
    xml_parse_warnings: parseWarnings,
    xml_candidates: candidates.length,
    malformed_placeholders: malformed,
    xml_position_failures: positionFailures,
  };
  return {
    candidates,
    stats,
    warnings,
    truncated,
    skipped,
    skippedTruncated,
    readFailures,
  };
}

// --- Coverage verdict -----------------------------------------------------------------------

interface CoverageAssessment {
  readonly complete: boolean;
  /** True only for a genuine time-budget overrun, never for a size/count/parse/dir gap. */
  readonly timeout: boolean;
  readonly reasons: readonly string[];
}

/**
 * Fold every scan stage into one coverage verdict. Each reason code names the stage and the gap so
 * `partial` can be explained precisely:
 *
 *  - `scan_timeout` / `index_timeout` / `xml_timeout` — a real time budget was exceeded.
 *  - `<ext>_file_count_budget` — a per-extension file-count cap was reached.
 *  - `<ext>_file_too_large` / `<ext>_read_error` / `<ext>_stat_error` — a file was skipped.
 *  - `directory_read_error` — a directory subtree could not be enumerated.
 *  - `java_parse_error` — a Java file failed to parse.
 *  - `xml_read_error` / `xml_parse_error` / `xml_parse_warning` / `xml_position_failure` /
 *    `xml_malformed_placeholder` — an XML file was not fully and reliably scanned.
 */
function assessCoverage(scan: ScanResult, built: IndexResult, xmlPass: MyBatisXmlPassResult): CoverageAssessment {
  const reasons = new Set<string>();
  let timeout = false;

  if (scan.timedOut) {
    timeout = true;
    reasons.add('scan_timeout');
  }
  if (built.truncated) {
    timeout = true;
    reasons.add('index_timeout');
  }
  if (xmlPass.truncated) {
    timeout = true;
    reasons.add('xml_timeout');
  }

  if (scan.directoryFailures.length > 0 || scan.directoryFailuresTruncated) reasons.add('directory_read_error');

  for (const ext of scan.truncatedExtensions) reasons.add(`${ext.slice(1)}_file_count_budget`);
  if (scan.truncated && !scan.timedOut && scan.truncatedExtensions.length === 0) reasons.add('scan_truncated');

  // Per-file skips carry the precise reason (size/read/stat/count); the aggregate counter catches
  // any skip whose detail was dropped by the bounded skip list.
  const detailedExtensions = new Set<string>();
  for (const file of scan.skippedFiles) {
    const base = file.extension.slice(1);
    detailedExtensions.add(base);
    reasons.add(`${base}_${file.reason}`);
  }
  for (const [ext, count] of Object.entries(scan.skippedByExtension)) {
    if (count <= 0) continue;
    const base = ext.slice(1);
    if (!detailedExtensions.has(base)) reasons.add(`${base}_files_skipped`);
  }

  if (built.parseErrors > 0) reasons.add('java_parse_error');

  if (xmlPass.readFailures > 0) reasons.add('xml_read_error');
  if (xmlPass.stats.xml_parse_errors > 0) reasons.add('xml_parse_error');
  if (xmlPass.stats.xml_parse_warnings > 0) reasons.add('xml_parse_warning');
  if (xmlPass.stats.xml_position_failures > 0) reasons.add('xml_position_failure');
  if (xmlPass.stats.malformed_placeholders > 0) reasons.add('xml_malformed_placeholder');

  return { complete: reasons.size === 0, timeout, reasons: [...reasons].sort() };
}

// --- Index build ---------------------------------------------------------------------------

async function computeIndex(
  sourceDir: string,
  config: SecurityCandidatesConfig,
  configWarnings: readonly string[],
): Promise<IndexHandle> {
  const warnings: string[] = [...configWarnings];
  let rulesetHash: string;
  let ruleVersion: string;
  let ruleSet: LoadedRuleSet;
  try {
    ruleSet = loadRuleSet();
    rulesetHash = ruleSet.hash;
    ruleVersion = ruleSet.version;
  } catch (error) {
    throw new Error(`security rule set unavailable: ${error instanceof Error ? error.message : String(error)}`);
  }

  const computeStartedAt = Date.now();
  const scan = await scanSourceFiles(sourceDir, scanOptions(config));
  warnings.push(...scan.warnings);
  const sortedScan = [...scan.files].sort((a, b) => (a.relPath < b.relPath ? -1 : a.relPath > b.relPath ? 1 : 0));
  const files = sortedScan.filter((file) => path.extname(file.relPath).toLowerCase() === '.java');
  const xmlFiles = sortedScan.filter((file) => path.extname(file.relPath).toLowerCase() === '.xml');
  const paramsHash = scanParamsHash(config);
  const absByRel = new Map(files.map((file) => [file.relPath, file.absPath]));

  const built = await indexFiles(sourceDir, files, { timeoutMs: config.timeoutMs });
  warnings.push(...built.warnings);

  // MyBatis XML scanning shares the snapshot's overall scan budget with the Java AST pass.
  const xmlDeadline = computeStartedAt + (config.timeoutMs > 0 ? config.timeoutMs : Number.POSITIVE_INFINITY);
  const xmlPass = await runMyBatisXmlPass(xmlFiles, xmlDeadline, scan.skippedFiles, scan.skippedFilesTruncated);
  warnings.push(...xmlPass.warnings);

  const symbolPass = await runSymbolPass(sourceDir, built.entries, absByRel, config, {
    methods: ruleSet.knownMethodNames,
    constructors: ruleSet.knownConstructorClasses,
  });
  warnings.push(...symbolPass.warnings);

  const symbolMeta = symbolPass.meta;
  const symbolIdentity = JSON.stringify({
    protocol: SYMBOL_PROTOCOL_VERSION,
    enabled: config.symbolSolverEnabled,
    resolverVersion: symbolMeta.resolverVersion ?? null,
    jarSha256: symbolMeta.jarSha256 ?? null,
    jdkVersion: symbolMeta.jdkVersion ?? null,
    budget: config.symbolTimeoutMs,
    heap: config.symbolHeapMb,
    maxJars: config.symbolMaxJars,
  });
  const snapshotId = snapshotIdFor(files, xmlFiles, rulesetHash, paramsHash, symbolIdentity);

  const cacheDir = cacheDirFor(sourceDir);
  const indexPath = path.join(cacheDir, 'index.json');
  const manifestPath = path.join(cacheDir, 'manifest.json');

  // One unified coverage verdict for the whole scan. Every stage that can leave unseen code (file
  // traversal and budgets, directory reads, Java parse, XML reads/parse/position mapping) feeds this,
  // so `complete` is only ever reported when nothing could hide a Source/Sink.
  const coverage = assessCoverage(scan, built, xmlPass);

  // Eligible Mapper XML the walk never delivered (size/read/stat/budget) plus XML reads that failed at
  // scan time. This is a subset of the coverage verdict, kept as an explicit XML-scoped counter.
  const xmlSkipped = (scan.skippedByExtension['.xml'] ?? 0) + xmlPass.readFailures;

  const stats: IndexStats = {
    filesScanned: files.length,
    filesSkipped: scan.skipped,
    parseErrors: built.parseErrors,
    // `timeout` is a real time-budget overrun only; size/count/directory/parse gaps are reported
    // through coverageComplete/incompleteReasons instead of being mislabeled as a timeout.
    timeout: coverage.timeout,
    coverageComplete: coverage.complete,
    incompleteReasons: coverage.reasons,
    symbol: symbolMeta,
    mybatis_xml_files_scanned: xmlPass.stats.xml_files_scanned,
    mybatis_mapper_files: xmlPass.stats.mapper_files_detected,
    mybatis_xml_parse_errors: xmlPass.stats.xml_parse_errors,
    mybatis_xml_parse_warnings: xmlPass.stats.xml_parse_warnings,
    mybatis_xml_files_skipped: xmlSkipped,
    mybatis_xml_position_failures: xmlPass.stats.xml_position_failures,
    mybatis_xml_candidates: xmlPass.stats.xml_candidates,
  };

  // A scan with a coverage gap must neither reuse nor create a reusable cache: an incomplete result
  // would otherwise be served later as if it were complete. Only a complete scan may read a manifest,
  // and only its fresh `stats` (which encode this scan's coverage) are returned on a cache hit.
  let manifest: Manifest | undefined;
  if (coverage.complete) {
    manifest = await readJsonFile<Manifest>(manifestPath);
  } else {
    warnings.push(
      `security candidate scan is incomplete (${coverage.reasons.join(', ')}); the cache was neither reused nor refreshed`,
    );
  }
  if (
    coverage.complete &&
    manifest?.snapshotId === snapshotId &&
    manifest.indexSchemaVersion === INDEX_SCHEMA_VERSION
  ) {
    const cached = await readJsonFile<RawIndexFile>(indexPath);
    if (
      cached !== undefined &&
      cached.snapshotId === snapshotId &&
      Array.isArray(cached.files) &&
      Array.isArray(cached.mybatisXmlCandidates)
    ) {
      return { index: cached, stats, warnings, fromCache: true };
    }
    warnings.push('security candidate cache manifest matched but the index was unreadable; rebuilding');
  }

  const index: RawIndexFile = {
    schemaVersion: CACHE_SCHEMA_VERSION,
    indexSchemaVersion: INDEX_SCHEMA_VERSION,
    ruleVersionHash: rulesetHash,
    scanParamsHash: paramsHash,
    snapshotId,
    filesScanned: files.length,
    filesSkipped: scan.skipped,
    parseErrors: built.parseErrors,
    truncated: stats.timeout,
    files: symbolPass.files,
    mybatisXmlCandidates: xmlPass.candidates,
    mybatisXmlStats: xmlPass.stats,
    symbol: {
      status: symbolMeta.status,
      enabled: config.symbolSolverEnabled,
      protocolVersion: SYMBOL_PROTOCOL_VERSION,
      resolverVersion: symbolMeta.resolverVersion ?? 'unknown',
      ...(symbolMeta.jarSha256 !== undefined && { jarSha256: symbolMeta.jarSha256 }),
      ...(symbolMeta.jdkVersion !== undefined && { jdkVersion: symbolMeta.jdkVersion }),
      requested: symbolMeta.requested,
      resolved: symbolMeta.resolved,
      partial: symbolMeta.partial,
      unresolved: symbolMeta.unresolved,
      reasonCodes: symbolMeta.reasonCodes,
    },
  };

  if (symbolPass.persistable && coverage.complete) {
    try {
      await fs.mkdir(cacheDir, { recursive: true });
      await withBuildLock(cacheDir, async () => {
        await writeAtomic(indexPath, JSON.stringify(index));
        const nextManifest: Manifest = {
          schemaVersion: CACHE_SCHEMA_VERSION,
          indexSchemaVersion: INDEX_SCHEMA_VERSION,
          ruleVersion,
          rulesetHash,
          scanParamsHash: paramsHash,
          snapshotId,
          stats,
        };
        await writeAtomic(manifestPath, JSON.stringify(nextManifest));
      });
    } catch (error) {
      warnings.push(
        `failed to persist security candidate cache: ${error instanceof Error ? error.message : String(error)}`,
      );
    }
  } else if (config.symbolSolverEnabled && !symbolPass.persistable) {
    warnings.push('symbol evidence is partial and was not persisted; a later run will retry type resolution');
  }

  return { index, stats, warnings, fromCache: false };
}

const inFlight = new Map<string, Promise<IndexHandle>>();

/** Resolve the parsed index for a source root, sharing one build per snapshot in this process. */
export async function getSecurityIndex(
  sourceDir: string,
  config: SecurityCandidatesConfig,
  configWarnings: readonly string[] = [],
): Promise<IndexHandle> {
  const key = `${path.resolve(sourceDir)}|${scanParamsHash(config)}`;
  const existing = inFlight.get(key);
  if (existing !== undefined) return existing;
  const promise = computeIndex(sourceDir, config, configWarnings).catch((error) => {
    inFlight.delete(key);
    throw error;
  });
  inFlight.set(key, promise);
  return promise;
}

/** Test-only: drop the in-process index cache. */
export function resetSecurityIndexCache(): void {
  inFlight.clear();
}
