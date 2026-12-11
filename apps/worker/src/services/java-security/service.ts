// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * `findSecurityCandidates` — the read-only entry point shared by the tool wrapper and tests.
 *
 * The service never throws at the agent boundary: infrastructure faults (missing parser, unreadable
 * rules, timeout, missing resolver JAR) become a structured `partial`/`unavailable` result with
 * warnings so the surrounding Pre-Recon/Recon workflow is never broken. Ordinary category results
 * carry only typed/structural candidates; weakly-related calls are returned in the independent
 * `unresolved` navigation list, never in a page.
 */

import { createHash } from 'node:crypto';
import {
  getSecurityIndex,
  type IndexHandle,
  loadSecurityCandidatesConfigDetailed,
  type SecurityCandidatesConfig,
  type SymbolStats,
} from './cache.js';
import { collectCandidates } from './matcher.js';
import { loadRuleSet } from './rules.js';
import {
  type CandidateStats,
  type FindSecurityCandidatesInput,
  type FindSecurityCandidatesOutput,
  MAX_FUNCTION_NAME_LENGTH,
  MAX_UNRESOLVED_RESULTS,
  SORT_VERSION,
  type SymbolStatus,
  type UnresolvedCandidate,
} from './types.js';

interface CursorPayload {
  readonly v: number;
  readonly s: string;
  readonly r: string;
  readonly q: string;
  readonly o: number;
}

function encodeCursor(payload: CursorPayload): string {
  return Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
}

function decodeCursor(cursor: string): CursorPayload | undefined {
  try {
    const parsed = JSON.parse(Buffer.from(cursor, 'base64url').toString('utf8')) as unknown;
    if (typeof parsed !== 'object' || parsed === null) return undefined;
    const { v, s, r, q, o } = parsed as Record<string, unknown>;
    if (typeof v !== 'number' || typeof s !== 'string' || typeof r !== 'string' || typeof q !== 'string')
      return undefined;
    if (typeof o !== 'number' || !Number.isInteger(o) || o < 0) return undefined;
    return { v, s, r, q, o };
  } catch {
    return undefined;
  }
}

function queryHash(type: string, functionName: string | undefined): string {
  return createHash('sha256')
    .update(`${type}\u0000${functionName ?? ''}`)
    .digest('hex');
}

function clampLimit(limit: number, maxResults: number): number {
  const upper = Math.min(100, maxResults);
  if (!Number.isFinite(limit)) return upper;
  const normalized = Math.trunc(limit);
  if (normalized < 1) return 1;
  return Math.min(normalized, upper);
}

const EMPTY_SYMBOL: SymbolStats = {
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

function emptyStats(handle: IndexHandle | undefined, timeout = false): CandidateStats {
  const symbol = handle?.stats.symbol ?? EMPTY_SYMBOL;
  return {
    matched_before_filter: 0,
    filtered_constant: 0,
    excluded_duplicates: 0,
    files_scanned: handle?.stats.filesScanned ?? 0,
    files_skipped: handle?.stats.filesSkipped ?? 0,
    parse_errors: handle?.stats.parseErrors ?? 0,
    timeout: handle?.stats.timeout ?? timeout,
    symbol_requested_sites: symbol.requested,
    symbol_resolved_sites: symbol.resolved,
    symbol_partial_sites: symbol.partial,
    symbol_unresolved_sites: symbol.unresolved,
    symbol_ms: symbol.ms,
    symbol_status: symbol.status,
    dependency_jars_used: symbol.jarsUsed,
    dependency_missing: symbol.missing,
    dependency_conflicts: symbol.conflicts,
    classified_total: 0,
    unclassified_total: 0,
    unresolved_total: 0,
    unresolved_written: 0,
    unresolved_truncated: false,
    rejected_type_mismatch: 0,
    rejected_signature_mismatch: 0,
    filtered_low_confidence: 0,
    by_confidence: { exact_signature: 0, type_inferred: 0, context_supported: 0, structural: 0, name_only: 0 },
    mybatis_xml_files_scanned: handle?.stats.mybatis_xml_files_scanned ?? 0,
    mybatis_mapper_files: handle?.stats.mybatis_mapper_files ?? 0,
    mybatis_xml_parse_errors: handle?.stats.mybatis_xml_parse_errors ?? 0,
    mybatis_xml_parse_warnings: handle?.stats.mybatis_xml_parse_warnings ?? 0,
    mybatis_xml_files_skipped: handle?.stats.mybatis_xml_files_skipped ?? 0,
    mybatis_xml_position_failures: handle?.stats.mybatis_xml_position_failures ?? 0,
    mybatis_xml_candidates: handle?.stats.mybatis_xml_candidates ?? 0,
    // With no handle (disabled / missing index) there is nothing scanned, so coverage is not proven.
    coverage_complete: handle?.stats.coverageComplete ?? false,
    scan_incomplete: handle === undefined ? true : !handle.stats.coverageComplete,
    incomplete_reasons: handle?.stats.incompleteReasons ?? [],
  };
}

export interface FindSecurityCandidatesOptions {
  readonly sourceDir: string;
  readonly config?: SecurityCandidatesConfig;
}

function symbolStatusOf(handle: IndexHandle | undefined): SymbolStatus {
  return handle?.stats.symbol.status ?? 'disabled';
}

function unavailable(
  input: FindSecurityCandidatesInput,
  limit: number,
  warnings: readonly string[],
): FindSecurityCandidatesOutput {
  return {
    status: 'unavailable',
    vulnerability_type: input.vulnerability_type,
    requested: limit,
    returned: 0,
    symbol_status: 'unavailable',
    candidates: [],
    unresolved: [],
    has_more: false,
    stats: emptyStats(undefined),
    warnings: [...warnings],
  };
}

/** Resolve candidate locations for a single query, with stable cursor pagination. */
export async function findSecurityCandidates(
  input: FindSecurityCandidatesInput,
  options: FindSecurityCandidatesOptions,
): Promise<FindSecurityCandidatesOutput> {
  const loaded = options.config === undefined ? loadSecurityCandidatesConfigDetailed() : undefined;
  const config = options.config ?? (loaded?.config as SecurityCandidatesConfig);
  const warnings: string[] = [...(loaded?.warnings ?? [])];
  const limit = clampLimit(input.limit, config.maxResults);

  let functionName = input.function_name;
  if (functionName !== undefined && functionName.length > MAX_FUNCTION_NAME_LENGTH) {
    functionName = functionName.slice(0, MAX_FUNCTION_NAME_LENGTH);
    warnings.push(`function_name truncated to ${MAX_FUNCTION_NAME_LENGTH} characters`);
  }

  if (!config.enabled) {
    return unavailable(input, limit, ['security candidate search is disabled']);
  }

  let handle: IndexHandle;
  let ruleHash: string;
  let ruleVersion: string;
  const scanStart = Date.now();
  try {
    const ruleSet = loadRuleSet();
    ruleHash = ruleSet.hash;
    ruleVersion = ruleSet.version;
    handle = await getSecurityIndex(options.sourceDir, config, loaded?.warnings ?? []);
  } catch (error) {
    return unavailable(input, limit, [
      `security candidate index unavailable: ${error instanceof Error ? error.message : String(error)}`,
    ]);
  }
  const scanMs = Date.now() - scanStart;
  warnings.push(...handle.warnings);

  const queryStart = Date.now();
  const collect = collectCandidates(handle.index, loadRuleSet(), {
    type: input.vulnerability_type,
    ...(functionName !== undefined && { functionName }),
  });
  const queryMs = Date.now() - queryStart;
  const ordered = collect.ordered;
  const snapshotId = handle.index.snapshotId;
  const qHash = queryHash(input.vulnerability_type, functionName);
  const symbol = handle.stats.symbol;

  const unresolvedTotal = collect.unresolved.length;
  const cappedUnresolved: readonly UnresolvedCandidate[] = collect.unresolved.slice(0, MAX_UNRESOLVED_RESULTS);
  const unresolvedTruncated = unresolvedTotal > cappedUnresolved.length;
  if (unresolvedTruncated) {
    warnings.push(
      `unresolved navigation list was truncated to ${MAX_UNRESOLVED_RESULTS} of ${unresolvedTotal} leads; refine the query or read the source directly`,
    );
  }

  const baseStats: CandidateStats = {
    matched_before_filter: collect.matchedBeforeFilter,
    filtered_constant: collect.filteredConstant,
    excluded_duplicates: collect.excludedDuplicates,
    files_scanned: handle.stats.filesScanned,
    files_skipped: handle.stats.filesSkipped,
    parse_errors: handle.stats.parseErrors,
    timeout: handle.stats.timeout,
    symbol_requested_sites: symbol.requested,
    symbol_resolved_sites: symbol.resolved,
    symbol_partial_sites: symbol.partial,
    symbol_unresolved_sites: symbol.unresolved,
    symbol_ms: symbol.ms,
    symbol_status: symbol.status,
    dependency_jars_used: symbol.jarsUsed,
    dependency_missing: symbol.missing,
    dependency_conflicts: symbol.conflicts,
    classified_total: collect.classifiedTotal,
    unclassified_total: collect.unclassifiedTotal,
    unresolved_total: unresolvedTotal,
    unresolved_written: 0,
    unresolved_truncated: unresolvedTruncated,
    rejected_type_mismatch: collect.rejectedTypeMismatch,
    rejected_signature_mismatch: collect.rejectedSignatureMismatch,
    filtered_low_confidence: collect.filteredLowConfidence,
    by_confidence: collect.byConfidence,
    mybatis_xml_files_scanned: handle.stats.mybatis_xml_files_scanned,
    mybatis_mapper_files: handle.stats.mybatis_mapper_files,
    mybatis_xml_parse_errors: handle.stats.mybatis_xml_parse_errors,
    mybatis_xml_parse_warnings: handle.stats.mybatis_xml_parse_warnings,
    mybatis_xml_files_skipped: handle.stats.mybatis_xml_files_skipped,
    mybatis_xml_position_failures: handle.stats.mybatis_xml_position_failures,
    mybatis_xml_candidates: handle.stats.mybatis_xml_candidates,
    coverage_complete: handle.stats.coverageComplete,
    scan_incomplete: !handle.stats.coverageComplete,
    incomplete_reasons: handle.stats.incompleteReasons,
  };

  let offset = 0;
  if (input.cursor !== undefined) {
    const decoded = decodeCursor(input.cursor);
    if (
      decoded === undefined ||
      decoded.v !== SORT_VERSION ||
      decoded.s !== snapshotId ||
      decoded.r !== ruleHash ||
      decoded.q !== qHash
    ) {
      return {
        status: 'invalid_cursor',
        vulnerability_type: input.vulnerability_type,
        requested: limit,
        returned: 0,
        snapshot_id: snapshotId,
        symbol_status: symbolStatusOf(handle),
        candidates: [],
        unresolved: [],
        has_more: false,
        stats: { ...baseStats, unresolved_total: 0 },
        warnings: [...warnings, 'cursor does not match the current index snapshot, rule version, or query'],
      };
    }
    offset = decoded.o;
  }

  const page = ordered.slice(offset, offset + limit);
  const hasMore = offset + limit < ordered.length;
  const nextCursor = hasMore
    ? encodeCursor({ v: SORT_VERSION, s: snapshotId, r: ruleHash, q: qHash, o: offset + limit })
    : undefined;

  const symbolStatus = symbolStatusOf(handle);
  const symbolDegraded = symbolStatus === 'partial' || symbolStatus === 'unavailable';
  // One unified verdict: any scan coverage gap (file/dir/timeout/parse/position) is already folded
  // into `coverageComplete`, so a `complete` status is only possible when nothing was left unscanned.
  const status = !handle.stats.coverageComplete || symbolDegraded ? 'partial' : 'complete';
  return {
    status,
    vulnerability_type: input.vulnerability_type,
    requested: limit,
    returned: page.length,
    snapshot_id: snapshotId,
    rule_version: ruleVersion,
    rule_hash: ruleHash,
    symbol_status: symbolStatus,
    timings: { scan_ms: scanMs, query_ms: queryMs, symbol_ms: symbol.ms },
    candidates: page,
    unresolved: cappedUnresolved,
    ...(nextCursor !== undefined && { next_cursor: nextCursor }),
    has_more: hasMore,
    stats: baseStats,
    warnings,
  };
}
