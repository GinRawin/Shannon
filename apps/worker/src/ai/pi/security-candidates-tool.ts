// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * Agent-facing `find_security_candidates` tool.
 *
 * The tool is read-only with respect to the target sources: it writes the *complete* candidate list
 * for the requested page into the Shannon scratchpad and returns only a short header, a bounded
 * preview, and the artifact path. The full list therefore survives large pages that would otherwise
 * be cut by an inline size cap. It never prints absolute paths or full rule detail, and it never
 * claims a candidate is a confirmed vulnerability.
 */

import { createHash } from 'node:crypto';
import { mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { defineTool, type ToolDefinition } from '@earendil-works/pi-coding-agent';
import { Type } from 'typebox';
import { loadSecurityCandidatesConfig } from '../../services/java-security/cache.js';
import { findSecurityCandidates } from '../../services/java-security/service.js';
import {
  type FindSecurityCandidatesOutput,
  type FindStatus,
  MAX_UNRESOLVED_ARTIFACT_BYTES,
  MAX_UNRESOLVED_RESULTS,
  type SecurityCandidate,
  type UnresolvedCandidate,
  VULNERABILITY_TYPES,
  type VulnerabilityType,
} from '../../services/java-security/types.js';

/** Hard cap for the inline fallback text used when the artifact cannot be written. */
const MAX_INLINE_CHARS = 16_000;
/** Number of candidates echoed inline when the artifact was written; the rest live in the file. */
const INLINE_PREVIEW_CANDIDATES = 8;
/** Relative scratchpad subdirectory that holds the full result artifacts. */
export const SECURITY_CANDIDATES_RESULTS_SUBDIR = '.shannon/scratchpad/security-candidates';
/** Page size used by the automatic sub-agent prefetch (the tool's own `limit` default). */
export const SECURITY_CANDIDATES_PREFETCH_LIMIT = 100;
/** Upper bound on the text a prefetch may inject into a child prompt, before it collapses to paths. */
export const MAX_SECURITY_CANDIDATES_PREFETCH_CHARS = 12_000;
/** Hard cap on the inline preview of unresolved navigation leads (never the full list). */
const INLINE_PREVIEW_UNRESOLVED = 3;

export interface SecurityCandidatesToolOptions {
  /** Absolute directory for the full result artifacts. Defaults to `<sourceDir>/<RESULTS_SUBDIR>`. */
  readonly outputDir?: string;
  /** Safe run context echoed into the structured tool-call log when available. */
  readonly context?: { readonly run_id?: string; readonly stage?: string; readonly child_session_id?: string };
  /** Structured diagnostic sink; a no-op when omitted. Never fed back into the model context. */
  readonly log?: (event: SecurityCandidatesLogEvent) => void;
}

/** Structured record for one `find_security_candidates` invocation (§9). */
export interface SecurityCandidatesLogEvent {
  readonly event: 'security_candidates_call';
  readonly run_id?: string;
  readonly stage?: string;
  readonly child_session_id?: string;
  readonly query_type: string;
  readonly function_name_present: boolean;
  readonly limit: number;
  readonly rule_version?: string;
  readonly rule_hash?: string;
  readonly snapshot_id?: string;
  readonly status: string;
  readonly symbol_status: string;
  readonly returned: number;
  readonly has_more: boolean;
  readonly classified_total: number;
  readonly mybatis_xml_candidates: number;
  readonly unclassified_total: number;
  readonly unresolved_total: number;
  readonly unresolved_written: number;
  readonly unresolved_truncated: boolean;
  readonly matched_before_filter: number;
  readonly filtered_constant: number;
  readonly excluded_duplicates: number;
  readonly rejected_type_mismatch: number;
  readonly rejected_signature_mismatch: number;
  readonly filtered_low_confidence: number;
  readonly symbol_requested_sites: number;
  readonly symbol_resolved_sites: number;
  readonly symbol_partial_sites: number;
  readonly symbol_unresolved_sites: number;
  readonly symbol_ms: number;
  readonly dependency_jars_used: number;
  readonly dependency_missing: number;
  readonly dependency_conflicts: number;
  /** True only for a real time-budget overrun, not for size/count/parse/dir coverage gaps. */
  readonly timeout: boolean;
  readonly coverage_complete: boolean;
  readonly scan_incomplete: boolean;
  readonly incomplete_reasons: readonly string[];
  readonly scan_elapsed_ms: number;
  readonly query_elapsed_ms: number;
  readonly results_file?: string;
  readonly unresolved_results_file?: string;
}

export function isSecurityCandidatesAgent(agentName: string | null): boolean {
  return agentName === 'pre-recon' || agentName === 'recon';
}

/**
 * Role keywords mapped to the vulnerability classes a sub-agent is expected to care about. The
 * prefetch scans the child's description plus task prompt, so a role like "SSRF external request
 * tracer" resolves to `ssrf` while "security pattern hunter" resolves to `auth`/`authz`. Patterns
 * are anchored to avoid `auth` matching `authorization`/`authz`.
 */
const TYPE_PATTERNS: ReadonlyArray<{ readonly type: VulnerabilityType; readonly patterns: readonly RegExp[] }> = [
  {
    type: 'injection',
    patterns: [
      /injection/,
      /\binject\b/,
      /\bsqli\b/,
      /\bsql\b/,
      /command injection/,
      /\brce\b/,
      /deserializ/,
      /\bssti\b/,
      /template injection/,
      /path traversal/,
      /\btraversal\b/,
      /\blfi\b/,
      /\brfi\b/,
      /\bxxe\b/,
    ],
  },
  {
    type: 'xss',
    patterns: [/cross-site scripting/, /cross site scripting/, /\bxss\b/, /\bdom\b/, /innerhtml/, /render context/],
  },
  {
    type: 'ssrf',
    patterns: [
      /\bssrf\b/,
      /server-side request/,
      /server side request/,
      /outbound request/,
      /external request/,
      /network request/,
      /\bhttp client\b/,
    ],
  },
  {
    type: 'auth',
    patterns: [
      /authentication/,
      /\bauth\b/,
      /\blogin\b/,
      /\bsession\b/,
      /\bjwt\b/,
      /\boauth\b/,
      /\bpassword/,
      /credential/,
      /\btoken\b/,
    ],
  },
  {
    type: 'authz',
    patterns: [
      /authoriz/,
      /\bauthz\b/,
      /access control/,
      /\brbac\b/,
      /privilege/,
      /\bpermission/,
      /\bidor\b/,
      /\brole\b/,
    ],
  },
];

/**
 * Resolve the vulnerability classes relevant to one sub-agent. Every type whose keyword appears in
 * the child text is returned in {@link VULNERABILITY_TYPES} order. When no keyword matches (broad
 * roles such as "architecture scanner"), every type is returned so the automatic prefetch is never
 * silently skipped.
 */
export function resolveSecurityCandidateTypes(childText: string): readonly VulnerabilityType[] {
  const text = childText.toLowerCase();
  const matched = TYPE_PATTERNS.filter(({ patterns }) => patterns.some((pattern) => pattern.test(text))).map(
    ({ type }) => type,
  );
  return matched.length > 0 ? matched : VULNERABILITY_TYPES;
}

function headerLines(
  output: FindSecurityCandidatesOutput,
  unresolvedWritten = output.stats.unresolved_written,
): string[] {
  const lines: string[] = [
    `status=${output.status} symbol_status=${output.symbol_status} type=${output.vulnerability_type} ` +
      `requested=${output.requested} returned=${output.returned} classified_total=${output.stats.classified_total}`,
    `unresolved_total=${output.stats.unresolved_total} unresolved_written=${unresolvedWritten} ` +
      `unresolved_truncated=${output.stats.unresolved_truncated}`,
    `matched_before_filter=${output.stats.matched_before_filter} filtered_constant=${output.stats.filtered_constant} ` +
      `duplicates=${output.stats.excluded_duplicates} files_scanned=${output.stats.files_scanned} ` +
      `files_skipped=${output.stats.files_skipped} parse_errors=${output.stats.parse_errors} timeout=${output.stats.timeout}`,
  ];
  // `timeout` above is a real time overrun only; coverage gaps (size/count/dir/parse) are named
  // separately here so an agent can tell an unmet budget from a time-budget stop.
  if (output.stats.scan_incomplete) {
    lines.push(
      `coverage=incomplete reasons=${output.stats.incomplete_reasons.join(',') || 'unspecified'} ` +
        `timeout=${output.stats.timeout}`,
    );
  } else {
    lines.push('coverage=complete');
  }
  if (output.snapshot_id !== undefined) lines.push(`snapshot=${output.snapshot_id.slice(0, 16)}`);
  // Surface the MyBatis XML coverage counters whenever the XML pass did anything, so an agent can
  // never read a `complete` status without seeing whether XML files were skipped or left unscanned.
  if (
    output.stats.mybatis_xml_files_scanned > 0 ||
    output.stats.mybatis_xml_files_skipped > 0 ||
    output.stats.mybatis_xml_parse_errors > 0 ||
    output.stats.mybatis_xml_position_failures > 0
  ) {
    lines.push(
      `mybatis_xml: files=${output.stats.mybatis_xml_files_scanned} mappers=${output.stats.mybatis_mapper_files} ` +
        `candidates=${output.stats.mybatis_xml_candidates} parse_errors=${output.stats.mybatis_xml_parse_errors} ` +
        `parse_warnings=${output.stats.mybatis_xml_parse_warnings} skipped=${output.stats.mybatis_xml_files_skipped} ` +
        `position_failures=${output.stats.mybatis_xml_position_failures}`,
    );
  }
  return lines;
}

function unresolvedLines(candidate: UnresolvedCandidate): string[] {
  const location = `${candidate.file}:${candidate.line}${candidate.column !== undefined ? `:${candidate.column}` : ''}`;
  const reasons = candidate.reason_codes.length > 0 ? ` reasons=${candidate.reason_codes.join(',')}` : '';
  return [
    `- ${location} [unclassified/name_only] ${candidate.function} ` +
      `(possible_rules=${candidate.possible_rule_count})${reasons}`,
    `    ${candidate.code}`,
  ];
}

function candidateLines(candidate: SecurityCandidate): string[] {
  const location = `${candidate.file}:${candidate.line}${candidate.column !== undefined ? `:${candidate.column}` : ''}`;
  const symbol = candidate.containing_symbol !== undefined ? ` ${candidate.containing_symbol}` : '';
  const head =
    `- ${location} [${candidate.role}/${candidate.category}] ${candidate.function} ` +
    `(${candidate.confidence}, const=${candidate.constant_state})${symbol}`;
  if (candidate.candidate_source === 'mybatis_xml') {
    // MyBatis XML candidates keep every piece of XML metadata the agent needs to trace the sink.
    return [
      head,
      ...(candidate.placeholder_expression !== undefined ? [`    expression=${candidate.placeholder_expression}`] : []),
      ...(candidate.mapper_namespace !== undefined ? [`    mapper_namespace=${candidate.mapper_namespace}`] : []),
      ...(candidate.statement_type !== undefined ? [`    statement_type=${candidate.statement_type}`] : []),
      ...(candidate.statement_id !== undefined ? [`    statement_id=${candidate.statement_id}`] : []),
      `    SQL: ${candidate.code}`,
      `    Reason: ${candidate.reason}`,
    ];
  }
  return [head, `    ${candidate.code}`, `    ${candidate.reason}`];
}

function tailLines(output: FindSecurityCandidatesOutput, warnings: readonly string[]): string[] {
  const lines: string[] = [];
  if (output.next_cursor !== undefined) lines.push(`next_cursor=${output.next_cursor}`);
  if (warnings.length > 0) lines.push(`warnings: ${warnings.join('; ')}`);
  return lines;
}

function clampInline(text: string): string {
  return text.length > MAX_INLINE_CHARS ? `${text.slice(0, MAX_INLINE_CHARS - 20)}\n…(truncated)` : text;
}

function slug(value: string): string {
  const cleaned = value
    .toLowerCase()
    .replace(/[^a-z0-9]+/gu, '-')
    .replace(/^-+|-+$/gu, '');
  return cleaned.slice(0, 40) || 'query';
}

/** Deterministic artifact name for one query page; the cursor hash keeps pages distinct. */
function artifactName(vulnerabilityType: string, functionName: string | undefined, cursor: string | undefined): string {
  const parts = [vulnerabilityType];
  if (functionName !== undefined) parts.push(slug(functionName));
  if (cursor !== undefined) {
    parts.push(`page-${createHash('sha256').update(cursor).digest('hex').slice(0, 8)}`);
  }
  return `${parts.join('_')}.txt`;
}

/**
 * Deterministic name for the independent unresolved-navigation artifact. All pages of one
 * snapshot+category/function query share it, so it deliberately omits the page cursor and instead
 * binds a short snapshot+query hash so concurrent snapshots never overwrite each other (§7.2).
 */
function unresolvedArtifactName(
  vulnerabilityType: string,
  functionName: string | undefined,
  snapshotId: string | undefined,
): string {
  const hash = createHash('sha256')
    .update(`${snapshotId ?? 'no-snapshot'}\u0000${vulnerabilityType}\u0000${functionName ?? ''}`)
    .digest('hex')
    .slice(0, 8);
  const parts = [vulnerabilityType];
  if (functionName !== undefined) parts.push(slug(functionName));
  parts.push(hash);
  return `${parts.join('_')}_unresolved.txt`;
}

function toPosix(value: string): string {
  return value.split(path.sep).join('/');
}

/** Build the agent-facing text: full list when the artifact failed, else header + preview + path. */
function formatInline(
  output: FindSecurityCandidatesOutput,
  warnings: readonly string[],
  artifactPath: string | undefined,
  unresolvedPath: string | undefined,
  unresolvedWritten: number,
  includeUnresolvedPreview = true,
): string {
  const header = headerLines(output, unresolvedWritten);
  if (artifactPath !== undefined) {
    const preview = output.candidates.slice(0, INLINE_PREVIEW_CANDIDATES).flatMap(candidateLines);
    const remaining = output.candidates.length - Math.min(output.candidates.length, INLINE_PREVIEW_CANDIDATES);
    const unresolvedPreview =
      unresolvedPath === undefined || !includeUnresolvedPreview
        ? []
        : [
            'unresolved_preview (navigation leads only, not Source/Sink):',
            ...output.unresolved.slice(0, INLINE_PREVIEW_UNRESOLVED).flatMap(unresolvedLines),
          ];
    const lines = [
      ...header,
      `results_file=${artifactPath}`,
      `results_count=${output.returned} of ${output.stats.matched_before_filter} matched candidates written to results_file`,
      ...(unresolvedPath !== undefined ? [`unresolved_results_file=${unresolvedPath}`] : []),
      ...(output.returned === 0 ? ['(no candidates)'] : preview),
      ...(remaining > 0 ? [`…(+${remaining} more candidate${remaining === 1 ? '' : 's'} in results_file)`] : []),
      ...unresolvedPreview,
      ...tailLines(output, warnings),
      `hint: read or grep results_file for the full untruncated list; the inline preview above is partial.`,
      ...(unresolvedPath !== undefined
        ? [
            'hint: unresolved_results_file lists name-related calls without type evidence; it is navigation ' +
              'only, never a Source/Sink or vulnerability conclusion.',
          ]
        : []),
    ];
    return clampInline(lines.join('\n'));
  }
  const lines = [
    ...header,
    ...(unresolvedPath !== undefined ? [`unresolved_results_file=${unresolvedPath}`] : []),
    ...(output.returned === 0 ? ['(no candidates)'] : output.candidates.flatMap(candidateLines)),
    ...tailLines(output, warnings),
    ...(unresolvedPath !== undefined
      ? [
          'hint: unresolved_results_file lists name-related calls without type evidence; it is navigation ' +
            'only, never a Source/Sink or vulnerability conclusion.',
        ]
      : []),
  ];
  return clampInline(lines.join('\n'));
}

interface SecurityCandidatesQueryParams {
  readonly vulnerability_type: VulnerabilityType;
  readonly limit: number;
  readonly function_name?: string;
  readonly cursor?: string;
}

interface SecurityCandidatesQueryRun {
  /** Agent-facing text: the same body the tool returns for this page. */
  readonly text: string;
  /**
   * Prefetch-safe variant: identical to {@link text} except it never expands the unresolved
   * navigation body (§7.4 — only the main preview, the paths and the unresolved counts may be
   * injected into a sub-agent prompt).
   */
  readonly prefetchText: string;
  /** Scratchpad-relative POSIX path of the full artifact, when it was written. */
  readonly resultsFile?: string;
  /** Scratchpad-relative POSIX path of the unresolved-navigation artifact, when one was written. */
  readonly unresolvedFile?: string;
  readonly unresolvedTotal: number;
  readonly unresolvedWritten: number;
  readonly unresolvedTruncated: boolean;
  /** De-duplicated classified candidates for this query (excludes unclassified navigation). */
  readonly classifiedTotal: number;
  /** De-duplicated MyBatis XML candidates present in this snapshot (query-independent). */
  readonly mybatisXmlCandidates: number;
  readonly returned: number;
  readonly status: FindStatus;
  readonly hasMore: boolean;
}

/**
 * Run one candidate page and persist its full list to the scratchpad. Shared by the tool's
 * `execute` and the automatic sub-agent prefetch so both produce byte-identical artifacts and emit
 * the same §9 structured log record. Never mutates the target sources.
 */
async function runSecurityCandidatesQuery(
  sourceDir: string,
  outputDir: string,
  params: SecurityCandidatesQueryParams,
  options: SecurityCandidatesToolOptions,
): Promise<SecurityCandidatesQueryRun> {
  const context = options.context ?? {};
  const startedAt = Date.now();
  const output = await findSecurityCandidates(
    {
      vulnerability_type: params.vulnerability_type,
      limit: params.limit,
      ...(params.function_name !== undefined && { function_name: params.function_name }),
      ...(params.cursor !== undefined && { cursor: params.cursor }),
    },
    { sourceDir },
  );

  const warnings = [...output.warnings];

  // 1. Independent unresolved-navigation artifact (§7.2). It holds only name-related leads without
  // type evidence, is shared by every page of the same query, and is capped by entries and bytes
  // independently of the main results.
  const unresolvedTotal = output.unresolved.length;
  let unresolvedFile: string | undefined;
  let unresolvedWritten = 0;
  if (unresolvedTotal > 0) {
    try {
      const absolutePath = path.join(
        outputDir,
        unresolvedArtifactName(params.vulnerability_type, params.function_name, output.snapshot_id),
      );
      const header = [
        'unresolved_navigation_only=true',
        'note: name-related calls whose receiver type or inheritance evidence is insufficient. They are',
        'note: navigation leads only — not a Source/Sink and not a vulnerability conclusion.',
        `status=${output.status} symbol_status=${output.symbol_status} type=${output.vulnerability_type}` +
          `${params.function_name !== undefined ? ` function=${params.function_name}` : ''}`,
      ];
      const body: string[] = [];
      let bytes = 0;
      for (const candidate of output.unresolved) {
        if (unresolvedWritten >= MAX_UNRESOLVED_RESULTS) break;
        const lines = unresolvedLines(candidate);
        const chunkBytes = Buffer.byteLength(`${lines.join('\n')}\n`, 'utf8');
        if (bytes + chunkBytes > MAX_UNRESOLVED_ARTIFACT_BYTES) break;
        body.push(...lines);
        bytes += chunkBytes;
        unresolvedWritten += 1;
      }
      const truncated = unresolvedWritten < unresolvedTotal || output.stats.unresolved_truncated;
      const text = [...header, `unresolved_truncated=${truncated}`, `unresolved_written=${unresolvedWritten}`, ...body];
      await mkdir(outputDir, { recursive: true });
      await writeFile(absolutePath, `${text.join('\n')}\n`, 'utf8');
      unresolvedFile = toPosix(path.relative(sourceDir, absolutePath));
    } catch (error) {
      warnings.push(
        `failed to write unresolved navigation artifact: ${error instanceof Error ? error.message : String(error)}; ` +
          `${unresolvedTotal} leads were not saved`,
      );
      unresolvedWritten = 0;
    }
  }
  const unresolvedTruncated = unresolvedTotal > 0 && unresolvedWritten < unresolvedTotal;

  let resultsFile: string | undefined;
  try {
    const absolutePath = path.join(
      outputDir,
      artifactName(params.vulnerability_type, params.function_name, params.cursor),
    );
    const body = [
      ...headerLines(output, unresolvedWritten),
      ...(output.returned === 0 ? ['(no candidates)'] : output.candidates.flatMap(candidateLines)),
      ...tailLines(output, warnings),
    ].join('\n');
    await mkdir(outputDir, { recursive: true });
    await writeFile(absolutePath, `${body}\n`, 'utf8');
    resultsFile = toPosix(path.relative(sourceDir, absolutePath));
  } catch (error) {
    warnings.push(
      `failed to write full result artifact: ${error instanceof Error ? error.message : String(error)}; ` +
        'returning the candidate list inline instead',
    );
  }

  if (options.log !== undefined) {
    options.log({
      event: 'security_candidates_call',
      ...(context.run_id !== undefined && { run_id: context.run_id }),
      ...(context.stage !== undefined && { stage: context.stage }),
      ...(context.child_session_id !== undefined && { child_session_id: context.child_session_id }),
      query_type: params.vulnerability_type,
      function_name_present: params.function_name !== undefined && params.function_name.length > 0,
      limit: params.limit,
      ...(output.rule_version !== undefined && { rule_version: output.rule_version }),
      ...(output.rule_hash !== undefined && { rule_hash: output.rule_hash }),
      ...(output.snapshot_id !== undefined && { snapshot_id: output.snapshot_id }),
      status: output.status,
      symbol_status: output.symbol_status,
      returned: output.returned,
      has_more: output.has_more,
      classified_total: output.stats.classified_total,
      mybatis_xml_candidates: output.stats.mybatis_xml_candidates,
      unclassified_total: output.stats.unclassified_total,
      unresolved_total: unresolvedTotal,
      unresolved_written: unresolvedWritten,
      unresolved_truncated: unresolvedTruncated,
      matched_before_filter: output.stats.matched_before_filter,
      filtered_constant: output.stats.filtered_constant,
      excluded_duplicates: output.stats.excluded_duplicates,
      rejected_type_mismatch: output.stats.rejected_type_mismatch,
      rejected_signature_mismatch: output.stats.rejected_signature_mismatch,
      filtered_low_confidence: output.stats.filtered_low_confidence,
      symbol_requested_sites: output.stats.symbol_requested_sites,
      symbol_resolved_sites: output.stats.symbol_resolved_sites,
      symbol_partial_sites: output.stats.symbol_partial_sites,
      symbol_unresolved_sites: output.stats.symbol_unresolved_sites,
      symbol_ms: output.stats.symbol_ms,
      dependency_jars_used: output.stats.dependency_jars_used,
      dependency_missing: output.stats.dependency_missing,
      dependency_conflicts: output.stats.dependency_conflicts,
      timeout: output.stats.timeout,
      coverage_complete: output.stats.coverage_complete,
      scan_incomplete: output.stats.scan_incomplete,
      incomplete_reasons: output.stats.incomplete_reasons,
      scan_elapsed_ms: output.timings?.scan_ms ?? Date.now() - startedAt,
      query_elapsed_ms: output.timings?.query_ms ?? Date.now() - startedAt,
      ...(resultsFile !== undefined && { results_file: resultsFile }),
      ...(unresolvedFile !== undefined && { unresolved_results_file: unresolvedFile }),
    });
  }

  return {
    text: formatInline(output, warnings, resultsFile, unresolvedFile, unresolvedWritten),
    prefetchText: formatInline(output, warnings, resultsFile, unresolvedFile, unresolvedWritten, false),
    ...(resultsFile !== undefined && { resultsFile }),
    ...(unresolvedFile !== undefined && { unresolvedFile }),
    unresolvedTotal,
    unresolvedWritten,
    unresolvedTruncated,
    classifiedTotal: output.stats.classified_total,
    mybatisXmlCandidates: output.stats.mybatis_xml_candidates,
    returned: output.returned,
    status: output.status,
    hasMore: output.has_more,
  };
}

/** Create the candidate search tool bound to one source root. */
export function createSecurityCandidatesTool(
  sourceDir: string,
  options: SecurityCandidatesToolOptions = {},
): ToolDefinition {
  const outputDir = options.outputDir ?? path.join(sourceDir, SECURITY_CANDIDATES_RESULTS_SUBDIR);
  return defineTool({
    name: 'find_security_candidates',
    label: 'Find Security Candidates',
    description:
      'Read-only navigation aid for Java source and MyBatis Mapper XML source/sink candidates. Returns ' +
      'possible source/sink/security-boundary locations (file:line) for a vulnerability type, optionally ' +
      'narrowed by a function or API name. MyBatis Mapper XML dollar-brace string-substitution sinks appear as ' +
      'injection candidates with their namespace, statement id and expression. The complete candidate list ' +
      'for the requested page is written to a Shannon scratchpad file and its path is returned; the inline ' +
      'response is only a short preview. Name-related calls whose receiver type could not be proven are ' +
      'written to a separate unresolved_results_file as navigation leads only, never as Source/Sink. ' +
      'Results are unverified leads; absence of results is not proof of absence.',
    promptSnippet:
      'find_security_candidates: write the full Java/MyBatis-XML source/sink/boundary candidate list to a scratchpad file and return its path',
    parameters: Type.Object({
      vulnerability_type: Type.Union(
        VULNERABILITY_TYPES.map((value) => Type.Literal(value)),
        { description: 'Vulnerability class to search for.' },
      ),
      limit: Type.Integer({
        minimum: 1,
        maximum: 100,
        description: 'Maximum number of candidates to return this page (1..100).',
      }),
      function_name: Type.Optional(
        Type.String({
          description:
            'Optional method or fully-qualified API name to narrow the search, e.g. "executeQuery" or "java.sql.Statement.executeQuery".',
        }),
      ),
      cursor: Type.Optional(
        Type.String({ description: 'Opaque cursor from a previous call to fetch the next page of the same query.' }),
      ),
    }),
    async execute(_toolCallId, params) {
      const run = await runSecurityCandidatesQuery(
        sourceDir,
        outputDir,
        {
          vulnerability_type: params.vulnerability_type,
          limit: params.limit,
          ...(params.function_name !== undefined && { function_name: params.function_name }),
          ...(params.cursor !== undefined && { cursor: params.cursor }),
        },
        options,
      );
      return {
        content: [{ type: 'text' as const, text: run.text }],
        details: {
          ...(run.resultsFile !== undefined && { results_file: run.resultsFile }),
          returned: run.returned,
          classified_total: run.classifiedTotal,
          mybatis_xml_candidates: run.mybatisXmlCandidates,
          unresolved_total: run.unresolvedTotal,
          unresolved_written: run.unresolvedWritten,
          unresolved_truncated: run.unresolvedTruncated,
          ...(run.unresolvedFile !== undefined && { unresolved_results_file: run.unresolvedFile }),
        },
      };
    },
  });
}

/** The sub-agent identity the prefetch resolves a query set from. */
export interface SecurityCandidatesPrefetchChild {
  readonly description?: string | undefined;
  readonly prompt: string;
}

function formatPrefetchBlock(
  runs: ReadonlyArray<{ type: VulnerabilityType; run: SecurityCandidatesQueryRun }>,
): string | undefined {
  if (runs.length === 0) return undefined;
  const intro =
    'Automatic Java source/sink candidate snapshot for this sub-agent, generated by the host before this ' +
    'first turn. These are unverified leads at file:line, not confirmed vulnerabilities. Read or grep each ' +
    'results_file for the untruncated list; find_security_candidates is still available to refine or paginate. ' +
    'An unresolved_results_file, when present, is optional navigation only (name-related calls without type ' +
    'evidence), is never a Source/Sink, and is not injected here. Absence of a candidate is not proof of absence.';
  const full = [
    '<security_candidates>',
    intro,
    ...runs.map(({ run }) => run.prefetchText),
    '</security_candidates>',
  ].join('\n');
  if (full.length <= MAX_SECURITY_CANDIDATES_PREFETCH_CHARS) return full;
  const compact = runs.map(({ type, run }) =>
    run.resultsFile !== undefined
      ? `- ${type}: results_file=${run.resultsFile} (returned ${run.returned}${run.hasMore ? ', has_more=true' : ''})` +
        (run.unresolvedFile !== undefined
          ? `; unresolved_results_file=${run.unresolvedFile} (navigation only, ${run.unresolvedWritten}/${run.unresolvedTotal}${run.unresolvedTruncated ? ', truncated=true' : ''})`
          : run.unresolvedTotal > 0
            ? `; unresolved=${run.unresolvedTotal} (navigation only, not saved)`
            : '')
      : `- ${type}: unavailable (status=${run.status}); re-run find_security_candidates if needed`,
  );
  return ['<security_candidates>', intro, ...compact, '</security_candidates>'].join('\n');
}

/**
 * Build the automatic sub-agent prefetch: a function that resolves the vulnerability classes
 * relevant to a child (see {@link resolveSecurityCandidateTypes}), runs one candidate page per class,
 * and returns a prompt block listing the scratchpad artifacts. It is best-effort — a failed or
 * unavailable query never throws and never blocks the child from running.
 */
export function createSecurityCandidatesPrefetch(
  sourceDir: string,
  options: SecurityCandidatesToolOptions = {},
): (child: SecurityCandidatesPrefetchChild) => Promise<string | undefined> {
  const outputDir = options.outputDir ?? path.join(sourceDir, SECURITY_CANDIDATES_RESULTS_SUBDIR);
  return async (child) => {
    if (!loadSecurityCandidatesConfig().enabled) return undefined;
    const types = resolveSecurityCandidateTypes(`${child.description ?? ''}\n${child.prompt}`);
    const runs: Array<{ type: VulnerabilityType; run: SecurityCandidatesQueryRun }> = [];
    for (const type of types) {
      try {
        const run = await runSecurityCandidatesQuery(
          sourceDir,
          outputDir,
          { vulnerability_type: type, limit: SECURITY_CANDIDATES_PREFETCH_LIMIT },
          options,
        );
        runs.push({ type, run });
      } catch {
        // Best-effort: one failed page must not stop the remaining classes or the child task.
      }
    }
    return formatPrefetchBlock(runs);
  };
}
