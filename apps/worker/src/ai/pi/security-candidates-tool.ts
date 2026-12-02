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
  type SecurityCandidate,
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
  readonly returned: number;
  readonly has_more: boolean;
  readonly filtered_constant: number;
  readonly scan_elapsed_ms: number;
  readonly query_elapsed_ms: number;
  readonly results_file?: string;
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

function headerLines(output: FindSecurityCandidatesOutput): string[] {
  const lines: string[] = [
    `status=${output.status} type=${output.vulnerability_type} requested=${output.requested} returned=${output.returned} ` +
      `matched_before_filter=${output.stats.matched_before_filter} filtered_constant=${output.stats.filtered_constant} ` +
      `duplicates=${output.stats.excluded_duplicates} files_scanned=${output.stats.files_scanned} ` +
      `files_skipped=${output.stats.files_skipped} parse_errors=${output.stats.parse_errors} timeout=${output.stats.timeout}`,
  ];
  if (output.snapshot_id !== undefined) lines.push(`snapshot=${output.snapshot_id.slice(0, 16)}`);
  return lines;
}

function candidateLines(candidate: SecurityCandidate): string[] {
  const location = `${candidate.file}:${candidate.line}${candidate.column !== undefined ? `:${candidate.column}` : ''}`;
  const symbol = candidate.containing_symbol !== undefined ? ` ${candidate.containing_symbol}` : '';
  return [
    `- ${location} [${candidate.role}/${candidate.category}] ${candidate.function} ` +
      `(${candidate.confidence}, const=${candidate.constant_state})${symbol}`,
    `    ${candidate.code}`,
    `    ${candidate.reason}`,
  ];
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

function toPosix(value: string): string {
  return value.split(path.sep).join('/');
}

/** Build the agent-facing text: full list when the artifact failed, else header + preview + path. */
function formatInline(
  output: FindSecurityCandidatesOutput,
  warnings: readonly string[],
  artifactPath: string | undefined,
): string {
  const header = headerLines(output);
  if (artifactPath !== undefined) {
    const preview = output.candidates.slice(0, INLINE_PREVIEW_CANDIDATES).flatMap(candidateLines);
    const remaining = output.candidates.length - Math.min(output.candidates.length, INLINE_PREVIEW_CANDIDATES);
    const lines = [
      ...header,
      `results_file=${artifactPath}`,
      `results_count=${output.returned} of ${output.stats.matched_before_filter} matched candidates written to results_file`,
      ...(output.returned === 0 ? ['(no candidates)'] : preview),
      ...(remaining > 0 ? [`…(+${remaining} more candidate${remaining === 1 ? '' : 's'} in results_file)`] : []),
      ...tailLines(output, warnings),
      `hint: read or grep results_file for the full untruncated list; the inline preview above is partial.`,
    ];
    return clampInline(lines.join('\n'));
  }
  const lines = [
    ...header,
    ...(output.returned === 0 ? ['(no candidates)'] : output.candidates.flatMap(candidateLines)),
    ...tailLines(output, warnings),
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
  /** Scratchpad-relative POSIX path of the full artifact, when it was written. */
  readonly resultsFile?: string;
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
  let resultsFile: string | undefined;
  try {
    const absolutePath = path.join(
      outputDir,
      artifactName(params.vulnerability_type, params.function_name, params.cursor),
    );
    const body = [
      ...headerLines(output),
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
      returned: output.returned,
      has_more: output.has_more,
      filtered_constant: output.stats.filtered_constant,
      scan_elapsed_ms: output.timings?.scan_ms ?? Date.now() - startedAt,
      query_elapsed_ms: output.timings?.query_ms ?? Date.now() - startedAt,
      ...(resultsFile !== undefined && { results_file: resultsFile }),
    });
  }

  return {
    text: formatInline(output, warnings, resultsFile),
    ...(resultsFile !== undefined && { resultsFile }),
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
      'Read-only navigation aid for Java source. Returns possible source/sink/security-boundary ' +
      'locations (xx.java:line) for a vulnerability type, optionally narrowed by a function or API ' +
      'name. The complete candidate list for the requested page is written to a Shannon scratchpad ' +
      'file and its path is returned; the inline response is only a short preview. Results are ' +
      'unverified leads; absence of results is not proof of absence.',
    promptSnippet:
      'find_security_candidates: write the full Java source/sink/boundary candidate list to a scratchpad file and return its path',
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
        details: run.resultsFile !== undefined ? { results_file: run.resultsFile, returned: run.returned } : undefined,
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
    'Absence of a candidate is not proof of absence.';
  const full = ['<security_candidates>', intro, ...runs.map(({ run }) => run.text), '</security_candidates>'].join(
    '\n',
  );
  if (full.length <= MAX_SECURITY_CANDIDATES_PREFETCH_CHARS) return full;
  const compact = runs.map(({ type, run }) =>
    run.resultsFile !== undefined
      ? `- ${type}: results_file=${run.resultsFile} (returned ${run.returned}${run.hasMore ? ', has_more=true' : ''})`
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
