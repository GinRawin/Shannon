// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * Shared types for the Java source/sink candidate retriever.
 *
 * This is one read-only retrieval aid for the Pre-Recon/Recon agents. It reports *locations* an
 * agent can trace by hand; it never claims a confirmed vulnerability, and it never performs
 * whole-program taint analysis. The public contract (input, candidate, output) is deliberately
 * stable: an agent may page through it and re-query it, so field names and `status` values are
 * part of the interface, not an internal detail.
 */

/** The five vulnerability classes used across Shannon's pipeline. */
export const VULNERABILITY_TYPES = ['injection', 'xss', 'ssrf', 'auth', 'authz'] as const;
export type VulnerabilityType = (typeof VULNERABILITY_TYPES)[number];

/** Bumped whenever the persisted raw index layout changes; part of the cache key. */
export const INDEX_SCHEMA_VERSION = 4;
/** Bumped whenever the deterministic sort/pagination layout changes. */
export const SORT_VERSION = 3;
/** Bumped whenever the rule schema changes; part of the cache key. */
export const RULE_SCHEMA_VERSION = 1;

export type CandidateRole = 'source' | 'sink' | 'transform' | 'security_boundary' | 'unclassified';
export type RuleRole = 'source' | 'sink' | 'transform' | 'security_boundary';
/**
 * API/structural matching strength, *not* vulnerability confidence.
 *
 * `exact_signature` — resolved declaring type and a complete compatible signature.
 * `type_inferred`   — resolved declaring/receiver/ancestor type and method name; the signature is
 *                     not fully proven but nothing contradicts it.
 * `context_supported` — the call was not fully resolved by the symbol solver, but the raw
 *                     Tree-sitter index gives a direct, unambiguous receiver type for the rule.
 * `structural`      — framework annotation structure matches.
 * `name_only`       — only the method name is known; navigation only, never a classified match.
 */
export type MatchConfidence = 'exact_signature' | 'type_inferred' | 'context_supported' | 'structural' | 'name_only';
export type ConstState = 'constant' | 'dynamic' | 'unknown' | 'not_applicable';
export type ConstantFilter = 'never' | 'proven_constant_only' | 'format_aware';
export type MatchKind = 'method_call' | 'constructor' | 'annotation' | 'xml_mapper';

/**
 * Where a candidate came from. Java rule matches leave it implicit; MyBatis Mapper XML `${...}`
 * substitution sinks set `mybatis_xml`. The field is additive and never changes existing semantics.
 */
export type CandidateSource = 'java_rule' | 'mybatis_xml';

/**
 * Which MyBatis statement/fragment a `${...}` placeholder was found in. `sql_fragment` is a reusable
 * `<sql>` fragment; `selectKey` is the nested `<selectKey>` text under an outer insert/update whose id
 * is the owning statement id.
 */
export type MyBatisStatementType = 'select' | 'insert' | 'update' | 'delete' | 'selectKey' | 'sql_fragment';

/** Aggregate MyBatis Mapper XML scanner counters for one snapshot. */
export interface MyBatisXmlScanStats {
  /** XML files read and checked by the scanner (pre-screen plus any DOM parse attempt). */
  readonly xml_files_scanned: number;
  /** XML files whose root element was confirmed to be a MyBatis `<mapper>`. */
  readonly mapper_files_detected: number;
  /**
   * XML files that are not well-formed (an `error`/`fatalError` was reported, even when the parser
   * recovered a DOM); the workflow continues but never treats the recovered DOM as a scan result.
   */
  readonly xml_parse_errors: number;
  /**
   * XML files rejected because of a parser `warning` that was not on the explicit benign allowlist.
   * A warning means the parser recovered a DOM that may misdescribe structure, attributes or text,
   * so the file contributes no candidates and is reported incomplete.
   */
  readonly xml_parse_warnings: number;
  /** De-duplicated number of `${...}` injection sink candidates produced. */
  readonly xml_candidates: number;
  /** `${` occurrences with no matching `}` (not emitted as candidates). */
  readonly malformed_placeholders: number;
  /**
   * Files whose decoded text could not be mapped back to the raw source, so positions are
   * untrustworthy; such a file contributes no candidates and is reported incomplete.
   */
  readonly xml_position_failures: number;
}
export type SensitiveTarget = 'argument' | 'receiver' | 'return' | 'parameter' | 'annotation' | 'xml_body' | 'none';

/** Overall state of the batch symbol-resolution pass for one snapshot. */
export type SymbolStatus = 'complete' | 'partial' | 'unavailable' | 'disabled';
/** Per-call-site symbol resolution state. */
export type SymbolSiteStatus = 'resolved' | 'partial' | 'unresolved';
/**
 * Fixed set of reason codes the resolver or host may attach to a site. The host additionally records
 * `timeout`, `process_error`, `protocol_error` and `disabled`.
 */
export type SymbolReasonCode =
  | 'missing_dependency'
  | 'parse_error'
  | 'unresolved_symbol'
  | 'ambiguous_symbol'
  | 'hierarchy_incomplete'
  | 'position_unmatched'
  | 'file_changed'
  | 'unsupported_syntax'
  | 'internal_error'
  | 'timeout'
  | 'process_error'
  | 'protocol_error'
  | 'disabled';

/**
 * Type evidence produced by the JavaParser/Symbol-Solver subprocess for one call site and attached to
 * its `RawSite` by `site_id`. Missing type fields mean *unknown*; they are never filled with a guess.
 */
export interface SymbolEvidence {
  readonly status: SymbolSiteStatus;
  readonly methodName?: string;
  readonly receiverType?: string;
  readonly declaringType?: string;
  readonly parameterTypes?: readonly string[];
  readonly varargs?: boolean;
  readonly returnType?: string;
  readonly receiverAncestors?: readonly string[];
  readonly declaringAncestors?: readonly string[];
  readonly receiverHierarchyComplete?: boolean;
  readonly declaringHierarchyComplete?: boolean;
  readonly reasonCodes?: readonly SymbolReasonCode[];
}

export interface RuleOrigin {
  readonly repository: string;
  readonly commit: string;
  readonly file: string;
  readonly original_rule: string;
  readonly license: string;
}

export interface RuleMatch {
  readonly kind: MatchKind;
  /** Fully-qualified or partially-qualified package, e.g. `java.sql`. */
  readonly package?: string;
  /** Class (or nested class path) relative to the package, e.g. `Statement`. */
  readonly class?: string;
  /** Method name for `method_call` rules. */
  readonly method?: string;
  /** Exact argument count for overload precision; omitted means arity-agnostic. */
  readonly arity?: number;
  /** Source signature when known; a missing signature can never yield `exact_signature`. */
  readonly signature?: string;
  /** When true and the AST cannot prove the subtype relation, matching degrades to weak. */
  readonly match_subtypes?: boolean;
  /** Annotation simple name for `annotation` rules, e.g. `RequestMapping`. */
  readonly annotation_name?: string;
}

export interface RuleSensitive {
  readonly target: SensitiveTarget;
  /** 0-based AST argument indexes. Omitted/empty for `argument` means "every argument". */
  readonly indexes?: readonly number[];
}

export interface NormalizedRule {
  readonly id: string;
  readonly language: 'java';
  readonly role: RuleRole;
  readonly vulnerability_types: readonly VulnerabilityType[];
  readonly category: string;
  readonly match: RuleMatch;
  readonly sensitive: RuleSensitive;
  readonly constant_filter: ConstantFilter;
  readonly reason: string;
  readonly origin: readonly RuleOrigin[];
}

export interface RuleSetFile {
  readonly schemaVersion: number;
  readonly ruleVersion: string;
  readonly generatedAt: string;
  readonly rules: readonly NormalizedRule[];
}

/** A resolved constant/dynamic/unknown evaluation of one sensitive expression. */
export type ConstEval =
  | { readonly state: 'constant'; readonly value?: string | number | boolean | null }
  | { readonly state: 'dynamic' }
  | { readonly state: 'unknown'; readonly reason: string };

/** Bounded, serializable expression fragment retained in the raw index for later evaluation. */
export type ExprNode =
  | { readonly k: 'literal'; readonly type: 'string' | 'number' | 'bool' | 'char' | 'null'; readonly value: string }
  | { readonly k: 'ident'; readonly name: string }
  | { readonly k: 'member'; readonly target: ExprNode | null; readonly name: string; readonly text: string }
  | { readonly k: 'call'; readonly receiver: string | null; readonly name: string; readonly args: readonly ExprNode[] }
  | { readonly k: 'new'; readonly typeName: string; readonly args: readonly ExprNode[] }
  | { readonly k: 'binary'; readonly op: string; readonly left: ExprNode; readonly right: ExprNode }
  | { readonly k: 'paren'; readonly inner: ExprNode }
  | { readonly k: 'array'; readonly elements: readonly ExprNode[] }
  | { readonly k: 'other'; readonly text: string };

export interface RawArg {
  readonly expr: ExprNode;
  readonly line: number;
  readonly column: number;
  readonly text: string;
}

export interface RawSite {
  readonly kind: 'call' | 'constructor' | 'annotation' | 'method_declaration';
  readonly line: number;
  readonly column: number;
  /**
   * Stable join key shared with the Java symbol resolver: SHA-256 of the relative POSIX path, the
   * UTF-8 byte offsets of the call node, its kind, and the canonical method/type name. `file:line`
   * is never used as an association key.
   */
  readonly siteId?: string;
  /** UTF-8 byte offsets (start inclusive, end exclusive) of the whole call node. */
  readonly nodeStartByte?: number;
  readonly nodeEndByte?: number;
  /** UTF-8 byte offsets of the method-name node (constructor: the type-name node). */
  readonly nameStartByte?: number;
  readonly nameEndByte?: number;
  readonly methodName?: string;
  readonly typeName?: string;
  readonly annotationName?: string;
  /** Raw receiver expression text, e.g. `stmt`, `Runtime.getRuntime()`, `new ProcessBuilder(...)`. */
  readonly receiverText?: string;
  /** Root simple identifier of the receiver when it is a plain name or a static qualifier. */
  readonly receiverRoot?: string;
  /** Shape of the receiver expression; drives how type information is resolved. */
  readonly receiverShape?: 'identifier' | 'static_call' | 'chain' | 'new' | 'none';
  readonly argCount: number;
  readonly args: readonly RawArg[];
  readonly code: string;
  readonly symbol?: string;
  /** JavaParser/Symbol-Solver evidence for this site, when the batch resolver ran. */
  readonly symbolEvidence?: SymbolEvidence;
}

/** A simple, single-assignment local usable for bounded constant folding. */
export interface LocalDef {
  readonly line: number;
  readonly declaredType?: string;
  readonly expr?: ExprNode;
  /** True when the name is assigned more than once, or assigned anywhere but its declaration. */
  readonly reassigned: boolean;
  /** True when any assignment sits inside a branch/loop/try block. */
  readonly inBranch: boolean;
  /** True for a declared method parameter: a runtime input, never a foldable constant. */
  readonly isParameter?: boolean;
}

export interface FileIndexEntry {
  /** Source-root-relative POSIX path. Absolute paths are never persisted. */
  readonly path: string;
  readonly sha256: string;
  /** Declared `package` name, used to derive source roots for the symbol resolver. */
  readonly packageName?: string;
  /** simple class name -> fully qualified name, from import declarations. */
  readonly imports: Readonly<Record<string, string>>;
  /** field name -> declared type text. */
  readonly fields: Readonly<Record<string, string>>;
  /** containing symbol -> local name -> definition. */
  readonly locals: Readonly<Record<string, Readonly<Record<string, LocalDef>>>>;
  /** Each entry is one candidate anchor; ordering is by line then column. */
  readonly sites: readonly RawSite[];
  readonly parseError: boolean;
}

/** Identity of the symbol-resolution pass woven into the snapshot key (§8). */
export interface SymbolResolutionMeta {
  readonly status: SymbolStatus;
  readonly enabled: boolean;
  readonly protocolVersion: number;
  readonly resolverVersion: string;
  readonly jarSha256?: string;
  readonly jdkVersion?: string;
  readonly requested: number;
  readonly resolved: number;
  readonly partial: number;
  readonly unresolved: number;
  readonly reasonCodes?: readonly SymbolReasonCode[];
}

export interface RawIndexFile {
  readonly schemaVersion: number;
  readonly indexSchemaVersion: number;
  readonly ruleVersionHash: string;
  readonly scanParamsHash: string;
  readonly snapshotId: string;
  readonly filesScanned: number;
  readonly filesSkipped: number;
  readonly parseErrors: number;
  readonly truncated: boolean;
  readonly files: readonly FileIndexEntry[];
  /** Symbol-resolution identity for this snapshot; absent on a legacy/raw Tree-sitter-only index. */
  readonly symbol?: SymbolResolutionMeta;
  /** MyBatis Mapper XML injection sink candidates for this snapshot; `[]` when none were found. */
  readonly mybatisXmlCandidates?: readonly SecurityCandidate[];
  /** Aggregate MyBatis Mapper XML scanner counters for this snapshot. */
  readonly mybatisXmlStats?: MyBatisXmlScanStats;
}

export interface SecurityCandidate {
  readonly id: string;
  readonly role: CandidateRole;
  readonly vulnerability_types: readonly VulnerabilityType[];
  readonly category: string;
  readonly file: string;
  readonly line: number;
  readonly column?: number;
  readonly containing_symbol?: string;
  readonly function: string;
  readonly resolved_api?: string;
  readonly confidence: MatchConfidence;
  readonly code: string;
  readonly constant_state: ConstState;
  readonly reason: string;
  readonly rule_ids: readonly string[];
  /** Sorted, de-duplicated categories of every rule that matched this role/position. */
  readonly matched_categories?: readonly string[];
  /** Set to `mybatis_xml` for Mapper XML `${...}` sinks; omitted on Java rule candidates. */
  readonly candidate_source?: CandidateSource;
  /** MyBatis mapper `namespace` attribute; present only for MyBatis XML candidates. */
  readonly mapper_namespace?: string;
  /** Owning statement or fragment id; present only for MyBatis XML candidates. */
  readonly statement_id?: string;
  /** Owning statement/fragment kind; present only for MyBatis XML candidates. */
  readonly statement_type?: MyBatisStatementType;
  /** Full `${...}` placeholder text; present only for MyBatis XML candidates. */
  readonly placeholder_expression?: string;
}

/**
 * One unresolved navigation lead: a call related by name to at least one rule whose type/inheritance
 * evidence is insufficient. It is deliberately *not* attributed to a Source/Sink and carries no
 * matched `rule_ids`; `possible_rule_ids` is engineering metadata, never a classification.
 */
export interface UnresolvedCandidate {
  readonly id: string;
  readonly role: 'unclassified';
  readonly confidence: 'name_only';
  readonly file: string;
  readonly line: number;
  readonly column?: number;
  readonly containing_symbol?: string;
  readonly function: string;
  readonly code: string;
  readonly reason_codes: readonly string[];
  readonly possible_rule_count: number;
  readonly possible_rule_ids?: readonly string[];
}

export interface CandidateStats {
  readonly matched_before_filter: number;
  readonly filtered_constant: number;
  readonly excluded_duplicates: number;
  readonly files_scanned: number;
  readonly files_skipped: number;
  readonly parse_errors: number;
  readonly timeout: boolean;
  /** Unique call sites requested from the symbol resolver, whole-snapshot scope. */
  readonly symbol_requested_sites: number;
  readonly symbol_resolved_sites: number;
  readonly symbol_partial_sites: number;
  readonly symbol_unresolved_sites: number;
  readonly symbol_ms: number;
  readonly symbol_status: SymbolStatus;
  readonly dependency_jars_used: number;
  readonly dependency_missing: number;
  readonly dependency_conflicts: number;
  /** De-duplicated classified candidates for the current query (excludes unclassified navigation). */
  readonly classified_total: number;
  /** Unclassified navigation candidates for a function-name query (main pagination). */
  readonly unclassified_total: number;
  readonly unresolved_total: number;
  readonly unresolved_written: number;
  readonly unresolved_truncated: boolean;
  readonly rejected_type_mismatch: number;
  readonly rejected_signature_mismatch: number;
  readonly filtered_low_confidence: number;
  readonly by_confidence: Readonly<Record<MatchConfidence, number>>;
  /** MyBatis Mapper XML files read and checked for this snapshot. */
  readonly mybatis_xml_files_scanned: number;
  /** MyBatis `<mapper>` files confirmed for this snapshot. */
  readonly mybatis_mapper_files: number;
  /** MyBatis Mapper XML parse failures (error/fatalError) for this snapshot. */
  readonly mybatis_xml_parse_errors: number;
  /**
   * Mapper XML files rejected because of a non-allowlisted parser warning; such files contribute no
   * candidates, so a non-zero value means XML coverage is incomplete.
   */
  readonly mybatis_xml_parse_warnings: number;
  /**
   * Eligible Mapper XML files that were not scanned (size limit, read/stat failure, or the XML
   * file-count budget). Any non-zero value means XML coverage is incomplete.
   */
  readonly mybatis_xml_files_skipped: number;
  /**
   * Mapper XML files whose placeholder positions could not be mapped to the raw source; such files
   * contribute no candidates, so coverage is incomplete.
   */
  readonly mybatis_xml_position_failures: number;
  /** De-duplicated MyBatis XML `${...}` candidates in this snapshot (echoed, query-independent). */
  readonly mybatis_xml_candidates: number;
  /**
   * True only when every scan stage (file traversal, directory reads, XML reads, XML parsing and
   * position mapping, Java parsing) ran to completion with no coverage gap. When false, any of the
   * unscanned code could hide a Source/Sink, so the query status is never `complete`.
   */
  readonly coverage_complete: boolean;
  /** Convenience inverse of {@link coverage_complete}; true when a coverage gap may hide code. */
  readonly scan_incomplete: boolean;
  /**
   * Machine-readable reason codes for an incomplete scan (e.g. `xml_file_too_large`,
   * `directory_read_error`, `xml_parse_error`, `xml_parse_warning`, `scan_timeout`). Empty when
   * {@link coverage_complete} is true. `timeout` is reported here only for a real time overrun.
   */
  readonly incomplete_reasons: readonly string[];
}

export type FindStatus = 'complete' | 'partial' | 'unavailable' | 'invalid_cursor';

export interface FindSecurityCandidatesOutput {
  readonly status: FindStatus;
  readonly vulnerability_type: VulnerabilityType;
  readonly requested: number;
  readonly returned: number;
  readonly snapshot_id?: string;
  /** Loaded rule identity, echoed for diagnostics; never shown to the model. */
  readonly rule_version?: string;
  readonly rule_hash?: string;
  readonly symbol_status: SymbolStatus;
  readonly timings?: { readonly scan_ms: number; readonly query_ms: number; readonly symbol_ms?: number };
  readonly candidates: readonly SecurityCandidate[];
  /** Independent unresolved navigation leads for an ordinary category query (never on a page). */
  readonly unresolved: readonly UnresolvedCandidate[];
  readonly next_cursor?: string;
  readonly has_more: boolean;
  readonly stats: CandidateStats;
  readonly warnings: readonly string[];
}

export interface FindSecurityCandidatesInput {
  readonly vulnerability_type: VulnerabilityType;
  readonly limit: number;
  readonly function_name?: string;
  readonly cursor?: string;
}

export function isVulnerabilityType(value: unknown): value is VulnerabilityType {
  return typeof value === 'string' && (VULNERABILITY_TYPES as readonly string[]).includes(value);
}

export const MAX_FUNCTION_NAME_LENGTH = 256;
export const MAX_CANDIDATE_CODE_LENGTH = 240;
/**
 * Upper bound on unresolved navigation leads collected for one query. This is the artifact entry
 * budget (§7.2), not a main-result filter; the artifact writer additionally enforces a byte cap.
 */
export const MAX_UNRESOLVED_RESULTS = 20_000;
/** Byte cap for one unresolved navigation artifact (§7.2). */
export const MAX_UNRESOLVED_ARTIFACT_BYTES = 32 * 1024 * 1024;
