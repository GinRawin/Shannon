// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * Rule matching, conservative constant filtering, deterministic ordering, and de-duplication.
 *
 * Matching is layered by evidence strength (`exact_signature` > `type_inferred` > `name_only` >
 * `structural`); a same-named call is never silently promoted to a well-known API. Filtering only
 * ever *removes* a candidate the rule itself allows removing, and only when the sensitive input is
 * provably constant; every uncertain case is retained.
 */

import { constStateFromEval, evaluateFormatTransform, evaluateSensitive } from './constants.js';
import { fullyQualifiedName, type LoadedRuleSet } from './rules.js';
import type {
  CandidateRole,
  ConstState,
  FileIndexEntry,
  MatchConfidence,
  NormalizedRule,
  RawIndexFile,
  RawSite,
  RuleRole,
  SecurityCandidate,
  VulnerabilityType,
} from './types.js';
import { MAX_CANDIDATE_CODE_LENGTH } from './types.js';

const CONFIDENCE_RANK: Readonly<Record<MatchConfidence, number>> = {
  exact_signature: 0,
  structural: 1,
  type_inferred: 2,
  name_only: 3,
};

const SOURCE_ORDER: readonly VulnerabilityType[] = ['injection', 'xss', 'ssrf', 'auth', 'authz'];

const CATEGORY_PREFERENCES: Readonly<Record<VulnerabilityType, readonly string[]>> = {
  injection: [
    'sql',
    'command',
    'path',
    'template',
    'expression',
    'deserialization',
    'url_request',
    'http_request',
    'spring_binding',
    'env_source',
    'format',
    'custom_function',
  ],
  xss: ['xss_output', 'http_request', 'spring_binding', 'format', 'http_route', 'authz_check', 'custom_function'],
  ssrf: ['url_request', 'http_request', 'env_source', 'spring_binding', 'custom_function'],
  auth: [
    'auth_source',
    'auth_boundary',
    'http_route',
    'http_request',
    'spring_binding',
    'authz_check',
    'custom_function',
  ],
  authz: [
    'authz_check',
    'authz_config',
    'http_route',
    'auth_source',
    'http_request',
    'spring_binding',
    'custom_function',
  ],
};

interface ResolvedType {
  readonly simple: string;
  readonly fqcn?: string;
  /** True when `fqcn` is only the `java.lang.` heuristic, never an explicit import/qualifier. */
  readonly fqcnGuessed?: boolean;
}

function stripTypeText(typeText: string): string {
  const noGenerics = typeText.split('<')[0] ?? typeText;
  return noGenerics.replace(/\[\]/g, '').replace(/\s+/g, ' ').trim();
}

function resolveType(file: FileIndexEntry, typeText: string): ResolvedType {
  const base = stripTypeText(typeText);
  const simple = base.slice(base.lastIndexOf('.') + 1);
  if (base.includes('.')) return { simple, fqcn: base };
  const imported = file.imports[simple];
  if (imported !== undefined) return { simple, fqcn: imported };
  if (/^[A-Z]/.test(simple)) return { simple, fqcn: `java.lang.${simple}`, fqcnGuessed: true };
  return { simple };
}

function lookupDeclaredType(
  file: FileIndexEntry,
  symbol: string | undefined,
  name: string | undefined,
): string | undefined {
  if (name === undefined) return undefined;
  if (symbol !== undefined) {
    const local = file.locals[symbol]?.[name];
    if (local?.declaredType !== undefined) return local.declaredType;
  }
  return file.fields[name];
}

function resolveReceiver(file: FileIndexEntry, site: RawSite): ResolvedType | undefined {
  const shape = site.receiverShape;
  const root = site.receiverRoot;
  if (shape === 'identifier' && root !== undefined) {
    const declared = lookupDeclaredType(file, site.symbol, root);
    if (declared !== undefined) return resolveType(file, declared);
    if (/^[A-Z]/.test(root)) return resolveType(file, root);
    return undefined;
  }
  if (shape === 'static_call' && root !== undefined) return resolveType(file, root);
  if (shape === 'new' && root !== undefined) return resolveType(file, root);
  // Chained receivers (`response.getWriter().write`) have the return type of the last call, which
  // is unknown without symbol resolution. Do not guess from the root object.
  return undefined;
}

interface SiteMatch {
  readonly confidence: MatchConfidence;
  readonly resolvedApi?: string;
  /** True when only the method name is known, so the rule's receiver type is unproven. */
  readonly weak?: boolean;
}

const PRIMITIVE_TYPES: ReadonlySet<string> = new Set([
  'byte',
  'short',
  'int',
  'long',
  'float',
  'double',
  'char',
  'boolean',
]);
const NUMERIC_PRIMITIVES: ReadonlySet<string> = new Set([
  'byte',
  'short',
  'int',
  'long',
  'float',
  'double',
]);

/** A rule that ships in the committed curated baseline may keep its historical match behaviour. */
function isCuratedRule(rule: NormalizedRule): boolean {
  return rule.origin.some((origin) => origin.repository.startsWith('shannon:'));
}

/**
 * Parse the rule's `signature` into per-parameter simple type names. Returns `undefined` when the
 * signature is absent, empty or a wildcard, i.e. when it cannot constrain the overload.
 */
function parseSignatureParams(signature: string | undefined): readonly string[] | undefined {
  if (signature === undefined) return undefined;
  const trimmed = signature.trim();
  if (trimmed.length === 0) return undefined;
  if (!trimmed.startsWith('(') || !trimmed.endsWith(')')) return undefined;
  const inner = trimmed.slice(1, -1).trim();
  if (inner.length === 0) return [];
  if (inner.includes('...')) return undefined;
  const parts: string[] = [];
  let depth = 0;
  let current = '';
  for (const char of inner) {
    if (char === '<') depth += 1;
    else if (char === '>') depth -= 1;
    else if (char === ',' && depth === 0) {
      parts.push(current);
      current = '';
      continue;
    }
    current += char;
  }
  parts.push(current);
  const normalized = parts.map((part) => normalizeParamType(part));
  return normalized.every((part) => part.length > 0) ? normalized : undefined;
}

/** Reduce a parameter type text to its simple name, keeping a trailing `[]` for arrays. */
function normalizeParamType(typeText: string): string {
  const noGenerics = typeText.split('<')[0] ?? '';
  const array = /\[\s*\]\s*$/.test(noGenerics);
  const stripped = noGenerics
    .replace(/\[\s*\]/g, '')
    .replace(/\s+/g, '')
    .trim();
  const simple = stripped.slice(stripped.lastIndexOf('.') + 1);
  if (simple.length === 0) return '';
  return array ? `${simple}[]` : simple;
}

interface InferredArgumentType {
  readonly kind: 'string' | 'number' | 'boolean' | 'char' | 'null' | 'named';
  readonly name?: string;
}

/** Best-effort local argument type from the frozen index; `undefined` when unprovable. */
function inferArgumentType(
  expr: { readonly k: string; readonly [key: string]: unknown } | undefined,
  site: RawSite,
  file: FileIndexEntry,
): InferredArgumentType | undefined {
  if (expr === undefined) return undefined;
  switch (expr.k) {
    case 'literal': {
      const type = expr.type as string | undefined;
      if (type === 'string') return { kind: 'string' };
      if (type === 'number') return { kind: 'number' };
      if (type === 'bool') return { kind: 'boolean' };
      if (type === 'char') return { kind: 'char' };
      if (type === 'null') return { kind: 'null' };
      return undefined;
    }
    case 'paren':
      return inferArgumentType(expr.inner as never, site, file);
    case 'ident': {
      const name = expr.name as string;
      const declared = lookupDeclaredType(file, site.symbol, name);
      if (declared !== undefined) return { kind: 'named', name: normalizeParamType(declared) };
      if (/^[A-Z]/.test(name)) return { kind: 'named', name };
      return undefined;
    }
    case 'new':
      return { kind: 'named', name: normalizeParamType(expr.typeName as string) };
    default:
      return undefined;
  }
}

type TypeCompatibility = 'compatible' | 'incompatible' | 'unknown';

function argumentCompatibility(inferred: InferredArgumentType, param: string): TypeCompatibility {
  if (param.includes('[]')) return 'unknown';
  if (param === 'Object') return 'compatible';
  switch (inferred.kind) {
    case 'null':
      return PRIMITIVE_TYPES.has(param) ? 'incompatible' : 'compatible';
    case 'number':
      return NUMERIC_PRIMITIVES.has(param) ? 'compatible' : 'incompatible';
    case 'string':
      if (param === 'String' || param === 'CharSequence') return 'compatible';
      return PRIMITIVE_TYPES.has(param) ? 'incompatible' : 'unknown';
    case 'boolean':
      if (param === 'boolean') return 'compatible';
      return PRIMITIVE_TYPES.has(param) ? 'incompatible' : 'unknown';
    case 'char':
      if (param === 'char' || param === 'int') return 'compatible';
      return PRIMITIVE_TYPES.has(param) ? 'incompatible' : 'unknown';
    case 'named':
      if (inferred.name !== undefined && inferred.name === param) return 'compatible';
      return PRIMITIVE_TYPES.has(param) ? 'incompatible' : 'unknown';
  }
}

type SignatureVerdict = 'compatible' | 'unknown' | 'incompatible' | 'none';

/** Decide how the site's argument types relate to the rule's declared parameter types. */
function signatureVerdict(rule: NormalizedRule, site: RawSite, file: FileIndexEntry): SignatureVerdict {
  const params = parseSignatureParams(rule.match.signature);
  if (params === undefined) return 'none';
  if (params.length !== site.args.length) return 'unknown';
  let allCompatible = true;
  for (let index = 0; index < params.length; index += 1) {
    const inferred = inferArgumentType(site.args[index]?.expr as never, site, file);
    const verdict = inferred === undefined ? 'unknown' : argumentCompatibility(inferred, params[index] as string);
    if (verdict === 'incompatible') return 'incompatible';
    if (verdict !== 'compatible') allCompatible = false;
  }
  return allCompatible ? 'compatible' : 'unknown';
}

function matchCall(site: RawSite, file: FileIndexEntry, rule: NormalizedRule): SiteMatch | undefined {
  if (rule.match.method === undefined || rule.match.method !== site.methodName) return undefined;
  if (rule.match.arity !== undefined && rule.match.arity !== site.argCount) return undefined;
  const ruleClass = rule.match.class;
  if (ruleClass === undefined) return { confidence: 'name_only' };
  const ruleFqcn = fullyQualifiedName(rule);
  const resolved = resolveReceiver(file, site);
  if (resolved === undefined) return { confidence: 'name_only', weak: true };
  const api = ruleFqcn !== undefined ? `${ruleFqcn}.${site.methodName ?? ''}` : undefined;
  if (ruleFqcn !== undefined && resolved.fqcn === ruleFqcn) {
    const verdict = signatureVerdict(rule, site, file);
    if (verdict === 'incompatible') return undefined;
    // A fully-proven parameter list is `exact_signature`; a curated rule keeps its historical
    // exact match; every other upstream rule degrades to `type_inferred` (retained, no filtering).
    const exact = verdict === 'compatible' || (verdict === 'none' && isCuratedRule(rule));
    return { confidence: exact ? 'exact_signature' : 'type_inferred', ...(api !== undefined && { resolvedApi: api }) };
  }
  if (resolved.simple === ruleClass) {
    // The receiver resolved to a *different* package. Without inheritance evidence this is no
    // longer a strong match; an explicit `match_subtypes` rule may stay as a weak `name_only` one.
    if (resolved.fqcn !== undefined && resolved.fqcnGuessed !== true) {
      return rule.match.match_subtypes === true ? { confidence: 'name_only', weak: true } : undefined;
    }
    return {
      confidence: 'type_inferred',
      ...(resolved.fqcn !== undefined && { resolvedApi: `${resolved.fqcn}.${site.methodName ?? ''}` }),
    };
  }
  return undefined;
}

function matchConstructor(site: RawSite, file: FileIndexEntry, rule: NormalizedRule): SiteMatch | undefined {
  if (rule.match.class === undefined || site.typeName === undefined) return undefined;
  const resolved = resolveType(file, site.typeName);
  const ruleFqcn = fullyQualifiedName(rule);
  if (resolved.fqcn !== undefined && ruleFqcn !== undefined && resolved.fqcn === ruleFqcn) {
    const verdict = signatureVerdict(rule, site, file);
    if (verdict === 'incompatible') return undefined;
    const exact = verdict === 'compatible' || (verdict === 'none' && isCuratedRule(rule));
    return { confidence: exact ? 'exact_signature' : 'type_inferred', resolvedApi: ruleFqcn };
  }
  if (resolved.simple === rule.match.class) {
    if (resolved.fqcn !== undefined && resolved.fqcnGuessed !== true) {
      return rule.match.match_subtypes === true ? { confidence: 'name_only', weak: true } : undefined;
    }
    return { confidence: 'type_inferred', ...(resolved.fqcn !== undefined && { resolvedApi: resolved.fqcn }) };
  }
  return undefined;
}

function matchAnnotation(site: RawSite, rule: NormalizedRule): SiteMatch | undefined {
  if (rule.match.annotation_name === undefined || site.annotationName === undefined) return undefined;
  if (rule.match.annotation_name !== site.annotationName) return undefined;
  return { confidence: 'structural' };
}

function matchSite(site: RawSite, file: FileIndexEntry, rule: NormalizedRule): SiteMatch | undefined {
  switch (rule.match.kind) {
    case 'method_call':
      return site.kind === 'call' ? matchCall(site, file, rule) : undefined;
    case 'constructor':
      return site.kind === 'constructor' ? matchConstructor(site, file, rule) : undefined;
    case 'annotation':
      return site.kind === 'annotation' ? matchAnnotation(site, rule) : undefined;
    default:
      return undefined;
  }
}

function functionText(site: RawSite): string {
  if (site.kind === 'call') {
    const receiver = site.receiverText;
    return receiver !== undefined && receiver.length > 0
      ? `${receiver}.${site.methodName ?? ''}`
      : (site.methodName ?? '');
  }
  if (site.kind === 'constructor') return `new ${site.typeName ?? ''}`;
  if (site.kind === 'annotation') return `@${site.annotationName ?? ''}`;
  return site.methodName ?? '';
}

function truncateCode(code: string): string {
  return code.length > MAX_CANDIDATE_CODE_LENGTH ? `${code.slice(0, MAX_CANDIDATE_CODE_LENGTH - 1)}…` : code;
}

interface MutableCandidate {
  role: CandidateRole;
  vulnerabilityTypes: Set<VulnerabilityType>;
  category: string;
  file: string;
  line: number;
  column: number;
  symbol?: string;
  function: string;
  resolvedApi?: string;
  confidence: MatchConfidence;
  code: string;
  constantState: ConstState;
  reason: string;
  ruleIds: string[];
}

function constantStateFor(rule: NormalizedRule, site: RawSite, file: FileIndexEntry): ConstState {
  if (rule.constant_filter === 'format_aware' && rule.role === 'transform') {
    return evaluateFormatTransform(site, file).state;
  }
  if (rule.constant_filter === 'never' && rule.sensitive.target === 'argument') {
    // Still report the informational state for never-filtered argument rules.
    return constStateFromEval(evaluateSensitive(rule, site, file).details[0] ?? { state: 'dynamic' });
  }
  return evaluateSensitive(rule, site, file).state;
}

/** Whether a rule's own policy allows dropping a candidate for this site. */
function rulePermitsFilter(rule: NormalizedRule, confidence: MatchConfidence): boolean {
  if (rule.constant_filter === 'never') return false;
  // §6.2: a match whose overload/parameter types are only inferred must not enable filtering.
  if (confidence === 'name_only' || confidence === 'type_inferred') return false;
  if (rule.constant_filter === 'format_aware') return rule.role === 'transform';
  const target = rule.sensitive.target;
  return target === 'argument' || target === 'receiver' || target === 'annotation';
}

/** Whether the rule's own sensitive input(s) are provably constant at this site. */
function sensitiveIsConstant(
  rule: NormalizedRule,
  site: RawSite,
  file: FileIndexEntry,
  confidence: MatchConfidence,
): boolean {
  if (confidence === 'name_only') return false;
  if (rule.constant_filter === 'format_aware' && rule.role === 'transform') {
    return evaluateFormatTransform(site, file).state === 'constant';
  }
  if (rule.sensitive.target !== 'argument') return false;
  const evaluation = evaluateSensitive(rule, site, file);
  return evaluation.state === 'constant' && evaluation.details.length > 0;
}

/** Site identity shared by every rule that matches the same role at the same call. */
function siteFilterKey(role: RuleRole, filePath: string, site: RawSite): string {
  return `${role}|${filePath}|${site.line}|${site.column}|${functionText(site)}`;
}

function roleRank(role: CandidateRole, type: VulnerabilityType): number {
  const order: readonly CandidateRole[] =
    type === 'auth' || type === 'authz'
      ? ['security_boundary', 'source', 'sink', 'transform', 'unclassified']
      : ['sink', 'source', 'security_boundary', 'transform', 'unclassified'];
  return order.indexOf(role);
}

function candidateId(role: CandidateRole, file: string, line: number, column: number, fn: string): string {
  return `${role}:${file}:${line}:${column}:${fn}`;
}

export interface CollectOptions {
  readonly type: VulnerabilityType;
  readonly functionName?: string;
}

export interface CollectResult {
  readonly ordered: readonly SecurityCandidate[];
  readonly matchedBeforeFilter: number;
  readonly filteredConstant: number;
  readonly excludedDuplicates: number;
}

interface FunctionQuery {
  readonly methodName?: string;
  readonly classPart?: string;
  readonly raw: string;
}

function parseFunctionQuery(functionName: string): FunctionQuery {
  const trimmed = functionName.trim();
  const lastDot = trimmed.lastIndexOf('.');
  if (lastDot < 0) return { methodName: trimmed, raw: trimmed };
  return { methodName: trimmed.slice(lastDot + 1), classPart: trimmed.slice(0, lastDot), raw: trimmed };
}

function ruleMatchesClassPart(rule: NormalizedRule, classPart: string): boolean {
  const fqcn = fullyQualifiedName(rule);
  if (fqcn === undefined) return false;
  if (fqcn === classPart) return true;
  const simple = fqcn.slice(fqcn.lastIndexOf('.') + 1);
  return simple === classPart || fqcn.endsWith(`.${classPart}`);
}

function ruleMatchesFunctionQuery(rule: NormalizedRule, query: FunctionQuery): boolean {
  if (rule.match.kind === 'method_call') {
    if (rule.match.method !== query.methodName) return false;
    if (query.classPart !== undefined && !ruleMatchesClassPart(rule, query.classPart)) return false;
    return true;
  }
  if (rule.match.kind === 'constructor') {
    if (query.classPart === undefined) return query.methodName === rule.match.class;
    return ruleMatchesClassPart(rule, query.classPart);
  }
  return false;
}

interface MatchedSite {
  readonly rule: NormalizedRule;
  readonly match: SiteMatch;
  readonly file: FileIndexEntry;
  readonly site: RawSite;
}

/**
 * Match every relevant rule against every indexed site, then decide filtering once per call site.
 *
 * A site may be described by several rules (curated plus imported, or several upstream overloads).
 * The candidate is dropped **only** when at least one rule permits filtering *and* every matching
 * rule's own sensitive input is provably constant. A single rule with a dynamic or unprovable
 * sensitive input therefore keeps the candidate, so no rule's constant folding can hide another
 * rule's live input.
 */
function collectClassified(
  rules: readonly NormalizedRule[],
  index: RawIndexFile,
  out: MutableCandidate[],
  counters: { matched: number; filtered: number },
  mode: 'recall' | 'function',
  classifiedKeys: Set<string>,
): void {
  const groups = new Map<string, { entries: MatchedSite[]; permits: boolean; allConstant: boolean }>();
  for (const rule of rules) {
    for (const file of index.files) {
      for (const site of file.sites) {
        const match = matchSite(site, file, rule);
        if (match === undefined) continue;
        // In function-name search, a receiver-type-unproven call is reported as `unclassified`
        // instead of being attributed to a well-known API.
        if (match.weak === true && mode === 'function') continue;
        counters.matched += 1;
        // A rule attribution (even when the candidate is then constant-filtered) means the call is
        // not "unclassified"; record it so function-name search does not double-report it.
        classifiedKeys.add(`${file.path}|${site.line}|${site.column}|${site.methodName ?? ''}`);
        const key = siteFilterKey(rule.role, file.path, site);
        const permits = rulePermitsFilter(rule, match.confidence);
        const constant = sensitiveIsConstant(rule, site, file, match.confidence);
        const existing = groups.get(key);
        if (existing === undefined) {
          groups.set(key, { entries: [{ rule, match, file, site }], permits, allConstant: constant });
        } else {
          existing.entries.push({ rule, match, file, site });
          existing.permits = existing.permits || permits;
          existing.allConstant = existing.allConstant && constant;
        }
      }
    }
  }

  for (const group of groups.values()) {
    if (group.permits && group.allConstant) {
      counters.filtered += group.entries.length;
      continue;
    }
    for (const { rule, match, file, site } of group.entries) {
      out.push({
        role: rule.role,
        vulnerabilityTypes: new Set(rule.vulnerability_types),
        category: rule.category,
        file: file.path,
        line: site.line,
        column: site.column,
        ...(site.symbol !== undefined && { symbol: site.symbol }),
        function: functionText(site),
        ...(match.resolvedApi !== undefined && { resolvedApi: match.resolvedApi }),
        confidence: match.confidence,
        code: truncateCode(site.code),
        constantState: constantStateFor(rule, site, file),
        reason: rule.reason,
        ruleIds: [rule.id],
      });
    }
  }
}

function collectUnclassified(
  index: RawIndexFile,
  query: FunctionQuery,
  type: VulnerabilityType,
  out: MutableCandidate[],
  classifiedKeys: Set<string>,
): void {
  const methodName = query.methodName;
  if (methodName === undefined || methodName.length === 0) return;
  for (const file of index.files) {
    for (const site of file.sites) {
      if (site.kind === 'constructor') {
        const simple = (site.typeName ?? '').slice((site.typeName ?? '').lastIndexOf('.') + 1);
        const matches =
          query.classPart === undefined ? simple === methodName : (site.typeName ?? '').endsWith(query.classPart);
        if (!matches) continue;
      } else if (site.kind === 'call') {
        if (site.methodName !== methodName) continue;
        const key = `${file.path}|${site.line}|${site.column}|${site.methodName ?? ''}`;
        if (classifiedKeys.has(key)) continue;
      } else {
        continue;
      }
      out.push({
        role: 'unclassified',
        vulnerabilityTypes: new Set([type]),
        category: 'custom_function',
        file: file.path,
        line: site.line,
        column: site.column,
        ...(site.symbol !== undefined && { symbol: site.symbol }),
        function: functionText(site),
        confidence: 'name_only',
        code: truncateCode(site.code),
        constantState: 'unknown',
        reason: 'Same-named method call; not proven to be a known source/sink/boundary API',
        ruleIds: [],
      });
    }
  }
}

function mergeDuplicates(candidates: MutableCandidate[]): { merged: MutableCandidate[]; excluded: number } {
  const byKey = new Map<string, MutableCandidate>();
  let excluded = 0;
  for (const candidate of candidates) {
    const key = `${candidate.role}|${candidate.file}|${candidate.line}|${candidate.column}|${candidate.function}`;
    const existing = byKey.get(key);
    if (existing === undefined) {
      byKey.set(key, candidate);
      continue;
    }
    excluded += 1;
    for (const vt of candidate.vulnerabilityTypes) existing.vulnerabilityTypes.add(vt);
    for (const id of candidate.ruleIds) if (!existing.ruleIds.includes(id)) existing.ruleIds.push(id);
    if (CONFIDENCE_RANK[candidate.confidence] < CONFIDENCE_RANK[existing.confidence]) {
      existing.confidence = candidate.confidence;
      if (candidate.resolvedApi !== undefined) existing.resolvedApi = candidate.resolvedApi;
    }
    if (existing.constantState === 'unknown' && candidate.constantState !== 'unknown') {
      existing.constantState = candidate.constantState;
    }
  }
  return { merged: [...byKey.values()], excluded };
}

function orderGroup(list: MutableCandidate[], type: VulnerabilityType): MutableCandidate[] {
  const preference = CATEGORY_PREFERENCES[type];
  const groups = new Map<string, MutableCandidate[]>();
  for (const candidate of list) {
    const bucket = groups.get(candidate.category);
    if (bucket === undefined) groups.set(candidate.category, [candidate]);
    else bucket.push(candidate);
  }
  const categoryRank = (category: string): number => {
    const index = preference.indexOf(category);
    return index >= 0 ? index : preference.length;
  };
  const orderedGroups = [...groups.entries()].sort((a, b) => {
    const ra = categoryRank(a[0]);
    const rb = categoryRank(b[0]);
    if (ra !== rb) return ra - rb;
    return a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0;
  });
  for (const [, bucket] of orderedGroups) {
    bucket.sort((a, b) => {
      const role = roleRank(a.role, type) - roleRank(b.role, type);
      if (role !== 0) return role;
      const confidence = CONFIDENCE_RANK[a.confidence] - CONFIDENCE_RANK[b.confidence];
      if (confidence !== 0) return confidence;
      if (a.file !== b.file) return a.file < b.file ? -1 : 1;
      if (a.line !== b.line) return a.line - b.line;
      if (a.column !== b.column) return a.column - b.column;
      return a.function < b.function ? -1 : a.function > b.function ? 1 : 0;
    });
  }
  const result: MutableCandidate[] = [];
  let index = 0;
  let remaining = orderedGroups.reduce((sum, [, bucket]) => sum + bucket.length, 0);
  while (remaining > 0) {
    for (const [, bucket] of orderedGroups) {
      const item = bucket[index];
      if (item !== undefined) {
        result.push(item);
        remaining -= 1;
      }
    }
    index += 1;
  }
  return result;
}

function toCandidate(mutable: MutableCandidate): SecurityCandidate {
  const vulnerabilityTypes = [...mutable.vulnerabilityTypes].sort(
    (a, b) => SOURCE_ORDER.indexOf(a) - SOURCE_ORDER.indexOf(b),
  );
  return {
    id: candidateId(mutable.role, mutable.file, mutable.line, mutable.column, mutable.function),
    role: mutable.role,
    vulnerability_types: vulnerabilityTypes,
    category: mutable.category,
    file: mutable.file,
    line: mutable.line,
    column: mutable.column,
    ...(mutable.symbol !== undefined && { containing_symbol: mutable.symbol }),
    function: mutable.function,
    ...(mutable.resolvedApi !== undefined && { resolved_api: mutable.resolvedApi }),
    confidence: mutable.confidence,
    code: mutable.code,
    constant_state: mutable.constantState,
    reason: mutable.reason,
    rule_ids: [...mutable.ruleIds].sort(),
  };
}

/** Collect, filter, de-duplicate, and deterministically order every candidate for a query. */
export function collectCandidates(index: RawIndexFile, ruleSet: LoadedRuleSet, options: CollectOptions): CollectResult {
  const counters = { matched: 0, filtered: 0 };
  const matched: MutableCandidate[] = [];
  const classifiedKeys = new Set<string>();

  if (options.functionName !== undefined && options.functionName.trim().length > 0) {
    const query = parseFunctionQuery(options.functionName);
    const rules = ruleSet.rules.filter((rule) => ruleMatchesFunctionQuery(rule, query));
    collectClassified(rules, index, matched, counters, 'function', classifiedKeys);
    collectUnclassified(index, query, options.type, matched, classifiedKeys);
  } else {
    const rules = ruleSet.rules.filter((rule) => rule.vulnerability_types.includes(options.type));
    collectClassified(rules, index, matched, counters, 'recall', classifiedKeys);
  }

  const { merged, excluded } = mergeDuplicates(matched);
  const classified = merged.filter((candidate) => candidate.role !== 'unclassified');
  const unclassified = merged.filter((candidate) => candidate.role === 'unclassified');
  const ordered = [...orderGroup(classified, options.type), ...orderGroup(unclassified, options.type)].map(toCandidate);

  return {
    ordered,
    matchedBeforeFilter: counters.matched,
    filteredConstant: counters.filtered,
    excludedDuplicates: excluded,
  };
}
