// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * Rule matching, conservative constant filtering, deterministic ordering, and de-duplication.
 *
 * Matching is layered by *evidence strength* inside the {@link MatchConfidence} union. A same-named
 * call is never silently promoted to a well-known API: a call whose declaring/receiver type and
 * inheritance evidence are insufficient becomes an independent *unclassified navigation* lead
 * (never a `rule_id`-bearing candidate), and a call whose type is proven incompatible is excluded
 * entirely. Only an `exact_signature` match (or a curated rule with a direct, unambiguous
 * Tree-sitter receiver type) is allowed to enable the rule's own constant filter.
 */

import { constStateFromEval, evaluateFormatTransform, evaluateSensitive } from './constants.js';
import { fullyQualifiedName, type LoadedRuleSet } from './rules.js';
import type {
  CandidateRole,
  ConstState,
  FileIndexEntry,
  MatchConfidence,
  MyBatisStatementType,
  NormalizedRule,
  RawIndexFile,
  RawSite,
  RuleRole,
  SecurityCandidate,
  SymbolReasonCode,
  UnresolvedCandidate,
  VulnerabilityType,
} from './types.js';
import { MAX_CANDIDATE_CODE_LENGTH } from './types.js';

const EVIDENCE_RANK: Readonly<Record<MatchConfidence, number>> = {
  exact_signature: 0,
  type_inferred: 1,
  structural: 2,
  context_supported: 3,
  name_only: 4,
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

// --- Type-name normalization ---------------------------------------------------------------

/** Erase a generic argument list, keeping any array dimension suffix on the raw type. */
function eraseGenerics(typeText: string): string {
  return typeText.split('<')[0] ?? typeText;
}

/** Canonical class identity: no whitespace/generics, `$` unified with `.` for nested types. */
function normalizeFqcn(typeText: string): string {
  return eraseGenerics(typeText).replace(/\s+/g, '').replace(/\$/g, '.').trim();
}

/** Simple name of a canonical FQCN (array dimensions dropped). */
function simpleOf(typeText: string): string {
  const base = normalizeFqcn(typeText).replace(/\[\]/g, '');
  return base.slice(base.lastIndexOf('.') + 1);
}

/** Rule parameter text reduced to its simple name, keeping a trailing `[]`. */
function normalizeParamType(typeText: string): string {
  const noGenerics = eraseGenerics(typeText);
  const array = /\[\s*\]\s*$/.test(noGenerics);
  const stripped = noGenerics
    .replace(/\[\s*\]/g, '')
    .replace(/\s+/g, '')
    .trim();
  const simple = stripped.slice(stripped.lastIndexOf('.') + 1);
  if (simple.length === 0) return '';
  return array ? `${simple}[]` : simple;
}

// --- Receiver evidence ---------------------------------------------------------------------

interface ResolvedContextType {
  readonly fqcn?: string;
  readonly simple: string;
  /** True when `fqcn` is only the `java.lang.` implicit-import heuristics, never an explicit name. */
  readonly guessed: boolean;
}

/**
 * Resolve a *declared type text* using the limited Tree-sitter evidence the spec allows: an explicit
 * qualified name, an explicit single-type import, or the unambiguous `java.lang.*` implicit import
 * for a capitalized simple name. Every other case stays unknown.
 */
function resolveContextType(file: FileIndexEntry, typeText: string): ResolvedContextType {
  const base = eraseGenerics(typeText).replace(/\[\]/g, '').replace(/\s+/g, ' ').trim();
  const simple = base.slice(base.lastIndexOf('.') + 1);
  if (base.includes('.')) return { fqcn: normalizeFqcn(base), simple, guessed: false };
  const imported = file.imports[simple];
  if (imported !== undefined) return { fqcn: normalizeFqcn(imported), simple, guessed: false };
  if (/^[A-Z]/.test(simple)) return { fqcn: `java.lang.${simple}`, simple, guessed: true };
  return { simple, guessed: false };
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

interface ReceiverEvidence {
  /** Best proven-or-guessed receiver FQCN (symbol or Tree-sitter context). */
  readonly fqcn?: string;
  readonly simple?: string;
  readonly source: 'symbol' | 'context' | 'none';
  readonly guessed: boolean;
  readonly declaringType?: string;
  readonly parameterTypes?: readonly string[];
  readonly varargs?: boolean;
  readonly receiverHierarchyComplete: boolean;
  readonly declaringHierarchyComplete: boolean;
  readonly receiverAncestors: readonly string[];
  readonly declaringAncestors: readonly string[];
  readonly reasonCodes: readonly SymbolReasonCode[];
}

const NO_EVIDENCE: ReceiverEvidence = {
  source: 'none',
  guessed: false,
  receiverHierarchyComplete: false,
  declaringHierarchyComplete: false,
  receiverAncestors: [],
  declaringAncestors: [],
  reasonCodes: [],
};

function receiverEvidence(file: FileIndexEntry, site: RawSite): ReceiverEvidence {
  const symbol = site.symbolEvidence;
  if (symbol !== undefined && (symbol.declaringType !== undefined || symbol.receiverType !== undefined)) {
    return {
      ...(symbol.receiverType !== undefined && { fqcn: normalizeFqcn(symbol.receiverType) }),
      ...(symbol.receiverType !== undefined && { simple: simpleOf(symbol.receiverType) }),
      ...(symbol.declaringType !== undefined && { declaringType: normalizeFqcn(symbol.declaringType) }),
      source: 'symbol',
      guessed: false,
      ...(symbol.parameterTypes !== undefined && { parameterTypes: symbol.parameterTypes.map(normalizeParamType) }),
      ...(symbol.varargs !== undefined && { varargs: symbol.varargs }),
      receiverHierarchyComplete: symbol.receiverHierarchyComplete === true,
      declaringHierarchyComplete: symbol.declaringHierarchyComplete === true,
      receiverAncestors: (symbol.receiverAncestors ?? []).map(normalizeFqcn),
      declaringAncestors: (symbol.declaringAncestors ?? []).map(normalizeFqcn),
      reasonCodes: symbol.reasonCodes ?? [],
    };
  }

  const shape = site.receiverShape;
  const root = site.receiverRoot;
  let context: ResolvedContextType | undefined;
  if (shape === 'identifier' && root !== undefined) {
    const declared = lookupDeclaredType(file, site.symbol, root);
    if (declared !== undefined) context = resolveContextType(file, declared);
    else if (/^[A-Z]/.test(root)) context = resolveContextType(file, root);
  } else if ((shape === 'static_call' || shape === 'new') && root !== undefined) {
    context = resolveContextType(file, root);
  }
  if (context?.fqcn === undefined) return NO_EVIDENCE;
  return {
    fqcn: context.fqcn,
    simple: context.simple,
    source: 'context',
    guessed: context.guessed,
    receiverHierarchyComplete: false,
    declaringHierarchyComplete: false,
    receiverAncestors: [],
    declaringAncestors: [],
    reasonCodes: [],
  };
}

// --- Signature comparison ------------------------------------------------------------------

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
const NUMERIC_PRIMITIVES: ReadonlySet<string> = new Set(['byte', 'short', 'int', 'long', 'float', 'double']);

/** Parse the rule's `signature` into normalized per-parameter simple type names. */
function parseSignatureParams(
  signature: string | undefined,
): { readonly params: readonly string[]; readonly varargs: boolean } | undefined {
  if (signature === undefined) return undefined;
  const trimmed = signature.trim();
  if (trimmed.length === 0) return undefined;
  if (!trimmed.startsWith('(') || !trimmed.endsWith(')')) return undefined;
  const inner = trimmed.slice(1, -1).trim();
  if (inner.length === 0) return { params: [], varargs: false };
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
  let varargs = false;
  const normalized = parts.map((part, index) => {
    if (part.includes('...')) {
      varargs = true;
      return normalizeParamType(part.replace(/\.\.\./g, '[]'));
    }
    if (index === parts.length - 1 && part.trim() === '') return '';
    return normalizeParamType(part);
  });
  return { params: normalized, varargs };
}

interface InferredArgumentType {
  readonly kind: 'string' | 'number' | 'boolean' | 'char' | 'null' | 'named';
  readonly name?: string;
}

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

/** Tree-sitter argument-shape signature check (used only as a fallback when no symbol signature). */
function contextSignatureVerdict(rule: NormalizedRule, site: RawSite, file: FileIndexEntry): SignatureVerdict {
  const parsed = parseSignatureParams(rule.match.signature);
  if (parsed === undefined) return 'none';
  const params = parsed.params;
  if (!parsed.varargs && params.length !== site.args.length) return 'unknown';
  if (parsed.varargs && site.args.length < params.length - 1) return 'unknown';
  let allCompatible = true;
  const fixed = parsed.varargs ? params.length - 1 : params.length;
  for (let index = 0; index < params.length; index += 1) {
    if (index >= site.args.length) break;
    const param = parsed.varargs && index >= fixed ? normalizeParamType('Object') : (params[index] as string);
    const inferred = inferArgumentType(site.args[index]?.expr as never, site, file);
    const verdict = inferred === undefined ? 'unknown' : argumentCompatibility(inferred, param);
    if (verdict === 'incompatible') return 'incompatible';
    if (verdict !== 'compatible') allCompatible = false;
  }
  return allCompatible ? 'compatible' : 'unknown';
}

/** Symbol-solver parameter list check against the rule signature (simple-name comparison). */
function symbolSignatureVerdict(ev: ReceiverEvidence, rule: NormalizedRule): SignatureVerdict {
  const parsed = parseSignatureParams(rule.match.signature);
  if (parsed === undefined) return 'none';
  const params = ev.parameterTypes;
  if (params === undefined) return 'unknown';
  const expected = parsed.params;
  const arityOk = parsed.varargs ? params.length >= expected.length - 1 : params.length === expected.length;
  if (!arityOk) return 'incompatible';
  let allCompatible = true;
  for (let index = 0; index < expected.length; index += 1) {
    if (index >= params.length) return 'unknown';
    const actual = params[index] as string;
    const want =
      parsed.varargs && index === expected.length - 1 ? normalizeParamType('Object') : (expected[index] as string);
    if (want === 'Object') continue;
    if (actual === want) continue;
    if (actual === '' || want === '') allCompatible = false;
    else return 'incompatible';
  }
  return allCompatible ? 'compatible' : 'unknown';
}

// --- Verdicts ------------------------------------------------------------------------------

type Verdict = 'match' | 'mismatch' | 'unknown';

interface RuleVerdict {
  readonly verdict: Verdict;
  readonly confidence?: MatchConfidence;
  readonly resolvedApi?: string;
  /** Whether the rule's own policy permits dropping this match when its input is constant (§6.2). */
  readonly permit?: boolean;
  /** For `mismatch`: which evidence contradicted the rule. */
  readonly mismatchKind?: 'type' | 'signature';
  /** For `unknown`: why the type/inheritance evidence was insufficient. */
  readonly reasonCodes?: readonly SymbolReasonCode[];
}

const MISMATCH_TYPE: RuleVerdict = { verdict: 'mismatch', mismatchKind: 'type' };
const MISMATCH_SIGNATURE: RuleVerdict = { verdict: 'mismatch', mismatchKind: 'signature' };

function weakVerdict(reasonCodes: readonly SymbolReasonCode[]): RuleVerdict {
  return { verdict: 'unknown', reasonCodes };
}

/** A rule that ships in the committed curated baseline may keep its historical match behaviour. */
function isCuratedRule(rule: NormalizedRule): boolean {
  return rule.origin.some((origin) => origin.repository.startsWith('shannon:'));
}

/**
 * Whether a rule's own policy allows dropping a candidate at this evidence level (§6.2).
 *
 * This answers only "may this rule be constant-filtered at all"; whether the sensitive input is
 * actually constant is evaluated independently, so a single `never` rule can never be overridden by
 * a permit from a sibling rule. Imported rules only ever filter on a symbol-confirmed signature; a
 * Tree-sitter-only `context_supported` match may only filter for the committed curated baseline.
 */
function rulePermitsFilter(rule: NormalizedRule, confidence: MatchConfidence): boolean {
  if (rule.constant_filter === 'never') return false;
  if (confidence === 'name_only' || confidence === 'type_inferred') return false;
  if (rule.constant_filter === 'format_aware') return rule.role === 'transform';
  const target = rule.sensitive.target;
  if (!(target === 'argument' || target === 'receiver' || target === 'annotation')) return false;
  if (confidence === 'context_supported') return isCuratedRule(rule);
  return confidence === 'exact_signature' || confidence === 'structural';
}

function observedTypes(ev: ReceiverEvidence): readonly string[] {
  const seen = new Set<string>();
  for (const type of [ev.declaringType, ev.fqcn]) {
    if (type !== undefined && type.length > 0) seen.add(type);
  }
  return [...seen];
}

function ancestorsInclude(ev: ReceiverEvidence, ruleFqcn: string): boolean {
  return [...ev.receiverAncestors, ...ev.declaringAncestors].some((ancestor) => ancestor === ruleFqcn);
}

/**
 * Three-state verdict for an explicit *qualified* function_name query (§7.3): could this call be the
 * named API? A call whose receiver/declaring type and complete ancestry are all proven to differ from
 * the requested class is not a possible lead and must not be returned even as navigation. Anything
 * not proven is `unknown` and stays a conservative navigation lead.
 */
function qualifiedApiVerdict(file: FileIndexEntry, site: RawSite, classPart: string): Verdict {
  const ev = receiverEvidence(file, site);
  if (ev.fqcn === undefined && ev.declaringType === undefined) return 'unknown';
  const target = normalizeFqcn(classPart);
  if (observedTypes(ev).some((type) => type === target)) return 'match';
  if (ancestorsInclude(ev, target)) return 'match';
  // Only a symbol-confirmed, completely-traversed hierarchy can prove non-inheritance.
  if (ev.source === 'symbol' && ev.receiverHierarchyComplete && ev.declaringHierarchyComplete) return 'mismatch';
  return 'unknown';
}

function evaluateCall(site: RawSite, file: FileIndexEntry, rule: NormalizedRule): RuleVerdict | undefined {
  if (rule.match.method === undefined || rule.match.method !== site.methodName) return undefined;
  if (rule.match.arity !== undefined && rule.match.arity !== site.argCount) return undefined;

  const cls = rule.match.class;
  const ruleFqcn = fullyQualifiedName(rule);
  if (cls === undefined || ruleFqcn === undefined) {
    // A name-only rule can never classify an ordinary call; it is navigation evidence only.
    return weakVerdict(['unresolved_symbol']);
  }

  const normalizedRuleFqcn = normalizeFqcn(ruleFqcn);
  const ev = receiverEvidence(file, site);
  if (ev.source === 'none' || (ev.fqcn === undefined && ev.declaringType === undefined)) {
    return weakVerdict(['unresolved_symbol']);
  }

  const observed = observedTypes(ev);
  const subtypeRule = rule.match.match_subtypes === true;

  let matchedType: string | undefined;
  for (const type of observed) {
    if (type === normalizedRuleFqcn) {
      matchedType = type;
      break;
    }
  }
  if (matchedType === undefined && subtypeRule && ancestorsInclude(ev, normalizedRuleFqcn)) {
    matchedType = normalizedRuleFqcn;
  }

  if (matchedType === undefined) {
    if (subtypeRule && !(ev.receiverHierarchyComplete && ev.declaringHierarchyComplete)) {
      return weakVerdict(['unresolved_symbol', 'hierarchy_incomplete']);
    }
    return MISMATCH_TYPE;
  }

  const api =
    ev.declaringType !== undefined
      ? `${ev.declaringType}.${site.methodName ?? ''}`
      : `${matchedType}.${site.methodName ?? ''}`;

  if (ev.source === 'symbol') {
    const signature = symbolSignatureVerdict(ev, rule);
    if (signature === 'incompatible') return MISMATCH_SIGNATURE;
    // A curated rule with no declared signature keeps its historical match: the symbol solver named
    // the real method, so its sensitive position is known even without a signature to compare.
    const exact = signature === 'compatible' || (signature === 'none' && isCuratedRule(rule));
    const confidence: MatchConfidence = exact ? 'exact_signature' : 'type_inferred';
    return {
      verdict: 'match',
      confidence,
      resolvedApi: api,
      permit: rulePermitsFilter(rule, confidence),
    };
  }

  // Tree-sitter context evidence: strong enough to classify, but the signature stays unproven.
  const signature = contextSignatureVerdict(rule, site, file);
  if (signature === 'incompatible') return MISMATCH_SIGNATURE;
  return {
    verdict: 'match',
    confidence: 'context_supported',
    resolvedApi: api,
    // Imported rules must not constant-filter on Tree-sitter evidence; the curated baseline may.
    permit: isCuratedRule(rule) && rulePermitsFilter(rule, 'exact_signature'),
  };
}

function evaluateConstructor(site: RawSite, file: FileIndexEntry, rule: NormalizedRule): RuleVerdict | undefined {
  if (rule.match.class === undefined) return undefined;
  const ruleFqcn = fullyQualifiedName(rule);
  if (ruleFqcn === undefined) return undefined;
  const normalizedRuleFqcn = normalizeFqcn(ruleFqcn);

  const symbol = site.symbolEvidence;
  const symbolDeclaring = symbol?.declaringType !== undefined ? normalizeFqcn(symbol.declaringType) : undefined;
  const context = site.typeName !== undefined ? resolveContextType(file, site.typeName) : undefined;
  const observed = symbolDeclaring ?? context?.fqcn;
  if (observed === undefined) {
    if (rule.match.match_subtypes === true) return weakVerdict(['unresolved_symbol', 'hierarchy_incomplete']);
    return weakVerdict(['unresolved_symbol']);
  }
  // Constructors never inherit: only the instantiated type itself matches.
  if (observed !== normalizedRuleFqcn) return MISMATCH_TYPE;

  const api = normalizedRuleFqcn;
  if (symbol !== undefined && symbol.declaringType !== undefined) {
    const ev = receiverEvidence(file, site);
    const signature = symbolSignatureVerdict(ev, rule);
    if (signature === 'incompatible') return MISMATCH_SIGNATURE;
    const exact = signature === 'compatible' || (signature === 'none' && isCuratedRule(rule));
    const confidence: MatchConfidence = exact ? 'exact_signature' : 'type_inferred';
    return {
      verdict: 'match',
      confidence,
      resolvedApi: api,
      permit: rulePermitsFilter(rule, confidence),
    };
  }
  const signature = contextSignatureVerdict(rule, site, file);
  if (signature === 'incompatible') return MISMATCH_SIGNATURE;
  return {
    verdict: 'match',
    confidence: 'context_supported',
    resolvedApi: api,
    permit: isCuratedRule(rule) && rulePermitsFilter(rule, 'exact_signature'),
  };
}

function evaluateAnnotation(site: RawSite, rule: NormalizedRule): RuleVerdict | undefined {
  if (rule.match.annotation_name === undefined || site.annotationName === undefined) return undefined;
  if (rule.match.annotation_name !== site.annotationName) return undefined;
  return {
    verdict: 'match',
    confidence: 'structural',
    permit: rulePermitsFilter(rule, 'structural'),
  };
}

function evaluateSite(site: RawSite, file: FileIndexEntry, rule: NormalizedRule): RuleVerdict | undefined {
  switch (rule.match.kind) {
    case 'method_call':
      return site.kind === 'call' ? evaluateCall(site, file, rule) : undefined;
    case 'constructor':
      return site.kind === 'constructor' ? evaluateConstructor(site, file, rule) : undefined;
    case 'annotation':
      return site.kind === 'annotation' ? evaluateAnnotation(site, rule) : undefined;
    default:
      return undefined;
  }
}

// --- Candidate shaping ---------------------------------------------------------------------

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
  categories: Set<string>;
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
  // MyBatis Mapper XML `${...}` metadata; set only for `candidate_source: 'mybatis_xml'` candidates.
  candidateSource?: 'mybatis_xml';
  mapperNamespace?: string;
  statementId?: string;
  statementType?: MyBatisStatementType;
  placeholderExpression?: string;
}

function constantStateFor(rule: NormalizedRule, site: RawSite, file: FileIndexEntry): ConstState {
  if (rule.constant_filter === 'format_aware' && rule.role === 'transform') {
    return evaluateFormatTransform(site, file).state;
  }
  if (rule.constant_filter === 'never' && rule.sensitive.target === 'argument') {
    return constStateFromEval(evaluateSensitive(rule, site, file).details[0] ?? { state: 'dynamic' });
  }
  return evaluateSensitive(rule, site, file).state;
}

/**
 * Whether the rule's own sensitive input(s) are provably constant at this site.
 *
 * This is deliberately independent of {@link rulePermitsFilter}: a candidate is dropped only when at
 * least one rule permits filtering *and* every matching rule's sensitive input is constant, so a
 * `never` rule's dynamic input correctly keeps the call.
 */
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

// --- Collect options / result --------------------------------------------------------------

export interface CollectOptions {
  readonly type: VulnerabilityType;
  readonly functionName?: string;
}

export interface CollectResult {
  readonly ordered: readonly SecurityCandidate[];
  readonly unresolved: readonly UnresolvedCandidate[];
  readonly matchedBeforeFilter: number;
  readonly filteredConstant: number;
  readonly excludedDuplicates: number;
  readonly classifiedTotal: number;
  readonly unclassifiedTotal: number;
  readonly rejectedTypeMismatch: number;
  readonly rejectedSignatureMismatch: number;
  readonly filteredLowConfidence: number;
  readonly byConfidence: Readonly<Record<MatchConfidence, number>>;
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

interface RuleLookup {
  readonly byMethod: ReadonlyMap<string, readonly NormalizedRule[]>;
  readonly byConstructor: ReadonlyMap<string, readonly NormalizedRule[]>;
  readonly byAnnotation: ReadonlyMap<string, readonly NormalizedRule[]>;
}

function buildRuleLookup(rules: readonly NormalizedRule[]): RuleLookup {
  const byMethod = new Map<string, NormalizedRule[]>();
  const byConstructor = new Map<string, NormalizedRule[]>();
  const byAnnotation = new Map<string, NormalizedRule[]>();
  const push = (map: Map<string, NormalizedRule[]>, key: string, rule: NormalizedRule): void => {
    const existing = map.get(key);
    if (existing === undefined) map.set(key, [rule]);
    else if (!existing.includes(rule)) existing.push(rule);
  };
  for (const rule of rules) {
    const { kind, method, class: cls, annotation_name } = rule.match;
    if (kind === 'method_call' && method !== undefined) push(byMethod, method, rule);
    if (kind === 'constructor' && cls !== undefined) push(byConstructor, cls, rule);
    if (kind === 'annotation' && annotation_name !== undefined) push(byAnnotation, annotation_name, rule);
  }
  return { byMethod, byConstructor, byAnnotation };
}

function rulesForSite(lookup: RuleLookup, site: RawSite): readonly NormalizedRule[] {
  if (site.kind === 'call' && site.methodName !== undefined) return lookup.byMethod.get(site.methodName) ?? [];
  if (site.kind === 'constructor' && site.typeName !== undefined) {
    const simple = site.typeName.slice(site.typeName.lastIndexOf('.') + 1);
    return lookup.byConstructor.get(simple) ?? [];
  }
  if (site.kind === 'annotation' && site.annotationName !== undefined) {
    return lookup.byAnnotation.get(site.annotationName) ?? [];
  }
  return [];
}

interface MatchedSite {
  readonly rule: NormalizedRule;
  readonly verdict: RuleVerdict;
  readonly file: FileIndexEntry;
  readonly site: RawSite;
}

interface UnresolvedAccumulator {
  file: string;
  line: number;
  column: number;
  symbol?: string;
  function: string;
  code: string;
  kind: RawSite['kind'];
  possibleRuleIds: Set<string>;
  reasonCodes: Set<string>;
}

function siteFilterKey(role: RuleRole, filePath: string, site: RawSite): string {
  return `${role}|${filePath}|${site.line}|${site.column}|${functionText(site)}`;
}

/**
 * Match every relevant rule against every indexed site, then decide filtering once per call site.
 *
 * A site may be described by several rules (curated plus imported, or several upstream overloads).
 * The candidate is dropped **only** when at least one rule permits filtering *and* every matching
 * rule's own sensitive input is provably constant. A single rule with a dynamic or unprovable
 * sensitive input therefore keeps the candidate.
 */
function collectClassified(
  lookup: RuleLookup,
  index: RawIndexFile,
  out: MutableCandidate[],
  unresolved: Map<string, UnresolvedAccumulator>,
  counters: {
    matched: number;
    filtered: number;
    rejectedType: number;
    rejectedSignature: number;
    lowConfidence: number;
  },
  mode: 'recall' | 'function',
  classifiedKeys: Set<string>,
): void {
  const groups = new Map<string, { entries: MatchedSite[]; permits: boolean; allConstant: boolean }>();

  for (const file of index.files) {
    for (const site of file.sites) {
      if (site.kind === 'method_declaration') continue;
      const candidates = rulesForSite(lookup, site);
      if (candidates.length === 0) continue;
      for (const rule of candidates) {
        const verdict = evaluateSite(site, file, rule);
        if (verdict === undefined) continue;
        if (verdict.verdict === 'mismatch') {
          if (verdict.mismatchKind === 'signature') counters.rejectedSignature += 1;
          else counters.rejectedType += 1;
          continue;
        }
        if (verdict.verdict === 'unknown') {
          counters.lowConfidence += 1;
          if (mode === 'recall') {
            const key = `${file.path}|${site.line}|${site.column}|${site.kind}|${functionText(site)}`;
            const entry = unresolved.get(key) ?? {
              file: file.path,
              line: site.line,
              column: site.column,
              ...(site.symbol !== undefined && { symbol: site.symbol }),
              function: functionText(site),
              code: truncateCode(site.code),
              kind: site.kind,
              possibleRuleIds: new Set<string>(),
              reasonCodes: new Set<string>(),
            };
            entry.possibleRuleIds.add(rule.id);
            for (const code of verdict.reasonCodes ?? []) entry.reasonCodes.add(code);
            unresolved.set(key, entry);
          }
          continue;
        }
        counters.matched += 1;
        if (mode === 'function' && site.kind === 'call') {
          classifiedKeys.add(`${file.path}|${site.line}|${site.column}|${site.methodName ?? ''}`);
        }
        const permits = verdict.permit === true;
        const constant = sensitiveIsConstant(rule, site, file, verdict.confidence ?? 'type_inferred');
        const key = siteFilterKey(rule.role, file.path, site);
        const existing = groups.get(key);
        if (existing === undefined) {
          groups.set(key, { entries: [{ rule, verdict, file, site }], permits, allConstant: constant });
        } else {
          existing.entries.push({ rule, verdict, file, site });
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
    for (const { rule, verdict, file, site } of group.entries) {
      out.push({
        role: rule.role,
        vulnerabilityTypes: new Set(rule.vulnerability_types),
        categories: new Set([rule.category]),
        file: file.path,
        line: site.line,
        column: site.column,
        ...(site.symbol !== undefined && { symbol: site.symbol }),
        function: functionText(site),
        ...(verdict.resolvedApi !== undefined && { resolvedApi: verdict.resolvedApi }),
        confidence: verdict.confidence ?? 'type_inferred',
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
        // §7.3: a fully-qualified API query drops calls whose type is proven incompatible; a simple
        // name (no class, or an unqualified classPart) stays a pure same-name navigation search.
        if (query.classPart?.includes('.') && qualifiedApiVerdict(file, site, query.classPart) === 'mismatch') {
          continue;
        }
        const key = `${file.path}|${site.line}|${site.column}|${site.methodName ?? ''}`;
        if (classifiedKeys.has(key)) continue;
      } else {
        continue;
      }
      out.push({
        role: 'unclassified',
        vulnerabilityTypes: new Set([type]),
        categories: new Set(['custom_function']),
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
    for (const category of candidate.categories) existing.categories.add(category);
    for (const id of candidate.ruleIds) if (!existing.ruleIds.includes(id)) existing.ruleIds.push(id);
    if (EVIDENCE_RANK[candidate.confidence] < EVIDENCE_RANK[existing.confidence]) {
      existing.confidence = candidate.confidence;
    }
    if (candidate.resolvedApi !== undefined) existing.resolvedApi = candidate.resolvedApi;
    if (existing.constantState === 'unknown' && candidate.constantState !== 'unknown') {
      existing.constantState = candidate.constantState;
    }
    if (candidate.candidateSource !== undefined) existing.candidateSource = candidate.candidateSource;
    if (candidate.mapperNamespace !== undefined && existing.mapperNamespace === undefined) {
      existing.mapperNamespace = candidate.mapperNamespace;
    }
    if (candidate.statementId !== undefined && existing.statementId === undefined) {
      existing.statementId = candidate.statementId;
    }
    if (candidate.statementType !== undefined && existing.statementType === undefined) {
      existing.statementType = candidate.statementType;
    }
    if (candidate.placeholderExpression !== undefined && existing.placeholderExpression === undefined) {
      existing.placeholderExpression = candidate.placeholderExpression;
    }
  }
  return { merged: [...byKey.values()], excluded };
}

function orderGroup(list: MutableCandidate[], type: VulnerabilityType): MutableCandidate[] {
  const preference = CATEGORY_PREFERENCES[type];
  const groups = new Map<string, MutableCandidate[]>();
  for (const candidate of list) {
    const category = [...candidate.categories].sort()[0] ?? 'custom_function';
    const bucket = groups.get(category);
    if (bucket === undefined) groups.set(category, [candidate]);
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
      const confidence = EVIDENCE_RANK[a.confidence] - EVIDENCE_RANK[b.confidence];
      if (confidence !== 0) return confidence;
      if (a.file !== b.file) return a.file < b.file ? -1 : 1;
      if (a.line !== b.line) return a.line - b.line;
      if ((a.column ?? 0) !== (b.column ?? 0)) return (a.column ?? 0) - (b.column ?? 0);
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

/** Order classified candidates by evidence tier, then by the existing category round-robin. */
function orderByEvidence(list: MutableCandidate[], type: VulnerabilityType): MutableCandidate[] {
  const buckets: MutableCandidate[][] = [[], [], [], [], []];
  for (const candidate of list) buckets[EVIDENCE_RANK[candidate.confidence]]?.push(candidate);
  const result: MutableCandidate[] = [];
  for (const bucket of buckets) {
    if (bucket.length > 0) result.push(...orderGroup(bucket, type));
  }
  return result;
}

function toCandidate(mutable: MutableCandidate): SecurityCandidate {
  const vulnerabilityTypes = [...mutable.vulnerabilityTypes].sort(
    (a, b) => SOURCE_ORDER.indexOf(a) - SOURCE_ORDER.indexOf(b),
  );
  const categories = [...mutable.categories].sort();
  return {
    id: candidateId(mutable.role, mutable.file, mutable.line, mutable.column, mutable.function),
    role: mutable.role,
    vulnerability_types: vulnerabilityTypes,
    category: categories[0] ?? 'custom_function',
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
    ...(categories.length > 1 && { matched_categories: categories }),
    ...(mutable.candidateSource !== undefined && { candidate_source: mutable.candidateSource }),
    ...(mutable.mapperNamespace !== undefined && { mapper_namespace: mutable.mapperNamespace }),
    ...(mutable.statementId !== undefined && { statement_id: mutable.statementId }),
    ...(mutable.statementType !== undefined && { statement_type: mutable.statementType }),
    ...(mutable.placeholderExpression !== undefined && { placeholder_expression: mutable.placeholderExpression }),
  };
}

function toUnresolved(accumulator: UnresolvedAccumulator): UnresolvedCandidate {
  const possibleRuleIds = [...accumulator.possibleRuleIds].sort();
  return {
    id: `unclassified:${accumulator.file}:${accumulator.line}:${accumulator.column}:${accumulator.function}`,
    role: 'unclassified',
    confidence: 'name_only',
    file: accumulator.file,
    line: accumulator.line,
    column: accumulator.column,
    ...(accumulator.symbol !== undefined && { containing_symbol: accumulator.symbol }),
    function: accumulator.function,
    code: accumulator.code,
    reason_codes: [...accumulator.reasonCodes].sort(),
    possible_rule_count: possibleRuleIds.length,
    ...(possibleRuleIds.length > 0 && { possible_rule_ids: possibleRuleIds }),
  };
}

function compareUnresolved(a: UnresolvedCandidate, b: UnresolvedCandidate): number {
  if (a.file !== b.file) return a.file < b.file ? -1 : 1;
  if (a.line !== b.line) return a.line - b.line;
  if ((a.column ?? 0) !== (b.column ?? 0)) return (a.column ?? 0) - (b.column ?? 0);
  return a.function < b.function ? -1 : a.function > b.function ? 1 : 0;
}

/**
 * Whether one MyBatis XML statement matches an explicit `function_name` query. A simple name matches
 * the statement/fragment id; a qualified name additionally requires the namespace to match exactly,
 * so two Mappers that happen to share a statement id are never conflated.
 */
function xmlMatchesFunctionQuery(candidate: SecurityCandidate, query: FunctionQuery): boolean {
  if (query.methodName === undefined || query.methodName.length === 0) return false;
  if (candidate.statement_id !== query.methodName) return false;
  if (query.classPart !== undefined) return candidate.mapper_namespace === query.classPart;
  return true;
}

/**
 * Turn the snapshot's MyBatis Mapper XML candidates into matcher candidates. They only ever belong to
 * the `injection` class, enter the SQL Sink category, and reuse the exact same de-dup, sort and
 * pagination path as Java candidates. `rule_ids` stay empty (no rule ever produced them).
 */
function xmlCandidatesForQuery(index: RawIndexFile, options: CollectOptions): MutableCandidate[] {
  if (options.type !== 'injection') return [];
  const xml = index.mybatisXmlCandidates ?? [];
  if (xml.length === 0) return [];
  const query =
    options.functionName !== undefined && options.functionName.trim().length > 0
      ? parseFunctionQuery(options.functionName)
      : undefined;
  const out: MutableCandidate[] = [];
  for (const candidate of xml) {
    if (query !== undefined && !xmlMatchesFunctionQuery(candidate, query)) continue;
    out.push({
      role: candidate.role,
      vulnerabilityTypes: new Set(candidate.vulnerability_types),
      categories: new Set([candidate.category]),
      file: candidate.file,
      line: candidate.line,
      column: candidate.column ?? 0,
      ...(candidate.containing_symbol !== undefined && { symbol: candidate.containing_symbol }),
      function: candidate.function,
      confidence: candidate.confidence,
      code: candidate.code,
      constantState: candidate.constant_state,
      reason: candidate.reason,
      ruleIds: [],
      candidateSource: 'mybatis_xml',
      ...(candidate.mapper_namespace !== undefined && { mapperNamespace: candidate.mapper_namespace }),
      ...(candidate.statement_id !== undefined && { statementId: candidate.statement_id }),
      ...(candidate.statement_type !== undefined && { statementType: candidate.statement_type }),
      ...(candidate.placeholder_expression !== undefined && {
        placeholderExpression: candidate.placeholder_expression,
      }),
    });
  }
  return out;
}

/** Collect, filter, de-duplicate, and deterministically order every candidate for a query. */
export function collectCandidates(index: RawIndexFile, ruleSet: LoadedRuleSet, options: CollectOptions): CollectResult {
  const counters = { matched: 0, filtered: 0, rejectedType: 0, rejectedSignature: 0, lowConfidence: 0 };
  const matched: MutableCandidate[] = [];
  const unresolvedAcc = new Map<string, UnresolvedAccumulator>();
  const classifiedKeys = new Set<string>();

  const isFunctionQuery = options.functionName !== undefined && options.functionName.trim().length > 0;
  if (isFunctionQuery) {
    const query = parseFunctionQuery(options.functionName as string);
    const rules = ruleSet.rules.filter((rule) => ruleMatchesFunctionQuery(rule, query));
    collectClassified(buildRuleLookup(rules), index, matched, unresolvedAcc, counters, 'function', classifiedKeys);
    collectUnclassified(index, query, options.type, matched, classifiedKeys);
  } else {
    const rules = ruleSet.rules.filter((rule) => rule.vulnerability_types.includes(options.type));
    collectClassified(buildRuleLookup(rules), index, matched, unresolvedAcc, counters, 'recall', classifiedKeys);
  }

  // MyBatis Mapper XML `${...}` sinks join the same candidate pool (injection only) before de-dup,
  // ordering and pagination, so they share the unified sort/dedup/page pipeline with Java candidates.
  for (const candidate of xmlCandidatesForQuery(index, options)) matched.push(candidate);

  const { merged, excluded } = mergeDuplicates(matched);
  const classified = merged.filter((candidate) => candidate.role !== 'unclassified');
  const unclassified = merged.filter((candidate) => candidate.role === 'unclassified');
  const ordered = [...orderByEvidence(classified, options.type), ...orderGroup(unclassified, options.type)].map(
    toCandidate,
  );

  const byConfidence: Record<MatchConfidence, number> = {
    exact_signature: 0,
    type_inferred: 0,
    context_supported: 0,
    structural: 0,
    name_only: 0,
  };
  for (const candidate of ordered) byConfidence[candidate.confidence] += 1;

  const unresolved = [...unresolvedAcc.values()].map(toUnresolved).sort(compareUnresolved);

  return {
    ordered,
    unresolved,
    matchedBeforeFilter: counters.matched,
    filteredConstant: counters.filtered,
    excludedDuplicates: excluded,
    classifiedTotal: classified.length,
    unclassifiedTotal: unclassified.length,
    rejectedTypeMismatch: counters.rejectedType,
    rejectedSignatureMismatch: counters.rejectedSignature,
    filteredLowConfidence: counters.lowConfidence,
    byConfidence,
  };
}
