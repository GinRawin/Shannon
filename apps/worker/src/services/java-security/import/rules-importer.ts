// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * Build-time, offline rule importer.
 *
 * Converts the clearly-static subset of upstream Source/Sink models (CodeQL `.model.json` /
 * `.model.yml`, Tai-e taint-config YAML, Find Security Bugs descriptor lists) into the normalized
 * rule schema. Anything it cannot convert is recorded in a per-input ledger instead of being
 * guessed: unknown kinds, composite access paths, non-`remote` sources, missing indexes, and
 * invalid JVM descriptors are never downgraded to a wrong position. Importers never run at scan
 * time and never touch the network; the committed `data/java-security-rules.json` is what the
 * runtime loads.
 *
 * Every accepted rule carries at least one real upstream `origin` (repository + commit + file +
 * original rule line + license). The importer must never be used to fabricate provenance.
 */

import { createHash } from 'node:crypto';
import yaml from 'js-yaml';
import kindMapJson from '../data/upstream-kind-map.json' with { type: 'json' };
import type {
  ConstantFilter,
  MatchKind,
  NormalizedRule,
  RuleOrigin,
  RuleRole,
  SensitiveTarget,
  VulnerabilityType,
} from '../types.js';
import { RULE_SCHEMA_VERSION } from '../types.js';

export type ImportFormat = 'codeql' | 'taie' | 'fsb';

export interface ImportInput {
  /** Upstream repository-relative POSIX path. */
  readonly path: string;
  readonly format: ImportFormat;
  readonly content: string;
  readonly repository: string;
  readonly commit: string;
  /** SPDX-ish license id, or `UNVERIFIED` when a human must decide. */
  readonly license: string;
  /** Find Security Bugs only: the resolved bug-pattern value bound by the loading detector. */
  readonly bugPattern?: string;
}

export type LedgerStatus =
  | 'accepted_new'
  | 'accepted_merged'
  | 'unsupported'
  | 'out_of_scope'
  | 'license_unverified'
  | 'malformed';

export interface LedgerRow {
  readonly source: ImportFormat;
  readonly commit: string;
  readonly file: string;
  readonly row_locator: string;
  readonly input_kind: string;
  readonly status: LedgerStatus;
  readonly reason_code?: string;
  /** Short structural token (access path, signature, schema width) for the audit trail. */
  readonly detail?: string;
  readonly normalized_rule_id?: string;
  readonly duplicate_of?: string;
}

interface PendingLedgerRow extends LedgerRow {
  /** Internal only: the semantic key of the accepted draft this row produced. */
  readonly _key?: string;
}

export interface SourceStats {
  files: number;
  rawRows: number;
  statuses: Record<string, number>;
  importedRules: number;
  apiCount: number;
}

export interface ImportReport {
  sourceFiles: number;
  parsedRules: number;
  unsupported: number;
  duplicates: number;
  conflicts: number;
  byVulnerabilityType: Record<string, number>;
  byRole: Record<string, number>;
  unsupportedExamples: string[];
  bySource: Record<string, SourceStats>;
  totals: { rawInputs: number; statuses: Record<string, number> };
  predicates: Record<string, Record<string, number>>;
}

export interface ImportResult {
  readonly rules: NormalizedRule[];
  readonly ledger: LedgerRow[];
  readonly report: ImportReport;
}

interface KindEntry {
  readonly vulnerability_types: VulnerabilityType[];
  readonly category: string;
}
interface KindMap {
  readonly sourceKinds: Record<string, Record<string, KindEntry>>;
  readonly sinkKinds: Record<string, Record<string, KindEntry>>;
}

const KIND_MAP = kindMapJson as unknown as KindMap;

const SOURCE_ORDER: readonly VulnerabilityType[] = ['injection', 'xss', 'ssrf', 'auth', 'authz'];

function orderTypes(types: Iterable<VulnerabilityType>): VulnerabilityType[] {
  const seen = new Set(types);
  return SOURCE_ORDER.filter((type) => seen.has(type));
}

interface DraftRule {
  readonly role: RuleRole;
  readonly category: string;
  readonly vulnerabilityTypes: VulnerabilityType[];
  readonly kind: MatchKind;
  readonly package?: string;
  readonly class?: string;
  readonly method?: string;
  readonly annotationName?: string;
  readonly arity?: number;
  readonly signature?: string;
  readonly matchSubtypes?: boolean;
  readonly sensitiveTarget: SensitiveTarget;
  readonly sensitiveIndexes?: number[];
  readonly constantFilter: ConstantFilter;
  readonly reason: string;
  readonly origin: RuleOrigin;
}

interface ParseOutcome {
  readonly drafts: DraftRule[];
  readonly ledger: PendingLedgerRow[];
  readonly predicates: Record<string, number>;
}

function emptyPredicates(): Record<string, number> {
  return {};
}

function bump(record: Record<string, number>, key: string): void {
  record[key] = (record[key] ?? 0) + 1;
}

function splitFqcn(fqcn: string): { pkg?: string; cls: string } {
  const dot = fqcn.lastIndexOf('.');
  if (dot <= 0) return { cls: fqcn };
  return { pkg: fqcn.slice(0, dot), cls: fqcn.slice(dot + 1) };
}

/** Normalize a vulnerability-kind label for exact matching (never substring). */
function normalizeLabel(format: ImportFormat, label: string): string {
  const trimmed = label.trim();
  return format === 'fsb' ? trimmed.toUpperCase() : trimmed.toLowerCase();
}

function lookupSinkKind(format: ImportFormat, label: string): KindEntry | undefined {
  const table = KIND_MAP.sinkKinds[format];
  if (table === undefined) return undefined;
  return table[normalizeLabel(format, label)];
}

function lookupSourceKind(format: ImportFormat, label: string): KindEntry | undefined {
  const table = KIND_MAP.sourceKinds[format];
  if (table === undefined) return undefined;
  return table[normalizeLabel(format, label)];
}

// --- CodeQL ---------------------------------------------------------------------------------

/**
 * Strip JSONC line/block comments and trailing commas that CodeQL's `*.model.json` files carry,
 * while leaving string contents untouched. Returns the sanitized text.
 */
function stripJsonc(text: string): string {
  let out = '';
  let i = 0;
  let inString = false;
  while (i < text.length) {
    const char = text[i];
    if (inString) {
      out += char;
      if (char === '\\') {
        out += text[i + 1] ?? '';
        i += 2;
        continue;
      }
      if (char === '"') inString = false;
      i += 1;
      continue;
    }
    if (char === '"') {
      inString = true;
      out += char;
      i += 1;
      continue;
    }
    if (char === '/' && text[i + 1] === '/') {
      while (i < text.length && text[i] !== '\n') i += 1;
      continue;
    }
    if (char === '/' && text[i + 1] === '*') {
      i += 2;
      while (i < text.length && !(text[i] === '*' && text[i + 1] === '/')) i += 1;
      i += 2;
      continue;
    }
    if (char === ',') {
      let j = i + 1;
      // Skip whitespace and comments to detect a trailing comma.
      for (;;) {
        const next = text[j];
        if (next === undefined) break;
        if (next === ' ' || next === '\t' || next === '\r' || next === '\n') {
          j += 1;
          continue;
        }
        if (next === '/' && text[j + 1] === '/') {
          while (j < text.length && text[j] !== '\n') j += 1;
          continue;
        }
        break;
      }
      if (text[j] === ']' || text[j] === '}') {
        i += 1;
        continue;
      }
    }
    out += char;
    i += 1;
  }
  return out;
}

interface CodeqlSignature {
  readonly signature?: string;
  readonly arity?: number;
}

function parseCodeqlSignature(raw: unknown): CodeqlSignature | undefined {
  if (typeof raw !== 'string') return undefined;
  const sig = raw.trim();
  if (sig.length === 0) return { signature: '' };
  if (!sig.startsWith('(') || !sig.endsWith(')')) return undefined;
  const inner = sig.slice(1, -1).trim();
  if (inner === '...') return { signature: sig };
  if (inner.length === 0) return { signature: sig, arity: 0 };
  let depth = 0;
  let count = 1;
  for (const char of inner) {
    if (char === '<') depth += 1;
    else if (char === '>') depth -= 1;
    else if (char === ',' && depth === 0) count += 1;
  }
  return { signature: sig, arity: count };
}

interface AccessPath {
  readonly target: SensitiveTarget;
  readonly indexes?: number[];
}

function parseAccessPath(raw: string): AccessPath | undefined {
  const trimmed = raw.trim();
  if (trimmed === 'ReturnValue') return { target: 'return' };
  if (trimmed === 'Argument[this]') return { target: 'receiver' };
  const match = /^Argument\[(\d+)\]$/.exec(trimmed);
  if (match && match[1] !== undefined) {
    const index = Number(match[1]);
    if (Number.isInteger(index) && index >= 0) return { target: 'argument', indexes: [index] };
  }
  return undefined;
}

/**
 * Dedicated constant-filter whitelist. Only a fully proven identity may switch filtering on;
 * every other new import keeps `never`.
 */
/** True when the signature is exactly a single parameter of type `java.lang.String`/`String`. */
function isSingleStringSignature(signature: string | undefined): boolean {
  if (signature === undefined) return false;
  const trimmed = signature.trim();
  if (!trimmed.startsWith('(') || !trimmed.endsWith(')')) return false;
  const inner = trimmed.slice(1, -1).trim();
  if (inner.length === 0 || inner.includes(',')) return false;
  if (inner.includes('...')) return false;
  const simple = (inner.split('<')[0] ?? '')
    .replace(/\[\s*\]/g, '')
    .replace(/\s+/g, '');
  return simple === 'String' || simple === 'java.lang.String';
}

function importConstantFilter(
  role: RuleRole,
  category: string,
  fqcn: string | undefined,
  method: string | undefined,
  signature: string | undefined,
  sensitive: AccessPath,
): ConstantFilter {
  if (role === 'source') return 'never';
  if (sensitive.target !== 'argument') return 'never';
  if (sensitive.indexes === undefined || sensitive.indexes.length !== 1 || sensitive.indexes[0] !== 0) {
    return 'never';
  }
  if (!isSingleStringSignature(signature)) return 'never';
  if (
    category === 'sql' &&
    fqcn === 'java.sql.Statement' &&
    (method === 'executeQuery' || method === 'executeUpdate' || method === 'execute')
  ) {
    return 'proven_constant_only';
  }
  if (
    category === 'xss_output' &&
    fqcn === 'java.io.PrintWriter' &&
    (method === 'write' || method === 'print')
  ) {
    return 'proven_constant_only';
  }
  return 'never';
}

function draftForCodeqlRow(
  input: ImportInput,
  role: RuleRole,
  row: readonly unknown[],
  rowLocator: string,
  emit: (row: PendingLedgerRow) => void,
): DraftRule | undefined {
  const [pkgRaw, typeRaw, subtypesRaw, nameRaw, signatureRaw, extRaw, accessRaw, kindRaw] = row as unknown[];
  if (
    typeof pkgRaw !== 'string' ||
    typeof typeRaw !== 'string' ||
    typeof nameRaw !== 'string' ||
    typeof accessRaw !== 'string'
  ) {
    emit({
      source: input.format,
      commit: input.commit,
      file: input.path,
      row_locator: rowLocator,
      input_kind: role === 'source' ? 'sourceModel' : 'sinkModel',
      status: 'malformed',
      reason_code: 'non_string_coordinates',
    });
    return undefined;
  }
  const kind = typeof kindRaw === 'string' ? kindRaw : '';
  const base = {
    source: input.format,
    commit: input.commit,
    file: input.path,
    row_locator: rowLocator,
    input_kind: role === 'source' ? 'sourceModel' : 'sinkModel',
  } as const;

  if (typeof extRaw === 'string' && extRaw.trim().length > 0) {
    emit({ ...base, status: 'unsupported', reason_code: 'non_empty_ext', detail: extRaw });
    return undefined;
  }
  const access = parseAccessPath(accessRaw);
  if (access === undefined) {
    emit({ ...base, status: 'unsupported', reason_code: 'unsupported_access_path', detail: accessRaw });
    return undefined;
  }
  const classification = role === 'source' ? lookupSourceKind('codeql', kind) : lookupSinkKind('codeql', kind);
  if (classification === undefined) {
    emit({
      ...base,
      status: role === 'source' ? 'out_of_scope' : 'unsupported',
      reason_code: role === 'source' ? 'out_of_scope_source_kind' : 'unsupported_category',
    });
    return undefined;
  }
  const signature = parseCodeqlSignature(signatureRaw);
  if (signature === undefined) {
    emit({
      ...base,
      status: 'unsupported',
      reason_code: 'unsupported_signature',
      ...(typeof signatureRaw === 'string' && { detail: signatureRaw }),
    });
    return undefined;
  }
  if (access.target === 'argument' && signature.arity !== undefined && access.indexes !== undefined) {
    const index = access.indexes[0];
    if (index !== undefined && index >= signature.arity) {
      emit({ ...base, status: 'unsupported', reason_code: 'argument_index_out_of_range' });
      return undefined;
    }
  }
  const isConstructor = nameRaw === '<init>';
  const fqcn = `${pkgRaw}.${typeRaw}`;
  const constantFilter = importConstantFilter(
    role,
    classification.category,
    fqcn,
    isConstructor ? undefined : nameRaw,
    signature.signature,
    access,
  );
  return {
    role,
    category: classification.category,
    vulnerabilityTypes: orderTypes(classification.vulnerability_types),
    kind: isConstructor ? 'constructor' : 'method_call',
    package: pkgRaw,
    class: typeRaw,
    ...(isConstructor ? {} : { method: nameRaw }),
    ...(signature.arity !== undefined && { arity: signature.arity }),
    ...(signature.signature !== undefined && { signature: signature.signature }),
    ...(subtypesRaw === true && { matchSubtypes: true }),
    sensitiveTarget: access.target,
    ...(access.indexes !== undefined && { sensitiveIndexes: access.indexes }),
    constantFilter,
    reason: `Imported from ${input.repository} ${role === 'source' ? 'sourceModel' : 'sinkModel'} (${classification.category})`,
    origin: {
      repository: input.repository,
      commit: input.commit,
      file: input.path,
      original_rule: JSON.stringify(row),
      license: input.license,
    },
  };
}

export function parseCodeqlModel(input: ImportInput): ParseOutcome {
  const drafts: DraftRule[] = [];
  const ledger: PendingLedgerRow[] = [];
  const predicates = emptyPredicates();
  let doc: unknown;
  const jsonc = stripJsonc(input.content);
  try {
    doc = JSON.parse(jsonc);
  } catch {
    try {
      doc = yaml.load(input.content);
    } catch {
      ledger.push({
        source: input.format,
        commit: input.commit,
        file: input.path,
        row_locator: 'document',
        input_kind: 'codeql-model',
        status: 'malformed',
        reason_code: 'yaml_parse_failed',
      });
      return { drafts, ledger, predicates };
    }
  }
  const extensions = (doc as { extensions?: unknown } | undefined)?.extensions;
  if (!Array.isArray(extensions)) {
    ledger.push({
      source: input.format,
      commit: input.commit,
      file: input.path,
      row_locator: 'document',
      input_kind: 'codeql-model',
      status: 'malformed',
      reason_code: 'no_extensions_array',
    });
    return { drafts, ledger, predicates };
  }
  extensions.forEach((extension, extensionIndex) => {
    const addsTo = (extension as { addsTo?: { pack?: unknown; extensible?: unknown } }).addsTo;
    const extensible = addsTo?.extensible;
    const pack = addsTo?.pack;
    const dataRaw = (extension as { data?: unknown }).data;
    if (
      (extensible !== 'sourceModel' && extensible !== 'sinkModel') ||
      typeof extensible !== 'string'
    ) {
      bump(predicates, typeof extensible === 'string' ? extensible : 'unknown');
      return;
    }
    if (pack !== 'codeql/java-all') {
      bump(predicates, `${extensible}:pack_not_supported`);
      return;
    }
    if (!Array.isArray(dataRaw)) return;
    const role: RuleRole = extensible === 'sourceModel' ? 'source' : 'sink';
    dataRaw.forEach((row, rowIndex) => {
      const locator = `extensions[${extensionIndex}].data[${rowIndex}]`;
      if (!Array.isArray(row)) {
        ledger.push({
          source: input.format,
          commit: input.commit,
          file: input.path,
          row_locator: locator,
          input_kind: extensible,
          status: 'malformed',
          reason_code: 'row_not_array',
        });
        return;
      }
      if (row.length !== 9) {
        ledger.push({
          source: input.format,
          commit: input.commit,
          file: input.path,
          row_locator: locator,
          input_kind: extensible,
          status: 'unsupported',
          reason_code: 'unsupported_schema',
          detail: `${row.length} columns`,
        });
        return;
      }
      const draft = draftForCodeqlRow(input, role, row, locator, (entry) => ledger.push(entry));
      if (draft !== undefined) {
        drafts.push(draft);
        ledger.push({
          source: input.format,
          commit: input.commit,
          file: input.path,
          row_locator: locator,
          input_kind: extensible,
          status: 'accepted_new',
          normalized_rule_id: draftId(draft),
          _key: semanticKeyOfDraft(draft),
        });
      }
    });
  });
  return { drafts, ledger, predicates };
}

// --- Tai-e ------------------------------------------------------------------------------------

interface TaieSignature {
  readonly fqcn: string;
  readonly method: string;
  readonly params: string[];
}

function parseTaieSignature(text: string): TaieSignature | undefined {
  const trimmed = text.trim();
  if (!trimmed.startsWith('<') || !trimmed.endsWith('>')) return undefined;
  const inner = trimmed.slice(1, -1);
  const colon = inner.indexOf(':');
  if (colon < 0) return undefined;
  const fqcn = inner.slice(0, colon).trim();
  if (fqcn.length === 0) return undefined;
  const rest = inner.slice(colon + 1).trim();
  const open = rest.indexOf('(');
  const close = rest.lastIndexOf(')');
  if (open < 0 || close < open) return undefined;
  const beforeParen = rest.slice(0, open).trim();
  const paramsStr = rest.slice(open + 1, close).trim();
  const space = beforeParen.lastIndexOf(' ');
  if (space < 0) return undefined;
  const method = beforeParen.slice(space + 1).trim();
  if (method.length === 0) return undefined;
  const params = paramsStr.length === 0 ? [] : paramsStr.split(',').map((p) => p.trim()).filter(Boolean);
  return { fqcn, method, params };
}

const TAIE_PLATFORM_TOKENS = new Set(['android', 'javax-swing', 'swing', 'awt']);

function pathTokens(path: string): string[] {
  return path
    .replace(/\.ya?ml$/i, '')
    .split(/[/-]/)
    .map((t) => t.trim().toLowerCase())
    .filter((t) => t.length > 0);
}

function classifyTaieSink(path: string): { entry?: KindEntry; ambiguous?: boolean } {
  const tokens = pathTokens(path);
  const matches: KindEntry[] = [];
  const categories = new Set<string>();
  for (const token of tokens) {
    const entry = lookupSinkKind('taie', token);
    if (entry !== undefined && !categories.has(entry.category)) {
      categories.add(entry.category);
      matches.push(entry);
    }
  }
  const first = matches[0];
  if (first === undefined) return {};
  if (matches.length > 1) return { ambiguous: true };
  return { entry: first };
}

function parseTaieIndex(value: unknown): { target: SensitiveTarget; index?: number } | undefined {
  if (typeof value === 'number' && Number.isInteger(value) && value >= 0) {
    return { target: 'argument', index: value };
  }
  if (typeof value === 'number') return undefined;
  if (typeof value !== 'string') return undefined;
  const trimmed = value.trim();
  if (trimmed === 'result') return { target: 'return' };
  if (trimmed === 'base') return { target: 'receiver' };
  if (/^\d+$/.test(trimmed)) return { target: 'argument', index: Number(trimmed) };
  return undefined;
}

export function parseTaiEModel(input: ImportInput): ParseOutcome {
  const drafts: DraftRule[] = [];
  const ledger: PendingLedgerRow[] = [];
  const predicates = emptyPredicates();
  let doc: unknown;
  try {
    doc = yaml.load(input.content);
  } catch (error) {
    ledger.push({
      source: input.format,
      commit: input.commit,
      file: input.path,
      row_locator: 'document',
      input_kind: 'taie-yaml',
      status: 'malformed',
      reason_code: 'yaml_parse_failed',
    });
    return { drafts, ledger, predicates };
  }
  const record = doc as { sources?: unknown; sinks?: unknown } | undefined;
  const arrays: { role: RuleRole; rows: unknown[] }[] = [];
  if (Array.isArray(record?.sources)) arrays.push({ role: 'source', rows: record.sources });
  if (Array.isArray(record?.sinks)) arrays.push({ role: 'sink', rows: record.sinks });
  if (arrays.length === 0) {
    ledger.push({
      source: input.format,
      commit: input.commit,
      file: input.path,
      row_locator: 'document',
      input_kind: 'taie-yaml',
      status: 'malformed',
      reason_code: 'no_sources_or_sinks',
    });
    return { drafts, ledger, predicates };
  }
  const tokens = pathTokens(input.path);
  for (const { role, rows } of arrays) {
    if (tokens.some((token) => TAIE_PLATFORM_TOKENS.has(token))) {
      rows.forEach((_row, index) => {
        ledger.push({
          source: input.format,
          commit: input.commit,
          file: input.path,
          row_locator: `${role === 'source' ? 'sources' : 'sinks'}[${index}]`,
          input_kind: `${role}s`,
          status: 'out_of_scope',
          reason_code: 'out_of_scope_platform',
        });
      });
      continue;
    }
    rows.forEach((row, rowIndex) => {
      const locator = `${role === 'source' ? 'sources' : 'sinks'}[${rowIndex}]`;
      const base = {
        source: input.format,
        commit: input.commit,
        file: input.path,
        row_locator: locator,
        input_kind: `${role}s`,
      } as const;
      if (typeof row !== 'object' || row === null) {
        ledger.push({ ...base, status: 'malformed', reason_code: 'row_not_mapping' });
        return;
      }
      const entry = row as Record<string, unknown>;
      if (role === 'source' && entry.kind !== undefined && entry.kind !== 'call') {
        ledger.push({ ...base, status: 'unsupported', reason_code: 'unsupported_source_kind' });
        return;
      }
      const methodRaw = entry.method;
      if (typeof methodRaw !== 'string') {
        ledger.push({ ...base, status: 'unsupported', reason_code: 'missing_method' });
        return;
      }
      const parsed = parseTaieSignature(methodRaw);
      if (parsed === undefined) {
        ledger.push({ ...base, status: 'unsupported', reason_code: 'unsupported_signature' });
        return;
      }
      const indexValue = role === 'source' ? (entry.index ?? 'result') : entry.index;
      if (entry.index === undefined && role === 'sink') {
        ledger.push({ ...base, status: 'unsupported', reason_code: 'missing_index' });
        return;
      }
      const index = parseTaieIndex(indexValue);
      if (index === undefined) {
        ledger.push({ ...base, status: 'unsupported', reason_code: 'missing_index' });
        return;
      }
      const { pkg, cls } = splitFqcn(parsed.fqcn);
      const isConstructor = parsed.method === '<init>';
      const arity = parsed.params.length;
      if (index.target === 'argument' && index.index !== undefined && index.index >= arity) {
        ledger.push({ ...base, status: 'unsupported', reason_code: 'argument_index_out_of_range' });
        return;
      }
      const access: AccessPath = { target: index.target, ...(index.index !== undefined && { indexes: [index.index] }) };
      const classification =
        role === 'source'
          ? lookupSourceKind('taie', 'injection') ?? { vulnerability_types: ['injection', 'xss', 'ssrf'], category: 'remote_input' }
          : classifyTaieSink(input.path).entry;
      if (classification === undefined) {
        const ambiguous = classifyTaieSink(input.path).ambiguous === true;
        ledger.push({
          ...base,
          status: 'unsupported',
          reason_code: ambiguous ? 'ambiguous_category' : 'unsupported_category',
        });
        return;
      }
      const signature = `(${parsed.params.join(',')})`;
      const fqcn = parsed.fqcn;
      const draft: DraftRule = {
        role,
        category: classification.category,
        vulnerabilityTypes: orderTypes(classification.vulnerability_types),
        kind: isConstructor ? 'constructor' : 'method_call',
        ...(pkg !== undefined && { package: pkg }),
        class: cls,
        ...(isConstructor ? {} : { method: parsed.method }),
        arity,
        signature,
        sensitiveTarget: access.target,
        ...(access.indexes !== undefined && { sensitiveIndexes: access.indexes }),
        constantFilter: importConstantFilter(role, classification.category, fqcn, isConstructor ? undefined : parsed.method, signature, access),
        reason: `Imported from ${input.repository} Tai-e ${role} (${classification.category})`,
        origin: {
          repository: input.repository,
          commit: input.commit,
          file: input.path,
          original_rule: JSON.stringify(row),
          license: input.license,
        },
      };
      drafts.push(draft);
      ledger.push({
        ...base,
        status: 'accepted_new',
        normalized_rule_id: draftId(draft),
        _key: semanticKeyOfDraft(draft),
      });
    });
  }
  return { drafts, ledger, predicates };
}

// --- Find Security Bugs -----------------------------------------------------------------------

export interface JvmParam {
  readonly descriptor: string;
  readonly start: number;
  readonly width: number;
}
export interface JvmLayout {
  readonly params: JvmParam[];
  readonly totalSlots: number;
  readonly returnDescriptor: string;
}

function jvmTypeWidth(desc: string, index: number): { width: number; next: number } | undefined {
  const char = desc[index];
  if (char === undefined) return undefined;
  if (char === '[') {
    let i = index;
    while (desc[i] === '[') i += 1;
    const element = desc[i];
    if (element === 'L') {
      const semi = desc.indexOf(';', i);
      if (semi < 0) return undefined;
      return { width: 1, next: semi + 1 };
    }
    if (element !== undefined && 'BCDFIJSZ'.includes(element)) {
      return { width: 1, next: i + 1 };
    }
    return undefined;
  }
  if (char === 'L') {
    const semi = desc.indexOf(';', index);
    if (semi < 0) return undefined;
    return { width: 1, next: semi + 1 };
  }
  if (char === 'J' || char === 'D') return { width: 2, next: index + 1 };
  if ('BCFISZ'.includes(char)) return { width: 1, next: index + 1 };
  return undefined;
}

/** Parse a JVM method descriptor (`(params)return`) into a slot layout. */
export function parseJvmDescriptor(descriptor: string): JvmLayout | undefined {
  const trimmed = descriptor.trim();
  if (!trimmed.startsWith('(')) return undefined;
  const close = trimmed.indexOf(')');
  if (close < 0) return undefined;
  const paramsStr = trimmed.slice(1, close);
  const returnDescriptor = trimmed.slice(close + 1);
  const params: JvmParam[] = [];
  let slot = 0;
  let i = 0;
  while (i < paramsStr.length) {
    const width = jvmTypeWidth(paramsStr, i);
    if (width === undefined) return undefined;
    params.push({ descriptor: paramsStr.slice(i, width.next), start: slot, width: width.width });
    slot += width.width;
    i = width.next;
  }
  return { params, totalSlots: slot, returnDescriptor };
}

/**
 * Map Find Security Bugs reverse JVM stack slots onto 0-based source argument indexes.
 *
 * FSB counts local-variable slots from the *end*; long/double occupy two slots. Slot 0 is the last
 * parameter's final slot. Returns `undefined` when a slot cannot be proven to belong to a valid
 * parameter (never silently defaults to argument 0).
 */
export function fsbReverseSlotsToIndexes(layout: JvmLayout, slots: readonly number[]): number[] | undefined {
  if (slots.length === 0) return undefined;
  const result = new Set<number>();
  for (const slotIndex of slots) {
    if (!Number.isInteger(slotIndex) || slotIndex < 0 || slotIndex >= layout.totalSlots) return undefined;
    const forward = layout.totalSlots - 1 - slotIndex;
    const paramIndex = layout.params.findIndex(
      (param) => forward >= param.start && forward < param.start + param.width,
    );
    if (paramIndex < 0) return undefined;
    result.add(paramIndex);
  }
  return [...result].sort((a, b) => a - b);
}

interface FsbLine {
  readonly internalClass: string;
  readonly method: string;
  readonly layout: JvmLayout;
  readonly slots: number[];
}

function parseFsbLine(line: string): FsbLine | undefined {
  const match = /^([\w$/]+)\.([\w$<>]+)\(([^)]*)\)([^:]*):(.*)$/.exec(line);
  if (!match) return undefined;
  const internalClass = match[1] ?? '';
  const method = match[2] ?? '';
  const paramsDesc = match[3] ?? '';
  const retDesc = match[4] ?? '';
  const slotsStr = (match[5] ?? '').trim();
  const layout = parseJvmDescriptor(`(${paramsDesc})${retDesc}`);
  if (layout === undefined) return undefined;
  if (slotsStr.length === 0) return { internalClass, method, layout, slots: [] };
  const slots: number[] = [];
  for (const token of slotsStr.split(',')) {
    const value = token.trim();
    if (!/^\d+$/.test(value)) return undefined;
    slots.push(Number(value));
  }
  return { internalClass, method, layout, slots };
}

export function parseFsbSinkList(input: ImportInput): ParseOutcome {
  const drafts: DraftRule[] = [];
  const ledger: PendingLedgerRow[] = [];
  const predicates = emptyPredicates();
  const bugPattern = input.bugPattern;
  const classification = bugPattern === undefined ? undefined : lookupSinkKind('fsb', bugPattern);
  const lines = input.content.split(/\r?\n/);
  lines.forEach((rawLine, lineIndex) => {
    const line = rawLine.trim();
    if (line.length === 0 || line.startsWith('#') || line.startsWith('-')) return;
    const locator = `line:${lineIndex + 1}`;
    const base = {
      source: input.format,
      commit: input.commit,
      file: input.path,
      row_locator: locator,
      input_kind: 'fsb-sink',
    } as const;
    if (bugPattern === undefined) {
      ledger.push({ ...base, status: 'unsupported', reason_code: 'unknown_detector_mapping' });
      return;
    }
    if (classification === undefined) {
      ledger.push({ ...base, status: 'out_of_scope', reason_code: 'out_of_scope_bug_pattern' });
      return;
    }
    const parsed = parseFsbLine(line);
    if (parsed === undefined) {
      ledger.push({ ...base, status: 'unsupported', reason_code: 'invalid_descriptor' });
      return;
    }
    const indexes = fsbReverseSlotsToIndexes(parsed.layout, parsed.slots);
    if (indexes === undefined) {
      ledger.push({ ...base, status: 'unsupported', reason_code: 'invalid_slot' });
      return;
    }
    const className = parsed.internalClass.split('/').join('.');
    const { pkg, cls } = splitFqcn(className);
    const isConstructor = parsed.method === '<init>';
    drafts.push({
      role: 'sink',
      category: classification.category,
      vulnerabilityTypes: orderTypes(classification.vulnerability_types),
      kind: isConstructor ? 'constructor' : 'method_call',
      ...(pkg !== undefined && { package: pkg }),
      class: cls,
      ...(isConstructor ? {} : { method: parsed.method }),
      arity: parsed.layout.params.length,
      sensitiveTarget: 'argument',
      sensitiveIndexes: indexes,
      constantFilter: 'never',
      reason: `Imported from ${input.repository} FSB sink (${classification.category})`,
      origin: {
        repository: input.repository,
        commit: input.commit,
        file: input.path,
        original_rule: line,
        license: input.license,
      },
    });
    const draft = drafts[drafts.length - 1];
    if (draft !== undefined) {
      ledger.push({
        ...base,
        status: 'accepted_new',
        normalized_rule_id: draftId(draft),
        _key: semanticKeyOfDraft(draft),
      });
    }
  });
  return { drafts, ledger, predicates };
}

// --- Normalization, semantic key, merge ------------------------------------------------------

type RuleBody = Omit<NormalizedRule, 'id'>;

function draftToBody(draft: DraftRule): RuleBody {
  return {
    language: 'java',
    role: draft.role,
    vulnerability_types: draft.vulnerabilityTypes,
    category: draft.category,
    match: {
      kind: draft.kind,
      ...(draft.package !== undefined && { package: draft.package }),
      ...(draft.class !== undefined && { class: draft.class }),
      ...(draft.method !== undefined && { method: draft.method }),
      ...(draft.annotationName !== undefined && { annotation_name: draft.annotationName }),
      ...(draft.arity !== undefined && { arity: draft.arity }),
      ...(draft.signature !== undefined && { signature: draft.signature }),
      ...(draft.matchSubtypes !== undefined && { match_subtypes: draft.matchSubtypes }),
    },
    sensitive: {
      target: draft.sensitiveTarget,
      ...(draft.sensitiveIndexes !== undefined && { indexes: draft.sensitiveIndexes }),
    },
    constant_filter: draft.constantFilter,
    reason: draft.reason,
    origin: [draft.origin],
  };
}

function draftToRule(draft: DraftRule): NormalizedRule {
  return { id: draftId(draft), ...draftToBody(draft) };
}

/** Canonical semantic key. Missing and empty are distinct; arity 0 differs from absent. */
export function semanticKeyParts(rule: NormalizedRule | RuleBody): string {
  const m = rule.match;
  return JSON.stringify({
    language: rule.language,
    role: rule.role,
    category: rule.category,
    kind: m.kind,
    package: m.package ?? null,
    class: m.class ?? null,
    method: m.method ?? null,
    annotation_name: m.annotation_name ?? null,
    arity: m.arity ?? null,
    signature: m.signature ?? null,
    match_subtypes: m.match_subtypes ?? null,
    sensitive_target: rule.sensitive.target,
    indexes: rule.sensitive.indexes === undefined ? null : [...rule.sensitive.indexes].sort((a, b) => a - b),
  });
}

export function semanticKey(rule: NormalizedRule | RuleBody): string {
  return semanticKeyParts(rule);
}

function semanticKeyOfDraft(draft: DraftRule): string {
  return semanticKeyParts(draftToBody(draft));
}

export function upstreamRuleId(rule: NormalizedRule | RuleBody): string {
  return `upstream:${createHash('sha256').update(semanticKeyParts(rule)).digest('hex').slice(0, 24)}`;
}

function draftId(draft: DraftRule): string {
  return upstreamRuleId(draftToBody(draft));
}

const FILTER_RANK: Readonly<Record<ConstantFilter, number>> = { never: 0, proven_constant_only: 1, format_aware: 2 };

function mostConservative(filters: readonly ConstantFilter[]): ConstantFilter {
  return filters.reduce(
    (acc, filter) => (FILTER_RANK[filter] < FILTER_RANK[acc] ? filter : acc),
    'format_aware' as ConstantFilter,
  );
}

function mergeInto(existing: NormalizedRule, incoming: NormalizedRule): NormalizedRule {
  const origins = [...existing.origin];
  for (const origin of incoming.origin) {
    if (!origins.some((o) => sameOrigin(o, origin))) origins.push(origin);
  }
  origins.sort((a, b) =>
    `${a.repository}|${a.commit}|${a.file}|${a.original_rule}|${a.license}` <
    `${b.repository}|${b.commit}|${b.file}|${b.original_rule}|${b.license}`
      ? -1
      : 1,
  );
  return {
    ...existing,
    vulnerability_types: orderTypes([...existing.vulnerability_types, ...incoming.vulnerability_types]),
    constant_filter: mostConservative([existing.constant_filter, incoming.constant_filter]),
    origin: origins,
  };
}

function sameOrigin(a: RuleOrigin, b: RuleOrigin): boolean {
  return (
    a.repository === b.repository &&
    a.commit === b.commit &&
    a.file === b.file &&
    a.original_rule === b.original_rule &&
    a.license === b.license
  );
}

function statusKey(status: LedgerStatus): string {
  return status;
}

function emptySourceStats(): SourceStats {
  return { files: 0, rawRows: 0, statuses: {}, importedRules: 0, apiCount: 0 };
}

function apiName(rule: NormalizedRule): string {
  const { package: pkg, class: cls, method } = rule.match;
  if (cls === undefined) return rule.match.kind;
  const fqcn = pkg !== undefined && pkg.length > 0 ? `${pkg}.${cls}` : cls;
  return method !== undefined ? `${fqcn}.${method}` : fqcn;
}

function originFormat(repository: string): ImportFormat | undefined {
  if (repository.includes('codeql')) return 'codeql';
  if (repository.includes('Tai-e')) return 'taie';
  if (repository.includes('find-sec-bugs')) return 'fsb';
  return undefined;
}

/** Import every input, merge same-semantic-key duplicates conservatively, and produce a report. */
export function importRules(inputs: readonly ImportInput[]): ImportResult {
  const byKey = new Map<string, NormalizedRule>();
  const idByKey = new Map<string, string>();
  const reportedKeys = new Set<string>();
  const ledger: LedgerRow[] = [];
  const unsupportedExamples: string[] = [];
  const bySource: Record<string, SourceStats> = {};
  const predicates: Record<string, Record<string, number>> = {};
  const totalsStatuses: Record<string, number> = {};
  let unsupported = 0;
  let duplicates = 0;
  let conflicts = 0;

  for (const input of inputs) {
    const stats = (bySource[input.format] ??= emptySourceStats());
    stats.files += 1;
    const parsed =
      input.format === 'codeql'
        ? parseCodeqlModel(input)
        : input.format === 'taie'
          ? parseTaiEModel(input)
          : parseFsbSinkList(input);

    const predicateTable = (predicates[input.format] ??= {});
    for (const [predicate, count] of Object.entries(parsed.predicates)) {
      predicateTable[predicate] = (predicateTable[predicate] ?? 0) + count;
    }

    const licenseUnverified = input.license.length === 0 || input.license === 'UNVERIFIED';
    for (const draft of parsed.drafts) {
      const rule = draftToRule(draft);
      const key = semanticKey(rule);
      const existing = byKey.get(key);
      if (existing === undefined) {
        byKey.set(key, rule);
        idByKey.set(key, rule.id);
      } else {
        duplicates += 1;
        if (existing.constant_filter !== rule.constant_filter) conflicts += 1;
        byKey.set(key, mergeInto(existing, rule));
        idByKey.set(key, existing.id);
      }
    }

    for (const pending of parsed.ledger) {
      stats.rawRows += 1;
      let row: LedgerRow = {
        source: pending.source,
        commit: pending.commit,
        file: pending.file,
        row_locator: pending.row_locator,
        input_kind: pending.input_kind,
        status: pending.status,
        ...(pending.reason_code !== undefined && { reason_code: pending.reason_code }),
        ...(pending.detail !== undefined && { detail: pending.detail }),
        ...(pending.normalized_rule_id !== undefined && { normalized_rule_id: pending.normalized_rule_id }),
        ...(pending.duplicate_of !== undefined && { duplicate_of: pending.duplicate_of }),
      };
      if (pending.status === 'accepted_new' && pending._key !== undefined) {
        if (licenseUnverified) {
          row = { ...row, status: 'license_unverified', reason_code: 'license_unverified' };
        } else if (reportedKeys.has(pending._key)) {
          const duplicateOf = idByKey.get(pending._key) ?? pending.normalized_rule_id ?? '';
          row = {
            ...row,
            status: 'accepted_merged',
            duplicate_of: duplicateOf,
          };
        } else {
          reportedKeys.add(pending._key);
        }
      }
      if (row.status === 'unsupported') {
        unsupported += 1;
        if (unsupportedExamples.length < 25) {
          const suffix = row.detail !== undefined ? ` (${row.detail})` : '';
          unsupportedExamples.push(
            `${row.file}:${row.row_locator} ${row.reason_code ?? ''}${suffix}`.trim(),
          );
        }
      }
      stats.statuses[statusKey(row.status)] = (stats.statuses[statusKey(row.status)] ?? 0) + 1;
      totalsStatuses[statusKey(row.status)] = (totalsStatuses[statusKey(row.status)] ?? 0) + 1;
      ledger.push(row);
    }
  }

  const rules = [...byKey.values()].sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  const byVulnerabilityType: Record<string, number> = {};
  const byRole: Record<string, number> = {};
  const apiSets: Record<string, Set<string>> = {};
  for (const rule of rules) {
    for (const type of rule.vulnerability_types) byVulnerabilityType[type] = (byVulnerabilityType[type] ?? 0) + 1;
    byRole[rule.role] = (byRole[rule.role] ?? 0) + 1;
    const origin = rule.origin[0];
    if (origin === undefined) continue;
    const format = originFormat(origin.repository);
    if (format === undefined) continue;
    const stats = (bySource[format] ??= emptySourceStats());
    stats.importedRules += 1;
    const set = apiSets[format] ?? (apiSets[format] = new Set());
    set.add(apiName(rule));
  }
  for (const [format, set] of Object.entries(apiSets)) {
    const stats = bySource[format];
    if (stats !== undefined) stats.apiCount = set.size;
  }

  return {
    rules,
    ledger,
    report: {
      sourceFiles: inputs.length,
      parsedRules: rules.length,
      unsupported,
      duplicates,
      conflicts,
      byVulnerabilityType,
      byRole,
      unsupportedExamples,
      bySource,
      totals: { rawInputs: Object.values(totalsStatuses).reduce((sum, n) => sum + n, 0), statuses: totalsStatuses },
      predicates,
    },
  };
}

/** Merge imported rules into an existing (curated) rule set, preserving the existing rule's id. */
export function mergeRuleSets(
  existing: readonly NormalizedRule[],
  imported: readonly NormalizedRule[],
): NormalizedRule[] {
  const byKey = new Map<string, NormalizedRule>();
  const order: string[] = [];
  for (const rule of existing) {
    const key = semanticKey(rule);
    if (!byKey.has(key)) order.push(key);
    byKey.set(key, rule);
  }
  const appended: NormalizedRule[] = [];
  for (const rule of imported) {
    const key = semanticKey(rule);
    const current = byKey.get(key);
    if (current === undefined) {
      byKey.set(key, rule);
      appended.push(rule);
      continue;
    }
    byKey.set(key, mergeInto(current, rule));
  }
  const baseRules = order.map((key) => byKey.get(key)).filter((r): r is NormalizedRule => r !== undefined);
  appended.sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  return [...baseRules, ...appended];
}

export interface RuleSetArtifact {
  readonly schemaVersion: number;
  readonly ruleVersion: string;
  readonly generatedAt: string;
  readonly rules: NormalizedRule[];
}

export function buildRuleSetArtifact(
  rules: NormalizedRule[],
  ruleVersion: string,
  generatedAt: string,
): RuleSetArtifact {
  return { schemaVersion: RULE_SCHEMA_VERSION, ruleVersion, generatedAt, rules };
}
