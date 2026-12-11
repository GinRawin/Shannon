// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * MyBatis Mapper XML scanner — a small, self-contained source/sink locator for `${...}` SQL
 * substitution sinks.
 *
 * The scanner is deterministic and side-effect free: it reads one XML string, decides whether it is a
 * MyBatis `<mapper>`, walks only the *statement/fragment* subtrees, and reports every `${...}`
 * placeholder as a potential Injection sink. It never expands `<include>`, never follows a DTD, never
 * touches the network, never executes target code, and never claims a vulnerability. `#{...}`
 * (PreparedStatement binding) is deliberately not a sink. The DOM parser is `@xmldom/xmldom@0.9.12`
 * with the node `locator` enabled so `${` positions are exact.
 */

import { DOMParser, type Document, type DocumentType, type Element, type Node } from '@xmldom/xmldom';
import {
  MAX_CANDIDATE_CODE_LENGTH,
  type MyBatisStatementType,
  type MyBatisXmlScanStats,
  type SecurityCandidate,
} from './types.js';

/** Scanner implementation identity; bump to invalidate cached XML candidates. */
export const MYBATIS_XML_SCANNER_VERSION = 1;
/** Pinned parser identity; bump (or change the dependency) to invalidate cached XML candidates. */
export const MYBATIS_XML_PARSER_VERSION = '0.9.12';

const NODE_ELEMENT = 1;
const NODE_TEXT = 3;
const NODE_CDATA = 4;

/** Statement/fragment element local names that own scannable SQL text. */
const STATEMENT_TAGS: ReadonlySet<string> = new Set(['select', 'insert', 'update', 'delete', 'sql']);

/** Cheap pre-screen: only DOM-parse a file that could be a MyBatis mapper. */
function looksLikeMapper(content: string): boolean {
  return /<(?:[A-Za-z_][\w.-]*:)?mapper\b/u.test(content) || /mybatis-3-mapper/iu.test(content);
}

/** Whether a DOCTYPE points at the MyBatis mapper DTD. */
function dtdSignalsMyBatis(doctype: DocumentType | null): boolean {
  if (doctype === null) return false;
  const pub = doctype.publicId ?? '';
  const sys = doctype.systemId ?? '';
  return sys.includes('mybatis-3-mapper.dtd') || pub.includes('mybatis.org/DTD Mapper') || sys.includes('mybatis');
}

interface StatementContext {
  readonly namespace: string | undefined;
  readonly statementId: string | undefined;
  readonly statementType: MyBatisStatementType;
}

interface ScanState {
  readonly relativePath: string;
  readonly candidates: SecurityCandidate[];
  readonly warnings: string[];
  malformed: number;
  positionErrors: number;
}

export interface MyBatisXmlScanResult {
  readonly candidates: readonly SecurityCandidate[];
  readonly stats: MyBatisXmlScanStats;
  readonly warnings: readonly string[];
}

function collapse(text: string, max: number): string {
  const oneLine = text.replace(/\s+/gu, ' ').trim();
  return oneLine.length > max ? `${oneLine.slice(0, max - 1)}…` : oneLine;
}

function countNewlines(text: string): number {
  let count = 0;
  for (let i = 0; i < text.length; i += 1) if (text.charCodeAt(i) === 10) count += 1;
  return count;
}

/**
 * Position of a character offset inside one text/CDATA node.
 *
 * `node.lineNumber` is the 1-based line of the node's own start and `node.columnNumber` its 1-based
 * column; both are set by `@xmldom/xmldom`'s locator against the line-ending-normalized source. The
 * offset is the 0-based character index of `${` inside the node's decoded `nodeValue`, so a plain
 * `\n` scan yields exact line/column deltas (verified against LF, CRLF, CDATA and multi-byte fixtures).
 */
function positionOf(node: Node, offset: number, before: string): { line: number; column: number } | undefined {
  const baseLine = node.lineNumber;
  const baseColumn = node.columnNumber;
  if (baseLine === undefined || baseColumn === undefined) return undefined;
  const newlines = countNewlines(before);
  if (newlines === 0) return { line: baseLine, column: baseColumn + offset };
  const lastNewline = before.lastIndexOf('\n');
  return { line: baseLine + newlines, column: before.length - lastNewline };
}

/** The raw SQL line that holds `${`, for a compact `code` preview. */
function codeFor(text: string, offset: number): string {
  const lineStart = text.lastIndexOf('\n', offset) + 1;
  const nextNewline = text.indexOf('\n', offset);
  const lineEnd = nextNewline === -1 ? text.length : nextNewline;
  const line = text.slice(lineStart, lineEnd);
  return collapse(line.trim().length > 0 ? line : text, MAX_CANDIDATE_CODE_LENGTH);
}

function buildReason(expression: string): string {
  return (
    `MyBatis Mapper SQL contains ${expression} string substitution; ` +
    'the value is inserted into SQL text rather than bound as a PreparedStatement parameter; ' +
    'runtime controllability and whitelist validation have not been analyzed.'
  );
}

function candidateId(file: string, line: number, column: number, fn: string): string {
  return `sink:${file}:${line}:${column}:${fn}`;
}

function fqnFor(namespace: string | undefined, statementId: string | undefined): string {
  if (namespace !== undefined && namespace.length > 0 && statementId !== undefined && statementId.length > 0) {
    return `${namespace}.${statementId}`;
  }
  return statementId ?? namespace ?? '';
}

/** Extract every `${...}` in one text/CDATA node using only its decoded content offsets. */
function extractPlaceholders(node: Node, ctx: StatementContext, state: ScanState): void {
  const text = node.nodeValue ?? '';
  if (text.indexOf('$') === -1) return;
  let cursor = 0;
  while (cursor < text.length) {
    const dollar = text.indexOf('$', cursor);
    if (dollar === -1) break;
    if (text.charCodeAt(dollar + 1) !== 0x7b /* '{' */) {
      cursor = dollar + 1;
      continue;
    }
    const close = text.indexOf('}', dollar + 2);
    if (close === -1) {
      state.malformed += 1;
      const before = text.slice(0, dollar);
      const pos = positionOf(node, dollar, before);
      const where = pos !== undefined ? `${state.relativePath}:${pos.line}:${pos.column}` : state.relativePath;
      state.warnings.push(`incomplete MyBatis placeholder at ${where} (no closing '}')`);
      break;
    }
    const expression = text.slice(dollar, close + 1);
    const before = text.slice(0, dollar);
    const pos = positionOf(node, dollar, before);
    if (pos === undefined) {
      // The locator is always enabled; this only fires if a future parser stops emitting positions.
      state.positionErrors += 1;
      state.warnings.push(
        `cannot position MyBatis placeholder ${expression} in ${state.relativePath} (node locator unavailable)`,
      );
      cursor = close + 1;
      continue;
    }
    const namespace = ctx.namespace;
    const fqn = fqnFor(namespace, ctx.statementId);
    state.candidates.push({
      id: candidateId(state.relativePath, pos.line, pos.column, fqn),
      role: 'sink',
      vulnerability_types: ['injection'],
      category: 'sql',
      candidate_source: 'mybatis_xml',
      file: state.relativePath,
      line: pos.line,
      column: pos.column,
      ...(fqn.length > 0 && { containing_symbol: fqn }),
      function: fqn,
      confidence: 'structural',
      code: codeFor(text, dollar),
      constant_state: 'unknown',
      reason: buildReason(expression),
      rule_ids: [],
      ...(namespace !== undefined && { mapper_namespace: namespace }),
      ...(ctx.statementId !== undefined && { statement_id: ctx.statementId }),
      statement_type: ctx.statementType,
      placeholder_expression: expression,
    });
    cursor = close + 1;
  }
}

/** Recurse over the descendants of a statement/fragment element, carrying the statement context. */
function walk(node: Node, ctx: StatementContext, state: ScanState): void {
  for (const child of node.childNodes) {
    if (child.nodeType === NODE_ELEMENT) {
      const childCtx: StatementContext = child.localName === 'selectKey' ? { ...ctx, statementType: 'selectKey' } : ctx;
      walk(child, childCtx, state);
    } else if (child.nodeType === NODE_TEXT || child.nodeType === NODE_CDATA) {
      extractPlaceholders(child, ctx, state);
    }
    // Comments, processing instructions and doctype nodes are intentionally skipped.
  }
}

/**
 * Scan one XML file's content for MyBatis Mapper `${...}` sinks.
 *
 * The function never throws: a parse failure is reported in `stats.xml_parse_errors` with a warning
 * and an empty candidate list, so a single bad file can never break the surrounding workflow.
 */
export function scanMyBatisMapperXml(relativePath: string, content: string): MyBatisXmlScanResult {
  const emptyStats: MyBatisXmlScanStats = {
    xml_files_scanned: 1,
    mapper_files_detected: 0,
    xml_parse_errors: 0,
    xml_candidates: 0,
    malformed_placeholders: 0,
  };

  if (!looksLikeMapper(content)) {
    return { candidates: [], stats: emptyStats, warnings: [] };
  }

  let doc: Document;
  try {
    const parser = new DOMParser({ locator: true, onError: () => undefined });
    doc = parser.parseFromString(content, 'text/xml');
  } catch (error) {
    return {
      candidates: [],
      stats: { ...emptyStats, xml_parse_errors: 1 },
      warnings: [`failed to parse XML ${relativePath}: ${error instanceof Error ? error.message : String(error)}`],
    };
  }

  const root = doc.documentElement;
  if (root === null || root === undefined || root.localName !== 'mapper') {
    const noRoot = root === null || root === undefined;
    return {
      candidates: [],
      stats: { ...emptyStats, xml_parse_errors: noRoot ? 1 : 0 },
      warnings: noRoot ? [`failed to parse XML ${relativePath} (no root element)`] : [],
    };
  }

  const namespaceAttr = root.getAttribute('namespace');
  const namespace = namespaceAttr === null ? undefined : namespaceAttr;
  const namespaceNonEmpty = namespaceAttr !== null && namespaceAttr.trim().length > 0;
  const isMapper = namespaceNonEmpty || dtdSignalsMyBatis(doc.doctype ?? null);

  if (!isMapper) {
    return { candidates: [], stats: emptyStats, warnings: [] };
  }

  const state: ScanState = { relativePath, candidates: [], warnings: [], malformed: 0, positionErrors: 0 };

  for (const child of root.childNodes) {
    if (child.nodeType !== NODE_ELEMENT) continue;
    const element = child as Element;
    const localName = element.localName;
    if (localName === null || !STATEMENT_TAGS.has(localName)) continue;
    const statementId = element.getAttribute('id') ?? undefined;
    const statementType: MyBatisStatementType =
      localName === 'sql' ? 'sql_fragment' : (localName as MyBatisStatementType);
    const ctx: StatementContext = { namespace, statementId, statementType };
    walk(child, ctx, state);
  }

  const stats: MyBatisXmlScanStats = {
    xml_files_scanned: 1,
    mapper_files_detected: 1,
    xml_parse_errors: 0,
    xml_candidates: state.candidates.length,
    malformed_placeholders: state.malformed,
  };
  return { candidates: state.candidates, stats, warnings: state.warnings };
}
