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
 * (PreparedStatement binding) is deliberately not a sink.
 *
 * Reliability contracts:
 *  - The DOM parser reports `warning`, `error` and `fatalError`. Any recoverable `error`/`fatalError`
 *    means the file is *not* well-formed and its recovered DOM is never scanned: no candidate is
 *    emitted and the file is counted as a parse error, so partial coverage is never reported as
 *    complete. A parser `warning` (the parser recovered a DOM it is not sure about) is treated the
 *    same way unless it is on the explicit benign allowlist: the file is rejected, counted in
 *    `stats.xml_parse_warnings`, and its raw diagnostic is retained, never silently dropped.
 *  - `${` positions are mapped from the DOM's decoded text back to the *raw* XML source, so XML
 *    entities (`&lt;`, `&amp;`, `&#60;`, `&#x3C;`, …) before the placeholder do not shift the column.
 *    When a node cannot be mapped back exactly, the whole file is reported incomplete rather than
 *    positioned incorrectly.
 *  - The parser normalizes line endings exactly like `@xmldom/xmldom` does, so LF and CRLF positions
 *    keep matching the raw file.
 */

import {
  DOMParser,
  type Document,
  type DocumentType,
  type Element,
  type Node,
  normalizeLineEndings,
} from '@xmldom/xmldom';
import {
  MAX_CANDIDATE_CODE_LENGTH,
  type MyBatisStatementType,
  type MyBatisXmlScanStats,
  type SecurityCandidate,
} from './types.js';

/** Scanner implementation identity; bump to invalidate cached XML candidates. */
export const MYBATIS_XML_SCANNER_VERSION = 3;
/** Pinned parser identity; bump (or change the dependency) to invalidate cached XML candidates. */
export const MYBATIS_XML_PARSER_VERSION = '0.9.12';

/**
 * Explicit allowlist of parser `warning` messages that are confirmed not to affect the mapper's
 * structure, attributes, text content or source positions. It is intentionally **empty**: the
 * conservative default is that every parser warning means the recovered DOM cannot be trusted, so
 * the file contributes no candidates and is reported incomplete. Add a pattern only after its
 * benign effect on MyBatis candidate extraction has been verified.
 */
const BENIGN_XML_PARSER_WARNING_PATTERNS: readonly RegExp[] = [];

function isBenignParserWarning(message: string): boolean {
  return BENIGN_XML_PARSER_WARNING_PATTERNS.some((pattern) => pattern.test(message));
}

const NODE_ELEMENT = 1;
const NODE_TEXT = 3;
const NODE_CDATA = 4;

const CDATA_OPEN = '<![CDATA[';
const CDATA_CLOSE = ']]>';

/** The XML predefined entities; matches `@xmldom/xmldom`'s XML entity map for `text/xml`. */
const XML_ENTITIES: Readonly<Record<string, string>> = {
  amp: '&',
  apos: "'",
  gt: '>',
  lt: '<',
  quot: '"',
};

/** Statement/fragment element local names that own scannable SQL text. */
const STATEMENT_TAGS: ReadonlySet<string> = new Set(['select', 'insert', 'update', 'delete', 'sql']);

type XmlIssueLevel = 'warning' | 'error' | 'fatalError';

interface XmlIssue {
  readonly level: XmlIssueLevel;
  readonly message: string;
}

/** Cheap pre-screen: only DOM-parse a file that could be a MyBatis mapper. */
function looksLikeMapper(content: string): boolean {
  return /<(?:[A-Za-z_][\w.-]*:)?mapper\b/u.test(content) || /mybatis-3-mapper/iu.test(content);
}

/**
 * Whether a DOCTYPE points at the MyBatis mapper DTD.
 *
 * The canonical Public ID is `-//mybatis.org//DTD Mapper 3.0//EN` (note the `//`), so a naive
 * `mybatis.org/DTD Mapper` substring never matches it; the System ID may be a local mirror.
 */
function dtdSignalsMyBatis(doctype: DocumentType | null): boolean {
  if (doctype === null) return false;
  const pub = doctype.publicId ?? '';
  const sys = doctype.systemId ?? '';
  const publicSignalsMapper = pub.includes('mybatis.org') && /DTD\s+Mapper/iu.test(pub);
  const systemSignalsMapper = sys.includes('mybatis-3-mapper.dtd') || /mybatis/iu.test(sys);
  return publicSignalsMapper || systemSignalsMapper;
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
  positionFailures: number;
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

function summarize(messages: readonly string[]): string {
  const head = messages.slice(0, 3).join('; ');
  return messages.length > 3 ? `${head}; …(+${messages.length - 3} more)` : head;
}

// --- Raw source position mapping -----------------------------------------------------------

/**
 * A line-ending-normalized copy of the file plus the offset of every line start. `@xmldom/xmldom`
 * normalizes the source before parsing and reports node positions against that normalized string, so
 * all offsets here live in the same coordinate space (identical to the raw file for LF/CRLF).
 */
interface SourceMap {
  readonly text: string;
  readonly lineStarts: readonly number[];
}

function buildSourceMap(content: string): SourceMap {
  const text = normalizeLineEndings(content);
  const lineStarts: number[] = [0];
  for (let i = 0; i < text.length; i += 1) {
    if (text.charCodeAt(i) === 10) lineStarts.push(i + 1);
  }
  return { text, lineStarts };
}

/** Raw offset (in the normalized source) of a node's own start, from the parser's locator. */
function rawOffsetOfNode(source: SourceMap, node: Node): number | undefined {
  const line = node.lineNumber;
  const column = node.columnNumber;
  if (line === undefined || column === undefined) return undefined;
  const lineStart = source.lineStarts[line - 1];
  if (lineStart === undefined) return undefined;
  return lineStart + column - 1;
}

/** 1-based line/column for a raw offset, against the normalized source. */
function lineColumnAt(source: SourceMap, offset: number): { line: number; column: number } {
  let low = 0;
  let high = source.lineStarts.length - 1;
  while (low < high) {
    const mid = (low + high + 1) >> 1;
    const start = source.lineStarts[mid];
    if (start !== undefined && start <= offset) low = mid;
    else high = mid - 1;
  }
  const lineStart = source.lineStarts[low] ?? 0;
  return { line: low + 1, column: offset - lineStart + 1 };
}

/** Decode one XML reference such as `&lt;`, `&#60;` or `&#x1F600;`; `undefined` when invalid. */
function decodeEntityRef(ref: string): string | undefined {
  const body = ref.slice(1, -1);
  const named = XML_ENTITIES[body];
  if (named !== undefined) return named;
  if (body.charCodeAt(0) !== 0x23 /* '#' */) return undefined;
  const digits = body.slice(1);
  if (digits.length === 0) return undefined;
  const first = digits.charCodeAt(0);
  const code = first === 0x78 || first === 0x58 ? Number.parseInt(digits.slice(1), 16) : Number.parseInt(digits, 10);
  if (!Number.isInteger(code) || code < 0 || code > 0x10ffff) return undefined;
  if (code > 0xffff) {
    const shifted = code - 0x10000;
    return String.fromCharCode(0xd800 + (shifted >> 10), 0xdc00 + (shifted & 0x3ff));
  }
  return String.fromCharCode(code);
}

/**
 * Map a decoded text node back to raw offsets: for every decoded UTF-16 index it returns the raw
 * source offset that produced it, expanding named and numeric character references. Returns
 * `undefined` when the raw bytes under the node's anchor do not decode exactly to `value`, so a
 * caller can never position a candidate on a mismatched mapping.
 */
function mapTextNode(source: SourceMap, start: number, value: string): readonly number[] | undefined {
  const src = source.text;
  const offsets: number[] = [];
  let raw = start;
  let decoded = 0;
  let out = '';
  while (decoded < value.length) {
    if (raw >= src.length) return undefined;
    const code = src.charCodeAt(raw);
    if (code === 0x3c /* '<' */) return undefined; // raw markup ends the text run
    if (code === 0x26 /* '&' */) {
      const semi = src.indexOf(';', raw + 1);
      if (semi === -1) return undefined;
      const piece = decodeEntityRef(src.slice(raw, semi + 1));
      if (piece === undefined || decoded + piece.length > value.length) return undefined;
      for (let k = 0; k < piece.length; k += 1) offsets.push(raw);
      out += piece;
      decoded += piece.length;
      raw = semi + 1;
      continue;
    }
    offsets.push(raw);
    out += src.charAt(raw);
    decoded += 1;
    raw += 1;
  }
  if (out !== value) return undefined;
  if (raw < src.length && src.charCodeAt(raw) !== 0x3c) return undefined;
  return offsets;
}

/** Map a CDATA node's decoded value (identity, no entity decoding) back to raw offsets. */
function mapCdataNode(source: SourceMap, start: number, value: string): readonly number[] | undefined {
  const src = source.text;
  if (!src.startsWith(CDATA_OPEN, start)) return undefined;
  const contentStart = start + CDATA_OPEN.length;
  const contentEnd = contentStart + value.length;
  if (src.slice(contentStart, contentEnd) !== value) return undefined;
  if (!src.startsWith(CDATA_CLOSE, contentEnd)) return undefined;
  const offsets: number[] = [];
  for (let k = 0; k < value.length; k += 1) offsets.push(contentStart + k);
  return offsets;
}

/** The raw SQL line that holds `${`, for a compact `code` preview (entities kept verbatim). */
function rawLineAt(source: SourceMap, offset: number): string {
  const text = source.text;
  const lineStart = text.lastIndexOf('\n', offset) + 1;
  const nextNewline = text.indexOf('\n', offset);
  const lineEnd = nextNewline === -1 ? text.length : nextNewline;
  return collapse(text.slice(lineStart, lineEnd), MAX_CANDIDATE_CODE_LENGTH);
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

/** Extract every fully closed `${...}` in one text/CDATA node, positioned against the raw source. */
function extractPlaceholders(node: Node, ctx: StatementContext, state: ScanState, source: SourceMap): void {
  const text = node.nodeValue ?? '';
  if (text.indexOf('$') === -1) return;

  const start = rawOffsetOfNode(source, node);
  if (start === undefined) {
    state.positionFailures += 1;
    state.warnings.push(`cannot locate a text node in ${state.relativePath} (node locator unavailable)`);
    return;
  }
  const offsets = node.nodeType === NODE_CDATA ? mapCdataNode(source, start, text) : mapTextNode(source, start, text);
  if (offsets === undefined) {
    state.positionFailures += 1;
    state.warnings.push(
      `cannot map decoded SQL text back to the raw XML in ${state.relativePath}; the file is reported incomplete`,
    );
    return;
  }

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
      const rawOffset = offsets[dollar];
      const where =
        rawOffset !== undefined ? `${state.relativePath}:${lineColumnAt(source, rawOffset).line}` : state.relativePath;
      state.warnings.push(`incomplete MyBatis placeholder at ${where} (no closing '}')`);
      break;
    }
    const rawOffset = offsets[dollar];
    if (rawOffset === undefined) {
      state.positionFailures += 1;
      state.warnings.push(`cannot position a MyBatis placeholder in ${state.relativePath}`);
      cursor = close + 1;
      continue;
    }
    const expression = text.slice(dollar, close + 1);
    const pos = lineColumnAt(source, rawOffset);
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
      code: rawLineAt(source, rawOffset),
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
function walk(node: Node, ctx: StatementContext, state: ScanState, source: SourceMap): void {
  for (const child of node.childNodes) {
    if (child.nodeType === NODE_ELEMENT) {
      const childCtx: StatementContext = child.localName === 'selectKey' ? { ...ctx, statementType: 'selectKey' } : ctx;
      walk(child, childCtx, state, source);
    } else if (child.nodeType === NODE_TEXT || child.nodeType === NODE_CDATA) {
      extractPlaceholders(child, ctx, state, source);
    }
    // Comments, processing instructions and doctype nodes are intentionally skipped.
  }
}

/**
 * Scan one XML file's content for MyBatis Mapper `${...}` sinks.
 *
 * The function never throws. A parse failure (including a *recoverable* `error`/`fatalError`, which
 * xmldom reports without necessarily throwing) is counted in `stats.xml_parse_errors`; a parser
 * `warning` not on the benign allowlist is counted in `stats.xml_parse_warnings`. Either way the file
 * produces no candidates, so a partially recovered DOM is never mistaken for a complete scan.
 */
export function scanMyBatisMapperXml(relativePath: string, content: string): MyBatisXmlScanResult {
  const baseStats: MyBatisXmlScanStats = {
    xml_files_scanned: 1,
    mapper_files_detected: 0,
    xml_parse_errors: 0,
    xml_parse_warnings: 0,
    xml_candidates: 0,
    malformed_placeholders: 0,
    xml_position_failures: 0,
  };

  if (!looksLikeMapper(content)) {
    return { candidates: [], stats: baseStats, warnings: [] };
  }

  const issues: XmlIssue[] = [];
  let doc: Document | undefined;
  let thrown: string | undefined;
  try {
    const parser = new DOMParser({
      locator: true,
      onError: (level, message) => {
        issues.push({ level, message });
      },
    });
    doc = parser.parseFromString(content, 'text/xml');
  } catch (error) {
    thrown = error instanceof Error ? error.message : String(error);
  }

  const warningIssues = issues.filter((issue) => issue.level === 'warning');
  const warningMessages = warningIssues.map((issue) => `MyBatis XML ${relativePath} warning: ${issue.message}`);
  const blocking = issues.filter((issue) => issue.level !== 'warning');
  const untrustedWarnings = warningIssues.filter((issue) => !isBenignParserWarning(issue.message));
  if (blocking.length > 0 || thrown !== undefined) {
    const details = [
      ...blocking.map((issue) => `${issue.level}: ${issue.message}`),
      ...(thrown !== undefined ? [`fatalError: ${thrown}`] : []),
    ];
    return {
      candidates: [],
      stats: { ...baseStats, xml_parse_errors: 1 },
      warnings: [
        ...warningMessages,
        `MyBatis XML ${relativePath} is not well-formed and was not scanned (${summarize(details)})`,
      ],
    };
  }
  if (untrustedWarnings.length > 0) {
    // A parser warning means the DOM was recovered, not parsed cleanly. Absent an explicit
    // allowlist entry the recovered DOM may misdescribe structure, attributes or text, so it is
    // never trusted for MyBatis candidates: the file contributes nothing and is reported incomplete.
    const details = summarize(untrustedWarnings.map((issue) => `warning: ${issue.message}`));
    return {
      candidates: [],
      stats: { ...baseStats, xml_parse_warnings: 1 },
      warnings: [
        ...warningMessages,
        `MyBatis XML ${relativePath} produced parser warnings and was not scanned (${details})`,
      ],
    };
  }
  if (doc === undefined) {
    return {
      candidates: [],
      stats: { ...baseStats, xml_parse_errors: 1 },
      warnings: [...warningMessages, `MyBatis XML ${relativePath} produced no document`],
    };
  }

  const root = doc.documentElement;
  if (root === null || root === undefined) {
    return {
      candidates: [],
      stats: { ...baseStats, xml_parse_errors: 1 },
      warnings: [...warningMessages, `MyBatis XML ${relativePath} has no root element`],
    };
  }
  if (root.localName !== 'mapper') {
    return { candidates: [], stats: baseStats, warnings: warningMessages };
  }

  const namespaceAttr = root.getAttribute('namespace');
  const namespace = namespaceAttr === null ? undefined : namespaceAttr;
  const namespaceNonEmpty = namespaceAttr !== null && namespaceAttr.trim().length > 0;
  const isMapper = namespaceNonEmpty || dtdSignalsMyBatis(doc.doctype ?? null);
  if (!isMapper) {
    return { candidates: [], stats: baseStats, warnings: warningMessages };
  }

  const source = buildSourceMap(content);
  const state: ScanState = { relativePath, candidates: [], warnings: [], malformed: 0, positionFailures: 0 };

  for (const child of root.childNodes) {
    if (child.nodeType !== NODE_ELEMENT) continue;
    const element = child as Element;
    const localName = element.localName;
    if (localName === null || !STATEMENT_TAGS.has(localName)) continue;
    const statementId = element.getAttribute('id') ?? undefined;
    const statementType: MyBatisStatementType =
      localName === 'sql' ? 'sql_fragment' : (localName as MyBatisStatementType);
    const ctx: StatementContext = { namespace, statementId, statementType };
    walk(child, ctx, state, source);
  }

  const warnings = [...warningMessages, ...state.warnings];
  if (state.positionFailures > 0) {
    // A node we could not map back to raw source means the file's positions are not trustworthy.
    return {
      candidates: [],
      stats: {
        ...baseStats,
        mapper_files_detected: 1,
        malformed_placeholders: state.malformed,
        xml_position_failures: state.positionFailures,
      },
      warnings,
    };
  }

  return {
    candidates: state.candidates,
    stats: {
      ...baseStats,
      mapper_files_detected: 1,
      xml_candidates: state.candidates.length,
      malformed_placeholders: state.malformed,
    },
    warnings,
  };
}
