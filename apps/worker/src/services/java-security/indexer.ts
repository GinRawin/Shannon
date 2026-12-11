// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * One-time structural index over a Java source snapshot.
 *
 * Every `.java` file is parsed at most once. The pass records method invocations, constructor
 * calls, annotations, method declarations, and the minimal import/field/local type hints needed
 * to reason about receivers and bounded constants. It deliberately does not build a data-flow
 * graph: anything it cannot prove is retained and evaluated (or not) at query time.
 *
 * Parsing reuses the Explore grammar loader but serializes every `parseSource` call behind a
 * process-wide mutex, because the shared Tree-sitter parser releases the previous tree on the
 * next parse. The extracted data is plain JSON; no native node outlives this module.
 */

import { createHash } from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { parseSource } from '../explore-ast/parser.js';
import { toExpr } from './expr.js';
import type { FileIndexEntry, LocalDef, RawArg, RawSite } from './types.js';

type TsNode = import('web-tree-sitter').Node;

export const DEFAULT_EXCLUDED_DIRS: readonly string[] = [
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

export interface ScanOptions {
  readonly maxFileBytes: number;
  readonly maxFiles: number;
  readonly timeoutMs: number;
  readonly includedExtensions: readonly string[];
  readonly excludedDirs: readonly string[];
  /**
   * Optional per-extension file-count caps. An extension not listed here uses {@link maxFiles}.
   * Reaching one extension's cap stops collecting *that* extension only; other extensions keep
   * filling their own budgets, so a flood of XML files can never starve the Java quota (or vice versa).
   */
  readonly maxFilesPerExtension?: Readonly<Record<string, number>>;
}

export interface ScannedFile {
  readonly absPath: string;
  readonly relPath: string;
  readonly sha256: string;
  readonly bytes: number;
}

/** Why an eligible file was not collected by the scan. */
export type ScanSkipReason = 'file_too_large' | 'read_error' | 'stat_error' | 'file_count_budget';

/** One eligible file that was skipped, with a machine-usable reason (relative POSIX path). */
export interface SkippedScanFile {
  readonly relPath: string;
  readonly extension: string;
  readonly reason: ScanSkipReason;
}

/**
 * One directory the walk could not enumerate. A failed `readdir` hides every source and sink below
 * it, so it is reported separately from a single file read/stat/size failure and always makes the
 * scan incomplete. `relPath` is source-root-relative POSIX (`.` for the source root itself).
 */
export interface ScanDirectoryFailure {
  readonly relPath: string;
  readonly message: string;
}

export interface ScanResult {
  readonly files: readonly ScannedFile[];
  readonly skipped: number;
  /** True when any budget stopped the walk (time or per-extension file count). */
  readonly truncated: boolean;
  /** True only when the walk stopped because the time budget was exceeded. */
  readonly timedOut: boolean;
  readonly warnings: readonly string[];
  /** Skipped eligible files per lower-cased extension; used to report XML coverage gaps separately. */
  readonly skippedByExtension: Readonly<Record<string, number>>;
  /** Extensions whose per-extension file-count budget was reached (more files may exist). */
  readonly truncatedExtensions: readonly string[];
  /** Relative paths and reasons for skipped files, capped by {@link MAX_SKIP_DETAILS}. */
  readonly skippedFiles: readonly SkippedScanFile[];
  /** True when {@link skippedFiles} was capped and does not list every skipped file. */
  readonly skippedFilesTruncated: boolean;
  /** Directories the walk could not enumerate; each one may hide sources and sinks. */
  readonly directoryFailures: readonly ScanDirectoryFailure[];
  /** True when {@link directoryFailures} was capped and does not list every failed directory. */
  readonly directoryFailuresTruncated: boolean;
}

export interface IndexResult {
  readonly entries: readonly FileIndexEntry[];
  readonly parseErrors: number;
  readonly truncated: boolean;
  readonly warnings: readonly string[];
}

function collapse(text: string, max: number): string {
  const oneLine = text.replace(/\s+/g, ' ').trim();
  return oneLine.length > max ? `${oneLine.slice(0, max - 1)}…` : oneLine;
}

function slash(relPath: string): string {
  return relPath.split(path.sep).join('/');
}

/** Convert a Tree-sitter UTF-16 code-unit index into a UTF-8 byte offset of the raw source. */
function byteOffset(content: string, charIndex: number): number {
  return Buffer.byteLength(content.slice(0, charIndex), 'utf8');
}

/**
 * Stable join key shared with the Java symbol resolver. It binds the relative POSIX path, the whole
 * call node's UTF-8 byte range, the site kind, and the canonical method/type name; `file:line` is
 * deliberately not part of the key.
 */
function siteIdFor(
  relPath: string,
  kind: RawSite['kind'],
  nodeStartByte: number,
  nodeEndByte: number,
  name: string,
): string {
  return createHash('sha256')
    .update(`${relPath}\u0000${nodeStartByte}\u0000${nodeEndByte}\u0000${kind}\u0000${name}`)
    .digest('hex');
}

// --- Parse serialization -------------------------------------------------------------------

let parseChain: Promise<void> = Promise.resolve();

async function serializeParse<T>(fn: () => Promise<T>): Promise<T> {
  const previous = parseChain;
  let release!: () => void;
  parseChain = new Promise<void>((resolve) => {
    release = resolve;
  });
  await previous;
  try {
    return await fn();
  } finally {
    release();
  }
}

// --- Filesystem scan -----------------------------------------------------------------------

/** Cap on retained skip details, so a huge excluded corpus cannot inflate the scan result. */
const MAX_SKIP_DETAILS = 200;

interface ScanState {
  skipped: number;
  truncated: boolean;
  /** True when the time budget (not only the count budget) stopped the walk. */
  timedOut: boolean;
  /** Collected file count per lower-cased extension, for the independent per-extension budgets. */
  counts: Map<string, number>;
  skippedByExtension: Map<string, number>;
  truncatedExtensions: Set<string>;
  skippedFiles: SkippedScanFile[];
  skippedFilesTruncated: boolean;
  directoryFailures: ScanDirectoryFailure[];
  directoryFailuresTruncated: boolean;
  /** Absolute deadline (ms epoch) or +Infinity; checked inside the walk so it truly stops it. */
  readonly deadline: number;
}

function recordSkip(state: ScanState, relPath: string, extension: string, reason: ScanSkipReason): void {
  state.skipped += 1;
  state.skippedByExtension.set(extension, (state.skippedByExtension.get(extension) ?? 0) + 1);
  if (state.skippedFiles.length >= MAX_SKIP_DETAILS) {
    state.skippedFilesTruncated = true;
    return;
  }
  state.skippedFiles.push({ relPath, extension, reason });
}

function extensionLimit(options: ScanOptions, ext: string): number {
  return options.maxFilesPerExtension?.[ext] ?? options.maxFiles;
}

/** Record one directory that could not be enumerated, bounded like the skipped-file detail. */
function recordDirectoryFailure(state: ScanState, root: string, dir: string, error: unknown): void {
  const rel = dir === root ? '.' : slash(path.relative(root, dir)) || '.';
  const message = error instanceof Error ? error.message : String(error);
  if (state.directoryFailures.length >= MAX_SKIP_DETAILS) {
    state.directoryFailuresTruncated = true;
    return;
  }
  state.directoryFailures.push({ relPath: rel, message });
}

async function walk(
  root: string,
  dir: string,
  options: ScanOptions,
  out: ScannedFile[],
  state: ScanState,
): Promise<void> {
  let dirents: import('node:fs').Dirent[];
  try {
    dirents = await fs.readdir(dir, { withFileTypes: true });
  } catch (error) {
    // A failed directory read hides the whole subtree. Record it and keep scanning the rest of the
    // tree; the caller turns this into a coverage gap so the result is never reported complete.
    recordDirectoryFailure(state, root, dir, error);
    return;
  }
  dirents.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  for (const dirent of dirents) {
    // Enforce the scan budget inside the walk so a large/slow tree actually stops, rather than only
    // flipping a flag after the traversal has already finished.
    if (Date.now() > state.deadline) {
      state.truncated = true;
      state.timedOut = true;
      return;
    }
    const abs = path.join(dir, dirent.name);
    if (dirent.isSymbolicLink()) {
      // Do not follow symlinks: keeps the walk inside the authorized source root.
      continue;
    }
    if (dirent.isDirectory()) {
      if (options.excludedDirs.includes(dirent.name)) continue;
      await walk(root, abs, options, out, state);
      continue;
    }
    if (!dirent.isFile()) continue;
    const rel = slash(path.relative(root, abs));
    const ext = path.extname(dirent.name).toLowerCase();
    if (!options.includedExtensions.includes(ext)) continue;
    // An extension at its cap is skipped but does not stop the walk for the other extensions.
    if ((state.counts.get(ext) ?? 0) >= extensionLimit(options, ext)) {
      state.truncated = true;
      state.truncatedExtensions.add(ext);
      recordSkip(state, rel, ext, 'file_count_budget');
      continue;
    }
    let stat: import('node:fs').Stats;
    try {
      stat = await fs.stat(abs);
    } catch {
      recordSkip(state, rel, ext, 'stat_error');
      continue;
    }
    if (stat.size > options.maxFileBytes) {
      recordSkip(state, rel, ext, 'file_too_large');
      continue;
    }
    let content: Buffer;
    try {
      content = await fs.readFile(abs);
    } catch {
      recordSkip(state, rel, ext, 'read_error');
      continue;
    }
    out.push({
      absPath: abs,
      relPath: rel,
      sha256: createHash('sha256').update(content).digest('hex'),
      bytes: content.length,
    });
    state.counts.set(ext, (state.counts.get(ext) ?? 0) + 1);
  }
}

/** Walk the source root and collect eligible files with their content digests. */
export async function scanSourceFiles(root: string, options: ScanOptions): Promise<ScanResult> {
  const out: ScannedFile[] = [];
  const startedAt = Date.now();
  const deadline = options.timeoutMs > 0 ? startedAt + options.timeoutMs : Number.POSITIVE_INFINITY;
  const state: ScanState = {
    skipped: 0,
    truncated: false,
    timedOut: false,
    counts: new Map(),
    skippedByExtension: new Map(),
    truncatedExtensions: new Set(),
    skippedFiles: [],
    skippedFilesTruncated: false,
    directoryFailures: [],
    directoryFailuresTruncated: false,
    deadline,
  };
  try {
    await walk(root, root, options, out, state);
  } catch (error) {
    // A walk-level failure never aborts the scan, but the subtree it covered is a coverage gap.
    recordDirectoryFailure(state, root, root, error);
  }
  if (Date.now() > deadline) {
    // The deadline is genuinely exceeded; mark it a time overrun so callers never mistake it for a
    // file-count budget stop.
    state.truncated = true;
    state.timedOut = true;
  }
  const warnings: string[] = [];
  if (state.timedOut) {
    warnings.push('file scan exceeded its time budget; results may be incomplete');
  } else if (state.truncated) {
    warnings.push('file scan reached its file-count budget; results may be incomplete');
  }
  if (state.skippedFilesTruncated) {
    warnings.push(`more than ${MAX_SKIP_DETAILS} eligible files were skipped; only the first are listed individually`);
  }
  for (const failure of state.directoryFailures) {
    warnings.push(`could not read directory ${failure.relPath} (${failure.message}); files under it were not scanned`);
  }
  if (state.directoryFailuresTruncated) {
    warnings.push(`more than ${MAX_SKIP_DETAILS} directories could not be read; coverage is incomplete`);
  }
  const skippedByExtension: Record<string, number> = {};
  for (const [ext, count] of state.skippedByExtension) skippedByExtension[ext] = count;
  return {
    files: out,
    skipped: state.skipped,
    truncated: state.truncated,
    timedOut: state.timedOut,
    warnings,
    skippedByExtension,
    truncatedExtensions: [...state.truncatedExtensions].sort(),
    skippedFiles: state.skippedFiles,
    skippedFilesTruncated: state.skippedFilesTruncated,
    directoryFailures: state.directoryFailures,
    directoryFailuresTruncated: state.directoryFailuresTruncated,
  };
}

// --- Tree walk -----------------------------------------------------------------------------

interface MutableLocal {
  line: number;
  declaredType?: string;
  expr?: import('./types.js').ExprNode;
  assignCount: number;
  branchAssign: boolean;
  isParameter?: boolean;
}

const CLASS_NODE_TYPES = new Set([
  'class_declaration',
  'interface_declaration',
  'enum_declaration',
  'record_declaration',
]);
const METHOD_NODE_TYPES = new Set(['method_declaration', 'constructor_declaration']);
const BRANCH_NODE_TYPES = new Set([
  'if_statement',
  'for_statement',
  'enhanced_for_statement',
  'while_statement',
  'do_statement',
  'switch_expression',
  'switch_statement',
  'try_statement',
  'catch_clause',
]);
const ANNOTATION_NODE_TYPES = new Set(['annotation', 'marker_annotation']);

function ownerRoot(node: TsNode): string | undefined {
  const object = node.childForFieldName('object');
  if (!object) return undefined;
  if (object.type === 'identifier') return object.text;
  if (object.type === 'object_creation_expression') return object.childForFieldName('type')?.text;
  if (object.type === 'method_invocation' || object.type === 'field_access') return ownerRootLike(object);
  return undefined;
}

function ownerRootLike(node: TsNode): string | undefined {
  if (node.type === 'identifier') return node.text;
  const object = node.childForFieldName('object');
  if (object) return ownerRootLike(object);
  return undefined;
}

function receiverShape(node: TsNode): RawSite['receiverShape'] {
  const object = node.childForFieldName('object');
  if (!object) return 'none';
  if (object.type === 'identifier') return 'identifier';
  if (object.type === 'object_creation_expression') return 'new';
  if (object.type === 'method_invocation' || object.type === 'field_access') {
    const root = ownerRootLike(object);
    if (root !== undefined && /^[A-Z]/.test(root)) return 'static_call';
    return 'chain';
  }
  return 'chain';
}

function extractArgs(node: TsNode): RawArg[] {
  const args = node.childForFieldName('arguments');
  if (!args) return [];
  return args.namedChildren
    .filter((child) => child.type !== 'comment')
    .map((child) => ({
      expr: toExpr(child),
      line: child.startPosition.row + 1,
      column: child.startPosition.column + 1,
      text: collapse(child.text, 200),
    }));
}

interface TreeState {
  relPath: string;
  content: string;
  packageName?: string;
  imports: Map<string, string>;
  fields: Map<string, string>;
  locals: Map<string, Map<string, MutableLocal>>;
  sites: RawSite[];
  classStack: string[];
  methods: string[];
  branchDepth: number;
}

function currentSymbol(state: TreeState): string | undefined {
  const cls = state.classStack.join('.');
  const method = state.methods[state.methods.length - 1];
  if (cls && method) return `${cls}.${method}`;
  return cls || undefined;
}

function localBucket(state: TreeState, symbol: string): Map<string, MutableLocal> {
  let bucket = state.locals.get(symbol);
  if (bucket === undefined) {
    bucket = new Map();
    state.locals.set(symbol, bucket);
  }
  return bucket;
}

function handleImport(node: TsNode, state: TreeState): void {
  const text = collapse(node.text, 400);
  if (text.startsWith('import static')) return;
  const name = node.namedChildren.find((c) => c.type === 'scoped_identifier' || c.type === 'identifier');
  if (!name) return;
  const fq = name.text;
  if (fq.endsWith('.*')) {
    state.imports.set('*', fq.slice(0, -2));
    return;
  }
  const simple = fq.slice(fq.lastIndexOf('.') + 1);
  if (simple.length > 0) state.imports.set(simple, fq);
}

function handleVariableDeclaration(node: TsNode, state: TreeState, isField: boolean): void {
  const typeNode = node.childForFieldName('type');
  const typeText = typeNode?.text;
  for (const child of node.namedChildren) {
    if (child.type !== 'variable_declarator') continue;
    const nameNode = child.childForFieldName('name');
    if (!nameNode || nameNode.type !== 'identifier') continue;
    const name = nameNode.text;
    if (isField) {
      if (typeText !== undefined) state.fields.set(name, typeText);
      continue;
    }
    const symbol = currentSymbol(state);
    if (symbol === undefined) continue;
    const valueNode = child.childForFieldName('value');
    const bucket = localBucket(state, symbol);
    const existing = bucket.get(name);
    const declType = typeText ?? existing?.declaredType;
    bucket.set(name, {
      line: child.startPosition.row + 1,
      ...(declType !== undefined && { declaredType: declType }),
      ...(valueNode && { expr: toExpr(valueNode) }),
      assignCount: existing?.assignCount ?? (valueNode ? 1 : 0),
      branchAssign: existing?.branchAssign ?? state.branchDepth > 0,
    });
  }
}

function handleFormalParameters(node: TsNode, state: TreeState): void {
  const parameters = node.childForFieldName('parameters');
  if (!parameters) return;
  const symbol = currentSymbol(state);
  if (symbol === undefined) return;
  const bucket = localBucket(state, symbol);
  for (const parameter of parameters.namedChildren) {
    if (parameter.type !== 'formal_parameter' && parameter.type !== 'spread_parameter') continue;
    const typeNode = parameter.childForFieldName('type');
    const nameNode =
      parameter.childForFieldName('name') ?? parameter.namedChildren.find((c) => c.type === 'identifier');
    if (!nameNode || nameNode.type !== 'identifier') continue;
    const declaredType = typeNode?.text;
    const existing = bucket.get(nameNode.text);
    bucket.set(nameNode.text, {
      line: parameter.startPosition.row + 1,
      ...(declaredType !== undefined && { declaredType }),
      assignCount: existing?.assignCount ?? 0,
      branchAssign: false,
      isParameter: true,
    });
  }
}

function handleAssignment(node: TsNode, state: TreeState): void {
  const left = node.childForFieldName('left');
  if (!left || left.type !== 'identifier') return;
  const symbol = currentSymbol(state);
  if (symbol === undefined) return;
  const bucket = localBucket(state, symbol);
  const existing = bucket.get(left.text);
  const right = node.childForFieldName('right');
  if (existing === undefined) {
    bucket.set(left.text, {
      line: node.startPosition.row + 1,
      ...(right && { expr: toExpr(right) }),
      assignCount: 1,
      branchAssign: state.branchDepth > 0,
    });
    return;
  }
  existing.assignCount += 1;
  if (state.branchDepth > 0) existing.branchAssign = true;
}

function recordCall(node: TsNode, state: TreeState): void {
  const nameNode = node.childForFieldName('name');
  const object = node.childForFieldName('object');
  const symbol = currentSymbol(state);
  const root = ownerRoot(node);
  const shape = receiverShape(node);
  const methodName = nameNode?.text ?? '';
  const nodeStartByte = byteOffset(state.content, node.startIndex);
  const nodeEndByte = byteOffset(state.content, node.endIndex);
  state.sites.push({
    kind: 'call',
    line: node.startPosition.row + 1,
    column: node.startPosition.column + 1,
    siteId: siteIdFor(state.relPath, 'call', nodeStartByte, nodeEndByte, methodName),
    nodeStartByte,
    nodeEndByte,
    ...(nameNode && {
      nameStartByte: byteOffset(state.content, nameNode.startIndex),
      nameEndByte: byteOffset(state.content, nameNode.endIndex),
    }),
    methodName,
    ...(object && { receiverText: collapse(object.text, 200) }),
    ...(root !== undefined && { receiverRoot: root }),
    ...(shape !== undefined && { receiverShape: shape }),
    argCount: node.childForFieldName('arguments')?.namedChildren.length ?? 0,
    args: extractArgs(node),
    code: collapse(node.text, 400),
    ...(symbol !== undefined && { symbol }),
  });
}

function recordConstructor(node: TsNode, state: TreeState): void {
  const typeNode = node.childForFieldName('type');
  const symbol = currentSymbol(state);
  const typeName = typeNode?.text ?? '';
  const nodeStartByte = byteOffset(state.content, node.startIndex);
  const nodeEndByte = byteOffset(state.content, node.endIndex);
  state.sites.push({
    kind: 'constructor',
    line: node.startPosition.row + 1,
    column: node.startPosition.column + 1,
    siteId: siteIdFor(state.relPath, 'constructor', nodeStartByte, nodeEndByte, typeName),
    nodeStartByte,
    nodeEndByte,
    ...(typeNode && {
      nameStartByte: byteOffset(state.content, typeNode.startIndex),
      nameEndByte: byteOffset(state.content, typeNode.endIndex),
    }),
    typeName,
    argCount: node.childForFieldName('arguments')?.namedChildren.length ?? 0,
    args: extractArgs(node),
    code: collapse(node.text, 400),
    ...(symbol !== undefined && { symbol }),
  });
}

function recordAnnotation(node: TsNode, state: TreeState): void {
  const nameNode = node.childForFieldName('name');
  if (!nameNode) return;
  const symbol = currentSymbol(state);
  const nodeStartByte = byteOffset(state.content, node.startIndex);
  const nodeEndByte = byteOffset(state.content, node.endIndex);
  state.sites.push({
    kind: 'annotation',
    line: node.startPosition.row + 1,
    column: node.startPosition.column + 1,
    siteId: siteIdFor(state.relPath, 'annotation', nodeStartByte, nodeEndByte, nameNode.text),
    nodeStartByte,
    nodeEndByte,
    nameStartByte: byteOffset(state.content, nameNode.startIndex),
    nameEndByte: byteOffset(state.content, nameNode.endIndex),
    annotationName: nameNode.text,
    argCount: node.childForFieldName('arguments')?.namedChildren.length ?? 0,
    args: extractArgs(node),
    code: collapse(node.text, 300),
    ...(symbol !== undefined && { symbol }),
  });
}

function walkTree(node: TsNode, state: TreeState): void {
  const type = node.type;
  if (type === 'package_declaration') {
    const name = node.namedChildren.find((c) => c.type === 'scoped_identifier' || c.type === 'identifier');
    if (name) state.packageName = name.text;
    return;
  }
  if (type === 'import_declaration') {
    handleImport(node, state);
    return;
  }
  if (CLASS_NODE_TYPES.has(type)) {
    const name = node.childForFieldName('name')?.text;
    state.classStack.push(name ?? '');
    for (const child of node.namedChildren) walkTree(child, state);
    state.classStack.pop();
    return;
  }
  if (METHOD_NODE_TYPES.has(type)) {
    const name = node.childForFieldName('name')?.text ?? '';
    state.methods.push(name);
    const symbol = currentSymbol(state);
    state.sites.push({
      kind: 'method_declaration',
      line: node.startPosition.row + 1,
      column: node.startPosition.column + 1,
      methodName: name,
      argCount: node.childForFieldName('parameters')?.namedChildren.length ?? 0,
      args: [],
      code: collapse(node.text, 200),
      ...(symbol !== undefined && { symbol }),
    });
    handleFormalParameters(node, state);
    for (const child of node.namedChildren) walkTree(child, state);
    state.methods.pop();
    return;
  }
  if (type === 'field_declaration') {
    handleVariableDeclaration(node, state, true);
  } else if (type === 'local_variable_declaration') {
    handleVariableDeclaration(node, state, false);
  } else if (type === 'assignment_expression') {
    handleAssignment(node, state);
  } else if (type === 'update_expression') {
    const argument = node.childForFieldName('argument');
    const symbol = currentSymbol(state);
    if (argument?.type === 'identifier' && symbol !== undefined) {
      const existing = localBucket(state, symbol).get(argument.text);
      if (existing) {
        existing.assignCount += 1;
        if (state.branchDepth > 0) existing.branchAssign = true;
      }
    }
  } else if (type === 'method_invocation') {
    recordCall(node, state);
  } else if (type === 'object_creation_expression') {
    recordConstructor(node, state);
  } else if (ANNOTATION_NODE_TYPES.has(type)) {
    recordAnnotation(node, state);
  }

  const branches = BRANCH_NODE_TYPES.has(type);
  if (branches) state.branchDepth += 1;
  for (const child of node.namedChildren) walkTree(child, state);
  if (branches) state.branchDepth -= 1;
}

function toLocalDef(local: MutableLocal): LocalDef {
  return {
    line: local.line,
    ...(local.declaredType !== undefined && { declaredType: local.declaredType }),
    ...(local.expr !== undefined && { expr: local.expr }),
    reassigned: local.assignCount > 1,
    inBranch: local.branchAssign,
    ...(local.isParameter === true && { isParameter: true }),
  };
}

function extractEntry(
  relPath: string,
  sha256: string,
  content: string,
  root: TsNode,
  parseError: boolean,
): FileIndexEntry {
  const state: TreeState = {
    relPath,
    content,
    imports: new Map(),
    fields: new Map(),
    locals: new Map(),
    sites: [],
    classStack: [],
    methods: [],
    branchDepth: 0,
  };
  walkTree(root, state);
  state.sites.sort((a, b) => a.line - b.line || a.column - b.column);
  const locals: Record<string, Record<string, LocalDef>> = {};
  for (const [symbol, bucket] of state.locals) {
    const obj: Record<string, LocalDef> = {};
    for (const [name, def] of bucket) obj[name] = toLocalDef(def);
    locals[symbol] = obj;
  }
  return {
    path: relPath,
    sha256,
    ...(state.packageName !== undefined && { packageName: state.packageName }),
    imports: Object.fromEntries(state.imports),
    fields: Object.fromEntries(state.fields),
    locals,
    sites: state.sites,
    parseError,
  };
}

/** Parse each scanned Java file exactly once and extract its structural index entry. */
export async function indexFiles(
  sourceDir: string,
  files: readonly ScannedFile[],
  options: { readonly timeoutMs: number },
): Promise<IndexResult> {
  const entries: FileIndexEntry[] = [];
  const warnings: string[] = [];
  let parseErrors = 0;
  let truncated = false;
  const deadline = options.timeoutMs > 0 ? Date.now() + options.timeoutMs : Number.POSITIVE_INFINITY;

  for (const file of files) {
    if (Date.now() > deadline) {
      truncated = true;
      warnings.push('AST indexing reached its time budget; results may be incomplete');
      break;
    }
    const ext = path.extname(file.relPath).toLowerCase();
    if (ext !== '.java') continue;
    try {
      const content = await fs.readFile(file.absPath, 'utf8');
      const parsed = await serializeParse(() => parseSource('java', content));
      const entry = extractEntry(file.relPath, file.sha256, content, parsed.root, parsed.hasError);
      if (parsed.hasError) {
        parseErrors += 1;
        warnings.push(`failed to parse ${file.relPath}`);
      }
      entries.push(entry);
    } catch (error) {
      parseErrors += 1;
      warnings.push(`failed to parse ${file.relPath}`);
      entries.push({
        path: file.relPath,
        sha256: file.sha256,
        imports: {},
        fields: {},
        locals: {},
        sites: [],
        parseError: true,
      });
      void error;
    }
  }

  void sourceDir;
  return { entries, parseErrors, truncated, warnings };
}
