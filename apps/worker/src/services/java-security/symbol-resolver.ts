// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * Node side of the JavaParser/Symbol-Solver subprocess protocol (§4.3, §5).
 *
 * This module owns exactly one thing: running the trusted resolver JAR once per snapshot and turning
 * its JSONL stream into validated per-site {@link SymbolEvidence}. It never shells out, never
 * concatenates a command, never loads target classes, and never lets a resolver failure escape as an
 * exception — a missing JAR, a crashed JVM, a protocol error or a timeout all degrade to a typed
 * `unavailable`/`partial` run so the Tree-sitter evidence path keeps working.
 */

import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import type { SymbolEvidence, SymbolReasonCode, SymbolSiteStatus } from './types.js';

/** Bump when the request/response schema changes; folded into the snapshot identity. */
export const SYMBOL_PROTOCOL_VERSION = 1;

/** Per-line cap for the JSONL stream. */
const MAX_LINE_BYTES = 256 * 1024;
/** Total stdout budget across the whole run. */
const MAX_TOTAL_BYTES = 64 * 1024 * 1024;
/** stderr is diagnostic only and is bounded separately. */
const MAX_STDERR_BYTES = 64 * 1024;
/** Grace period between SIGTERM and SIGKILL. */
const TERMINATION_GRACE_MS = 1000;

export interface ResolverSiteRequest {
  readonly site_id: string;
  readonly kind: 'call' | 'constructor';
  readonly name: string;
  readonly name_start_byte: number;
  readonly name_end_byte: number;
  readonly node_start_byte: number;
  readonly node_end_byte: number;
}

export interface ResolverFileRequest {
  readonly file: string;
  readonly sha256: string;
  readonly sites: readonly ResolverSiteRequest[];
}

export interface ResolverRequest {
  readonly protocol_version: number;
  readonly source_root: string;
  readonly source_roots: readonly string[];
  readonly jars: readonly string[];
  readonly files: readonly ResolverFileRequest[];
}

export interface ResolverSummary {
  readonly requested: number;
  readonly emitted: number;
  readonly resolved: number;
  readonly partial: number;
  readonly unresolved: number;
  readonly resolver_version?: string;
}

export type ResolverRunStatus = 'complete' | 'partial' | 'unavailable';

export interface ResolverRun {
  /** site_id -> validated evidence, for records with a well-formed, non-conflicting payload. */
  readonly records: ReadonlyMap<string, SymbolEvidence>;
  readonly summary?: ResolverSummary;
  readonly status: ResolverRunStatus;
  readonly reasonCodes: readonly SymbolReasonCode[];
  readonly warnings: readonly string[];
  readonly ms: number;
  readonly outputTruncated: boolean;
}

export interface RunSymbolResolverOptions {
  readonly jarPath: string;
  readonly heapMb: number;
  readonly timeoutMs: number;
  /** Trusted working directory; never the target tree. */
  readonly workingDirectory: string;
  /** Path used as the JVM `java` binary. Defaults to `java` on PATH. */
  readonly javaBin?: string;
}

const SITE_STATUS: ReadonlySet<string> = new Set(['resolved', 'partial', 'unresolved']);
const REASON_CODES: ReadonlySet<string> = new Set([
  'missing_dependency',
  'parse_error',
  'unresolved_symbol',
  'ambiguous_symbol',
  'hierarchy_incomplete',
  'position_unmatched',
  'file_changed',
  'unsupported_syntax',
  'internal_error',
]);

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isHex(value: unknown): value is string {
  return typeof value === 'string' && /^[0-9a-f]+$/i.test(value);
}

function stringArray(value: unknown): string[] | undefined {
  if (!Array.isArray(value)) return undefined;
  return value.every((item) => typeof item === 'string') ? (value as string[]) : undefined;
}

function reasonCodes(value: unknown): SymbolReasonCode[] {
  const list = stringArray(value) ?? [];
  return list.filter((code): code is SymbolReasonCode => REASON_CODES.has(code));
}

function parseSiteRecord(raw: Record<string, unknown>):
  | {
      readonly siteId: string;
      readonly evidence: SymbolEvidence;
    }
  | undefined {
  const siteId = raw.site_id;
  if (!isHex(siteId) || siteId.length !== 64) return undefined;
  const status = raw.status;
  if (typeof status !== 'string' || !SITE_STATUS.has(status)) return undefined;
  const parameterTypes = raw.parameter_types === undefined ? undefined : stringArray(raw.parameter_types);
  if (raw.parameter_types !== undefined && parameterTypes === undefined) return undefined;
  const receiverAncestors = raw.receiver_ancestors === undefined ? undefined : stringArray(raw.receiver_ancestors);
  const declaringAncestors = raw.declaring_ancestors === undefined ? undefined : stringArray(raw.declaring_ancestors);
  if (raw.receiver_ancestors !== undefined && receiverAncestors === undefined) return undefined;
  if (raw.declaring_ancestors !== undefined && declaringAncestors === undefined) return undefined;
  const evidence: SymbolEvidence = {
    status: status as SymbolSiteStatus,
    ...(typeof raw.method_name === 'string' && { methodName: raw.method_name }),
    ...(typeof raw.receiver_type === 'string' && { receiverType: raw.receiver_type }),
    ...(typeof raw.declaring_type === 'string' && { declaringType: raw.declaring_type }),
    ...(parameterTypes !== undefined && { parameterTypes }),
    ...(typeof raw.varargs === 'boolean' && { varargs: raw.varargs }),
    ...(typeof raw.return_type === 'string' && { returnType: raw.return_type }),
    ...(receiverAncestors !== undefined && { receiverAncestors }),
    ...(declaringAncestors !== undefined && { declaringAncestors }),
    ...(typeof raw.receiver_hierarchy_complete === 'boolean' && {
      receiverHierarchyComplete: raw.receiver_hierarchy_complete,
    }),
    ...(typeof raw.declaring_hierarchy_complete === 'boolean' && {
      declaringHierarchyComplete: raw.declaring_hierarchy_complete,
    }),
    reasonCodes: reasonCodes(raw.reason_codes),
  };
  return { siteId, evidence };
}

function parseSummary(raw: Record<string, unknown>): ResolverSummary | undefined {
  const num = (value: unknown): number | undefined =>
    typeof value === 'number' && Number.isInteger(value) && value >= 0 ? value : undefined;
  const requested = num(raw.requested);
  const emitted = num(raw.emitted);
  const resolved = num(raw.resolved);
  const partial = num(raw.partial);
  const unresolved = num(raw.unresolved);
  if (requested === undefined || emitted === undefined) return undefined;
  return {
    requested,
    emitted,
    resolved: resolved ?? 0,
    partial: partial ?? 0,
    unresolved: unresolved ?? 0,
    ...(typeof raw.resolver_version === 'string' && { resolver_version: raw.resolver_version }),
  };
}

/** Environment keys that could silently change JVM behaviour; cleared before spawning the resolver. */
const SCRUBBED_ENV = ['JAVA_TOOL_OPTIONS', 'JDK_JAVA_OPTIONS', '_JAVA_OPTIONS', 'CLASSPATH', 'JAVA_OPTS'];

async function fileSha256(filePath: string): Promise<string | undefined> {
  try {
    const buffer = await fs.readFile(filePath);
    return createHash('sha256').update(buffer).digest('hex');
  } catch {
    return undefined;
  }
}

/** SHA-256 of the resolver JAR, or `undefined` when it is unreadable. */
export async function resolverJarSha256(jarPath: string): Promise<string | undefined> {
  return fileSha256(jarPath);
}

/** How the resolver identified the JRE it ran on, for the snapshot key. */
export async function readJdkVersion(javaBin = 'java'): Promise<string | undefined> {
  return new Promise((resolve) => {
    try {
      const child = spawn(javaBin, ['-version'], { stdio: ['ignore', 'ignore', 'pipe'] });
      let out = '';
      child.stderr.on('data', (chunk: Buffer) => {
        out += chunk.toString('utf8');
      });
      child.on('error', () => resolve(undefined));
      child.on('close', () => {
        const match = out.match(/version "([^"]+)"/);
        resolve(match?.[1]);
      });
    } catch {
      resolve(undefined);
    }
  });
}

/**
 * Run the trusted resolver JAR once over the snapshot and collect validated per-site evidence.
 * Never throws: every infrastructure fault is reported as a typed run status.
 */
export function runSymbolResolver(request: ResolverRequest, options: RunSymbolResolverOptions): Promise<ResolverRun> {
  return new Promise((resolve) => {
    const startedAt = Date.now();
    const warnings: string[] = [];
    const records = new Map<string, SymbolEvidence>();
    let summary: ResolverSummary | undefined;
    let outputTruncated = false;
    let settled = false;
    let timer: NodeJS.Timeout | undefined;
    let killTimer: NodeJS.Timeout | undefined;

    const finish = (status: ResolverRunStatus, reasonCodes: SymbolReasonCode[]): void => {
      if (settled) return;
      settled = true;
      if (timer !== undefined) clearTimeout(timer);
      if (killTimer !== undefined) clearTimeout(killTimer);
      resolve({
        records,
        ...(summary !== undefined && { summary }),
        status,
        reasonCodes,
        warnings,
        ms: Date.now() - startedAt,
        outputTruncated,
      });
    };

    const env: NodeJS.ProcessEnv = { ...process.env };
    for (const key of SCRUBBED_ENV) delete env[key];
    env.LANG = 'C.UTF-8';
    env.LC_ALL = 'C.UTF-8';

    let child: ReturnType<typeof spawn>;
    try {
      child = spawn(options.javaBin ?? 'java', [`-Xmx${options.heapMb}m`, '-jar', options.jarPath], {
        cwd: options.workingDirectory,
        env,
        shell: false,
        stdio: ['pipe', 'pipe', 'pipe'],
      });
    } catch (error) {
      warnings.push(`failed to launch the symbol resolver: ${error instanceof Error ? error.message : String(error)}`);
      finish('unavailable', ['process_error']);
      return;
    }

    let stdoutBuffer = '';
    let totalBytes = 0;
    let stderrBytes = 0;

    const handleLine = (line: string): void => {
      const trimmed = line.trim();
      if (trimmed.length === 0) return;
      let parsed: unknown;
      try {
        parsed = JSON.parse(trimmed);
      } catch {
        warnings.push('symbol resolver emitted an unparsable protocol line');
        return;
      }
      if (!isRecord(parsed)) return;
      if (parsed.kind === 'summary') {
        const parsedSummary = parseSummary(parsed);
        if (parsedSummary !== undefined) summary = parsedSummary;
        return;
      }
      if (parsed.kind !== 'site') return;
      const record = parseSiteRecord(parsed);
      if (record === undefined) return;
      if (records.has(record.siteId)) {
        // Conflicting duplicate: keep the first, ignore the second rather than trusting either.
        warnings.push(`symbol resolver returned a duplicate site record for ${record.siteId.slice(0, 12)}`);
        return;
      }
      records.set(record.siteId, record.evidence);
    };

    child.stdout?.on('data', (chunk: Buffer) => {
      totalBytes += chunk.length;
      if (totalBytes > MAX_TOTAL_BYTES) {
        outputTruncated = true;
        child.kill('SIGKILL');
        finish('partial', ['protocol_error']);
        return;
      }
      stdoutBuffer += chunk.toString('utf8');
      let newline = stdoutBuffer.indexOf('\n');
      while (newline >= 0) {
        const line = stdoutBuffer.slice(0, newline);
        stdoutBuffer = stdoutBuffer.slice(newline + 1);
        if (Buffer.byteLength(line, 'utf8') > MAX_LINE_BYTES) {
          outputTruncated = true;
          warnings.push('symbol resolver emitted an oversized protocol line');
        } else {
          handleLine(line);
        }
        newline = stdoutBuffer.indexOf('\n');
      }
    });

    child.stderr?.on('data', (chunk: Buffer) => {
      if (stderrBytes < MAX_STDERR_BYTES) stderrBytes += chunk.length;
    });

    child.on('error', (error) => {
      warnings.push(`symbol resolver process error: ${error.message}`);
      finish('unavailable', ['process_error']);
    });

    child.on('close', (code, signal) => {
      if (stdoutBuffer.trim().length > 0) handleLine(stdoutBuffer);
      if (settled) return;
      if (signal !== null) {
        warnings.push(`symbol resolver terminated by ${signal}`);
        finish('partial', ['timeout']);
        return;
      }
      if (code !== 0) {
        warnings.push(`symbol resolver exited with code ${code ?? 'unknown'}`);
        finish('partial', ['process_error']);
        return;
      }
      const status: ResolverRunStatus = summary !== undefined ? 'complete' : 'partial';
      if (summary === undefined) warnings.push('symbol resolver produced no summary record');
      finish(status, summary === undefined ? ['protocol_error'] : []);
    });

    timer = setTimeout(() => {
      if (settled) return;
      warnings.push('symbol resolver exceeded its time budget');
      child.kill('SIGTERM');
      killTimer = setTimeout(() => child.kill('SIGKILL'), TERMINATION_GRACE_MS);
    }, options.timeoutMs);

    try {
      child.stdin?.end(`${JSON.stringify(request)}\n`, 'utf8');
    } catch (error) {
      warnings.push(`failed to write the resolver request: ${error instanceof Error ? error.message : String(error)}`);
      finish('unavailable', ['process_error']);
    }
  });
}

/** A disposable trusted temp directory for running the resolver. */
export async function makeResolverWorkspace(): Promise<string> {
  return fs.mkdtemp(path.join(os.tmpdir(), 'shannon-symbol-'));
}

export async function removeResolverWorkspace(dir: string): Promise<void> {
  await fs.rm(dir, { recursive: true, force: true }).catch(() => undefined);
}
