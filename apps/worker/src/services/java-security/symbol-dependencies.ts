// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * Offline dependency-JAR collection for the symbol resolver (§4.2).
 *
 * Nothing here builds the target: `.jar` files already inside the scanned tree are used directly, and
 * GAVs are read out of `pom.xml`/`build.gradle` only to locate an *already present* copy in the local
 * `~/.m2` or `~/.gradle` caches. XML parsing never expands DTDs, entities or network references, and
 * Groovy/Kotlin build logic is never executed. Missing or conflicting dependencies are recorded, not
 * guessed.
 */

import { createHash } from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

export interface DependencyCollectOptions {
  readonly maxJars: number;
  readonly excludedDirs: readonly string[];
  /** Cache roots; defaults to the current user's `~/.m2` and `~/.gradle` caches. */
  readonly homeDir?: string;
  /** Wall-clock budget; dependency enumeration counts toward the snapshot's symbol budget. */
  readonly timeoutMs?: number;
}

export interface DependencyCollection {
  /** Absolute, sorted, SHA-256-deduplicated JAR paths handed to the resolver. */
  readonly jars: readonly string[];
  readonly jarHashes: readonly { readonly path: string; readonly sha256: string }[];
  /** Accepted JAR count. */
  readonly used: number;
  /** Recognised-but-missing dependency coordinates. */
  readonly missing: number;
  /** Coordinates with more than one distinct candidate; neither was selected. */
  readonly conflicts: number;
  readonly warnings: readonly string[];
}

function slash(relPath: string): string {
  return relPath.split(path.sep).join('/');
}

async function sha256File(filePath: string): Promise<string | undefined> {
  try {
    return createHash('sha256')
      .update(await fs.readFile(filePath))
      .digest('hex');
  } catch {
    return undefined;
  }
}

interface WalkState {
  readonly jars: string[];
  readonly poms: string[];
  readonly gradles: string[];
  readonly excluded: readonly string[];
  truncated: boolean;
  readonly deadline: number;
}

async function walkDir(dir: string, state: WalkState, depth: number): Promise<void> {
  if (depth > 24 || Date.now() > state.deadline) {
    state.truncated = true;
    return;
  }
  let dirents: import('node:fs').Dirent[];
  try {
    dirents = await fs.readdir(dir, { withFileTypes: true });
  } catch {
    return;
  }
  for (const dirent of dirents) {
    if (dirent.isSymbolicLink()) continue;
    const abs = path.join(dir, dirent.name);
    if (dirent.isDirectory()) {
      if (state.excluded.includes(dirent.name)) continue;
      await walkDir(abs, state, depth + 1);
      continue;
    }
    if (!dirent.isFile()) continue;
    const lower = dirent.name.toLowerCase();
    if (lower.endsWith('.jar')) state.jars.push(abs);
    else if (lower === 'pom.xml') state.poms.push(abs);
    else if (lower === 'build.gradle' || lower === 'build.gradle.kts') state.gradles.push(abs);
  }
}

// --- POM parsing (no DTD/entity/network) ---------------------------------------------------

function stripDoctypeAndEntities(xml: string): string {
  return xml.replace(/<!DOCTYPE[^>[]*(\[[\s\S]*?\])?[^>]*>/gi, '').replace(/<!ENTITY[\s\S]*?>/gi, '');
}

function decodeBasicEntities(value: string): string {
  return value
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&amp;/g, '&')
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'");
}

function extractTag(block: string, tag: string): string | undefined {
  const match = block.match(new RegExp(`<${tag}[^>]*>([\\s\\S]*?)</${tag}>`, 'i'));
  return match?.[1] !== undefined ? decodeBasicEntities(match[1].trim()) : undefined;
}

function parseProperties(xml: string): Record<string, string> {
  const props: Record<string, string> = {};
  const block = xml.match(/<properties>([\s\S]*?)<\/properties>/i)?.[1];
  if (block === undefined) return props;
  const re = /<([a-zA-Z0-9_.-]+)>([\s\S]*?)<\/\1>/g;
  for (const match of block.matchAll(re)) {
    const key = match[1];
    const value = match[2];
    if (key !== undefined && value !== undefined) props[key] = decodeBasicEntities(value.trim());
  }
  // Common implicit project properties that can be resolved without the parent POM.
  const groupId = extractTag(xml, 'groupId');
  const version = extractTag(xml.split('<dependencies>')[0] ?? xml, 'version');
  if (groupId !== undefined) props['project.groupId'] = groupId;
  if (version !== undefined) props['project.version'] = version;
  return props;
}

function resolveProperties(text: string, props: Record<string, string>): string | undefined {
  let result = text;
  for (let i = 0; i < 8; i += 1) {
    const before = result;
    result = result.replace(/\$\{([^}]+)\}/g, (whole, name: string) => props[name] ?? whole);
    if (result === before) break;
  }
  return result.includes('${') ? undefined : result;
}

interface Gav {
  readonly group: string;
  readonly artifact: string;
  readonly version: string;
  readonly classifier?: string;
  readonly type: string;
}

function dependencyBlocks(xml: string): string[] {
  const blocks: string[] = [];
  const re = /<dependency>([\s\S]*?)<\/dependency>/gi;
  for (const match of xml.matchAll(re)) {
    const body = match[1];
    if (body !== undefined && body.includes('<dependencyManagement>') === false) blocks.push(body);
  }
  return blocks;
}

function parseGavs(xml: string): { readonly gavs: readonly Gav[]; readonly missing: number } {
  const cleaned = stripDoctypeAndEntities(xml);
  const props = parseProperties(cleaned);
  const gavs: Gav[] = [];
  let missing = 0;
  for (const block of dependencyBlocks(cleaned)) {
    const groupRaw = extractTag(block, 'groupId');
    const artifactRaw = extractTag(block, 'artifactId');
    const versionRaw = extractTag(block, 'version');
    const classifierRaw = extractTag(block, 'classifier');
    const typeRaw = extractTag(block, 'type');
    const scope = extractTag(block, 'scope');
    if (scope === 'system' || scope === 'import') continue;
    if (groupRaw === undefined || artifactRaw === undefined || versionRaw === undefined) {
      missing += 1;
      continue;
    }
    const group = resolveProperties(groupRaw, props);
    const artifact = resolveProperties(artifactRaw, props);
    const version = resolveProperties(versionRaw, props);
    const classifier = classifierRaw !== undefined ? resolveProperties(classifierRaw, props) : undefined;
    if (group === undefined || artifact === undefined || version === undefined || classifier === 'undefined') {
      missing += 1;
      continue;
    }
    gavs.push({
      group,
      artifact,
      version,
      ...(classifier !== undefined && classifier !== 'undefined' && { classifier }),
      type: typeRaw ?? 'jar',
    });
  }
  return { gavs, missing };
}

const GRADLE_DEP_RE =
  /(?:implementation|api|compileOnly|runtimeOnly|annotationProcessor|testImplementation)\s*[('"]\s*([\w.-]+):([\w.-]+):([\w.-]+)/g;

function parseGradleGavs(text: string): Gav[] {
  const gavs: Gav[] = [];
  for (const match of text.matchAll(GRADLE_DEP_RE)) {
    const group = match[1];
    const artifact = match[2];
    const version = match[3];
    if (group === undefined || artifact === undefined || version === undefined) continue;
    gavs.push({ group, artifact, version, type: 'jar' });
  }
  return gavs;
}

// --- Local cache lookup --------------------------------------------------------------------

async function listDir(dir: string): Promise<string[]> {
  try {
    return await fs.readdir(dir);
  } catch {
    return [];
  }
}

async function findM2Jar(home: string, gav: Gav): Promise<string | undefined> {
  const base = path.join(home, '.m2', 'repository', ...gav.group.split('.'), gav.artifact, gav.version);
  const suffix = gav.classifier !== undefined ? `-${gav.classifier}` : '';
  const expected = `${gav.artifact}-${gav.version}${suffix}.${gav.type}`;
  const entries = await listDir(base);
  if (entries.includes(expected)) return path.join(base, expected);
  const fallback = entries.find((name) => name.endsWith(`.${gav.type}`) && name.startsWith(`${gav.artifact}-`));
  return fallback !== undefined ? path.join(base, fallback) : undefined;
}

async function findGradleJar(home: string, gav: Gav): Promise<string | undefined> {
  const base = path.join(home, '.gradle', 'caches', 'modules-2', 'files-2.1', gav.group, gav.artifact, gav.version);
  const hashes = await listDir(base);
  const suffix = gav.classifier !== undefined ? `-${gav.classifier}` : '';
  const expected = `${gav.artifact}-${gav.version}${suffix}.${gav.type}`;
  for (const hash of hashes) {
    const entries = await listDir(path.join(base, hash));
    if (entries.includes(expected)) return path.join(base, hash, expected);
  }
  return undefined;
}

async function resolveGav(home: string, gav: Gav): Promise<string | undefined> {
  return (await findM2Jar(home, gav)) ?? (await findGradleJar(home, gav));
}

/**
 * Collect the JARs the resolver may use as a type pool. Priority: JARs already in the scanned tree,
 * then GAVs resolvable from the local Maven/Gradle caches. Conflicts and truncation are reported.
 */
export async function collectDependencyJars(
  sourceDir: string,
  options: DependencyCollectOptions,
): Promise<DependencyCollection> {
  const warnings: string[] = [];
  const home = options.homeDir ?? os.homedir();
  const deadline = Date.now() + (options.timeoutMs ?? 30_000);
  const state: WalkState = {
    jars: [],
    poms: [],
    gradles: [],
    excluded: options.excludedDirs,
    truncated: false,
    deadline,
  };
  await walkDir(sourceDir, state, 0);
  if (state.truncated)
    warnings.push('dependency scan reached its depth or time budget; dependency coverage is partial');
  void slash;

  const candidates: { path: string; sha256: string; coordinate?: string }[] = [];
  const seenHashes = new Set<string>();

  const addCandidate = async (abs: string, coordinate?: string): Promise<void> => {
    const sha = await sha256File(abs);
    if (sha === undefined || seenHashes.has(sha)) return;
    seenHashes.add(sha);
    candidates.push({ path: abs, sha256: sha, ...(coordinate !== undefined && { coordinate }) });
  };

  // 1. JARs already present in the scanned tree.
  for (const jar of [...state.jars].sort()) await addCandidate(jar);

  // 2./3. Recognised coordinates resolved from the local caches.
  let missing = 0;
  const gavList: Gav[] = [];
  for (const pom of [...state.poms].sort()) {
    try {
      const xml = await fs.readFile(pom, 'utf8');
      const parsed = parseGavs(xml);
      gavList.push(...parsed.gavs);
      missing += parsed.missing;
    } catch {
      warnings.push(`could not read ${slash(path.relative(sourceDir, pom))}`);
    }
  }
  for (const gradle of [...state.gradles].sort()) {
    try {
      gavList.push(...parseGradleGavs(await fs.readFile(gradle, 'utf8')));
    } catch {
      // A build file we cannot read simply contributes no coordinates.
    }
  }

  const byCoordinate = new Map<string, string[]>();
  for (const gav of gavList) {
    const coordinate = `${gav.group}:${gav.artifact}:${gav.version}${gav.classifier !== undefined ? `:${gav.classifier}` : ''}`;
    const resolved = await resolveGav(home, gav);
    if (resolved === undefined) {
      missing += 1;
      continue;
    }
    const key = `${gav.group}:${gav.artifact}`;
    const bucket = byCoordinate.get(key) ?? [];
    if (!bucket.includes(resolved)) bucket.push(resolved);
    byCoordinate.set(key, bucket);
    await addCandidate(resolved, coordinate);
  }

  // 4. Conflict detection: the same artifact with different content is skipped, never guessed.
  let conflicts = 0;
  const conflictedPaths = new Set<string>();
  for (const [coordinate, paths] of byCoordinate) {
    if (paths.length <= 1) continue;
    const hashes = new Set<string>();
    for (const p of paths) {
      const sha = await sha256File(p);
      if (sha !== undefined) hashes.add(sha);
    }
    if (hashes.size > 1) {
      conflicts += 1;
      warnings.push(
        `dependency conflict for ${coordinate}: ${paths.length} candidate JARs with differing content were skipped`,
      );
      for (const p of paths) conflictedPaths.add(p);
    }
  }

  const accepted = candidates.filter((candidate) => !conflictedPaths.has(candidate.path));
  const sorted = accepted.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  const limited = sorted.slice(0, options.maxJars);
  if (sorted.length > options.maxJars) {
    warnings.push(
      `dependency JAR count ${sorted.length} exceeds the ${options.maxJars} limit; the remainder is ignored`,
    );
  }

  return {
    jars: limited.map((entry) => entry.path),
    jarHashes: limited.map((entry) => ({ path: entry.path, sha256: entry.sha256 })),
    used: limited.length,
    missing,
    conflicts,
    warnings,
  };
}
