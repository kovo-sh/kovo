/**
 * Run-shared plane surface facts of the production coding swarm (C44 cutover): the ONE place the swarm's raw surface
 * lives for every session, black-box and white-box alike (`/kovo-shared`, read-only in every workspace; host-only
 * `<scratch>/shared` without one — `run-artifacts.ts`).
 *
 *   - `observed-surface.jsonl`: the raw observed runtime surface (broker wire templates, projected `/surface/`
 *     templates, live role denials), one JSON object per line, published atomically by every session opening (the
 *     Coordinator and each worker publish the same host facts; the newest snapshot wins, never a merge);
 *   - `wire-index.jsonl` + `bundles/`: appended / archived live by every worker's `kovo.browser` /
 *     `kovo.fetchPageBundles` rounds (`har-scratch-sink.ts`, `prove-shared-plane.ts`); this module only counts frames;
 *   - `repo-tree.md` (+ `repo-files.txt` when the live seam seeded it): the `$0` repo topology digest
 *     (`discovery/repo-topology.ts`) the surface port serves; published into the plane when absent so both runtimes
 *     cite one path;
 *   - `sink-hypotheses.jsonl` + `source-modules.jsonl`: the hosted runtime's already-projected `$0` static layers
 *     (route-bound sink leads, ranked source modules), one record per line (`publishPlaneJsonl`);
 *   - `probe-coverage.jsonl`: deduplicated `(method, pathTemplate, persona, statusBucket)` lines appended after every
 *     worker's `kovo-run` explore round (`appendProbeCoverage`), bounded by `PROBE_COVERAGE_PLANE_MAX_BYTES`.
 *
 * Inline renders are bounded by physical byte shares only (head-first, omissions counted and pointed at the full doc).
 */
import { readFile } from 'node:fs/promises'
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { detectOperationProtocol } from '../../core/coverage/obligation-priority.ts'
import type { KovoScanRuntime } from '../../core/ports/kovo-scan-runtime.ts'
import { REPO_TREE_DOC } from '../../discovery/repo-topology.ts'
import {
  mkdirShared,
  SHARED_FILE_MODE,
  writeFileAtomic,
} from '../../core/scratch/shared-plane-files.ts'
import type { ObservedSurfaceLine } from './coordinator-prompts.ts'
import type { RunSharedPlane } from './run-artifacts.ts'
import { SHARED_PLANE_README_FILE } from './shared-plane-readme.ts'
import { PROBE_COVERAGE_PLANE_MAX_BYTES } from '../../run-safety-budgets.ts'

/** Plane file holding the raw observed runtime surface. */
export const OBSERVED_SURFACE_FILE = 'observed-surface.jsonl'

/** Raw observed runtime surface lines: broker wire templates, projected `/surface/` templates, role denials. */
export function observedSurfaceLines(
  rt: Pick<KovoScanRuntime, 'vault' | 'surface'>,
): ObservedSurfaceLine[] {
  const snapshot = rt.surface.read()
  const op = (source: string, t: { readonly pathTemplate: string; readonly opId?: string }) => ({
    protocol: detectOperationProtocol(t.pathTemplate, t.opId),
    record: { source, ...t },
  })
  return [
    ...rt.vault.listTemplates().map(t => op('wire', t)),
    ...(snapshot?.templates ?? []).map(t => op('surface', t)),
    ...(snapshot?.roleDenials ?? []).map(d => ({
      protocol: detectOperationProtocol(d.path),
      record: { source: 'role_denial', ...d },
    })),
  ]
}

/** The model-visible path of a plane file. */
export function planePath(plane: RunSharedPlane, file: string): string {
  return join(plane.mountedAt, file)
}

/** Atomically publish the observed surface into the plane; returns its model-visible path. */
export function publishObservedSurface(
  plane: RunSharedPlane,
  lines: readonly ObservedSurfaceLine[],
): string {
  mkdirShared(plane.hostDir)
  const body = lines.map(l => `${JSON.stringify({ protocol: l.protocol, ...l.record })}\n`).join('')
  writeFileAtomic(join(plane.hostDir, OBSERVED_SURFACE_FILE), body, SHARED_FILE_MODE)
  return planePath(plane, OBSERVED_SURFACE_FILE)
}

/** Publish the repo topology digest into the plane unless the live seam already seeded it; returns its shown path. */
export function publishRepoTree(plane: RunSharedPlane, repoTree: string): string {
  const host = join(plane.hostDir, REPO_TREE_DOC)
  if (!existsSync(host)) {
    mkdirShared(plane.hostDir)
    writeFileAtomic(host, repoTree, SHARED_FILE_MODE)
  }
  return planePath(plane, REPO_TREE_DOC)
}

/**
 * Atomically publish one host-computed JSONL doc (one JSON object per line) into the plane's host dir, so the
 * Coordinator and every worker read the same `/kovo-shared/<file>` (read-only mount). Returns the line count.
 */
export function publishPlaneJsonl(
  sharedHostDir: string,
  file: string,
  records: readonly unknown[],
): number {
  mkdirShared(sharedHostDir)
  const body = records.map(r => `${JSON.stringify(r)}\n`).join('')
  writeFileAtomic(join(sharedHostDir, file), body, SHARED_FILE_MODE)
  return records.length
}

/** Plane file holding the run's deduplicated explore probe coverage. */
export const PROBE_COVERAGE_FILE = 'probe-coverage.jsonl'

/**
 * One probe-coverage line. Secret-free by construction: the method, the id-folded / query-stripped path template, the
 * persona NAME (never its credential) and the status class; every field is already model-visible in the `[r<N>]` table.
 */
export interface ProbeCoverageRecord {
  readonly method: string
  readonly pathTemplate: string
  readonly persona: string
  readonly statusBucket: string
}

/**
 * Append the records not already in `probe-coverage.jsonl` (deduplicated against the file itself, so every worker of
 * the run shares one set without per-run host state). Synchronous read + umask-immune atomic rewrite (mode 0644 for
 * the container uid), so concurrent in-process workers never lose a line. Lines past `PROBE_COVERAGE_PLANE_MAX_BYTES`
 * are dropped and returned as `dropped` for the caller's truncation counter.
 */
export function appendProbeCoverage(
  plane: RunSharedPlane,
  records: readonly ProbeCoverageRecord[],
): { readonly appended: number; readonly dropped: number } {
  const host = join(plane.hostDir, PROBE_COVERAGE_FILE)
  let body = ''
  try {
    body = readFileSync(host, 'utf8')
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== 'ENOENT') throw err // first append of the run: start empty
  }
  const seen = new Set(body.split('\n'))
  let bytes = Buffer.byteLength(body, 'utf8')
  let appended = 0
  let dropped = 0
  for (const r of records) {
    const line = JSON.stringify({
      method: r.method,
      pathTemplate: r.pathTemplate,
      persona: r.persona,
      statusBucket: r.statusBucket,
    })
    if (seen.has(line)) continue
    const lineBytes = Buffer.byteLength(line, 'utf8') + 1
    if (bytes + lineBytes > PROBE_COVERAGE_PLANE_MAX_BYTES) {
      dropped += 1
      continue
    }
    seen.add(line)
    body += `${line}\n`
    bytes += lineBytes
    appended += 1
  }
  if (appended > 0) {
    mkdirShared(plane.hostDir)
    writeFileAtomic(host, body, SHARED_FILE_MODE)
  }
  return { appended, dropped }
}

/** Raw frame count of the given wire-index files (non-empty lines; a file no worker appended yet counts 0). */
export async function countWireIndexFrames(files: readonly string[]): Promise<number> {
  let frames = 0
  for (const file of files) {
    let text: string
    try {
      text = await readFile(file, 'utf8')
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') continue // no worker browsed yet
      throw err
    }
    for (const raw of text.split('\n')) if (raw.trim() !== '') frames += 1
  }
  return frames
}

/** One raw fact line naming the plane and the entries it holds right now (sorted; directories end in `/`). */
export function renderSharedPlaneFacts(plane: RunSharedPlane): string {
  let entries: string[] = []
  if (existsSync(plane.hostDir)) {
    entries = readdirSync(plane.hostDir, { withFileTypes: true })
      .filter(e => !e.name.endsWith('.tmp'))
      .map(e => (e.isDirectory() ? `${e.name}/` : e.name))
      .sort()
  }
  return (
    `Run-shared plane (read-only, the same for every worker): ${plane.mountedAt} — ` +
    `${entries.length > 0 ? entries.join(', ') : 'empty so far'}; workers' kovo.browser / ` +
    'kovo.fetchPageBundles rounds append wire-index.jsonl and archive bundles/ there as they probe; every kovo-run ' +
    `explore round appends its (method, pathTemplate, persona, statusBucket) lines to ${PROBE_COVERAGE_FILE}; ` +
    `${SHARED_PLANE_README_FILE} documents every file's schema with a jq one-liner.`
  )
}

/**
 * Render `text` head-first within `maxBytes` (whole lines; the head of a digest carries its summary). A cut keeps one
 * omission marker naming the dropped line count and `hint`; zero item-count caps.
 */
export function renderHeadWithinBytes(
  text: string,
  maxBytes: number,
  hint: string,
): { readonly text: string; readonly omitted: number } {
  const lines = text.trimEnd().split('\n')
  if (Buffer.byteLength(lines.join('\n'), 'utf8') <= maxBytes)
    return { text: lines.join('\n'), omitted: 0 }
  const markerReserve = Buffer.byteLength(`\n… [${lines.length} line(s) omitted — ${hint}]`, 'utf8')
  const budget = Math.max(0, maxBytes - markerReserve)
  const kept: string[] = []
  let used = 0
  for (const line of lines) {
    const bytes = Buffer.byteLength(line, 'utf8') + (kept.length > 0 ? 1 : 0)
    if (used + bytes > budget) break
    kept.push(line)
    used += bytes
  }
  const omitted = lines.length - kept.length
  const marker = `… [${omitted} line(s) omitted — ${hint}]`
  return { text: kept.length > 0 ? `${kept.join('\n')}\n${marker}` : marker, omitted }
}
