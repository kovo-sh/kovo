/**
 * Prompt Path Preflight for kovo-dispatch (zero-LLM, pure + hermetic).
 *
 * Briefs often cite repo files by a stale or guessed path (`src/server/verify/receipt/proof-receipt.ts`
 * when the file is `src/server/proof-receipt.ts`), and workers then burn turns hunting for it. Before a
 * worker spawns, every backticked repo-relative path (`src/`, `scripts/`, `tests/`, `packages/`) is checked
 * against the files tracked at HEAD; each missing one whose basename uniquely (or closely) matches a
 * tracked file gets a `cited -> actual` line in an appended `## Path Preflight Notes` section (<= 15
 * entries). Globs and paths explicitly marked new/created are skipped; all-paths-exist is a zero-op.
 */

import { spawnSync } from 'node:child_process'
import type { SpawnSyncOptionsWithStringEncoding, SpawnSyncReturns } from 'node:child_process'
import { basename, dirname, extname } from 'node:path'
import { formatGateOverrideChecklist } from './gate-override.mts'
import { formatStopMarkerChecklist } from './no-commits-outcome.mts'

/** One backticked repo path cited in a brief, with the brief line it came from. */
export interface CitedPath {
  path: string
  line: string
  isNew: boolean
}

/** Basename / stem indexes over the files tracked at HEAD (built once per tracked-file list). */
export interface TrackedIndex {
  files: Set<string>
  dirs: Set<string>
  byBase: Map<string, string[]>
  byStem: Map<string, string[]>
}

/** One `cited -> actual` correction appended to the brief. */
export interface PreflightNote {
  cited: string
  actual: string
}

/** Injected `spawnSync` (string-encoded) used to list tracked files. */
export type SpawnSyncText = (
  command: string,
  args: readonly string[],
  options: SpawnSyncOptionsWithStringEncoding,
) => Pick<SpawnSyncReturns<string>, 'status' | 'stdout'> &
  Partial<Pick<SpawnSyncReturns<string>, 'stderr' | 'signal' | 'error'>>

export const PREFLIGHT_HEADING = '## Path Preflight Notes'
/** Notes appended to one worker brief (prompt-render budget; the tail is never a work/recall cut). */
// kovo-cap: render:lane=path-preflight-notes
export const MAX_PREFLIGHT_NOTES: number = 15
const ROOT_RE = /^(?:src|scripts|tests|packages)\/[A-Za-z0-9._@+\-/[\]()]+$/
const NEW_MARK_RE = /\b(?:new|create[sd]?|creating)\b/i
const TRAILING_RE = /(?::\d+(?:[:-]\d+)?|[.,;:)]+)$/

/** Backticked repo-relative file paths cited in `prompt` -> [{ path, line }] (deduped, globs dropped). */
export function extractCitedPaths(prompt: string): CitedPath[] {
  const out = new Map<string, CitedPath>()
  for (const line of String(prompt).split('\n')) {
    for (const m of line.matchAll(/`([^`\n]+)`/g)) {
      for (let tok of m[1].split(/\s+/)) {
        tok = tok.replace(/^['"(]+/, '').replace(/['"]+$/, '')
        while (TRAILING_RE.test(tok)) tok = tok.replace(TRAILING_RE, '')
        if (!ROOT_RE.test(tok) || tok.includes('*') || tok.includes('..')) continue
        const isNew = NEW_MARK_RE.test(line)
        const prev = out.get(tok)
        out.set(tok, { path: tok, line, isNew: Boolean(prev?.isNew || isNew) })
      }
    }
  }
  return [...out.values()]
}

const segments = (p: string): string[] =>
  dirname(p)
    .split('/')
    .filter(s => s && s !== '.')
const stem = (p: string): string => basename(p, extname(p))

/** Shared directory segments (order-free) between two paths. */
function closeness(a: string, b: string): number {
  const sb = new Set(segments(b))
  return segments(a).filter(s => sb.has(s)).length
}

/** Pick the single best candidate (unique, or uniquely closest by shared dir segments); else null. */
function pickClosest(cited: string, candidates: readonly string[]): string | null {
  if (candidates.length === 1) return candidates[0]
  if (candidates.length === 0) return null
  const scored = candidates.map(c => ({ c, s: closeness(cited, c) })).sort((x, y) => y.s - x.s)
  return scored[0].s > 0 && scored[0].s > scored[1].s ? scored[0].c : null
}

/** Build basename + stem indexes once per tracked-file list. */
export function indexTrackedFiles(tracked: readonly string[]): TrackedIndex {
  const files = new Set(tracked)
  const dirs = new Set<string>()
  const byBase = new Map<string, string[]>()
  const byStem = new Map<string, string[]>()
  for (const f of tracked) {
    for (let d = dirname(f); d && d !== '.'; d = dirname(d)) dirs.add(d)
    const push = (m: Map<string, string[]>, k: string) => {
      const list = m.get(k)
      if (list) list.push(f)
      else m.set(k, [f])
    }
    push(byBase, basename(f))
    push(byStem, `${dirname(f).split('/')[0]}:${stem(f)}`)
  }
  return { files, dirs, byBase, byStem }
}

/** `cited` -> the tracked file it most likely means, or null (exists / unknown / ambiguous). */
export function resolveCitedPath(cited: string, index: TrackedIndex): string | null {
  const clean = cited.replace(/\/+$/, '')
  if (index.files.has(clean) || index.dirs.has(clean)) return null
  if (cited.endsWith('/')) return null
  const byBase = pickClosest(clean, index.byBase.get(basename(clean)) ?? [])
  if (byBase) return byBase
  // Same root + stem, different extension (`.ts` cited, `.mjs` tracked).
  return pickClosest(clean, index.byStem.get(`${clean.split('/')[0]}:${stem(clean)}`) ?? [])
}

/** [{ cited, actual }] for every resolvable missing citation (capped at MAX_PREFLIGHT_NOTES). */
export function preflightPromptPaths(
  prompt: string,
  tracked: readonly string[] | TrackedIndex | null | undefined,
): PreflightNote[] {
  if (!tracked) return []
  const index = isTrackedIndex(tracked) ? tracked : indexTrackedFiles(tracked)
  if (index.files.size === 0) return []
  const notes: PreflightNote[] = []
  for (const { path, isNew } of extractCitedPaths(prompt)) {
    if (isNew) continue
    const actual = resolveCitedPath(path, index)
    if (actual && actual !== path) notes.push({ cited: path, actual })
    if (notes.length >= MAX_PREFLIGHT_NOTES) break
  }
  return notes
}

function isTrackedIndex(tracked: readonly string[] | TrackedIndex): tracked is TrackedIndex {
  return !Array.isArray(tracked) && (tracked as TrackedIndex).files instanceof Set
}

/** The appended section text ('' when there is nothing to note). */
export function formatPreflightNotes(notes: readonly PreflightNote[]): string {
  if (notes.length === 0) return ''
  const lines = notes.map(n => `- \`${n.cited}\` -> \`${n.actual}\``)
  return [
    PREFLIGHT_HEADING,
    'Cited paths not tracked at HEAD, with the tracked file they most likely mean:',
    ...lines,
  ].join('\n')
}

/** `{ prompt, notes }`: prompt with the notes section appended (unchanged when there are none). */
export function applyPathPreflight(
  prompt: string,
  tracked: readonly string[] | TrackedIndex | null | undefined,
): { prompt: string; notes: PreflightNote[] } {
  if (String(prompt).includes(PREFLIGHT_HEADING)) return { prompt, notes: [] }
  const notes = preflightPromptPaths(prompt, tracked)
  if (notes.length === 0) return { prompt, notes }
  const sep = prompt.endsWith('\n') ? '\n' : '\n\n'
  return { prompt: `${prompt}${sep}${formatPreflightNotes(notes)}\n`, notes }
}

/** Files tracked at HEAD in `repoRoot` ([] when git fails: the preflight degrades to a zero-op). */
export function listTrackedFiles(repoRoot: string, spawn: SpawnSyncText = spawnSync): string[] {
  const r = spawn('git', ['-C', repoRoot, 'ls-tree', '-r', '--name-only', 'HEAD'], {
    encoding: 'utf8',
    maxBuffer: 64 << 20,
  })
  if (r.status !== 0 || typeof r.stdout !== 'string') return []
  return r.stdout.split('\n').filter(Boolean)
}

// ---------------------------------------------------------------------------------------------------------------
// Cutover unwired deferral + worker pre-exit checks (COORD-AUTOMATION-UPGRADES: c).
//
// A dispatcher-run `worker-gate.sh --preflight` against a non-main `--target-branch` (a Wave-0/1 cutover
// integration branch) defers the `check-unwired` ratchet: intra-cutover exports are wired by sibling streams
// that land on the same branch. The gate honors the deferral ONLY under `--preflight`, outside merge gates, and
// never against a `main` base — so `merge-stream.sh` (every main merge, and `--promote-main`'s single merge of
// the integration branch) always enforces the strict 0-new-unwired ratchet.
// ---------------------------------------------------------------------------------------------------------------

/** `worker-gate.sh --preflight` flag that defers the unwired-export ratchet (env twin: `DEFER_UNWIRED_ENV=1`). */
export const DEFER_UNWIRED_FLAG = '--defer-unwired'
export const DEFER_UNWIRED_ENV = 'KOVO_GATE_DEFER_UNWIRED'
/** Refs that name main (mirrored by worker-gate.sh's `DEFER_UNWIRED_MAIN_RE`). */
const MAIN_REF_RE = /^(?:refs\/heads\/|refs\/remotes\/origin\/|origin\/)?main$/

/** True iff a preflight landing on `targetBranch` may defer check-unwired: a named, non-main integration ref. */
export function deferUnwiredForTarget(targetBranch: string | null | undefined): boolean {
  const ref = String(targetBranch ?? '').trim()
  return ref !== '' && !MAIN_REF_RE.test(ref)
}

/** The gate env with the deferral set ('1') or REMOVED (so an ambient value never defers a main-targeted gate). */
export function withUnwiredDeferEnv(
  env: Record<string, string | undefined>,
  defer: boolean,
): Record<string, string | undefined> {
  const out = { ...env }
  if (defer) out[DEFER_UNWIRED_ENV] = '1'
  else delete out[DEFER_UNWIRED_ENV]
  return out
}

export const PRE_EXIT_HEADING =
  '## Pre-exit checks (before you exit; auto-injected by scripts/dispatch-worker.mjs)'

/** The concise pre-exit checklist appended to every implement worker's velocity preamble. */
export function formatPreExitChecklist(): string {
  return [
    PRE_EXIT_HEADING,
    '- Unwired exports: every new export needs a live production caller — `node scripts/check-unwired.ts` must ' +
      `pass. Only the dispatcher's preflight for a non-main \`--target-branch\` (cutover) defers it ` +
      `(\`${DEFER_UNWIRED_FLAG}\`); \`--promote-main\` and every main merge enforce it strictly.`,
    formatStopMarkerChecklist(),
    formatGateOverrideChecklist(),
  ].join('\n')
}
