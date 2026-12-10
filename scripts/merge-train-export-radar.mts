#!/usr/bin/env node
/**
 * Merge-train export radar: after a landing moves main `<before>` -> `<after>`, find every exported symbol of a
 * changed `src/**` / `worker/**` TS module that the landing removed (deleted file, removed or renamed export),
 * then flag every OTHER in-flight branch whose diff vs its merge-base newly imports one of them — the branch
 * would only fail at merge time (`TS2305 ... has no exported member`). Advisory only: it never dispatches a
 * repair (the orphan sweeper / merge-ops owns that) and never blocks landing (merge-train-land.mts spawns it
 * detached after a MERGED landing).
 *
 * In-flight branches: merge-train queue tickets (queued / in_flight / failed) + live dispatcher worktrees from
 * the worker registry (scanned in their working tree, so uncommitted WIP counts). Exports and imports come
 * from the TypeScript compiler API (scripts/lib/export-radar-ast.mts) with real TS module resolution.
 *
 * Usage: node scripts/merge-train-export-radar.mts --before <sha> --after <sha> [--repo <dir>]
 * Output (state dir = $KOVO_STATE_DIR, default ~/.config/kovo):
 *   <state>/merge-logs/export-radar.log   `EXPORT_RADAR branch=<b> symbol=<file>::<name> removedBy=<sha>`
 *                                         (+ `EXPORT_RADAR_ERROR ...` lines; errors are never silent)
 *   <state>/export-radar.jsonl            one `kovo.export-radar/v1` record per hit / error
 * Exit: 0 scanned (hits or not), 1 fatal error (recorded), 2 usage.
 */
import { spawnSync } from 'node:child_process'
import { appendFileSync, existsSync, mkdirSync, readFileSync, statSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { parseArgs } from 'node:util'
import type ts from 'typescript'
import {
  importRefs,
  makeResolver,
  moduleExports,
  radarCompilerOptions,
  type Resolver,
} from './lib/export-radar-ast.mts'
import { envLayoutPath } from './lib/kovo-paths.mts'
import { queuePath, readQueue } from './lib/merge-train-queue.mjs'

export const EXPORT_RADAR_SCHEMA = 'kovo.export-radar/v1'
/** Queue ticket states that are still headed for main (landed tickets are done). */
const IN_FLIGHT_STATES: ReadonlySet<string> = new Set(['queued', 'in_flight', 'failed'])
const EXPORTER_ROOTS = ['src', 'worker'] as const
const EXPORTER_EXT = /\.(?:ts|tsx|mts|cts)$/
const IMPORTER_EXT = /\.(?:ts|tsx|mts|cts|js|jsx|mjs|cjs)$/
/** OOM ceiling for one git stdout (`ls-tree -r` of the whole repo / one blob); a larger one fails the scan loudly. */
const GIT_STDOUT_MAX_BYTES = 256 * 1024 * 1024

type Env = Record<string, string | undefined>

export type RadarHit = {
  readonly branch: string
  readonly symbol: string
  readonly file: string
  readonly name: string
  readonly importer: string
  readonly source: 'queue' | 'worktree'
}

export type RadarResult = {
  readonly removed: readonly string[]
  readonly scanned: readonly string[]
  readonly hits: readonly RadarHit[]
  readonly errors: readonly { readonly branch: string | null; readonly reason: string }[]
}

/** A branch to scan: a committed tip (queue ticket) or a live worktree (working tree incl. untracked). */
type Target =
  | { readonly kind: 'commit'; readonly branch: string; readonly sha: string }
  | { readonly kind: 'worktree'; readonly branch: string; readonly dir: string }

class GitError extends Error {}

function git(cwd: string, args: readonly string[]): string {
  const r = spawnSync('git', args, { cwd, encoding: 'utf8', maxBuffer: GIT_STDOUT_MAX_BYTES })
  if (r.status !== 0) {
    const why = r.error?.message ?? (r.stderr.trim() || `exit ${r.status}`)
    throw new GitError(`git ${args.join(' ')}: ${why}`)
  }
  return r.stdout
}

const lines = (s: string): string[] => s.split('\n').filter(Boolean)

/** File text at `<rev>:<path>`, or null when the path does not exist in that tree. */
function showOrNull(cwd: string, rev: string, path: string): string | null {
  const r = spawnSync('git', ['cat-file', '-p', `${rev}:${path}`], {
    cwd,
    encoding: 'utf8',
    maxBuffer: GIT_STDOUT_MAX_BYTES,
  })
  return r.status === 0 ? r.stdout : null
}

function treeFiles(repo: string, rev: string): Set<string> {
  return new Set(lines(git(repo, ['ls-tree', '-r', '--name-only', rev])))
}

/** Exported names of `file` in tree `rev`, following `export * from` through the same tree (cycle-safe). */
function exportsAt(
  repo: string,
  rev: string,
  resolver: Resolver,
  file: string,
  seen: Set<string> = new Set(),
): Set<string> {
  const out = new Set<string>()
  if (seen.has(file)) return out
  seen.add(file)
  const text = showOrNull(repo, rev, file)
  if (text === null) return out
  const mod = moduleExports(text, file)
  for (const n of mod.names) out.add(n)
  for (const spec of mod.starSpecs) {
    const target = resolver(spec, file)
    if (target === null) continue
    for (const n of exportsAt(repo, rev, resolver, target, seen)) if (n !== 'default') out.add(n)
  }
  return out
}

function compilerOptionsAt(repo: string, rev: string): ts.CompilerOptions {
  return radarCompilerOptions(showOrNull(repo, rev, 'tsconfig.json'))
}

/** `<file>::<name>` keys exported at `before` but no longer at `after` (deleted / renamed files included). */
export function removedExports(repo: string, before: string, after: string): string[] {
  const changed = lines(
    git(repo, ['diff', '--name-status', '--no-renames', before, after, '--', ...EXPORTER_ROOTS]),
  )
  const beforeResolver = makeResolver(treeFiles(repo, before), compilerOptionsAt(repo, before))
  const afterResolver = makeResolver(treeFiles(repo, after), compilerOptionsAt(repo, after))
  const removed: string[] = []
  for (const row of changed) {
    const [status, file] = row.split('\t')
    if (!file || !EXPORTER_EXT.test(file) || status === 'A') continue
    const was = exportsAt(repo, before, beforeResolver, file)
    const now = status === 'D' ? new Set<string>() : exportsAt(repo, after, afterResolver, file)
    for (const n of was) if (!now.has(n)) removed.push(`${file}::${n}`)
  }
  return removed.sort()
}

function isDir(p: string): boolean {
  try {
    return statSync(p).isDirectory()
  } catch {
    return false
  }
}

function pidAlive(pid: unknown): boolean {
  if (typeof pid !== 'number' || !Number.isInteger(pid) || pid <= 0) return false
  try {
    process.kill(pid, 0)
    return true
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === 'EPERM'
  }
}

type RegistryRow = {
  branch?: unknown
  worktree?: unknown
  status?: unknown
  pid?: unknown
  finishedAt?: unknown
}

/** In-flight branches: queue tickets, then live registry worktrees (which supersede a ticket's committed tip). */
function inFlightTargets(env: Env, landedBranch: string | null): Target[] {
  const byBranch = new Map<string, Target>()
  for (const e of readQueue(queuePath(env)).entries) {
    if (IN_FLIGHT_STATES.has(e.state))
      byBranch.set(e.branch, { kind: 'commit', branch: e.branch, sha: e.sha })
  }
  const regPath = join(envLayoutPath('state', env), 'worker-registry.json')
  if (existsSync(regPath)) {
    const reg = JSON.parse(readFileSync(regPath, 'utf8')) as {
      workers?: Record<string, RegistryRow>
    }
    for (const w of Object.values(reg.workers ?? {})) {
      if (w.status !== 'running' || w.finishedAt || !pidAlive(w.pid)) continue
      if (typeof w.branch !== 'string' || typeof w.worktree !== 'string' || !isDir(w.worktree))
        continue
      byBranch.set(w.branch, { kind: 'worktree', branch: w.branch, dir: w.worktree })
    }
  }
  for (const b of ['main', 'HEAD', landedBranch]) if (b) byBranch.delete(b)
  return [...byBranch.values()].sort((a, b) => a.branch.localeCompare(b.branch))
}

/** The branch's changed importer files with their tip and merge-base text, plus the tip file set. */
function branchDiff(repo: string, t: Target, after: string) {
  const cwd = t.kind === 'commit' ? repo : t.dir
  const tip = t.kind === 'commit' ? t.sha : 'HEAD'
  const mergeBase = git(cwd, ['merge-base', tip, after]).trim()
  const diffArgs = t.kind === 'commit' ? [mergeBase, tip] : [mergeBase]
  const changed = new Set(
    lines(git(cwd, ['diff', '--name-only', '--no-renames', '--diff-filter=d', ...diffArgs])),
  )
  let files: Set<string>
  let readTip: (p: string) => string | null
  if (t.kind === 'commit') {
    files = treeFiles(cwd, tip)
    readTip = p => showOrNull(cwd, tip, p)
  } else {
    for (const p of lines(git(cwd, ['ls-files', '--others', '--exclude-standard']))) changed.add(p)
    files = new Set(lines(git(cwd, ['ls-files', '-co', '--exclude-standard'])))
    readTip = p => (existsSync(join(cwd, p)) ? readFileSync(join(cwd, p), 'utf8') : null)
  }
  const importers = [...changed].filter(p => IMPORTER_EXT.test(p)).sort()
  return { cwd, mergeBase, files, importers, readTip }
}

function scanTarget(
  repo: string,
  t: Target,
  after: string,
  removed: ReadonlySet<string>,
): RadarHit[] {
  const d = branchDiff(repo, t, after)
  const resolver = makeResolver(
    d.files,
    compilerOptionsAt(d.cwd, t.kind === 'commit' ? t.sha : 'HEAD'),
  )
  const keysOf = (text: string | null, importer: string): Set<string> => {
    const keys = new Set<string>()
    if (text === null) return keys
    for (const ref of importRefs(text, importer)) {
      const target = resolver(ref.spec, importer)
      if (target !== null) keys.add(`${target}::${ref.name}`)
    }
    return keys
  }
  const hits: RadarHit[] = []
  for (const importer of d.importers) {
    const base = keysOf(showOrNull(d.cwd, d.mergeBase, importer), importer)
    for (const key of keysOf(d.readTip(importer), importer)) {
      if (!removed.has(key) || base.has(key)) continue // only imports the branch ADDED can break its merge
      const sep = key.lastIndexOf('::')
      const file = key.slice(0, sep)
      const name = key.slice(sep + 2)
      hits.push({
        branch: t.branch,
        symbol: key,
        file,
        name,
        importer,
        source: t.kind === 'commit' ? 'queue' : 'worktree',
      })
    }
  }
  return hits
}

/** Pure scan (no output files): removed exports + per-branch hits; per-branch failures become errors. */
export function runExportRadar(opts: {
  repo: string
  before: string
  after: string
  env: Env
  landedBranch?: string | null
}): RadarResult {
  const removedList = removedExports(opts.repo, opts.before, opts.after)
  const removed = new Set(removedList)
  const hits: RadarHit[] = []
  const errors: { branch: string | null; reason: string }[] = []
  const scanned: string[] = []
  if (removed.size === 0) return { removed: removedList, scanned, hits, errors }
  for (const t of inFlightTargets(opts.env, opts.landedBranch ?? null)) {
    try {
      hits.push(...scanTarget(opts.repo, t, opts.after, removed))
      scanned.push(t.branch)
    } catch (err) {
      errors.push({ branch: t.branch, reason: (err as Error).message })
    }
  }
  return { removed: removedList, scanned, hits, errors }
}

export function exportRadarPaths(env: Env): { log: string; jsonl: string } {
  const state = envLayoutPath('state', env)
  return {
    log: join(state, 'merge-logs', 'export-radar.log'),
    jsonl: join(state, 'export-radar.jsonl'),
  }
}

function record(env: Env, logLines: string[], records: object[]): void {
  if (!logLines.length && !records.length) return
  const p = exportRadarPaths(env)
  mkdirSync(join(p.log, '..'), { recursive: true })
  mkdirSync(join(p.jsonl, '..'), { recursive: true })
  appendFileSync(p.log, logLines.map(l => `${l}\n`).join(''))
  appendFileSync(p.jsonl, records.map(r => `${JSON.stringify(r)}\n`).join(''))
}

const oneLine = (s: string): string => s.replace(/\s+/g, ' ').trim()

export function main(argv: readonly string[], env: Env = process.env): number {
  let values: { repo?: string; before?: string; after?: string; branch?: string }
  try {
    values = parseArgs({
      args: [...argv],
      options: {
        repo: { type: 'string' },
        before: { type: 'string' },
        after: { type: 'string' },
        branch: { type: 'string' },
      },
      strict: true,
    }).values
    if (!values.before || !values.after)
      throw new Error('--before <sha> and --after <sha> are required')
  } catch (err) {
    process.stderr.write(`export-radar: ${(err as Error).message}\n`)
    return 2
  }
  const repo = resolve(values.repo ?? process.cwd())
  const at = new Date().toISOString()
  let removedBy = values.after
  try {
    const before = git(repo, ['rev-parse', '--verify', `${values.before}^{commit}`]).trim()
    removedBy = git(repo, ['rev-parse', '--verify', `${values.after}^{commit}`]).trim()
    const r = runExportRadar({
      repo,
      before,
      after: removedBy,
      env,
      landedBranch: values.branch ?? null,
    })
    const base = { schema: EXPORT_RADAR_SCHEMA, at, removedBy, before }
    const logLines = [
      ...r.hits.map(
        h => `EXPORT_RADAR branch=${h.branch} symbol=${h.symbol} removedBy=${removedBy}`,
      ),
      ...r.errors.map(
        e =>
          `EXPORT_RADAR_ERROR branch=${e.branch ?? '-'} removedBy=${removedBy} reason=${oneLine(e.reason)}`,
      ),
    ]
    const records = [
      ...r.hits.map(h => ({ ...base, kind: 'hit', ...h })),
      ...r.errors.map(e => ({ ...base, kind: 'error', ...e })),
    ]
    record(env, logLines, records)
    process.stdout.write(
      `export-radar: removed=${r.removed.length} scanned=${r.scanned.length} hits=${r.hits.length} errors=${r.errors.length}\n`,
    )
    return 0
  } catch (err) {
    const reason = oneLine((err as Error).message)
    record(
      env,
      [`EXPORT_RADAR_ERROR branch=- removedBy=${removedBy} reason=${reason}`],
      [{ schema: EXPORT_RADAR_SCHEMA, at, removedBy, kind: 'error', branch: null, reason }],
    )
    process.stderr.write(`export-radar: ${reason}\n`)
    return 1
  }
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  process.exitCode = main(process.argv.slice(2))
}
