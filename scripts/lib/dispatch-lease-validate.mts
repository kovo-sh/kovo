/**
 * Pre-dispatch lease tooling (TURN-KILLER-AUTOMATIONS c + d).
 *
 * c. `validateLeasePaths`: a `<1s` check of every literal (non-glob) lease path against the repo file list. A
 *    path that does not exist, is not flagged new (`newMarkers`: exact paths or directory prefixes), and whose
 *    basename names exactly ONE existing file/directory elsewhere is a wrong-directory typo: a blocking error
 *    carrying the suggestion (a worker would otherwise burn its session on an empty lease). Several basename
 *    matches -> a non-blocking warning listing the candidates. No match -> a genuine new file, clean. When the
 *    unique match is itself inside the same job's lease the pair is a deliberate move, so it stays clean too.
 *    Advisory 1-hop sibling hint (`missingLibCompanions`): a leased `scripts/<b>.mts` whose existing
 *    `scripts/lib/<b>.mts` is unleased adds a non-blocking `missing_lib_companion` warning.
 * d. `expandDirectImporters`: the direct importers (static/dynamic import, export-from, require) of the seed
 *    files across `src/`, `scripts/` and `tests/`, parsed with the shared parser-only resolver (ts-imports.ts).
 *    Seeds may already be deleted from the worktree: relative specifiers also match by resolution candidate.
 *    Importers held by an active lease (`held`) or in the confirmation-kernel lane (`kernelRefused`, unless
 *    `allowKernel`) are never added; an overflow past the caller's `maxAdded` is reported (`truncated`), never
 *    silently dropped.
 *
 * CLI (JSON on stdout; exit 1 on a blocking error, a refused/held importer or a truncated expansion):
 *   node scripts/lib/dispatch-lease-validate.mts validate [--repo d] [--stream s] --lease p... [--new p...]
 *   node scripts/lib/dispatch-lease-validate.mts importers [--repo d] --seed f... [--active-lease stream=glob...]
 *                                                          [--allow-kernel] [--max-added n]
 */
import { spawnSync } from 'node:child_process'
import { readFileSync, realpathSync } from 'node:fs'
import { createRequire } from 'node:module'
import { basename, dirname, join, posix, relative, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { parseArgs } from 'node:util'
import {
  extractResolvedImports,
  loadResolverConfig,
  resolutionCandidates,
  toPosix,
  type ResolverConfig,
} from './ts-imports.ts'

const { fileInLease }: { fileInLease: (file: string, lease: readonly string[]) => boolean } =
  createRequire(import.meta.url)('./kovo-dispatch-greening.mjs')
const lane = (await import(new URL('./kovo-dispatch-kernel-review.mjs', import.meta.url).href)) as {
  KERNEL_MANIFEST_REL: string
  parseKernelManifest(text: string): Set<string>
  kernelLaneFilesTouched(changed: string[], kernel: Set<string>): string[]
}

/** Roots scanned for direct importers. */
export const IMPORTER_SCAN_ROOTS = Object.freeze(['src', 'scripts', 'tests'])
const SOURCE_FILE_RE = /\.(?:[cm]?[jt]s|[jt]sx)$/
const GLOB_CHARS_RE = /[*?[\]{}]/
// kovo-cap: physical: `git ls-files -z` stdout buffer for the whole repo listing.
const GIT_LS_FILES_BUFFER_BYTES = 256 << 20

export type LeaseJob = { readonly stream: string; readonly lease: readonly string[] }

export type LeasePathError = {
  readonly kind: 'wrong_directory'
  readonly stream: string
  readonly path: string
  readonly suggestion: string
}
/**
 * `ambiguous_basename`: several existing paths share a missing lease path's basename (`candidates`).
 * `missing_lib_companion`: advisory 1-hop sibling hint — leased `scripts/<b>.mts` whose existing
 * `scripts/lib/<b>.mts` is unleased (`candidates`: that one companion).
 */
export type LeasePathWarning = {
  readonly kind: 'ambiguous_basename' | 'missing_lib_companion'
  readonly stream: string
  readonly path: string
  readonly candidates: readonly string[]
}
export type LeaseValidation = {
  readonly ok: boolean
  readonly errors: readonly LeasePathError[]
  readonly warnings: readonly LeasePathWarning[]
}

const trimSlashes = (p: string): string => p.trim().replace(/^\.\//, '').replace(/\/+$/, '')

/** Every existing repo path (files + ancestor directories), and existing paths grouped by basename. */
function indexRepoPaths(repoFiles: Iterable<string>): {
  existing: Set<string>
  byName: Map<string, string[]>
} {
  const existing = new Set<string>()
  for (const file of repoFiles) {
    for (let p = trimSlashes(file); p && p !== '.' && !existing.has(p); p = posix.dirname(p))
      existing.add(p)
  }
  const byName = new Map<string, string[]>()
  for (const p of existing) {
    const name = posix.basename(p)
    const list = byName.get(name)
    if (list) list.push(p)
    else byName.set(name, [p])
  }
  return { existing, byName }
}

const TOP_LEVEL_SCRIPT_RE = /^scripts\/([^/]+\.mts)$/

/**
 * 1-hop sibling hint (`<1s`, advisory, never blocking): for every leased `scripts/<basename>.mts` whose obvious
 * `scripts/lib/<basename>.mts` companion exists but no lease entry covers it, one `missing_lib_companion` warning —
 * the unleased helper a worker most often has to edit (and would otherwise land as a lease overrun).
 */
function missingLibCompanions(
  { stream, lease }: LeaseJob,
  existing: ReadonlySet<string>,
): LeasePathWarning[] {
  const out: LeasePathWarning[] = []
  for (const path of new Set(lease.map(trimSlashes))) {
    const name = TOP_LEVEL_SCRIPT_RE.exec(path)?.[1]
    const companion = name && `scripts/lib/${name}`
    if (companion && existing.has(companion) && !fileInLease(companion, lease))
      out.push({ kind: 'missing_lib_companion', stream, path, candidates: [companion] })
  }
  return out
}

/** Literal lease paths that do not exist and are not flagged new, checked for a misplaced basename. */
export function validateLeasePaths({
  jobs,
  repoFiles,
  newMarkers,
}: {
  jobs: readonly LeaseJob[]
  repoFiles: Iterable<string>
  newMarkers: readonly string[]
}): LeaseValidation {
  const { existing, byName } = indexRepoPaths(repoFiles)
  const marks = newMarkers.map(trimSlashes).filter(Boolean)
  const flaggedNew = (p: string): boolean => marks.some(m => p === m || p.startsWith(`${m}/`))
  const errors: LeasePathError[] = []
  const warnings: LeasePathWarning[] = []
  for (const { stream, lease } of jobs) {
    warnings.push(...missingLibCompanions({ stream, lease }, existing))
    for (const path of new Set(lease.map(trimSlashes))) {
      if (!path || GLOB_CHARS_RE.test(path) || existing.has(path) || flaggedNew(path)) continue
      const candidates = (byName.get(posix.basename(path)) ?? []).slice().sort()
      if (candidates.length > 1)
        warnings.push({ kind: 'ambiguous_basename', stream, path, candidates })
      else if (candidates.length === 1 && !fileInLease(candidates[0]!, lease))
        errors.push({ kind: 'wrong_directory', stream, path, suggestion: candidates[0]! })
    }
  }
  return { ok: errors.length === 0, errors, warnings }
}

/** Repo-relative tracked + untracked (non-ignored) files under `roots`; git failure throws (fail closed). */
export function listRepoFiles(repoDir: string, roots: readonly string[] = []): string[] {
  const args = ['-C', repoDir, 'ls-files', '-z', '--cached', '--others', '--exclude-standard']
  const r = spawnSync('git', [...args, '--', ...roots], {
    encoding: 'utf8',
    maxBuffer: GIT_LS_FILES_BUFFER_BYTES,
  })
  if (r.status !== 0)
    throw new Error(`git ls-files failed in ${repoDir}: ${r.error?.message ?? r.stderr.trim()}`)
  return [...new Set(r.stdout.split('\0').filter(Boolean))].sort()
}

export type HeldImporter = { readonly path: string; readonly streams: readonly string[] }
export type ImporterExpansion = {
  /** Unleased, non-kernel direct importers to add to the lease (at most `maxAdded`). */
  readonly added: readonly string[]
  /** Direct importers already held by an active lease (never added). */
  readonly held: readonly HeldImporter[]
  /** Confirmation-kernel-lane importers refused because `allowKernel` is false. */
  readonly kernelRefused: readonly string[]
  /** Set when more importers qualified than `maxAdded`: the overflow is reported, not silently dropped. */
  readonly truncated: {
    readonly limit: number
    readonly total: number
    readonly dropped: readonly string[]
  } | null
  /** True when every direct importer was added (nothing held, refused or truncated). */
  readonly complete: boolean
}

/** Strings any import specifier of `seed` must contain (its stem; plus the directory name for an index file). */
function seedNeedles(seed: string): string[] {
  const stem = posix.basename(seed).replace(/\.[^.]+$/, '')
  return stem === 'index' ? [stem, posix.basename(posix.dirname(seed))] : [stem]
}

/** True when `file` directly imports one of `seeds` (resolved edge, or relative candidate for a deleted seed). */
function importsSeed(
  file: string,
  text: string,
  seeds: Set<string>,
  config: ResolverConfig,
): boolean {
  for (const edge of extractResolvedImports(file, config, text)) {
    if (!edge.isLocal) continue
    if (edge.resolved !== null) {
      if (seeds.has(edge.resolved)) return true
      continue
    }
    if (!edge.specifier.startsWith('.')) continue
    const base = resolve(config.rootDir, dirname(file), edge.specifier.replace(/[?#].*$/, ''))
    const hit = resolutionCandidates(base).some(c =>
      seeds.has(toPosix(relative(config.rootDir, c))),
    )
    if (hit) return true
  }
  return false
}

/** Direct importers of `seedFiles` in src/ scripts/ tests/, split into added / held / kernel-refused. */
export function expandDirectImporters({
  seedFiles,
  repoDir,
  activeLeases,
  maxAdded,
  allowKernel,
}: {
  seedFiles: readonly string[]
  repoDir: string
  activeLeases: readonly LeaseJob[]
  maxAdded: number
  allowKernel: boolean
}): ImporterExpansion {
  const seeds = new Set(seedFiles.map(trimSlashes).filter(Boolean))
  const needles = [...new Set([...seeds].flatMap(seedNeedles))]
  const config = loadResolverConfig(repoDir)
  const kernel = allowKernel
    ? new Set<string>()
    : lane.parseKernelManifest(readFileSync(join(repoDir, lane.KERNEL_MANIFEST_REL), 'utf8'))
  const importers: string[] = []
  for (const file of listRepoFiles(repoDir, IMPORTER_SCAN_ROOTS)) {
    if (seeds.has(file) || !SOURCE_FILE_RE.test(file)) continue
    let text: string
    try {
      text = readFileSync(join(repoDir, file), 'utf8')
    } catch (err) {
      // A tracked file deleted in the worktree cannot import anything; every other read error surfaces.
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') continue
      throw err
    }
    if (needles.some(n => text.includes(n)) && importsSeed(file, text, seeds, config))
      importers.push(file)
  }
  const held: HeldImporter[] = []
  const kernelRefused: string[] = []
  const eligible: string[] = []
  for (const file of importers) {
    const streams = activeLeases.filter(l => fileInLease(file, l.lease)).map(l => l.stream)
    if (streams.length) held.push({ path: file, streams })
    else if (!allowKernel && lane.kernelLaneFilesTouched([file], kernel).length)
      kernelRefused.push(file)
    else eligible.push(file)
  }
  const added = eligible.slice(0, maxAdded)
  const dropped = eligible.slice(added.length)
  const truncated = dropped.length ? { limit: maxAdded, total: eligible.length, dropped } : null
  const complete = !truncated && !held.length && !kernelRefused.length
  return { added, held, kernelRefused, truncated, complete }
}

/** `stream=glob` -> active lease entries grouped by stream. */
function parseActiveLeases(entries: readonly string[]): LeaseJob[] {
  const byStream = new Map<string, string[]>()
  for (const entry of entries) {
    const eq = entry.indexOf('=')
    if (eq <= 0 || eq === entry.length - 1)
      throw new Error(`--active-lease expects stream=glob, got "${entry}"`)
    const stream = entry.slice(0, eq)
    byStream.set(stream, [...(byStream.get(stream) ?? []), entry.slice(eq + 1)])
  }
  return [...byStream].map(([stream, lease]) => ({ stream, lease }))
}

export function main(argv: readonly string[]): number {
  const [command, ...rest] = argv
  const { values } = parseArgs({
    args: [...rest],
    options: {
      repo: { type: 'string' },
      stream: { type: 'string' },
      lease: { type: 'string', multiple: true },
      new: { type: 'string', multiple: true },
      seed: { type: 'string', multiple: true },
      'active-lease': { type: 'string', multiple: true },
      'allow-kernel': { type: 'boolean' },
      'max-added': { type: 'string' },
    },
  })
  const repoDir = resolve(values.repo ?? process.cwd())
  if (command === 'validate') {
    const jobs = [{ stream: values.stream ?? 'cli', lease: values.lease ?? [] }]
    const repoFiles = listRepoFiles(repoDir)
    const result = validateLeasePaths({ jobs, repoFiles, newMarkers: values.new ?? [] })
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`)
    return result.ok ? 0 : 1
  }
  if (command === 'importers') {
    const maxRaw = values['max-added']
    const maxAdded = maxRaw === undefined ? Number.POSITIVE_INFINITY : Number(maxRaw)
    if (maxAdded < 0 || (!Number.isInteger(maxAdded) && maxAdded !== Number.POSITIVE_INFINITY))
      throw new Error(`--max-added expects a non-negative integer, got "${maxRaw}"`)
    const result = expandDirectImporters({
      seedFiles: values.seed ?? [],
      repoDir,
      activeLeases: parseActiveLeases(values['active-lease'] ?? []),
      maxAdded,
      allowKernel: values['allow-kernel'] === true,
    })
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`)
    return result.complete ? 0 : 1
  }
  process.stderr.write('usage: dispatch-lease-validate.mts <validate|importers> [options]\n')
  return 2
}

// realpath: fixture checkouts symlink this file, and import.meta.url is always the resolved path.
if (
  process.argv[1] &&
  basename(process.argv[1]).startsWith('dispatch-lease-validate') &&
  import.meta.url === pathToFileURL(realpathSync(resolve(process.argv[1]))).href
) {
  process.exitCode = main(process.argv.slice(2))
}
