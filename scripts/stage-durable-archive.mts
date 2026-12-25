#!/usr/bin/env node
/**
 * stage-durable-archive: `$0` staging of untracked host research artifacts into a durable archive that the Tier-1
 * blob sync (Fleet Split Phase 1) uploads via the archive's `manifest.json`.
 *
 *   node scripts/stage-durable-archive.mts [--dry-run] [--json] [--out-dir <dir>]
 *                                          [--foundry-dir <dir>] [--guardian-dir <dir>]
 *
 * Sources (absent sources are reported, never an error):
 *   <foundry-dir>/benchmarks/feasibility/        -> files/foundry/benchmarks/feasibility/
 *   <guardian-dir>/scratch/{c*-council,bug-hunt} -> files/guardian/scratch/<name>/
 *
 * Archive layout (dirs 0700, files 0600; pure node:fs + node:crypto, no child processes):
 *   files/<logical path>                current copy of each staged file
 *   history/<logical path>@<sha256>     prior content of a file whose source changed (never deleted)
 *   manifest.json                       deterministic: sorted {path, sha256, bytes} for every archived file
 *
 * Secret deny-list (structural, path segments only; denied files are never read or copied, denied dirs are never
 * descended): `.gemini`, `.codex/auth.json`, `*.pat`, `*.env`, `guardian-git`, `credentials`. Symlinks and
 * non-regular files are refused too (a link could point at any secret). Every refusal is reported.
 *
 * Re-runs are incremental: a file whose SHA-256 matches its archived copy is not rewritten, and an unchanged
 * manifest is not rewritten. Exit 0 on success, 1 on an I/O error or a source that changed mid-run, 2 on bad usage.
 */
import { createHash } from 'node:crypto'
import {
  chmodSync,
  existsSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  renameSync,
  writeFileSync,
} from 'node:fs'
import { homedir } from 'node:os'
import { dirname, isAbsolute, join, relative, resolve, sep } from 'node:path'
import { pathToFileURL } from 'node:url'
import './lib/script-beacon.mts' // [stale-watch]

const TAG = '[stage-durable-archive]'
const DIR_MODE = 0o700
const FILE_MODE = 0o600
export const MANIFEST_SCHEMA = 'kovo.durable-archive.v1'
const MANIFEST_NAME = 'manifest.json'
const FILES_DIR = 'files'
const HISTORY_DIR = 'history'
const TMP_DIR = '.staging-tmp'

const USAGE = `usage: node scripts/stage-durable-archive.mts [--dry-run] [--json] [--out-dir <dir>]
                                              [--foundry-dir <dir>] [--guardian-dir <dir>]
  --dry-run             report what would be staged; writes nothing (not even the archive dir)
  --json                structured output on stdout
  --out-dir <dir>       archive root (default: ~/runs/durable-archive)
  --foundry-dir <dir>   foundry checkout (default: ~/foundry)
  --guardian-dir <dir>  guardian checkout (default: ~/guardian)`

/** Structural secret classes: a path segment shape, never file content. */
export type DenyReason =
  | 'gemini_dir'
  | 'codex_auth'
  | 'pat_file'
  | 'env_file'
  | 'guardian_git'
  | 'credentials_dir'
export type RefusalReason = DenyReason | 'symlink' | 'not_regular_file'

export interface Refusal {
  readonly logicalPath: string
  readonly reason: RefusalReason
}

/** One source tree and the archive-relative logical prefix it lands under (always `/`-separated). */
export interface SourceRoot {
  readonly logicalPrefix: string
  readonly dir: string
}

export type StageAction =
  | {
      readonly kind: 'copy'
      readonly logicalPath: string
      readonly sourcePath: string
      readonly sha256: string
      readonly bytes: number
    }
  | {
      readonly kind: 'update'
      readonly logicalPath: string
      readonly sourcePath: string
      readonly sha256: string
      readonly bytes: number
      readonly priorSha256: string
    }
  | {
      readonly kind: 'unchanged'
      readonly logicalPath: string
      readonly sha256: string
      readonly bytes: number
    }

export interface StagePlan {
  readonly outDir: string
  readonly sources: readonly SourceRoot[]
  readonly absentSources: readonly string[]
  readonly actions: readonly StageAction[]
  readonly refusals: readonly Refusal[]
}

export interface ManifestEntry {
  readonly path: string
  readonly sha256: string
  readonly bytes: number
}

export type ManifestWrite = 'written' | 'unchanged'

export interface StageResult {
  readonly plan: StagePlan
  readonly manifest: {
    readonly path: string
    readonly entries: number
    readonly write: ManifestWrite
  }
}

/**
 * The structural secret deny-list over `/`-free path segments (any position, so a denied dir is refused before it
 * is descended). Returns the first matching class, or null when the path may be staged.
 */
export function denyReason(segments: readonly string[]): DenyReason | null {
  for (let i = 0; i < segments.length; i++) {
    const seg = segments[i]
    if (seg === '.gemini') return 'gemini_dir'
    if (seg === 'guardian-git') return 'guardian_git'
    if (seg === 'credentials') return 'credentials_dir'
    if (seg === '.codex' && segments[i + 1] === 'auth.json') return 'codex_auth'
    if (seg.endsWith('.pat')) return 'pat_file'
    if (seg.endsWith('.env')) return 'env_file'
  }
  return null
}

/** `scratch/` children that are staged: `c*-council` and `bug-hunt`. */
export function isStagedScratchDir(name: string): boolean {
  if (name === 'bug-hunt') return true
  return name.length > 'c-council'.length && name.startsWith('c') && name.endsWith('-council')
}

export function sha256Hex(buf: Buffer): string {
  return createHash('sha256').update(buf).digest('hex')
}

/** Byte-order path sort (locale-independent, so the manifest is identical on every host). */
function byPath<T extends { readonly path: string }>(a: T, b: T): number {
  return a.path < b.path ? -1 : a.path > b.path ? 1 : 0
}

/** Deterministic manifest bytes: schema + byte-sorted entries, no clock, no host paths. */
export function renderManifest(entries: readonly ManifestEntry[]): string {
  const sorted = [...entries]
    .sort(byPath)
    .map(e => ({ path: e.path, sha256: e.sha256, bytes: e.bytes }))
  return `${JSON.stringify({ schema: MANIFEST_SCHEMA, files: sorted }, null, 2)}\n`
}

export function historyLogicalPath(logicalPath: string, sha256: string): string {
  return `${logicalPath}@${sha256}`
}

function archivePath(outDir: string, area: string, logicalPath: string): string {
  return join(outDir, area, ...logicalPath.split('/'))
}

/** The fixed source set under the two checkouts (scratch children sorted for a stable plan). */
export function resolveSources(
  foundryDir: string,
  guardianDir: string,
): { sources: SourceRoot[]; absent: string[] } {
  const sources: SourceRoot[] = []
  const absent: string[] = []
  const feasibility = join(foundryDir, 'benchmarks', 'feasibility')
  if (isDirectory(feasibility))
    sources.push({ logicalPrefix: 'foundry/benchmarks/feasibility', dir: feasibility })
  else absent.push(feasibility)
  const scratch = join(guardianDir, 'scratch')
  if (!isDirectory(scratch)) {
    absent.push(scratch)
    return { sources, absent }
  }
  const names = readdirSync(scratch, { withFileTypes: true })
    .filter(d => d.isDirectory() && isStagedScratchDir(d.name))
    .map(d => d.name)
    .sort()
  for (const name of names)
    sources.push({ logicalPrefix: `guardian/scratch/${name}`, dir: join(scratch, name) })
  return { sources, absent }
}

function isDirectory(path: string): boolean {
  return existsSync(path) && lstatSync(path).isDirectory()
}

function isWithin(child: string, parent: string): boolean {
  const rel = relative(parent, child)
  return !isAbsolute(rel) && rel.split(sep)[0] !== '..'
}

function planFile(outDir: string, logicalPath: string, sourcePath: string): StageAction {
  const buf = readFileSync(sourcePath)
  const sha256 = sha256Hex(buf)
  const dest = archivePath(outDir, FILES_DIR, logicalPath)
  if (!existsSync(dest)) return { kind: 'copy', logicalPath, sourcePath, sha256, bytes: buf.length }
  if (!lstatSync(dest).isFile()) throw new Error(`archive path is not a regular file: ${dest}`)
  const priorSha256 = sha256Hex(readFileSync(dest))
  if (priorSha256 === sha256) return { kind: 'unchanged', logicalPath, sha256, bytes: buf.length }
  return { kind: 'update', logicalPath, sourcePath, sha256, bytes: buf.length, priorSha256 }
}

function walkSource(
  outDir: string,
  dir: string,
  logicalSegments: readonly string[],
  actions: StageAction[],
  refusals: Refusal[],
): void {
  const entries = readdirSync(dir, { withFileTypes: true }).sort((a, b) =>
    a.name < b.name ? -1 : a.name > b.name ? 1 : 0,
  )
  for (const entry of entries) {
    const segments = [...logicalSegments, entry.name]
    const logicalPath = segments.join('/')
    const denied = denyReason(segments)
    if (denied !== null) refusals.push({ logicalPath, reason: denied })
    else if (entry.isSymbolicLink()) refusals.push({ logicalPath, reason: 'symlink' })
    else if (entry.isDirectory())
      walkSource(outDir, join(dir, entry.name), segments, actions, refusals)
    else if (entry.isFile()) actions.push(planFile(outDir, logicalPath, join(dir, entry.name)))
    else refusals.push({ logicalPath, reason: 'not_regular_file' })
  }
}

/** Read-only: hashes every stageable source file and compares it with the archive. Writes nothing. */
export function planStaging(opts: {
  outDir: string
  foundryDir: string
  guardianDir: string
}): StagePlan {
  const outDir = resolve(opts.outDir)
  const { sources, absent } = resolveSources(resolve(opts.foundryDir), resolve(opts.guardianDir))
  for (const s of sources) {
    if (isWithin(outDir, s.dir) || isWithin(s.dir, outDir)) {
      throw new Error(`archive dir ${outDir} overlaps source ${s.dir}`)
    }
  }
  const actions: StageAction[] = []
  const refusals: Refusal[] = []
  for (const s of sources) walkSource(outDir, s.dir, s.logicalPrefix.split('/'), actions, refusals)
  return { outDir, sources, absentSources: absent, actions, refusals }
}

/** mkdir + chmod 0700 for every segment from the archive root down to `target`. */
function ensureArchiveDir(outDir: string, target: string): void {
  mkdirSync(outDir, { recursive: true, mode: DIR_MODE })
  chmodSync(outDir, DIR_MODE)
  let cur = outDir
  for (const seg of relative(outDir, target)
    .split(sep)
    .filter(s => s !== '')) {
    cur = join(cur, seg)
    if (!existsSync(cur)) mkdirSync(cur, { mode: DIR_MODE })
    chmodSync(cur, DIR_MODE)
  }
}

/** Atomic 0600 write: temp file inside the archive's own tmp dir, then rename into place. */
function writeArchiveFile(outDir: string, dest: string, buf: Buffer): void {
  const tmpDir = join(outDir, TMP_DIR)
  ensureArchiveDir(outDir, tmpDir)
  ensureArchiveDir(outDir, dirname(dest))
  const tmp = join(tmpDir, `${process.pid}-${sha256Hex(Buffer.from(dest)).slice(0, 16)}`)
  writeFileSync(tmp, buf, { mode: FILE_MODE })
  chmodSync(tmp, FILE_MODE)
  renameSync(tmp, dest)
}

function applyAction(outDir: string, action: StageAction): void {
  if (action.kind === 'unchanged') return
  const buf = readFileSync(action.sourcePath)
  const sha = sha256Hex(buf)
  if (sha !== action.sha256) throw new Error(`source changed during staging: ${action.sourcePath}`)
  const dest = archivePath(outDir, FILES_DIR, action.logicalPath)
  if (action.kind === 'update') {
    const hist = archivePath(
      outDir,
      HISTORY_DIR,
      historyLogicalPath(action.logicalPath, action.priorSha256),
    )
    ensureArchiveDir(outDir, dirname(hist))
    renameSync(dest, hist)
    chmodSync(hist, FILE_MODE)
  }
  writeArchiveFile(outDir, dest, buf)
}

function collectArchiveFiles(outDir: string, area: string): ManifestEntry[] {
  const root = join(outDir, area)
  const out: ManifestEntry[] = []
  const walk = (dir: string, logical: readonly string[]): void => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const segments = [...logical, entry.name]
      const abs = join(dir, entry.name)
      if (entry.isDirectory()) walk(abs, segments)
      else if (entry.isFile()) {
        const buf = readFileSync(abs)
        out.push({ path: segments.join('/'), sha256: sha256Hex(buf), bytes: buf.length })
      } else throw new Error(`archive holds a non-regular entry: ${abs}`)
    }
  }
  if (existsSync(root)) walk(root, [area])
  return out
}

/** Rebuilds the manifest from what the archive holds (current copies + history); rewrites only on change. */
function writeManifest(outDir: string): StageResult['manifest'] {
  const entries = [
    ...collectArchiveFiles(outDir, FILES_DIR),
    ...collectArchiveFiles(outDir, HISTORY_DIR),
  ]
  const text = renderManifest(entries)
  const path = join(outDir, MANIFEST_NAME)
  if (existsSync(path) && readFileSync(path, 'utf8') === text) {
    return { path, entries: entries.length, write: 'unchanged' }
  }
  writeArchiveFile(outDir, path, Buffer.from(text))
  return { path, entries: entries.length, write: 'written' }
}

export function applyStaging(plan: StagePlan): StageResult {
  ensureArchiveDir(plan.outDir, plan.outDir)
  for (const action of plan.actions) applyAction(plan.outDir, action)
  return { plan, manifest: writeManifest(plan.outDir) }
}

export interface CliOptions {
  readonly dryRun: boolean
  readonly json: boolean
  readonly help: boolean
  readonly outDir: string
  readonly foundryDir: string
  readonly guardianDir: string
}

export function parseArgs(argv: readonly string[], home: string): CliOptions {
  let dryRun = false
  let json = false
  let help = false
  let outDir = join(home, 'runs', 'durable-archive')
  let foundryDir = join(home, 'foundry')
  let guardianDir = join(home, 'guardian')
  const value = (i: number, flag: string): string => {
    const v = argv[i]
    if (v === undefined || v.startsWith('--')) throw new Error(`${flag} needs a path`)
    return v
  }
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    if (a === '--dry-run') dryRun = true
    else if (a === '--json') json = true
    else if (a === '--help' || a === '-h') help = true
    else if (a === '--out-dir') outDir = value(++i, a)
    else if (a === '--foundry-dir') foundryDir = value(++i, a)
    else if (a === '--guardian-dir') guardianDir = value(++i, a)
    else throw new Error(`unknown argument: ${a}`)
  }
  return { dryRun, json, help, outDir, foundryDir, guardianDir }
}

function countKinds(actions: readonly StageAction[]): Record<StageAction['kind'], number> {
  const counts: Record<StageAction['kind'], number> = { copy: 0, update: 0, unchanged: 0 }
  for (const a of actions) counts[a.kind]++
  return counts
}

function renderText(plan: StagePlan, result: StageResult | null): string {
  const c = countKinds(plan.actions)
  const mode =
    result === null
      ? 'dry-run'
      : `staged manifest=${result.manifest.write} entries=${result.manifest.entries}`
  const lines = [
    `${TAG} ${mode} out=${plan.outDir} sources=${plan.sources.length} copy=${c.copy} update=${c.update} ` +
      `unchanged=${c.unchanged} refused=${plan.refusals.length}`,
  ]
  for (const a of plan.absentSources) lines.push(`  absent ${a}`)
  for (const a of plan.actions)
    if (a.kind !== 'unchanged') lines.push(`  ${a.kind} ${a.logicalPath}`)
  for (const r of plan.refusals) lines.push(`  refused ${r.logicalPath} reason=${r.reason}`)
  return lines.join('\n')
}

function renderJson(plan: StagePlan, result: StageResult | null): string {
  const actions = plan.actions.map(a => ({
    kind: a.kind,
    logicalPath: a.logicalPath,
    sha256: a.sha256,
    bytes: a.bytes,
  }))
  return JSON.stringify({
    mode: result === null ? 'dry-run' : 'staged',
    outDir: plan.outDir,
    sources: plan.sources,
    absentSources: plan.absentSources,
    counts: countKinds(plan.actions),
    actions,
    refusals: plan.refusals,
    manifest: result === null ? null : result.manifest,
  })
}

interface Io {
  readonly home: string
  readonly stdout: { write(text: string): unknown }
  readonly stderr: { write(text: string): unknown }
}

export function main(argv: readonly string[], io: Io): number {
  let opts: CliOptions
  try {
    opts = parseArgs(argv, io.home)
  } catch (err) {
    io.stderr.write(`${TAG} ${(err as Error).message}\n${USAGE}\n`)
    return 2
  }
  if (opts.help) {
    io.stdout.write(`${USAGE}\n`)
    return 0
  }
  let plan: StagePlan
  let result: StageResult | null = null
  try {
    plan = planStaging(opts)
    if (!opts.dryRun) result = applyStaging(plan)
  } catch (err) {
    const e = err as NodeJS.ErrnoException
    io.stderr.write(`${TAG} failed (${e?.code ?? 'error'}): ${e?.message ?? String(err)}\n`)
    return 1
  }
  io.stdout.write(`${opts.json ? renderJson(plan, result) : renderText(plan, result)}\n`)
  return 0
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  process.exitCode = main(process.argv.slice(2), {
    home: homedir(),
    stdout: process.stdout,
    stderr: process.stderr,
  })
}
