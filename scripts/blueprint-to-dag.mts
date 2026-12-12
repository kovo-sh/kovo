#!/usr/bin/env node
/**
 * blueprint-to-dag: compile an approved council blueprint into worker briefs + a runnable
 * `kovo-dispatch.mjs --dag` manifest, deterministically and with zero LLM calls (FLEET-LEVERAGE-AUTOMATIONS: a).
 *
 *   node scripts/blueprint-to-dag.mts <blueprint.md> --out <dir> [--target-branch <ref>] [--priority p1] [--check]
 *
 * Input: exactly one fenced ```json kovo-dag block holding a JSON array of streams
 *   { stream, wave, title, why, goal, verification, lease[], dependsOn[], kernel?, allowRawSecurityTerms? }.
 * The blueprint's first `# ` heading becomes the DAG wave title.
 *
 * Validation (every finding is collected, then the compile fails closed with exit 1):
 *   - the compiled jobs go through kovo-dispatch's OWN `normalizeJob` + `parseDagManifest` (stream names,
 *     missing / cyclic `dependsOn`, overlapping leases between streams with no dependency path between them),
 *     so this compiler can never accept a manifest the dispatcher would refuse;
 *   - a `dependsOn` upstream must sit in an earlier `wave`;
 *   - running workers in `${KOVO_STATE_DIR:-~/.config/kovo}/worker-registry.json` (dead PIDs reconciled): the same
 *     stream / `agents/<stream>` branch, or an overlapping declared `lease`, is a collision;
 *   - literal lease paths vs `git ls-files`: a missing path whose basename exists elsewhere and whose parent
 *     directory does not exist is a typo (error, with the candidates); a literal directory needs `<dir>/**`;
 *   - a stream without `kernel: true` may not lease a confirmation-kernel lane file (scripts/kernel-manifest.json);
 *   - each brief is <= BRIEF_MAX_BYTES and passes scripts/check-worker-brief.mjs (unless allowRawSecurityTerms).
 *
 * Output (skipped with --check): `<out>/<stream>.md` per stream + `<out>/dag.json`; prints the wave plan and the
 * exact `node scripts/kovo-dispatch.mjs --dag ...` command. Exit 0 ok, 1 validation failure, 2 usage error.
 */
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { isAbsolute, join, posix, relative, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

// --- the dispatcher's own (untyped .mjs) primitives, typed at this seam ------------------------------

type Lease = readonly string[]
interface DispatchJob {
  stream: string
  promptFile: string
  allowRawSecurityTerms?: boolean
}
interface DagNode {
  id: string
  job?: DispatchJob
}
interface BriefLintRow {
  stream: string
  promptFile: string
  status: 'pass' | 'allowed' | 'fail' | 'unreadable'
  findings?: unknown[]
}
type UsageErrorCtor = new (message: string) => Error
type RegistryRow = { stream?: string; branch?: string; status?: string; lease?: unknown }

const load = async <T,>(rel: string): Promise<T> =>
  (await import(new URL(rel, import.meta.url).href)) as T
const dispatch = await load<{
  BRANCH_PREFIX: string
  normalizeJob: (raw: unknown, at: { baseDir: string; where: string }) => DispatchJob
}>('./kovo-dispatch.mjs')
const dag = await load<{
  parseDagManifest: (
    list: unknown[],
    o: { baseDir: string; normalizeJob: unknown; UsageError: UsageErrorCtor },
  ) => DagNode[]
  formatDagPlan: (nodes: DagNode[], o: { autoMerge: boolean; waveTitle: string }) => string
}>('./lib/kovo-dispatch-dag.mjs')
const greening = await load<{
  fileInLease: (file: string, lease: Lease) => boolean
  leaseGlobsOverlap: (a: string, b: string) => boolean
}>('./lib/kovo-dispatch-greening.mjs')
const helpers = await load<{ targetBranchProblem: (ref: string) => string | null }>(
  './lib/kovo-dispatch-helpers.mjs',
)
const kernelLane = await load<{
  KERNEL_DIR_PREFIX: string
  KERNEL_MANIFEST_REL: string
  loadKernelManifest: (root: string) => Set<string>
}>('./lib/kovo-dispatch-kernel-review.mjs')
const results = await load<{ KovoDispatchUsageError: UsageErrorCtor }>(
  './lib/kovo-dispatch-results.mjs',
)
const briefLint = await load<{
  lintDispatchJobs: (
    jobs: DispatchJob[],
    o: { readFile: (path: string) => string | undefined },
  ) => { ok: boolean; jobs: BriefLintRow[] }
  formatBriefLintFailure: (row: BriefLintRow, o: { prefix: string }) => string
}>('./check-worker-brief.mjs')
const priorities = await load<{
  reconcileRegistry: (raw: unknown) => { workers: Record<string, RegistryRow> }
}>('./sync-priorities.mjs')
const registry = await load<{ workerRegistryPath: (env: NodeJS.ProcessEnv) => string }>(
  './lib/worker-registry.mjs',
)

const { BRANCH_PREFIX } = dispatch
const { fileInLease, leaseGlobsOverlap } = greening
const { KERNEL_DIR_PREFIX, KERNEL_MANIFEST_REL } = kernelLane
const { KovoDispatchUsageError } = results

// --- compiler ----------------------------------------------------------------------------------------

const TAG = '[blueprint-to-dag]'
/** Brief size budget from the FLEET-LEVERAGE-AUTOMATIONS council spec (human-set): briefs stay terse. */
export const BRIEF_MAX_BYTES = 1536
const DAG_FILE = 'dag.json'
const FENCE_RE = /^```json[ \t]+kovo-dag[ \t]*\r?\n([\s\S]*?)^```[ \t]*$/gm
const STREAM_KEYS = new Set([
  'stream',
  'wave',
  'title',
  'why',
  'goal',
  'verification',
  'lease',
  'dependsOn',
  'kernel',
  'allowRawSecurityTerms',
])
const GLOB_META_RE = /[*?{]/
const KERNEL_LANE_GLOBS = Object.freeze([`${KERNEL_DIR_PREFIX}**`, KERNEL_MANIFEST_REL])

/** One blueprint stream after shape validation. */
export interface BlueprintStream {
  stream: string
  wave: number
  title: string
  why: string
  goal: string
  verification: string | string[]
  lease: string[]
  dependsOn?: string[]
  kernel?: boolean
  allowRawSecurityTerms?: boolean
}

/** A running registry worker: `lease` is null when the registry row records none. */
export interface ActiveLease {
  stream: string
  branch: string | null
  lease: string[] | null
}

export interface CompileInput {
  blueprintMarkdown: string
  repoFiles: readonly string[]
  activeLeases: readonly ActiveLease[]
  kernelFiles: readonly string[]
  outDir: string
  targetBranch?: string | null
  priority?: string | null
  check?: boolean
}

export interface CompileResult {
  manifest: { title?: string; jobs: Record<string, unknown>[] }
  briefs: { stream: string; path: string; bytes: number }[]
  dagPath: string
  plan: string
  command: string
  warnings: string[]
}

export class BlueprintDagError extends Error {
  readonly errors: string[]
  readonly warnings: string[]
  constructor(errors: string[], warnings: string[] = []) {
    super(`${errors.length} blueprint error(s):\n${errors.map(e => `  - ${e}`).join('\n')}`)
    this.errors = errors
    this.warnings = warnings
  }
}

const messageOf = (err: unknown) => (err instanceof Error ? err.message : String(err))

/** The single ```json kovo-dag block, JSON-decoded (fail closed on none / several / bad JSON). */
export function extractDagBlock(markdown: string): unknown {
  const blocks = [...String(markdown ?? '').matchAll(FENCE_RE)]
  if (blocks.length === 0)
    throw new BlueprintDagError(['no ```json kovo-dag fenced block found in the blueprint'])
  if (blocks.length > 1)
    throw new BlueprintDagError([`expected exactly one kovo-dag block, found ${blocks.length}`])
  try {
    return JSON.parse(blocks[0][1])
  } catch (err) {
    throw new BlueprintDagError([`kovo-dag block is not valid JSON: ${messageOf(err)}`])
  }
}

const isText = (v: unknown): v is string => typeof v === 'string' && v.trim() !== ''
const isTextList = (v: unknown): v is string[] =>
  Array.isArray(v) && v.length > 0 && v.every(isText)

/** Shape-check one raw stream; returns it typed only when it produced no errors. */
function checkStreamShape(raw: unknown, i: number, errors: string[]): BlueprintStream | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    errors.push(`streams[${i}] must be an object`)
    return null
  }
  const r = raw as Record<string, unknown>
  const where = `streams[${i}]${isText(r.stream) ? ` (${r.stream})` : ''}`
  const before = errors.length
  const unknown = Object.keys(r).filter(k => !STREAM_KEYS.has(k))
  if (unknown.length)
    errors.push(
      `${where}: unknown key(s) ${unknown.join(', ')} (allowed: ${[...STREAM_KEYS].join(', ')})`,
    )
  for (const k of ['stream', 'title', 'why', 'goal'])
    if (!isText(r[k])) errors.push(`${where}: ${k} must be a non-empty string`)
  if (!Number.isInteger(r.wave) || Number(r.wave) < 1)
    errors.push(`${where}: wave must be a positive integer`)
  if (!isText(r.verification) && !isTextList(r.verification))
    errors.push(`${where}: verification must be a non-empty string or string array`)
  if (!isTextList(r.lease))
    errors.push(`${where}: lease must be a non-empty array of repo-relative globs`)
  if (r.dependsOn !== undefined && !(Array.isArray(r.dependsOn) && r.dependsOn.every(isText)))
    errors.push(`${where}: dependsOn must be an array of stream names`)
  for (const k of ['kernel', 'allowRawSecurityTerms'])
    if (r[k] !== undefined && typeof r[k] !== 'boolean')
      errors.push(`${where}: ${k} must be a boolean`)
  if (errors.length !== before) return null
  return {
    stream: String(r.stream),
    wave: Number(r.wave),
    title: String(r.title),
    why: String(r.why),
    goal: String(r.goal),
    verification: isText(r.verification) ? r.verification : (r.verification as string[]),
    lease: r.lease as string[],
    ...(r.dependsOn !== undefined ? { dependsOn: r.dependsOn as string[] } : {}),
    ...(r.kernel === true ? { kernel: true } : {}),
    ...(r.allowRawSecurityTerms === true ? { allowRawSecurityTerms: true } : {}),
  }
}

function checkWaveOrder(streams: BlueprintStream[], errors: string[], warnings: string[]) {
  const waveOf = new Map(streams.map(s => [s.stream, s.wave]))
  for (const s of streams) {
    for (const d of s.dependsOn ?? []) {
      const upstream = waveOf.get(d)
      if (upstream !== undefined && upstream >= s.wave)
        errors.push(
          `${s.stream} (wave ${s.wave}) dependsOn ${d} (wave ${upstream}): an upstream must be in an earlier wave`,
        )
    }
    if (s.wave > 1 && !(s.dependsOn ?? []).length)
      warnings.push(
        `${s.stream} is wave ${s.wave} but has no dependsOn: kovo-dispatch launches it immediately`,
      )
  }
}

/** Literal lease paths vs the repo tree: directory leases and basename-matched typos. */
function checkLeasePaths(
  streams: BlueprintStream[],
  repoFiles: readonly string[],
  errors: string[],
  warnings: string[],
) {
  const files = new Set(repoFiles)
  const dirs = new Set<string>()
  const byBase = new Map<string, string[]>()
  for (const f of repoFiles) {
    for (let d = posix.dirname(f); d !== '.'; d = posix.dirname(d)) dirs.add(d)
    const b = posix.basename(f)
    byBase.set(b, [...(byBase.get(b) ?? []), f])
  }
  for (const s of streams) {
    for (const g of s.lease) {
      if (GLOB_META_RE.test(g)) {
        if (!repoFiles.some(f => fileInLease(f, [g])))
          warnings.push(`${s.stream}: lease glob ${g} matches no tracked file yet`)
        continue
      }
      if (files.has(g)) continue
      if (dirs.has(g)) {
        errors.push(
          `${s.stream}: lease ${g} is a directory; lease ${g}/** (or the exact files) instead`,
        )
        continue
      }
      const near = byBase.get(posix.basename(g)) ?? []
      if (!near.length) continue // a brand-new file
      const hint = `did you mean ${near.slice(0, 3).join(', ')}${near.length > 3 ? ` (+${near.length - 3} more)` : ''}?`
      const parent = posix.dirname(g)
      if (parent === '.' || dirs.has(parent))
        warnings.push(`${s.stream}: lease ${g} is not tracked yet (new file?); ${hint}`)
      else
        errors.push(
          `${s.stream}: lease ${g} does not exist (directory ${parent}/ is not in the repo); ${hint}`,
        )
    }
  }
}

function checkKernelLane(
  streams: BlueprintStream[],
  kernelFiles: readonly string[],
  errors: string[],
) {
  for (const s of streams) {
    if (s.kernel) continue
    const hits = kernelFiles.filter(f => fileInLease(f, s.lease))
    const lane = s.lease.filter(g => KERNEL_LANE_GLOBS.some(k => leaseGlobsOverlap(g, k)))
    if (!hits.length && !lane.length) continue
    const what = [...new Set([...hits, ...lane])].slice(0, 5).join(', ')
    errors.push(
      `${s.stream}: lease covers confirmation-kernel lane path(s) ${what}; set "kernel": true (R3-05 lane) or narrow it`,
    )
  }
}

function checkActiveLeases(
  streams: BlueprintStream[],
  activeLeases: readonly ActiveLease[],
  errors: string[],
  warnings: string[],
) {
  let unleased = 0
  for (const a of activeLeases) {
    const lease = a.lease ?? []
    if (!lease.length) unleased++
    for (const s of streams) {
      if (a.stream === s.stream || a.branch === `${BRANCH_PREFIX}${s.stream}`) {
        errors.push(
          `${s.stream}: a worker for this stream is already running (registry stream ${a.stream})`,
        )
        continue
      }
      const pair = s.lease.flatMap(x =>
        lease.filter(y => leaseGlobsOverlap(x, y)).map(y => [x, y]),
      )[0]
      if (pair)
        errors.push(
          `${s.stream}: lease ${pair[0]} overlaps running worker ${a.stream}'s lease ${pair[1]}; serialize or narrow it`,
        )
    }
  }
  if (unleased)
    warnings.push(
      `${unleased} running worker(s) record no lease in the registry: only stream/branch collisions were checked for them`,
    )
}

function renderBrief(s: BlueprintStream): string {
  const verification = Array.isArray(s.verification) ? s.verification : [s.verification]
  const lines = [
    `# Stream \`${s.stream}\` — ${s.title.trim()}`,
    '',
    `Why: ${s.why.trim()}`,
    '',
    '## Goal',
    s.goal.trim(),
    '',
    '## Strictly Scoped File Lease',
    ...s.lease.map(g => `- \`${g}\``),
    '',
    '## Verification',
    ...verification.map(v => `- ${v.trim()}`),
  ]
  if (s.dependsOn?.length)
    lines.push('', `Starts after: ${s.dependsOn.map(d => `\`${d}\``).join(', ')} (wave ${s.wave}).`)
  if (s.kernel) lines.push('', 'Kernel lane: R3-05 independent kernel review applies before merge.')
  return `${lines.join('\n')}\n`
}

function toJob(s: BlueprintStream, priority: string | null): Record<string, unknown> {
  return {
    stream: s.stream,
    promptFile: `./${s.stream}.md`,
    title: s.title,
    why: s.why,
    lease: s.lease,
    ...(s.dependsOn?.length ? { dependsOn: s.dependsOn } : {}),
    ...(priority ? { priority } : {}),
    ...(s.kernel ? { kernelReview: true, allowKernel: true } : {}),
    ...(s.allowRawSecurityTerms ? { allowRawSecurityTerms: true } : {}),
  }
}

/** Run kovo-dispatch's own manifest parser over the compiled jobs; returns the parsed nodes or null. */
function dispatchParse(
  jobs: Record<string, unknown>[],
  outDir: string,
  errors: string[],
): DagNode[] | null {
  try {
    return dag.parseDagManifest(jobs, {
      baseDir: resolve(outDir),
      normalizeJob: dispatch.normalizeJob,
      UsageError: KovoDispatchUsageError,
    })
  } catch (err) {
    if (!(err instanceof KovoDispatchUsageError)) throw err
    errors.push(err.message)
    return null
  }
}

function dispatchCommand(dagPath: string, targetBranch: string | null): string {
  const rel = relative(process.cwd(), resolve(dagPath))
  const shown = rel && !rel.startsWith('..') && !isAbsolute(rel) ? rel : resolve(dagPath)
  return `node scripts/kovo-dispatch.mjs --dag ${shown}${targetBranch ? ` --target-branch ${targetBranch}` : ''}`
}

/**
 * Compile `blueprintMarkdown` into briefs + a `--dag` manifest under `outDir`. Throws `BlueprintDagError`
 * (every finding in `.errors`) before writing anything. `check: true` validates only.
 */
export function compileBlueprintToDag({
  blueprintMarkdown,
  repoFiles,
  activeLeases,
  kernelFiles,
  outDir,
  targetBranch = null,
  priority = null,
  check = false,
}: CompileInput): CompileResult {
  const parsed = extractDagBlock(blueprintMarkdown)
  if (!Array.isArray(parsed) || parsed.length === 0)
    throw new BlueprintDagError(['kovo-dag block must be a non-empty JSON array of streams'])
  const errors: string[] = []
  const warnings: string[] = []
  const shaped = parsed.map((raw, i) => checkStreamShape(raw, i, errors))
  if (errors.length) throw new BlueprintDagError(errors, warnings)
  const streams = shaped
    .filter((s): s is BlueprintStream => s !== null)
    .sort((a, b) => a.wave - b.wave)
  const waveTitle = /^#[ \t]+(.+)$/m.exec(blueprintMarkdown)?.[1].trim() ?? ''
  if (targetBranch !== null) {
    const problem = helpers.targetBranchProblem(targetBranch)
    if (problem) errors.push(`--target-branch: ${problem}`)
    const clash = streams.find(s => `${BRANCH_PREFIX}${s.stream}` === targetBranch)
    if (clash)
      errors.push(`--target-branch ${targetBranch} is also stream ${clash.stream}'s own branch`)
  }
  checkWaveOrder(streams, errors, warnings)
  checkLeasePaths(streams, repoFiles, errors, warnings)
  checkKernelLane(streams, kernelFiles, errors)
  checkActiveLeases(streams, activeLeases, errors, warnings)
  const jobs = streams.map(s => toJob(s, priority))
  const nodes = dispatchParse(jobs, outDir, errors)
  const briefs = streams.map(s => {
    const text = renderBrief(s)
    const path = join(resolve(outDir), `${s.stream}.md`)
    const bytes = Buffer.byteLength(text)
    if (bytes > BRIEF_MAX_BYTES)
      errors.push(
        `${s.stream}: brief is ${bytes} bytes (> ${BRIEF_MAX_BYTES}); tighten goal/verification`,
      )
    return { stream: s.stream, path, bytes, text }
  })
  if (nodes) {
    const textByPath = new Map(briefs.map(b => [b.path, b.text]))
    const leased = nodes.flatMap(n => (n.job ? [n.job] : []))
    const lint = briefLint.lintDispatchJobs(leased, { readFile: p => textByPath.get(p) })
    for (const r of lint.jobs)
      if (r.status === 'fail')
        errors.push(briefLint.formatBriefLintFailure(r, { prefix: TAG }).trimEnd())
  }
  if (errors.length || !nodes) throw new BlueprintDagError(errors, warnings)
  const dagPath = join(outDir, DAG_FILE)
  const manifest = { ...(waveTitle ? { title: waveTitle } : {}), jobs }
  if (!check) {
    mkdirSync(outDir, { recursive: true })
    for (const b of briefs) writeFileSync(b.path, b.text)
    writeFileSync(dagPath, `${JSON.stringify(manifest, null, 2)}\n`)
  }
  return {
    manifest,
    briefs: briefs.map(({ stream, path, bytes }) => ({ stream, path, bytes })),
    dagPath,
    plan: dag.formatDagPlan(nodes, { autoMerge: true, waveTitle }),
    command: dispatchCommand(dagPath, targetBranch),
    warnings,
  }
}

// --- CLI ---------------------------------------------------------------------------------------------

const USAGE =
  'usage: node scripts/blueprint-to-dag.mts <blueprint.md> --out <dir> [--target-branch <ref>] [--priority <p>] [--check]'

class UsageError extends Error {}

interface CliOpts {
  blueprint: string | null
  out: string | null
  targetBranch: string | null
  priority: string | null
  check: boolean
  help: boolean
}

function parseArgs(argv: readonly string[]): CliOpts {
  const opts: CliOpts = {
    blueprint: null,
    out: null,
    targetBranch: null,
    priority: null,
    check: false,
    help: false,
  }
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    const take = () => {
      const v = argv[i + 1]
      if (!v || v.startsWith('--')) throw new UsageError(`${a} needs a value`)
      i++
      return v
    }
    if (a === '--out') opts.out = take()
    else if (a === '--target-branch') opts.targetBranch = take()
    else if (a === '--priority') opts.priority = take()
    else if (a === '--check') opts.check = true
    else if (a === '-h' || a === '--help') opts.help = true
    else if (a.startsWith('-')) throw new UsageError(`unknown option ${a}`)
    else if (opts.blueprint) throw new UsageError(`unexpected argument ${JSON.stringify(a)}`)
    else opts.blueprint = a
  }
  if (!opts.help && (!opts.blueprint || !opts.out))
    throw new UsageError('need <blueprint.md> and --out <dir>')
  return opts
}

function git(cwd: string, args: string[]): string {
  const r = spawnSync('git', ['-C', cwd, ...args], { encoding: 'utf8', maxBuffer: 256 << 20 })
  if (r.status !== 0)
    throw new UsageError(
      `git ${args.join(' ')} failed in ${cwd}: ${(r.stderr || r.error?.message || '').trim()}`,
    )
  return r.stdout
}

/** Running workers from the registry (dead PIDs reconciled away). Missing file = none; unreadable = fail closed. */
function readActiveLeases(env: NodeJS.ProcessEnv): ActiveLease[] {
  const path = registry.workerRegistryPath(env)
  if (!existsSync(path)) return []
  let raw: unknown
  try {
    raw = JSON.parse(readFileSync(path, 'utf8'))
  } catch (err) {
    throw new UsageError(`worker registry ${path} is unreadable: ${messageOf(err)}`)
  }
  return Object.entries(priorities.reconcileRegistry(raw).workers)
    .filter(([, w]) => w.status === 'running')
    .map(([key, w]) => ({
      stream: w.stream ?? key,
      branch: w.branch ?? null,
      lease: isTextList(w.lease) ? w.lease : null,
    }))
}

function readKernelFiles(root: string, warnings: string[]): string[] {
  if (!existsSync(join(root, KERNEL_MANIFEST_REL))) {
    warnings.push(
      `${KERNEL_MANIFEST_REL} not found in ${root}: only ${KERNEL_DIR_PREFIX}** is treated as kernel lane`,
    )
    return []
  }
  return [...kernelLane.loadKernelManifest(root)]
}

interface CliIo {
  stdout: NodeJS.WritableStream
  stderr: NodeJS.WritableStream
  env: NodeJS.ProcessEnv
}

function main(argv: readonly string[], { stdout, stderr, env }: CliIo): number {
  try {
    const opts = parseArgs(argv)
    if (opts.help || !opts.blueprint || !opts.out) {
      stdout.write(`${USAGE}\n`)
      return 0
    }
    const markdown = readFileSync(resolve(opts.blueprint), 'utf8')
    const root = git(process.cwd(), ['rev-parse', '--show-toplevel']).trim()
    const repoFiles = git(root, ['ls-files', '-z']).split('\0').filter(Boolean)
    const preWarnings: string[] = []
    const result = compileBlueprintToDag({
      blueprintMarkdown: markdown,
      repoFiles,
      activeLeases: readActiveLeases(env),
      kernelFiles: readKernelFiles(root, preWarnings),
      outDir: opts.out,
      targetBranch: opts.targetBranch,
      priority: opts.priority,
      check: opts.check,
    })
    for (const w of [...preWarnings, ...result.warnings]) stderr.write(`${TAG} WARN ${w}\n`)
    stdout.write(result.plan)
    for (const b of result.briefs)
      stdout.write(`${TAG} brief ${b.stream} ${b.bytes}B${opts.check ? '' : ` -> ${b.path}`}\n`)
    stdout.write(
      opts.check
        ? `${TAG} CHECK_OK streams=${result.briefs.length} (nothing written)\n`
        : `${TAG} wrote ${result.dagPath}\n`,
    )
    stdout.write(`${result.command}\n`)
    return 0
  } catch (err) {
    if (err instanceof BlueprintDagError) {
      for (const w of err.warnings) stderr.write(`${TAG} WARN ${w}\n`)
      for (const e of err.errors) stderr.write(`${TAG} ERROR ${e}\n`)
      return 1
    }
    const enoent = err instanceof Error && 'code' in err && err.code === 'ENOENT'
    if (err instanceof UsageError || enoent) {
      stderr.write(`${TAG} ${messageOf(err)}\n${USAGE}\n`)
      return 2
    }
    throw err
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    process.exitCode = main(process.argv.slice(2), {
      stdout: process.stdout,
      stderr: process.stderr,
      env: process.env,
    })
  } catch (err) {
    process.stderr.write(`${TAG} fatal: ${err instanceof Error ? err.stack : String(err)}\n`)
    process.exitCode = 1
  }
}
