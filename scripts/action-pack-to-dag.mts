#!/usr/bin/env node
/**
 * action-pack-to-dag (`FLEET-LEVERAGE-AUTOMATIONS: d`): compile one `kovo.action-pack/v1` triage pack
 * (scripts/lib/action-pack-schema.mts) into runnable `kovo-dispatch --dag` manifests in one command.
 *
 *   node scripts/action-pack-to-dag.mts <pack.json> --out <dir> [--leases <leases.json>] [--register-wave]
 *
 * `partitionActionPack({ pack, activeLeases, repoFiles })` is pure and deterministic. Items are visited in
 * priority order (p0..p3, then pack order) and land in exactly one bucket:
 *   - `blocked`: a file sits inside an active lease (or the item's own stream is already running), or it
 *     shares a file with an earlier ready item of the OTHER lane (the two lanes are separate DAGs and cannot
 *     `dependsOn` each other). Every conflict names the exact branch to `waitForMergedBranch` on.
 *   - `readyNonKernel` / `readyKernel`: zero active-lease overlap; a later item sharing files with earlier
 *     items of the same lane is serialized behind them with `dependsOn` (one writer per file).
 * Each file path is checked against `repoFiles`: a missing path whose basename matches exactly one tracked
 * file is a typo (fail closed, with the suggestion); any other missing path is a new file.
 *
 * CLI: `repoFiles` = `git ls-files` of the cwd repo; `activeLeases` = `--leases <json>` ([{ branch, stream,
 * lease, runId? }]) or, by default, every pending/active leased node of this repo's live `--dag` runs
 * (`$KOVO_STATE_DIR/dag-runs/<run>/meta.json`, scripts/lib/kovo-dispatch-dag-inbox.mts). It writes
 * `<out>/briefs/<id>.md` (<= BRIEF_MAX_BYTES, worker-brief lint clean), `nonkernel.dag.json`,
 * `kernel.dag.json` (`kernelReview` + `allowKernel` per job) and `blocked.json`, then prints the dispatch and
 * `wave-ledger.mjs register` commands (paths relative to the repo root); `--register-wave` also runs the
 * register command. Any typo, oversized brief or brief-lint finding exits 1 before writing anything.
 * Exit 2 = usage error.
 */
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs'
import { basename, dirname, isAbsolute, join, relative, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  parseActionPack,
  type ActionPackItemV1,
  type ActionPackV1,
} from './lib/action-pack-schema.mts'
import { dagRunsDir, readDagRunMeta } from './lib/kovo-dispatch-dag-inbox.mts'

interface BriefLintFinding {
  id: string
  line: number
  matched: string
  replacement: string
  rationale: string
}
const sibling = (rel: string) => new URL(rel, import.meta.url).href
const { fileInLease } = (await import(sibling('./lib/kovo-dispatch-greening.mjs'))) as {
  fileInLease(file: string, lease: readonly string[]): boolean
}
const { formatBriefLintFailure, lintWorkerBrief } = (await import(
  sibling('./check-worker-brief.mjs')
)) as {
  lintWorkerBrief(text: string): { ok: boolean; findings: BriefLintFinding[] }
  formatBriefLintFailure(
    job: { stream: string; promptFile: string; findings: BriefLintFinding[] },
    o: { prefix: string },
  ): string
}

/** Spec ceiling for one generated worker brief; an oversized brief fails closed (never truncated). */
export const BRIEF_MAX_BYTES = 1536
export const BLOCKED_SCHEMA_VERSION = 'kovo.action-pack-blocked/v1'
const PRIORITY_RANK = Object.freeze({ p0: 0, p1: 1, p2: 2, p3: 3 })
const LIVE_STATUSES = new Set(['pending', 'active'])
const WAVE_LEDGER = 'scripts/wave-ledger.mjs'

export interface ActiveLease {
  branch: string
  stream: string
  lease: string[]
  runId: string | null
}
export interface Conflict {
  source: 'active-lease' | 'pack-sibling'
  branch: string
  stream: string
  runId: string | null
  files: string[]
}
export interface ReadyEntry {
  item: ActionPackItemV1
  dependsOn: string[]
}
export interface BlockedEntry {
  item: ActionPackItemV1
  conflicts: Conflict[]
  waitForMergedBranch: string[]
}
export interface Partition {
  pack: ActionPackV1
  order: string[]
  readyNonKernel: ReadyEntry[]
  readyKernel: ReadyEntry[]
  blocked: BlockedEntry[]
  typos: { itemId: string; file: string; suggestion: string }[]
  newFiles: { itemId: string; file: string }[]
}

class UsageError extends Error {}

const branchOf = (stream: string) => `agents/${stream}`
const sharedFiles = (a: ActionPackItemV1, b: ActionPackItemV1) =>
  a.files.filter(f => b.files.includes(f))

/** Missing-path triage: a unique basename match among tracked files is a typo, anything else a new file. */
function classifyPaths(items: ActionPackItemV1[], repoFiles: readonly string[]) {
  const tracked = new Set(repoFiles)
  const byBase = new Map<string, string[]>()
  for (const f of tracked) byBase.set(basename(f), [...(byBase.get(basename(f)) ?? []), f])
  const typos: Partition['typos'] = []
  const newFiles: Partition['newFiles'] = []
  for (const item of items) {
    for (const file of item.files.filter(f => !tracked.has(f))) {
      const hits = byBase.get(basename(file)) ?? []
      if (hits.length === 1) typos.push({ itemId: item.id, file, suggestion: hits[0] })
      else newFiles.push({ itemId: item.id, file })
    }
  }
  return { typos, newFiles }
}

function activeConflicts(item: ActionPackItemV1, activeLeases: readonly ActiveLease[]): Conflict[] {
  const out: Conflict[] = []
  for (const a of activeLeases) {
    const files = item.files.filter(f => fileInLease(f, a.lease))
    if (files.length === 0 && a.stream !== item.stream) continue
    out.push({ source: 'active-lease', branch: a.branch, stream: a.stream, runId: a.runId, files })
  }
  return out
}

/**
 * Pure, deterministic partition. `pack` is validated with the strict schema; `activeLeases` carry lease
 * globs; `repoFiles` is every tracked repo-relative path.
 */
export function partitionActionPack(input: {
  pack: unknown
  activeLeases: readonly ActiveLease[]
  repoFiles: readonly string[]
}): Partition {
  const parsed = parseActionPack(input.pack)
  const order = parsed.items
    .map((item, i) => ({ item, i }))
    .sort((a, b) => PRIORITY_RANK[a.item.priority] - PRIORITY_RANK[b.item.priority] || a.i - b.i)
    .map(x => x.item)
  const { typos, newFiles } = classifyPaths(order, input.repoFiles)
  const lanes: { nonKernel: ReadyEntry[]; kernel: ReadyEntry[] } = { nonKernel: [], kernel: [] }
  const blocked: BlockedEntry[] = []
  for (const item of order) {
    const own = item.kernel ? lanes.kernel : lanes.nonKernel
    const other = item.kernel ? lanes.nonKernel : lanes.kernel
    const conflicts: Conflict[] = [
      ...activeConflicts(item, input.activeLeases),
      ...other
        .filter(r => sharedFiles(item, r.item).length > 0)
        .map(r => ({
          source: 'pack-sibling' as const,
          branch: branchOf(r.item.stream),
          stream: r.item.stream,
          runId: null,
          files: sharedFiles(item, r.item),
        })),
    ]
    if (conflicts.length > 0) {
      const waitForMergedBranch = [...new Set(conflicts.map(c => c.branch))]
      blocked.push({ item, conflicts, waitForMergedBranch })
      continue
    }
    const dependsOn = own.filter(r => sharedFiles(item, r.item).length > 0).map(r => r.item.id)
    own.push({ item, dependsOn })
  }
  return {
    pack: parsed,
    order: order.map(i => i.id),
    readyNonKernel: lanes.nonKernel,
    readyKernel: lanes.kernel,
    blocked,
    typos,
    newFiles,
  }
}

/** One crisp worker brief (markdown) for an item. */
export function renderBrief(item: ActionPackItemV1, pack: ActionPackV1): string {
  const lane = item.kernel ? 'KERNEL lane (R3-05 pre-merge review)' : 'non-kernel lane'
  return [
    `# ${item.title}`,
    '',
    `Wave \`${pack.waveId}\` (room \`${pack.requesterRoom}\`) · item \`${item.id}\` · ${item.priority} · ${lane}`,
    '',
    '## Why',
    item.why,
    '',
    '## Goal',
    item.goal,
    '',
    '## Strict file lease',
    ...item.files.map(f => `- \`${f}\``),
    '',
    '## Verification',
    item.verification,
    ...(item.fpPin ? ['', '## Rejecting FP pin', item.fpPin] : []),
    '',
  ].join('\n')
}

function dagJob({ item, dependsOn }: ReadyEntry) {
  return {
    id: item.id,
    stream: item.stream,
    promptFile: `briefs/${item.id}.md`,
    lease: item.files,
    dependsOn,
    title: item.title,
    why: item.why,
    ...(item.kernel ? { kernelReview: true, allowKernel: true } : {}),
  }
}

/** `{ files: { relPath: content }, errors }` for the whole output set (nothing is written here). */
export function compileActionPack(result: Partition): {
  files: Record<string, string | object>
  errors: string[]
} {
  const { pack } = result
  const errors = result.typos.map(
    t => `${t.itemId}: unknown file ${t.file} (did you mean ${t.suggestion}?)`,
  )
  const files: Record<string, string | object> = {}
  for (const { item } of [...result.readyNonKernel, ...result.readyKernel, ...result.blocked]) {
    const promptFile = `briefs/${item.id}.md`
    const brief = renderBrief(item, pack)
    const bytes = Buffer.byteLength(brief)
    if (bytes > BRIEF_MAX_BYTES) {
      errors.push(
        `${item.id}: brief is ${bytes} bytes > BRIEF_MAX_BYTES=${BRIEF_MAX_BYTES} (tighten it)`,
      )
    }
    const lint = lintWorkerBrief(brief)
    if (!lint.ok) {
      const where = { stream: item.stream, promptFile, findings: lint.findings }
      errors.push(formatBriefLintFailure(where, { prefix: '[action-pack-to-dag]' }).trimEnd())
    }
    files[promptFile] = brief
  }
  const dag = (lane: string, entries: ReadyEntry[]) => ({
    title: `${pack.waveId} ${lane}`,
    jobs: entries.map(dagJob),
  })
  files['nonkernel.dag.json'] = dag('non-kernel', result.readyNonKernel)
  files['kernel.dag.json'] = dag('kernel', result.readyKernel)
  files['blocked.json'] = {
    schemaVersion: BLOCKED_SCHEMA_VERSION,
    waveId: pack.waveId,
    requesterRoom: pack.requesterRoom,
    blocked: result.blocked.map(({ item, conflicts, waitForMergedBranch }) => ({
      id: item.id,
      stream: item.stream,
      priority: item.priority,
      kernel: item.kernel,
      files: item.files,
      promptFile: `briefs/${item.id}.md`,
      waitForMergedBranch,
      conflicts,
    })),
  }
  return { files, errors }
}

/** The wave-ledger registration argv (after `node`) for a compiled output dir. */
export function waveRegisterArgv(pack: ActionPackV1, outDir: string): string[] {
  return [
    WAVE_LEDGER,
    'register',
    '--wave',
    pack.waveId,
    '--room',
    pack.requesterRoom,
    '--dag',
    join(outDir, 'nonkernel.dag.json'),
    '--dag',
    join(outDir, 'kernel.dag.json'),
    '--blocked',
    join(outDir, 'blocked.json'),
  ]
}

function git(cwd: string, args: string[]): string {
  const r = spawnSync('git', args, { cwd, encoding: 'utf8' })
  if (r.status !== 0) {
    throw new UsageError(`git ${args.join(' ')} failed in ${cwd}: ${(r.stderr || '').trim()}`)
  }
  return r.stdout
}

function pidAlive(pid: number): boolean {
  try {
    process.kill(pid, 0)
    return true
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === 'EPERM'
  }
}

/** Pending/active leased nodes of this repo's live `--dag` runs; garbled descriptors are reported. */
export function liveDagLeases(o: {
  env: NodeJS.ProcessEnv
  mainRepo: string
  warn: (s: string) => void
}): ActiveLease[] {
  const root = dagRunsDir(o.env)
  if (!existsSync(root)) return []
  const out: ActiveLease[] = []
  for (const name of readdirSync(root).sort()) {
    if (name.startsWith('.')) continue
    const read = readDagRunMeta(join(root, name))
    if (!read.ok) {
      o.warn(`dag-run ${name}: ${read.why} (skipped)`)
      continue
    }
    const { meta } = read
    if (meta.closed || meta.repo !== o.mainRepo || !pidAlive(meta.pid)) continue
    for (const n of meta.nodes) {
      if (!LIVE_STATUSES.has(n.status) || !n.stream || !n.lease) continue
      out.push({ branch: branchOf(n.stream), stream: n.stream, lease: n.lease, runId: meta.runId })
    }
  }
  return out
}

function readJson(path: string, what: string): unknown {
  try {
    return JSON.parse(readFileSync(path, 'utf8'))
  } catch (err) {
    throw new UsageError(`cannot read ${what} ${path}: ${(err as Error).message}`)
  }
}

function parseLeasesFile(path: string): ActiveLease[] {
  const raw = readJson(path, '--leases')
  const ok = (l: any) =>
    Boolean(l) &&
    typeof l.branch === 'string' &&
    typeof l.stream === 'string' &&
    (l.runId === undefined || l.runId === null || typeof l.runId === 'string') &&
    Array.isArray(l.lease) &&
    l.lease.every((g: unknown) => typeof g === 'string' && g)
  if (!Array.isArray(raw) || !raw.every(ok)) {
    throw new UsageError(`--leases ${path}: expected [{ branch, stream, lease: string[], runId? }]`)
  }
  return raw.map(l => ({
    branch: l.branch,
    stream: l.stream,
    lease: l.lease,
    runId: l.runId ?? null,
  }))
}

interface CliOptions {
  packPath: string
  out: string
  leases: string | null
  registerWave: boolean
}

function parseArgs(argv: readonly string[]): CliOptions {
  let packPath: string | null = null
  const vals: { out: string | null; leases: string | null } = { out: null, leases: null }
  let registerWave = false
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    if (a === '--out' || a === '--leases') {
      const v = argv[++i]
      if (!v) throw new UsageError(`${a} needs a value`)
      vals[a === '--out' ? 'out' : 'leases'] = v
    } else if (a === '--register-wave') registerWave = true
    else if (a.startsWith('-')) throw new UsageError(`unknown flag ${a}`)
    else if (packPath) throw new UsageError(`unexpected argument ${a}`)
    else packPath = a
  }
  if (!packPath || !vals.out) {
    throw new UsageError(
      'usage: action-pack-to-dag.mts <pack.json> --out <dir> [--leases <json>] [--register-wave]',
    )
  }
  return { packPath, out: vals.out, leases: vals.leases, registerWave }
}

export function main(
  argv: readonly string[] = process.argv.slice(2),
  { env = process.env, cwd = process.cwd() } = {},
): number {
  const say = (s: string) => process.stdout.write(`${s}\n`)
  const warn = (s: string) => process.stderr.write(`[action-pack-to-dag] ${s}\n`)
  let opts: CliOptions, repoRoot: string, activeLeases: ActiveLease[], result: Partition
  try {
    opts = parseArgs(argv)
    repoRoot = git(cwd, ['rev-parse', '--show-toplevel']).trim()
    const pack = readJson(resolve(cwd, opts.packPath), 'pack')
    const commonDir = git(repoRoot, ['rev-parse', '--path-format=absolute', '--git-common-dir'])
    const mainRepo = dirname(commonDir.trim())
    const repoFiles = git(repoRoot, ['ls-files', '-z']).split('\0').filter(Boolean)
    activeLeases = opts.leases
      ? parseLeasesFile(resolve(cwd, opts.leases))
      : liveDagLeases({ env, mainRepo, warn })
    result = partitionActionPack({ pack, activeLeases, repoFiles })
  } catch (err) {
    warn((err as Error).message)
    return err instanceof UsageError ? 2 : 1
  }
  const { files, errors } = compileActionPack(result)
  if (errors.length > 0) {
    for (const e of errors) warn(e)
    warn(`${errors.length} error(s); nothing written`)
    return 1
  }
  const outDir = resolve(cwd, opts.out)
  mkdirSync(join(outDir, 'briefs'), { recursive: true })
  for (const [rel, content] of Object.entries(files)) {
    const body = typeof content === 'string' ? content : `${JSON.stringify(content, null, 2)}\n`
    writeFileSync(join(outDir, rel), body)
  }
  const inRepo = relative(repoRoot, outDir)
  const shown = inRepo.startsWith('..') || isAbsolute(inRepo) ? outDir : inRepo || '.'
  for (const n of result.newFiles) say(`new file: ${n.itemId} -> ${n.file}`)
  say(
    `wave ${result.pack.waveId}: ${result.readyNonKernel.length} non-kernel, ` +
      `${result.readyKernel.length} kernel, ${result.blocked.length} blocked ` +
      `(active leases: ${activeLeases.length})`,
  )
  for (const b of result.blocked) {
    say(`blocked: ${b.item.id} waitForMergedBranch ${b.waitForMergedBranch.join(', ')}`)
  }
  for (const [lane, entries] of [
    ['nonkernel', result.readyNonKernel],
    ['kernel', result.readyKernel],
  ] as const) {
    if (entries.length > 0) {
      say(`dispatch: node scripts/kovo-dispatch.mjs --dag ${join(shown, `${lane}.dag.json`)}`)
    }
  }
  const register = waveRegisterArgv(result.pack, shown)
  say(`register: node ${register.join(' ')}`)
  if (!opts.registerWave) return 0
  if (!existsSync(join(repoRoot, WAVE_LEDGER))) {
    warn(
      `--register-wave: ${WAVE_LEDGER} not found in ${repoRoot}; artifacts written, wave NOT registered`,
    )
    return 1
  }
  const r = spawnSync(process.execPath, register, { cwd: repoRoot, stdio: 'inherit', env })
  if (r.status !== 0)
    warn(`--register-wave: ${WAVE_LEDGER} register exited ${r.status ?? r.signal}`)
  return r.status === 0 ? 0 : 1
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = main()
}
