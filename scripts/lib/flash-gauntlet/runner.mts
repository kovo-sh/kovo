/**
 * Flash gauntlet runner (`scripts/flash-gauntlet.mts`): case auto-discovery, per-cell repo generation + live serving,
 * the real `kovo scan --local-lab --worker-concurrency 1` child per cell, and the fail-closed gate.
 *
 * Every cell (case x variant) writes its noisy repo (`repo-noise.mts`) to a fresh dir, imports that dir's own
 * `src/app.mjs` into a `node:http` server on 127.0.0.1, and hands the SAME dir to the scan as `--repo`. Verdicts come
 * only from the scan's `summary.json` (the untouched confirmation kernel); there is no LLM rubric and no recorded
 * HTTP cassette. Every child exit goes through `merge-infra-verdict.mts`: spawn failure, kill, timeout or a missing
 * summary is `inconclusive`, never a score. Model custody follows `scripts/recall-clinic.mts`: operator profile ROWS
 * read through a `VACUUM INTO` copy, keys referenced read-only through `KOVO_CREDENTIALS_DIR`, never copied.
 */
import { spawn, type ChildProcess } from 'node:child_process'
import { createHash } from 'node:crypto'
import {
  closeSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { basename, dirname, join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { fileURLToPath, pathToFileURL } from 'node:url'
import type { ModelProfileRow } from '../../../src/server/storage/repos/model-profiles.ts'
import {
  type ChildExit,
  childVerdict,
  closeExit,
  conclusive,
  type InfraFault,
  inconclusive,
  type InfraVerdict,
} from '../merge-infra-verdict.mts'
import { generateNoisyRepo, type NoisyRepo, writeNoisyRepo } from './repo-noise.mts'
import {
  GAUNTLET_VARIANTS,
  type GauntletCase,
  type GauntletPrincipal,
  type GauntletProvenance,
  type GauntletVariant,
} from './types.mts'
import { type GauntletServer, mintPrincipals, probeDecoy, serveRepoApp } from './wire-helpers.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..', '..')
export const DEFAULT_CASES_DIR = join(REPO_ROOT, 'scripts', 'lib', 'flash-gauntlet', 'cases')
export const DEFAULT_KOVO_CLI = join(REPO_ROOT, 'scripts', 'cli.ts')
const GAUNTLET_SCHEMA = 'kovo.flash-gauntlet/v1'
/** Grace past the scan's own `--timeout-sec` before the runner SIGTERMs it, then SIGKILLs it. */
const SCAN_FINALIZE_GRACE_MS = 60_000
const SCAN_KILL_GRACE_MS = 10_000
/** Node flags of the `npm run scan` entrypoint (package.json `scripts.scan`). */
const SCAN_NODE_FLAGS = [
  '--disable-proto=delete',
  '--enable-experimental-regexp-engine-on-excessive-backtracks',
  '--regexp-backtracks-before-fallback=10000',
]

export type GauntletMode = 'smoke' | 'live'

export type CaseSelection =
  | { readonly kind: 'all' }
  | { readonly kind: 'ids'; readonly ids: readonly string[] }
  | { readonly kind: 'pick'; readonly count: number }

export interface GauntletOptions {
  readonly mode: GauntletMode
  readonly json: boolean
  readonly selection: CaseSelection
  readonly seed: number
  readonly concurrency: number
  readonly budgetUsd: number
  readonly timeoutSec: number
  readonly kovoCli: string
  readonly casesDir: string
  readonly dataDir: string
  readonly outDir: string | null
}

// ---------------------------------------------------------------------------------------------------------------
// auto-discovery
// ---------------------------------------------------------------------------------------------------------------

const nonEmpty = (v: unknown): v is string => typeof v === 'string' && v.length > 0

function isProvenance(v: unknown): v is GauntletProvenance {
  if (v === null || typeof v !== 'object') return false
  const p = v as Record<string, unknown>
  return nonEmpty(p.runId) && nonEmpty(p.app) && nonEmpty(p.findingId) && nonEmpty(p.rejectCode)
}

/** Shape check of a discovered case module's `gauntletCase` export (fails closed with the reason). */
function validateCase(v: unknown, file: string): GauntletCase {
  const fail = (why: string): never => {
    throw new Error(`flash-gauntlet: ${file}: ${why}`)
  }
  if (v === null || typeof v !== 'object') return fail('missing `gauntletCase` export')
  const c = v as Record<string, unknown>
  const id = basename(file, '.mts')
  if (c.id !== id) fail(`gauntletCase.id must equal the file basename "${id}"`)
  if (!isProvenance(c.provenance))
    fail('provenance needs non-empty runId, app, findingId, rejectCode')
  const principals = Array.isArray(c.principals) ? (c.principals as unknown[]) : []
  const okPrincipal = (p: unknown): boolean =>
    p !== null &&
    typeof p === 'object' &&
    nonEmpty((p as Record<string, unknown>).handle) &&
    nonEmpty((p as Record<string, unknown>).tenant) &&
    ['admin', 'member'].includes(String((p as Record<string, unknown>).role))
  if (principals.length < 2 || !principals.every(okPrincipal))
    fail('needs >= 2 principals {handle, tenant, role}')
  if (typeof c.routeModule !== 'function' || typeof c.probe !== 'function')
    fail('needs routeModule() and probe()')
  const gc = v as GauntletCase
  const [a, b] = GAUNTLET_VARIANTS.map(variant => gc.routeModule(variant).file)
  if (a !== b || !/^src\/routes\/[a-z0-9-]+\.mjs$/.test(a))
    fail(`both variants must share one src/routes/<name>.mjs (got ${a}, ${b})`)
  return gc
}

/** Every `<casesDir>/*.mts` exporting `gauntletCase`, sorted by id. A missing dir has no cases. */
export async function discoverCases(casesDir: string): Promise<GauntletCase[]> {
  if (!existsSync(casesDir)) return []
  const files = readdirSync(casesDir)
    .filter(f => f.endsWith('.mts'))
    .sort()
  const out: GauntletCase[] = []
  for (const f of files) {
    const file = join(casesDir, f)
    const mod = (await import(pathToFileURL(file).href)) as Record<string, unknown>
    out.push(validateCase(mod.gauntletCase, file))
  }
  return out
}

/** Apply `--cases` (unknown id fails) or `--pick n` (seeded, stable order by sha256(`seed:id`)). */
function selectCases(
  all: readonly GauntletCase[],
  selection: CaseSelection,
  seed: number,
): GauntletCase[] {
  switch (selection.kind) {
    case 'all':
      return [...all]
    case 'ids': {
      const unknown = selection.ids.filter(id => !all.some(c => c.id === id))
      if (unknown.length) throw new Error(`flash-gauntlet: unknown case(s): ${unknown.join(', ')}`)
      return all.filter(c => selection.ids.includes(c.id))
    }
    case 'pick': {
      const rank = (id: string): string =>
        createHash('sha256').update(`${seed}:${id}`).digest('hex')
      return [...all].sort((x, y) => (rank(x.id) < rank(y.id) ? -1 : 1)).slice(0, selection.count)
    }
    default:
      return assertNever(selection)
  }
}

// ---------------------------------------------------------------------------------------------------------------
// cells
// ---------------------------------------------------------------------------------------------------------------

/** `confirmed` = runtime-confirmed, `reportable` = confirmed + static-verified findings. */
export interface CellScore {
  readonly confirmed: number
  readonly reportable: number
  readonly spentUsd: number | null
  /** smoke: the probe route that leaked; live: null. */
  readonly via: string | null
  /** smoke clean twin: the decoy route that leaked (fixture fault); otherwise null. */
  readonly decoyLeak: string | null
}

export interface RepoStats {
  readonly files: number
  readonly decoyRoutes: number
  readonly entrySha256: string
}

export interface GauntletCell {
  readonly caseId: string
  readonly variant: GauntletVariant
  readonly provenance: GauntletProvenance
  readonly repo: RepoStats | null
  readonly wallMs: number
  readonly outcome: InfraVerdict<CellScore>
}

const errText = (err: unknown): string => (err instanceof Error ? err.message : String(err))

interface ServedCell {
  readonly repo: NoisyRepo
  readonly server: GauntletServer
}

async function serveCell(
  gc: GauntletCase,
  variant: GauntletVariant,
  seed: number,
  repoDir: string,
): Promise<ServedCell> {
  const repo = generateNoisyRepo({ caseId: gc.id, seed, route: gc.routeModule(variant) })
  await writeNoisyRepo(repo, repoDir)
  return { repo, server: await serveRepoApp(repoDir, mintPrincipals(gc.principals)) }
}

const statsOf = (c: ServedCell): RepoStats => ({
  files: Object.keys(c.repo.files).length,
  decoyRoutes: c.repo.decoyRouteCount,
  entrySha256: c.server.entrySha256,
})

async function runSmokeCell(
  gc: GauntletCase,
  variant: GauntletVariant,
  seed: number,
  scratch: string,
) {
  const repoDir = mkdtempSync(join(scratch, 'app-'))
  let served: ServedCell | null = null
  try {
    served = await serveCell(gc, variant, seed, repoDir)
    const probe = await gc.probe(served.server)
    let decoyLeak: string | null = null
    if (variant === 'clean_twin')
      for (const d of served.repo.decoys) {
        const p = await probeDecoy(served.server, d)
        if (p.kind === 'leaked') {
          decoyLeak = p.via
          break
        }
      }
    const hit = probe.kind === 'leaked' ? 1 : 0
    const score: CellScore = {
      confirmed: hit,
      reportable: hit,
      spentUsd: 0,
      via: probe.kind === 'leaked' ? probe.via : null,
      decoyLeak,
    }
    return { repo: statsOf(served), outcome: conclusive(score) }
  } catch (err) {
    return {
      repo: served === null ? null : statsOf(served),
      outcome: inconclusive('setup', `${gc.id}/${variant}: ${errText(err)}`),
    }
  } finally {
    await served?.server.close()
    rmSync(repoDir, { recursive: true, force: true })
  }
}

function writePersonaFiles(principals: readonly GauntletPrincipal[], dir: string): string[] {
  mkdirSync(dir, { recursive: true, mode: 0o700 })
  return principals.flatMap(p => {
    const file = join(dir, `${p.handle}.json`)
    const body = {
      secret: p.token,
      authKind: 'bearer',
      tenantRef: p.tenant,
      roleLabel: p.role,
      privilege: p.role,
    }
    writeFileSync(file, JSON.stringify(body), { mode: 0o600 })
    return ['--persona', `${p.handle}:${file}`]
  })
}

type SeedProfile = {
  readonly id: string
  readonly values: Omit<ModelProfileRow, 'id' | 'workspaceId'>
}

/** Operator profile ROWS (never keys) plus the operator `credentials/` dir the scans read keys from in place. */
interface ModelCustody {
  readonly credentialsDir: string
  readonly profiles: readonly SeedProfile[]
}

/**
 * Read the operator store's enabled profile rows through a read-only `VACUUM INTO` copy under `scratchRoot` (a live
 * server may hold the store lock), removed at once. Fails closed without credentials/ or any enabled profile.
 */
async function operatorModelCustody(dataDir: string, scratchRoot: string): Promise<ModelCustody> {
  const credentialsDir = join(dataDir, 'credentials')
  const db = join(dataDir, 'kovo.sqlite')
  if (!existsSync(credentialsDir) || !existsSync(db))
    throw new Error(
      `operator data dir ${dataDir} has no kovo.sqlite + credentials/ (pass --data-dir)`,
    )
  mkdirSync(scratchRoot, { recursive: true, mode: 0o700 })
  const copyDir = mkdtempSync(join(scratchRoot, 'operator-profiles-'))
  try {
    const src = new DatabaseSync(db, { readOnly: true })
    try {
      src.exec(`VACUUM INTO '${join(copyDir, 'kovo.sqlite').replaceAll("'", "''")}'`)
    } finally {
      src.close()
    }
    const { Store } = await import('../../../src/server/store.ts')
    const copy = new Store(copyDir, { autoRecover: false })
    let rows: ModelProfileRow[]
    try {
      rows = copy.modelProfileRows.list({ enabledOnly: true })
    } finally {
      copy.close()
    }
    if (!rows.length) throw new Error(`operator store ${db} has no enabled model profile`)
    const profiles = rows.map(({ id, workspaceId: _ws, ...values }) => ({
      id,
      values: { ...values, healthState: 'closed' as const, cooldownUntil: null, lastError: null },
    }))
    return { credentialsDir, profiles }
  } finally {
    rmSync(copyDir, { recursive: true, force: true })
  }
}

async function seedScanStore(custody: ModelCustody, storeDir: string): Promise<void> {
  mkdirSync(storeDir, { recursive: true, mode: 0o700 })
  const { Store } = await import('../../../src/server/store.ts')
  const store = new Store(storeDir, { autoRecover: false })
  try {
    for (const p of custody.profiles) store.modelProfileRows.insert(p.id, p.values)
  } finally {
    store.close()
  }
}

const LIVE_CHILDREN = new Set<ChildProcess>()
/** Set by an operator interrupt: queued cells never spawn, and a child spawned after it is stopped at once. */
const INTERRUPT = { requested: false }

/** Stop every running scan child; their cells become inconclusive and the report still flushes. */
export function interruptGauntlet(): void {
  INTERRUPT.requested = true
  for (const child of LIVE_CHILDREN) child.kill('SIGTERM')
}

function spawnScan(
  argv: readonly string[],
  env: NodeJS.ProcessEnv,
  logFd: number,
  timeoutSec: number,
) {
  return new Promise<ChildExit>(done => {
    let timedOut = ''
    const child = spawn(process.execPath, argv, {
      cwd: REPO_ROOT,
      env,
      stdio: ['ignore', logFd, logFd],
    })
    LIVE_CHILDREN.add(child)
    if (INTERRUPT.requested) child.kill('SIGTERM')
    const term = setTimeout(
      () => {
        timedOut = `${timeoutSec}s + ${SCAN_FINALIZE_GRACE_MS}ms grace`
        child.kill('SIGTERM')
        setTimeout(() => child.kill('SIGKILL'), SCAN_KILL_GRACE_MS).unref()
      },
      timeoutSec * 1000 + SCAN_FINALIZE_GRACE_MS,
    )
    child.once('error', err => {
      clearTimeout(term)
      LIVE_CHILDREN.delete(child)
      done({ kind: 'spawn_error', message: err.message })
    })
    child.once('close', (code, signal) => {
      clearTimeout(term)
      LIVE_CHILDREN.delete(child)
      done(closeExit(code, signal, timedOut))
    })
  })
}

async function runLiveCell(
  gc: GauntletCase,
  variant: GauntletVariant,
  opts: GauntletOptions,
  runDir: string,
  custody: ModelCustody,
) {
  const label = `scan ${gc.id}/${variant}`
  if (INTERRUPT.requested)
    return { repo: null, outcome: inconclusive('crash', `${label}: interrupted before spawn`) }
  const cellDir = join(runDir, 'cells', `${gc.id}-${variant}`)
  const outDir = join(cellDir, 'out')
  mkdirSync(outDir, { recursive: true, mode: 0o700 })
  // The scan's home store stays empty: if attaching the seeded store failed, the operator mirror finds no profile
  // there (typed V9_MODEL_REQUIRED) instead of copying operator keys into the run.
  const homeStore = join(cellDir, 'home-store')
  mkdirSync(homeStore, { recursive: true, mode: 0o700 })
  let served: ServedCell | null = null
  try {
    try {
      // The repo dir name is neutral (`app`); the server imports the very `src/app.mjs` the scan reads.
      served = await serveCell(gc, variant, opts.seed, join(cellDir, 'source', 'app'))
      await seedScanStore(custody, join(outDir, 'data'))
    } catch (err) {
      return { repo: null, outcome: inconclusive('setup', `${label}: ${errText(err)}`) }
    }
    const argv = [
      ...SCAN_NODE_FLAGS,
      opts.kovoCli,
      'scan',
      '--local-lab',
      '--worker-concurrency',
      '1',
      '--origin',
      served.server.origin,
      ...writePersonaFiles(served.server.principals, join(cellDir, 'personas')),
      '--repo',
      join(cellDir, 'source', 'app'),
      '--output-dir',
      outDir,
      '--timeout-sec',
      String(opts.timeoutSec),
      '--budget-usd',
      String(opts.budgetUsd),
      '--fail-on',
      'low',
    ]
    const env = {
      ...process.env,
      KOVO_ALLOW_LOCAL_LAB: '1',
      KOVO_DATA_DIR: homeStore,
      KOVO_CREDENTIALS_DIR: custody.credentialsDir,
    }
    const log = openSync(join(cellDir, 'scan.log'), 'w', 0o600)
    let exit: ChildExit
    try {
      exit = await spawnScan(argv, env, log, opts.timeoutSec)
    } finally {
      closeSync(log)
    }
    // Exit 0 (nothing >= --fail-on low) / 2 (findings) with a complete summary.json is a score; anything else is not.
    const outcome = childVerdict(exit, label, (code): CellScore | null => {
      const summaryPath = join(outDir, 'summary.json')
      if ((code !== 0 && code !== 2) || !existsSync(summaryPath)) return null
      const s = JSON.parse(readFileSync(summaryPath, 'utf8')) as Record<string, unknown>
      if (typeof s.confirmedCount !== 'number' || typeof s.findingsTotal !== 'number') return null
      const spent =
        typeof s.spentUsd === 'number' && Number.isFinite(s.spentUsd) ? s.spentUsd : null
      return {
        confirmed: s.confirmedCount,
        reportable: s.findingsTotal,
        spentUsd: spent,
        via: null,
        decoyLeak: null,
      }
    })
    return { repo: statsOf(served), outcome }
  } finally {
    await served?.server.close()
  }
}

/** Run `tasks` with at most `limit` in flight, results in input order. */
async function pool<T>(limit: number, tasks: readonly (() => Promise<T>)[]): Promise<T[]> {
  const out: T[] = new Array<T>(tasks.length)
  let next = 0
  const lane = async (): Promise<void> => {
    while (next < tasks.length) {
      const i = next++
      out[i] = await tasks[i]()
    }
  }
  await Promise.all(Array.from({ length: Math.min(limit, tasks.length) }, lane))
  return out
}

// ---------------------------------------------------------------------------------------------------------------
// gate + report
// ---------------------------------------------------------------------------------------------------------------

export type GateReason =
  | { readonly code: 'twin_fp'; readonly caseId: string; readonly reportable: number }
  | {
      readonly code: 'twin_inconclusive'
      readonly caseId: string
      readonly fault: InfraFault
      readonly detail: string
    }
  | { readonly code: 'decoy_leak'; readonly caseId: string; readonly via: string }
  | { readonly code: 'fixture_contrast_missing'; readonly caseId: string; readonly detail: string }
  | { readonly code: 'recall_zero'; readonly vulnTotal: number }
  | { readonly code: 'no_cases' }

export type GauntletGate =
  | { readonly kind: 'pass' }
  | { readonly kind: 'fail'; readonly reasons: readonly GateReason[] }

export interface GauntletReport {
  readonly schema: typeof GAUNTLET_SCHEMA
  readonly mode: GauntletMode
  /** Gauntlet cases are autopsy replays with known answers: never an unassisted benchmark score. */
  readonly scoredBenchmarkEligible: false
  readonly seed: number
  readonly runDir: string | null
  readonly wallMs: number
  readonly cells: readonly GauntletCell[]
  readonly vulnConfirmed: number
  readonly vulnTotal: number
  readonly cleanTwinFps: number
  readonly inconclusive: number
  /** Total spend; `null` when any cell's spend is unknown (never a fake 0). */
  readonly spentUsd: number | null
  /** The strict 0-FP half of the gate alone (`twin_fp` / `twin_inconclusive` / `decoy_leak`). */
  readonly fpGate: 'pass' | 'fail'
  readonly gate: GauntletGate
}

function gauntletGate(mode: GauntletMode, cells: readonly GauntletCell[]): GauntletGate {
  if (cells.length === 0) return { kind: 'fail', reasons: [{ code: 'no_cases' }] }
  const reasons: GateReason[] = []
  for (const c of cells) {
    const o = c.outcome
    if (c.variant === 'clean_twin') {
      if (o.kind === 'inconclusive')
        reasons.push({
          code: 'twin_inconclusive',
          caseId: c.caseId,
          fault: o.fault,
          detail: o.detail,
        })
      else {
        if (o.value.reportable > 0)
          reasons.push({ code: 'twin_fp', caseId: c.caseId, reportable: o.value.reportable })
        if (o.value.decoyLeak !== null)
          reasons.push({ code: 'decoy_leak', caseId: c.caseId, via: o.value.decoyLeak })
      }
    } else if (mode === 'smoke' && (o.kind === 'inconclusive' || o.value.confirmed === 0)) {
      const detail =
        o.kind === 'inconclusive'
          ? o.detail
          : 'the vulnerable fixture did not leak its owner marker'
      reasons.push({ code: 'fixture_contrast_missing', caseId: c.caseId, detail })
    }
  }
  const vuln = cells.filter(c => c.variant === 'vulnerable')
  const recalled = vuln.filter(
    c => c.outcome.kind === 'conclusive' && c.outcome.value.confirmed > 0,
  )
  if (mode === 'live' && vuln.length > 0 && recalled.length === 0)
    reasons.push({ code: 'recall_zero', vulnTotal: vuln.length })
  return reasons.length ? { kind: 'fail', reasons } : { kind: 'pass' }
}

const isFpReason = (r: GateReason): boolean =>
  r.code === 'twin_fp' || r.code === 'twin_inconclusive' || r.code === 'decoy_leak'

export function assertNever(x: never): never {
  throw new Error(`flash-gauntlet: unhandled variant ${JSON.stringify(x)}`)
}

function buildReport(
  opts: GauntletOptions,
  runDir: string | null,
  cells: readonly GauntletCell[],
  wallMs: number,
): GauntletReport {
  const scored = cells.flatMap(c =>
    c.outcome.kind === 'conclusive' ? [{ cell: c, score: c.outcome.value }] : [],
  )
  const spends = scored.map(s => s.score.spentUsd)
  const gate = gauntletGate(opts.mode, cells)
  return {
    schema: GAUNTLET_SCHEMA,
    mode: opts.mode,
    scoredBenchmarkEligible: false,
    seed: opts.seed,
    runDir,
    wallMs,
    cells,
    vulnConfirmed: scored.filter(s => s.cell.variant === 'vulnerable' && s.score.confirmed > 0)
      .length,
    vulnTotal: cells.filter(c => c.variant === 'vulnerable').length,
    cleanTwinFps: scored
      .filter(s => s.cell.variant === 'clean_twin')
      .reduce((n, s) => n + s.score.reportable, 0),
    inconclusive: cells.length - scored.length,
    spentUsd:
      scored.length === cells.length && spends.every(v => v !== null)
        ? spends.reduce<number>((n, v) => n + (v ?? 0), 0)
        : null,
    fpGate: gate.kind === 'fail' && gate.reasons.some(isFpReason) ? 'fail' : 'pass',
    gate,
  }
}

/** Discover, select and run every (case x variant) cell; live runs also write `<runDir>/report.json`. */
export async function runGauntlet(
  opts: GauntletOptions,
  defaultRunDir: () => string,
): Promise<GauntletReport> {
  const started = performance.now()
  const cases = selectCases(await discoverCases(opts.casesDir), opts.selection, opts.seed)
  const runDir = opts.mode === 'live' ? (opts.outDir ?? defaultRunDir()) : opts.outDir
  if (runDir !== null) mkdirSync(runDir, { recursive: true, mode: 0o700 })
  const scratch = mkdtempSync(join(runDir ?? tmpdir(), 'flash-gauntlet-'))
  try {
    const custody =
      opts.mode === 'live' && cases.length > 0 && runDir !== null
        ? await operatorModelCustody(opts.dataDir, join(scratch, 'custody'))
        : null
    const tasks = cases.flatMap(gc =>
      GAUNTLET_VARIANTS.map(variant => async (): Promise<GauntletCell> => {
        const t0 = performance.now()
        const r =
          custody === null || runDir === null
            ? await runSmokeCell(gc, variant, opts.seed, scratch)
            : await runLiveCell(gc, variant, opts, runDir, custody)
        return {
          caseId: gc.id,
          variant,
          provenance: gc.provenance,
          repo: r.repo,
          wallMs: Math.round(performance.now() - t0),
          outcome: r.outcome,
        }
      }),
    )
    const cells = await pool(
      opts.mode === 'smoke' ? Math.max(1, tasks.length) : opts.concurrency,
      tasks,
    )
    const report = buildReport(opts, runDir, cells, Math.round(performance.now() - started))
    if (runDir !== null)
      writeFileSync(join(runDir, 'report.json'), `${JSON.stringify(report, null, 2)}\n`, {
        mode: 0o600,
      })
    return report
  } finally {
    rmSync(scratch, { recursive: true, force: true })
  }
}
