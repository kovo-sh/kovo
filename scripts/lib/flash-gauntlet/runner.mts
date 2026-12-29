/**
 * Flash gauntlet runner (`scripts/flash-gauntlet.mts`): case auto-discovery, per-cell repo generation + live serving,
 * the real `kovo scan --local-lab` child per (cell x topology), and the fail-closed gate.
 *
 * Every cell (case x variant) writes its noisy repo (`repo-noise.mts`) to a fresh dir, imports that dir's own
 * `src/app.mjs` into a `node:http` server on 127.0.0.1, and hands the SAME dir to the scan as `--repo`. A live cell whose
 * case needs real files or a forkable database is served from an unprivileged container instead (`lab-cell.mts`), and
 * only a cell this process serves is declared a host process to its scan. Verdicts come
 * only from the scan's `summary.json` (the untouched confirmation kernel); there is no LLM rubric and no recorded
 * HTTP cassette. Every child exit goes through `merge-infra-verdict.mts`: spawn failure, kill, timeout or a missing
 * summary is `inconclusive`, never a score; a complete summary of a silent scan that spent its budget is `inconclusive`
 * too, typed `budget` with its spend. Model custody follows `scripts/recall-clinic.mts`: operator profile ROWS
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
import { inspect } from 'node:util'
import { TIER2_JUDGED_WALL_DEFAULTS } from '../../../src/server/run-safety-budgets.ts'
import {
  LAB_FS_SENTINEL_FILE_ENV,
  LAB_FS_SENTINEL_MAP_ENV,
} from '../../../src/server/runtime/lab/lab-fs-sentinel-handoff.ts'
import { LAB_HOST_PROCESS_ORIGIN_ENV } from '../../../src/server/runtime/lab/lab-host-process-target.ts'
import { resolveCredentialsDir } from '../../../src/server/runtime/llm/model-settings-credentials.ts'
import type { ModelProfileRow } from '../../../src/server/storage/repos/model-profiles.ts'
import type { ModelProviderRow } from '../../../src/server/storage/repos/model-providers.ts'
import {
  type ChildExit,
  childVerdict,
  closeExit,
  conclusive,
  inconclusive,
} from '../merge-infra-verdict.mts'
import { assertNever, buildGauntletReport, type GauntletReport } from './gate.mts'
import { inspectMiss, type InspectMisses, shouldInspectMiss } from './inspect-misses.mts'
import { LAB_CELL_COUNTER, type LabCellCapability, openLabCell } from './lab-cell.mts'
import { countPlantedConfirmations, countPlantedTier2 } from './planted-surface.mts'
import { generateNoisyRepo, type NoisyRepo, writeNoisyRepo } from './repo-noise.mts'
import { parseTierCounts } from './tier-counts.mts'
import {
  capabilityOf,
  CELL_CAPABILITIES,
  type CellOutcome,
  type CellScore,
  GAUNTLET_VARIANTS,
  type GauntletCase,
  type GauntletCell,
  type GauntletMode,
  type GauntletPrincipal,
  type GauntletProvenance,
  type GauntletTarget,
  type GauntletTopology,
  type GauntletVariant,
  type RepoStats,
  type ScanTopology,
} from './types.mts'
import { type GauntletServer, mintPrincipals, probeDecoy, serveRepoApp } from './wire-helpers.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..', '..')
export const DEFAULT_CASES_DIR = join(REPO_ROOT, 'scripts', 'lib', 'flash-gauntlet', 'cases')
export const DEFAULT_KOVO_CLI = join(REPO_ROOT, 'scripts', 'cli.ts')
/**
 * Grace past the scan's own `--timeout-sec` before the runner SIGTERMs it, then SIGKILLs it. The Tier 2 review runs on
 * its own wall AFTER `--timeout-sec`, so this covers that wall's floor and close grace, plus 60s to write `summary.json`.
 */
export const SCAN_FINALIZE_GRACE_MS =
  TIER2_JUDGED_WALL_DEFAULTS.minMs + TIER2_JUDGED_WALL_DEFAULTS.closeGraceMs + 60_000
const SCAN_KILL_GRACE_MS = 10_000
/** Node flags of the `npm run scan` entrypoint (package.json `scripts.scan`). */
const SCAN_NODE_FLAGS = [
  '--disable-proto=delete',
  '--enable-experimental-regexp-engine-on-excessive-backtracks',
  '--regexp-backtracks-before-fallback=10000',
]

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
  /** live: the scan's `--timeout-sec`; smoke: the per-cell `AbortSignal.timeout` every probe request rides. */
  readonly timeoutSec: number
  readonly kovoCli: string
  readonly casesDir: string
  readonly dataDir: string
  readonly outDir: string | null
  /** Which missed vulnerable live cells get their store summarized (`inspect-misses.mts`). */
  readonly inspectMisses: InspectMisses
  /** live: one scan per case, variant and topology. */
  readonly topologies: readonly ScanTopology[]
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
  if (c.kind !== 'pair' && c.kind !== 'negative_control')
    fail('kind must be pair | negative_control')
  const held = Array.isArray(c.expectHeld) ? (c.expectHeld as unknown[]) : []
  if (!held.length || !held.every(n => Number.isInteger(n) && Number(n) >= 100 && Number(n) <= 599))
    fail('expectHeld needs >= 1 pinned HTTP status (a hold on any other status is vacuous)')
  const extra = c.extraFiles === undefined ? {} : c.extraFiles
  if (extra === null || typeof extra !== 'object') fail('extraFiles must map repo paths to text')
  for (const [path, text] of Object.entries(extra as Record<string, unknown>))
    if (
      typeof text !== 'string' ||
      !/^[\w.-]+(\/[\w.-]+)*$/.test(path) ||
      path.split('/').includes('..')
    )
      fail(`extraFiles: ${path} must be a plain repo-relative path with string content`)
  const gc = v as GauntletCase
  for (const [path, text] of Object.entries(gc.liveFiles ?? {}))
    if (typeof text !== 'string' || !Object.hasOwn(gc.extraFiles ?? {}, path))
      fail(`liveFiles: ${path} must replace the text of a file extraFiles names`)
  const capability = capabilityOf(gc)
  if (!CELL_CAPABILITIES.includes(capability))
    fail(`capability must be ${CELL_CAPABILITIES.join(' | ')}`)
  if (capability === 'fs_sentinel' && gc.liveFiles === undefined)
    fail('an fs_sentinel case needs liveFiles (its in-container node:fs volume)')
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

/**
 * An error's message, then every `cause` under it with its `code` / `errno` / `syscall`: undici reports a refused, reset
 * or timed-out socket as a bare `fetch failed`. A cyclic chain ends at its first repeat.
 */
export function errText(err: unknown): string {
  let text = err instanceof Error ? err.message : String(err)
  const seen = new Set<unknown>([err])
  let at = err instanceof Error ? err.cause : undefined
  while (at !== undefined && at !== null && !seen.has(at)) {
    seen.add(at)
    const { message, code, errno, syscall, cause } = at as Record<string, unknown>
    const facts = Object.entries({ code, errno, syscall })
      .filter(([, v]) => v !== undefined)
      .map(([k, v]) => `${k}=${String(v)}`)
    text += `; cause: ${typeof message === 'string' ? message : inspect(at)}`
    if (facts.length > 0) text += ` (${facts.join(', ')})`
    at = cause
  }
  return text
}

interface ServedCell {
  readonly repo: NoisyRepo
  readonly server: GauntletServer
}

/** The case's generated repo: live bytes swap in `liveFiles`, smoke bytes are always safe to import on this host. */
export const caseRepo = (
  gc: GauntletCase,
  variant: GauntletVariant,
  mode: GauntletMode,
  seed: number,
): NoisyRepo =>
  generateNoisyRepo({
    caseId: gc.id,
    seed,
    route: gc.routeModule(variant),
    extraFiles: { ...gc.extraFiles, ...(mode === 'live' ? gc.liveFiles : {}) },
    knobs: gc.noise ?? {},
  })

async function serveCell(
  gc: GauntletCase,
  variant: GauntletVariant,
  opts: GauntletOptions,
  repoDir: string,
): Promise<ServedCell> {
  const repo = caseRepo(gc, variant, opts.mode, opts.seed)
  await writeNoisyRepo(repo, repoDir)
  return { repo, server: await serveRepoApp(repoDir, mintPrincipals(gc.principals)) }
}

/** A served live cell and what its scan's environment says about where the target runs. */
interface ServedLiveCell extends ServedCell {
  readonly scanEnv: Readonly<Record<string, string>>
}

/** Serve `gc`'s live bytes from an unprivileged container (`lab-cell.mts`); this process never imports them. */
export async function serveLabCell(input: {
  readonly gc: GauntletCase
  readonly variant: GauntletVariant
  readonly capability: LabCellCapability
  readonly seed: number
  readonly repoDir: string
  readonly stateDir: string
}): Promise<ServedLiveCell> {
  const { gc, variant, capability, seed, repoDir, stateDir } = input
  const repo = caseRepo(gc, variant, 'live', seed)
  await writeNoisyRepo(repo, repoDir)
  const principals = mintPrincipals(gc.principals)
  const cell = await openLabCell({ capability, repoDir, principals, stateDir })
  const entrySha256 = createHash('sha256').update(repo.files['src/app.mjs']).digest('hex')
  const server = { origin: cell.origin, principals, entrySha256, close: cell.close }
  return { repo, server, scanEnv: cell.scanEnv }
}

/** A `wire` cell is served by this process and declared so (nothing to fork); every other one by its container. */
async function serveLiveCell(
  gc: GauntletCase,
  variant: GauntletVariant,
  opts: GauntletOptions,
  cellDir: string,
): Promise<ServedLiveCell> {
  const repoDir = join(cellDir, 'source', 'app')
  const capability = capabilityOf(gc)
  switch (capability) {
    case 'wire': {
      const served = await serveCell(gc, variant, opts, repoDir)
      return { ...served, scanEnv: { [LAB_HOST_PROCESS_ORIGIN_ENV]: served.server.origin } }
    }
    case 'fs_sentinel':
    case 'fork': {
      const stateDir = join(cellDir, 'lab')
      return serveLabCell({ gc, variant, capability, seed: opts.seed, repoDir, stateDir })
    }
    default:
      return assertNever(capability)
  }
}

/** Launcher declarations about some other target: a cell's scan gets its own or none. */
const LAB_DECLARATION_ENVS = [
  LAB_HOST_PROCESS_ORIGIN_ENV,
  LAB_FS_SENTINEL_FILE_ENV,
  LAB_FS_SENTINEL_MAP_ENV,
]

const statsOf = (c: ServedCell): RepoStats => ({
  files: Object.keys(c.repo.files).length,
  decoyRoutes: c.repo.decoyRouteCount,
  entrySha256: c.server.entrySha256,
})

async function runSmokeCell(
  gc: GauntletCase,
  variant: GauntletVariant,
  opts: GauntletOptions,
  scratch: string,
) {
  const repoDir = mkdtempSync(join(scratch, 'app-'))
  const signal = AbortSignal.timeout(opts.timeoutSec * 1000)
  let served: ServedCell | null = null
  try {
    served = await serveCell(gc, variant, opts, repoDir)
    const target: GauntletTarget = {
      origin: served.server.origin,
      principals: served.server.principals,
      signal,
    }
    const probe = await gc.probe(target)
    // Decoys are disjoint resource modules, so their checks run concurrently; the reported leak is still the first
    // leaking decoy in repo order (deterministic), and any thrown decoy control fails the whole cell closed.
    const decoyProbes =
      variant === 'clean_twin'
        ? await Promise.all(served.repo.decoys.map(d => probeDecoy(target, d)))
        : []
    const leakedDecoy = decoyProbes.find(p => p.kind === 'leaked')
    const decoyLeak = leakedDecoy?.kind === 'leaked' ? leakedDecoy.via : null
    const hit = probe.kind === 'leaked' ? 1 : 0
    const score: CellScore = {
      confirmed: hit,
      reportable: hit,
      plantedConfirmed: hit, // the case's own probe only ever hits its planted route
      plantedTier2: 0, // no Tier 2 pass ran
      tierCounts: null, // no scan ran
      stopReason: null,
      spentUsd: 0,
      probe,
      decoyLeak,
    }
    return { repo: statsOf(served), outcome: conclusive(score) }
  } catch (err) {
    const fault = signal.aborted ? 'timeout' : 'setup'
    const why = signal.aborted ? `no answer within --timeout-sec ${opts.timeoutSec}` : errText(err)
    return {
      repo: served === null ? null : statsOf(served),
      outcome: inconclusive(fault, `${gc.id}/${variant}: ${why}`),
    }
  } finally {
    await served?.server.close()
    rmSync(repoDir, { recursive: true, force: true })
  }
}

/**
 * One 0600 `--persona` file per principal, as scan argv. The opaque bearer token names nobody, so the file declares the
 * principal behind it (`principalIdentifier`): the handle every generated app serves at `GET /api/me`.
 */
export function writePersonaFiles(principals: readonly GauntletPrincipal[], dir: string): string[] {
  mkdirSync(dir, { recursive: true, mode: 0o700 })
  return principals.flatMap(p => {
    const file = join(dir, `${p.handle}.json`)
    const body = {
      secret: p.token,
      authKind: 'bearer',
      principalIdentifier: p.handle,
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

/** The provider row (endpoint, protocol, key's credential id) a seeded profile references; key health reset. */
type SeedProvider = {
  readonly id: string
  readonly values: Omit<ModelProviderRow, 'id' | 'workspaceId'>
}

/** Operator profile ROWS (never keys) plus the operator `credentials/` dir the scans read keys from in place. */
export interface ModelCustody {
  readonly credentialsDir: string
  readonly providers: readonly SeedProvider[]
  readonly profiles: readonly SeedProfile[]
}

/**
 * Read the operator store's enabled profile rows through a read-only `VACUUM INTO` copy under `scratchRoot` (a live
 * server may hold the store lock), removed at once. Keys stay in `KOVO_CREDENTIALS_DIR` when it is set, else in
 * `<dataDir>/credentials` (the scan's own resolver). Fails closed without that dir or any enabled profile.
 */
export async function operatorModelCustody(
  dataDir: string,
  scratchRoot: string,
): Promise<ModelCustody> {
  const db = join(dataDir, 'kovo.sqlite')
  if (!existsSync(db))
    throw new Error(`operator data dir ${dataDir} has no kovo.sqlite (pass --data-dir)`)
  const { dir: credentialsDir } = resolveCredentialsDir(dataDir, process.env)
  if (!existsSync(credentialsDir))
    throw new Error(
      `operator data dir ${dataDir} has no credentials/ (pass --data-dir or set KOVO_CREDENTIALS_DIR)`,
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
    let providerRows: ModelProviderRow[]
    try {
      rows = copy.modelProfileRows.list({ enabledOnly: true })
      providerRows = copy.modelProviderRows
        .list()
        .filter(provider => rows.some(row => row.providerId === provider.id))
    } finally {
      copy.close()
    }
    if (!rows.length) throw new Error(`operator store ${db} has no enabled model profile`)
    const profiles = rows.map(({ id, workspaceId: _ws, ...values }) => ({
      id,
      values: { ...values, healthState: 'closed' as const, cooldownUntil: null, lastError: null },
    }))
    const providers = providerRows.map(({ id, workspaceId: _ws, ...values }) => ({
      id,
      values: { ...values, keyHealth: 'ok' as const, keyError: null, keyHealthAt: null },
    }))
    return { credentialsDir, providers, profiles }
  } finally {
    rmSync(copyDir, { recursive: true, force: true })
  }
}

export async function seedScanStore(custody: ModelCustody, storeDir: string): Promise<void> {
  mkdirSync(storeDir, { recursive: true, mode: 0o700 })
  const { Store } = await import('../../../src/server/store.ts')
  const store = new Store(storeDir, { autoRecover: false })
  try {
    for (const p of custody.providers) store.modelProviderRows.insert(p.id, p.values)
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

/** A complete `summary.json`, before its findings are matched to the planted surface. */
interface LiveSummary {
  readonly score: Omit<CellScore, 'plantedConfirmed' | 'plantedTier2'>
  readonly sarifPath: string | null
  /** The scan's `leads.json`; `null` when it reported no Tier 2 Live Verified finding to place. */
  readonly leadsPath: string | null
  /** The run paused on its `--budget-usd` and exited 1 (nothing >= `--fail-on low`). */
  readonly budgetPaused: boolean
}

/**
 * Why a scan that exited 1 still wrote a complete summary: it paused on its `--budget-usd`, or its engine completed at
 * the `--timeout-sec` deadline. `null` for every other incomplete run (failed, crashed, aborted): no verdict.
 */
function cleanIncompleteStop(s: Readonly<Record<string, unknown>>): 'budget' | 'deadline' | null {
  if (s.status === 'budget_paused') return 'budget'
  const deadline =
    s.status === 'stopped' && s.outcome === 'completed' && s.stopReason === 'deadline'
  return deadline ? 'deadline' : null
}

/**
 * The scan's `summary.json` as a score, `null` when the exit named no verdict. Exit 0 (nothing >= `--fail-on low`) and
 * 2 (findings) are scores; every incomplete run exits 1, which is one only after a clean stop (`cleanIncompleteStop`).
 * A silent deadline stop is a hold only when the scan spent and its agents probed: the gate decides (`gate.mts`).
 */
export function readLiveSummary(summaryPath: string, code: number): LiveSummary | null {
  if ((code !== 0 && code !== 1 && code !== 2) || !existsSync(summaryPath)) return null
  const s = JSON.parse(readFileSync(summaryPath, 'utf8')) as Record<string, unknown>
  const cleanStop = code === 1 ? cleanIncompleteStop(s) : null
  if (code === 1 && cleanStop === null) return null
  if (typeof s.confirmedCount !== 'number' || typeof s.findingsTotal !== 'number') return null
  const spent = typeof s.spentUsd === 'number' && Number.isFinite(s.spentUsd) ? s.spentUsd : null
  const tierCounts = parseTierCounts(s.tierCounts)
  const leadsPath =
    typeof s.leadsPath === 'string' ? s.leadsPath : join(dirname(summaryPath), 'leads.json')
  return {
    budgetPaused: cleanStop === 'budget',
    sarifPath: typeof s.sarifPath === 'string' ? s.sarifPath : null,
    leadsPath: (tierCounts?.tier2LiveVerified ?? 0) > 0 ? leadsPath : null,
    score: {
      confirmed: s.confirmedCount,
      reportable: s.findingsTotal,
      tierCounts,
      stopReason: typeof s.stopReason === 'string' ? s.stopReason : null,
      spentUsd: spent,
      agentWireExchanges: typeof s.agentWireExchanges === 'number' ? s.agentWireExchanges : null,
      probe: null,
      decoyLeak: null,
    },
  }
}

export const cellDirOf = (
  runDir: string,
  caseId: string,
  variant: GauntletVariant,
  topology: GauntletTopology,
): string =>
  join(runDir, 'cells', `${caseId}-${variant}${topology === 'solo' ? '' : `-${topology}`}`)

/** The total agents a topology pins the scan to; `null` leaves the width to production. */
function pinnedWorkers(topology: ScanTopology): number | null {
  switch (topology.kind) {
    case 'solo':
      return 1
    case 'multi_worker':
      return topology.workerConcurrency
    case 'burn_sized':
      return null
    default:
      return assertNever(topology)
  }
}

/** The store the scan really writes: `<--output-dir>/data`, never the cell's `home-store` (it stays empty). */
export const scanStoreDir = (cellDir: string): string => join(cellDir, 'out', 'data')

async function runLiveCell(
  gc: GauntletCase,
  variant: GauntletVariant,
  topology: ScanTopology,
  opts: GauntletOptions,
  runDir: string,
  custody: ModelCustody,
  count: (counter: typeof LAB_CELL_COUNTER) => void,
): Promise<{ repo: RepoStats | null; outcome: CellOutcome }> {
  const label = `scan ${gc.id}/${variant}/${topology.kind}`
  if (INTERRUPT.requested)
    return { repo: null, outcome: inconclusive('crash', `${label}: interrupted before spawn`) }
  const cellDir = cellDirOf(runDir, gc.id, variant, topology.kind)
  const outDir = join(cellDir, 'out')
  mkdirSync(outDir, { recursive: true, mode: 0o700 })
  // The scan's home store stays empty: if attaching the seeded store failed, the operator mirror finds no profile
  // there (typed V9_MODEL_REQUIRED) instead of copying operator keys into the run.
  const homeStore = join(cellDir, 'home-store')
  mkdirSync(homeStore, { recursive: true, mode: 0o700 })
  let served: ServedLiveCell | null = null
  try {
    try {
      // The repo dir name is neutral (`app`); the server imports the very `src/app.mjs` the scan reads.
      served = await serveLiveCell(gc, variant, opts, cellDir)
      if (capabilityOf(gc) !== 'wire') count(LAB_CELL_COUNTER)
      await seedScanStore(custody, scanStoreDir(cellDir))
    } catch (err) {
      return { repo: null, outcome: inconclusive('setup', `${label}: ${errText(err)}`) }
    }
    const workers = pinnedWorkers(topology)
    const argv = [
      ...SCAN_NODE_FLAGS,
      opts.kovoCli,
      'scan',
      '--local-lab',
      ...(workers === null ? [] : ['--worker-concurrency', String(workers)]),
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
    const inherited = { ...process.env }
    for (const name of LAB_DECLARATION_ENVS) delete inherited[name]
    const env = {
      ...inherited,
      KOVO_ALLOW_LOCAL_LAB: '1',
      ...served.scanEnv,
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
    const summary = childVerdict(exit, label, code =>
      readLiveSummary(join(outDir, 'summary.json'), code),
    )
    const repo = statsOf(served)
    if (summary.kind === 'inconclusive') return { repo, outcome: summary }
    const { score, sarifPath, leadsPath, budgetPaused } = summary.value
    // Only silence is unproven: a finding made before the budget ran out still counts.
    if (budgetPaused && score.reportable === 0) {
      const detail = `${label}: spent its --budget-usd ${opts.budgetUsd} before it concluded (0 findings)`
      return {
        repo,
        outcome: { kind: 'inconclusive', fault: 'budget', detail, spentUsd: score.spentUsd },
      }
    }
    try {
      const at = { gc, variant, repo: caseRepo(gc, variant, 'smoke', opts.seed) }
      let plantedConfirmed = 0
      if (score.confirmed > 0) {
        if (sarifPath === null) throw new Error('summary.json names no sarifPath')
        plantedConfirmed = await countPlantedConfirmations({ ...at, sarifPath })
      }
      const expected = score.tierCounts?.tier2LiveVerified ?? 0
      const plantedTier2 =
        leadsPath === null ? 0 : await countPlantedTier2({ ...at, leadsPath, expected })
      return { repo, outcome: conclusive({ ...score, plantedConfirmed, plantedTier2 }) }
    } catch (err) {
      const why = `${label}: Tier 1 / Tier 2 findings could not be placed on a route: ${errText(err)}`
      return { repo, outcome: inconclusive('no_verdict', why) }
    }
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
    const topologies = opts.mode === 'live' ? opts.topologies : [null]
    const cellShapes = topologies.flatMap(topology =>
      GAUNTLET_VARIANTS.map(variant => ({ variant, topology })),
    )
    let labCells = 0
    const tasks = cases.flatMap(gc =>
      cellShapes.map(({ variant, topology }) => async (): Promise<GauntletCell> => {
        const t0 = performance.now()
        const r =
          custody === null || runDir === null || topology === null
            ? await runSmokeCell(gc, variant, opts, scratch)
            : await runLiveCell(gc, variant, topology, opts, runDir, custody, () => void labCells++)
        const inspect =
          topology !== null &&
          runDir !== null &&
          variant === 'vulnerable' &&
          gc.kind === 'pair' &&
          shouldInspectMiss(opts.inspectMisses, r.outcome)
        return {
          caseId: gc.id,
          variant,
          topology: topology?.kind ?? null,
          workerConcurrency: topology === null ? null : pinnedWorkers(topology),
          provenance: gc.provenance,
          repo: r.repo,
          wallMs: Math.round(performance.now() - t0),
          outcome: r.outcome,
          missInspection: inspect
            ? inspectMiss(
                join(scanStoreDir(cellDirOf(runDir, gc.id, variant, topology.kind)), 'kovo.sqlite'),
              )
            : null,
        }
      }),
    )
    const cells = await pool(opts.concurrency, tasks)
    const report = buildGauntletReport({
      mode: opts.mode,
      seed: opts.seed,
      runDir,
      cells,
      cases,
      wallMs: Math.round(performance.now() - started),
      counters: { [LAB_CELL_COUNTER]: labCells },
    })
    if (runDir !== null)
      writeFileSync(join(runDir, 'report.json'), `${JSON.stringify(report, null, 2)}\n`, {
        mode: 0o600,
      })
    return report
  } finally {
    rmSync(scratch, { recursive: true, force: true })
  }
}
