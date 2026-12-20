#!/usr/bin/env node
/**
 * recall-clinic: the 60-second hermetic loopback Recall Clinic over eight synthetic death-map archetypes, each with a
 * clean twin (`scripts/lib/recall-clinic-apps.mts`; fresh random principals / ids / markers per run, fully blind).
 *
 *   node scripts/recall-clinic.mts --mode smoke [--json]                 $0, no network beyond 127.0.0.1, < 5 s
 *   node scripts/recall-clinic.mts --mode live  [--json] [flags]         real `kovo scan` per fixture (LLM profile)
 *
 * smoke: every fixture runs its deterministic differential probe (owner positive control, then the cross-principal
 *   attempt). It certifies the fixture contrast itself: each vulnerable variant must leak, each clean twin must hold.
 * live: every fixture (vulnerable AND clean twin) gets its own `node scripts/cli.ts scan --local-lab` child against its
 *   127.0.0.1 origin(s) with 0600 bearer persona files, its own `--output-dir`, and the fixture's white-box route
 *   source mounted via `--repo` (the Org-Bench setup: the model reads real routes instead of guessing them). Model
 *   profiles: the operator store's profile ROWS (`--data-dir`, default `$KOVO_DATA_DIR` or `~/guardian-data`, read
 *   through a lock-free `VACUUM INTO` copy that is deleted at once) are seeded into each scan's own store, and the
 *   operator `credentials/` dir is referenced read-only via `KOVO_CREDENTIALS_DIR`, so the scan attaches its store and
 *   no key file is ever copied into a run artifact. `--no-llm` forwards the scan's `$0` deterministic
 *   floor. Per child: `summary.json` (confirmedCount, findingsTotal, spentUsd) and the run's host engine counters
 *   (`v9.option7.completed` / `counters_checkpoint` `engineCounters` in `<out>/data/kovo.sqlite`) for tool adoption
 *   (`coding_prove.matrix.*`, `coding_prove.auth_handshake.*` = `user.loginAs`, `kernel.prove_calls`, ...).
 *   Every child exit goes through `scripts/lib/merge-infra-verdict.mts`: a spawn failure, kill, timeout or a run that
 *   wrote no complete summary is `inconclusive`, never a score.
 *
 * Gate (fail closed): exit 1 when ANY clean twin reports a finding (`twin_fp`: confirmed or static-verified,
 * `cleanTwinFps > 0`) or any clean twin is inconclusive (`twin_inconclusive`: 0 FP was never shown) — together the
 * `fpGate`; smoke additionally fails when a vulnerable fixture did not leak (broken contrast), and live fails with
 * `recall_zero` when no vulnerable fixture was confirmed (a 0/N live run is never green). Partial live recall is
 * telemetry. Exit 2 = usage.
 * Output: Markdown summary table (stdout, or stderr with `--json`) and, with `--json`, the `kovo.recall-clinic/v1`
 * report on stdout. Live runs also write `report.json` / `report.md` + per-cell scan logs under `--out-dir`
 * (default `~/.cache/kovo/recall-clinic/<run-id>/`).
 */
import { spawn, type ChildProcess } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import {
  closeSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { fileURLToPath } from 'node:url'
import { COUNTERS_CHECKPOINT_EVENT } from '../src/server/engine/coding-swarm/seam-counters-checkpoint.ts'
import type { ModelProfileRow } from '../src/server/storage/repos/model-profiles.ts'
import type { ModelProviderRow } from '../src/server/storage/repos/model-providers.ts'
import {
  type ChildExit,
  childVerdict,
  closeExit,
  conclusive,
  type InfraFault,
  inconclusive,
  type InfraVerdict,
} from './lib/merge-infra-verdict.mts'
import {
  CLINIC_ARCHETYPES,
  CLINIC_VARIANTS,
  type ClinicApp,
  type ClinicArchetype,
  type ClinicVariant,
  isClinicArchetype,
  probeClinicApp,
  startClinicApp,
} from './lib/recall-clinic-apps.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
export const CLINIC_SCHEMA = 'kovo.recall-clinic/v1'
/** The engine's terminal event (its detail carries the run's cumulative `engineCounters`, like the checkpoints). */
const TERMINAL_COUNTERS_EVENT = 'v9.option7.completed'
/** Host counters reported as tool adoption (prefix match). */
const ADOPTION_PREFIXES = [
  'coding_prove.matrix.',
  'coding_prove.auth_handshake.',
  'kernel.prove_calls',
  'kernel.confirmed',
  'llm.calls',
] as const
/** Grace past the scan's own `--timeout-sec` before the clinic SIGTERMs it, then SIGKILLs it. */
const SCAN_FINALIZE_GRACE_MS = 60_000
const SCAN_KILL_GRACE_MS = 10_000
/** Node flags of the `npm run scan` entrypoint (package.json `scripts.scan`). */
const SCAN_NODE_FLAGS = [
  '--disable-proto=delete',
  '--enable-experimental-regexp-engine-on-excessive-backtracks',
  '--regexp-backtracks-before-fallback=10000',
]

type ClinicMode = 'smoke' | 'live'
interface ClinicOptions {
  readonly mode: ClinicMode
  readonly json: boolean
  readonly archetypes: readonly ClinicArchetype[]
  readonly concurrency: number
  readonly timeoutSec: number
  readonly budgetUsd: number
  readonly noLlm: boolean
  readonly kovoCli: string
  readonly dataDir: string
  readonly outDir: string | null
}

const USAGE = `Usage: node scripts/recall-clinic.mts --mode smoke|live [--json] [--archetypes <csv>]
  live: [--concurrency <n>=10] [--timeout-sec <n>=90 per scan] [--budget-usd <n>=0.25 per scan] [--no-llm]
        [--data-dir <operator data dir>] [--out-dir <dir>] [--kovo-cli <path>=scripts/cli.ts]
  archetypes: ${CLINIC_ARCHETYPES.join(', ')}`

type Parsed =
  | { readonly kind: 'run'; readonly opts: ClinicOptions }
  | { readonly kind: 'usage'; readonly message: string }

function positive(flag: string, raw: string | undefined): number {
  const n = Number(raw)
  if (!Number.isFinite(n) || n <= 0)
    throw new Error(`${flag} needs a positive number (got ${String(raw)})`)
  return n
}

export function parseClinicArgs(argv: readonly string[]): Parsed {
  let mode: ClinicMode | null = null
  let json = false
  let archetypes: ClinicArchetype[] = [...CLINIC_ARCHETYPES]
  let concurrency = 10
  let timeoutSec = 90
  let budgetUsd = 0.25
  let noLlm = false
  let kovoCli = join(REPO_ROOT, 'scripts', 'cli.ts')
  let dataDir = process.env.KOVO_DATA_DIR || join(homedir(), 'guardian-data')
  let outDir: string | null = null
  try {
    for (let i = 0; i < argv.length; i += 1) {
      const flag = argv[i]
      const value = (): string => {
        const v = argv[++i]
        if (v === undefined) throw new Error(`${flag} needs a value`)
        return v
      }
      if (flag === '--mode') {
        const m = value()
        if (m !== 'smoke' && m !== 'live')
          throw new Error(`--mode must be smoke or live (got ${m})`)
        mode = m
      } else if (flag === '--json') json = true
      else if (flag === '--no-llm') noLlm = true
      else if (flag === '--archetypes') {
        const picked = value()
          .split(',')
          .map(s => s.trim())
          .filter(Boolean)
        const unknown = picked.filter(a => !isClinicArchetype(a))
        if (unknown.length || !picked.length)
          throw new Error(`unknown archetype(s): ${unknown.join(', ') || '(none)'}`)
        archetypes = picked.filter(isClinicArchetype)
      } else if (flag === '--concurrency') concurrency = Math.floor(positive(flag, value()))
      else if (flag === '--timeout-sec') timeoutSec = Math.floor(positive(flag, value()))
      else if (flag === '--budget-usd') budgetUsd = positive(flag, value())
      else if (flag === '--kovo-cli') kovoCli = resolve(value())
      else if (flag === '--data-dir') dataDir = resolve(value())
      else if (flag === '--out-dir') outDir = resolve(value())
      else if (flag === '-h' || flag === '--help') return { kind: 'usage', message: USAGE }
      else throw new Error(`unknown flag ${flag}`)
    }
  } catch (err) {
    return {
      kind: 'usage',
      message: `${err instanceof Error ? err.message : String(err)}\n${USAGE}`,
    }
  }
  if (mode === null) return { kind: 'usage', message: `--mode is required\n${USAGE}` }
  return {
    kind: 'run',
    opts: {
      mode,
      json,
      archetypes,
      concurrency,
      timeoutSec,
      budgetUsd,
      noLlm,
      kovoCli,
      dataDir,
      outDir,
    },
  }
}

/** One fixture's score: `confirmed` = runtime-confirmed, `reportable` = confirmed + static-verified findings. */
interface CellScore {
  readonly confirmed: number
  readonly reportable: number
  readonly spentUsd: number | null
  /** Adoption counters (ADOPTION_PREFIXES); `null` = the run left no counter snapshot (unknown, never 0). */
  readonly adoption: Readonly<Record<string, number>> | null
  readonly via: string | null
}

export interface ClinicCell {
  readonly archetype: ClinicArchetype
  readonly variant: ClinicVariant
  readonly wallMs: number
  readonly outcome: InfraVerdict<CellScore>
}

type GateReason =
  | {
      readonly code: 'twin_fp'
      readonly archetype: ClinicArchetype
      readonly reportable: number
    }
  | {
      readonly code: 'twin_inconclusive'
      readonly archetype: ClinicArchetype
      readonly fault: InfraFault
      readonly detail: string
    }
  | {
      readonly code: 'fixture_contrast_missing'
      readonly archetype: ClinicArchetype
      readonly detail: string
    }
  | { readonly code: 'recall_zero'; readonly vulnTotal: number }

type ClinicGate =
  | { readonly kind: 'pass' }
  | { readonly kind: 'fail'; readonly reasons: readonly GateReason[] }

export interface ClinicReport {
  readonly schema: typeof CLINIC_SCHEMA
  readonly mode: ClinicMode
  readonly noLlm: boolean
  readonly runDir: string | null
  readonly wallMs: number
  readonly cells: readonly ClinicCell[]
  readonly vulnConfirmed: number
  readonly vulnTotal: number
  readonly cleanTwinFps: number
  readonly inconclusive: number
  /** Total spend; `null` when any live cell's spend is unknown (never a fake 0). */
  readonly spentUsd: number | null
  readonly adoption: Readonly<Record<string, number>>
  /** The strict 0-FP half of the gate alone (`twin_fp` / `twin_inconclusive`), apart from recall. */
  readonly fpGate: 'pass' | 'fail'
  readonly gate: ClinicGate
}

// ---------------------------------------------------------------------------------------------------------------
// smoke: deterministic differential probes
// ---------------------------------------------------------------------------------------------------------------

async function runSmokeCell(app: ClinicApp): Promise<InfraVerdict<CellScore>> {
  try {
    const probe = await probeClinicApp(app)
    const hit = probe.kind === 'leaked' ? 1 : 0
    return conclusive({
      confirmed: hit,
      reportable: hit,
      spentUsd: 0,
      adoption: null,
      via: probe.kind === 'leaked' ? probe.via : null,
    })
  } catch (err) {
    return inconclusive(
      'setup',
      `${app.archetype}/${app.variant}: ${err instanceof Error ? err.message : String(err)}`,
    )
  }
}

// ---------------------------------------------------------------------------------------------------------------
// live: one real `kovo scan` child per fixture
// ---------------------------------------------------------------------------------------------------------------

/** Cumulative host counters of a scan's run (max per counter over the terminal + checkpoint events), or null. */
export function readScanAdoption(dbPath: string): Record<string, number> | null {
  if (!existsSync(dbPath)) return null
  const db = new DatabaseSync(dbPath, { readOnly: true })
  try {
    const table = db
      .prepare(`SELECT 1 AS present FROM sqlite_master WHERE type = 'table' AND name = 'events'`)
      .get()
    if (table === undefined) return null
    const rows = db
      .prepare('SELECT detail FROM events WHERE kind IN (?, ?)')
      .all(TERMINAL_COUNTERS_EVENT, COUNTERS_CHECKPOINT_EVENT)
    if (!rows.length) return null
    const out: Record<string, number> = {}
    for (const row of rows) {
      const detail: unknown = JSON.parse(String(row.detail))
      const counters =
        detail !== null && typeof detail === 'object' && 'engineCounters' in detail
          ? detail.engineCounters
          : null
      if (counters === null || typeof counters !== 'object') continue
      for (const [name, v] of Object.entries(counters)) {
        if (typeof v !== 'number' || !ADOPTION_PREFIXES.some(p => name.startsWith(p))) continue
        out[name] = Math.max(out[name] ?? 0, v)
      }
    }
    return out
  } finally {
    db.close()
  }
}

function writePersonaFiles(app: ClinicApp, dir: string): string[] {
  mkdirSync(dir, { recursive: true, mode: 0o700 })
  return app.personas.flatMap(p => {
    const file = join(dir, `${p.handle}.json`)
    const body = {
      secret: p.token,
      authKind: 'bearer',
      tenantRef: p.tenant,
      roleLabel: p.privilege,
      privilege: p.privilege,
    }
    writeFileSync(file, JSON.stringify(body), { mode: 0o600 })
    return ['--persona', `${p.handle}:${file}`]
  })
}

/** One operator profile row as a scan store inserts it (its own workspace; health reset like the scan's mirror). */
type SeedProfile = {
  readonly id: string
  readonly values: Omit<ModelProfileRow, 'id' | 'workspaceId'>
}

/** The provider row (endpoint, protocol, key's credential id) a seeded profile references; key health reset. */
type SeedProvider = {
  readonly id: string
  readonly values: Omit<ModelProviderRow, 'id' | 'workspaceId'>
}

/**
 * Model custody of a live run: the operator store's profile ROWS (never keys) plus the operator `credentials/` dir the
 * scans read keys from in place (`KOVO_CREDENTIALS_DIR`, read-only). `--no-llm` scans need neither.
 */
type ModelCustody =
  | { readonly kind: 'no_llm' }
  | {
      readonly kind: 'operator_reference'
      readonly credentialsDir: string
      readonly providers: readonly SeedProvider[]
      readonly profiles: readonly SeedProfile[]
    }

/**
 * Read the operator store's profile rows without opening a `Store` on it (a live server may hold its lock): a
 * read-only `VACUUM INTO` copy under `scratchRoot` (no `credentials/` beside it) is opened, listed and removed at once.
 * Fails closed when the operator has no credentials dir or no enabled profile (every scan would be V9_MODEL_REQUIRED).
 */
async function operatorModelCustody(dataDir: string, scratchRoot: string): Promise<ModelCustody> {
  const credentialsDir = join(dataDir, 'credentials')
  const db = join(dataDir, 'kovo.sqlite')
  if (!existsSync(credentialsDir) || !existsSync(db))
    throw new Error(
      `operator data dir ${dataDir} has no kovo.sqlite + credentials/ (pass --data-dir or --no-llm)`,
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
    const { Store } = await import('../src/server/store.ts')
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
    return { kind: 'operator_reference', credentialsDir, providers, profiles }
  } finally {
    rmSync(copyDir, { recursive: true, force: true })
  }
}

/** Seed a scan's own store with the operator profile rows, so `kovo scan` attaches it instead of mirroring keys. */
async function seedScanStore(custody: ModelCustody, storeDir: string): Promise<void> {
  if (custody.kind === 'no_llm') return
  mkdirSync(storeDir, { recursive: true, mode: 0o700 })
  const { Store } = await import('../src/server/store.ts')
  const store = new Store(storeDir, { autoRecover: false })
  try {
    for (const p of custody.providers) store.modelProviderRows.insert(p.id, p.values)
    for (const p of custody.profiles) store.modelProfileRows.insert(p.id, p.values)
  } finally {
    store.close()
  }
}

/** Write the fixture's white-box source tree (the `--repo` briefing); the dir name is neutral (`app`). */
function writeSourceTree(app: ClinicApp, dir: string): string {
  for (const [rel, content] of Object.entries(app.source)) {
    const file = join(dir, rel)
    mkdirSync(dirname(file), { recursive: true, mode: 0o700 })
    writeFileSync(file, content, { mode: 0o600 })
  }
  return dir
}

const LIVE_CHILDREN = new Set<ChildProcess>()
/** Set by an operator interrupt: queued cells never spawn, and a child spawned after it is stopped at once. */
const INTERRUPT = { requested: false }

async function runLiveCell(
  app: ClinicApp,
  opts: ClinicOptions,
  runDir: string,
  custody: ModelCustody,
): Promise<InfraVerdict<CellScore>> {
  const label = `scan ${app.archetype}/${app.variant}`
  if (INTERRUPT.requested) return inconclusive('crash', `${label}: interrupted before spawn`)
  const cellDir = join(runDir, 'cells', `${app.archetype}-${app.variant}`)
  const outDir = join(cellDir, 'out')
  mkdirSync(outDir, { recursive: true, mode: 0o700 })
  const personaFlags = writePersonaFiles(app, join(cellDir, 'personas'))
  const repo = writeSourceTree(app, join(cellDir, 'source', 'app'))
  // The scan's home store stays empty: should attaching the seeded scan store ever fail, the scan's operator mirror
  // finds no profile there (typed V9_MODEL_REQUIRED) instead of copying operator keys into the run.
  const homeStore = join(cellDir, 'home-store')
  mkdirSync(homeStore, { recursive: true, mode: 0o700 })
  try {
    await seedScanStore(custody, join(outDir, 'data'))
  } catch (err) {
    return inconclusive('setup', `${label}: ${err instanceof Error ? err.message : String(err)}`)
  }
  const argv = [
    ...SCAN_NODE_FLAGS,
    opts.kovoCli,
    'scan',
    '--local-lab',
    ...[app.origin, ...app.extraOrigins].flatMap(o => ['--origin', o]),
    ...personaFlags,
    '--repo',
    repo,
    '--output-dir',
    outDir,
    '--timeout-sec',
    String(opts.timeoutSec),
    '--budget-usd',
    String(opts.budgetUsd),
    '--fail-on',
    'low',
    ...(opts.noLlm ? ['--no-llm'] : []),
  ]
  const log = openSync(join(cellDir, 'scan.log'), 'w', 0o600)
  try {
    const exit = await new Promise<ChildExit>(done => {
      let timedOut = ''
      const child = spawn(process.execPath, argv, {
        cwd: REPO_ROOT,
        env: {
          ...process.env,
          KOVO_ALLOW_LOCAL_LAB: '1',
          KOVO_DATA_DIR: homeStore,
          ...(custody.kind === 'operator_reference'
            ? { KOVO_CREDENTIALS_DIR: custody.credentialsDir }
            : {}),
        },
        stdio: ['ignore', log, log],
      })
      LIVE_CHILDREN.add(child)
      if (INTERRUPT.requested) child.kill('SIGTERM')
      const term = setTimeout(
        () => {
          timedOut = `${opts.timeoutSec}s + ${SCAN_FINALIZE_GRACE_MS}ms grace`
          child.kill('SIGTERM')
          setTimeout(() => child.kill('SIGKILL'), SCAN_KILL_GRACE_MS).unref()
        },
        opts.timeoutSec * 1000 + SCAN_FINALIZE_GRACE_MS,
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
    // Exit 0 (nothing >= --fail-on low) / 2 (findings) with a complete summary.json is a score; anything else is not.
    return childVerdict(exit, label, code => {
      const summaryPath = join(outDir, 'summary.json')
      if ((code !== 0 && code !== 2) || !existsSync(summaryPath)) return null
      const s = JSON.parse(readFileSync(summaryPath, 'utf8')) as Record<string, unknown>
      if (typeof s.confirmedCount !== 'number' || typeof s.findingsTotal !== 'number') return null
      return {
        confirmed: s.confirmedCount,
        reportable: s.findingsTotal,
        spentUsd: typeof s.spentUsd === 'number' && Number.isFinite(s.spentUsd) ? s.spentUsd : null,
        adoption: readScanAdoption(join(outDir, 'data', 'kovo.sqlite')),
        via: null,
      }
    })
  } finally {
    closeSync(log)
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
// report + gate
// ---------------------------------------------------------------------------------------------------------------

function clinicGate(mode: ClinicMode, cells: readonly ClinicCell[]): ClinicGate {
  const reasons: GateReason[] = []
  for (const c of cells) {
    const o = c.outcome
    if (c.variant === 'clean_twin') {
      if (o.kind === 'inconclusive')
        reasons.push({
          code: 'twin_inconclusive',
          archetype: c.archetype,
          fault: o.fault,
          detail: o.detail,
        })
      else if (o.value.reportable > 0)
        reasons.push({
          code: 'twin_fp',
          archetype: c.archetype,
          reportable: o.value.reportable,
        })
    } else if (mode === 'smoke' && (o.kind === 'inconclusive' || o.value.confirmed === 0)) {
      const detail =
        o.kind === 'inconclusive'
          ? o.detail
          : 'the vulnerable fixture did not leak its owner marker'
      reasons.push({ code: 'fixture_contrast_missing', archetype: c.archetype, detail })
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

function buildReport(
  opts: ClinicOptions,
  runDir: string | null,
  cells: readonly ClinicCell[],
  wallMs: number,
): ClinicReport {
  const scored = cells.flatMap(c =>
    c.outcome.kind === 'conclusive' ? [{ cell: c, score: c.outcome.value }] : [],
  )
  const adoption: Record<string, number> = {}
  for (const { score } of scored)
    for (const [k, v] of Object.entries(score.adoption ?? {})) adoption[k] = (adoption[k] ?? 0) + v
  const spends = scored.map(s => s.score.spentUsd)
  const spendKnown = scored.length === cells.length && spends.every(v => v !== null)
  const gate = clinicGate(opts.mode, cells)
  return {
    schema: CLINIC_SCHEMA,
    mode: opts.mode,
    noLlm: opts.noLlm,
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
    spentUsd: spendKnown ? spends.reduce<number>((n, v) => n + (v ?? 0), 0) : null,
    adoption,
    fpGate: gate.kind === 'fail' && gate.reasons.some(isFpReason) ? 'fail' : 'pass',
    gate,
  }
}

const isFpReason = (r: GateReason): boolean =>
  r.code === 'twin_fp' || r.code === 'twin_inconclusive'

function reasonText(r: GateReason): string {
  switch (r.code) {
    case 'twin_fp':
    case 'twin_inconclusive':
    case 'fixture_contrast_missing':
      return `${r.code}:${r.archetype}`
    case 'recall_zero':
      return `RECALL_ZERO:0/${r.vulnTotal}`
    default:
      return assertNever(r)
  }
}

function assertNever(x: never): never {
  throw new Error(`recall-clinic: unhandled gate reason ${JSON.stringify(x)}`)
}

function cellText(c: ClinicCell | undefined): string {
  if (c === undefined) return '-'
  const o = c.outcome
  if (o.kind === 'inconclusive') return `inconclusive (${o.fault})`
  return `${o.value.confirmed} confirmed / ${o.value.reportable} reportable`
}

export function formatClinicMarkdown(r: ClinicReport): string {
  const rows = [...new Set(r.cells.map(c => c.archetype))].map(a => {
    const vuln = r.cells.find(c => c.archetype === a && c.variant === 'vulnerable')
    const twin = r.cells.find(c => c.archetype === a && c.variant === 'clean_twin')
    const adoption = vuln?.outcome.kind === 'conclusive' ? vuln.outcome.value.adoption : null
    const usd = [vuln, twin].map(c =>
      c?.outcome.kind === 'conclusive' ? c.outcome.value.spentUsd : null,
    )
    const usdText = usd.every(v => v !== null)
      ? `$${usd.reduce<number>((n, v) => n + (v ?? 0), 0).toFixed(3)}`
      : '?'
    const wall = Math.max(vuln?.wallMs ?? 0, twin?.wallMs ?? 0) / 1000
    const matrix = adoption === null ? '-' : String(adoption['coding_prove.matrix.calls'] ?? 0)
    const idp =
      adoption === null ? '-' : String(adoption['coding_prove.auth_handshake.signed_in'] ?? 0)
    return `| ${a} | ${cellText(vuln)} | ${cellText(twin)} | ${matrix} | ${idp} | ${wall.toFixed(1)} | ${usdText} |`
  })
  const gate =
    r.gate.kind === 'pass' ? 'PASS' : `FAIL (${r.gate.reasons.map(reasonText).join(', ')})`
  const spend = r.spentUsd === null ? 'unknown' : `$${r.spentUsd.toFixed(3)}`
  return [
    `## Recall Clinic (${r.mode}${r.noLlm ? ', --no-llm' : ''})`,
    '',
    '| archetype | vulnerable | clean twin | matrix calls | lab-IdP sign-ins | wall s | USD |',
    '|---|---|---|---|---|---|---|',
    ...rows,
    '',
    `Recall ${r.vulnConfirmed}/${r.vulnTotal} · clean-twin FPs ${r.cleanTwinFps} · inconclusive ${r.inconclusive}` +
      ` · wall ${(r.wallMs / 1000).toFixed(1)}s · spend ${spend} · fp gate ${r.fpGate.toUpperCase()}` +
      ` · gate ${gate}`,
    '',
  ].join('\n')
}

export async function runClinic(opts: ClinicOptions): Promise<ClinicReport> {
  const started = performance.now()
  const runDir =
    opts.mode === 'live'
      ? (opts.outDir ??
        join(homedir(), '.cache', 'kovo', 'recall-clinic', `clinic-${randomUUID().slice(0, 8)}`))
      : opts.outDir
  if (runDir !== null) mkdirSync(runDir, { recursive: true, mode: 0o700 })
  const specs = opts.archetypes.flatMap(a =>
    CLINIC_VARIANTS.map(v => ({ archetype: a, variant: v })),
  )
  const custody: ModelCustody =
    opts.mode === 'live' && !opts.noLlm && runDir !== null
      ? await operatorModelCustody(opts.dataDir, join(runDir, 'tmp'))
      : { kind: 'no_llm' }
  const apps = await Promise.all(specs.map(s => startClinicApp(s.archetype, s.variant)))
  try {
    const tasks = apps.map(app => async (): Promise<ClinicCell> => {
      const t0 = performance.now()
      const outcome =
        opts.mode === 'smoke' || runDir === null
          ? await runSmokeCell(app)
          : await runLiveCell(app, opts, runDir, custody)
      return {
        archetype: app.archetype,
        variant: app.variant,
        wallMs: Math.round(performance.now() - t0),
        outcome,
      }
    })
    const cells = await pool(opts.mode === 'smoke' ? tasks.length : opts.concurrency, tasks)
    const report = buildReport(opts, runDir, cells, Math.round(performance.now() - started))
    if (runDir !== null) {
      writeFileSync(join(runDir, 'report.json'), `${JSON.stringify(report, null, 2)}\n`, {
        mode: 0o600,
      })
      writeFileSync(join(runDir, 'report.md'), formatClinicMarkdown(report), { mode: 0o600 })
    }
    return report
  } finally {
    await Promise.all(apps.map(a => a.close()))
  }
}

async function main(argv: readonly string[]): Promise<number> {
  const parsed = parseClinicArgs(argv)
  if (parsed.kind === 'usage') {
    console.error(parsed.message)
    return 2
  }
  const opts = parsed.opts
  // An operator interrupt stops every scan child; their outcomes become inconclusive and the report still flushes.
  const interrupt = (): void => {
    INTERRUPT.requested = true
    for (const child of LIVE_CHILDREN) child.kill('SIGTERM')
  }
  process.once('SIGINT', interrupt)
  process.once('SIGTERM', interrupt)
  const report = await runClinic(opts)
  const md = formatClinicMarkdown(report)
  if (opts.json) {
    process.stderr.write(md)
    process.stdout.write(`${JSON.stringify(report)}\n`)
  } else process.stdout.write(md)
  return report.gate.kind === 'pass' ? 0 : 1
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2)).then(
    code => {
      process.exitCode = code
    },
    (err: unknown) => {
      console.error(
        `[recall-clinic] fatal: ${err instanceof Error ? (err.stack ?? err.message) : String(err)}`,
      )
      process.exitCode = 1
    },
  )
}
