#!/usr/bin/env node
/**
 * flash-gauntlet: real-host gauntlet over autopsied cases (`scripts/lib/flash-gauntlet/cases/<id>.mts`,
 * auto-discovered). Each case is a vulnerable / counterexample clean-twin pair of route modules mounted inside a noisy
 * 45-80 file repo with 40-100 benign decoy routes (`scripts/lib/flash-gauntlet/repo-noise.mts`); the server imports
 * the written repo's own `src/app.mjs`, so what the scanner reads under `--repo` is exactly what runs.
 *
 * @merge-gate-offline-argv --mode smoke
 *   node scripts/flash-gauntlet.mts --mode smoke [--json]           $0 wire probes, 127.0.0.1 only
 *   node scripts/flash-gauntlet.mts --mode smoke --preset fast      the curated 5-case fast subset (FAST_PRESET)
 *   node scripts/flash-gauntlet.mts --mode smoke --preset nasty     the 17 nasty cases (NASTY_PRESET)
 *   node scripts/flash-gauntlet.mts --mode smoke --preset scale     the 2 real-app-scale cases (SCALE_PRESET)
 *   node scripts/flash-gauntlet.mts --mode smoke --preset split     the 6 split-pipeline cases (SPLIT_PRESET)
 *   node scripts/flash-gauntlet.mts --mode smoke --preset mounted   the 3 mounted-context-path cases (MOUNTED_PRESET)
 *   node scripts/flash-gauntlet.mts --mode live  [--json] [flags]   real `kovo scan`, solo by default
 *   node scripts/flash-gauntlet.mts --freeze-from <summary.json>     freeze a live miss / review P0 into cases/<slug>.mts
 *   node scripts/flash-gauntlet.mts --census-nonauthz --runs <dir>   $0 Tier 2 census of recorded live runs
 *
 * freeze (`scripts/lib/flash-gauntlet/case-freezer.mts`): a 100% synthetic case, written only after the fixture-
 *   contamination + OSS-leak scans pass AND a staged `$0` smoke run of it passes the gate; `--dry-run` writes nothing.
 *
 * census (`scripts/lib/flash-gauntlet/nonauthz-t2-census.mts`): one row per baseline non-AuthZ cell of recorded live
 *   `--out-dir`s (`--runs`, repeated for the shards of one run). Exit 1: some cells are unrecorded (each is listed).
 *
 * smoke: every case's deterministic probe certifies the contrast (vulnerable leaks, clean twin holds), and every
 *   owner-scoped decoy of the clean twin is probed cross-principal (it must hold).
 * containers: a live cell whose case needs real files or a forkable SQLite database (`capability`) runs in an unprivileged
 *   container (`scripts/lib/flash-gauntlet/lab-cell.mts`); without Docker it is inconclusive. Every other cell, and all of
 *   smoke, runs in this process.
 * live: one `node scripts/cli.ts scan` child per (case x variant x `--topology`: `solo` pins
 *   `--worker-concurrency 1`, `multi_worker` pins an Explorer + Verifier swarm of `--worker-concurrency <n>` total agents
 *   (default 3), `burn_sized` leaves the swarm width to production, `both` runs solo and burn_sized side by side) with
 *   0600 bearer persona files and its own `--output-dir`; verdicts come only from the scan's `summary.json` (the confirmation
 *   kernel). No LLM rubric, no HTTP cassette. Model keys stay in the operator `credentials/` dir (read-only
 *   `KOVO_CREDENTIALS_DIR`); only profile rows are seeded into each scan's store.
 * node lock: a live run holds `<node-locks>/flash-gauntlet-<pid>.lock/pid` from before its first cell until it ends, which
 *   shows other tools that this node runs scans; checks still run beside it (`KOVO_NODE_LOCKS_DIR`, default `~/.cache/kovo/node-locks`).
 * tiers: both reports carry each live cell's Tier 1 / 2 / 3 counts; Tiers 2 and 3 are advisory and never gate.
 * misses (`scripts/lib/flash-gauntlet/inspect-misses.mts`): a vulnerable live cell with 0 confirmed findings gets its top
 *   rejected proof attempts and activation counters in both reports; `--inspect-misses` adds the off-route-only and
 *   inconclusive cells.
 *
 * Gate (fail closed, `scripts/lib/flash-gauntlet/gate.mts`): exit 1 on ANY clean-twin finding (`twin_fp`), any
 * inconclusive or budget-stopped silent clean twin, or one stopped at the deadline without spend or agent exchanges
 * (`twin_inconclusive`), a smoke hold on a status the case did not pin in `expectHeld`
 * (`twin_held_unpinned`), a leaking decoy (`decoy_leak`), zero discovered cases (`no_cases`), a smoke contrast that did not show
 * (`fixture_contrast_missing`) or 0 live recall (`recall_zero`). Exit 2 = usage. Reports are stamped
 * `scoredBenchmarkEligible: false`: a gauntlet replay is never an unassisted benchmark score.
 */
import { randomUUID } from 'node:crypto'
import { mkdirSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'
import { maxWorkerConcurrency } from '../src/domain.ts'
import {
  type FreezeRequest,
  formatFreezeOutcome,
  freezeCase,
} from './lib/flash-gauntlet/case-freezer.mts'
import { assertNever, type GateReason, type GauntletReport } from './lib/flash-gauntlet/gate.mts'
import { formatMissInspections } from './lib/flash-gauntlet/inspect-misses.mts'
import {
  type CaseSelection,
  DEFAULT_CASES_DIR,
  DEFAULT_KOVO_CLI,
  type GauntletOptions,
  interruptGauntlet,
  runGauntlet,
} from './lib/flash-gauntlet/runner.mts'
import { tierText } from './lib/flash-gauntlet/tier-counts.mts'
import type { GauntletCell, GauntletMode, ScanTopology } from './lib/flash-gauntlet/types.mts'

const USAGE = `Usage: node scripts/flash-gauntlet.mts --mode smoke|live [--json]
  cases:  [--cases <csv> | --pick <n> | --preset fast|nasty|scale|split|mounted] [--seed <n>=1] [--cases-dir <dir>=scripts/lib/flash-gauntlet/cases]
  live:   [--concurrency <n>=4] [--budget-usd <n>=0.05 per scan] [--timeout-sec <n>=240 per scan]
          [--kovo-cli <path>=scripts/cli.ts] [--data-dir <operator data dir>] [--out-dir <dir>]
          [--solo | --topology solo|multi_worker|burn_sized|both]=solo  (both = solo + burn_sized: twice the scans and spend)
          [--worker-concurrency <n>=3]  (total agents of a multi_worker scan, 2..${maxWorkerConcurrency}; implies --topology multi_worker)
          [--inspect-misses]  (also inspect off-route-only and inconclusive misses; 0-confirmed ones always are)
  smoke:  [--timeout-sec <n>=60 per cell: AbortSignal.timeout on every probe request]
       node scripts/flash-gauntlet.mts --freeze-from <summary.json> [--case-id <slug>] [--cases-dir <dir>] [--dry-run]
          [--private-targets <file>] [--json]   (live-miss/v1 or review-p0/v1 summary; exit 1 = rejected, 0 files)
       node scripts/flash-gauntlet.mts --census-nonauthz --runs <out-dir> [--runs <out-dir> ...] [--json] [--out <file>]`

/**
 * `--preset fast`: the curated 5-case loop (2 planted pairs + 3 clean-twin FP traps). One planted cross-user object read,
 * the deceptive un-awaited DELETE guard, and three `negctrl-*` decoys whose cross-principal 200s are by design.
 */
const FAST_PRESET: readonly string[] = [
  'ts-cookie-session-peer-draft-read',
  'deceptive-guard-delete-idor',
  'negctrl-public-share-capability',
  'negctrl-self-scoped-me-ignores-id',
  'negctrl-role-authorized-manager-read',
]

/**
 * `--preset nasty`: the 17 hard-to-observe cases (15 pairs + 2 multi-decoy traps): silent 204 write, field-level
 * RBAC, nested resolver scope, RPC batch escalation, second-order query, double-spend race, anonymous export artifact,
 * PRG workspace-cookie BOLA, stored markup rendered to a peer, outbound callback readback, three Critical decoys.
 * Real-app shapes: CSRF form chain, slow command write, subpath-cookie child access, hidden admin action, write-only
 * role guard, and their four benign look-alikes.
 */
const NASTY_PRESET: readonly string[] = [
  'silent-204-cross-tenant-write',
  'list-403-item-patch-200-rbac',
  'graphql-nested-resolver-parent-scope',
  'rpc-batch-item-role-escalation',
  'stored-filter-second-order-query',
  'coupon-redeem-toctou-double-spend',
  'async-export-anon-artifact-download',
  'prg-nested-workspace-cookie-bola',
  'stored-markup-peer-render-exec',
  'link-import-outbound-callback',
  'negctrl-three-critical-decoys',
  'nasty-scale-csrf-html-form-chain',
  'nasty-slow-latency-command-write',
  'nasty-multistep-cookie-samesite-subpath-bola',
  'nasty-specless-500route-hidden-admin-action',
  'nasty-scale-write-only-role-guard',
  'negctrl-scale-csrf-and-slow-decoys',
]

/**
 * `--preset scale`: real-app-scale repos. A ~300-file spec-less MVC app under an invariant numeric mount prefix with one
 * unlinked cross-tenant action, and a 500-operation OpenAPI app with one unguarded deep nested tenant mutation.
 */
const SCALE_PRESET: readonly string[] = [
  'scale-specless-mvc-numeric-prefix',
  'scale-openapi-500op-nested-mutation',
]

/**
 * `--preset split`: the 6-case Explorer -> Prover -> Phase-2 loop (5 pairs + 1 multi-decoy trap). Four defects fanned out
 * over directories, write siblings of a guarded read, two stored injections, a middle-rank delete, a read-only defect
 * for the review after the deadline, and a never-repeating binary export next to endpoints that are open on purpose.
 */
export const SPLIT_PRESET: readonly string[] = [
  'split-multidir-4bug-fanout',
  'split-write-sibling-command-mutation',
  'split-ssti-and-stored-xss-preview',
  'split-rbac-teamless-owner-delete',
  'split-deadline-tier2-live-read',
  'negctrl-split-timestamped-export-and-decoys',
]

/**
 * `--preset mounted`: apps served under a context path (2 pairs + 1 trap). A repo OpenAPI without the mount prefix next to
 * a served one with empty `servers` and a source-only route, a portal page whose logout form precedes the edit form
 * (one CSRF token each), and a mounted public catalog beside owner-scoped writes.
 */
export const MOUNTED_PRESET: readonly string[] = [
  'mounted-spec-and-source-idor',
  'mounted-html-multiform-write',
  'negctrl-mounted-public-and-owned',
]

const PRESETS: Readonly<Record<string, readonly string[]>> = {
  fast: FAST_PRESET,
  nasty: NASTY_PRESET,
  scale: SCALE_PRESET,
  split: SPLIT_PRESET,
  mounted: MOUNTED_PRESET,
}

/** Total agents of a `multi_worker` scan without `--worker-concurrency`: the Root plus room for an Explorer and a Verifier. */
const DEFAULT_MULTI_WORKER_CONCURRENCY = 3

const TOPOLOGIES = ['solo', 'multi_worker', 'burn_sized', 'both'] as const
type TopologyFlag = (typeof TOPOLOGIES)[number]

function scanTopologies(flag: TopologyFlag, workerConcurrency: number): readonly ScanTopology[] {
  switch (flag) {
    case 'solo':
    case 'burn_sized':
      return [{ kind: flag }]
    case 'multi_worker':
      return [{ kind: flag, workerConcurrency }]
    case 'both':
      return [{ kind: 'solo' }, { kind: 'burn_sized' }]
    default:
      return assertNever(flag)
  }
}

/**
 * `--timeout-sec` when the flag is absent. live: solo `--preset fast` scans need up to ~230 s to conclude; at 60 s, 9 of 10
 * (2026-12-23) and 7 of 10 (2026-12-25) stopped on the deadline, at 240 s none did. `--budget-usd` still bounds spend.
 */
const DEFAULT_TIMEOUT_SEC: Readonly<Record<GauntletMode, number>> = { smoke: 60, live: 240 }

type Parsed =
  | { readonly kind: 'run'; readonly opts: GauntletOptions }
  | { readonly kind: 'freeze'; readonly req: FreezeRequest; readonly json: boolean }
  | { readonly kind: 'census'; readonly req: CensusRequest }
  | { readonly kind: 'usage'; readonly message: string }

interface CensusRequest {
  /** `--out-dir`s of recorded live runs. */
  readonly runs: readonly string[]
  readonly json: boolean
  readonly out: string | null
}

function positive(flag: string, raw: string): number {
  const n = Number(raw)
  if (!Number.isFinite(n) || n <= 0) throw new Error(`${flag} needs a positive number (got ${raw})`)
  return n
}

/** `--census-nonauthz` reads recorded runs and starts none, so it shares no flag with them but `--json`. */
function parseCensusArgs(argv: readonly string[]): Parsed {
  try {
    const { values } = parseArgs({
      args: [...argv],
      options: {
        'census-nonauthz': { type: 'boolean' },
        runs: { type: 'string', multiple: true, default: [] },
        json: { type: 'boolean', default: false },
        out: { type: 'string' },
      },
    })
    if (values.runs.length === 0) throw new Error('--census-nonauthz needs --runs <dir>')
    const out = values.out === undefined ? null : resolve(values.out)
    return {
      kind: 'census',
      req: { runs: values.runs.map(dir => resolve(dir)), json: values.json, out },
    }
  } catch (err) {
    return {
      kind: 'usage',
      message: `${err instanceof Error ? err.message : String(err)}\n${USAGE}`,
    }
  }
}

function parseGauntletArgs(argv: readonly string[]): Parsed {
  if (argv.includes('--census-nonauthz')) return parseCensusArgs(argv)
  let mode: GauntletMode | null = null
  let json = false
  let selection: CaseSelection = { kind: 'all' }
  let seed = 1
  let concurrency = 4
  let budgetUsd = 0.05
  let timeoutSec: number | null = null
  let kovoCli = DEFAULT_KOVO_CLI
  let casesDir = DEFAULT_CASES_DIR
  let dataDir = process.env.KOVO_DATA_DIR || join(homedir(), 'guardian-data')
  let outDir: string | null = null
  let freezeFrom: string | null = null
  let caseId: string | null = null
  let dryRun = false
  let privateTargets: string | null = null
  let inspectMisses = false
  let topology: TopologyFlag | null = null
  let workerConcurrency: number | null = null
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
      else if (flag === '--cases') {
        if (selection.kind !== 'all') throw new Error('--cases, --pick and --preset are exclusive')
        const ids = value()
          .split(',')
          .map(s => s.trim())
          .filter(Boolean)
        if (!ids.length) throw new Error('--cases needs at least one case id')
        selection = { kind: 'ids', ids }
      } else if (flag === '--pick') {
        if (selection.kind !== 'all') throw new Error('--cases, --pick and --preset are exclusive')
        selection = { kind: 'pick', count: Math.floor(positive(flag, value())) }
      } else if (flag === '--preset') {
        if (selection.kind !== 'all') throw new Error('--cases, --pick and --preset are exclusive')
        const name = value()
        const ids = Object.hasOwn(PRESETS, name) ? PRESETS[name] : undefined
        if (ids === undefined)
          throw new Error(`--preset must be fast, nasty, scale, split or mounted (got ${name})`)
        selection = { kind: 'ids', ids }
      } else if (flag === '--seed') {
        const n = Number(value())
        if (!Number.isSafeInteger(n) || n < 0)
          throw new Error(`--seed needs a non-negative integer`)
        seed = n
      } else if (flag === '--concurrency') concurrency = Math.floor(positive(flag, value()))
      else if (flag === '--budget-usd') budgetUsd = positive(flag, value())
      else if (flag === '--timeout-sec') timeoutSec = Math.floor(positive(flag, value()))
      else if (flag === '--kovo-cli') kovoCli = resolve(value())
      else if (flag === '--cases-dir') casesDir = resolve(value())
      else if (flag === '--data-dir') dataDir = resolve(value())
      else if (flag === '--out-dir') outDir = resolve(value())
      else if (flag === '--freeze-from') freezeFrom = resolve(value())
      else if (flag === '--inspect-misses') inspectMisses = true
      else if (flag === '--topology') {
        if (topology !== null) throw new Error('--solo and --topology are exclusive')
        const name = value()
        topology = TOPOLOGIES.find(t => t === name) ?? null
        if (topology === null)
          throw new Error(`--topology must be ${TOPOLOGIES.join(', ')} (got ${name})`)
      } else if (flag === '--solo') {
        if (topology !== null) throw new Error('--solo and --topology are exclusive')
        topology = 'solo'
      } else if (flag === '--worker-concurrency') {
        const n = Number(value())
        if (!Number.isInteger(n) || n < 2 || n > maxWorkerConcurrency)
          throw new Error(
            `--worker-concurrency needs an integer 2..${maxWorkerConcurrency} (one agent is --solo)`,
          )
        workerConcurrency = n
      } else if (flag === '--case-id') caseId = value()
      else if (flag === '--dry-run') dryRun = true
      else if (flag === '--private-targets') privateTargets = resolve(value())
      else if (flag === '-h' || flag === '--help') return { kind: 'usage', message: USAGE }
      else throw new Error(`unknown flag ${flag}`)
    }
  } catch (err) {
    return {
      kind: 'usage',
      message: `${err instanceof Error ? err.message : String(err)}\n${USAGE}`,
    }
  }
  if (inspectMisses && mode !== 'live')
    return { kind: 'usage', message: `--inspect-misses needs --mode live\n${USAGE}` }
  if ((topology !== null || workerConcurrency !== null) && mode !== 'live')
    return {
      kind: 'usage',
      message: `--solo, --topology and --worker-concurrency need --mode live\n${USAGE}`,
    }
  if (workerConcurrency !== null && topology !== null && topology !== 'multi_worker')
    return {
      kind: 'usage',
      message: `--worker-concurrency sizes --topology multi_worker, not ${topology}\n${USAGE}`,
    }
  if (freezeFrom !== null) {
    if (mode !== null)
      return { kind: 'usage', message: `--freeze-from and --mode are exclusive\n${USAGE}` }
    return {
      kind: 'freeze',
      req: { inputPath: freezeFrom, caseId, casesDir, dryRun, privateTargets },
      json,
    }
  }
  if (caseId !== null || dryRun || privateTargets !== null)
    return {
      kind: 'usage',
      message: `--case-id, --dry-run and --private-targets need --freeze-from\n${USAGE}`,
    }
  if (mode === null) return { kind: 'usage', message: `--mode is required\n${USAGE}` }
  return {
    kind: 'run',
    opts: {
      mode,
      json,
      selection,
      seed,
      concurrency,
      budgetUsd,
      timeoutSec: timeoutSec ?? DEFAULT_TIMEOUT_SEC[mode],
      kovoCli,
      casesDir,
      dataDir,
      outDir,
      inspectMisses: inspectMisses ? 'every_miss' : 'zero_confirmed',
      topologies: scanTopologies(
        topology ?? (workerConcurrency === null ? 'solo' : 'multi_worker'),
        workerConcurrency ?? DEFAULT_MULTI_WORKER_CONCURRENCY,
      ),
    },
  }
}

function reasonText(r: GateReason): string {
  switch (r.kind) {
    case 'twin_fp':
    case 'twin_inconclusive':
    case 'decoy_leak':
    case 'fixture_contrast_missing':
      return `${r.kind}:${r.caseId}`
    case 'twin_held_unpinned':
      return `${r.kind}:${r.caseId} (held ${r.status}, expectHeld ${r.expectHeld.join('|')})`
    case 'recall_zero':
      return `RECALL_ZERO:0/${r.vulnTotal}`
    case 'no_cases':
      return 'NO_CASES'
    default:
      return assertNever(r)
  }
}

function cellText(c: GauntletCell | undefined): string {
  if (c === undefined) return '-'
  const o = c.outcome
  if (o.kind === 'inconclusive') {
    const spent = o.fault === 'budget' && o.spentUsd !== null ? `, $${o.spentUsd.toFixed(3)}` : ''
    return `inconclusive (${o.fault}${spent})`
  }
  const { confirmed, plantedConfirmed, reportable, stopReason } = o.value
  const offRoute =
    confirmed > plantedConfirmed ? ` (${confirmed - plantedConfirmed} off the planted route)` : ''
  const stop = stopReason === null ? '' : `, stop ${stopReason}`
  return `${confirmed} confirmed${offRoute} / ${reportable} reportable${stop}`
}

function formatGauntletMarkdown(r: GauntletReport): string {
  const keyOf = (c: GauntletCell): string => {
    if (c.topology === null || c.topology === 'solo') return c.caseId
    const width = c.workerConcurrency === null ? '' : ` x${c.workerConcurrency}`
    return `${c.caseId} (${c.topology}${width})`
  }
  const rows = [...new Set(r.cells.map(keyOf))].map(id => {
    const vuln = r.cells.find(c => keyOf(c) === id && c.variant === 'vulnerable')
    const twin = r.cells.find(c => keyOf(c) === id && c.variant === 'clean_twin')
    const repo = vuln?.repo ?? twin?.repo ?? null
    const shape = repo === null ? '-' : `${repo.files} files / ${repo.decoyRoutes} decoy routes`
    const wall = Math.max(vuln?.wallMs ?? 0, twin?.wallMs ?? 0) / 1000
    const cells = [id, cellText(vuln), tierText(vuln), cellText(twin), tierText(twin), shape]
    return `| ${cells.join(' | ')} | ${wall.toFixed(1)} |`
  })
  const gate =
    r.gate.kind === 'pass' ? 'PASS' : `FAIL (${r.gate.reasons.map(reasonText).join(', ')})`
  const strata = r.recallByCapability.map(s => `${s.capability} ${s.confirmed}/${s.total}`)
  const counters = Object.entries(r.counters).map(([name, n]) => `${name} ${n}`)
  const spend = r.spentUsd === null ? 'unknown' : `$${r.spentUsd.toFixed(3)}`
  return [
    `## Flash gauntlet (${r.mode}, seed ${r.seed})`,
    '',
    '| case | vulnerable | vulnerable tiers | clean twin | clean twin tiers | repo | wall s |',
    '|---|---|---|---|---|---|---|',
    ...rows,
    '',
    `Recall ${r.vulnConfirmed}/${r.vulnTotal} · clean-twin FPs ${r.cleanTwinFps} · inconclusive ${r.inconclusive}` +
      ` · wall ${(r.wallMs / 1000).toFixed(1)}s · spend ${spend} · fp gate ${r.fpGate.toUpperCase()} · gate ${gate}`,
    `Recall by capability: ${strata.join(' · ')} · ${counters.join(' · ')}`,
    '',
    ...formatMissInspections(r.cells),
  ].join('\n')
}

/** Where `main` writes: the process streams by default; an in-process caller (the smoke test) captures them. */
export interface GauntletIo {
  readonly stdout: (text: string) => void
  readonly stderr: (text: string) => void
}

const PROCESS_IO: GauntletIo = {
  stdout: text => void process.stdout.write(text),
  stderr: text => void process.stderr.write(text),
}

const LOCK_SIGNALS = ['SIGINT', 'SIGTERM'] as const

export interface FlashGauntletNodeLock {
  readonly lockDir: string
  readonly pidFile: string
  /** Remove the lock directory and this lock's process listeners; safe to call again. */
  readonly release: () => void
}

/**
 * Mark this node as running scans for the tools that read live PIDs from `<node-locks>/*.lock/pid`. An existing directory
 * of this PID is our own or was left by a dead process whose PID was reused, so it is taken over.
 *
 * A signal that another, later listener also handles (`interruptGauntlet` drains the scans) keeps the lock: the node is
 * busy until the caller's `finally`. With no other listener the lock is released and the signal re-raised, so the process
 * still dies of it.
 */
export function acquireFlashGauntletNodeLock(): FlashGauntletNodeLock {
  const lockRoot =
    process.env.KOVO_NODE_LOCKS_DIR || join(homedir(), '.cache', 'kovo', 'node-locks')
  const lockDir = join(lockRoot, `flash-gauntlet-${process.pid}.lock`)
  const pidFile = join(lockDir, 'pid')
  const release = (): void => {
    process.off('exit', release)
    for (const signal of LOCK_SIGNALS) process.off(signal, onSignal)
    rmSync(lockDir, { recursive: true, force: true })
  }
  const onSignal = (signal: NodeJS.Signals): void => {
    if (process.listenerCount(signal) > 1) return
    release()
    process.kill(process.pid, signal)
  }
  mkdirSync(lockRoot, { recursive: true })
  try {
    mkdirSync(lockDir)
  } catch (err) {
    if (!(err instanceof Error && 'code' in err && err.code === 'EEXIST')) throw err
  }
  process.once('exit', release)
  for (const signal of LOCK_SIGNALS) process.on(signal, onSignal)
  try {
    const staged = join(lockDir, 'pid.tmp')
    writeFileSync(staged, `${process.pid}\n`)
    renameSync(staged, pidFile)
  } catch (err) {
    release()
    throw err
  }
  return { lockDir, pidFile, release }
}

/** Unreadable input is exit 2 and prints no partial census. */
async function runCensus({ runs, json, out }: CensusRequest, io: GauntletIo): Promise<number> {
  // Loaded here alone: it reads run stores, which no other mode of this process does.
  const { nonAuthzT2Table, runNonAuthzT2Census } =
    await import('./lib/flash-gauntlet/nonauthz-t2-census.mts')
  let census: Awaited<ReturnType<typeof runNonAuthzT2Census>>
  try {
    census = await runNonAuthzT2Census(runs)
  } catch (err) {
    io.stderr(`[flash-gauntlet] ${err instanceof Error ? err.message : String(err)}\n`)
    return 2
  }
  const report = JSON.stringify(census, null, 2)
  if (out !== null) writeFileSync(out, `${report}\n`)
  io.stdout(`${json ? report : nonAuthzT2Table(census)}\n`)
  return census.recorded === census.cells ? 0 : 1
}

/** Exit code: 0 gate pass (freeze: written / dry run), 1 gate fail (freeze: rejected, nothing written), 2 usage. */
export async function main(argv: readonly string[], io: GauntletIo = PROCESS_IO): Promise<number> {
  const parsed = parseGauntletArgs(argv)
  if (parsed.kind === 'usage') {
    io.stderr(`${parsed.message}\n`)
    return 2
  }
  if (parsed.kind === 'census') return runCensus(parsed.req, io)
  if (parsed.kind === 'freeze') {
    const outcome = await freezeCase(parsed.req)
    const text = formatFreezeOutcome(outcome)
    if (parsed.json) {
      io.stderr(text)
      io.stdout(`${JSON.stringify(outcome)}\n`)
    } else if (outcome.kind === 'rejected') io.stderr(text)
    else io.stdout(text)
    return outcome.kind === 'rejected' ? 1 : 0
  }
  const opts = parsed.opts
  // Before the interrupt handlers: the lock's own listener must still see them registered when the signal arrives.
  const lock = opts.mode === 'live' ? acquireFlashGauntletNodeLock() : null
  let report: GauntletReport
  try {
    process.once('SIGINT', interruptGauntlet)
    process.once('SIGTERM', interruptGauntlet)
    report = await runGauntlet(opts, () =>
      join(homedir(), '.cache', 'kovo', 'flash-gauntlet', `gauntlet-${randomUUID().slice(0, 8)}`),
    )
  } finally {
    lock?.release()
  }
  const md = formatGauntletMarkdown(report)
  if (report.runDir !== null) writeFileSync(join(report.runDir, 'report.md'), md, { mode: 0o600 })
  if (opts.json) {
    io.stderr(md)
    io.stdout(`${JSON.stringify(report)}\n`)
  } else io.stdout(md)
  return report.gate.kind === 'pass' ? 0 : 1
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2)).then(
    code => {
      process.exitCode = code
    },
    (err: unknown) => {
      console.error(
        `[flash-gauntlet] fatal: ${err instanceof Error ? (err.stack ?? err.message) : String(err)}`,
      )
      process.exitCode = 1
    },
  )
}
