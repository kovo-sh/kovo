/**
 * Gate worker health (TRAIN-RELIABILITY f): drain merge-gate pool hosts whose gate failures pass elsewhere.
 *
 * Evidence: lib/gate-worker-health-evidence.mts (merge-batch) classifies each batch's per-host gate runs and base
 * re-runs and appends one `gate_run` row per per-host gate run to `<gate state>/gate-worker-health.jsonl`: the files
 * that failed only on that host and passed on another host gating the same commit (`hostSpecific`) vs failed on >= 2
 * hosts (`real`). This module stays dependency-light (no merge-train imports) because pool-scheduler imports it.
 *
 * Health: a host's window is its rows since its last passing probe. It is unhealthy when it produced host-specific
 * failures in >= RECURRENCE_RUNS gate runs (a recurrence, as FLAKY-TESTS RED_CONFIRM_MIN_FAILS) AND the Wilson 95% lower bound of its
 * host-specific failure rate exceeds the Wilson upper bound of the rest of the fleet (clearly above, not noise).
 *
 * Placement: `drainUnhealthyGateNodes` is the one filter every merge-gate placement applies to its probed node list
 * (pool-scheduler `pick --job merge-gate`, merge-batch headless rescue + fan-out / bisect + base re-run hosts, the
 * sharded gate). Worst host first, an unhealthy headless remote is skipped only while another live headless remote
 * stays placeable: the last healthy remote is never drained. A drained host returns when `--probe` re-runs its last
 * host-specific failing file on it at the current base and the run passes (merge-batch starts the probe detached
 * after a batch that ends with a drained host; one probe at a time via a pid lock).
 *
 * Circuit breaker (DEVEX-FRICTION-FIX a): `remote-gate` records a `gate_infra` row per host-faulting no-verdict exit
 * (GATE_HOST_INFRA_REASONS) and a `gate_pass` row per passing verdict, for every gate role that runs it (merge-batch,
 * pre-enqueue, post-job): the breaker's passes and infra faults come from that one source, so a role never writes
 * faults without passes. Merge-batch `gate_run` rows add only their host-specific failures. Over a sliding BREAKER_WINDOW_MS, a host with >= 3 failing gate events (infra rows or
 * host-specific gate runs) that are either its trailing streak or >= 50% of its events is quarantined from every
 * gate-class pick (POOL_HOST_QUARANTINED) until they age out; if every live headless remote trips, the healthiest one
 * stays placeable (POOL_HOST_QUARANTINE_FAIL_OPEN). `gateDisabled` registry nodes never take a merge gate at all.
 *
 * The ledger is read from its tail only (GATE_HEALTH_LEDGER_READ_BYTES, a physical read ceiling; a truncated read
 * prints GATE_WORKER_HEALTH_TRUNCATED). An append that would pass the ceiling first compacts the ledger, under the shared
 * state-file lock, to what its readers can still count (`compactHealthRows`), so an append never outgrows a read.
 *
 *   node scripts/lib/gate-worker-health.mts --status [--json]
 *   node scripts/lib/gate-worker-health.mts --probe --repo <dir> --sha <base sha>
 *
 * State dir: the merge-train state dir (lib/kovo-state-dir.mts `gate`).
 */
import { spawn } from 'node:child_process'
import {
  appendFileSync,
  closeSync,
  existsSync,
  fstatSync,
  mkdirSync,
  openSync,
  readSync,
  renameSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { gateGitRead } from './gate-git.mts'
import { resolveKovoStatePath } from './kovo-state-dir.mts'
import type { BaseRerun } from './merge-batch-main-red.mts'
import { assertNever } from './merge-infra-verdict.mts'
import { acquirePidLock, releasePidLock } from './pid-claim.mts'
import { withStateFileLockSync } from './pool-registry-write.mts'

export const GATE_WORKER_HEALTH_FILE = 'gate-worker-health.jsonl'
const PROBE_PID_FILE = 'gate-worker-health.probe.pid'
// kovo-cap: physical:gate_worker_health_ledger_read (bounded ledger read + compaction; truncation is logged)
export const GATE_HEALTH_LEDGER_READ_BYTES = 4 * 1024 * 1024
/** Recurrence, not a count cap: host-specific failures in a second gate run (FLAKY-TESTS RED_CONFIRM_MIN_FAILS). */
const RECURRENCE_RUNS = 2
/** Two-sided 95% normal quantile (Wilson score interval). */
const WILSON_Z = 1.96

type Env = Record<string, string | undefined>
type Say = (line: string) => void
const stderrSay: Say = line => void process.stderr.write(`${line}\n`)

export const gateWorkerHealthPath = (stateDir: string): string =>
  join(stateDir, GATE_WORKER_HEALTH_FILE)
const gateStateDir = (env: Env): string => resolveKovoStatePath('gate', env)

/**
 * `remote-gate` no-verdict reasons that fault the gate host itself (pool-scheduler `main`, a resolved runRemoteGate
 * result): its ssh preflight failed, its checkout is missing, or its worker-gate exited INFRA_FAULT during setup. A
 * coordinator-side throw or a cancelled run is never recorded (it says nothing about the host).
 */
export const GATE_HOST_INFRA_REASONS = Object.freeze([
  'gate_infra_setup',
  'ssh_unreachable',
  'remote_repo_missing',
] as const)
export type GateHostInfraReason = (typeof GATE_HOST_INFRA_REASONS)[number]
const isHostInfraReason = (v: unknown): v is GateHostInfraReason =>
  (GATE_HOST_INFRA_REASONS as readonly unknown[]).includes(v)

export type HealthRow =
  | {
      readonly kind: 'gate_infra'
      readonly at: string
      readonly node: string
      readonly reason: GateHostInfraReason
    }
  | {
      readonly kind: 'gate_pass'
      readonly at: string
      readonly node: string
    }
  | {
      readonly kind: 'gate_run'
      readonly at: string
      readonly node: string
      readonly hostSpecific: readonly string[]
      readonly real: readonly string[]
    }
  | {
      /** The sum of a host's compacted `gate_run` rows since its last passing probe (`compactHealthRows`). */
      readonly kind: 'gate_run_total'
      readonly at: string
      readonly node: string
      readonly runs: number
      readonly hostSpecific: number
      readonly lastFile: string
    }
  | {
      readonly kind: 'probe'
      readonly at: string
      readonly node: string
      readonly file: string
      readonly pass: boolean
    }

const isRow = (v: unknown): v is HealthRow => {
  const r = v as Partial<Record<string, unknown>> | null
  if (!r || typeof r.node !== 'string' || !r.node || typeof r.at !== 'string') return false
  if (r.kind === 'probe') return typeof r.file === 'string' && typeof r.pass === 'boolean'
  if (r.kind === 'gate_infra') return isHostInfraReason(r.reason)
  if (r.kind === 'gate_pass') return true
  if (r.kind === 'gate_run_total')
    return (
      Number.isInteger(r.runs) && Number.isInteger(r.hostSpecific) && typeof r.lastFile === 'string'
    )
  return r.kind === 'gate_run' && Array.isArray(r.hostSpecific) && Array.isArray(r.real)
}

/** The ledger tail (at most GATE_HEALTH_LEDGER_READ_BYTES), cut at a line boundary. */
function readTail(file: string, say: Say): string {
  if (!existsSync(file)) return ''
  const fd = openSync(file, 'r')
  try {
    const size = fstatSync(fd).size
    const len = Math.min(size, GATE_HEALTH_LEDGER_READ_BYTES)
    const buf = Buffer.alloc(len)
    readSync(fd, buf, 0, len, size - len)
    const raw = buf.toString('utf8')
    if (size <= len) return raw
    say(
      `GATE_WORKER_HEALTH_TRUNCATED: read the last ${len} of ${size} bytes of ${file} ` +
        '(GATE_HEALTH_LEDGER_READ_BYTES); older rows ignored',
    )
    return raw.slice(raw.indexOf('\n') + 1)
  } finally {
    closeSync(fd)
  }
}

export function readHealthRows(stateDir: string, say: Say = stderrSay): HealthRow[] {
  return parseRows(readTail(gateWorkerHealthPath(stateDir), say), say)
}

function parseRows(text: string, say: Say): HealthRow[] {
  const rows: HealthRow[] = []
  let malformed = 0
  for (const line of text.split('\n')) {
    if (!line.trim()) continue
    let v: unknown
    try {
      v = JSON.parse(line)
    } catch {
      malformed += 1
      continue
    }
    if (isRow(v)) rows.push(v)
    else malformed += 1
  }
  if (malformed) say(`GATE_WORKER_HEALTH_MALFORMED: skipped ${malformed} unreadable ledger line(s)`)
  return rows
}

/**
 * The rows `computeHealth` and `computeBreaker` still count at `now`, with the same results. The breaker reads only its
 * window, so everything before the first row inside it is summed: one `gate_run_total` per host since its last passing
 * probe, and no `gate_pass` / `gate_infra` row, which only the breaker reads. Later rows stay as they are. Pure.
 */
export function compactHealthRows(rows: readonly HealthRow[], now: number): HealthRow[] {
  const firstRecent = rows.findIndex(r => inBreakerWindow(Date.parse(r.at), now))
  const cut = firstRecent < 0 ? rows.length : firstRecent
  const at = rows[cut - 1]?.at ?? ''
  const totals = [...healthWindows(rows.slice(0, cut))].map(([node, w]): HealthRow => ({
    kind: 'gate_run_total',
    at,
    node,
    runs: w.runs,
    hostSpecific: w.hit,
    lastFile: w.lastFile,
  }))
  return [...totals, ...rows.slice(cut)]
}

const jsonLines = (rows: readonly HealthRow[]) => rows.map(r => `${JSON.stringify(r)}\n`).join('')

/**
 * Append rows under the shared state-file lock (pool-registry-write `withStateFileLockSync`); a ledger they would push
 * past the read ceiling is first compacted (`compactHealthRows`, tmp + rename) under the same lock, so a concurrent
 * append can never land in the file a compaction is about to replace.
 */
export function appendHealthRows(
  stateDir: string,
  rows: readonly HealthRow[],
  say: Say = stderrSay,
  now: number = Date.now(),
): void {
  if (!rows.length) return
  const file = gateWorkerHealthPath(stateDir)
  mkdirSync(stateDir, { recursive: true })
  withStateFileLockSync(file, 'gate-worker-health', () => {
    const added = jsonLines(rows)
    const size = existsSync(file) ? statSync(file).size : 0
    if (size + Buffer.byteLength(added) > GATE_HEALTH_LEDGER_READ_BYTES) {
      const tmp = `${file}.tmp.${process.pid}`
      writeFileSync(tmp, jsonLines(compactHealthRows(parseRows(readTail(file, say), say), now)))
      renameSync(tmp, file)
    }
    appendFileSync(file, added)
  })
}

function wilson(k: number, n: number): { low: number; high: number } {
  if (n <= 0) return { low: 0, high: 1 }
  const z2 = WILSON_Z * WILSON_Z
  const p = k / n
  const mid = (p + z2 / (2 * n)) / (1 + z2 / n)
  const half = (WILSON_Z * Math.sqrt((p * (1 - p)) / n + z2 / (4 * n * n))) / (1 + z2 / n)
  return { low: Math.max(0, mid - half), high: Math.min(1, mid + half) }
}

export interface NodeHealth {
  readonly node: string
  /** Gate runs since the host's last passing probe. */
  readonly runs: number
  /** Of those, runs with >= 1 host-specific failing file. */
  readonly hostSpecific: number
  /** Last host-specific failing file (the probe target); '' when none. */
  readonly lastFile: string
  /** The rest of the fleet over the same windows. */
  readonly fleetRuns: number
  readonly fleetHostSpecific: number
  readonly unhealthy: boolean
}

/** Per host, its gate runs since its last passing probe. Pure. */
function healthWindows(
  rows: readonly HealthRow[],
): Map<string, { runs: number; hit: number; lastFile: string }> {
  const win = new Map<string, { runs: number; hit: number; lastFile: string }>()
  for (const r of rows) {
    const w = win.get(r.node) ?? { runs: 0, hit: 0, lastFile: '' }
    switch (r.kind) {
      case 'probe':
        if (r.pass) win.set(r.node, { runs: 0, hit: 0, lastFile: '' })
        else win.set(r.node, w)
        break
      case 'gate_infra': // a host setup fault ran no test: only the circuit breaker (computeBreaker) reads it
      case 'gate_pass': // remote-gate's verdict: only the breaker reads it (merge-batch `gate_run` rows count runs)
        break
      case 'gate_run':
        win.set(r.node, {
          runs: w.runs + 1,
          hit: w.hit + (r.hostSpecific.length ? 1 : 0),
          lastFile: r.hostSpecific.at(-1) ?? w.lastFile,
        })
        break
      case 'gate_run_total':
        win.set(r.node, {
          runs: w.runs + r.runs,
          hit: w.hit + r.hostSpecific,
          lastFile: r.lastFile || w.lastFile,
        })
        break
      default:
        return assertNever(r)
    }
  }
  return win
}

/** Per-host health from ledger rows (windows reset by a passing probe). Pure. */
export function computeHealth(rows: readonly HealthRow[]): NodeHealth[] {
  const all = [...healthWindows(rows)]
  return all
    .map(([node, w]) => {
      const rest = all.filter(([n]) => n !== node)
      const fleetRuns = rest.reduce((s, [, o]) => s + o.runs, 0)
      const fleetHostSpecific = rest.reduce((s, [, o]) => s + o.hit, 0)
      const unhealthy =
        w.hit >= RECURRENCE_RUNS &&
        wilson(w.hit, w.runs).low > wilson(fleetHostSpecific, fleetRuns).high
      return {
        node,
        runs: w.runs,
        hostSpecific: w.hit,
        lastFile: w.lastFile,
        fleetRuns,
        fleetHostSpecific,
        unhealthy,
      }
    })
    .sort((a, b) => a.node.localeCompare(b.node))
}

const rateOf = (k: number, n: number) => (n ? k / n : 0)
const pct = (k: number, n: number) => `${Math.round(rateOf(k, n) * 1000) / 10}%`

/** The pool-node fields placement filters read (probePool / loadPoolConfig rows). */
export interface GateNodeLike {
  readonly name: string
  readonly host?: string
  readonly local?: boolean
  readonly interactive?: boolean
  readonly online?: boolean
  /** compute-pool.json `gateDisabled` (pool-registry): the node never takes a merge gate or merge-train check. */
  readonly gateDisabled?: boolean
}

export const matchesNode = (n: GateNodeLike, id: string) =>
  n.name === id || (!!n.host && n.host === id)

/**
 * Pure: which nodes to drain. Unhealthy live headless remotes, worst rate first, each drained only while another
 * live headless remote stays placeable (never the last healthy remote host; `local` is never drained).
 */
export function selectDrained(
  nodes: readonly GateNodeLike[],
  health: readonly NodeHealth[],
): NodeHealth[] {
  const remotes = nodes.filter(n => !n.local && !n.interactive && n.online !== false)
  const bad = health
    .filter(h => h.unhealthy && remotes.some(n => matchesNode(n, h.node)))
    .sort((a, b) => rateOf(b.hostSpecific, b.runs) - rateOf(a.hostSpecific, a.runs))
  const drained: NodeHealth[] = []
  for (const h of bad) {
    const left = remotes.filter(
      n => !matchesNode(n, h.node) && !drained.some(d => matchesNode(n, d.node)),
    )
    if (left.length) drained.push(h)
  }
  return drained
}

const drainLine = (h: NodeHealth) =>
  `GATE_HEALTH_DRAIN node=${h.node} host_specific=${h.hostSpecific}/${h.runs} ` +
  `(${pct(h.hostSpecific, h.runs)}) fleet=${h.fleetHostSpecific}/${h.fleetRuns} ` +
  `(${pct(h.fleetHostSpecific, h.fleetRuns)}) probe=${h.lastFile || '-'}`

/**
 * Host circuit breaker (DEVEX-FRICTION-FIX a): a sliding window over the same ledger. A gate event is a `gate_pass`
 * row (passing), a `gate_infra` row (failing) or a `gate_run` row with host-specific files (failing). A `gate_run`
 * without them is no event: the same remote run already wrote its `gate_pass` (or no verdict), so counting it again
 * would weigh merge-batch passes double. One merge gate runs in many parts and writes a `gate_run` row per part, all with
 * the gate's `at`: a host's failing parts of one gate are one event, never a streak. Passing probes are no event.
 * A host trips when its window holds >= BREAKER_TRIP_FAILURES failing events AND either its trailing failure streak
 * is that long or they are >= BREAKER_TRIP_RATE of its events. The cooldown is the window itself: a quarantined host
 * returns at the latest BREAKER_WINDOW_MS after its last failing event.
 */
export const BREAKER_WINDOW_MS = 30 * 60_000
/** Trip floor: three failures (one or two can be a single bad landing retried); also the consecutive-streak trip. */
const BREAKER_TRIP_FAILURES = 3
const BREAKER_TRIP_RATE = 0.5

const inBreakerWindow = (at: number, now: number) =>
  Number.isFinite(at) && now - at <= BREAKER_WINDOW_MS

export interface BreakerHealth {
  readonly node: string
  /** Gate events in the window. */
  readonly events: number
  readonly failures: number
  /** Trailing run of failing events (newest last). */
  readonly consecutive: number
  /** Epoch ms of the newest failing event in the window. */
  readonly lastFailureAt: number
  readonly tripped: boolean
}

/** Per-host breaker state over rows within BREAKER_WINDOW_MS of `now` (rows with an unparseable `at` skipped). Pure. */
export function computeBreaker(rows: readonly HealthRow[], now: number): BreakerHealth[] {
  const events = new Map<string, { at: number; failed: boolean }[]>()
  const failedGates = new Set<string>()
  for (const r of rows) {
    const at = Date.parse(r.at)
    if (!inBreakerWindow(at, now)) continue
    let failed: boolean
    switch (r.kind) {
      case 'probe':
      case 'gate_run_total': // compacted: every run in it is older than the window
        continue
      case 'gate_infra':
        failed = true
        break
      case 'gate_pass':
        failed = false
        break
      case 'gate_run':
        if (!r.hostSpecific.length || failedGates.has(`${r.node} ${r.at}`)) continue
        failedGates.add(`${r.node} ${r.at}`)
        failed = true
        break
      default:
        return assertNever(r)
    }
    events.set(r.node, [...(events.get(r.node) ?? []), { at, failed }])
  }
  return [...events]
    .map(([node, list]) => {
      const ordered = list.toSorted((a, b) => a.at - b.at)
      const fails = ordered.filter(e => e.failed)
      const lastPass = ordered.findLastIndex(e => !e.failed)
      const consecutive = ordered.length - 1 - lastPass
      const tripped =
        fails.length >= BREAKER_TRIP_FAILURES &&
        (consecutive >= BREAKER_TRIP_FAILURES || fails.length / ordered.length >= BREAKER_TRIP_RATE)
      return {
        node,
        events: ordered.length,
        failures: fails.length,
        consecutive,
        lastFailureAt: fails.at(-1)?.at ?? 0,
        tripped,
      }
    })
    .sort((a, b) => a.node.localeCompare(b.node))
}

/** Healthier first: lower failure rate, shorter trailing streak, older last failure (nearest its cooldown end). */
const healthier = (a: BreakerHealth, b: BreakerHealth) =>
  rateOf(a.failures, a.events) - rateOf(b.failures, b.events) ||
  a.consecutive - b.consecutive ||
  a.lastFailureAt - b.lastFailureAt

export interface BreakerVerdict {
  /** Tripped live headless remotes kept off gate placement. */
  readonly quarantined: readonly { readonly node: string; readonly health: BreakerHealth }[]
  /** Every live headless remote tripped: the healthiest stays placeable (fail open); null otherwise. */
  readonly failOpen: { readonly node: string; readonly health: BreakerHealth } | null
}

/** Pure: quarantine tripped live headless remotes, never all of them (`local` / interactive nodes never trip). */
export function selectQuarantined(
  nodes: readonly GateNodeLike[],
  breaker: readonly BreakerHealth[],
): BreakerVerdict {
  const remotes = nodes.filter(n => !n.local && !n.interactive && n.online !== false)
  const tripped = remotes.flatMap(n => {
    const health = breaker.find(b => b.tripped && matchesNode(n, b.node))
    return health ? [{ node: n.name, health }] : []
  })
  if (!tripped.length || tripped.length < remotes.length)
    return { quarantined: tripped, failOpen: null }
  const failOpen = tripped.toSorted((a, b) => healthier(a.health, b.health))[0]
  return { quarantined: tripped.filter(q => q !== failOpen), failOpen }
}

const breakerFields = (node: string, b: BreakerHealth) =>
  `node=${node} failures=${b.failures}/${b.events} (${pct(b.failures, b.events)}) ` +
  `consecutive=${b.consecutive} window_ms=${BREAKER_WINDOW_MS}`
const quarantineLine = (node: string, b: BreakerHealth) =>
  `POOL_HOST_QUARANTINED ${breakerFields(node, b)} ` +
  `cooldown_until=${new Date(b.lastFailureAt + BREAKER_WINDOW_MS).toISOString()}`
const failOpenLine = (node: string, b: BreakerHealth) =>
  `POOL_HOST_QUARANTINE_FAIL_OPEN ${breakerFields(node, b)} reason=every_gate_host_tripped kept=healthiest`

/**
 * The ONE merge-gate placement filter (pool-scheduler `pickWithLeases` / `roleAdmittedNodes`, merge-batch rescue +
 * sharded placement): `gateDisabled` nodes dropped, then `dropUnhealthyNodes`. Apply to the full probed list, before any
 * pin / exclude filter.
 */
export function drainUnhealthyGateNodes<N extends GateNodeLike>(
  nodes: readonly N[],
  opts: HealthFilterOpts = {},
): N[] {
  return dropUnhealthyNodes(
    nodes.filter(n => n.gateDisabled !== true),
    opts,
  )
}

type HealthFilterOpts = { env?: Env; say?: Say; now?: number }

/**
 * `eligible` without the circuit-breaker quarantined hosts (one POOL_HOST_QUARANTINED line each; never every live headless
 * remote), then without the drained hosts (selectDrained, one GATE_HEALTH_DRAIN line each). The filter of a static check
 * (pre-enqueue check, worker gate), which a `gateDisabled` node may take while it is healthy.
 */
export function dropUnhealthyNodes<N extends GateNodeLike>(
  eligible: readonly N[],
  { env = process.env, say = stderrSay, now = Date.now() }: HealthFilterOpts = {},
): N[] {
  const rows = readHealthRows(gateStateDir(env), say)
  const breaker = selectQuarantined(eligible, computeBreaker(rows, now))
  for (const q of breaker.quarantined) say(quarantineLine(q.node, q.health))
  if (breaker.failOpen) say(failOpenLine(breaker.failOpen.node, breaker.failOpen.health))
  const open = eligible.filter(n => !breaker.quarantined.some(q => q.node === n.name))
  const drained = selectDrained(open, computeHealth(rows))
  for (const h of drained) say(drainLine(h))
  return open.filter(n => !drained.some(d => matchesNode(n, d.node)))
}

/**
 * Record one resolved `remote-gate` result against its host (pool-scheduler `main`, every gate role): a `gate_pass`
 * row for a passing verdict, a `gate_infra` row for a no-verdict whose reason faults the host
 * (GATE_HOST_INFRA_REASONS), else nothing (a failing verdict is merge-batch `gate_run` evidence, never a host fault).
 * Returns whether a row was written.
 */
export function recordGateHostOutcome(
  res: { readonly ok: boolean; readonly fallbackLocal: boolean; readonly reason: string },
  node: string,
  {
    env = process.env,
    say = stderrSay,
    now = Date.now(),
  }: { env?: Env; say?: Say; now?: number } = {},
): boolean {
  const at = new Date(now).toISOString()
  let row: HealthRow
  if (res.ok && !res.fallbackLocal) row = { kind: 'gate_pass', at, node }
  else if (res.fallbackLocal && isHostInfraReason(res.reason))
    row = { kind: 'gate_infra', at, node, reason: res.reason }
  else return false
  appendHealthRows(gateStateDir(env), [row], say, now)
  return true
}

/** Probe one drained host: its last host-specific file re-run there at `sha` (a BaseRerun). */
export type ProbeRerun = (req: {
  readonly host: string
  readonly file: string
}) => Promise<BaseRerun>

/**
 * Probe every drained host once: a conclusive run that does not reproduce the file restores the host (`probe` row,
 * pass); a reproduction keeps it drained; an inconclusive run records nothing. Returns the rows written.
 */
export async function probeDrainedHosts(opts: {
  readonly stateDir: string
  readonly nodes: readonly GateNodeLike[]
  readonly rerun: ProbeRerun
  readonly now: () => number
  readonly say: Say
}): Promise<HealthRow[]> {
  const drained = selectDrained(opts.nodes, computeHealth(readHealthRows(opts.stateDir, opts.say)))
  const rows: HealthRow[] = []
  for (const h of drained) {
    const node = opts.nodes.find(n => matchesNode(n, h.node))
    const host = node?.host || h.node
    const v = await opts.rerun({ host, file: h.lastFile })
    if (v.kind === 'inconclusive') {
      opts.say(
        `GATE_HEALTH_PROBE node=${h.node} file=${h.lastFile} inconclusive (${v.fault}: ${v.detail})`,
      )
      continue
    }
    const pass = !Object.hasOwn(v.value, h.lastFile)
    opts.say(
      `GATE_HEALTH_PROBE node=${h.node} file=${h.lastFile} ${pass ? 'passed: restored' : 'failed: stays drained'}`,
    )
    rows.push({
      kind: 'probe',
      at: new Date(opts.now()).toISOString(),
      node: h.node,
      file: h.lastFile,
      pass,
    })
  }
  appendHealthRows(opts.stateDir, rows, opts.say, opts.now())
  return rows
}

/** Start `--probe` detached (merge-batch end of run, a drained host left); its output goes to `logPath`. */
export function startDetachedProbe(o: {
  readonly repo: string
  readonly sha: string
  readonly logPath: string
}): void {
  mkdirSync(dirname(o.logPath), { recursive: true })
  const fd = openSync(o.logPath, 'a')
  try {
    const argv = [import.meta.filename, '--probe', '--repo', o.repo, '--sha', o.sha]
    spawn(process.execPath, argv, { detached: true, stdio: ['ignore', fd, fd] }).unref()
  } finally {
    closeSync(fd)
  }
}

const USAGE =
  'usage: node scripts/lib/gate-worker-health.mts --status [--json]\n' +
  '       node scripts/lib/gate-worker-health.mts --probe --repo <dir> --sha <base sha>\n'

function statusText(health: readonly NodeHealth[], drained: readonly NodeHealth[]): string {
  if (!health.length) return 'GATE_WORKER_HEALTH no gate runs recorded\n'
  return health
    .map(h => {
      const state = drained.some(d => d.node === h.node)
        ? 'drained'
        : h.unhealthy
          ? 'unhealthy_kept'
          : 'healthy'
      return (
        `GATE_WORKER_HEALTH node=${h.node} runs=${h.runs} host_specific=${h.hostSpecific} ` +
        `rate=${pct(h.hostSpecific, h.runs)} fleet_rate=${pct(h.fleetHostSpecific, h.fleetRuns)} ` +
        `state=${state} last=${h.lastFile || '-'}\n`
      )
    })
    .join('')
}

async function poolNodes(): Promise<GateNodeLike[]> {
  const { loadPoolConfig } = await import('./pool-registry.mts')
  return loadPoolConfig()
}

async function probeCli(argv: readonly string[], stateDir: string): Promise<number> {
  const arg = (flag: string) => {
    const i = argv.indexOf(flag)
    return i >= 0 ? (argv[i + 1] ?? '') : ''
  }
  const repo = resolve(arg('--repo') || '.')
  const sha = arg('--sha') || gateGitRead(repo, ['rev-parse', 'HEAD']).trim()
  if (!/^[0-9a-f]{7,64}$/i.test(sha)) {
    process.stderr.write(`gate-worker-health: --sha must be a commit sha\n${USAGE}`)
    return 2
  }
  const paths = { stateDir, pidFile: join(stateDir, PROBE_PID_FILE) }
  mkdirSync(stateDir, { recursive: true })
  if (!acquirePidLock(paths)) {
    process.stdout.write('GATE_HEALTH_PROBE skipped: another probe holds the lock\n')
    return 0
  }
  try {
    // pool-scheduler.mjs ships no typings and imports this module (placement filter): load it lazily.
    const { makeRemoteRerunOnBase } = await import('./merge-batch-remote-rerun.mts')
    type Run = Parameters<typeof makeRemoteRerunOnBase>[0]['runRemoteJob']
    const sched = new URL('../pool-scheduler.mjs', import.meta.url).href
    const { runRemoteJob } = (await import(sched)) as { runRemoteJob: Run }
    const { inconclusive } = await import('./merge-infra-verdict.mts')
    const { probeBaseFiles, spawnGit } = await import('./merge-batch-base-rerun-io.mts')
    const rerun: ProbeRerun = ({ host, file }) =>
      makeRemoteRerunOnBase({
        pickHosts: async () => [host],
        runRemoteJob,
        // A probe never falls back to this coordinator: an unreachable host stays drained.
        local: async () => inconclusive('setup', `probe host ${host} unreachable`),
        probe: (r, s, f) => probeBaseFiles(spawnGit, r, s, f),
        say: stderrSay,
        observe: () => {},
      })({ repo, baseSha: sha, files: [file], scope: { kind: 'any' }, ranOn: () => {} })
    const rows = await probeDrainedHosts({
      stateDir,
      nodes: await poolNodes(),
      rerun,
      now: Date.now,
      say: stderrSay,
    })
    process.stdout.write(`GATE_HEALTH_PROBE done: ${rows.length} conclusive probe(s)\n`)
    return 0
  } finally {
    releasePidLock(paths)
  }
}

async function main(argv: readonly string[]): Promise<number> {
  const stateDir = gateStateDir(process.env)
  if (argv.includes('--probe')) return probeCli(argv, stateDir)
  if (!argv.includes('--status')) {
    process.stderr.write(USAGE)
    return 2
  }
  const health = computeHealth(readHealthRows(stateDir))
  let nodes: GateNodeLike[]
  try {
    nodes = await poolNodes()
  } catch (err) {
    process.stderr.write(
      `gate-worker-health: pool config unreadable (${(err as Error).message}); ledger hosts only\n`,
    )
    nodes = health.filter(h => h.node !== 'local').map(h => ({ name: h.node }))
  }
  const drained = selectDrained(nodes, health)
  process.stdout.write(
    argv.includes('--json')
      ? `${JSON.stringify({ health, drained: drained.map(d => d.node) })}\n`
      : statusText(health, drained),
  )
  return 0
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  main(process.argv.slice(2)).then(
    code => {
      process.exitCode = code
    },
    err => {
      process.stderr.write(`gate-worker-health: ${(err as Error)?.stack ?? err}\n`)
      process.exitCode = 1
    },
  )
}
