/**
 * Gate worker health: the circuit breaker that keeps a pool host with repeated faults of its own off the gates.
 *
 * Evidence: lib/gate-worker-health-evidence.mts (merge-batch) appends a `gate_run` row per per-host gate run with files that
 * failed only on that host and passed on another host gating the same commit (`hostSpecific`; a timeout never counts).
 * This module stays dependency-light (no merge-train imports) because pool-scheduler imports it.
 *
 * Placement: `drainUnhealthyGateNodes` is the one filter every merge-gate placement applies to its probed node list
 * (pool-scheduler `pick --job merge-gate`, merge-batch headless rescue + fan-out / bisect + base re-run hosts, the
 * sharded gate).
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
 *
 * State dir: the merge-train state dir (lib/kovo-state-dir.mts `gate`).
 */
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
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { resolveKovoStatePath } from './kovo-state-dir.mts'
import { assertNever } from './merge-infra-verdict.mts'
import { withStateFileLockSync } from './pool-registry-write.mts'

export const GATE_WORKER_HEALTH_FILE = 'gate-worker-health.jsonl'
// kovo-cap: physical:gate_worker_health_ledger_read (bounded ledger read + compaction; truncation is logged)
export const GATE_HEALTH_LEDGER_READ_BYTES = 4 * 1024 * 1024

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

/** Row kinds of a deleted rule that ledgers on disk still hold: read without a message, counted for nothing. */
const RETIRED_KINDS: ReadonlySet<unknown> = new Set(['probe', 'gate_run_total'])

const isRow = (v: unknown): v is HealthRow => {
  const r = v as Partial<Record<string, unknown>> | null
  if (!r || typeof r.node !== 'string' || !r.node || typeof r.at !== 'string') return false
  if (r.kind === 'gate_infra') return isHostInfraReason(r.reason)
  if (r.kind === 'gate_pass') return true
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
    else if (!RETIRED_KINDS.has((v as { kind?: unknown } | null)?.kind)) malformed += 1
  }
  if (malformed) say(`GATE_WORKER_HEALTH_MALFORMED: skipped ${malformed} unreadable ledger line(s)`)
  return rows
}

/** The rows `computeBreaker` still counts at `now` (or later), with the same results. Pure. */
export function compactHealthRows(rows: readonly HealthRow[], now: number): HealthRow[] {
  return rows.filter(
    r =>
      inBreakerWindow(Date.parse(r.at), now) &&
      (r.kind !== 'gate_run' || r.hostSpecific.length > 0),
  )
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

const rateOf = (k: number, n: number) => (n ? k / n : 0)
const pct = (k: number, n: number) => `${Math.round(rateOf(k, n) * 1000) / 10}%`

/** The pool-node fields placement filters read (probePool / loadPoolConfig rows). */
export interface GateNodeLike {
  readonly name: string
  readonly host?: string
  readonly local?: boolean
  readonly interactive?: boolean
  readonly online?: boolean
  /** compute-pool.json `state`: a `draining` node takes no new work, so it is never the host that stays usable. */
  readonly state?: string
  /** compute-pool.json `gateDisabled` (pool-registry): the node never takes a merge gate or merge-train check. */
  readonly gateDisabled?: boolean
}

export const matchesNode = (n: GateNodeLike, id: string) =>
  n.name === id || (!!n.host && n.host === id)

/**
 * Host circuit breaker (DEVEX-FRICTION-FIX a): a sliding window over the same ledger. A gate event is a `gate_pass`
 * row (passing), a `gate_infra` row (failing) or a `gate_run` row with host-specific files (failing). A `gate_run`
 * without them is no event: the same remote run already wrote its `gate_pass` (or no verdict), so counting it again
 * would weigh merge-batch passes double. One merge gate runs in many parts and writes a `gate_run` row per part, all with
 * the gate's `at`: a host's failing parts of one gate are one event, never a streak.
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
  const remotes = nodes.filter(
    n => !n.local && !n.interactive && n.online !== false && n.state !== 'draining',
  )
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
  return dropUnhealthyNodes(nodes.filter(takesGates), opts)
}

const takesGates = (n: GateNodeLike) => n.gateDisabled !== true

type HealthFilterOpts = { env?: Env; say?: Say; now?: number }

/**
 * `eligible` without the circuit-breaker quarantined hosts (one POOL_HOST_QUARANTINED line each; never every live headless
 * remote). The filter of a static check (pre-enqueue check, worker gate), which a `gateDisabled` node may take while it
 * is healthy.
 */
export function dropUnhealthyNodes<N extends GateNodeLike>(
  eligible: readonly N[],
  { env = process.env, say = stderrSay, now = Date.now() }: HealthFilterOpts = {},
): N[] {
  const rows = readHealthRows(gateStateDir(env), say)
  const breaker = selectQuarantined(eligible, computeBreaker(rows, now))
  for (const q of breaker.quarantined) say(quarantineLine(q.node, q.health))
  if (breaker.failOpen) say(failOpenLine(breaker.failOpen.node, breaker.failOpen.health))
  return eligible.filter(n => !breaker.quarantined.some(q => q.node === n.name))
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

const USAGE = 'usage: node scripts/lib/gate-worker-health.mts --status [--json]\n'

/** One line per host with gate events in the window; `tripped_kept`: no live headless remote, or the last one standing. */
function statusText(breaker: readonly BreakerHealth[], quarantined: readonly string[]): string {
  if (!breaker.length) return `GATE_WORKER_HEALTH no gate events window_ms=${BREAKER_WINDOW_MS}\n`
  return breaker
    .map(b => {
      const state = !b.tripped
        ? 'healthy'
        : quarantined.includes(b.node)
          ? 'quarantined'
          : 'tripped_kept'
      return `GATE_WORKER_HEALTH ${breakerFields(b.node, b)} state=${state}\n`
    })
    .join('')
}

async function poolNodes(): Promise<GateNodeLike[]> {
  const { loadPoolConfig } = await import('./pool-registry.mts')
  return loadPoolConfig()
}

async function main(argv: readonly string[]): Promise<number> {
  const stateDir = gateStateDir(process.env)
  if (!argv.includes('--status')) {
    process.stderr.write(USAGE)
    return 2
  }
  const breaker = computeBreaker(readHealthRows(stateDir), Date.now())
  let nodes: GateNodeLike[]
  try {
    nodes = await poolNodes()
  } catch (err) {
    process.stderr.write(
      `gate-worker-health: pool config unreadable (${(err as Error).message}); ledger hosts only\n`,
    )
    nodes = breaker.filter(b => b.node !== 'local').map(b => ({ name: b.node }))
  }
  // As the merge-gate pick sees them; a `gateDisabled` node takes static checks only, so that pick decides for it.
  const forGates = selectQuarantined(nodes.filter(takesGates), breaker).quarantined
  const forChecks = selectQuarantined(nodes, breaker).quarantined.filter(q =>
    nodes.some(n => n.name === q.node && !takesGates(n)),
  )
  const quarantined = [...forGates, ...forChecks].map(q => q.health.node)
  process.stdout.write(
    argv.includes('--json')
      ? `${JSON.stringify({ breaker, quarantined })}\n`
      : statusText(breaker, quarantined),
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
