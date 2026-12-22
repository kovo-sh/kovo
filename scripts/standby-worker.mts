#!/usr/bin/env node
/**
 * standby-worker: drive the deallocated cloud VM behind a standby pool node (`standby{provider:'azure',
 * resourceGroup,vmName}` in compute-pool.json, scripts/lib/pool-registry.mts) together with its lifecycle `state`.
 *
 *   node scripts/standby-worker.mts --status     [--node <name>] [--dry-run]
 *   node scripts/standby-worker.mts --start      [--burst] [--node <name>] [--dry-run]
 *   node scripts/standby-worker.mts --burst      [--node <name>] [--dry-run]    (= --start --burst)
 *   node scripts/standby-worker.mts --deallocate [--node <name>] [--dry-run]
 *   node scripts/standby-worker.mts --reconcile  [--node <name>] [--dry-run] [--max-daily-burst-hours <h>]
 *
 * `--node` defaults to the registry's only standby node.
 *
 * Start policy (FLEET-BURST-DEFAULT: outage/manual --burst; `decideStart`): `--burst` starts the VM. Without it,
 * `--start` starts the VM ONLY on a LAN outage, meaning `onlineLanWorkers === 0`: no remote, non-ephemeral,
 * non-standby registry node answers the pool-scheduler probe. A one-shot `--start` never bursts on saturation:
 * saturation needs consecutive probes, which only `--reconcile` tracks.
 *
 * `--reconcile`: ONE tick of the auto-burst / idle-teardown loop (`decideReconcile`, a pure function of the
 * probed LAN shed, the standby's live leases, the clock and the persisted tick state in
 * `<state dir>/standby-reconcile.json`, written via tmp + rename). Run it from a systemd timer:
 *     kovo-standby-outage-watch.service:  Type=oneshot
 *                                          ExecStart=/usr/bin/env node %h/guardian/scripts/standby-worker.mts --reconcile
 *     kovo-standby-outage-watch.timer:    OnUnitActiveSec=60s
 *   - Burst UP: after SATURATED_PROBE_STREAK (2) consecutive saturated LAN probes (max LAN `effectiveFreeRatio` <
 *     15%, or the scheduler's default-kind pick waits `pool_saturated`) when `autoBurstOnSaturation` is true, or 2
 *     consecutive outage probes (no LAN worker answers; FLEET-BURST-DEFAULT, any setting). Either needs today's (UTC)
 *     standby runtime strictly below the daily burst budget (default 8h, `--max-daily-burst-hours`).
 *   - Teardown DOWN to $0/hr: budget spent -> `draining` at once; otherwise >= 35% headroom on >= 2 LAN workers and
 *     0 standby leases for >= 15m -> `draining` (a lease or a shed dip resets the idle timer). A `draining` standby
 *     is deallocated once the ledger shows 0 leases AND LEASE_FENCE_MS (60s) has passed since the drain began, so a
 *     placement that read `online` just before the flip has registered its lease. Ambiguous probes never burst.
 *   Every tick prints one JSON line with the action and its reason; holds and waits exit 0 (the timer re-runs).
 *
 * `--start`: `az vm start`, then state `online`.
 * `--deallocate`: state `draining` (pool-scheduler `selectNode` places nothing new there), then, once the lease ledger
 *   shows no live lease on the node, `az vm deallocate`, then state `terminated`. While leases are live it exits 3
 *   (wait; re-run to continue). A disabled lease ledger cannot attest the drain: infra fault, never a deallocation.
 * `--status`: the registry lifecycle plus the VM's `PowerState/*` (`az vm get-instance-view`).
 * `--dry-run`: report the plan (az argv, lifecycle transitions) with no az call and no registry write.
 *
 * Every az exit goes through scripts/lib/merge-infra-verdict.mts: only exit 0 is conclusive. A spawn failure,
 * signal or non-zero exit is an infra fault (exit 75, INFRA_FAULT_EXIT) and leaves the recorded state as it was.
 * Output: one JSON line on stdout. Exit: 0 done / refused / planned, 2 usage, 3 wait (draining), 75 infra fault.
 */
import { spawn } from 'node:child_process'
import { existsSync, readFileSync, renameSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { parseArgs } from 'node:util'
import { resolveFleetPaths } from './fleet-snapshot.mts'
import {
  INFRA_FAULT_EXIT,
  assertNever,
  childVerdict,
  closeExit,
  type ChildExit,
  type InfraFault,
  type InfraVerdict,
} from './lib/merge-infra-verdict.mts'
import { leasesDisabled, readLeaseSnapshot } from './lib/pool-leases.mjs'
import {
  PoolConfigError,
  loadPoolConfig,
  loadPoolOptions,
  nodeLifecycle,
  poolConfigPath,
  type NodeLifecycle,
  type PoolNodeConfig,
  type PoolOptions,
  type StandbySpec,
} from './lib/pool-registry.mts'
import { writeNodeLifecycle } from './lib/pool-registry-write.mts'

type ProbedNode = { readonly name: string; readonly online: boolean }
type ProbedPool = { readonly probedAt: number; readonly nodes: readonly ProbedNode[] }
const scheduler = (await import(new URL('./pool-scheduler.mjs', import.meta.url).href)) as {
  probeRemote(node: PoolNodeConfig): Promise<{ readonly online: boolean }>
  probePool(o: { nodes: readonly PoolNodeConfig[] }): Promise<ProbedPool>
  computeHeadroom(node: ProbedNode, inflight: unknown): { readonly effectiveFreeRatio: number }
  selectNode(
    state: ProbedPool,
    jobKind: string,
    inflight: unknown,
  ): { readonly action: string; readonly reason?: string }
  leaseInflight(leases: readonly unknown[], now: number): Record<string, unknown>
  readonly DEFAULT_JOB_KIND: string
  readonly USAGE_EXIT_CODE: number
  readonly WAIT_EXIT_CODE: number
}

export type StandbyCommand =
  | { readonly kind: 'status'; readonly node: string | null; readonly dryRun: boolean }
  | {
      readonly kind: 'start'
      readonly node: string | null
      readonly dryRun: boolean
      readonly burst: boolean
    }
  | { readonly kind: 'deallocate'; readonly node: string | null; readonly dryRun: boolean }
  | {
      readonly kind: 'reconcile'
      readonly node: string | null
      readonly dryRun: boolean
      readonly dailyBurstBudgetMs: number
    }

/** What asks for a start: an explicit `--burst`, or the automatic check over the probed LAN workers. */
export type StartRequest =
  | { readonly kind: 'burst' }
  | { readonly kind: 'auto'; readonly onlineLanWorkers: number; readonly options: PoolOptions }

export type StartDecision =
  | { readonly kind: 'start'; readonly trigger: 'burst' | 'outage' }
  | { readonly kind: 'refuse'; readonly reason: 'auto_burst_off' | 'saturation_needs_reconcile' }

/**
 * FLEET-BURST-DEFAULT: a one-shot start runs on `--burst` or a LAN outage only. With LAN workers online an opted-in
 * pool is refused too: a saturation burst needs consecutive saturated probes, tracked only by `--reconcile`.
 */
export function decideStart(req: StartRequest): StartDecision {
  switch (req.kind) {
    case 'burst':
      return { kind: 'start', trigger: 'burst' }
    case 'auto':
      if (req.onlineLanWorkers === 0) return { kind: 'start', trigger: 'outage' }
      return {
        kind: 'refuse',
        reason: req.options.autoBurstOnSaturation ? 'saturation_needs_reconcile' : 'auto_burst_off',
      }
    default:
      return assertNever(req)
  }
}

/** The shed's LAN workers: remote registry nodes that are neither ephemeral burst workers nor standby VMs. */
export function lanWorkers(nodes: readonly PoolNodeConfig[]): PoolNodeConfig[] {
  return nodes.filter(n => !n.local && n.ephemeral !== true && n.standby === undefined)
}

/** Reconcile thresholds (Fleet-Split auto-burst policy; see the header). */
export const SATURATED_HEADROOM_RATIO = 0.15
export const RECOVERED_HEADROOM_RATIO = 0.35
export const RECOVERED_LAN_QUORUM = 2
export const SATURATED_PROBE_STREAK = 2
export const IDLE_BEFORE_DEALLOCATE_MS = 15 * 60_000
export const LEASE_FENCE_MS = 60_000
export const DAILY_BURST_BUDGET_MS = 8 * 3_600_000
const DAY_MS = 86_400_000

/** One probed LAN worker: does it answer, and its scheduler `effectiveFreeRatio` (null when not computable). */
export type ShedNode = {
  readonly name: string
  readonly online: boolean
  readonly freeRatio: number | null
}
/** One LAN shed probe: per-node headroom plus whether the default-kind pick waits `pool_saturated`. */
export type ShedProbe = { readonly nodes: readonly ShedNode[]; readonly poolSaturated: boolean }

export type ShedReading =
  | { readonly kind: 'outage' }
  | {
      readonly kind: 'saturated'
      readonly maxFreeRatio: number | null
      readonly poolSaturated: boolean
    }
  | { readonly kind: 'recovered'; readonly recoveredNodes: number }
  | { readonly kind: 'steady'; readonly maxFreeRatio: number }
  | { readonly kind: 'ambiguous'; readonly detail: string }

/** Classify one probe. An online LAN worker without a computable headroom makes the probe ambiguous (fail closed). */
export function classifyShed(probe: ShedProbe): ShedReading {
  const online = probe.nodes.filter(n => n.online)
  if (online.length === 0) return { kind: 'outage' }
  const ratios = online.flatMap(n =>
    n.freeRatio !== null && Number.isFinite(n.freeRatio) ? [n.freeRatio] : [],
  )
  if (probe.poolSaturated)
    return {
      kind: 'saturated',
      maxFreeRatio: ratios.length ? Math.max(...ratios) : null,
      poolSaturated: true,
    }
  if (ratios.length !== online.length) {
    const blind = online.filter(n => n.freeRatio === null || !Number.isFinite(n.freeRatio))
    return { kind: 'ambiguous', detail: `no headroom for ${blind.map(n => n.name).join(', ')}` }
  }
  const maxFreeRatio = Math.max(...ratios)
  if (maxFreeRatio < SATURATED_HEADROOM_RATIO)
    return { kind: 'saturated', maxFreeRatio, poolSaturated: false }
  const recoveredNodes = ratios.filter(r => r >= RECOVERED_HEADROOM_RATIO).length
  if (recoveredNodes >= RECOVERED_LAN_QUORUM) return { kind: 'recovered', recoveredNodes }
  return { kind: 'steady', maxFreeRatio }
}

/** Persisted reconcile tick state of one standby node (`<state dir>/standby-reconcile.json`). */
export interface ReconcileState {
  readonly saturatedStreak: number
  /** First tick of the current recovered + zero-lease stretch (online standby), else null. */
  readonly idleSince: number | null
  /** When the reconcile loop saw the standby enter `draining` (the lease fence start), else null. */
  readonly drainingSince: number | null
  /** UTC day (`YYYY-MM-DD`) `runtimeMs` counts, and the standby runtime accrued on it. */
  readonly runtimeDay: string
  readonly runtimeMs: number
  readonly lastTickAt: number | null
  /** The standby was running (online / draining) after the last tick. */
  readonly running: boolean
}

const utcDay = (ms: number) => new Date(ms).toISOString().slice(0, 10)

export function freshReconcileState(now: number): ReconcileState {
  const day = utcDay(now)
  return {
    saturatedStreak: 0,
    idleSince: null,
    drainingSince: null,
    runtimeDay: day,
    runtimeMs: 0,
    lastTickAt: null,
    running: false,
  }
}

/** Today's (UTC) standby runtime at `now`: the prior total plus the span since the last tick while it ran. */
export function accrueRuntime(
  prev: ReconcileState,
  now: number,
): { readonly day: string; readonly usedMs: number } {
  const day = utcDay(now)
  let usedMs = prev.runtimeDay === day ? prev.runtimeMs : 0
  if (prev.running && prev.lastTickAt !== null && now > prev.lastTickAt)
    usedMs += now - Math.max(prev.lastTickAt, now - (now % DAY_MS))
  return { day, usedMs }
}

export type ReconcileHold =
  | 'shed_ok'
  | 'shed_ambiguous'
  | 'anti_flap'
  | 'auto_burst_off'
  | 'daily_budget_spent'
  | 'standby_busy'
  | 'idle_wait'
  | 'leases_live'
  | 'lease_fence'

export type ReconcileAction =
  | { readonly kind: 'start'; readonly trigger: 'saturation' | 'outage' }
  | { readonly kind: 'drain'; readonly why: 'daily_budget_spent' | 'shed_recovered_idle' }
  | { readonly kind: 'deallocate' }
  | { readonly kind: 'hold'; readonly reason: ReconcileHold }
  | { readonly kind: 'unattested'; readonly detail: string }

export interface ReconcileInput {
  readonly now: number
  readonly prev: ReconcileState
  readonly lifecycle: NodeLifecycle
  readonly reading: ShedReading
  /** Live leases on the standby; null when the lease ledger cannot attest them. */
  readonly liveLeases: number | null
  readonly autoBurstOnSaturation: boolean
  readonly dailyBurstBudgetMs: number
}

export type ReconcileDecision = {
  readonly action: ReconcileAction
  /** The state to persist when the action lands (`running`/`lastTickAt` already reflect it). */
  readonly next: ReconcileState
  readonly usedMs: number
}

/** One reconcile tick as a pure function of the probed world and the persisted tick state. */
export function decideReconcile(i: ReconcileInput): ReconcileDecision {
  const { day, usedMs } = accrueRuntime(i.prev, i.now)
  const spent = usedMs >= i.dailyBurstBudgetMs
  const base = { ...i.prev, runtimeDay: day, runtimeMs: usedMs, lastTickAt: i.now }
  const done = (action: ReconcileAction, o: Partial<ReconcileState>, running: boolean) => ({
    action,
    next: { ...base, ...o, running },
    usedMs,
  })
  const hold = (reason: ReconcileHold, o: Partial<ReconcileState>, running: boolean) =>
    done({ kind: 'hold', reason }, o, running)
  const leasesUnattested = (running: boolean) =>
    done(
      { kind: 'unattested', detail: 'lease ledger disabled or missing: standby leases unknown' },
      { idleSince: null },
      running,
    )
  switch (i.lifecycle) {
    case 'terminated':
    case 'preempted': {
      const down = { idleSince: null, drainingSince: null }
      if (i.reading.kind === 'ambiguous')
        return hold('shed_ambiguous', { ...down, saturatedStreak: 0 }, false)
      const pressed = i.reading.kind === 'saturated' || i.reading.kind === 'outage'
      const saturatedStreak = pressed ? i.prev.saturatedStreak + 1 : 0
      const keep = { ...down, saturatedStreak }
      if (!pressed) return hold('shed_ok', keep, false)
      if (saturatedStreak < SATURATED_PROBE_STREAK) return hold('anti_flap', keep, false)
      const trigger = i.reading.kind === 'outage' ? 'outage' : 'saturation'
      if (trigger === 'saturation' && !i.autoBurstOnSaturation)
        return hold('auto_burst_off', keep, false)
      if (spent) return hold('daily_budget_spent', keep, false)
      return done({ kind: 'start', trigger }, { ...down, saturatedStreak: 0 }, true)
    }
    case 'online': {
      const up = { saturatedStreak: 0, drainingSince: null }
      if (spent)
        return done(
          { kind: 'drain', why: 'daily_budget_spent' },
          { ...up, idleSince: null, drainingSince: i.now },
          true,
        )
      if (i.liveLeases === null) return leasesUnattested(true)
      if (i.liveLeases > 0) return hold('standby_busy', { ...up, idleSince: null }, true)
      if (i.reading.kind !== 'recovered') return hold('shed_ok', { ...up, idleSince: null }, true)
      const idleSince = i.prev.idleSince ?? i.now
      if (i.now - idleSince < IDLE_BEFORE_DEALLOCATE_MS)
        return hold('idle_wait', { ...up, idleSince }, true)
      return done(
        { kind: 'drain', why: 'shed_recovered_idle' },
        { ...up, idleSince: null, drainingSince: i.now },
        true,
      )
    }
    case 'draining': {
      const drainingSince = i.prev.drainingSince ?? i.now
      const keep = { saturatedStreak: 0, idleSince: null, drainingSince }
      if (i.liveLeases === null) return leasesUnattested(true)
      if (i.liveLeases > 0) return hold('leases_live', keep, true)
      if (i.now - drainingSince < LEASE_FENCE_MS) return hold('lease_fence', keep, true)
      return done({ kind: 'deallocate' }, { ...keep, drainingSince: null }, false)
    }
    default:
      return assertNever(i.lifecycle)
  }
}

export type AzOp = 'status' | 'start' | 'deallocate'

/** The `az` argv of one operation on the standby VM. */
export function azArgs(op: AzOp, vm: StandbySpec): string[] {
  const target = ['--resource-group', vm.resourceGroup, '--name', vm.vmName]
  switch (op) {
    case 'status':
      return [
        'vm',
        'get-instance-view',
        ...target,
        '--query',
        "instanceView.statuses[?starts_with(code, 'PowerState/')].code | [0]",
        '--output',
        'tsv',
      ]
    case 'start':
      return ['vm', 'start', ...target]
    case 'deallocate':
      return ['vm', 'deallocate', ...target]
    default:
      return assertNever(op)
  }
}

/** Azure VM power states (`PowerState/<state>` instance-view codes); anything else reads `unknown`. */
const POWER_STATES = [
  'running',
  'starting',
  'stopping',
  'stopped',
  'deallocating',
  'deallocated',
] as const
export type PowerState = (typeof POWER_STATES)[number] | 'unknown'

export function parsePowerState(stdout: string): PowerState {
  const code = stdout.trim()
  const state = code.startsWith('PowerState/') ? code.slice('PowerState/'.length) : ''
  return (POWER_STATES as readonly string[]).includes(state) ? (state as PowerState) : 'unknown'
}

/** One observed `az` run. */
export type AzRun = { readonly exit: ChildExit; readonly stdout: string; readonly stderr: string }
export type AzRunner = (args: readonly string[]) => Promise<AzRun>

/** The production runner: `az` from PATH, its exit observed through closeExit (never read as a verdict here). */
export const spawnAz: AzRunner = args =>
  new Promise(done => {
    let stdout = ''
    let stderr = ''
    const child = spawn('az', [...args], { stdio: ['ignore', 'pipe', 'pipe'] })
    child.stdout.on('data', chunk => (stdout += chunk))
    child.stderr.on('data', chunk => (stderr += chunk))
    child.on('error', err =>
      done({ exit: { kind: 'spawn_error', message: err.message }, stdout, stderr }),
    )
    child.on('close', (code, signal) => done({ exit: closeExit(code, signal, ''), stdout, stderr }))
  })

/** An az run -> verdict: only exit 0 is conclusive (its stdout); everything else names no outcome. */
export function azVerdict(op: AzOp, vm: StandbySpec, run: AzRun): InfraVerdict<string> {
  const err = run.stderr.trim()
  const label = `az ${op} ${vm.resourceGroup}/${vm.vmName}${err ? ` (${err})` : ''}`
  return childVerdict(run.exit, label, code => (code === 0 ? run.stdout : null))
}

export interface StandbyDeps {
  readonly nodes: readonly PoolNodeConfig[]
  readonly options: PoolOptions
  readonly az: AzRunner
  /** pool-scheduler probe of one node: does it answer? */
  readonly probeOnline: (node: PoolNodeConfig) => Promise<boolean>
  /** Live placement leases on `node`; null when the lease ledger is disabled or missing (no drain attestation). */
  readonly liveLeases: (node: string) => number | null
  readonly setLifecycle: (node: string, state: NodeLifecycle) => void
  /** One probe of the LAN shed workers (`--reconcile`). */
  readonly probeShed: (lan: readonly PoolNodeConfig[]) => Promise<ShedProbe>
  readonly now: () => number
  readonly loadReconcileState: (node: string) => ReconcileStateLoad
  readonly saveReconcileState: (node: string, state: ReconcileState) => void
}

/** A persisted reconcile state read: none yet, the state, or an unreadable file (fail closed, never reset). */
export type ReconcileStateLoad =
  | { readonly kind: 'ok'; readonly state: ReconcileState | null }
  | { readonly kind: 'corrupt'; readonly detail: string }

export type StandbyResult =
  | { readonly kind: 'usage'; readonly detail: string }
  | {
      readonly kind: 'planned'
      readonly node: string
      readonly op: AzOp
      readonly az: readonly string[]
      readonly transitions: readonly NodeLifecycle[]
      readonly decision: StartDecision | null
    }
  | {
      readonly kind: 'refused'
      readonly node: string
      readonly decision: StartDecision
      readonly onlineLanWorkers: number
    }
  | {
      readonly kind: 'status'
      readonly node: string
      readonly state: NodeLifecycle
      readonly power: PowerState
    }
  | {
      readonly kind: 'started'
      readonly node: string
      readonly trigger: 'burst' | 'outage'
      readonly state: 'online'
    }
  | { readonly kind: 'deallocated'; readonly node: string; readonly state: 'terminated' }
  | {
      readonly kind: 'reconciled'
      readonly node: string
      /** The standby's lifecycle after this tick. */
      readonly lifecycle: NodeLifecycle
      readonly shed: ShedReading
      readonly action: ReconcileAction
      readonly saturatedStreak: number
      readonly liveLeases: number | null
      readonly budget: { readonly usedMs: number; readonly budgetMs: number }
      readonly dryRun: boolean
    }
  | {
      readonly kind: 'wait'
      readonly node: string
      readonly state: 'draining'
      readonly liveLeases: number
    }
  | {
      readonly kind: 'fault'
      readonly node: string
      readonly fault: InfraFault
      readonly detail: string
    }

type Target =
  | { readonly kind: 'node'; readonly node: PoolNodeConfig; readonly vm: StandbySpec }
  | { readonly kind: 'usage'; readonly detail: string }

/** `--node <name>` (must be a standby node), else the registry's only standby node. */
function resolveTarget(nodes: readonly PoolNodeConfig[], name: string | null): Target {
  const standby = nodes.filter(n => n.standby !== undefined)
  const node =
    name === null
      ? standby.length === 1
        ? standby[0]
        : undefined
      : standby.find(n => n.name === name)
  if (node?.standby) return { kind: 'node', node, vm: node.standby }
  const known = standby.map(n => n.name).join(', ') || 'none'
  const detail =
    name === null
      ? `--node is required unless the registry has exactly one standby node (standby nodes: ${known})`
      : `"${name}" is not a standby node of the registry (standby nodes: ${known})`
  return { kind: 'usage', detail }
}

const fault = (node: string, verdict: { readonly fault: InfraFault; readonly detail: string }) =>
  ({ kind: 'fault', node, fault: verdict.fault, detail: verdict.detail }) as const

async function start(
  cmd: Extract<StandbyCommand, { kind: 'start' }>,
  node: PoolNodeConfig,
  vm: StandbySpec,
  deps: StandbyDeps,
): Promise<StandbyResult> {
  let onlineLanWorkers = 0
  let request: StartRequest = { kind: 'burst' }
  if (!cmd.burst) {
    const answers = await Promise.all(lanWorkers(deps.nodes).map(deps.probeOnline))
    onlineLanWorkers = answers.filter(Boolean).length
    request = { kind: 'auto', onlineLanWorkers, options: deps.options }
  }
  const decision = decideStart(request)
  if (decision.kind === 'refuse')
    return { kind: 'refused', node: node.name, decision, onlineLanWorkers }
  if (cmd.dryRun) {
    const az = azArgs('start', vm)
    return { kind: 'planned', node: node.name, op: 'start', az, transitions: ['online'], decision }
  }
  const verdict = azVerdict('start', vm, await deps.az(azArgs('start', vm)))
  if (verdict.kind === 'inconclusive') return fault(node.name, verdict)
  deps.setLifecycle(node.name, 'online')
  return { kind: 'started', node: node.name, trigger: decision.trigger, state: 'online' }
}

async function deallocate(
  cmd: Extract<StandbyCommand, { kind: 'deallocate' }>,
  node: PoolNodeConfig,
  vm: StandbySpec,
  deps: StandbyDeps,
): Promise<StandbyResult> {
  const drainFirst = nodeLifecycle(node) === 'online'
  if (cmd.dryRun) {
    const transitions: NodeLifecycle[] = drainFirst ? ['draining', 'terminated'] : ['terminated']
    const az = azArgs('deallocate', vm)
    return { kind: 'planned', node: node.name, op: 'deallocate', az, transitions, decision: null }
  }
  if (drainFirst) deps.setLifecycle(node.name, 'draining')
  const live = deps.liveLeases(node.name)
  if (live === null) {
    const detail = `lease ledger disabled or missing: cannot attest that ${node.name} drained; not deallocating`
    return fault(node.name, { fault: 'setup', detail })
  }
  if (live > 0) return { kind: 'wait', node: node.name, state: 'draining', liveLeases: live }
  const verdict = azVerdict('deallocate', vm, await deps.az(azArgs('deallocate', vm)))
  if (verdict.kind === 'inconclusive') return fault(node.name, verdict)
  deps.setLifecycle(node.name, 'terminated')
  return { kind: 'deallocated', node: node.name, state: 'terminated' }
}

async function reconcile(
  cmd: Extract<StandbyCommand, { kind: 'reconcile' }>,
  node: PoolNodeConfig,
  vm: StandbySpec,
  deps: StandbyDeps,
): Promise<StandbyResult> {
  const loaded = deps.loadReconcileState(node.name)
  if (loaded.kind === 'corrupt') return fault(node.name, { fault: 'setup', detail: loaded.detail })
  const now = deps.now()
  const lifecycle = nodeLifecycle(node)
  const reading = classifyShed(await deps.probeShed(lanWorkers(deps.nodes)))
  const liveLeases = deps.liveLeases(node.name)
  const d = decideReconcile({
    now,
    prev: loaded.state ?? freshReconcileState(now),
    lifecycle,
    reading,
    liveLeases,
    autoBurstOnSaturation: deps.options.autoBurstOnSaturation,
    dailyBurstBudgetMs: cmd.dailyBurstBudgetMs,
  })
  const report = (after: NodeLifecycle): StandbyResult => ({
    kind: 'reconciled',
    node: node.name,
    lifecycle: after,
    shed: reading,
    action: d.action,
    saturatedStreak: d.next.saturatedStreak,
    liveLeases,
    budget: { usedMs: d.usedMs, budgetMs: cmd.dailyBurstBudgetMs },
    dryRun: cmd.dryRun,
  })
  if (cmd.dryRun) return report(lifecycle)
  let after: NodeLifecycle = lifecycle
  switch (d.action.kind) {
    case 'start':
    case 'deallocate': {
      // A failed az call persists nothing: the next tick re-derives the same action from the prior state.
      const op = d.action.kind
      const verdict = azVerdict(op, vm, await deps.az(azArgs(op, vm)))
      if (verdict.kind === 'inconclusive') return fault(node.name, verdict)
      after = op === 'start' ? 'online' : 'terminated'
      deps.setLifecycle(node.name, after)
      break
    }
    case 'drain':
      after = 'draining'
      deps.setLifecycle(node.name, after)
      break
    case 'hold':
      break
    case 'unattested':
      deps.saveReconcileState(node.name, d.next)
      return fault(node.name, { fault: 'setup', detail: d.action.detail })
    default:
      return assertNever(d.action)
  }
  deps.saveReconcileState(node.name, d.next)
  return report(after)
}

async function status(
  cmd: Extract<StandbyCommand, { kind: 'status' }>,
  node: PoolNodeConfig,
  vm: StandbySpec,
  deps: StandbyDeps,
): Promise<StandbyResult> {
  const az = azArgs('status', vm)
  if (cmd.dryRun)
    return { kind: 'planned', node: node.name, op: 'status', az, transitions: [], decision: null }
  const verdict = azVerdict('status', vm, await deps.az(az))
  if (verdict.kind === 'inconclusive') return fault(node.name, verdict)
  return {
    kind: 'status',
    node: node.name,
    state: nodeLifecycle(node),
    power: parsePowerState(verdict.value),
  }
}

/** One standby command over injected deps (registry, az runner, probe, lease ledger): the whole CLI minus I/O. */
export async function runStandby(cmd: StandbyCommand, deps: StandbyDeps): Promise<StandbyResult> {
  const target = resolveTarget(deps.nodes, cmd.node)
  if (target.kind === 'usage') return target
  switch (cmd.kind) {
    case 'status':
      return status(cmd, target.node, target.vm, deps)
    case 'start':
      return start(cmd, target.node, target.vm, deps)
    case 'deallocate':
      return deallocate(cmd, target.node, target.vm, deps)
    case 'reconcile':
      return reconcile(cmd, target.node, target.vm, deps)
    default:
      return assertNever(cmd)
  }
}

export function exitCodeOf(result: StandbyResult): number {
  switch (result.kind) {
    case 'usage':
      return scheduler.USAGE_EXIT_CODE
    case 'wait':
      return scheduler.WAIT_EXIT_CODE
    case 'fault':
      return INFRA_FAULT_EXIT
    case 'planned':
    case 'refused':
    case 'status':
    case 'started':
    case 'deallocated':
    case 'reconciled':
      return 0
    default:
      return assertNever(result)
  }
}

export function parseStandbyArgs(
  argv: readonly string[],
): StandbyCommand | { readonly kind: 'usage'; readonly detail: string } {
  let values
  try {
    ;({ values } = parseArgs({
      args: [...argv],
      strict: true,
      options: {
        start: { type: 'boolean' },
        deallocate: { type: 'boolean' },
        status: { type: 'boolean' },
        burst: { type: 'boolean' },
        reconcile: { type: 'boolean' },
        'max-daily-burst-hours': { type: 'string' },
        'dry-run': { type: 'boolean' },
        node: { type: 'string' },
      },
    }))
  } catch (err) {
    return { kind: 'usage', detail: (err as Error).message }
  }
  const node = values.node ?? null
  const dryRun = values['dry-run'] === true
  const burst = values.burst === true
  const ops = (['start', 'deallocate', 'status', 'reconcile'] as const).filter(
    op => values[op] === true,
  )
  const op = ops.length === 0 && burst ? 'start' : ops.length === 1 ? ops[0] : undefined
  if (op === undefined)
    return {
      kind: 'usage',
      detail:
        'exactly one of --start, --deallocate, --status, --reconcile (or --burst) is required',
    }
  const hours = values['max-daily-burst-hours']
  if (hours !== undefined && op !== 'reconcile')
    return { kind: 'usage', detail: '--max-daily-burst-hours only applies to --reconcile' }
  if (op === 'reconcile') {
    if (burst) return { kind: 'usage', detail: '--burst only applies to --start' }
    const h = hours === undefined ? null : Number(hours)
    if (h !== null && !(Number.isFinite(h) && h > 0 && h <= 24))
      return { kind: 'usage', detail: `--max-daily-burst-hours must be in (0, 24], got "${hours}"` }
    const dailyBurstBudgetMs = h === null ? DAILY_BURST_BUDGET_MS : Math.round(h * 3_600_000)
    return { kind: 'reconcile', node, dryRun, dailyBurstBudgetMs }
  }
  if (op === 'start') return { kind: 'start', node, dryRun, burst }
  if (burst) return { kind: 'usage', detail: '--burst only applies to --start' }
  return { kind: op, node, dryRun }
}

/**
 * The pool lease ledger file (fleet-snapshot path resolution, as the backlog drainer reads it). `readLeaseSnapshot`
 * reads a missing ledger as zero leases, which can never attest a drain: liveLeases fails closed on it.
 */
function leaseLedgerPath(): string {
  const paths = resolveFleetPaths()
  return paths.leases ?? join(paths.stateDir, 'pool-leases.json')
}

/** The reconcile tick state file: one `{ [node]: ReconcileState }` object beside compute-pool.json. */
function reconcileStatePath(): string {
  return join(dirname(poolConfigPath()), 'standby-reconcile.json')
}

const isNum = (v: unknown): v is number => typeof v === 'number' && Number.isFinite(v)
const isNumOrNull = (v: unknown) => v === null || isNum(v)

function isReconcileState(v: unknown): v is ReconcileState {
  if (typeof v !== 'object' || v === null) return false
  const r = v as Record<string, unknown>
  return (
    Number.isInteger(r.saturatedStreak) &&
    isNumOrNull(r.idleSince) &&
    isNumOrNull(r.drainingSince) &&
    typeof r.runtimeDay === 'string' &&
    isNum(r.runtimeMs) &&
    isNumOrNull(r.lastTickAt) &&
    typeof r.running === 'boolean'
  )
}

type StateFileRead =
  | { readonly kind: 'ok'; readonly all: Record<string, unknown> }
  | { readonly kind: 'corrupt'; readonly detail: string }

function readStateFile(path: string): StateFileRead {
  if (!existsSync(path)) return { kind: 'ok', all: {} }
  try {
    const all: unknown = JSON.parse(readFileSync(path, 'utf8'))
    if (typeof all === 'object' && all !== null && !Array.isArray(all))
      return { kind: 'ok', all: all as Record<string, unknown> }
    return { kind: 'corrupt', detail: `${path}: not a JSON object` }
  } catch (err) {
    return { kind: 'corrupt', detail: `${path}: ${(err as Error).message}` }
  }
}

function loadReconcileStateFile(node: string): ReconcileStateLoad {
  const path = reconcileStatePath()
  const file = readStateFile(path)
  if (file.kind === 'corrupt') return file
  const entry = file.all[node]
  if (entry === undefined) return { kind: 'ok', state: null }
  if (isReconcileState(entry)) return { kind: 'ok', state: entry }
  return { kind: 'corrupt', detail: `${path}: malformed state for ${node}` }
}

/** Atomic write (tmp + rename) of one node's tick state; an unreadable file was already refused by the load. */
function saveReconcileStateFile(node: string, state: ReconcileState): void {
  const path = reconcileStatePath()
  const file = readStateFile(path)
  if (file.kind === 'corrupt') throw new PoolConfigError(file.detail)
  const tmp = `${path}.${process.pid}.tmp`
  writeFileSync(tmp, `${JSON.stringify({ ...file.all, [node]: state }, null, 2)}\n`)
  renameSync(tmp, path)
}

/** One LAN shed probe: pool-scheduler's probe + headroom (live lease in-flight load) + default-kind pick. */
async function probeShedLive(lan: readonly PoolNodeConfig[]): Promise<ShedProbe> {
  const state = await scheduler.probePool({ nodes: lan })
  const inflight: Record<string, unknown> = leasesDisabled()
    ? {}
    : scheduler.leaseInflight(readLeaseSnapshot().leases, Date.now())
  const nodes = state.nodes.map(n => ({
    name: n.name,
    online: n.online,
    freeRatio: n.online ? scheduler.computeHeadroom(n, inflight[n.name]).effectiveFreeRatio : null,
  }))
  const pick = scheduler.selectNode(state, scheduler.DEFAULT_JOB_KIND, inflight)
  return { nodes, poolSaturated: pick.action === 'wait' && pick.reason === 'pool_saturated' }
}

function defaultDeps(cmd: StandbyCommand): StandbyDeps {
  const mutates = cmd.kind !== 'status' && !cmd.dryRun
  if (mutates && process.env.KOVO_COMPUTE_POOL?.trim())
    throw new PoolConfigError(
      'KOVO_COMPUTE_POOL is set: lifecycle transitions need compute-pool.json',
    )
  return {
    nodes: loadPoolConfig(),
    options: loadPoolOptions(),
    az: spawnAz,
    probeOnline: async node => (await scheduler.probeRemote(node)).online,
    liveLeases: node =>
      leasesDisabled() || !existsSync(leaseLedgerPath())
        ? null
        : readLeaseSnapshot().leases.filter(l => l.node === node).length,
    setLifecycle: (node, state) => void writeNodeLifecycle(node, state),
    probeShed: probeShedLive,
    now: () => Date.now(),
    loadReconcileState: loadReconcileStateFile,
    saveReconcileState: saveReconcileStateFile,
  }
}

async function main(argv: readonly string[]): Promise<number> {
  const cmd = parseStandbyArgs(argv)
  try {
    const result = cmd.kind === 'usage' ? cmd : await runStandby(cmd, defaultDeps(cmd))
    process.stdout.write(`${JSON.stringify(result)}\n`)
    if (result.kind === 'usage') process.stderr.write(`standby-worker: ${result.detail}\n`)
    return exitCodeOf(result)
  } catch (err) {
    if (!(err instanceof PoolConfigError)) throw err
    process.stderr.write(`standby-worker: ${err.message}\n`)
    return scheduler.USAGE_EXIT_CODE
  }
}

if (import.meta.main) process.exitCode = await main(process.argv.slice(2))
