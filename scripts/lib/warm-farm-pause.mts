/**
 * warm-farm-pause: safe idle reclamation (`docker stop` by default) / fast parallel wake (`docker start` +
 * `docker unpause`) of a node's resting `warm-*` warm-farm containers (FLEET-CPU-OPTIMIZE option f + CPU-EFFICIENCY-LAYER3 d).
 *
 *  - `pauseIdleWarmFarm(node)`: enabled by default (`KOVO_WARM_FARM_AUTO_PAUSE=0` opts out). Reclaims ONLY `warm-*`
 *    containers with `docker stop` (running AND legacy-paused ones; a paused one is unpaused first so stop can
 *    signal it): a stopped container frees its RAM/swap and costs `dockerd`/`containerd` nothing, where a frozen
 *    (`docker pause`) one kept both. `KOVO_WARM_FARM_IDLE_MODE=pause` restores the old freeze of running
 *    containers; any other value throws. Reclaims only when the node holds ZERO live benchmark leases
 *    (`BENCH_LEASE_KINDS`, pool-leases ledger) AND has been idle from them for `>= idleMs` (default 15m). Idle is
 *    measured from the node's last busy instant: the newer of the idle ledger (`warm-farm-idle.json`, stamped on
 *    every lease release and every observed live lease) and the ledger's `lastPlacedAt`. A node with no busy
 *    record is stamped now and refused (`idle_unobserved`): never reclaim on an unknown history.
 *    Afterwards it re-reads the ledger: a bench lease placed meanwhile gets its containers woken again
 *    (`bench_lease_raced`), so a concurrent acquire never runs against a stopped farm.
 *    Callers: warm-farm-placement's slot release (`idleMs: 0` once the node's last bench lease drops) and its
 *    standing `createWarmFarmIdleSweep` (coord-backlog-drainer `--daemon`, every 15m, default idle window).
 *  - `unpauseWarmFarm(node, scope)`: one listing + ONE parallel round trip over the scope's resting `warm-*`
 *    containers (`docker start` the exited ones, `docker unpause` the paused ones), logging
 *    `WARM_FARM_WOKEN node=<node> scope=<app|node> count=<n> started=<s> unpaused=<u> elapsed_ms=<ms>`.
 *    warm-farm-placement runs it before a lease acquire returns with the lease's app scope (`warmScopeOf`): one
 *    app's lease wakes only that app's containers, never the whole farm. Never env-gated.
 *  - `reclaimAppWarmFarm(node, app)`: release-time per-app reclaim while OTHER bench leases stay live on the node.
 *    Stops `app`'s resting containers only when every live bench lease on the node is attributable to an app
 *    (warm-farm-placement `warmLeaseCaller` tag) and none of them holds `app`; a container that also matches a
 *    live app's name scope is spared. An unattributed live lease refuses (`bench_lease_unattributed`).
 *  - Container names are re-checked against `WARM_CONTAINER_RE` before any command: a non-`warm-*` (or
 *    shell-unsafe) name is never stopped, paused, started or unpaused, whatever docker returned.
 *  - Remote nodes run through pool-scheduler `sshExec`; THIS machine's node (`local: true`) runs `/bin/sh -c`.
 *
 * CLI: `node scripts/lib/warm-farm-pause.mts pause-idle|unpause --node <name> [--local] [--idle-minutes <m>]
 *      [--app <app>]` (`--app` scopes `unpause` to one app; without it the whole node farm wakes)
 *      (exit 0 done / refused-with-reason, 1 docker or ledger failure, 2 usage).
 */
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { atomicWriteJsonSync } from './atomic-json.mts'
import { withFileLockSync } from './file-lock.mts'
import { resolveLocalPath } from './kovo-paths.mts'
import { readLeaseSnapshot } from './pool-leases.mjs'
import { execFilePromise } from './pool-remote-run.mts'

/** Lease kinds that keep a node's warm farm hot (a live one refuses every pause on that node). */
export const BENCH_LEASE_KINDS: readonly string[] = Object.freeze([
  'warm-farm',
  'bench-scan',
  'flash-scan',
  'lab-witness',
])
/** Live benchmark leases on `node` (any of them keeps its warm farm hot). */
export function liveBenchLeases<L extends { node: string; jobKind: string }>(
  leases: readonly L[],
  node: string,
): L[] {
  return leases.filter(l => l.node === node && BENCH_LEASE_KINDS.includes(l.jobKind))
}

/** Which resting `warm-*` containers a wake touches: one app's (`warm-<app>`, `warm-<app>[-_]*`) or the whole farm. */
/** Warm-farm app name grammar (warm-farm-topology `APP_NAME_RE`; that .mjs ships no type declarations). */
const APP_NAME_RE = /^[a-z0-9][a-z0-9-]{0,62}$/
export type WarmScope = { readonly kind: 'app'; readonly app: string } | { readonly kind: 'node' }
/** Scope of a lease's wake: its app's containers, or the whole node farm for an app-less lease. */
export function warmScopeOf(app: string | null): WarmScope {
  if (app === null) return { kind: 'node' }
  if (!APP_NAME_RE.test(app))
    throw new Error(`warm-farm scope: invalid app name ${JSON.stringify(app)}`)
  return { kind: 'app', app }
}
const scopeLabel = (s: WarmScope) => (s.kind === 'app' ? s.app : 'node')
/** True when container `name` belongs to `app`'s name scope (`warm-<app>` or `warm-<app>-*` / `warm-<app>_*`). */
function inAppScope(name: string, app: string): boolean {
  const base = `warm-${app}`
  return name === base || name.startsWith(`${base}-`) || name.startsWith(`${base}_`)
}
function inScope(name: string, scope: WarmScope): boolean {
  switch (scope.kind) {
    case 'node':
      return true
    case 'app':
      return inAppScope(name, scope.app)
    default:
      return assertNever(scope)
  }
}
function assertNever(x: never): never {
  throw new Error(`unreachable warm-farm scope: ${JSON.stringify(x)}`)
}

const LEASE_CALLER_PREFIX = 'warm-farm-placement:'
/** pool-leases `caller` tag warm-farm-placement records: `warm-farm-placement:<jobKind>[:<app>]`. */
export function warmLeaseCaller(jobKind: string, app: string | null): string {
  const scope = warmScopeOf(app)
  return `${LEASE_CALLER_PREFIX}${jobKind}${scope.kind === 'app' ? `:${scope.app}` : ''}`
}
/** The app a live lease holds (read back from its `warmLeaseCaller` tag), or null when unattributable. */
function leaseApp(caller: string | null | undefined): string | null {
  if (typeof caller !== 'string' || !caller.startsWith(LEASE_CALLER_PREFIX)) return null
  const parts = caller.slice(LEASE_CALLER_PREFIX.length).split(':')
  return parts.length === 2 && APP_NAME_RE.test(parts[1]!) ? parts[1]! : null
}
const DEFAULT_IDLE_MS = 15 * 60_000
/** Wall-clock bound of one docker round trip (ssh connect + docker CLI); a hung daemon fails closed. */
const DOCKER_ROUND_TRIP_TIMEOUT_MS = 20_000
const WARM_CONTAINER_RE = /^warm-[A-Za-z0-9][A-Za-z0-9_.-]*$/
const IDLE_LOCK = Object.freeze({
  staleMs: 10_000,
  timeoutMs: 5_000,
  retryMs: 5,
  label: 'warm-farm-idle',
  busyCode: 'EWARMIDLELOCKBUSY',
})

export interface ExecResult {
  readonly code: number | null
  readonly stdout: string
  readonly error?: string
}
/** Runs a POSIX shell script on the target node (ssh for remote, `/bin/sh -c` for local). */
export type NodeExec = (script: string) => Promise<ExecResult>

/** One live lease as the pool-leases snapshot reports it (`caller` absent / null = unattributable to an app). */
export interface SnapshotLease {
  readonly node: string
  readonly jobKind: string
  readonly caller?: string | null
}

export interface WarmFarmPowerOpts {
  readonly env?: NodeJS.ProcessEnv
  /** True when `node` is THIS machine (no ssh hop). */
  readonly local?: boolean
  readonly exec?: NodeExec
  readonly now?: number
  readonly idleMs?: number
  /** Idle ledger file (default `<state>/warm-farm-idle.json`). */
  readonly idlePath?: string
  /** Lease snapshot source (default pool-leases `readLeaseSnapshot`). */
  readonly snapshot?: () => {
    leases: readonly SnapshotLease[]
    lastPlacedAt: Readonly<Record<string, number>>
  }
  readonly log?: (line: string) => void
}

export type PauseResult =
  | { readonly mode: IdleMode; readonly reclaimed: number; readonly containers: readonly string[] }
  | { readonly refused: string; readonly detail?: string }

export type UnpauseResult =
  | { readonly ok: true; readonly count: number; readonly elapsedMs: number }
  | {
      readonly ok: false
      readonly count: number
      readonly error: string
      readonly failed: readonly string[]
    }

/** pool-leases snapshot narrowed to the fields warm-farm power reads (`caller` is normalized to string | null). */
function ledgerSnapshot(env: NodeJS.ProcessEnv, now?: number) {
  const snap = readLeaseSnapshot({ env, now })
  const leases: SnapshotLease[] = snap.leases.map(l => ({
    node: l.node,
    jobKind: l.jobKind,
    caller: typeof l.caller === 'string' ? l.caller : null,
  }))
  return { leases, lastPlacedAt: snap.lastPlacedAt }
}

const defaultLog = (line: string) => process.stderr.write(`${line}\n`)

function idlePathOf(o: WarmFarmPowerOpts): string {
  return (
    o.idlePath ??
    join(
      resolveLocalPath('state', { node: null, env: o.env ?? process.env }),
      'warm-farm-idle.json',
    )
  )
}

function readIdle(path: string): Record<string, number> {
  let text: string
  try {
    text = readFileSync(path, 'utf8')
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return {}
    throw err
  }
  const doc = JSON.parse(text) as { lastBusyAt?: Record<string, unknown> }
  const out: Record<string, number> = {}
  for (const [k, v] of Object.entries(doc?.lastBusyAt ?? {}))
    if (Number.isFinite(v)) out[k] = Number(v)
  return out
}

/** Stamp `node` busy at `now` (monotonic max) and return the stored busy instant. */
function stampBusy(path: string, node: string, now: number): number {
  return withFileLockSync(
    path,
    () => {
      const cur = readIdle(path)
      cur[node] = Math.max(cur[node] ?? 0, now)
      atomicWriteJsonSync(path, { lastBusyAt: cur })
      return cur[node]
    },
    IDLE_LOCK,
  )
}

/** Release hook: the node's benchmark lease just ended, so its idle clock restarts now. */
export function markWarmFarmBusy(node: string, opts: WarmFarmPowerOpts = {}): number {
  return stampBusy(idlePathOf(opts), node, opts.now ?? Date.now())
}

function nodeExec(node: string, o: WarmFarmPowerOpts): NodeExec {
  if (o.exec) return o.exec
  if (o.local)
    return script =>
      execFilePromise('/bin/sh', ['-c', script], { timeoutMs: DOCKER_ROUND_TRIP_TIMEOUT_MS })
  return async script => {
    const sched = (await import(new URL('../pool-scheduler.mjs', import.meta.url).href)) as {
      sshExec(host: string, script: string, o: { sshTimeoutMs: number }): Promise<ExecResult>
    }
    return sched.sshExec(node, script, { sshTimeoutMs: DOCKER_ROUND_TRIP_TIMEOUT_MS })
  }
}

/** Idle reclamation verb: `stop` (default; frees RAM/swap and idle daemon CPU) or the legacy `pause`. */
export type IdleMode = 'stop' | 'pause'
type WarmState = 'running' | 'paused' | 'exited'
interface WarmContainer {
  readonly name: string
  readonly state: WarmState
}

/** `KOVO_WARM_FARM_IDLE_MODE` (unset -> `stop`); an unknown value throws (callers fail closed). */
function idleModeOf(env: NodeJS.ProcessEnv): IdleMode {
  const raw = env.KOVO_WARM_FARM_IDLE_MODE
  if (raw === undefined || raw === '' || raw === 'stop') return 'stop'
  if (raw === 'pause') return 'pause'
  throw new Error(`KOVO_WARM_FARM_IDLE_MODE must be stop|pause, got ${JSON.stringify(raw)}`)
}

/** `warm-*` containers in any of `states` on the node; throws on a failed listing (callers fail closed). */
async function listWarm(exec: NodeExec, states: readonly WarmState[]): Promise<WarmContainer[]> {
  const filters = states.map(s => `--filter status=${s}`).join(' ')
  const res = await exec(
    `docker ps -a ${filters} --filter name=warm- --format '{{.Names}} {{.State}}'`,
  )
  if (res.code !== 0) throw new Error(`docker ps failed: ${res.error ?? `exit_${res.code}`}`)
  const out: WarmContainer[] = []
  for (const line of res.stdout.split('\n')) {
    const [name = '', state = ''] = line.trim().split(/\s+/)
    if (!WARM_CONTAINER_RE.test(name)) continue
    if (!(states as readonly string[]).includes(state)) continue
    out.push({ name, state: state as WarmState })
  }
  return out
}

/** Shell command waking one container: `docker start` a stopped one, `docker unpause` a paused one. */
const wakeCmd = (c: WarmContainer) =>
  c.state === 'paused' ? `docker unpause ${c.name}` : `docker start ${c.name}`
/** Shell command reclaiming one resting container (a paused one is unpaused first so `stop` can signal it). */
function reclaimCmd(mode: IdleMode, c: WarmContainer): string {
  if (mode === 'pause') return `docker pause ${c.name}`
  return c.state === 'paused'
    ? `{ docker unpause ${c.name} >/dev/null 2>&1; docker stop ${c.name}; }`
    : `docker stop ${c.name}`
}

/** ONE round trip running `cmdOf(c)` for every container concurrently; resolves the names that failed. */
async function dockerParallel(
  exec: NodeExec,
  containers: readonly WarmContainer[],
  cmdOf: (c: WarmContainer) => string,
) {
  const jobs = containers.map(
    c => `( ${cmdOf(c)} >/dev/null 2>&1 && echo "ok ${c.name}" || echo "fail ${c.name}" ) &`,
  )
  const res = await exec(`${jobs.join('\n')}\nwait\n`)
  const ok = new Set(
    res.stdout
      .split('\n')
      .filter(l => l.startsWith('ok '))
      .map(l => l.slice(3).trim()),
  )
  const failed = containers.map(c => c.name).filter(n => !ok.has(n))
  return { failed, error: res.code === 0 ? null : (res.error ?? `exit_${res.code}`) }
}

/**
 * Wake `scope`'s resting `warm-*` containers on `node` in ONE parallel round trip: `docker start` the stopped
 * (`exited`) ones, `docker unpause` the (legacy) paused ones. Never env-gated, never touches other containers.
 */
export async function unpauseWarmFarm(
  node: string,
  scope: WarmScope,
  opts: WarmFarmPowerOpts = {},
): Promise<UnpauseResult> {
  const log = opts.log ?? defaultLog
  const exec = nodeExec(node, opts)
  const started = Date.now()
  const tag = `node=${node} scope=${scopeLabel(scope)}`
  let resting: WarmContainer[]
  try {
    resting = (await listWarm(exec, ['paused', 'exited'])).filter(c => inScope(c.name, scope))
  } catch (err) {
    log(`WARM_FARM_UNPAUSE_FAILED ${tag} error=${(err as Error).message}`)
    return { ok: false, count: 0, error: (err as Error).message, failed: [] }
  }
  if (resting.length === 0) return { ok: true, count: 0, elapsedMs: Date.now() - started }
  const { failed, error } = await dockerParallel(exec, resting, wakeCmd)
  const elapsedMs = Date.now() - started
  const count = resting.length - failed.length
  if (failed.length > 0) {
    const why = error ?? 'docker_wake_failed'
    log(`WARM_FARM_UNPAUSE_FAILED ${tag} count=${count} failed=${failed.join(',')} error=${why}`)
    return { ok: false, count, error: why, failed }
  }
  const startedCount = resting.filter(c => c.state === 'exited').length
  log(
    `WARM_FARM_WOKEN ${tag} count=${count} started=${startedCount} unpaused=${count - startedCount} elapsed_ms=${elapsedMs}`,
  )
  return { ok: true, count, elapsedMs }
}

type RaceCheck = () => readonly { readonly jobKind: string }[]
type ReclaimOutcome =
  | {
      readonly kind: 'done'
      readonly done: readonly WarmContainer[]
      readonly failed: readonly string[]
      readonly error: string | null
    }
  | { readonly kind: 'raced'; readonly result: PauseResult }

/**
 * Reclaim `resting` in ONE parallel round trip, then re-check `raced()`: a lease placed between the snapshot and
 * the reclaim may have woken already, so every reclaimed container is woken back up (`bench_lease_raced`).
 */
async function reclaimRaceChecked(
  exec: NodeExec,
  mode: IdleMode,
  resting: readonly WarmContainer[],
  raced: RaceCheck,
  tag: string,
  log: (line: string) => void,
): Promise<ReclaimOutcome> {
  const { failed, error } = await dockerParallel(exec, resting, c => reclaimCmd(mode, c))
  const done = resting.filter(c => !failed.includes(c.name))
  const racing = raced()
  if (racing.length === 0 || done.length === 0) return { kind: 'done', done, failed, error }
  const asResting = done.map(c => ({
    name: c.name,
    state: mode === 'stop' ? ('exited' as const) : ('paused' as const),
  }))
  const rewake = await dockerParallel(exec, asResting, wakeCmd)
  log(`WARM_FARM_PAUSE_RACED ${tag} mode=${mode} rewoken=${done.length - rewake.failed.length}`)
  if (rewake.failed.length > 0)
    throw new Error(`docker wake after raced ${mode} failed on ${tag}: ${rewake.failed.join(',')}`)
  const detail = [...new Set(racing.map(l => l.jobKind))].join(',')
  return { kind: 'raced', result: { refused: 'bench_lease_raced', detail } }
}

/** Throw the coded docker failure of a partially failed reclaim (after its success line was logged). */
function throwOnFailed(
  mode: IdleMode,
  tag: string,
  failed: readonly string[],
  error: string | null,
) {
  if (failed.length > 0)
    throw new Error(
      `docker ${mode} failed on ${tag}: ${failed.join(',')} (${error ?? `docker_${mode}_failed`})`,
    )
}

/**
 * Reclaim the node's resting `warm-*` containers (`docker stop` by default, `docker pause` under
 * `KOVO_WARM_FARM_IDLE_MODE=pause`) when auto-reclaim is enabled, lease-free, and idle for `>= idleMs`.
 */
export async function pauseIdleWarmFarm(
  node: string,
  opts: WarmFarmPowerOpts = {},
): Promise<PauseResult> {
  const env = opts.env ?? process.env
  const log = opts.log ?? defaultLog
  if (env.KOVO_WARM_FARM_AUTO_PAUSE === '0') return { refused: 'auto_pause_disabled' }
  const mode = idleModeOf(env)
  const now = opts.now ?? Date.now()
  const idleMs = opts.idleMs ?? DEFAULT_IDLE_MS
  const path = idlePathOf(opts)
  const snap = (opts.snapshot ?? (() => ledgerSnapshot(env, now)))()
  const live = liveBenchLeases(snap.leases, node)
  if (live.length > 0) {
    stampBusy(path, node, now)
    return { refused: 'bench_lease_live', detail: [...new Set(live.map(l => l.jobKind))].join(',') }
  }
  const recorded = readIdle(path)[node]
  const placed = snap.lastPlacedAt[node]
  const lastBusy = Math.max(recorded ?? 0, Number.isFinite(placed) ? placed : 0)
  if (lastBusy === 0) {
    stampBusy(path, node, now)
    return { refused: 'idle_unobserved' }
  }
  if (now - lastBusy < idleMs)
    return { refused: 'idle_too_short', detail: `idle_ms=${Math.max(0, now - lastBusy)}` }
  const exec = nodeExec(node, opts)
  const resting = await listWarm(exec, mode === 'stop' ? ['running', 'paused'] : ['running'])
  if (resting.length === 0) return { mode, reclaimed: 0, containers: [] }
  const raced = () => liveBenchLeases((opts.snapshot ?? (() => ledgerSnapshot(env)))().leases, node)
  const out = await reclaimRaceChecked(exec, mode, resting, raced, `node=${node}`, log)
  if (out.kind === 'raced') return out.result
  log(
    `WARM_FARM_RECLAIMED node=${node} mode=${mode} count=${out.done.length} idle_ms=${now - lastBusy}`,
  )
  throwOnFailed(mode, node, out.failed, out.error)
  const containers = out.done.map(c => c.name)
  return { mode, reclaimed: containers.length, containers }
}

/** Live bench leases on `node` that may use `app`'s containers: unattributed ones, or ones holding `app`'s scope. */
function leasesTouching(leases: readonly SnapshotLease[], node: string, names: readonly string[]) {
  return liveBenchLeases(leases, node).filter(l => {
    const held = leaseApp(l.caller)
    return held === null || names.some(n => inAppScope(n, held))
  })
}

/**
 * Release-time per-app reclaim while other bench leases stay live on `node`: `docker stop` (or `pause` under
 * `KOVO_WARM_FARM_IDLE_MODE=pause`) `app`'s resting containers when every live bench lease on the node is
 * attributable to an app and none holds `app`. A container also in a live app's name scope is spared; a lease
 * placed meanwhile that may use a reclaimed container wakes it back up (`bench_lease_raced`).
 */
export async function reclaimAppWarmFarm(
  node: string,
  app: string,
  opts: WarmFarmPowerOpts = {},
): Promise<PauseResult> {
  const env = opts.env ?? process.env
  const log = opts.log ?? defaultLog
  if (env.KOVO_WARM_FARM_AUTO_PAUSE === '0') return { refused: 'auto_pause_disabled' }
  warmScopeOf(app)
  const mode = idleModeOf(env)
  const leasesOf = (): readonly SnapshotLease[] =>
    (opts.snapshot ?? (() => ledgerSnapshot(env)))().leases
  const live = liveBenchLeases(leasesOf(), node)
  const unattributed = live.filter(l => leaseApp(l.caller) === null)
  if (unattributed.length > 0)
    return {
      refused: 'bench_lease_unattributed',
      detail: [...new Set(unattributed.map(l => l.jobKind))].join(','),
    }
  const liveApps = [...new Set(live.map(l => leaseApp(l.caller)!))]
  if (liveApps.includes(app)) return { refused: 'app_lease_live' }
  const exec = nodeExec(node, opts)
  const listed = await listWarm(exec, mode === 'stop' ? ['running', 'paused'] : ['running'])
  const resting = listed.filter(
    c => inAppScope(c.name, app) && !liveApps.some(held => inAppScope(c.name, held)),
  )
  if (resting.length === 0) return { mode, reclaimed: 0, containers: [] }
  const names = resting.map(c => c.name)
  const raced = () => leasesTouching(leasesOf(), node, names)
  const tag = `node=${node} app=${app}`
  const out = await reclaimRaceChecked(exec, mode, resting, raced, tag, log)
  if (out.kind === 'raced') return out.result
  log(`WARM_FARM_APP_RECLAIMED ${tag} mode=${mode} count=${out.done.length}`)
  throwOnFailed(mode, `${node} app ${app}`, out.failed, out.error)
  const containers = out.done.map(c => c.name)
  return { mode, reclaimed: containers.length, containers }
}

function parseCli(argv: readonly string[]) {
  const [verb, ...rest] = argv
  let node = ''
  let local = false
  let idleMs: number | undefined
  let app: string | null = null
  for (let i = 0; i < rest.length; i++) {
    const a = rest[i]
    if (a === '--node') node = rest[++i] ?? ''
    else if (a === '--local') local = true
    else if (a === '--idle-minutes') idleMs = Number(rest[++i]) * 60_000
    else if (a === '--app' && verb === 'unpause') app = rest[++i] ?? ''
    else return null
  }
  if ((verb !== 'pause-idle' && verb !== 'unpause') || !node) return null
  if (idleMs !== undefined && !(idleMs >= 0)) return null
  if (app !== null && !APP_NAME_RE.test(app)) return null
  return { verb, node, local, idleMs, scope: warmScopeOf(app) }
}

async function main(argv: readonly string[]): Promise<number> {
  const args = parseCli(argv)
  if (!args) {
    process.stderr.write(
      'usage: warm-farm-pause.mts pause-idle|unpause --node <name> [--local] [--idle-minutes <m>] [--app <app>]\n',
    )
    return 2
  }
  try {
    if (args.verb === 'unpause') {
      const res = await unpauseWarmFarm(args.node, args.scope, { local: args.local })
      process.stdout.write(`${JSON.stringify(res)}\n`)
      return res.ok ? 0 : 1
    }
    const res = await pauseIdleWarmFarm(args.node, { local: args.local, idleMs: args.idleMs })
    process.stdout.write(`${JSON.stringify(res)}\n`)
    return 0
  } catch (err) {
    process.stderr.write(
      `WARM_FARM_PAUSE_FAILED node=${args.node} error=${(err as Error).message}\n`,
    )
    return 1
  }
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1])
  process.exitCode = await main(process.argv.slice(2))
