/**
 * Proportional `systemd --user` slice caps for kovo work (consumed by scripts/lib/worker-memcap.mjs).
 *
 * Every kovo slice nests under one parent: systemd's dash naming makes `kovo-workers.slice` and
 * `kovo-gates.slice` children of `kovo.slice`, so the parent bounds their SUM. The parent is sized from the
 * live host, never a fixed table: MemoryMax = host RAM minus the node-class reserve (`RESERVES.*.ramGb`,
 * scripts/lib/pool-profiles.mjs, the single host-reserve source shared with the pool scheduler), MemoryHigh =
 * `memoryHighRatio` of that (reclaim before the OOM kill), CPUQuota = the cores the reserve leaves free
 * (`1 - RESERVES.*.coresRatio`). The parent runs at CPUWeight=100 on every role, never `idle`: an idle parent
 * drops every kovo slice to SCHED_IDLE, so any stray user process starves gates and the 8:1 split never binds (the
 * desktop reserve, not the weight, keeps the operator's session responsive). Each child slice may use the whole parent budget; under contention
 * CPUWeight decides (8:1 gates 800 vs workers 100, advisory 50, bench 50: an 80% gate floor when all four saturate).
 *
 * Fixed per-class totals over-committed smaller nodes (a 60.5 GiB worker carried a 56G worker slice plus a
 * 48G gate slice = 104G). Pure: the caller injects the host shape and reserves; tests pass fixtures.
 *
 * Caps only bind when the user manager delegates the `cpu` and `memory` controllers (`cgroup.subtree_control`
 * of `user@<uid>.service`); `checkSliceDelegation` reports that before anything is applied.
 */
import { join } from 'node:path'
import type { NodeRole } from './pool-profiles.mjs'

export const KOVO_SLICE = 'kovo.slice'
export const WORKERS_SLICE = 'kovo-workers.slice'
export const GATES_SLICE = 'kovo-gates.slice'
/** Pre-enqueue advisory checks (scripts/lib/gate-priority-lane.sh `advisory` lane). */
export const ADVISORY_SLICE = 'kovo-advisory.slice'
/** Rootless Podman warm-farm / bench containers (scripts/lib/kovo-bench-slice.sh, run by scripts/pool-join.sh). */
export const BENCH_SLICE = 'kovo-bench.slice'
/** Child slice CPU shares inside `kovo.slice`: a gate gets 8x a coding worker's share under contention. */
export const WORKERS_CPU_WEIGHT = 100
export const GATES_CPU_WEIGHT = 800
export const ADVISORY_CPU_WEIGHT = 50
export const BENCH_CPU_WEIGHT = 50

export interface ChildSliceWeight {
  readonly slice:
    | typeof GATES_SLICE
    | typeof WORKERS_SLICE
    | typeof ADVISORY_SLICE
    | typeof BENCH_SLICE
  readonly CPUWeight: number
}
/**
 * Every `kovo.slice` child and its CPUWeight: the one table scripts/lib/kovo-bench-slice.sh persists as user-systemd
 * slice config. Gate floor with all four saturated = 800 / (800 + 100 + 50 + 50) = 80%.
 */
export const KOVO_CHILD_SLICE_WEIGHTS: readonly ChildSliceWeight[] = Object.freeze([
  { slice: GATES_SLICE, CPUWeight: GATES_CPU_WEIGHT },
  { slice: WORKERS_SLICE, CPUWeight: WORKERS_CPU_WEIGHT },
  { slice: ADVISORY_SLICE, CPUWeight: ADVISORY_CPU_WEIGHT },
  { slice: BENCH_SLICE, CPUWeight: BENCH_CPU_WEIGHT },
])

/** systemd parent of a dash-named slice (`kovo-bench.slice` -> `kovo.slice`; `kovo.slice` -> `-.slice`). */
export function parentSliceOf(slice: string): string {
  const stem = slice.replace(/\.slice$/, '')
  const cut = stem.lastIndexOf('-')
  return cut > 0 ? `${stem.slice(0, cut)}.slice` : '-.slice'
}

/** `slice`'s CPU share among saturated `KOVO_CHILD_SLICE_WEIGHTS` siblings (cgroup v2 cpu.weight split). */
export function saturatedCpuShare(slice: ChildSliceWeight['slice']): number {
  const total = KOVO_CHILD_SLICE_WEIGHTS.reduce((sum, w) => sum + w.CPUWeight, 0)
  const own = KOVO_CHILD_SLICE_WEIGHTS.find(w => w.slice === slice)
  if (!own) throw new Error(`not a kovo child slice: ${slice}`)
  return own.CPUWeight / total
}
/** `kovo.slice` weight on every role (systemd's default share; never `idle`, module doc). */
export const KOVO_CPU_WEIGHT = 100
export const DELEGATED_SLICE_CONTROLLERS = Object.freeze(['cpu', 'memory'] as const)

const MIB = 1024 ** 2
const GIB = 1024 ** 3

export type SliceRole = 'local' | 'headless'
export type SliceKind = 'workers' | 'gates'

export interface HostReserve {
  readonly coresRatio: number
  readonly ramGb: number
}
export interface HostReserves {
  readonly interactive: HostReserve
  readonly headless: HostReserve
}
/** Live HOST facts the caps derive from (`os.totalmem()`, online `os.cpus().length`; never caller-constrained). */
export interface HostShape {
  readonly totalMemBytes: number
  readonly cpuCount: number
}

export interface ChildSliceCaps {
  readonly slice: typeof WORKERS_SLICE | typeof GATES_SLICE
  readonly MemoryMax: string
  readonly CPUQuota: string
  readonly CPUWeight: number
}
export interface KovoSliceCaps {
  readonly slice: typeof KOVO_SLICE
  readonly MemoryMax: string
  readonly MemoryHigh: string
  readonly CPUQuota: string
  readonly CPUWeight: typeof KOVO_CPU_WEIGHT
}

export type ProportionalSliceCaps =
  | {
      readonly kind: 'proportional'
      readonly role: SliceRole
      readonly budgetBytes: number
      readonly cpuQuotaPercent: number
      readonly kovo: KovoSliceCaps
      readonly workers: ChildSliceCaps
      readonly gates: ChildSliceCaps
    }
  /** The host has nothing left after its reserve (or reported no RAM / cores): no slice can be sized. */
  | { readonly kind: 'no_budget'; readonly role: SliceRole; readonly reason: string }

export interface ProportionalSliceInput {
  readonly role: SliceRole
  readonly host: HostShape
  readonly reserves: HostReserves
  readonly memoryHighRatio: number
}

function reserveFor(role: SliceRole, reserves: HostReserves): HostReserve {
  switch (role) {
    case 'local':
      return reserves.interactive
    case 'headless':
      return reserves.headless
    default:
      throw new Error(`unknown slice role ${JSON.stringify(role satisfies never)}`)
  }
}

const mib = (bytes: number): string => `${Math.floor(bytes / MIB)}M`

/** Size `kovo.slice` and its two child slices for `role` on `host` (pure). Throws on an unknown role. */
export function computeProportionalSliceCaps(input: ProportionalSliceInput): ProportionalSliceCaps {
  const { role, host, reserves, memoryHighRatio } = input
  const reserve = reserveFor(role, reserves)
  if (!(host.totalMemBytes > 0) || !(host.cpuCount > 0)) {
    const shape = `totalMemBytes=${host.totalMemBytes} cpuCount=${host.cpuCount}`
    return { kind: 'no_budget', role, reason: `host-shape-unknown:${shape}` }
  }
  const budgetBytes = Math.floor((host.totalMemBytes - reserve.ramGb * GIB) / MIB) * MIB
  const cpuQuotaPercent = Math.floor(host.cpuCount * (1 - reserve.coresRatio) * 100)
  if (budgetBytes <= 0 || cpuQuotaPercent <= 0) {
    const reason =
      `host-below-reserve:ram=${mib(host.totalMemBytes)} reserve=${reserve.ramGb}G ` +
      `cores=${host.cpuCount} coresRatio=${reserve.coresRatio}`
    return { kind: 'no_budget', role, reason }
  }
  const MemoryMax = mib(budgetBytes)
  const CPUQuota = `${cpuQuotaPercent}%`
  return {
    kind: 'proportional',
    role,
    budgetBytes,
    cpuQuotaPercent,
    kovo: {
      slice: KOVO_SLICE,
      MemoryMax,
      MemoryHigh: mib(budgetBytes * memoryHighRatio),
      CPUQuota,
      CPUWeight: KOVO_CPU_WEIGHT,
    },
    workers: { slice: WORKERS_SLICE, MemoryMax, CPUQuota, CPUWeight: WORKERS_CPU_WEIGHT },
    gates: { slice: GATES_SLICE, MemoryMax, CPUQuota, CPUWeight: GATES_CPU_WEIGHT },
  }
}

export type SliceDelegation =
  | { readonly kind: 'delegated'; readonly path: string }
  | { readonly kind: 'missing'; readonly path: string; readonly missing: readonly string[] }
  | { readonly kind: 'unreadable'; readonly path: string; readonly detail: string }

export interface SliceDelegationInput {
  readonly cgroupRoot: string
  /** `process.getuid()`; null where the platform has no POSIX uid. */
  readonly uid: number | null
  readonly readFile: (path: string) => string
}

/** Does the user manager (`user@<uid>.service`) delegate `cpu` + `memory` to its slices? */
export function checkSliceDelegation(input: SliceDelegationInput): SliceDelegation {
  return checkDelegatedControllers(input, DELEGATED_SLICE_CONTROLLERS)
}

/** Does the user manager delegate `cpuset` (needed for `AllowedCPUs=` on its slices to bind)? */
export function checkCpusetDelegation(input: SliceDelegationInput): SliceDelegation {
  return checkDelegatedControllers(input, ['cpuset'])
}

function checkDelegatedControllers(
  { cgroupRoot, uid, readFile }: SliceDelegationInput,
  controllers: readonly string[],
): SliceDelegation {
  if (uid === null) return { kind: 'unreadable', path: cgroupRoot, detail: 'no-posix-uid' }
  const manager = join('user.slice', `user-${uid}.slice`, `user@${uid}.service`)
  const path = join(cgroupRoot, manager, 'cgroup.subtree_control')
  let text: string
  try {
    text = readFile(path)
  } catch (err) {
    const code = err instanceof Error && 'code' in err ? String(err.code) : String(err)
    return { kind: 'unreadable', path, detail: code }
  }
  const enabled = text.split(/\s+/).filter(Boolean)
  const missing = controllers.filter(c => !enabled.includes(c))
  return missing.length ? { kind: 'missing', path, missing } : { kind: 'delegated', path }
}

/** One-token reason for a non-delegated result (`delegation-missing:cpu,memory@<path>`). */
export function sliceDelegationFailure(d: SliceDelegation): string | null {
  switch (d.kind) {
    case 'delegated':
      return null
    case 'missing':
      return `delegation-missing:${d.missing.join(',')}@${d.path}`
    case 'unreadable':
      return `delegation-unreadable:${d.detail}@${d.path}`
    default:
      throw new Error(`unknown delegation ${JSON.stringify(d satisfies never)}`)
  }
}

/**
 * Reversible gate CPU pinning (MT-THROUGHPUT d, 4h A/B): on a `merge_checks_first` node, `kovo-gates.slice` gets a
 * dedicated `AllowedCPUs=` range and the other kovo child slices the disjoint rest. Declarative operator state lives
 * in `<state>/gate-cpu-pin.json` (`{ "enabled": true, "nodes": ["<node>"] }`); absent = never touched (unpinned).
 */
export const GATE_CPU_PIN_FILE = 'gate-cpu-pin.json'
/** Hosts below this many CPUs are never pinned (too few cores to split without starving one side). */
export const GATE_CPU_PIN_MIN_CPUS = 8
/** Slices sharing the non-gate range (every `KOVO_CHILD_SLICE_WEIGHTS` child except the gates slice). */
export const GATE_CPU_PIN_OTHER_SLICES = Object.freeze(
  KOVO_CHILD_SLICE_WEIGHTS.map(w => w.slice).filter(s => s !== GATES_SLICE),
)

/** Two disjoint ranges covering `0..cpuCount-1`: gates get the low majority, the rest keep >= 2 CPUs. */
export interface GateCpuPinPlan {
  readonly gatesCpus: string
  readonly otherCpus: string
}

/** `0-27` / `28-31` on 32 CPUs (the rest = max(2, floor(cpuCount / 8))); null below GATE_CPU_PIN_MIN_CPUS. */
export function computeGateCpuPinPlan(cpuCount: number): GateCpuPinPlan | null {
  if (!Number.isInteger(cpuCount) || cpuCount < GATE_CPU_PIN_MIN_CPUS) return null
  const other = Math.max(2, Math.floor(cpuCount * 0.125))
  const split = cpuCount - other
  return { gatesCpus: `0-${split - 1}`, otherCpus: `${split}-${cpuCount - 1}` }
}

export type GateCpuPinConfig =
  | { readonly kind: 'absent' }
  | { readonly kind: 'config'; readonly enabled: boolean; readonly nodes: readonly string[] }
  | { readonly kind: 'invalid'; readonly detail: string }

/** Parse `gate-cpu-pin.json` text (null = file absent). Strict: `enabled` boolean + `nodes` string array. */
export function parseGateCpuPinConfig(text: string | null): GateCpuPinConfig {
  if (text === null) return { kind: 'absent' }
  let raw: unknown
  try {
    raw = JSON.parse(text)
  } catch (err) {
    return { kind: 'invalid', detail: `json:${err instanceof Error ? err.message : String(err)}` }
  }
  if (typeof raw !== 'object' || raw === null) return { kind: 'invalid', detail: 'not-an-object' }
  const { enabled, nodes } = raw as Record<string, unknown>
  if (typeof enabled !== 'boolean') return { kind: 'invalid', detail: 'enabled-not-boolean' }
  if (!Array.isArray(nodes) || !nodes.every(n => typeof n === 'string'))
    return { kind: 'invalid', detail: 'nodes-not-string-array' }
  return { kind: 'config', enabled, nodes }
}

/**
 * What a gate on `node` does with the slices' `AllowedCPUs=`: `pin` (gates / other ranges), `clear` (empty
 * `AllowedCPUs=` on every child: the A/B off switch, or a malformed file failing safe to unpinned), `skip` (not
 * applicable: not a `merge_checks_first` node or no config file), or `unavailable` (enabled here, but cpuset is not
 * delegated or the host is too small: stays unpinned with a warning). Neither `skip` nor `unavailable` calls systemctl.
 */
export type GateCpuPinDecision =
  | { readonly kind: 'pin'; readonly plan: GateCpuPinPlan }
  | { readonly kind: 'clear'; readonly reason: string }
  | { readonly kind: 'skip'; readonly reason: string }
  | { readonly kind: 'unavailable'; readonly reason: string }

export interface GateCpuPinInput {
  readonly node: string
  /** pool-profiles `nodeRole` of `node`. */
  readonly placementRole: NodeRole
  readonly config: GateCpuPinConfig
  readonly cpuset: SliceDelegation
  readonly cpuCount: number
}

/** Pure pin decision; only a `merge_checks_first` node is ever touched (a listed general node stays unpinned). */
export function decideGateCpuPin(i: GateCpuPinInput): GateCpuPinDecision {
  if (i.placementRole !== 'merge_checks_first')
    return { kind: 'skip', reason: `node-role:${i.placementRole}` }
  switch (i.config.kind) {
    case 'absent':
      return { kind: 'skip', reason: 'config-absent' }
    case 'invalid':
      return { kind: 'clear', reason: `config-invalid:${i.config.detail}` }
    case 'config':
      break
    default:
      throw new Error(`unknown pin config ${JSON.stringify(i.config satisfies never)}`)
  }
  if (!i.config.enabled) return { kind: 'clear', reason: 'disabled' }
  if (!i.config.nodes.includes(i.node))
    return { kind: 'clear', reason: `node-not-listed:${i.node}` }
  const cpusetFailure = sliceDelegationFailure(i.cpuset)
  if (cpusetFailure) return { kind: 'unavailable', reason: `cpuset-unavailable:${cpusetFailure}` }
  const plan = computeGateCpuPinPlan(i.cpuCount)
  if (!plan) return { kind: 'unavailable', reason: `host-too-small:cpus=${i.cpuCount}` }
  return { kind: 'pin', plan }
}
