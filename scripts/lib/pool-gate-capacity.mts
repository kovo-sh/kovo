/**
 * Configured gate-pool capacity: how many merge gates the pool can hold when it is idle, independent of momentary CPU
 * saturation. Merge-train batch sizing reads it so a busy pool (every node at 100% CPU, zero instantaneous `place`
 * slots) does not collapse the batch ceiling to N=1-2: a saturated node is still a gate slot once its current work
 * drains.
 *
 * A registry node counts unless it is excluded for one structural reason:
 *   - `disabled`: `disabled: true` in the registry, or lifecycle `draining` (operator-parked, takes no new jobs);
 *   - `gate_disabled`: `gateDisabled: true` in the registry (the node refuses every gate-class job, pool-profiles
 *     `node_gate_disabled`), so it is never a gate slot;
 *   - `offline`: lifecycle `terminated` / `preempted`, or no fresh probe attests the node online;
 *   - `not_gate_capable`: a `brokerNode`, a capability / `headlessOnly` requirement of the gate profile the node lacks,
 *     or usable cores (nproc minus the node's core reserve) below one gate's admission need even when idle.
 * Live load, PSI, in-flight leases and free RAM are never read.
 *
 * Solo slots follow the solo fan-out's node rule (merge-batch-default-gate `pickSoloFanoutNodes`): one gate per gate
 * remote; `local` pads only when fewer than two remotes are gate nodes.
 *
 * `probeConfiguredGatePoolCapacity` reads the registry (`loadPoolConfig`, disabled entries kept so they are reported)
 * and node reachability from the scheduler's probe journal (cluster-capacity.mts `readClusterCapacity`): no SSH, no
 * live CPU probe, sub-second.
 */
import { assertNever } from './merge-infra-verdict.mts'
import { readClusterCapacity } from './cluster-capacity.mts'
import { loadPoolConfig, nodeLifecycle, type PoolNodeConfig } from './pool-registry.mts'

type Env = Readonly<Record<string, string | undefined>>

const profiles = (await import(new URL('./pool-profiles.mjs', import.meta.url).href)) as {
  RESERVES: Readonly<Record<'interactive' | 'headless', { readonly coresRatio: number }>>
  JOB_PROFILES: Readonly<Record<string, GateJobProfile>>
}
const headroom = (await import(new URL('./pool-headroom.mjs', import.meta.url).href)) as {
  HEADLESS_GATE_FLOOR: { readonly cores: number }
}

export type GateCapacityExclusion = 'disabled' | 'gate_disabled' | 'offline' | 'not_gate_capable'

export interface ConfiguredGatePoolCapacity {
  readonly configuredGateNodes: number
  readonly configuredSoloSlots: number
  readonly configuredGateCores: number
  readonly onlineGateNodeNames: readonly string[]
  readonly excludedNodes: readonly {
    readonly name: string
    readonly reason: GateCapacityExclusion
  }[]
}

/** The pool-profiles job-profile fields a gate's structural admission reads. */
interface GateJobProfile {
  readonly cores: number
  readonly requiresClaude: boolean
  readonly requiresDocker: boolean
  readonly requiresKvm: boolean
  readonly headlessOnly: boolean
}

/** One gate's structural need: profile cores (a headless node admits at the HEADLESS_GATE_FLOOR cores) + caps. */
export interface GateSlotProfile extends GateJobProfile {
  readonly headlessFloorCores: number
}

export type GateNodeCapability = 'claude' | 'docker' | 'kvm'

/** A node's reachability as last attested: online with its core count + capabilities, or offline. */
export type GateNodeProbe =
  | {
      readonly name: string
      readonly reachability: 'online'
      readonly nproc: number
      readonly caps: ReadonlySet<GateNodeCapability>
    }
  | { readonly name: string; readonly reachability: 'offline' }

export type GateRegistryNode = Pick<
  PoolNodeConfig,
  'name' | 'local' | 'interactive' | 'state' | 'brokerNode' | 'reserveCoresRatio' | 'gateDisabled'
> & { readonly disabled: boolean }

export interface GateCapacityInput {
  readonly nodes: readonly GateRegistryNode[]
  readonly probes: readonly GateNodeProbe[]
  readonly gate: GateSlotProfile
}

const round2 = (n: number) => Math.round(n * 100) / 100

/** The merge-gate slot profile from the scheduler's static cost model (pool-profiles + pool-headroom). */
export function mergeGateSlotProfile(): GateSlotProfile {
  const p = profiles.JOB_PROFILES['merge-gate']
  if (!p) throw new Error('pool-gate-capacity: pool-profiles has no merge-gate job profile')
  const { cores, requiresClaude, requiresDocker, requiresKvm, headlessOnly } = p
  const headlessFloorCores = headroom.HEADLESS_GATE_FLOOR.cores
  return { cores, requiresClaude, requiresDocker, requiresKvm, headlessOnly, headlessFloorCores }
}

type LifecycleVerdict = { kind: 'ok' } | { kind: 'excluded'; reason: GateCapacityExclusion }

function lifecycleVerdict(node: GateRegistryNode): LifecycleVerdict {
  const state = nodeLifecycle(node)
  switch (state) {
    case 'online':
      return { kind: 'ok' }
    case 'draining':
      return { kind: 'excluded', reason: 'disabled' }
    case 'terminated':
    case 'preempted':
      return { kind: 'excluded', reason: 'offline' }
    default:
      return assertNever(state)
  }
}

/** Usable cores of an online gate-capable node, or null when the node can never hold one gate. */
function gateUsableCores(
  node: GateRegistryNode,
  probe: Extract<GateNodeProbe, { reachability: 'online' }>,
  gate: GateSlotProfile,
  reserves: typeof profiles.RESERVES,
): number | null {
  if (node.brokerNode === true) return null
  if (gate.headlessOnly && node.interactive) return null
  const lacks = (need: boolean, cap: GateNodeCapability) => need && !probe.caps.has(cap)
  if (lacks(gate.requiresClaude, 'claude') || lacks(gate.requiresDocker, 'docker')) return null
  if (lacks(gate.requiresKvm, 'kvm')) return null
  const reserve =
    node.reserveCoresRatio ?? reserves[node.interactive ? 'interactive' : 'headless'].coresRatio
  const usable = probe.nproc * (1 - reserve)
  const need = node.interactive ? gate.cores : Math.min(gate.cores, gate.headlessFloorCores)
  return Number.isFinite(usable) && usable >= need ? usable : null
}

/**
 * Pure: configured gate capacity over the registry nodes and their last attested reachability. A node with no probe
 * entry is `offline` (fail closed: never counted unattested).
 */
export function computeConfiguredGatePoolCapacity(
  input: GateCapacityInput,
  reserves: typeof profiles.RESERVES = profiles.RESERVES,
): ConfiguredGatePoolCapacity {
  const probeByName = new Map(input.probes.map(p => [p.name, p] as const))
  const excludedNodes: { name: string; reason: GateCapacityExclusion }[] = []
  const gateNodes: { name: string; local: boolean; usable: number }[] = []
  for (const node of input.nodes) {
    const exclude = (reason: GateCapacityExclusion) =>
      void excludedNodes.push({ name: node.name, reason })
    if (node.disabled) {
      exclude('disabled')
      continue
    }
    if (node.gateDisabled === true) {
      exclude('gate_disabled')
      continue
    }
    const life = lifecycleVerdict(node)
    if (life.kind === 'excluded') {
      exclude(life.reason)
      continue
    }
    const probe = probeByName.get(node.name)
    if (probe === undefined || probe.reachability === 'offline') {
      exclude('offline')
      continue
    }
    const usable = gateUsableCores(node, probe, input.gate, reserves)
    if (usable === null) exclude('not_gate_capable')
    else gateNodes.push({ name: node.name, local: node.local, usable })
  }
  const remotes = gateNodes.filter(n => !n.local).length
  const locals = gateNodes.length - remotes
  return {
    configuredGateNodes: gateNodes.length,
    configuredSoloSlots: remotes >= 2 ? remotes : remotes + locals,
    configuredGateCores: round2(gateNodes.reduce((s, n) => s + n.usable, 0)),
    onlineGateNodeNames: gateNodes.map(n => n.name),
    excludedNodes,
  }
}

export interface ProbeGateCapacityOpts {
  readonly env?: Env
  readonly now?: number
}

/**
 * Configured gate capacity from the live registry + the scheduler probe journal (no SSH, no instantaneous CPU read).
 * Journal probes attest only core counts, so a gate profile that requires a capability counts no node (fail closed).
 */
export async function probeConfiguredGatePoolCapacity(
  opts: ProbeGateCapacityOpts = {},
): Promise<ConfiguredGatePoolCapacity> {
  const env = opts.env ?? process.env
  const now = opts.now ?? Date.now()
  // normalizeNode drops the raw `disabled` flag: a parked entry is one the default load leaves out. The second load
  // repeats the first one's unknown-key warnings, so it does not print them again.
  const enabled = new Set(loadPoolConfig({ env: { ...env } }).map(n => n.name))
  const registry = loadPoolConfig({ env: { ...env }, includeDisabled: true, warn: () => {} })
  const nodes = registry.map(n => ({ ...n, disabled: !enabled.has(n.name) }))
  const live = nodes.filter(n => !n.disabled)
  const capacity = readClusterCapacity({ nodes: live, env, now })
  const attested = capacity.status === 'probed' ? capacity.nodes : []
  const probes: GateNodeProbe[] = attested.map(p => ({
    name: p.name,
    reachability: 'online',
    nproc: p.cores,
    caps: new Set(),
  }))
  return computeConfiguredGatePoolCapacity({ nodes, probes, gate: mergeGateSlotProfile() })
}
