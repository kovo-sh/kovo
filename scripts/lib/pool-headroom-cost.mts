/**
 * What a job costs a node: billed profiles, and the in-flight weight of recorded leases over time. Split from
 * pool-headroom.mjs, which re-exports the public symbols; the SCHEDULER-TURBO model is described in its header.
 */
import { workloadClassOf } from './pool-admission-order.mts'
import { foldGateCoreLease } from './pool-gate-core-reserve.mts'
import {
  GATE_JOB_KINDS,
  HEADLESS_GATE_FLOOR,
  INFLIGHT_RAMP_MS,
  INFLIGHT_RESIDUAL,
  IO_BOUND_JOB_COST,
  LAUNCH_CPU_DECAY_MS,
} from './pool-headroom-limits.mts'
import { JOB_PROFILES } from './pool-profiles.mjs'
import type { BilledJobProfile, JobProfile } from './pool-profiles.mjs'

/** The recorded lease fields the cost model reads (a ledger row: numbers may arrive as strings). */
interface CostedLease {
  readonly node?: string
  readonly jobKind: string
  readonly cores?: unknown
  readonly ramGb?: unknown
  readonly startedAt?: unknown
  readonly [field: string]: unknown
}
/** One node's folded live leases (`leaseInflight`). */
interface NodeLeaseFold {
  cores: number
  ramGb: number
  jobs: number
  gates: number
  leasedCores: number
  gateCoresLeased: number
  gateCoresLaunch: number
  cpuFloorJobs: number
  mergeGates: number
  trainChecks: number
  /** One of them has the node to itself (pool-scheduler pick `alone`). */
  alone?: true
}

/** Weight of an in-flight job's predicted cost at `ageMs` (full, then fading to INFLIGHT_RESIDUAL). */
export function inflightWeight(
  ageMs: number,
  {
    rampMs = INFLIGHT_RAMP_MS,
    residual = INFLIGHT_RESIDUAL,
  }: { readonly rampMs?: number; readonly residual?: number } = {},
): number {
  if (!(ageMs > 0)) return 1
  return Math.max(residual, 1 - (ageMs / rampMs) * (1 - residual))
}

/** Weight of a lease's predicted CPU at `ageMs`: 1 at placement, linearly 0 at `decayMs` (no load1 double count). */
export function launchCpuWeight(ageMs: number, decayMs: number = LAUNCH_CPU_DECAY_MS): number {
  if (!(ageMs > 0)) return 1
  return Math.max(0, 1 - ageMs / decayMs)
}

/**
 * The placement cost model of one job profile (`kind` = its JOB_PROFILES name, when known): I/O-bound billing for
 * `requiresClaude` kinds and the headless gate floor for GATE_JOB_KINDS. Every placement path resolves profiles
 * through this (pool-scheduler `resolveProfile`), so fit checks and recorded leases agree.
 */
export function billedProfile(prof: JobProfile, kind: string): BilledJobProfile {
  const io = prof.requiresClaude
    ? {
        cores: Math.min(prof.cores, IO_BOUND_JOB_COST.cores),
        ramGb: Math.min(prof.ramGb, IO_BOUND_JOB_COST.ramGb),
        billing: 'io-bound',
      }
    : {}
  const gateJob = GATE_JOB_KINDS.includes(kind)
  const gate = gateJob ? { headlessFloor: HEADLESS_GATE_FLOOR, gateJob } : {}
  return Object.freeze({ ...prof, ...io, ...gate, workloadClass: workloadClassOf(kind, gateJob) })
}

/** Billed { cores, ramGb } of one recorded lease (pre-turbo Claude leases recorded the full profile cost). */
function leaseCost(lease: CostedLease): { cores: number; ramGb: number } {
  const prof = JOB_PROFILES[lease.jobKind]
  const cost = { cores: Number(lease.cores) || 0, ramGb: Number(lease.ramGb) || 0 }
  if (!prof?.requiresClaude) return cost
  return {
    cores: Math.min(cost.cores, IO_BOUND_JOB_COST.cores),
    ramGb: Math.min(cost.ramGb, IO_BOUND_JOB_COST.ramGb),
  }
}

/**
 * Fold live pool-leases into `inflightByNode` ({ [node]: { cores, ramGb, jobs, gates, leasedCores, gateCoresLeased,
 * gateCoresLaunch } }) with the turbo model: CPU decays to 0 over LAUNCH_CPU_DECAY_MS (`leasedCores`: the undecayed
 * non-merge-gate sum, computeHeadroom's pool-lease-cpu-floor), RAM follows `inflightWeight`,
 * Claude leases are billed I/O-bound. `gates` counts the node's live GATE_JOB_KINDS leases (informational for
 * leasesToInflight callers; no admission cap). `gateCoresLeased` / `gateCoresLaunch`: the live merge-gate leases'
 * undecayed cores and their decayed share inside `cores` (pool-gate-core-reserve `foldGateCoreLease`, their only
 * owner: never also in `leasedCores`, so `withoutGateCoreFold` releases them whole). `cpuFloorJobs`: live leases of
 * `cpuFloor` kinds (pool-cpu-floor spreads its picks by it). `mergeGates` / `trainChecks`: live `merge-gate` /
 * `merge-train-check` leases, which `withoutGateCoreFold` keeps (the node-role rule: pool-profiles `partitionByNodeRole`).
 */
export function leaseInflight(
  leases: readonly CostedLease[] | null | undefined,
  now: number = Date.now(),
): Record<string, NodeLeaseFold> {
  const out: Record<string, NodeLeaseFold> = {}
  for (const l of leases ?? []) {
    if (!l?.node) continue
    const age = l.startedAt ? now - Number(l.startedAt) : 0
    const cost = leaseCost(l)
    const acc = (out[l.node] ??= {
      cores: 0,
      ramGb: 0,
      jobs: 0,
      gates: 0,
      leasedCores: 0,
      gateCoresLeased: 0,
      gateCoresLaunch: 0,
      cpuFloorJobs: 0,
      mergeGates: 0,
      trainChecks: 0,
    })
    const launch = launchCpuWeight(age)
    acc.cores += cost.cores * launch
    foldGateCoreLease(acc, l.jobKind, cost.cores, launch)
    acc.ramGb += cost.ramGb * inflightWeight(age)
    acc.jobs++
    if (l.alone === true) acc.alone = true
    if (GATE_JOB_KINDS.includes(l.jobKind)) acc.gates++
    if (JOB_PROFILES[l.jobKind]?.cpuFloor) acc.cpuFloorJobs++
    if (l.jobKind === 'merge-gate') acc.mergeGates++
    if (l.jobKind === 'merge-train-check') acc.trainChecks++
  }
  return out
}
