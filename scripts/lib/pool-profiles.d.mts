/** Type surface for `pool-profiles.mjs` consumed by `.mts` modules (extend when a typed caller needs more). */
import type { WorkloadClass } from './pool-admission-order.mts'
export interface DefaultPoolNode {
  readonly name: string
  readonly host?: string
  readonly local: boolean
  readonly interactive: boolean
}
export declare const DEFAULT_POOL: readonly DefaultPoolNode[]
export declare function leaseTtlMs(jobKind: unknown): number
/** Placement role of a pool node (`general` unless assigned). */
export type NodeRole = 'general' | 'merge_checks_first'
export declare function nodeRole(node: { readonly name?: unknown } | null | undefined): NodeRole
/** Predicted cost and capability needs of one job kind. */
export interface JobProfile {
  readonly cores: number
  readonly burstCores: number
  readonly ramGb: number
  readonly requiresClaude: boolean
  readonly requiresKvm: boolean
  readonly sandbox: 'none' | 'trusted_rootful' | 'untrusted_target'
  readonly yieldsGateNodes: boolean
  readonly cpuFloor?: boolean
  readonly workloadClass?: WorkloadClass
}
/** A profile with the placement cost model applied (pool-headroom `billedProfile`). */
export type BilledJobProfile = JobProfile & { readonly workloadClass: WorkloadClass }
export declare const JOB_PROFILES: Readonly<Record<string, JobProfile>>
export declare const DEFAULT_JOB_KIND: string
export declare const NODE_GATE_RUNNING_REASON: 'node_gate_running'
/** The live-lease counts of one node the role rule reads (pool-headroom `leaseInflight`). */
export interface MergeCheckFold {
  readonly mergeGates?: number
  readonly trainChecks?: number
}
export interface NodeRoleRefusal {
  readonly node: string
  readonly reason: string
  readonly role: NodeRole
}
/** Split placeable nodes for one job under the live leases `inflightByNode`; throws on an unknown role or class. */
export declare function partitionByNodeRole<N extends { readonly name: string }>(
  nodes: readonly N[],
  job: { readonly jobKind: unknown; readonly workloadClass: WorkloadClass },
  inflightByNode: Readonly<Record<string, MergeCheckFold | undefined>>,
): {
  readonly admitted: N[]
  readonly waiting: (NodeRoleRefusal & { readonly reason: typeof NODE_GATE_RUNNING_REASON })[]
  readonly refused: NodeRoleRefusal[]
  readonly preferred: N[]
}
