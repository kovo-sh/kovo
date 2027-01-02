/** Type surface for `kovo-dispatch-dag-lease.mjs` consumed by `.mts` modules (extend when a typed caller needs more). */
import type { LeaseSource } from './merge-train-lease-source.mts'
import type { TicketPriority } from './merge-train-priority.mts'
import type { DeclaredNodeTicket } from './merge-train-remerge-facts.mts'
export declare function orderingEdges(n: {
  readonly dependsOn: readonly string[]
  readonly leaseWait?: readonly string[]
}): string[]
export declare function orderConcurrentLeases<N extends { readonly id: string }>(
  nodes: readonly N[],
  UsageError?: new (message: string) => Error,
): N[]
type Say = (line: string) => void
/** What a landing gate reads besides the row and its plan job. */
export interface LandingGate {
  readonly say: Say
  readonly env: NodeJS.ProcessEnv
  readonly touchedFiles?: ((...args: never[]) => unknown) | undefined
  readonly overrun?: object | null | undefined
}
/**
 * Runs `land` only when the row's branch passes the lease fence: resolves its result, else the refused / superseded
 * row (the settled row with a new exit, detail and merge record).
 */
export declare function landWithLeaseGate<R extends object, L>(
  row: R,
  planJob: object | undefined,
  plan: object,
  gate: LandingGate,
  land: (admitted: { readonly widened: readonly string[] }) => Promise<L>,
): Promise<R | L>
/** The superseded row of a closed / deferred P0's fix-forward, else null. */
export declare function supersededP0Row<
  R extends { readonly stream: string; branch: string | null },
>(row: R, deps: { readonly say: Say; readonly env: NodeJS.ProcessEnv }): R | null
export interface NodeTicketFacts {
  readonly stream: string
  readonly priority?: TicketPriority
  readonly criticalReason: string | null
  readonly drum: string | null
  readonly lease?: LeaseSource
  readonly resliceOf: string | null
}
export declare function nodeTicketFacts(job: {
  readonly stream: string
  readonly lease?: readonly string[]
  readonly mergePriority?: TicketPriority
}): NodeTicketFacts
/** `nodeTicketFacts` with the landing gate's widened files; null without a plan job. */
export declare function widenedNodeTicket(
  job: Parameters<typeof nodeTicketFacts>[0] | null | undefined,
  widened: readonly string[],
): DeclaredNodeTicket | null
export declare const DAG_LEASE_DEFAULT_TARGET: 'main'
/** Files the branch's own commits touched, or null when git cannot answer. */
export declare function branchTouchedFiles(at: {
  readonly repoRoot: string
  readonly baseSha: string
  readonly branch: string
  readonly targetRef?: string
}): string[] | null
