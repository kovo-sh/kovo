/** Type surface for `pool-leases.mjs` consumed by `.mts` modules (extend when a typed caller needs more). */
type Env = Readonly<Record<string, string | undefined>>
export interface MemoryLeaseStore {
  readonly kind: 'memory'
}
export interface PlacementLease {
  readonly id: string
  readonly node: string
  readonly ttlMs: number
  readonly expiresAt: number
}
export interface PlacementDecision {
  readonly action: string
  readonly node?: string
  readonly local?: boolean
  readonly forced?: boolean
}
export interface PlacementLeaseSpec {
  readonly jobKind: string
  readonly caller: string
  readonly pid: number
  readonly ttlMs: number
  readonly cores: number
  readonly ramGb: number
  readonly containers: number
}
export declare function createMemoryLeaseStore(): MemoryLeaseStore
export declare function underTestRunner(env?: Env, execArgv?: readonly string[]): boolean
export declare function leasesDisabled(env?: Env, execArgv?: readonly string[]): boolean
/** The ledger file of `env`. */
export declare function leasesPath(env?: Env): string
/** One mark per node without a live lease, changed by its next placement; no lock, no write. Throws: unreadable. */
export declare function freeNodeMarks(
  nodes: readonly string[],
  opts?: { readonly env?: Env; readonly now?: number },
): string[]
/** The part of a job's wait (pool-critical-waiter.mts `JobWait`) the ledger reads and keeps. */
export interface WaitStart {
  readonly id: string
  readonly asks: 'first' | 'more' | null
  since: number | null
}
/** Journal one refusal of a job outside a placement transaction; keeps its first refusal in `wait`. */
export declare function journalWait(opts: {
  readonly jobKind: string
  readonly wait?: WaitStart | null
  readonly jobId?: string
  readonly now?: number
  readonly env?: Env
}): void
export declare function transactPlacement(opts: {
  readonly select: (view: { readonly leases: readonly LedgerLease[] }) => PlacementDecision
  readonly lease: () => PlacementLeaseSpec
  readonly jobKind: string
  readonly env?: Env
  readonly store?: MemoryLeaseStore
  readonly now?: number
  readonly wait?: WaitStart | null
  readonly jobId?: string
}): { readonly decision: PlacementDecision; readonly lease: PlacementLease | null }
/** Heartbeat: extend a live lease to `now + ttlMs` (default its recorded ttlMs); null when it is gone. */
export declare function renewPlacementLease(
  id: string,
  opts?: {
    readonly ttlMs?: number
    readonly pgid?: number
    readonly cores?: number
    readonly env?: Env
    readonly now?: number
  },
): PlacementLease | null
/** Drop one lease by id; true when it existed. */
export declare function releasePlacementLease(
  id: string,
  opts?: { readonly env?: Env; readonly now?: number },
): boolean
/** One live lease row as stored in the ledger (fields the fleet snapshot reads). */
export interface LedgerLease {
  readonly node: string
  readonly jobKind: string
  readonly cores: number
  readonly ramGb: number
  readonly containers: number
  readonly [k: string]: unknown
}
export interface LeaseSnapshot {
  readonly leases: readonly LedgerLease[]
  readonly lastPlacedAt: Readonly<Record<string, number>>
  readonly gateDemand: { readonly ts: number; readonly label?: string | null } | null
}
export declare function readLeaseSnapshot(opts?: {
  readonly env?: Env
  readonly now?: number
  readonly path?: string
}): LeaseSnapshot
