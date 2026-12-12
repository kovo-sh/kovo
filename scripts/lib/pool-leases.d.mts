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
export declare function transactPlacement(opts: {
  readonly select: () => PlacementDecision
  readonly lease: () => PlacementLeaseSpec
  readonly jobKind: string
  readonly env?: Env
  readonly store?: MemoryLeaseStore
}): { readonly decision: PlacementDecision; readonly lease: PlacementLease | null }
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
