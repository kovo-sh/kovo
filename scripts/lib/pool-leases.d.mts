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
