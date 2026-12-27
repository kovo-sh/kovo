/** Type surface for `worker-memcap.mjs` consumed by `.mts` modules (extend when a typed caller needs more). */
type Env = Readonly<Record<string, string | undefined>>
export declare const WORKERS_SLICE: string
export declare const HIGH_RAM_HOST_BYTES: number
export declare const MEM_TIERS: readonly string[]
export declare const OOM_EXIT_CODE: 137
/** The resolved per-worker cap. */
export interface MemCapConfig {
  readonly enabled: boolean
  readonly reason: string | null
  readonly memMax: string
  readonly memMaxBytes: number | null
  readonly source: string
  readonly memTier: string
  readonly slice: string
  readonly sliceMax: string | null
}
/** The slice of a `createMemCap()` handle the dry-run plan reads. */
export interface MemCap {
  readonly config: MemCapConfig
  readonly enabled: boolean
  readonly reason: string | null
  readonly probe: { readonly sliceNeedsSet?: boolean } | null
  unitFor(role?: string): string
}
export declare function resolveDefaultWorkerMemMax(totalMemBytes: number | undefined): string
export declare function parseMemSize(value: unknown): number | null
export declare function resolveMemCapConfig(
  flags?: { readonly memTier?: string | undefined },
  env?: Env,
): MemCapConfig
export declare function buildScopeArgs(o: {
  readonly unit: string
  readonly config: MemCapConfig
  readonly command: string
  readonly args?: readonly string[]
}): string[]
