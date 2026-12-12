/** Type surface for `pool-profiles.mjs` consumed by `.mts` modules (extend when a typed caller needs more). */
export interface DefaultPoolNode {
  readonly name: string
  readonly host?: string
  readonly local: boolean
  readonly interactive: boolean
}
export declare const DEFAULT_POOL: readonly DefaultPoolNode[]
export declare function leaseTtlMs(jobKind: unknown): number
