/** Type surface for `pool-profiles.mjs` consumed by `.mts` modules (extend when a typed caller needs more). */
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
