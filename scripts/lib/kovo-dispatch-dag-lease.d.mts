/** Type surface for `kovo-dispatch-dag-lease.mjs` consumed by `.mts` modules (extend when a typed caller needs more). */
export declare function orderingEdges(n: {
  readonly dependsOn: readonly string[]
  readonly leaseWait?: readonly string[]
}): string[]
export declare function orderConcurrentLeases<N extends { readonly id: string }>(
  nodes: readonly N[],
  UsageError?: new (message: string) => Error,
): N[]
