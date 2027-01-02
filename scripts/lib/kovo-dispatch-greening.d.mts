/** Type surface for `kovo-dispatch-greening.mjs` consumed by `.mts` modules (extend when a typed caller needs more). */
export declare function leaseGlobsOverlap(a: string, b: string): boolean
export declare function leaseOverlapMatcher(globs: readonly string[]): (glob: string) => boolean
export declare function fileInLease(file: string, lease: readonly string[]): boolean
