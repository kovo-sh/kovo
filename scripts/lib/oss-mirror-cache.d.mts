/** Type surface for `oss-mirror-cache.mjs` consumed by `.mts` modules (extend when a typed caller needs more). */
export declare class MirrorSpecError extends Error {}
export declare function resolveTargetMirror(dir: unknown, opts?: { readonly cwd?: string }): string
