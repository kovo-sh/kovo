/** Type surface for `oss-mirror-cache.mjs` consumed by `.mts` modules (extend when a typed caller needs more). */
export declare class MirrorSpecError extends Error {}
export declare function resolveTargetMirror(dir: unknown, opts?: { readonly cwd?: string }): string
export interface MirrorSpec {
  readonly url: string
  readonly sha: string
  readonly slug: string
}
export declare const MIRROR_ENV: string
export declare function parseMirrorSpec(spec: unknown): MirrorSpec
export declare function mirrorDirExpr(spec: Pick<MirrorSpec, 'slug' | 'sha'>): string
export declare function buildMirrorHydrateScript(spec: MirrorSpec): string
