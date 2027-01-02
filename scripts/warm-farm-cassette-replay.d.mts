/** Type surface for `warm-farm-cassette-replay.mjs` consumed by `.mts` / `.ts` modules (extend when a typed caller needs more). */
export declare const PACK_SCHEMA: string
export declare function main(
  argv?: readonly string[],
  deps?: Record<string, unknown>,
): Promise<number>
export declare function resolvePackCassette(
  packDir: string,
  target: string,
  files: readonly string[],
): string
export declare function buildScanArgv(step: {
  readonly farmScript: string
  readonly farmDir: string
  readonly kovoRepo: string | null
  readonly dataDir: string
  readonly scanOutDir: string
  readonly target: string
  readonly reset: boolean
  readonly envPairs?: readonly string[]
}): string[]
