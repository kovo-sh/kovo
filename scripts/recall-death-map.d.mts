/** Type surface for `recall-death-map.mjs` consumed by `.mts` / `.ts` modules (extend when a typed caller needs more). */
export declare const SQLITE_NAME: string
export declare class UsageError extends Error {}
export declare function sanitizeCode(value: string): string
export declare function sanitizeCode(value: unknown): string | null
export declare function discoverSqlite(root: string): {
  found: { target: string; path: string }[]
  truncated: boolean
  depthCappedDirs: number
  unreadableDirs: number
}
export declare function buildReport(opts: { runsDir: string }): Promise<{
  targets: {
    confirmed: number | null
    heldOut: boolean
    top3Rejections: { reasonCode: string; count: number }[]
  }[]
}>
