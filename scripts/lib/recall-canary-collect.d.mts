/** Type surface for `recall-canary-collect.mjs` consumed by `.mts` modules (extend when a typed caller needs more). */
import type { DataDirSnapshot } from './data-dir-snapshot.mts'

export declare const codeOrNull: (v: unknown) => string | null
export declare function lastJsonLine(text: unknown): unknown
export declare function snapshotPreflightDataDir(
  sourceDir: string,
  scratchRoot: string,
): DataDirSnapshot
