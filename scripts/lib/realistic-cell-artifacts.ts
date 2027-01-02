/**
 * File names of one realistic-bench cell, shared by the writer (`scripts/benchmark-realistic.ts`) and its readers
 * (the smoke battery), so a mode change can never leave a reader on the old name. Kept free of engine imports.
 */
import { join } from 'node:path'
import type { BenchMode } from '../../benchmarks/realistic-bench/lib/types.ts'

export function cellSlug(app: string, seed: number, mode: BenchMode): string {
  return `${app}-seed${seed}-${mode}`
}

export function realisticArtifactPaths(
  outDir: string,
  slug: string,
): { jsonPath: string; mdPath: string; metaPath: string } {
  return {
    jsonPath: join(outDir, `${slug}.json`),
    mdPath: join(outDir, `${slug}.md`),
    metaPath: join(outDir, `${slug}.meta.json`),
  }
}
