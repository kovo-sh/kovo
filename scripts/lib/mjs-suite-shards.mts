/**
 * Which `tests/mjs-suites-shard-<k>.test.ts` runs which `.test.mjs` file: the shard files (tests/helpers/mjs-suite-run.ts)
 * run their share, and the test selector (test-impact-graph.ts) gives each shard an import edge to it, so a change below a
 * `.test.mjs` file selects its shard. Files are found by walking `tests/`, never listed. To add a shard, copy a shard file
 * to the next index and raise the count (`tests/test-impact-opaque.test.ts` pins that they agree).
 */
import { createHash } from 'node:crypto'
import { readdirSync } from 'node:fs'
import { join } from 'node:path'

const SHARD_FILE = /^tests\/mjs-suites-shard-(0|[1-9][0-9]*)\.test\.ts$/
export const MJS_SHARD_COUNT = 12

/** Every `.test.mjs` file under `<root>/tests`, repo-relative and sorted. */
export const mjsSuites = (root: string): string[] =>
  readdirSync(join(root, 'tests'), { recursive: true, encoding: 'utf8' })
    .filter(f => f.endsWith('.test.mjs'))
    .map(f => `tests/${f}`)
    .sort()

/** The shard index of a repo-relative shard file, null for any other file. */
export function mjsShardIndex(file: string): number | null {
  const k = SHARD_FILE.exec(file)?.[1]
  return k === undefined ? null : Number(k)
}

/** The `.test.mjs` files the shard file `file` runs; none for any other file. */
export function mjsSuitesOfShard(root: string, file: string): string[] {
  const shard = mjsShardIndex(file)
  if (shard === null) return []
  return mjsSuites(root).filter(
    f => createHash('sha256').update(f).digest().readUInt32BE(0) % MJS_SHARD_COUNT === shard,
  )
}
