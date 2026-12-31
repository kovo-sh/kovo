/**
 * Which `tests/mjs-suites-shard-<k>.test.ts` runs which `.test.mjs` file: the shard files (tests/helpers/mjs-suite-run.ts)
 * run their share, and the test selector (test-impact-graph.ts) gives each shard an import edge to it, so a change below a
 * `.test.mjs` file selects its shard. Files are found by walking `tests/`, never listed. To add a shard, copy a shard file
 * to the next index and raise the count (`tests/test-impact-opaque.test.ts` pins that they agree).
 *
 * A suite with a case that macOS cannot run says so itself, in a header line `// @linux-only: <reason>`. All of those run in
 * `tests/mjs-suites-linux-<k>.test.ts` and in no other file: the merge gate tries a file on a Mac first, and one case that fails or is
 * left out there makes a Linux machine run the whole file again.
 */
import { createHash } from 'node:crypto'
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'

const SHARD_FILE = /^tests\/mjs-suites-(shard|linux)-(0|[1-9][0-9]*)\.test\.ts$/
/** How many files run each kind: `linux` the suites with a `@linux-only` line, `shard` all others. */
export const MJS_SHARD_COUNTS = { shard: 20, linux: 3 } as const
export type MjsShardKind = keyof typeof MJS_SHARD_COUNTS

/** Every `.test.mjs` file under `<root>/tests`, repo-relative and sorted. */
export const mjsSuites = (root: string): string[] =>
  readdirSync(join(root, 'tests'), { recursive: true, encoding: 'utf8' })
    .filter(f => f.endsWith('.test.mjs'))
    .map(f => `tests/${f}`)
    .sort()

/** Which suites a repo-relative shard file runs, null for any other file. */
export function mjsShard(file: string): { kind: MjsShardKind; index: number } | null {
  const m = SHARD_FILE.exec(file)
  return m === null ? null : { kind: m[1] as MjsShardKind, index: Number(m[2]) }
}

/** Why the suite `file` needs Linux, null when it does not say so. Throws for a `@linux-only` line without a reason. */
export function linuxOnlyReason(root: string, file: string): string | null {
  const line = /^\/\/ *@linux-only\b.*$/m.exec(readFileSync(join(root, file), 'utf8'))?.[0]
  if (line === undefined) return null
  const reason = /^\/\/ @linux-only: (\S.*)$/.exec(line)?.[1]
  if (reason === undefined)
    throw new Error(`${file}: "${line}" gives no reason. Write \`// @linux-only: <reason>\``)
  return reason
}

/** The `.test.mjs` files the shard file `file` runs; none for any other file. */
export function mjsSuitesOfShard(root: string, file: string): string[] {
  const shard = mjsShard(file)
  if (shard === null) return []
  const count = MJS_SHARD_COUNTS[shard.kind]
  return mjsSuites(root).filter(
    f =>
      (linuxOnlyReason(root, f) === null ? 'shard' : 'linux') === shard.kind &&
      createHash('sha256').update(f).digest().readUInt32BE(0) % count === shard.index,
  )
}
