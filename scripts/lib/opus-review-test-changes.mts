/**
 * The changed tests/** side of an Opus seam review (scripts/opus-diff-review.mjs). Shards hold production diffs only,
 * but the R6 test-assertion dilution rule makes every shard verdict depend on the range's tests/** changes too, so both
 * verdict reuse paths (shard cache, delta re-review) must see them.
 */
import { createHash } from 'node:crypto'

/** Runs git in the reviewed repo and returns stdout; throws on a non-zero exit. */
type GitRunner = (args: string[]) => string

const TESTS_PATHSPEC = ':(top)tests'

/** SHA-256 over the (mode, blob id, status, path) records of every tests/** file changed in base..head. */
export function changedTestsDigest(git: GitRunner, base: string, head: string): string {
  const raw = git([
    'diff',
    '--raw',
    '--no-abbrev',
    '--no-renames',
    '-z',
    base,
    head,
    '--',
    TESTS_PATHSPEC,
  ])
  return createHash('sha256').update(raw).digest('hex')
}

/** Every tests/** path changed (added, edited or deleted) in base..head. */
export function changedTestFiles(git: GitRunner, base: string, head: string): string[] {
  return git(['diff', '--name-only', '--no-renames', '-z', base, head, '--', TESTS_PATHSPEC])
    .split('\0')
    .filter(Boolean)
}
