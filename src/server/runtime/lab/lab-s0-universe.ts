/**
 * What a run's frozen `S_0` is made of (`layer: runtime`): SQL databases, opaque sibling state (volumes and root file
 * systems copied without a database driver), or both. SQL is an optional part, so a stack without a SQL database has a
 * state of its own instead of a refusal. Pure: no engine call, no file read.
 */
import { createHash } from 'node:crypto'
import { z } from 'zod'
import { assertNever } from '../../../shared/run-status.ts'
import type { DbConnection } from './db-plant.ts'
import type { LabDbGap } from './lab-db-anchor.ts'
import type { LabUniverseMembers } from './lab-runner-types.ts'

/** Mints a {@link Sha256Hex}: lower case only, since two spellings of one digest would seal as two states. */
export const sha256HexDigest = z.hash('sha256').lowercase().brand<'Sha256Hex'>()
export type Sha256Hex = z.infer<typeof sha256HexDigest>

/** A universe's SQL databases: at least one. */
export type NonEmptySqlMembers = LabUniverseMembers

/** SQL databases, server databases and SQLite files in any mix, beside every database known to be left out of them (never dropped: it refuses whole-lab reads). */
export interface ForkSqlMembers {
  readonly connections: NonEmptySqlMembers
  readonly gaps: readonly LabDbGap[]
}

/** The SQL part of a fork universe; `none` is a stack without a SQL database, never an unread one. */
export type ForkSqlState = { readonly kind: 'none' } | ({ readonly kind: 'sql' } & ForkSqlMembers)

/** The state of `connections`, whatever engines they mix; with none of them read, a gap is no stack without a database. */
export function forkSqlStateOf(
  connections: readonly DbConnection[],
  gaps: readonly LabDbGap[],
): ForkSqlState {
  const [first, ...rest] = connections
  if (first !== undefined) return { kind: 'sql', connections: [first, ...rest], gaps }
  if (gaps.length === 0) return { kind: 'none' }
  throw new Error(`lab fork: ${gaps.length} database(s) left out and none read`)
}

/**
 * How a fork's state was forked; `opaque_s0` and `hybrid_sql_opaque` carry opaque siblings, alone or beside SQL databases,
 * and a `gate_copy` is the lab copy gate's (`lab-fork-adapter-installed.ts`).
 */
export type LabForkBackend =
  | 'sqlite_s0'
  | 'cloned_server'
  | 'opaque_s0'
  | 'hybrid_sql_opaque'
  | 'gate_copy'

/** The digest of a frozen `S_0`, minted from the frozen copies; each arm names exactly the parts it covers. */
export type FrozenStateDigest =
  | { readonly kind: 'sql_only'; readonly sqlDigest: Sha256Hex }
  | { readonly kind: 'opaque_only'; readonly manifestDigest: Sha256Hex }
  | {
      readonly kind: 'sql_and_opaque'
      readonly sqlDigest: Sha256Hex
      readonly manifestDigest: Sha256Hex
    }

/** The parts of `digest` in a fixed order, led by its kind: equal hashes in different arms never collide. */
function digestParts(digest: FrozenStateDigest): readonly string[] {
  switch (digest.kind) {
    case 'sql_only':
      return [digest.kind, digest.sqlDigest]
    case 'opaque_only':
      return [digest.kind, digest.manifestDigest]
    case 'sql_and_opaque':
      return [digest.kind, digest.sqlDigest, digest.manifestDigest]
    default:
      return assertNever(digest)
  }
}

/** The hash of `parts`, spelled as JSON so that no two lists of them read the same. */
export const sha256OfParts = (parts: readonly unknown[]): Sha256Hex =>
  sha256HexDigest.parse(createHash('sha256').update(JSON.stringify(parts), 'utf8').digest('hex'))

/** One hash that binds a template to the whole of its frozen `S_0`. */
export const hashFrozenStateDigest = (digest: FrozenStateDigest): Sha256Hex =>
  sha256OfParts(digestParts(digest))
