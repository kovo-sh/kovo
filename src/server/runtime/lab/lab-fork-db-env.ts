/**
 * A fork's DB env and live-DB selection (`layer: runtime`, read by `lab-fork-coordinator.ts` and its adapters):
 * {@link rewriteForkDbEnv} redirects the primary from every live DB to its fork, failing closed whenever any env value
 * could still reach a live DB; {@link selectForkDbConnections} picks the live DBs a fork redirects; and
 * {@link pgClonedServerLaunch} decides a cloned-server fork's env over its real (live -> clone) pairs.
 */
import { posix } from 'node:path'
import { assertNever } from '../../../shared/run-status.ts'
import type { DbConnection } from './db-plant.ts'
import { isClonedServerEngine } from './lab-fork-cloned-server-contracts.ts'
import { pgForkConnections } from './lab-fork-pg-route.ts'
import type { ForkIsolation } from './lab-fork-cloned-server-isolation.ts'
import { forkDbPairs } from './lab-fork-universe-discovery.ts'
import type { LabPrimaryData, LabPrimaryVolume } from './lab-runner-base.ts'
import type { LabUniverseMembers } from './lab-runner-types.ts'
import type { ForkDbCandidates } from './lab-fork-private-sqlite.ts'
import type { ForkSqlState } from './lab-s0-universe.ts'

export type LabForkDbEnvRefusal = 'db_env_unrewritable' | 'sqlite_tmpfs_unshareable'

/**
 * Attach mode: the primary's SQLite fork snapshot was streamed to a private host dir the fork mounts at `mountDir`.
 * `liveDir` says whether the live file's directory is the fork's own (`fork_private`: no primary mount covers it, so
 * the fork's `-wal` / `-shm` / `-journal` siblings land in the fork's own rootfs) or a mount shared with the live
 * primary (`shared_mount`): only a `fork_private` dir admits {@link LabForkDbEnvRewrite} `exact_file_mount`.
 */
export type LabForkSqliteHostStaged = {
  readonly kind: 'host_staged'
  readonly mountDir: string
  readonly liveDir: 'fork_private' | 'shared_mount'
}

export type LabForkDbEnvRewrite =
  | {
      readonly kind: 'rewritten'
      readonly env: Record<string, string>
      readonly extraEnv: Record<string, string>
      /** Env keys whose value now names the fork instead of the live DB. */
      readonly keys: readonly string[]
    }
  /**
   * Attach mode, code-configured SQLite (no env value names the live file): the env stays verbatim and the staged
   * fork file is bind-mounted at exactly `targetFile` (the live path) inside the fork container.
   */
  | {
      readonly kind: 'exact_file_mount'
      readonly env: Record<string, string>
      readonly extraEnv: Record<string, string>
      readonly targetFile: string
    }
  /**
   * Booted lab, SQLite on the primary's named data volume (env- or code-configured): the env stays verbatim and the
   * fork mounts its own copy of `volume` instead of it (`lab-fork-sqlite-s0.ts`), with `S_0` at `liveFile` and none of
   * the live file's journals.
   */
  | {
      readonly kind: 'exact_volume_clone'
      readonly env: Record<string, string>
      readonly extraEnv: Record<string, string>
      readonly volume: LabPrimaryVolume
      readonly liveFile: string
    }
  /** Attach mode, SQLite on a volume of a sibling: the env stays verbatim, and the sibling's clone holds its own copy. */
  | {
      readonly kind: 'sibling_volume_clone'
      readonly env: Record<string, string>
      readonly extraEnv: Record<string, string>
      readonly sibling: LabForkSqliteSiblingVolume
      readonly liveFile: string
    }
  /**
   * Server engines: the env stays verbatim; the fork runs on its own `--internal` bridge where a clone of each live server
   * answers that server's names (`lab-fork-pg-route.ts`).
   */
  | {
      readonly kind: 'cloned_server'
      readonly env: Record<string, string>
      readonly extraEnv: Record<string, string>
    }
  | { readonly kind: 'refused'; readonly reason: LabForkDbEnvRefusal }

/** What a fork launches with: a rewrite that was not refused, or a primary without a database, its env verbatim. */
export type LabForkDbEnvLaunch =
  | Exclude<LabForkDbEnvRewrite, { readonly kind: 'refused' }>
  | {
      readonly kind: 'no_database'
      readonly env: Record<string, string>
      readonly extraEnv: Record<string, string>
    }

/** Booted lab: each fork of the primary's volume-backed SQLite gets its own clone of `volume`. */
export type LabForkSqliteVolumeClone = {
  readonly kind: 'volume_clone'
  readonly volume: LabPrimaryVolume
}

/** Attach mode: the live SQLite file is on writable volume `volumeName`, mounted at `dataDir` of the primary's sibling `container`. */
export interface LabForkSqliteSiblingVolume {
  readonly kind: 'sibling_volume'
  readonly container: { readonly name: string; readonly id: string }
  readonly volumeName: string
  readonly dataDir: string
}

/** One live DB and what replaces it in a fork (index-aligned members of one universe tuple). */
export interface LabForkDbPair {
  readonly live: DbConnection
  readonly fork: DbConnection
}

export const REFUSED_UNREWRITABLE = { kind: 'refused', reason: 'db_env_unrewritable' } as const

/** Absolute, normalized, strictly inside `dir`, and safe as one `--mount` / argv path. */
const fileUnder = (file: string, dir: string): boolean => {
  const root = posix.normalize(dir)
  return (
    posix.isAbsolute(file) &&
    posix.normalize(file) === file &&
    file.startsWith(root.endsWith('/') ? root : `${root}/`) &&
    !file.includes(',') &&
    !file.includes('"')
  )
}

/** Separators of URL / DSN syntax: a token between two of them is one path / connection component. */
const DSN_SEPARATORS = '/;=&?:@,\'" \t\n\r'

const decodeOrNull = (text: string): string | null => {
  try {
    return decodeURIComponent(text)
  } catch {
    return null // a malformed `%` escape: the component cannot be attested, so it fails closed below
  }
}

/** Whether an un-decoded value carries `name` as one whole URL / DSN component (fails closed: any position counts). */
function carriesComponent(value: string, name: string): boolean {
  let token = ''
  for (const c of `${value} `) {
    if (!DSN_SEPARATORS.includes(c)) {
      token += c
      continue
    }
    if (token === name || decodeOrNull(token) === name) return true
    token = ''
  }
  return false
}

type SqliteEnvValue =
  | { readonly kind: 'unchanged' }
  | { readonly kind: 'rewritten'; readonly value: string }
  | { readonly kind: 'refused' }

/**
 * Redirect the primary from every live DB to its fork, failing closed whenever any env value could still reach a live
 * DB. Server engines (every pair, both sides one engine): the env stays verbatim (`cloned_server`: the launch isolates the fork
 * on its own bridge with a clone of every live server). SQLite (exactly one pair): a
 * booted primary's volume-backed file is `exact_volume_clone` (env verbatim, per-fork volume), and one on a sibling's volume
 * `sibling_volume_clone` (env verbatim, the sibling's clone holds it); attach mode rewrites
 * into a named-volume data dir the fork mounts too, or a host-staged dir ({@link LabForkSqliteHostStaged}); every
 * occurrence of the live file path names the fork file, and a value still naming the live file is refused.
 * Zero rewrites: refused.
 */
export function rewriteForkDbEnv(input: {
  readonly env: Readonly<Record<string, string>>
  readonly extraEnv: Readonly<Record<string, string>>
  readonly pairs: readonly [LabForkDbPair, ...LabForkDbPair[]]
  readonly primaryData:
    | LabPrimaryData
    | LabForkSqliteHostStaged
    | LabForkSqliteVolumeClone
    | LabForkSqliteSiblingVolume
  readonly primaryContainer: { readonly name: string; readonly id: string }
}): LabForkDbEnvRewrite {
  const [{ live, fork }] = input.pairs
  let rewrite: (value: string) => SqliteEnvValue
  switch (live.engine) {
    case 'postgres':
    case 'mysql':
    case 'mariadb':
      return input.pairs.every(p => isClonedServerEngine(p.live) && p.live.engine === p.fork.engine)
        ? { kind: 'cloned_server', env: { ...input.env }, extraEnv: { ...input.extraEnv } }
        : REFUSED_UNREWRITABLE
    case 'sqlite': {
      if (input.pairs.length !== 1 || fork.engine !== 'sqlite') return REFUSED_UNREWRITABLE
      const data = input.primaryData
      const isIn = (c: { readonly name: string; readonly id: string }): boolean =>
        live.container === c.name || live.container === c.id
      const inPrimary = isIn(input.primaryContainer)
      if (data.kind === 'sibling_volume')
        return !inPrimary && isIn(data.container) && fileUnder(live.file, data.dataDir)
          ? {
              kind: 'sibling_volume_clone',
              env: { ...input.env },
              extraEnv: { ...input.extraEnv },
              sibling: data,
              liveFile: live.file,
            }
          : { kind: 'refused', reason: 'sqlite_tmpfs_unshareable' }
      const forkDir = posix.dirname(fork.file)
      if (data.kind === 'volume_clone')
        return inPrimary &&
          fileUnder(live.file, data.volume.dataDir) &&
          fileUnder(fork.file, data.volume.dataDir) &&
          forkDir === posix.dirname(live.file) &&
          fork.file !== live.file
          ? {
              kind: 'exact_volume_clone',
              env: { ...input.env },
              extraEnv: { ...input.extraEnv },
              volume: data.volume,
              liveFile: live.file,
            }
          : { kind: 'refused', reason: 'sqlite_tmpfs_unshareable' }
      const shared =
        (data.kind === 'volume' && forkDir === posix.normalize(data.dataDir)) ||
        (data.kind === 'host_staged' && forkDir === data.mountDir)
      if (!inPrimary || !shared) return { kind: 'refused', reason: 'sqlite_tmpfs_unshareable' }
      const liveName = posix.basename(live.file)
      rewrite = value => {
        const next = value.replaceAll(live.file, fork.file)
        if (carriesComponent(next, liveName)) return { kind: 'refused' }
        return next === value ? { kind: 'unchanged' } : { kind: 'rewritten', value: next }
      }
      break
    }
    default:
      return assertNever(live)
  }
  const keys: string[] = []
  let refused = false
  const apply = (map: Readonly<Record<string, string>>): Record<string, string> =>
    Object.fromEntries(
      Object.entries(map).map(([key, value]) => {
        const next = rewrite(value)
        switch (next.kind) {
          case 'unchanged':
            return [key, value]
          case 'rewritten':
            keys.push(key)
            return [key, next.value]
          case 'refused':
            refused = true
            return [key, value]
          default:
            return assertNever(next)
        }
      }),
    )
  const env = apply(input.env)
  const extraEnv = apply(input.extraEnv)
  if (refused) return REFUSED_UNREWRITABLE
  if (keys.length > 0) return { kind: 'rewritten', env, extraEnv, keys }
  // No env value names the live DB: only a host-staged SQLite file whose directory is the fork's own can still be
  // redirected (bind-mounted at the exact live path); anything else could leave the fork on the live DB.
  const data = input.primaryData
  if (
    live.engine === 'sqlite' &&
    data.kind === 'host_staged' &&
    data.liveDir === 'fork_private' &&
    posix.dirname(live.file) !== live.file &&
    fileUnder(live.file, '/')
  )
    return { kind: 'exact_file_mount', env, extraEnv, targetFile: live.file }
  return REFUSED_UNREWRITABLE
}

export type LabForkDbSelection =
  | { readonly kind: 'selected'; readonly sql: ForkSqlState }
  | { readonly kind: 'unavailable'; readonly reason: 'db_connections_ambiguous' }

/**
 * The live DBs a fork redirects: none when none was discovered, a single discovered DB, else every discovered DB when
 * all are server engines (each server is cloned whole, so whichever database a client names is the fork's own; no env
 * value is ever read to choose). A SQLite DB among several (a code-configured SQLite file is reachable without any
 * env value) or a repeated `(server, database)` is ambiguous. Beside a server, the adapters first leave out each SQLite
 * file private to a sibling or to the primary (`lab-fork-private-sqlite.ts`), and `gaps` names those a
 * whole-lab read of the fork must refuse for.
 */
export function selectForkDbConnections({ conns, gaps }: ForkDbCandidates): LabForkDbSelection {
  const [first, ...rest] = conns
  if (first === undefined)
    return gaps.length === 0
      ? { kind: 'selected', sql: { kind: 'none' } }
      : { kind: 'unavailable', reason: 'db_connections_ambiguous' }
  if (rest.length === 0)
    return { kind: 'selected', sql: { kind: 'sql', connections: [first], gaps } }
  const keys = new Set<string>()
  for (const conn of conns) {
    if (!isClonedServerEngine(conn))
      return { kind: 'unavailable', reason: 'db_connections_ambiguous' }
    keys.add(JSON.stringify([conn.container, conn.database]))
  }
  return keys.size === conns.length
    ? { kind: 'selected', sql: { kind: 'sql', connections: [first, ...rest], gaps } }
    : { kind: 'unavailable', reason: 'db_connections_ambiguous' }
}

/**
 * A cloned-server fork's launch env and DB connections: {@link rewriteForkDbEnv} decided over the fork's REAL pairs
 * (each live database -> the same database on its server's clone), which keeps the env verbatim; any other answer is
 * an invariant break and throws (the caller tears the fork down).
 */
export function pgClonedServerLaunch(input: {
  readonly env: Readonly<Record<string, string>>
  readonly extraEnv: Readonly<Record<string, string>>
  readonly primaryContainer: { readonly name: string; readonly id: string }
  readonly live: LabUniverseMembers
  readonly isolation: Pick<ForkIsolation, 'clones'>
}): {
  readonly rewrite: Extract<LabForkDbEnvLaunch, { kind: 'cloned_server' }>
  readonly connections: LabUniverseMembers
} {
  const connections = pgForkConnections(input.live, input.isolation)
  const pairs = forkDbPairs(input.live, connections)
  const rewrite = rewriteForkDbEnv({ ...input, pairs, primaryData: { kind: 'none' } })
  if (rewrite.kind !== 'cloned_server')
    throw new Error(`lab fork: a cloned-server fork's env rewrite is ${rewrite.kind}`)
  return { rewrite, connections }
}
