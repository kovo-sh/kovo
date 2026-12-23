/**
 * Forkable lab DB universes (`layer: runtime`, sandbox-lab only): a run's live DB is frozen once into a baseline
 * `S_0`, and a warm standby of isolated `S_0` copies is kept pre-minted in the background so a differential or
 * destructive probe checks one out without any engine round trip and can never write to the live run universe.
 *
 *   - Backend (`LabUniverseBackend`): `sqlite_tmpfs` snapshots the DB file with `VACUUM INTO` (a consistent
 *     transactional copy, run read-only against the source) into sibling files of the DB's own data dir, the per-run
 *     writable overlay `buildWritableDataOverlay` mounts (tmpfs unless volume-backed), and removes a fork's file set
 *     with `rm -f`. PostgreSQL never forks here: a Postgres universe forks whole cloned servers
 *     (`lab-fork-pg-route.ts`), so the pool answers it `engine_unforkable` like MySQL / MariaDB (no fork primitive),
 *     never a live-DB fallback.
 *   - A universe has one or more members: each member has its own forker and every fork is one atomic tuple of member
 *     forks (`createTupleForker`), index-aligned with the members.
 *   - Every engine statement is one container `exec` argv admitted by `assertSandboxRuleArgv` (role `lab`), through
 *     the DB plant's own runner and SQLite client ladder; fork paths / names are host-minted and hex-encoded into SQL.
 *   - `checkout` hands out a ready standby fork synchronously and queues its background refill; an empty standby
 *     answers `pool_exhausted`, and a failed refill rejects the ONE checkout that finds the standby drained with the
 *     engine's own error. Every checkout clears a failed refill and re-queues the missing mints cold, so one transient
 *     engine error never latches the run's pool shut (and nothing retries without a checkout). Every
 *     fork id is recorded before its mint starts, so teardown also drops an interrupted mint.
 *   - The background mints and drops keep adding and unlinking `S_0` / fork files in a data volume that a fork launch
 *     may be cloning: {@link isLabUniverseScratchFile} names those files for the clone (`lab-fork-volume-clone.ts`).
 *   - Teardown (`disposeRun`, `disposeAll`, a handle's `dispose`) drops every fork and `S_0` and rejects with every
 *     drop failure; `runEphemeralDestructive` drops its fork in `finally` whatever the probe does.
 */
import { randomBytes } from 'node:crypto'
import { posix } from 'node:path'
import { assertNever } from '../../../shared/run-status.ts'
import { sqlRunner } from './db-plant-sql-client.ts'
import type { DbConnection, DbPlantExecutor } from './db-plant.ts'
import type {
  LabUniverseBackend,
  LabUniverseEphemeralOutcome,
  LabUniverseForkBackend,
  LabUniverseForkHandle,
  LabUniverseForkOutcome,
  LabUniverseMembers,
  LabUniversePort,
  LabUniverseStartOutcome,
} from './lab-runner-types.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'

/**
 * The engine-level fork primitive one run's warm pool drives. `nextForkId` is synchronous so the pool records a fork's
 * id BEFORE its mint starts and teardown drops it even when the mint is interrupted.
 */
interface LabUniverseForker {
  readonly backend: LabUniverseForkBackend
  freeze(signal: AbortSignal): Promise<void>
  nextForkId(): string
  mint(forkId: string, signal: AbortSignal): Promise<DbConnection>
  drop(forkId: string, signal: AbortSignal): Promise<void>
  dropFrozen(signal: AbortSignal): Promise<void>
}

/** A SQL text literal carrying `text` hex-encoded (no caller byte reaches the SQL text verbatim). */
const sqliteTextLiteral = (text: string): string =>
  `CAST(X'${Buffer.from(text, 'utf8').toString('hex')}' AS TEXT)`

const mintFileId = (prefix: 'kovo-s0' | 'kovo-fork'): string =>
  `${prefix}-${randomBytes(8).toString('hex')}`

/** Whether `path` names a file of a host-minted ({@link mintFileId}) `S_0` / fork database: it or one of its journals. */
export const isLabUniverseScratchFile = (path: string): boolean =>
  // @syntactic-regex: wire-grammar Kovo's own `mintFileId` file names plus SQLite's fixed journal suffixes
  /^kovo-(?:s0|fork)-[0-9a-f]{16}\.sqlite(?:-wal|-shm|-journal)?$/.test(posix.basename(path))

type SqliteBackend = Extract<LabUniverseBackend, { kind: 'sqlite_tmpfs' }>

function createSqliteTmpfsForker(backend: SqliteBackend): LabUniverseForker {
  const { conn, exec } = backend
  const dir = posix.dirname(conn.file)
  const fileOf = (id: string): string => posix.join(dir, `${id}.sqlite`)
  const frozen = { ...conn, file: fileOf(mintFileId('kovo-s0')) }
  const fromLive = sqlRunner(conn, exec)
  const fromFrozen = sqlRunner(frozen, exec)
  const remove = async (file: string, signal: AbortSignal): Promise<void> => {
    const argv = [
      'exec',
      conn.container,
      'rm',
      '-f',
      '--',
      file,
      `${file}-wal`,
      `${file}-shm`,
      `${file}-journal`,
    ]
    assertSandboxRuleArgv(argv, 'lab')
    await exec.run(argv, signal)
  }
  return {
    backend: 'sqlite_tmpfs',
    async freeze(signal) {
      await fromLive(`VACUUM INTO ${sqliteTextLiteral(frozen.file)}`, 'read', signal)
    },
    nextForkId: () => mintFileId('kovo-fork'),
    async mint(forkId, signal) {
      const fork = { ...conn, file: fileOf(forkId) }
      await fromFrozen(`VACUUM INTO ${sqliteTextLiteral(fork.file)}`, 'read', signal)
      return fork
    },
    drop: (forkId, signal) => remove(fileOf(forkId), signal),
    dropFrozen: signal => remove(frozen.file, signal),
  }
}

function backendOf(conn: DbConnection, exec: DbPlantExecutor): LabUniverseBackend {
  switch (conn.engine) {
    case 'sqlite':
      return { kind: 'sqlite_tmpfs', conn, exec }
    case 'postgres':
    case 'mysql':
    case 'mariadb':
      return { kind: 'unforkable', engine: conn.engine }
    default:
      return assertNever(conn)
  }
}

/** One `LabUniverseForker` per universe member, driven as one atomic tuple (same id space as the pool). */
interface TupleForker {
  readonly backend: LabUniverseForkBackend
  freeze(signal: AbortSignal): Promise<void>
  nextForkId(): string
  mint(forkId: string, signal: AbortSignal): Promise<LabUniverseMembers>
  drop(forkId: string, signal: AbortSignal): Promise<void>
  dropFrozen(signal: AbortSignal): Promise<void>
}

const settleAll = async (
  steps: readonly (() => Promise<void>)[],
  message: string,
): Promise<void> => {
  const failures: unknown[] = []
  for (const step of steps) await step().catch((error: unknown) => failures.push(error))
  if (failures.length === 1) throw failures[0]
  if (failures.length > 1) throw new AggregateError(failures, message)
}

/**
 * Every member freezes, mints, and drops as one tuple: a tuple reaches the standby only once every member fork is
 * minted (a partial mint stays recorded under the tuple id, so teardown drops every member of it), and a drop tries
 * every member and rejects with each failure. The tuple id is its first member's fork id.
 */
function createTupleForker(
  members: readonly [LabUniverseForker, ...LabUniverseForker[]],
): TupleForker {
  const [head] = members
  if (members.some(member => member.backend !== head.backend))
    throw new Error('lab universe members must share one fork backend')
  const memberIds = new Map<string, readonly string[]>()
  const idsOf = (forkId: string): readonly string[] => {
    const ids = memberIds.get(forkId)
    if (ids === undefined) throw new Error(`lab universe fork ${forkId} was never minted`)
    return ids
  }
  return {
    backend: head.backend,
    async freeze(signal) {
      for (const member of members) await member.freeze(signal)
    },
    nextForkId() {
      const ids = members.map(member => member.nextForkId())
      const [forkId] = ids
      if (forkId === undefined) throw new Error('lab universe tuple has no members')
      memberIds.set(forkId, ids)
      return forkId
    },
    async mint(forkId, signal) {
      const ids = idsOf(forkId)
      const conns: DbConnection[] = []
      for (const [at, member] of members.entries())
        conns.push(await member.mint(ids[at] ?? '', signal))
      const [first, ...rest] = conns
      if (first === undefined) throw new Error('lab universe tuple has no members')
      return [first, ...rest]
    },
    async drop(forkId, signal) {
      const ids = idsOf(forkId)
      await settleAll(
        members.map((member, at) => () => member.drop(ids[at] ?? '', signal)),
        `lab universe fork ${forkId}: member drop(s) failed`,
      )
      memberIds.delete(forkId)
    },
    dropFrozen: signal =>
      settleAll(
        members.map(member => () => member.dropFrozen(signal)),
        'lab universe S_0: member drop(s) failed',
      ),
  }
}

/** Teardown runs after the run's own signal may have fired: drops are never cut short by it. */
const TEARDOWN_SIGNAL = new AbortController().signal

interface StandbyFork {
  readonly forkId: string
  readonly connections: LabUniverseMembers
}

/** One run's frozen `S_0` and its warm standby forks. */
class WarmUniversePool {
  private readonly standby: StandbyFork[] = []
  /** Every fork whose mint began and that is not yet dropped (standby, checked out, or interrupted). */
  private readonly minted = new Set<string>()
  private readonly stop = new AbortController()
  private readonly mintSignal: AbortSignal
  private refill: Promise<void> = Promise.resolve()
  /** Mints queued on `refill` and not yet settled: with the standby they make up the warm depth. */
  private pendingMints = 0
  private refillFailure: { readonly error: unknown } | null = null
  private disposal: Promise<void> | null = null
  /** The in-flight `S_0` freeze: teardown awaits it before removing `S_0`, so `rm` never races `VACUUM INTO`. */
  private freezing: Promise<void> | null = null
  /** Each fork drop in flight: a racing `dispose` / teardown awaits it instead of dropping the fork twice. */
  private readonly inFlightDrops = new Map<string, Promise<void>>()
  private readonly forker: TupleForker
  private readonly depth: number

  constructor(forker: TupleForker, depth: number, runSignal: AbortSignal) {
    this.forker = forker
    this.depth = depth
    this.mintSignal = AbortSignal.any([runSignal, this.stop.signal])
  }

  /** Freezes `S_0` and mints the full standby; rejects with the first engine failure. */
  async warm(): Promise<void> {
    this.freezing = this.forker.freeze(this.mintSignal)
    await this.freezing
    this.topUp()
    await this.refill
    if (this.refillFailure) throw this.refillFailure.error
  }

  checkout(): LabUniverseForkOutcome {
    if (this.disposal) return { kind: 'unsupported', reason: 'disposed' }
    const startedAt = performance.now()
    const ready = this.standby.shift()
    const failure = this.refillFailure
    this.refillFailure = null
    this.topUp()
    if (!ready) {
      if (failure)
        throw new Error(`lab universe standby refill failed (${this.forker.backend})`, {
          cause: failure.error,
        })
      return { kind: 'unsupported', reason: 'pool_exhausted' }
    }
    const handle = this.handleOf(ready)
    return {
      kind: 'forked',
      handle,
      checkoutMs: performance.now() - startedAt,
      backend: this.forker.backend,
    }
  }

  dispose(): Promise<void> {
    this.disposal ??= this.teardown()
    return this.disposal
  }

  private handleOf(fork: StandbyFork): LabUniverseForkHandle {
    let dropped: Promise<void> | null = null
    return {
      forkId: fork.forkId,
      backend: this.forker.backend,
      connections: fork.connections,
      dispose: () => {
        dropped ??= this.drop(fork.forkId)
        return dropped
      },
    }
  }

  /** Queue the mints the standby misses, counting the ones already queued. */
  private topUp(): void {
    while (this.standby.length + this.pendingMints < this.depth) {
      this.pendingMints++
      this.refill = this.refill.then(() => this.mintOne()).finally(() => void this.pendingMints--)
    }
  }

  private async mintOne(): Promise<void> {
    if (this.disposal || this.refillFailure) return
    const forkId = this.forker.nextForkId()
    this.minted.add(forkId)
    try {
      const connections = await this.forker.mint(forkId, this.mintSignal)
      if (!this.disposal) this.standby.push({ forkId, connections })
    } catch (error) {
      // Held for `warm` / the next checkout, which clears it and re-queues the mint; teardown still drops `forkId`.
      this.refillFailure = { error }
    }
  }

  /** Drops `forkId` once at a time; it leaves `minted` only after its drop succeeded, so teardown retries a failure. */
  private drop(forkId: string): Promise<void> {
    const inFlight = this.inFlightDrops.get(forkId)
    if (inFlight) return inFlight
    if (!this.minted.has(forkId)) return Promise.resolve()
    const dropping = this.forker
      .drop(forkId, TEARDOWN_SIGNAL)
      .then(() => void this.minted.delete(forkId))
      .finally(() => this.inFlightDrops.delete(forkId))
    this.inFlightDrops.set(forkId, dropping)
    return dropping
  }

  private async teardown(): Promise<void> {
    this.stop.abort()
    // The freeze rejects once aborted; its partial `S_0` files are still removed by `dropFrozen` below.
    await this.freezing?.catch(() => undefined)
    await this.refill
    this.standby.length = 0
    const failures: unknown[] = []
    for (const forkId of [...this.minted])
      await this.drop(forkId).catch((error: unknown) => failures.push(error))
    await this.forker.dropFrozen(TEARDOWN_SIGNAL).catch((error: unknown) => failures.push(error))
    if (failures.length > 0)
      throw new AggregateError(failures, `lab universe teardown: ${failures.length} drop(s) failed`)
  }
}

type RunUniverse =
  | { readonly kind: 'unforkable' }
  | { readonly kind: 'forkable'; readonly pool: WarmUniversePool }

/** The runner's run-scoped universes; `standby` is the warm depth each run keeps (`LAB_UNIVERSE_WARM_STANDBY_FORKS`). */
export function createLabUniversePort(options: { readonly standby: number }): LabUniversePort {
  const { standby } = options
  if (!Number.isInteger(standby) || standby < 1)
    throw new Error(`lab universe standby must be a positive integer (got ${standby})`)
  const runs = new Map<string, RunUniverse>()

  const disposeRun = async (runId: string): Promise<void> => {
    const universe = runs.get(runId)
    if (!universe) return
    try {
      if (universe.kind === 'forkable') await universe.pool.dispose()
    } finally {
      runs.delete(runId)
    }
  }

  const checkout = (runId: string): LabUniverseForkOutcome => {
    const universe = runs.get(runId)
    if (!universe) return { kind: 'unsupported', reason: 'not_started' }
    switch (universe.kind) {
      case 'unforkable':
        return { kind: 'unsupported', reason: 'engine_unforkable' }
      case 'forkable':
        return universe.pool.checkout()
      default:
        return assertNever(universe)
    }
  }

  return {
    async start(runId, members, exec, signal): Promise<LabUniverseStartOutcome> {
      if (runs.has(runId)) throw new Error(`lab universe already started for run ${runId}`)
      const memberForkers: LabUniverseForker[] = []
      for (const conn of members) {
        const backend = backendOf(conn, exec)
        if (backend.kind === 'unforkable') {
          runs.set(runId, { kind: 'unforkable' })
          return { kind: 'unsupported', reason: 'engine_unforkable' }
        }
        memberForkers.push(createSqliteTmpfsForker(backend))
      }
      const [first, ...rest] = memberForkers
      if (first === undefined) throw new Error(`lab universe for run ${runId} has no members`)
      const forker = createTupleForker([first, ...rest])
      const pool = new WarmUniversePool(forker, standby, signal)
      runs.set(runId, { kind: 'forkable', pool })
      try {
        await pool.warm()
      } catch (error) {
        await disposeRun(runId).catch((teardown: unknown) => {
          throw new AggregateError(
            [error, teardown],
            `lab universe start failed (${forker.backend})`,
          )
        })
        throw error
      }
      return { kind: 'warm', backend: forker.backend, standby }
    },
    checkout,
    async runEphemeralDestructive<T>(
      runId: string,
      probe: (handle: LabUniverseForkHandle) => Promise<T>,
    ): Promise<LabUniverseEphemeralOutcome<T>> {
      const outcome = checkout(runId)
      if (outcome.kind === 'unsupported') return outcome
      let value: T
      try {
        value = await probe(outcome.handle)
      } catch (error) {
        await outcome.handle.dispose().catch((teardown: unknown) => {
          throw new AggregateError(
            [error, teardown],
            'ephemeral fork probe and teardown both failed',
          )
        })
        throw error
      }
      await outcome.handle.dispose()
      return { kind: 'ran', value, backend: outcome.backend, checkoutMs: outcome.checkoutMs }
    },
    disposeRun,
    async disposeAll() {
      const settled = await Promise.allSettled([...runs.keys()].map(disposeRun))
      const failures = settled.flatMap(result =>
        result.status === 'rejected' ? [result.reason] : [],
      )
      if (failures.length > 0)
        throw new AggregateError(
          failures,
          `lab universe disposeAll: ${failures.length} run(s) failed teardown`,
        )
    },
  }
}
