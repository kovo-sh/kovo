/**
 * Forkable lab DB universes (`layer: runtime`, sandbox-lab only): a run's live DB is frozen once into a baseline
 * `S_0`, and a warm standby of isolated `S_0` copies is kept pre-minted in the background so a differential or
 * destructive probe checks one out without any engine round trip and can never write to the live run universe.
 *
 *   - Backends (`LabUniverseBackend`): `postgres_template` clones databases on the lab server
 *     (`db-plant-template-fork.ts`); `sqlite_tmpfs` snapshots the DB file with `VACUUM INTO` (a consistent
 *     transactional copy, run read-only against the source) into sibling files of the DB's own data dir, the per-run
 *     writable overlay `buildWritableDataOverlay` mounts (tmpfs unless volume-backed), and removes a fork's file set
 *     with `rm -f`. MySQL / MariaDB have no fork primitive: `engine_unforkable`, never a live-DB fallback.
 *   - Every engine statement is one container `exec` argv admitted by `assertSandboxRuleArgv` (role `lab`), through
 *     the DB plant's own runner and SQLite client ladder; fork paths / names are host-minted and hex-encoded into SQL.
 *   - `checkout` hands out a ready standby fork synchronously and queues one background refill; an empty standby
 *     answers `pool_exhausted`, and a failed refill rejects the checkout that finds the standby drained with the
 *     engine's own error. Every fork id is recorded before its mint starts, so teardown also drops an interrupted mint.
 *   - Teardown (`disposeRun`, `disposeAll`, a handle's `dispose`) drops every fork and `S_0` and rejects with every
 *     drop failure; `runEphemeralDestructive` drops its fork in `finally` whatever the probe does.
 */
import { randomBytes } from 'node:crypto'
import { posix } from 'node:path'
import { assertNever } from '../../../shared/run-status.ts'
import { type DbConnection, type DbPlantExecutor, sqlRunner } from './db-plant.ts'
import { createPostgresTemplateForker, type LabUniverseForker } from './db-plant-template-fork.ts'
import type {
  LabUniverseBackend,
  LabUniverseEphemeralOutcome,
  LabUniverseForkHandle,
  LabUniverseForkOutcome,
  LabUniversePort,
  LabUniverseStartOutcome,
} from './lab-runner-types.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'

/** A SQL text literal carrying `text` hex-encoded (no caller byte reaches the SQL text verbatim). */
const sqliteTextLiteral = (text: string): string =>
  `CAST(X'${Buffer.from(text, 'utf8').toString('hex')}' AS TEXT)`

const mintFileId = (prefix: 'kovo-s0' | 'kovo-fork'): string =>
  `${prefix}-${randomBytes(8).toString('hex')}`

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
      return { kind: 'postgres_template', conn: { ...conn, engine: 'postgres' }, exec }
    case 'mysql':
    case 'mariadb':
      return { kind: 'unforkable', engine: conn.engine }
    default:
      return assertNever(conn)
  }
}

/** Teardown runs after the run's own signal may have fired: drops are never cut short by it. */
const TEARDOWN_SIGNAL = new AbortController().signal

interface StandbyFork {
  readonly forkId: string
  readonly connection: DbConnection
}

/** One run's frozen `S_0` and its warm standby forks. */
class WarmUniversePool {
  private readonly standby: StandbyFork[] = []
  /** Every fork whose mint began and that is not yet dropped (standby, checked out, or interrupted). */
  private readonly minted = new Set<string>()
  private readonly stop = new AbortController()
  private readonly mintSignal: AbortSignal
  private refill: Promise<void> = Promise.resolve()
  private refillFailure: { readonly error: unknown } | null = null
  private disposal: Promise<void> | null = null
  private readonly forker: LabUniverseForker
  private readonly depth: number

  constructor(forker: LabUniverseForker, depth: number, runSignal: AbortSignal) {
    this.forker = forker
    this.depth = depth
    this.mintSignal = AbortSignal.any([runSignal, this.stop.signal])
  }

  /** Freezes `S_0` and mints the full standby; rejects with the first engine failure. */
  async warm(): Promise<void> {
    await this.forker.freeze(this.mintSignal)
    for (let at = 0; at < this.depth; at++) this.queueMint()
    await this.refill
    if (this.refillFailure) throw this.refillFailure.error
  }

  checkout(): LabUniverseForkOutcome {
    if (this.disposal) return { kind: 'unsupported', reason: 'disposed' }
    const startedAt = performance.now()
    const ready = this.standby.shift()
    if (!ready) {
      if (this.refillFailure)
        throw new Error(`lab universe standby refill failed (${this.forker.backend})`, {
          cause: this.refillFailure.error,
        })
      return { kind: 'unsupported', reason: 'pool_exhausted' }
    }
    const handle = this.handleOf(ready)
    this.queueMint()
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
      connection: fork.connection,
      dispose: () => {
        dropped ??= this.drop(fork.forkId)
        return dropped
      },
    }
  }

  private queueMint(): void {
    this.refill = this.refill.then(() => this.mintOne())
  }

  private async mintOne(): Promise<void> {
    if (this.disposal || this.refillFailure) return
    const forkId = this.forker.nextForkId()
    this.minted.add(forkId)
    try {
      const connection = await this.forker.mint(forkId, this.mintSignal)
      if (!this.disposal) this.standby.push({ forkId, connection })
    } catch (error) {
      // Latched and rethrown by `warm` / the checkout that finds the standby drained; teardown still drops `forkId`.
      this.refillFailure = { error }
    }
  }

  private async drop(forkId: string): Promise<void> {
    if (!this.minted.has(forkId)) return
    await this.forker.drop(forkId, TEARDOWN_SIGNAL)
    this.minted.delete(forkId)
  }

  private async teardown(): Promise<void> {
    this.stop.abort()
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
    async start(runId, conn, exec, signal): Promise<LabUniverseStartOutcome> {
      if (runs.has(runId)) throw new Error(`lab universe already started for run ${runId}`)
      const backend = backendOf(conn, exec)
      if (backend.kind === 'unforkable') {
        runs.set(runId, { kind: 'unforkable' })
        return { kind: 'unsupported', reason: 'engine_unforkable' }
      }
      const forker =
        backend.kind === 'sqlite_tmpfs'
          ? createSqliteTmpfsForker(backend)
          : createPostgresTemplateForker(backend)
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
