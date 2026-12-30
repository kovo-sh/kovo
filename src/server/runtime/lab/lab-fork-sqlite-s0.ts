/**
 * The one frozen `S_0` of a run whose database is a SQLite file (`layer: runtime`, a part of
 * `lab-fork-coordinator.ts`). It is frozen once, off the live data dir, and every fork copies it for itself, so forks
 * neither wait for one another nor run out.
 *
 *   - Freeze ({@link SqliteS0Store.freeze}): `VACUUM INTO` a sibling of the live file (one consistent transactional copy,
 *     WAL rows included, the source opened read-only), then that snapshot goes to where forks copy it from, and leaves
 *     the live dir again. A volume-backed database keeps it in the run's own `S_0` volume: the live data volume as it
 *     was then, `S_0` installed over the live file and left beside it, read by nothing. Any other one is
 *     streamed out into a private host file (`lab-attach-sqlite-stage.ts`).
 *   - A fork clones the `S_0` volume, or copies the host file: nothing writes either one after the freeze.
 *   - Everything is recorded before it is made and stays held until its removal succeeded: {@link SqliteS0Store.drop}
 *     answers every failure, and the next call tries what is left again.
 */
import { randomBytes } from 'node:crypto'
import { posix } from 'node:path'
import { assertNever } from '../../../shared/run-status.ts'
import { sqlRunner } from './db-plant-read-session.ts'
import type { DbConnection, DbPlantExecutor } from './db-plant.ts'
import { cloneAttachForkVolume } from './lab-attach-fork-launch.ts'
import type { AttachForkVolumeClone, AttachForkVolumeIo } from './lab-attach-fork-launch.ts'
import { removeAttachSqliteS0, stageAttachSqliteS0 } from './lab-attach-sqlite-stage.ts'
import type { ForkDbStaging } from './lab-fork-coordinator.ts'
import type { LabForkDbPair } from './lab-fork-db-env.ts'
import { contentDigestOf } from './lab-fork-opaque-volumes.ts'
import { labDataVolumeName } from './lab-proxy-container-args.ts'
import { mintS0FileId } from './lab-universe-scratch-file.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'
import { reapForkClones } from './lab-fork-volume-clone.ts'
import { sha256OfFile } from './vm/vm-template-store.ts'

type SqliteConnection = Extract<DbConnection, { readonly engine: 'sqlite' }>

/** The live database and the snapshot of it: a host-minted sibling file, named before it exists. */
export interface SqliteS0 {
  readonly live: SqliteConnection
  /** In-container path of the snapshot, in the live primary while it freezes and in every volume cloned from `S_0`. */
  readonly file: string
}

/** Where a run's forks copy `S_0` from (`sibling_volume`: the frozen sibling's own copy, `lab-fork-sibling-sqlite.ts`). */
export type SqliteS0Copy =
  | { readonly kind: 'volume'; readonly liveVolume: string; readonly volume: string }
  | { readonly kind: 'sibling_volume'; readonly liveVolume: string; readonly volume: string }
  | { readonly kind: 'host_file'; readonly hostFile: string }

export interface FrozenSqliteS0 extends SqliteS0 {
  readonly copy: SqliteS0Copy
  /** The SHA-256 of that copy: the whole volume, or the host file. */
  readonly digest: string
}

/** Teardown runs after the run's own signal may have fired: a removal is never cut short by it. */
const TEARDOWN_SIGNAL = new AbortController().signal

export const mintSqliteS0 = (live: SqliteConnection): SqliteS0 => ({
  live,
  file: posix.join(posix.dirname(live.file), `${mintS0FileId()}.sqlite`),
})

/** What a fork's env plan is decided over: the live file, and the `S_0` file that replaces it. */
export const sqliteS0Pairs = ({ live, file }: SqliteS0): readonly [LabForkDbPair] => [
  { live, fork: { ...live, file } },
]

/** What a run's freeze left somewhere, by where it is. */
interface HeldS0 {
  readonly snapshots: Map<string, SqliteConnection>
  readonly volumes: AttachForkVolumeClone[]
  readonly hostFiles: Set<string>
}

type SqliteS0Io = AttachForkVolumeIo & { readonly exec: DbPlantExecutor }

export class SqliteS0Store {
  readonly #io: SqliteS0Io
  readonly #held = new Map<string, HeldS0>()

  constructor(io: SqliteS0Io) {
    this.#io = io
  }

  /** The runs something is still held for. */
  heldRuns(): IterableIterator<string> {
    return this.#held.keys()
  }

  /** Freeze `s0` through `io` for the `staging` its forks launch with; a failure leaves the rest to {@link drop}. */
  async freeze(
    io: SqliteS0Io,
    input: {
      readonly runId: string
      readonly s0: SqliteS0
      readonly staging: Exclude<ForkDbStaging, { readonly kind: 'in_sibling' }>
      readonly primaryId: string
      readonly imageName: string
      /** The image whose `node` digests a volume. */
      readonly helperImage: string
      readonly signal: AbortSignal
    },
  ): Promise<FrozenSqliteS0> {
    const { runId, s0, signal } = input
    const held = this.#held.get(runId) ?? {
      snapshots: new Map<string, SqliteConnection>(),
      volumes: [],
      hostFiles: new Set<string>(),
    }
    this.#held.set(runId, held)
    held.snapshots.set(s0.file, s0.live)
    await sqlRunner(s0.live, io.exec)(`VACUUM INTO ${sqlTextLiteral(s0.file)}`, 'read', signal)
    const copy = await this.#copyOut(io, input, held)
    // Forks never read it here. One that stays is retried, and reported, by the run's drop.
    await this.#removeSnapshots(held).catch((error: unknown) =>
      console.warn(`[lab] S_0 snapshot of run ${runId} left for its drop: ${String(error)}`),
    )
    return { ...s0, copy, digest: await this.#digestOf(io, input, copy) }
  }

  /** Nothing writes `copy` any more, so what is hashed is what every fork starts from. */
  #digestOf(
    io: SqliteS0Io,
    input: Parameters<SqliteS0Store['freeze']>[1],
    copy: SqliteS0Copy,
  ): Promise<string> {
    if (copy.kind === 'host_file') return sha256OfFile(copy.hostFile, input.signal)
    if (input.staging.kind !== 'in_place') throw new Error('S_0 of a staged file is in no volume')
    const { user } = input.staging.rewrite.volume
    return contentDigestOf(io, input, { name: copy.volume, user, layout: 'volume_root' })
  }

  async #copyOut(
    io: SqliteS0Io,
    { runId, s0, staging, primaryId, imageName, signal }: Parameters<SqliteS0Store['freeze']>[1],
    held: HeldS0,
  ): Promise<SqliteS0Copy> {
    switch (staging.kind) {
      case 'in_place': {
        const { volume: live, liveFile } = staging.rewrite
        const nonce = randomBytes(4).toString('hex')
        const into = { ...live, volumeName: labDataVolumeName(runId, 'sqlites0', nonce) }
        const content = { kind: 'sqlite_fork', liveFile, forkFile: s0.file } as const
        const copy = { runId, imageName, fromVolume: live.volumeName, into, content }
        await cloneAttachForkVolume(io, copy, held.volumes, signal)
        return { kind: 'volume', liveVolume: live.volumeName, volume: into.volumeName }
      }
      case 'host_staged': {
        const { s0HostFile: hostFile } = staging
        held.hostFiles.add(hostFile)
        const { exec } = io
        await stageAttachSqliteS0({ exec, primaryId, snapshotFile: s0.file, hostFile, signal })
        return { kind: 'host_file', hostFile }
      }
      default:
        return assertNever(staging)
    }
  }

  /** Remove everything the run holds (idempotent); rejects with every failure and keeps what it left. */
  async drop(runId: string): Promise<void> {
    const held = this.#held.get(runId)
    if (held === undefined) return
    const failures: unknown[] = []
    const step = async (run: () => Promise<void> | void): Promise<void> => {
      try {
        await run()
      } catch (error) {
        failures.push(error)
      }
    }
    await step(() => this.#removeSnapshots(held))
    await reapForkClones(this.#io, runId, held.volumes, step, TEARDOWN_SIGNAL)
    for (const hostFile of held.hostFiles)
      await step(() => {
        removeAttachSqliteS0(hostFile)
        held.hostFiles.delete(hostFile)
      })
    if (failures.length === 0) this.#held.delete(runId)
    if (failures.length === 1) throw failures[0]
    if (failures.length > 1)
      throw new AggregateError(failures, `lab fork: dropping the SQLite S_0 of run ${runId} failed`)
  }

  async #removeSnapshots({ snapshots }: HeldS0): Promise<void> {
    for (const [file, { container }] of snapshots) {
      const files = [file, `${file}-wal`, `${file}-shm`, `${file}-journal`]
      const argv = ['exec', container, 'rm', '-f', '--', ...files]
      assertSandboxRuleArgv(argv, 'lab')
      await this.#io.exec.run(argv, TEARDOWN_SIGNAL)
      snapshots.delete(file)
    }
  }
}

/** A SQL text literal carrying `text` hex-encoded (no caller byte reaches the SQL text verbatim). */
const sqlTextLiteral = (text: string): string =>
  `CAST(X'${Buffer.from(text, 'utf8').toString('hex')}' AS TEXT)`
