/**
 * A run's physical sensor custody (`layer: runtime`; Seam Edge `E2` producer, `E5` consumer): the run's ONE
 * {@link LabPhysicalSensorJournal} (the bound ext host's, where its SMTP inbox / HTTP sink already record) gains the
 * lab's DB taps and the host `kovo-sensor-bpf` collector HERE, owned by the LabRunner's run registry
 * (`lab-run-ext-services.ts`) instead of the ext host: the ext host only supplies the journal, so the collector's
 * lifetime, its live watched set and its final status belong to the run.
 *
 *   - {@link openRunSensorJournal}: attach the DB taps' SQL commands and the eBPF collector over the run's target
 *     containers. An absent daemon, a non-Linux host or an unmapped container leaves the collector `unavailable`
 *     (reported, never thrown).
 *   - {@link LabRunSensors.watchFork} (Edge `E5`): a fork router joins a fork's app container and its siblings' clones to
 *     the live collector, each by its own `watch_add` (its events follow the daemon's ack), and leaves them by a
 *     `watch_remove` each, sent as the fork's teardown starts. A teardown may await the release: one the daemon leaves unanswered for `FORWARDER_CLOSE_GRACE_MS` is
 *     counted as refused and settles, so a wedged daemon never holds it (the run's collector close ends the watch).
 *     A run with no attached collector, an unmapped fork container or a disconnected daemon watches nothing and
 *     counts the refusal: the fork still serves its round, says its watch was `refused`, and its proofs find no record of
 *     what is not watched (fail closed).
 *   - {@link LabRunSensors.fence} (Seam Edge `E7`): the synchronous ringbuf-drain fence a mountless `blind_exec`
 *     round awaits before it closes its exec watch, so every exec the kernel committed before the fence is journaled
 *     (or a gap) when the host stamps the watch end. No attached collector answers `unavailable` with its reason.
 *   - {@link LabRunSensors.close}: detach the DB taps, close the collector, and return the final status.
 */
import { resolveLabContainerCgroup } from './lab-cgroup-resolver.ts'
import type { LabCgroupV2Id } from './lab-cgroup-resolver.ts'
import { attachLabEbpfSensors } from './lab-ebpf-sensor-collector.ts'
import type {
  LabEbpfAttachment,
  LabEbpfFenceOutcome,
  LabEbpfSensorStatus,
  LabEbpfUnavailableReason,
} from './lab-ebpf-sensor-collector.ts'
import type { LabSqliteStatementLog } from './lab-sqlite-statement-log.ts'
import type { DockerRunner } from './lab-proxy-spec.ts'
import type { LabPhysicalSensorJournal } from './physical-sensor-envelope.ts'
import { FORWARDER_CLOSE_GRACE_MS } from '../sandbox/container-supervisor-reaper.ts'
import { settledWithin, untilAborted } from './until-aborted.ts'

/** The journal a run's sensors record into, as its ext host hands it over. */
export interface LabRunSensorJournalSource {
  readonly journal: LabPhysicalSensorJournal
  /** Operator capture budget: one daemon frame larger than this can never be journaled and fails closed. */
  readonly frameBudgetBytes: number
  /** The host `kovo-sensor-bpf` control socket. */
  readonly socketPath: string
  /** Bounds the collector's attach (the ext host binding's own lifetime). */
  readonly signal: AbortSignal
}

/** The run's live target containers (app + worker sidecars; never Kovo's proxy / runner / browser) and their engine. */
export interface LabRunSensorContainers {
  readonly containers: readonly string[]
  readonly docker: DockerRunner
  /** Host directories of the run's fs sentinels (kernel-inode file-open witnesses); empty when none is mounted. */
  readonly fsSentinelRoots: readonly string[]
  /** Record the SQL commands of the lab's DB taps on `journal` until the returned detach runs. */
  readonly attachDbWireJournal: (journal: LabPhysicalSensorJournal) => () => void
}

/** What the run's fork cgroup watches did, over the run's life. */
export interface LabForkSensorWatchTelemetry {
  /** Fork containers the daemon acked into the watched set. */
  watched: number
  /** Fork containers the daemon acked out of the watched set. */
  unwatched: number
  /** Fork containers left unwatched (no collector, unmapped cgroup, disconnected daemon). */
  refused: number
  lastRefusal: string | null
}

/** A run's final sensor report: the collector's last status and its fork watches. */
export interface LabRunSensorReport {
  readonly ebpf: LabEbpfSensorStatus
  readonly forkCgroups: Readonly<LabForkSensorWatchTelemetry>
}

/** The exec observer's drain fence outcome: the collector's own, or why the run has no collector to fence. */
export type LabExecObserverFence =
  | LabEbpfFenceOutcome
  | {
      readonly kind: 'unavailable'
      readonly reason: LabEbpfUnavailableReason
      readonly detail: string
    }

/** The prove host's view of the run's exec observer: its live status and drain fence (records are read from the journal). */
export interface LabExecObserverPort {
  /** Whether execs are witnessed right now (`streaming`), or the exact reason they are not. */
  status(): LabEbpfSensorStatus
  fence(signal: AbortSignal): Promise<LabExecObserverFence>
}

/** Leaves a watched fork container (idempotent; settles within the teardown grace; a failed `watch_remove` is counted). */
export type LabForkSensorRelease = () => Promise<void>

/** A fork's watch: `refused` once any of its containers is left out. Either way `release` leaves those that joined. */
export interface LabForkSensorWatch {
  readonly kind: 'watched' | 'refused'
  readonly release: LabForkSensorRelease
}

export const NOTHING_WATCHED: LabForkSensorWatch = {
  kind: 'refused',
  release: () => Promise.resolve(),
}

/** One run's attached sensors. */
export class LabRunSensors {
  readonly #ebpf: LabEbpfAttachment
  readonly #detachDb: () => void
  readonly #docker: DockerRunner
  readonly #forks: LabForkSensorWatchTelemetry = {
    watched: 0,
    unwatched: 0,
    refused: 0,
    lastRefusal: null,
  }
  #closed: Promise<LabRunSensorReport> | null = null

  constructor(ebpf: LabEbpfAttachment, detachDb: () => void, docker: DockerRunner) {
    this.#ebpf = ebpf
    this.#detachDb = detachDb
    this.#docker = docker
  }

  /** The collector's live status (`unavailable` when the attach found no daemon / cgroup). */
  status(): LabEbpfSensorStatus {
    return this.#ebpf.kind === 'attached' ? this.#ebpf.collector.status() : this.#ebpf
  }

  /** The live target's SQLite statement log (`null`: no collector, or the target prepared no witnessed statement yet). */
  sqliteStatementLog(): LabSqliteStatementLog | null {
    return this.#ebpf.kind === 'attached' ? this.#ebpf.collector.sqliteStatementLog() : null
  }

  /** Drain the kernel ring buffer into the journal (`unavailable`: the attach found no daemon / cgroup). */
  fence(signal: AbortSignal): Promise<LabExecObserverFence> {
    const ebpf = this.#ebpf
    return ebpf.kind === 'attached' ? ebpf.collector.fence(signal) : Promise.resolve(ebpf)
  }

  /** Join a fork's containers (its app, then its siblings) to the run's watched cgroups until the release runs. */
  async watchFork(
    containers: readonly [string, ...string[]],
    signal: AbortSignal,
  ): Promise<LabForkSensorWatch> {
    const settled = await Promise.allSettled(containers.map(c => this.#watchOne(c, signal)))
    const watches = settled.flatMap(s => (s.status === 'fulfilled' ? [s.value] : []))
    const release = async (): Promise<void> => {
      await Promise.all(watches.map(watch => watch.release()))
    }
    const failed = settled.find(s => s.status === 'rejected')
    if (failed !== undefined) {
      await release()
      throw failed.reason
    }
    return { kind: watches.every(w => w.kind === 'watched') ? 'watched' : 'refused', release }
  }

  async #watchOne(container: string, signal: AbortSignal): Promise<LabForkSensorWatch> {
    if (this.#ebpf.kind !== 'attached' || this.#closed !== null)
      return this.#refuse(`${container}: run collector ${this.status().kind}`)
    const { collector } = this.#ebpf
    const resolved = await resolveLabContainerCgroup(this.#docker, container, signal)
    if (resolved.kind === 'unmapped')
      return this.#refuse(`${container}: ${resolved.reason}: ${resolved.detail}`)
    const ids: readonly LabCgroupV2Id[] = [resolved.cgroupId]
    const pending = collector.watch(ids)
    const release = async (): Promise<void> => {
      const answer = collector.unwatch(ids)
      if ((await settledWithin(answer, FORWARDER_CLOSE_GRACE_MS)) === 'expired') {
        this.#refuse(`${container}: watch_remove unanswered after ${FORWARDER_CLOSE_GRACE_MS} ms`)
        return
      }
      const removed = await answer
      if (removed.kind === 'acked') this.#forks.unwatched += 1
      else this.#refuse(`${container}: watch_remove ${removed.detail}`)
    }
    const added = await untilAborted(pending, signal).catch((err: unknown) => {
      // The launch was aborted mid-watch: leave the cgroup again once the daemon answers (counted like any other
      // watch), then fail the launch.
      void pending.then(late => {
        if (late.kind !== 'acked') return void this.#refuse(`${container}: ${late.detail}`)
        this.#forks.watched += 1
        return release()
      })
      throw err
    })
    if (added.kind !== 'acked') return this.#refuse(`${container}: ${added.detail}`)
    this.#forks.watched += 1
    let released: Promise<void> | null = null
    return { kind: 'watched', release: () => (released ??= release()) }
  }

  /** Detach the DB taps and close the collector; every later call returns the same final report. */
  close(): Promise<LabRunSensorReport> {
    return (this.#closed ??= (async () => {
      this.#detachDb()
      if (this.#ebpf.kind === 'attached') await this.#ebpf.collector.close()
      return { ebpf: this.status(), forkCgroups: { ...this.#forks } }
    })())
  }

  #refuse(detail: string): LabForkSensorWatch {
    this.#forks.refused += 1
    this.#forks.lastRefusal = detail
    return NOTHING_WATCHED
  }
}

/** Attach the lab's DB taps and the host eBPF collector over `targets` to the run's journal (`source`). */
export async function openRunSensorJournal(
  source: LabRunSensorJournalSource,
  targets: LabRunSensorContainers,
): Promise<LabRunSensors> {
  const detachDb = targets.attachDbWireJournal(source.journal)
  try {
    const ebpf = await attachLabEbpfSensors(source.journal, {
      containers: targets.containers,
      docker: targets.docker,
      fsSentinelRoots: targets.fsSentinelRoots,
      socketPath: source.socketPath,
      frameBudgetBytes: source.frameBudgetBytes,
      signal: source.signal,
    })
    return new LabRunSensors(ebpf, detachDb, targets.docker)
  } catch (err) {
    detachDb()
    throw err
  }
}
