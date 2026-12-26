/**
 * Memory of one lab fork's container set (`layer: runtime`): it bounds the fork stock a run keeps and
 * paces its boots (`resolveLabForkStandbyDepth`). A fork set's size is what the engine MEASURES it holding (`docker stats` memory
 * usage of the fork primary, its cloned DB servers and its relay, summed), never the cgroup limit it may grow to: a
 * 4 GiB-limit app idling at 300 MiB no longer pins its run to one standby.
 *
 *   - Measured: the run's PEAK measured set across every fork it launched ({@link LabForkRssLedger}); it only grows, so
 *     a later, heavier fork tightens the bound at once.
 *   - Unmeasured (no sample yet, an unreadable `docker stats` line, a failed read): the limit estimate (the primary at
 *     its own `--memory` limit, each cloned server at the sidecar default), the conservative bound it replaces.
 *
 * Every change of a run's sizing is published on the `lab.fork.standby_sized` diagnostics channel.
 */
import { channel } from 'node:diagnostics_channel'
import {
  MAX_LAB_CONTAINER_MEMORY_BYTES,
  resolveLabForkStandbyDepth,
} from '../../run-safety-budgets.ts'
import type { LabForkStandbyLoad, LabForkStandbySizing } from '../../run-safety-budgets.ts'
import type { ForkLifetime } from './lab-fork-pool-types.ts'
import type { PgForkRunServers } from './lab-fork-pg-route.ts'
import { parseDockerMemoryLimitMb } from './lab-proxy-compose.ts'
import type { DockerRunner } from './lab-proxy-spec.ts'
import { DEFAULT_LAB_MEMORY_LIMIT } from './lab-runner-boot.ts'

const MIB = 1024 ** 2

const standbySized = channel('lab.fork.standby_sized')

/** One `lab.fork.standby_sized` record: the facts a run's fork stock was sized from, and the sizing. */
export interface LabForkStandbySized extends LabForkStandbyLoad, LabForkStandbySizing {
  readonly runId: string
  /** Whether `forkMemoryBytes` is the measured peak or the limit estimate. */
  readonly forkMemory: LabForkRssReading['kind']
}

/** An unreadable limit counts as the whole per-container ceiling (the most one container can hold). */
const limitBytes = (limit: string): number => {
  const mb = parseDockerMemoryLimitMb(limit)
  return mb === null ? MAX_LAB_CONTAINER_MEMORY_BYTES : mb * MIB
}

/** The limit-only estimate of a fork set: what an unmeasured run sizes its standbys by. */
function limitEstimateBytes(primaryLimit: string, pg: PgForkRunServers): number {
  const servers = pg.kind === 'frozen' ? pg.servers.length : 0
  return limitBytes(primaryLimit) + servers * limitBytes(DEFAULT_LAB_MEMORY_LIMIT)
}

/** One fork set's measured memory, or why it is unmeasured. */
export type LabForkRssReading =
  | { readonly kind: 'measured'; readonly bytes: number }
  | { readonly kind: 'unmeasured'; readonly reason: string }

/** `docker stats` binary units (`go-units` `BytesSize`), plus the decimal ones older engines print. */
const STATS_UNIT_BYTES: Readonly<Record<string, number>> = {
  B: 1,
  KiB: 1024,
  MiB: 1024 ** 2,
  GiB: 1024 ** 3,
  TiB: 1024 ** 4,
  kB: 1e3,
  KB: 1e3,
  MB: 1e6,
  GB: 1e9,
  TB: 1e12,
}

/** The usage half of a `MemUsage` cell (`12.5MiB / 1.9GiB` -> bytes), or null when unreadable. */
function usageBytesOf(memUsage: string): number | null {
  const usage = (memUsage.split(' / ')[0] ?? '').trim()
  let at = 0
  while (at < usage.length && '0123456789.'.includes(usage.charAt(at))) at += 1
  const amount = Number(usage.slice(0, at))
  const unit = STATS_UNIT_BYTES[usage.slice(at)]
  if (at === 0 || !Number.isFinite(amount) || amount < 0 || unit === undefined) return null
  return Math.ceil(amount * unit)
}

/**
 * The summed usage of `containers` in `docker stats --format '{{.Name}}\t{{.MemUsage}}'` output. Fail closed: every
 * container must appear exactly once with a readable usage, else the set is unmeasured.
 */
export function forkSetRssOf(statsOut: string, containers: readonly string[]): LabForkRssReading {
  const usage = new Map<string, number[]>()
  for (const line of statsOut.split('\n')) {
    const tab = line.indexOf('\t')
    if (tab < 0) continue
    const name = line.slice(0, tab).trim()
    const bytes = usageBytesOf(line.slice(tab + 1))
    if (bytes === null) return { kind: 'unmeasured', reason: `unreadable stats line for ${name}` }
    usage.set(name, [...(usage.get(name) ?? []), bytes])
  }
  let total = 0
  for (const name of containers) {
    const [bytes, ...extra] = usage.get(name) ?? []
    if (bytes === undefined || extra.length > 0)
      return { kind: 'unmeasured', reason: `no single stats line for ${name}` }
    total += bytes
  }
  return total > 0
    ? { kind: 'measured', bytes: total }
    : { kind: 'unmeasured', reason: 'zero usage' }
}

/** One non-streaming `docker stats` read of a fork set (the engine's working-set usage of each container). */
export async function measureForkSetRss(
  docker: DockerRunner,
  containers: readonly string[],
  signal: AbortSignal,
): Promise<LabForkRssReading> {
  const argv = ['stats', '--no-stream', '--no-trunc', '--format', '{{.Name}}\t{{.MemUsage}}']
  try {
    return forkSetRssOf(await docker([...argv, ...containers], signal), containers)
  } catch (error) {
    return { kind: 'unmeasured', reason: error instanceof Error ? error.message : String(error) }
  }
}

/**
 * Per-run peak measured fork-set memory. A sample runs beside the fork it measures (never on the checkout path);
 * {@link drop} awaits every in-flight sample of the run before forgetting it, so nothing outlives the run.
 */
export class LabForkRssLedger {
  readonly #peak = new Map<string, number>()
  readonly #unmeasured = new Map<string, string>()
  readonly #inflight = new Map<string, Set<Promise<void>>>()
  /** Each run's last reported sizing: only a change is reported. */
  readonly #sized = new Map<string, string>()
  readonly #onRecorded: () => void

  /** `onRecorded` runs after each sample is recorded: a measured set may let a boot start its estimate held back. */
  constructor(onRecorded: () => void) {
    this.#onRecorded = onRecorded
  }

  /**
   * Start one sample of a pooled fork's set: the fork's teardown aborts it and waits for it, so no `docker stats` reads
   * a container that is being removed.
   */
  sampleWithin(
    runId: string,
    lifetime: ForkLifetime,
    measure: (signal: AbortSignal) => Promise<LabForkRssReading>,
  ): void {
    const sampled = this.sample(runId, () => measure(lifetime.signal))
    lifetime.onBeforeTeardown(() => sampled)
  }

  /** Start one sample of the run's latest fork set; settles (never rejects) once it is recorded. */
  sample(runId: string, measure: () => Promise<LabForkRssReading>): Promise<void> {
    const pending = this.#inflight.get(runId) ?? new Set<Promise<void>>()
    this.#inflight.set(runId, pending)
    const recorded = measure().then(
      reading => {
        if (reading.kind === 'unmeasured') this.#unmeasured.set(runId, reading.reason)
        else this.#peak.set(runId, Math.max(this.#peak.get(runId) ?? 0, reading.bytes))
      },
      (error: unknown) => {
        this.#unmeasured.set(runId, error instanceof Error ? error.message : String(error))
      },
    )
    const done = recorded.then(this.#onRecorded)
    pending.add(done)
    void done.finally(() => pending.delete(done))
    return done
  }

  /** The run's reading: its peak measured set, else why none was measured. */
  readingOf(runId: string): LabForkRssReading {
    const peak = this.#peak.get(runId)
    if (peak !== undefined) return { kind: 'measured', bytes: peak }
    return { kind: 'unmeasured', reason: this.#unmeasured.get(runId) ?? 'no fork sampled yet' }
  }

  /** One fork set's memory for the standby bound: the measured peak, else the limit estimate. */
  forkMemoryBytes(runId: string, primaryLimit: string, pg: PgForkRunServers): number {
    const reading = this.readingOf(runId)
    return reading.kind === 'measured' ? reading.bytes : limitEstimateBytes(primaryLimit, pg)
  }

  /** The run's sizing under `load`, reported whenever it changes. */
  sizing(
    runId: string,
    primaryLimit: string,
    pg: PgForkRunServers,
    load: Omit<LabForkStandbyLoad, 'forkMemoryBytes'>,
  ): LabForkStandbySizing {
    const sizedBy = { ...load, forkMemoryBytes: this.forkMemoryBytes(runId, primaryLimit, pg) }
    const sizing = resolveLabForkStandbyDepth(sizedBy)
    const forkMemory = this.readingOf(runId).kind
    const { depth, wanted } = sizing
    const seen = [depth, wanted, forkMemory, sizedBy.forkMemoryBytes].join('/')
    if (this.#sized.get(runId) === seen) return sizing
    this.#sized.set(runId, seen)
    const record: LabForkStandbySized = { runId, forkMemory, ...sizedBy, ...sizing }
    standbySized.publish(record)
    if (depth < wanted)
      console.warn(`[lab] fork standbys bounded by host memory: ${JSON.stringify(record)}`)
    return sizing
  }

  /** Await the run's in-flight samples, then forget it. */
  async drop(runId: string): Promise<void> {
    const pending = this.#inflight.get(runId)
    this.#inflight.delete(runId)
    if (pending !== undefined) await Promise.all([...pending])
    pending?.clear()
    this.#peak.delete(runId)
    this.#unmeasured.delete(runId)
    this.#sized.delete(runId)
  }
}
