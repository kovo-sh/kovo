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
 * Readings are kept per entropy grade: a VM clone's marginal private pages say nothing about a cold container set. The
 * clones of one template map one immutable RAM file, so its bytes are charged once per run ({@link
 * LabForkRssLedger.chargeTemplateRam}) and each clone counts only its private pages ({@link measureVmClonePrivateBytes}).
 *
 * Every change of a run's sizing is published on the `lab.fork.standby_sized` diagnostics channel.
 */
import { channel } from 'node:diagnostics_channel'
import { readFile } from 'node:fs/promises'
import type { CheckedOutForkEntropy } from '../../core/ports/fork-entropy.ts'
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
const vmPrivateMeasured = channel('lab.fork.standby_sized.vm_private_measured')

/** What one measured fork set is: only forks of one grade are comparable. */
export type ForkEntropyGrade = CheckedOutForkEntropy['kind']

/** One `lab.fork.standby_sized` record: the facts a run's fork stock was sized from, and the sizing. */
export interface LabForkStandbySized extends LabForkStandbyLoad, LabForkStandbySizing {
  readonly runId: string
  readonly grade: ForkEntropyGrade
  /** Whether `forkMemoryBytes` is the measured peak or the limit estimate. */
  readonly forkMemory: LabForkRssReading['kind']
}

/** An unreadable limit counts as the whole per-container ceiling (the most one container can hold). */
const limitBytes = (limit: string): number => {
  const mb = parseDockerMemoryLimitMb(limit)
  return mb === null ? MAX_LAB_CONTAINER_MEMORY_BYTES : mb * MIB
}

/** The limit-only estimate of a fork set: what an unmeasured run sizes its standbys by. */
export function limitEstimateBytes(primaryLimit: string, pg: PgForkRunServers): number {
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

/** The `Private_Clean` + `Private_Dirty` bytes of a `/proc/<pid>/smaps_rollup`; unmeasured unless each appears once. */
function privateBytesOf(rollup: string): LabForkRssReading {
  let total = 0
  for (const field of ['Private_Clean:', 'Private_Dirty:']) {
    const rows = rollup.split('\n').filter(line => line.startsWith(field))
    const [amount = '', unit, ...extra] = (rows[0] ?? '').slice(field.length).trim().split(' ')
    const kib = amount === '' ? Number.NaN : Number(amount)
    if (rows.length !== 1 || unit !== 'kB' || extra.length > 0 || !Number.isSafeInteger(kib))
      return { kind: 'unmeasured', reason: `no single readable ${field} row` }
    total += kib * 1024
  }
  return total > 0
    ? { kind: 'measured', bytes: total }
    : { kind: 'unmeasured', reason: 'zero private pages' }
}

/**
 * The marginal memory of one VM clone: the pages only its QEMU holds. The template pages it shares with its siblings are
 * not in it. `vmToken` on the command line, read after the pages, proves the pid was not recycled.
 */
export async function measureVmClonePrivateBytes(
  vm: { readonly pid: number; readonly vmToken: string },
  signal: AbortSignal,
): Promise<LabForkRssReading> {
  try {
    const rollup = await readFile(`/proc/${vm.pid}/smaps_rollup`, { encoding: 'utf8', signal })
    const cmdline = await readFile(`/proc/${vm.pid}/cmdline`, { encoding: 'utf8', signal })
    if (!cmdline.includes(vm.vmToken))
      return { kind: 'unmeasured', reason: `pid ${vm.pid} is not the clone's VM` }
    return privateBytesOf(rollup)
  } catch (error) {
    return { kind: 'unmeasured', reason: error instanceof Error ? error.message : String(error) }
  }
}

/** One run's readings of one grade. */
interface GradeReadings {
  peak: number | null
  unmeasured: string
}

/**
 * Per-run peak measured fork-set memory. A sample runs beside the fork it measures (never on the checkout path);
 * {@link drop} awaits every in-flight sample of the run before forgetting it, so nothing outlives the run.
 */
export class LabForkRssLedger {
  readonly #readings = new Map<string, Map<ForkEntropyGrade, GradeReadings>>()
  /** Each run's one template and the bytes of its RAM file. */
  readonly #templateRam = new Map<string, { readonly templateId: string; readonly bytes: number }>()
  readonly #inflight = new Map<string, Set<Promise<void>>>()
  /** Each run's last reported sizing per grade: only a change is reported. */
  readonly #sized = new Map<string, Map<ForkEntropyGrade, string>>()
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
    grade: ForkEntropyGrade,
    lifetime: ForkLifetime,
    measure: (signal: AbortSignal) => Promise<LabForkRssReading>,
  ): void {
    const sampled = this.sample(runId, grade, () => measure(lifetime.signal))
    lifetime.onBeforeTeardown(() => sampled)
  }

  /** Start one sample of the run's latest fork set; settles (never rejects) once it is recorded. */
  sample(
    runId: string,
    grade: ForkEntropyGrade,
    measure: () => Promise<LabForkRssReading>,
  ): Promise<void> {
    const pending = this.#inflight.get(runId) ?? new Set<Promise<void>>()
    this.#inflight.set(runId, pending)
    const recorded = measure().then(
      reading => {
        const held = this.#heldOf(runId, grade)
        if (reading.kind === 'unmeasured') held.unmeasured = reading.reason
        else held.peak = Math.max(held.peak ?? 0, reading.bytes)
        if (reading.kind === 'measured' && grade === 'template_clone')
          vmPrivateMeasured.publish({
            ...{ runId, privateBytes: reading.bytes },
            templateRamBytes: this.#templateRam.get(runId)?.bytes ?? null,
          })
      },
      (error: unknown) => {
        const reason = error instanceof Error ? error.message : String(error)
        this.#heldOf(runId, grade).unmeasured = reason
      },
    )
    const done = recorded.then(this.#onRecorded)
    pending.add(done)
    void done.finally(() => pending.delete(done))
    return done
  }

  /**
   * Charge the immutable RAM file every clone of the run maps, once: charging the same template again changes nothing,
   * and a run has no second one.
   */
  chargeTemplateRam(runId: string, templateId: string, bytes: number): void {
    const charged = this.#templateRam.get(runId)
    if (charged !== undefined && (charged.templateId !== templateId || charged.bytes !== bytes))
      throw new Error(`run ${runId} already charges VM template ${charged.templateId}`)
    this.#templateRam.set(runId, { templateId, bytes })
  }

  #heldOf(runId: string, grade: ForkEntropyGrade): GradeReadings {
    const grades = this.#readings.get(runId) ?? new Map<ForkEntropyGrade, GradeReadings>()
    this.#readings.set(runId, grades)
    const held = grades.get(grade) ?? { peak: null, unmeasured: 'no fork sampled yet' }
    grades.set(grade, held)
    return held
  }

  /** The run's reading of `grade`: its peak measured set, else why none was measured. */
  readingOf(runId: string, grade: ForkEntropyGrade): LabForkRssReading {
    const held = this.#readings.get(runId)?.get(grade)
    if (typeof held?.peak === 'number') return { kind: 'measured', bytes: held.peak }
    return { kind: 'unmeasured', reason: held?.unmeasured ?? 'no fork sampled yet' }
  }

  /**
   * One fork set's memory for the standby bound: the measured peak, else the estimate. A clone can at most make every
   * page of its template's RAM its own.
   */
  forkMemoryBytes(
    runId: string,
    grade: ForkEntropyGrade,
    primaryLimit: string,
    pg: PgForkRunServers,
  ): number {
    const reading = this.readingOf(runId, grade)
    if (reading.kind === 'measured') return reading.bytes
    const templateRam = grade === 'template_clone' ? this.#templateRam.get(runId) : undefined
    return templateRam?.bytes ?? limitEstimateBytes(primaryLimit, pg)
  }

  /** The run's sizing for forks of `grade` under `load`, reported whenever it changes. */
  sizing(
    runId: string,
    grade: ForkEntropyGrade,
    primaryLimit: string,
    pg: PgForkRunServers,
    load: Omit<LabForkStandbyLoad, 'forkMemoryBytes'>,
  ): LabForkStandbySizing {
    // `MemAvailable` counts the template's cached pages as free, yet the clones need them resident.
    const templateRam = grade === 'template_clone' ? this.#templateRam.get(runId) : undefined
    const sizedBy = {
      ...load,
      hostAvailableBytes: Math.max(0, load.hostAvailableBytes - (templateRam?.bytes ?? 0)),
      forkMemoryBytes: this.forkMemoryBytes(runId, grade, primaryLimit, pg),
    }
    const sizing = resolveLabForkStandbyDepth(sizedBy)
    const forkMemory = this.readingOf(runId, grade).kind
    const { depth, wanted } = sizing
    const seen = [depth, wanted, forkMemory, sizedBy.forkMemoryBytes].join('/')
    const reported = this.#sized.get(runId) ?? new Map<ForkEntropyGrade, string>()
    this.#sized.set(runId, reported)
    if (reported.get(grade) === seen) return sizing
    reported.set(grade, seen)
    const record: LabForkStandbySized = { runId, grade, forkMemory, ...sizedBy, ...sizing }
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
    this.#readings.delete(runId)
    this.#templateRam.delete(runId)
    this.#sized.delete(runId)
  }
}
