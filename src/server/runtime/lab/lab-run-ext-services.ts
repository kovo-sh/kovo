/**
 * Run-scoped lab external services (c57 split-horizon): the started `LabExternalServicesHost` a run's lab advertises
 * (OIDC IdP / HTTP sink / SMTP inbox) and the ONE `LabExtResolverMap` built over its loopback endpoints.
 *
 * - `bind` validates the canonical origins through {@link LabExtResolverMap.fromEndpoints}; a refused origin, or a
 *   second binding for the same run, closes the handed-in host before rethrowing (fail closed, nothing left listening).
 * - `resolverFor` is the run's map, or the empty map when the run has no external services (never `undefined`).
 * - `planeCapturesFor` is the run's read-only SMTP / HTTP / physical-sensor / IdP-issuance capture planes, else `unbound`.
 * - The run's sensors (`lab-runner-sensors.ts`) attach to the bound host's journal right after the binding records;
 *   `watchFork` joins a fork's app container to them (a run with nothing bound watches nothing).
 * - `release` / `releaseAll` close every bound run's sensors, then its host, exactly once and forget the run
 *   (LabRunner stop / stopAll); `release` returns the run's final sensor report (`null`: nothing was bound).
 *   A run `releaseAll` closed (engine stop) keeps its final report until its owner's later `release` reads it once,
 *   so a stop that runs before the owner's own release never turns a sensor that ran into `null` / detached.
 */
import { LabExtResolverMap } from './lab-ext-resolver.ts'
import type { LabExtCanonicalOrigin } from './lab-ext-resolver.ts'
import type { LabExternalEndpoints } from './lab-external-host.ts'
import type { MockHttpSink } from './ext-mock-http.ts'
import type { MockSmtpInbox } from './ext-mock-smtp.ts'
import type { IdpIssuanceLedgerPlane } from './ext-oidc-issuance-ledger.ts'
import type { LabPhysicalSensorJournal } from './physical-sensor-envelope.ts'
import { openRunSensorJournal } from './lab-runner-sensors.ts'
import type {
  LabExecObserverPort,
  LabForkSensorRelease,
  LabRunSensorContainers,
  LabRunSensorJournalSource,
  LabRunSensorReport,
  LabRunSensors,
} from './lab-runner-sensors.ts'

/**
 * Views of the ext host's sealed capture planes: cross-plane bindings only read them; the one host-only write is
 * `sensors.watchSecret` (the prove host's run secrets join the physical sensor journal's watch list, digest-only).
 */
export interface LabExtPlaneCapturePort {
  readonly smtp: Pick<MockSmtpInbox, 'list' | 'get' | 'extractLinks' | 'telemetry'>
  readonly http: Pick<MockHttpSink, 'exchanges' | 'exchange' | 'telemetry'>
  readonly sensors: Pick<
    LabPhysicalSensorJournal,
    'envelopeFor' | 'envelopeSince' | 'status' | 'telemetry' | 'watchSecret'
  >
  /** The mock IdP's issuance ledger: host-signed snapshots in host `seq` order, read back fail closed. */
  readonly oidc: IdpIssuanceLedgerPlane
  /** The run's eBPF exec observer drain fence (`LabRunSensors.fence`): records land on `sensors`. */
  readonly execObserver: LabExecObserverPort
}

/** The ext host's own planes: the run registry adds the run's exec observer once its sensors attach. */
export type LabExtHostPlaneCaptures = Omit<LabExtPlaneCapturePort, 'execObserver'>

/** A run's capture planes: `bound` once its ext host is bound, else `unbound` (never a silent empty plane). */
export type LabExtPlaneCaptures =
  | { readonly kind: 'bound'; readonly port: LabExtPlaneCapturePort }
  | { readonly kind: 'unbound'; readonly reason: 'no_ext_services_bound' }

/** A started ext host handed to the run: its bound endpoints, the canonical origins it advertises, its one teardown. */
export interface LabRunExtServicesBinding {
  readonly endpoints: LabExternalEndpoints
  readonly canonical: readonly LabExtCanonicalOrigin[]
  /** The host's own SMTP inbox / HTTP sink / physical-sensor journal / IdP issuance ledger, read-only. */
  readonly planeCaptures: LabExtHostPlaneCaptures
  /** The host's physical sensor journal: the run's DB taps and eBPF collector record into it (`lab-runner-sensors.ts`). */
  readonly sensorJournal: LabRunSensorJournalSource
  close(): Promise<void>
}

const EMPTY_LAB_EXT_RESOLVER_MAP = new LabExtResolverMap([])

export class LabRunExtServices {
  readonly #runs = new Map<
    string,
    {
      resolver: LabExtResolverMap
      planeCaptures: LabExtPlaneCapturePort
      sensors: Promise<LabRunSensors | null>
      close: () => Promise<LabRunSensorReport | null>
    }
  >()
  /** Final reports of the runs the last `releaseAll` closed, each read (and dropped) by that run's next `release`. */
  #stopped = new Map<string, LabRunSensorReport>()

  /** Validate + record the binding, then attach its sensors to `targets` (a failed attach releases the binding). */
  async bind(
    runId: string,
    binding: LabRunExtServicesBinding,
    targets: LabRunSensorContainers,
  ): Promise<LabExtResolverMap> {
    let resolver: LabExtResolverMap
    try {
      if (this.#runs.has(runId))
        throw new Error(`lab run ${runId} already has external services bound`)
      this.#stopped.delete(runId) // a rebound run's stale stop report is never its new binding's report
      resolver = LabExtResolverMap.fromEndpoints(binding.endpoints, binding.canonical)
    } catch (err) {
      try {
        await binding.close()
      } catch (closeErr) {
        throw new AggregateError(
          [err, closeErr],
          `lab run ${runId}: external services refused and their close also failed`,
        )
      }
      throw err
    }
    const sensors = openRunSensorJournal(binding.sensorJournal, targets)
    const attached = sensors.then(
      opened => opened,
      () => null, // the attach failure itself is rethrown below, after the binding is released
    )
    const execObserver: LabExecObserverPort = {
      fence: async signal => {
        const opened = await attached
        return opened === null
          ? { kind: 'disconnected', detail: 'run sensors failed to attach' }
          : opened.fence(signal)
      },
    }
    this.#runs.set(runId, {
      resolver,
      planeCaptures: { ...binding.planeCaptures, execObserver },
      sensors: attached,
      close: async () => {
        const report = await (await attached)?.close()
        await binding.close()
        return report ?? null
      },
    })
    try {
      await sensors
    } catch (err) {
      await this.release(runId)
      throw err
    }
    return resolver
  }

  /** Join a fork's app container to the run's sensors until the returned release runs (no-op: nothing bound). */
  async watchFork(
    runId: string,
    container: string,
    signal: AbortSignal,
  ): Promise<LabForkSensorRelease> {
    const sensors = await this.#runs.get(runId)?.sensors
    return sensors ? sensors.watchFork(container, signal) : () => Promise.resolve()
  }

  resolverFor(runId: string): LabExtResolverMap {
    return this.#runs.get(runId)?.resolver ?? EMPTY_LAB_EXT_RESOLVER_MAP
  }

  planeCapturesFor(runId: string): LabExtPlaneCaptures {
    const bound = this.#runs.get(runId)
    return bound === undefined
      ? { kind: 'unbound', reason: 'no_ext_services_bound' }
      : { kind: 'bound', port: bound.planeCaptures }
  }

  async release(runId: string): Promise<LabRunSensorReport | null> {
    const bound = this.#runs.get(runId)
    if (bound === undefined) {
      const stopped = this.#stopped.get(runId) ?? null
      this.#stopped.delete(runId)
      return stopped
    }
    this.#runs.delete(runId)
    return bound.close()
  }

  async releaseAll(): Promise<void> {
    const outcomes = await Promise.allSettled(
      [...this.#runs.keys()].map(async runId => ({ runId, report: await this.release(runId) })),
    )
    this.#stopped = new Map(
      outcomes.flatMap(o => {
        if (o.status !== 'fulfilled' || o.value.report === null) return []
        return [[o.value.runId, o.value.report] as const]
      }),
    )
    const errors = outcomes.flatMap(o => (o.status === 'rejected' ? [o.reason as unknown] : []))
    if (errors.length === 1) throw errors[0]
    if (errors.length > 1)
      throw new AggregateError(errors, 'lab runner: closing external services failed')
  }
}
