/**
 * Run-scoped lab external services (c57 split-horizon): the started `LabExternalServicesHost` a run's lab advertises
 * (OIDC IdP / HTTP sink / SMTP inbox) and the ONE `LabExtResolverMap` built over its loopback endpoints.
 *
 * - `bind` validates the canonical origins through {@link LabExtResolverMap.fromEndpoints}; a refused origin, or a
 *   second binding for the same run, closes the handed-in host before rethrowing (fail closed, nothing left listening).
 * - `resolverFor` is the run's map, or the empty map when the run has no external services (never `undefined`).
 * - `planeCapturesFor` is the run's read-only SMTP / HTTP / physical-sensor / IdP-issuance capture planes, else `unbound`.
 * - `extHostFor` is the bound host itself, to open such a clone's scope on.
 * - A fork carries the run id its lab was booted under. `watchFork`, `extHostFor` and the clone calls take that id, and
 *   find the binding under it, else under a run that adopted the lab (`LabRunner.adoptLabTarget`).
 * - `servesSocketsIn` is whether that host's own sockets are the ones in a directory.
 * - `bindClone` adds a snapshot-fork clone's own mail / HTTP / sensor captures; `planeCapturesForClone` reads only those,
 *   never the run's or a sibling's. Closing the run closes every clone scope still bound.
 * - The run's sensors (`lab-runner-sensors.ts`) attach to the bound host's journal right after the binding records;
 *   `watchFork` joins a fork's app container to them (a run with nothing bound watches nothing).
 * - `release` / `releaseAll` close every bound run's sensors, then its host, exactly once and forget the run
 *   (LabRunner stop / stopAll); `release` returns the run's final sensor report (`null`: nothing was bound).
 *   A run `releaseAll` closed (engine stop) keeps its final report until its owner's later `release` reads it once,
 *   so a stop that runs before the owner's own release never turns a sensor that ran into `null` / detached.
 */
import { dirname } from 'node:path'
import { LabExtResolverMap } from './lab-ext-resolver.ts'
import type { LabExtCanonicalOrigin } from './lab-ext-resolver.ts'
import type {
  LabExtCloneScope,
  LabExternalEndpoints,
  LabExternalServicesHost,
} from './lab-external-host.ts'
import type { VmForkContainerId } from './lab-proxy-egress-sink.ts'
import type { MockHttpSink } from './ext-mock-http.ts'
import type { MockSmtpInbox } from './ext-mock-smtp.ts'
import type { IdpIssuanceLedgerPlane } from './ext-oidc-issuance-ledger.ts'
import type { LabPhysicalSensorJournal } from './physical-sensor-envelope.ts'
import { openRunSensorJournal } from './lab-runner-sensors.ts'
import type { LabSqliteStatementLog } from './lab-sqlite-statement-log.ts'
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
  /** The run's eBPF exec observer (`LabRunSensors.status` / `.fence`): records land on `sensors`. */
  readonly execObserver: LabExecObserverPort
}

/** The ext host's own planes: the run registry adds the run's exec observer once its sensors attach. */
export type LabExtHostPlaneCaptures = Omit<LabExtPlaneCapturePort, 'execObserver'>

/** A run's capture planes: `bound` once its ext host is bound, else `unbound` (never a silent empty plane). */
export type LabExtPlaneCaptures =
  | { readonly kind: 'bound'; readonly port: LabExtPlaneCapturePort }
  | { readonly kind: 'unbound'; readonly reason: 'no_ext_services_bound' }

/** One clone's capture planes; `vm_clone_not_bound` never falls back to the run's own. */
export type LabExtCloneCaptures =
  | LabExtPlaneCaptures
  | { readonly kind: 'unbound'; readonly reason: 'vm_clone_not_bound' }

/** The host's eBPF sensor watches host cgroups; nothing a clone executes is in one. */
const CLONE_EXEC_UNOBSERVED = {
  kind: 'unavailable',
  reason: 'cgroup_unmapped',
  detail: 'a VM clone runs outside every host cgroup',
} as const

const CLONE_EXEC_OBSERVER: LabExecObserverPort = {
  status: () => CLONE_EXEC_UNOBSERVED,
  fence: () => Promise.resolve(CLONE_EXEC_UNOBSERVED),
}

/** The one thing a clone's relays need of the ext host. */
export type LabExtCloneHost = Pick<LabExternalServicesHost, 'openCloneScope'>

/** A started ext host handed to the run: its bound endpoints, the canonical origins it advertises, its one teardown. */
export interface LabRunExtServicesBinding {
  /** Opens the scope each snapshot-fork clone of the run is served on. */
  readonly host: LabExtCloneHost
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
      host: LabExtCloneHost
      endpoints: LabExternalEndpoints
      resolver: LabExtResolverMap
      planeCaptures: LabExtPlaneCapturePort
      sensors: Promise<LabRunSensors | null>
      sqliteStatementLog: () => LabSqliteStatementLog | null
      clones: Map<VmForkContainerId, LabExtCloneScope>
      close: () => Promise<LabRunSensorReport | null>
    }
  >()
  /** Final reports of the runs the last `releaseAll` closed, each read (and dropped) by that run's next `release`. */
  #stopped = new Map<string, LabRunSensorReport>()
  readonly #adoptersOf: (labRunId: string) => readonly string[]

  /** `adoptersOf`: the runs that adopted a lab booted under another id (none unless given). */
  constructor(adoptersOf: (labRunId: string) => readonly string[] = () => []) {
    this.#adoptersOf = adoptersOf
  }

  /** The binding that serves the forks of the lab booted under `labRunId`. */
  #ofLab(labRunId: string) {
    const bound = [labRunId, ...this.#adoptersOf(labRunId)].find(id => this.#runs.has(id))
    return bound === undefined ? undefined : this.#runs.get(bound)
  }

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
    let live: LabRunSensors | null = null
    const attached = sensors.then(
      opened => (live = opened),
      () => null, // the attach failure itself is rethrown below, after the binding is released
    )
    const execObserver: LabExecObserverPort = {
      // Nothing is attached until the attach settles; a failed one releases the whole binding below.
      status: () => live?.status() ?? { kind: 'detached' },
      fence: async signal => {
        const opened = await attached
        return opened === null
          ? { kind: 'disconnected', detail: 'run sensors failed to attach' }
          : opened.fence(signal)
      },
    }
    const clones = new Map<VmForkContainerId, LabExtCloneScope>()
    this.#runs.set(runId, {
      host: binding.host,
      endpoints: binding.endpoints,
      resolver,
      clones,
      planeCaptures: { ...binding.planeCaptures, execObserver },
      sensors: attached,
      sqliteStatementLog: () => live?.sqliteStatementLog() ?? null,
      close: async () => {
        await Promise.all([...clones.values()].map(scope => scope.close()))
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
    const sensors = await this.#ofLab(runId)?.sensors
    return sensors ? sensors.watchFork(container, signal) : () => Promise.resolve()
  }

  resolverFor(runId: string): LabExtResolverMap {
    return this.#runs.get(runId)?.resolver ?? EMPTY_LAB_EXT_RESOLVER_MAP
  }

  extHostFor(runId: string): LabExtCloneHost | undefined {
    return this.#ofLab(runId)?.host
  }

  /** Whether every socket of the run's external services is in `dir`: a front with it mounted serves this run. */
  servesSocketsIn(runId: string, dir: string): boolean {
    const endpoints = this.#ofLab(runId)?.endpoints
    if (endpoints === undefined) return false
    const { oidc, smtp, http } = endpoints
    return [oidc, smtp, http].every(({ socketPath }) => dirname(socketPath) === dir)
  }

  /** The run's SQLite statement log (`null`: nothing bound, or the target prepared no witnessed statement yet). */
  sqliteStatementLogFor(runId: string): LabSqliteStatementLog | null {
    return this.#runs.get(runId)?.sqliteStatementLog() ?? null
  }

  planeCapturesFor(runId: string): LabExtPlaneCaptures {
    const bound = this.#runs.get(runId)
    return bound === undefined
      ? { kind: 'unbound', reason: 'no_ext_services_bound' }
      : { kind: 'bound', port: bound.planeCaptures }
  }

  /** Bind a clone's captures to its run until the returned release (which also closes the scope) or the run's own. */
  bindClone(scope: LabExtCloneScope): () => Promise<void> {
    const { runId, containerId } = scope.clone
    const clones = this.#ofLab(runId)?.clones
    if (clones === undefined) throw new Error(`lab run ${runId} has no external services bound`)
    if (clones.has(containerId))
      throw new Error(`lab run ${runId} already has external services bound for ${containerId}`)
    clones.set(containerId, scope)
    return () => {
      if (clones.get(containerId) === scope) clones.delete(containerId)
      return scope.close()
    }
  }

  planeCapturesForClone(runId: string, containerId: VmForkContainerId): LabExtCloneCaptures {
    const bound = this.#ofLab(runId)
    if (bound === undefined) return { kind: 'unbound', reason: 'no_ext_services_bound' }
    const scope = bound.clones.get(containerId)
    if (scope === undefined) return { kind: 'unbound', reason: 'vm_clone_not_bound' }
    const { smtp, http, sensors } = scope
    const { oidc } = bound.planeCaptures
    const execObserver = CLONE_EXEC_OBSERVER
    return { kind: 'bound', port: { smtp, http, sensors, oidc, execObserver } }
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
