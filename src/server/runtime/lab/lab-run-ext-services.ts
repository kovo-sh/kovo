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
 *   `watchFork` joins a fork's containers to them (a run with nothing bound watches nothing).
 * - `release` / `releaseAll` close every bound run's clones and sensors, then its host (LabRunner stop / stopAll). One that
 *   does not close skips none of the others; it stays the run's until a later release closes it
 *   (`lab-ext-services-machine.ts`). `release` returns the run's final sensor report (`null`: nothing was bound).
 *   A run `releaseAll` closed (engine stop) keeps its final report until its owner's later `release` reads it once,
 *   so a stop that runs before the owner's own release never turns a sensor that ran into `null` / detached.
 */
import { dirname } from 'node:path'
import { isErr, isOk, mapResult, tryResult, tryResultAsync } from '../../core/fx/result.ts'
import type { AnyOf } from '../../interlock/machine.ts'
import { keep } from '../../interlock/memory.ts'
import { type GiveBack, giveAllBack } from './lab-machine.ts'
import { No, On, Services, services } from './lab-ext-services-machine.ts'
import type { BoundServices, SensorEnd } from './lab-ext-services-machine.ts'
import { LabExtResolverMap } from './lab-ext-resolver.ts'
import type { LabExtCanonicalOrigin } from './lab-ext-resolver.ts'
import type {
  LabExtCloneScope,
  LabExternalEndpoints,
  LabExternalServicesHost,
} from './lab-external-host.ts'
import type { LaunchedCopy } from './lab-launched-copy.ts'
import type { VmForkContainerId } from './lab-proxy-egress-sink.ts'
import type { MockHttpSink } from './ext-mock-http.ts'
import type { MockSmtpInbox } from './ext-mock-smtp.ts'
import type { IdpIssuanceLedgerPlane } from './ext-oidc-issuance-ledger.ts'
import type { LabPhysicalSensorJournal } from './physical-sensor-envelope.ts'
import { NOTHING_WATCHED, openRunSensorJournal } from './lab-runner-sensors.ts'
import type { LabSqliteStatementLog } from './lab-sqlite-statement-log.ts'
import type {
  LabExecObserverPort,
  LabForkSensorWatch,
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
  readonly #runs = keep(services, {
    born: Services.Unbound(),
    together: () => {},
    tools: {},
    crashed: (runId, error) => {
      console.error(`[lab] run ${runId}: a bug in closing its external services`, error)
    },
  })
  readonly #adoptersOf: (labRunId: string) => readonly string[]

  /** `adoptersOf`: the runs that adopted a lab booted under another id (none unless given). */
  constructor(adoptersOf: (labRunId: string) => readonly string[] = () => []) {
    this.#adoptersOf = adoptersOf
  }

  /** The binding that serves the forks of the lab booted under `labRunId`. */
  #ofLab(labRunId: string) {
    for (const id of [labRunId, ...this.#adoptersOf(labRunId)]) {
      const bound = this.#boundOf(id)
      if (bound !== undefined) return bound
    }
    return undefined
  }

  #boundOf(runId: string): BoundServices | undefined {
    const now = this.#runs.read(runId)
    return now.kind === 'Bound' ? now.services : undefined
  }

  /** Validate + record the binding, then attach its sensors to `targets` (a failed attach releases the binding). */
  async bind(
    runId: string,
    binding: LabRunExtServicesBinding,
    targets: LabRunSensorContainers,
  ): Promise<LabExtResolverMap> {
    const resolver = tryResult(
      () => {
        const now = this.#runs.read(runId)
        if (now.kind === 'Bound' || now.kind === 'Closing' || now.kind === 'Left')
          throw new Error(`lab run ${runId} ${No[now.kind]}`)
        return LabExtResolverMap.fromEndpoints(binding.endpoints, binding.canonical)
      },
      error => error,
    )
    if (isErr(resolver)) {
      const closed = await giveAllBack([() => binding.close()])
      if (isErr(closed))
        throw new AggregateError(
          [resolver.error, closed.error.error],
          `lab run ${runId}: external services refused and their close also failed`,
        )
      throw resolver.error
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
    let end: SensorEnd = { kind: 'none' }
    const open = new Set<GiveBack>([
      async () => {
        const report = await (await attached)?.close()
        if (report !== undefined) end = { kind: 'reported', report }
      },
      () => binding.close(),
    ])
    const bound: BoundServices = {
      host: binding.host,
      endpoints: binding.endpoints,
      resolver: resolver.value,
      clones,
      planeCaptures: { ...binding.planeCaptures, execObserver },
      sensors: attached,
      sqliteStatementLog: () => live?.sqliteStatementLog() ?? null,
      close: async () => {
        const closed = await giveAllBack([
          ...[...clones].map(([id, scope]) => async () => {
            await scope.close()
            clones.delete(id)
          }),
          ...[...open].map(step => async () => {
            await step()
            open.delete(step)
          }),
        ])
        return mapResult(closed, () => end)
      },
    }
    this.#send(runId, On.Bind({ services: bound }))
    const opened = await tryResultAsync(
      () => sensors,
      error => error,
    )
    if (isOk(opened)) return resolver.value
    const released = await tryResultAsync(
      () => this.release(runId),
      error => error,
    )
    if (isErr(released))
      throw new AggregateError(
        [opened.error, released.error],
        `lab run ${runId}: its sensors did not attach and its external services did not all close`,
      )
    throw opened.error
  }

  /** Join the containers of a copy to the run's sensors until the release runs (`refused`: nothing bound). */
  async watchFork(copy: LaunchedCopy, signal: AbortSignal): Promise<LabForkSensorWatch> {
    const sensors = await this.#ofLab(copy.runId)?.sensors
    return sensors ? sensors.watchFork(copy.containers, signal) : NOTHING_WATCHED
  }

  resolverFor(runId: string): LabExtResolverMap {
    return this.#boundOf(runId)?.resolver ?? EMPTY_LAB_EXT_RESOLVER_MAP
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
    return this.#boundOf(runId)?.sqliteStatementLog() ?? null
  }

  planeCapturesFor(runId: string): LabExtPlaneCaptures {
    const bound = this.#boundOf(runId)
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
    return async () => {
      await scope.close()
      if (clones.get(containerId) === scope) clones.delete(containerId)
    }
  }

  planeCapturesForClone(runId: string, containerId: VmForkContainerId): LabExtCloneCaptures {
    const bound = this.#ofLab(runId)
    if (bound === undefined) return { kind: 'unbound', reason: 'no_ext_services_bound' }
    const scope = bound.clones.get(containerId)
    if (scope === undefined) return { kind: 'unbound', reason: 'vm_clone_not_bound' }
    const { smtp, http, sensors, oidc } = scope
    const execObserver = CLONE_EXEC_OBSERVER
    return { kind: 'bound', port: { smtp, http, sensors, oidc, execObserver } }
  }

  #send(runId: string, event: AnyOf<typeof On>): void {
    const sent = this.#runs.send(runId, event)
    if (isErr(sent)) throw new Error(`lab run ${runId} ${sent.error}`)
  }

  async release(runId: string): Promise<LabRunSensorReport | null> {
    const end = await this.#close(runId)
    if (end.kind !== 'Closed') return null
    this.#send(runId, On.Read())
    return end.report
  }

  async releaseAll(): Promise<void> {
    for (const runId of this.#runs.known()) this.#send(runId, On.Read()) // what the last one left unread
    const ended = await giveAllBack(this.#runs.known().map(runId => () => this.#close(runId)))
    if (isErr(ended)) throw ended.error.error
  }

  /** Closes what the run has bound, or waits for whoever does so already. */
  async #close(runId: string): Promise<Services> {
    this.#send(runId, On.Close())
    const end = await this.#runs.until(runId, s => s.kind !== 'Closing')
    if (end.kind === 'Left') throw end.failure.error
    return end
  }
}
