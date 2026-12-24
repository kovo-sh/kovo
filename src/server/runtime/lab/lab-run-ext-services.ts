/**
 * Run-scoped lab external services (c57 split-horizon): the started `LabExternalServicesHost` a run's lab advertises
 * (OIDC IdP / HTTP sink / SMTP inbox) and the ONE `LabExtResolverMap` built over its loopback endpoints.
 *
 * - `bind` validates the canonical origins through {@link LabExtResolverMap.fromEndpoints}; a refused origin, or a
 *   second binding for the same run, closes the handed-in host before rethrowing (fail closed, nothing left listening).
 * - `resolverFor` is the run's map, or the empty map when the run has no external services (never `undefined`).
 * - `planeCapturesFor` is the run's read-only SMTP / HTTP / physical-sensor / IdP-issuance capture planes, else `unbound`.
 * - `release` / `releaseAll` close every bound host exactly once and forget the run (LabRunner stop / stopAll).
 */
import { LabExtResolverMap } from './lab-ext-resolver.ts'
import type { LabExtCanonicalOrigin } from './lab-ext-resolver.ts'
import type { LabExternalEndpoints } from './lab-external-host.ts'
import type { DockerRunner } from './lab-proxy-spec.ts'
import type { MockHttpSink } from './ext-mock-http.ts'
import type { MockSmtpInbox } from './ext-mock-smtp.ts'
import type { IdpIssuanceLedgerPlane } from './ext-oidc-issuance-ledger.ts'
import type { DbWireAstJournal } from './lab-db-wire-ast.ts'
import type { LabPhysicalSensorJournal } from './physical-sensor-envelope.ts'

/**
 * Views of the ext host's sealed capture planes: cross-plane bindings only read them; the one host-only write is
 * `sensors.watchSecret` (the prove host's run secrets join the physical sensor journal's watch list, digest-only).
 */
export interface LabExtPlaneCapturePort {
  readonly smtp: Pick<MockSmtpInbox, 'list' | 'get' | 'extractLinks' | 'telemetry'>
  readonly http: Pick<MockHttpSink, 'exchanges' | 'exchange' | 'telemetry'>
  readonly sensors: Pick<
    LabPhysicalSensorJournal,
    'envelopeFor' | 'status' | 'telemetry' | 'watchSecret'
  >
  /** The mock IdP's issuance ledger: host-signed snapshots in host `seq` order, read back fail closed. */
  readonly oidc: IdpIssuanceLedgerPlane
}

/** A run's capture planes: `bound` once its ext host is bound, else `unbound` (never a silent empty plane). */
export type LabExtPlaneCaptures =
  | { readonly kind: 'bound'; readonly port: LabExtPlaneCapturePort }
  | { readonly kind: 'unbound'; readonly reason: 'no_ext_services_bound' }

/** The run's live target containers (app + worker sidecars; never Kovo's proxy / runner / browser) and their engine. */
export interface LabRunSensorContainers {
  readonly containers: readonly string[]
  readonly docker: DockerRunner
  /** Host directories of the run's fs sentinels (kernel-inode file-open witnesses); empty when none is mounted. */
  readonly fsSentinelRoots: readonly string[]
  /** Record the SQL commands of the lab's DB taps on `journal` until the returned detach runs. */
  readonly attachDbWireJournal: (journal: DbWireAstJournal) => () => void
}

/** A started ext host handed to the run: its bound endpoints, the canonical origins it advertises, its one teardown. */
export interface LabRunExtServicesBinding {
  readonly endpoints: LabExternalEndpoints
  readonly canonical: readonly LabExtCanonicalOrigin[]
  /** The host's own SMTP inbox / HTTP sink / physical-sensor journal / IdP issuance ledger, read-only. */
  readonly planeCaptures: LabExtPlaneCapturePort
  /** Attach the host's sensor journal to the lab's DB taps and eBPF collector; an unavailable sensor never throws. */
  attachSensors(targets: LabRunSensorContainers): Promise<void>
  close(): Promise<void>
}

const EMPTY_LAB_EXT_RESOLVER_MAP = new LabExtResolverMap([])

export class LabRunExtServices {
  readonly #runs = new Map<
    string,
    {
      resolver: LabExtResolverMap
      planeCaptures: LabExtPlaneCapturePort
      close: () => Promise<void>
    }
  >()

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
    const detachers: Array<() => void> = []
    this.#runs.set(runId, {
      resolver,
      planeCaptures: binding.planeCaptures,
      close: () => {
        for (const detach of detachers) detach()
        return binding.close()
      },
    })
    try {
      await binding.attachSensors({
        ...targets,
        attachDbWireJournal: journal => {
          const detach = targets.attachDbWireJournal(journal)
          detachers.push(detach)
          return detach
        },
      })
    } catch (err) {
      await this.release(runId)
      throw err
    }
    return resolver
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

  async release(runId: string): Promise<void> {
    const bound = this.#runs.get(runId)
    if (bound === undefined) return
    this.#runs.delete(runId)
    await bound.close()
  }

  async releaseAll(): Promise<void> {
    const outcomes = await Promise.allSettled(
      [...this.#runs.keys()].map(runId => this.release(runId)),
    )
    const errors = outcomes.flatMap(o => (o.status === 'rejected' ? [o.reason as unknown] : []))
    if (errors.length === 1) throw errors[0]
    if (errors.length > 1)
      throw new AggregateError(errors, 'lab runner: closing external services failed')
  }
}
