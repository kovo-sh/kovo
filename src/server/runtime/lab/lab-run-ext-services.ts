/**
 * Run-scoped lab external services (c57 split-horizon): the started `LabExternalServicesHost` a run's lab advertises
 * (OIDC IdP / HTTP sink / SMTP inbox) and the ONE `LabExtResolverMap` built over its loopback endpoints.
 *
 * - `bind` validates the canonical origins through {@link LabExtResolverMap.fromEndpoints}; a refused origin, or a
 *   second binding for the same run, closes the handed-in host before rethrowing (fail closed, nothing left listening).
 * - `resolverFor` is the run's map, or the empty map when the run has no external services (never `undefined`).
 * - `release` / `releaseAll` close every bound host exactly once and forget the run (LabRunner stop / stopAll).
 */
import { LabExtResolverMap } from './lab-ext-resolver.ts'
import type { LabExtCanonicalOrigin } from './lab-ext-resolver.ts'
import type { LabExternalEndpoints } from './lab-external-host.ts'

/** A started ext host handed to the run: its bound endpoints, the canonical origins it advertises, its one teardown. */
export interface LabRunExtServicesBinding {
  readonly endpoints: LabExternalEndpoints
  readonly canonical: readonly LabExtCanonicalOrigin[]
  close(): Promise<void>
}

const EMPTY_LAB_EXT_RESOLVER_MAP = new LabExtResolverMap([])

export class LabRunExtServices {
  readonly #runs = new Map<string, { resolver: LabExtResolverMap; close: () => Promise<void> }>()

  async bind(runId: string, binding: LabRunExtServicesBinding): Promise<LabExtResolverMap> {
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
    this.#runs.set(runId, { resolver, close: () => binding.close() })
    return resolver
  }

  resolverFor(runId: string): LabExtResolverMap {
    return this.#runs.get(runId)?.resolver ?? EMPTY_LAB_EXT_RESOLVER_MAP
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
