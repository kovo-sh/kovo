/**
 * One-shot lab services (a seed, a migration, Kovo's own `kovo-trust`): a service another service depends on with
 * `condition: service_completed_successfully` runs once and exits. `docker compose up --wait` can report such a
 * service's exit as a failed start even when it exited 0, so `kovo lab boot` reads the container states: when every
 * stopped service is a one-shot that exited 0, the boot waits for the long-running services alone instead of failing.
 * A one-shot that exits non-zero still fails the boot (with its log tail).
 */
import { TRUST_SERVICE } from './lab-egress.mjs'

/**
 * @typedef {ReturnType<typeof import('./stack.mjs').parseComposePs>[number]} ServiceState
 * @typedef {{ kind: 'seeded', waitFor: string[] } | { kind: 'failed' }} OneShotOutcome `seeded`: every stopped
 *   service is a one-shot that exited 0; `waitFor` lists the long-running services still to wait for
 */

/**
 * Names of the one-shot services of a normalized compose model (`compose config --format json`), plus `kovo-trust`.
 * @param {{ services?: Record<string, { depends_on?: Record<string, { condition?: string }> }> }} model
 * @returns {Set<string>}
 */
export function oneShotServices(model) {
  const names = new Set([TRUST_SERVICE])
  for (const service of Object.values(model?.services ?? {}))
    for (const [dependency, spec] of Object.entries(service?.depends_on ?? {}))
      if (spec?.condition === 'service_completed_successfully') names.add(dependency)
  return names
}

/** A one-shot that ran to completion. @param {ServiceState} state @param {Set<string>} oneShots */
export const completedOneShot = (state, oneShots) =>
  oneShots.has(state.service) && state.state === 'exited' && state.exitCode === 0

/**
 * After a failed `compose up --wait`: did it fail only because one-shots exited 0?
 * @param {ServiceState[]} states `compose ps --all` rows
 * @param {Set<string>} oneShots {@link oneShotServices}
 * @returns {OneShotOutcome}
 */
export function oneShotOutcome(states, oneShots) {
  const done = states.filter(s => completedOneShot(s, oneShots))
  const rest = states.filter(s => !completedOneShot(s, oneShots))
  const stopped = s => s.state === 'exited' || s.state === 'dead' || s.health === 'unhealthy'
  if (done.length === 0 || rest.length === 0 || rest.some(stopped)) return { kind: 'failed' }
  return { kind: 'seeded', waitFor: [...new Set(rest.map(s => s.service))].sort() }
}
