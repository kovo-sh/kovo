/**
 * Whether a container the engine inspected is part of a target's standing topology (`layer: runtime`), read from its
 * labels alone. A `compose run` container leaves on its own and another Kovo run's container leaves with that run, so
 * neither can ever prove that a target is permanently unforkable.
 */
import type { AttestedStandingContainer } from '../../core/ports/target-forkability.ts'
import { LAB_LABELS } from './lab-proxy-spec.ts'

const COMPOSE_ONE_OFF_LABEL = 'com.docker.compose.oneoff'

/** Compose stamps `True` on a `compose run` container and `False` on a service's; any other value is not a service. */
export function isComposeOneOff(labels: Readonly<Record<string, unknown>>): boolean {
  const stamped = labels[COMPOSE_ONE_OFF_LABEL]
  return stamped !== undefined && stamped !== 'False'
}

/** Whether a container beside run `runId`'s primary stays: neither a one-off nor another Kovo run's. */
export function isStandingBeside(
  labels: Readonly<Record<string, unknown>>,
  runId: string,
): boolean {
  const otherRun = labels[LAB_LABELS.lab] === '1' && labels[LAB_LABELS.run] !== runId
  return !isComposeOneOff(labels) && !otherRun
}

/** One container found beside the primary, and whether it is standing topology. */
export interface SurveyedContainer {
  readonly containerId: string
  readonly standing: boolean
}

/** The standing ones among `found`, once each. */
export function standingContainersOf(
  found: readonly SurveyedContainer[],
): AttestedStandingContainer[] {
  const ids = new Set(found.flatMap(c => (c.standing ? [c.containerId] : [])))
  return [...ids].map(containerId => ({ containerId, composeOneOff: false }))
}
