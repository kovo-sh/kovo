/**
 * Whether a container the engine inspected is part of a target's standing topology (`layer: runtime`), read from its
 * labels alone. Membership is positive: a container stands beside a primary only as a service of the primary's own
 * compose project that runs now. An unlabelled `docker run` container, a service of another project, a `compose run`
 * container, an exited one and every container Kovo itself launched can leave while the target stays, so none of them
 * ever proves that a target is permanently unforkable.
 */
import type { AttestedStandingContainer } from '../../core/ports/target-forkability.ts'
import { LAB_LABELS } from './lab-proxy-spec.ts'
import { composeProjectsOf } from './target-log-reader.ts'

const COMPOSE_SERVICE_LABEL = 'com.docker.compose.service'
const COMPOSE_ONE_OFF_LABEL = 'com.docker.compose.oneoff'

type Labels = Readonly<Record<string, unknown>>
type InspectDoc = Readonly<Record<string, unknown>>

const asRecord = (value: unknown): Record<string, unknown> =>
  value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {}

/** Whether a primary leaves on its own: a `compose run` container, or one another Kovo run launched. */
export function isTransientPrimary(labels: Labels, runId: string): boolean {
  const oneOff = labels[COMPOSE_ONE_OFF_LABEL]
  const otherRun = labels[LAB_LABELS.lab] === '1' && labels[LAB_LABELS.run] !== runId
  return (oneOff !== undefined && oneOff !== 'False') || otherRun
}

/** Running container `containerId` as a compose service, or null unless its labels attest all of it. */
export function composeServiceOf(
  containerId: string,
  labels: Labels,
): AttestedStandingContainer | null {
  const [composeProject, ...otherProjects] = composeProjectsOf(labels)
  const composeService = labels[COMPOSE_SERVICE_LABEL]
  if (composeProject === undefined || otherProjects.length > 0) return null
  if (typeof composeService !== 'string' || composeService === '') return null
  if (labels[COMPOSE_ONE_OFF_LABEL] !== 'False' || labels[LAB_LABELS.lab] === '1') return null
  return { containerId, composeProject, composeService, composeOneOff: false }
}

/** An inspected container's labels (`{}` when it has none). */
export const labelsOfDoc = (doc: InspectDoc): Labels => asRecord(asRecord(doc.Config).Labels)

/** Whether an inspected container is up: running, and not between two restarts. */
export function isUp(doc: InspectDoc): boolean {
  const state = asRecord(doc.State)
  return state.Running === true && state.Restarting !== true
}

/** Whether an inspected container ran to its end and succeeded (a migration, an init step): nothing in it runs now. */
export function isCompleted(doc: InspectDoc): boolean {
  const { Status, Running, ExitCode, OOMKilled } = asRecord(doc.State)
  return Status === 'exited' && Running === false && ExitCode === 0 && OOMKilled !== true
}

/** Inspected container `doc` as a compose service that is up now, or null. */
export const standingServiceOf = (doc: InspectDoc): AttestedStandingContainer | null =>
  typeof doc.Id === 'string' && doc.Id !== '' && isUp(doc)
    ? composeServiceOf(doc.Id, labelsOfDoc(doc))
    : null

/** One container found beside the primary, and the running compose service it is (null: none, so it proves nothing). */
export interface SurveyedContainer {
  readonly containerId: string
  readonly service: AttestedStandingContainer | null
}

/** The compose services among `found`, once each. */
export function composeServicesAmong(
  found: readonly SurveyedContainer[],
): AttestedStandingContainer[] {
  return [
    ...new Map(
      found.flatMap(c => (c.service ? [[c.containerId, c.service] as const] : [])),
    ).values(),
  ]
}
