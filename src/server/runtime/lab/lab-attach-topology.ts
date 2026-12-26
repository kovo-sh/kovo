/**
 * The identity of an attached stack's running topology (`layer: runtime`): what a settled "no forkable database" answer
 * of `lab-fork-adapter-attach.ts` is about, so it is asked again only once the stack it was read from has changed.
 *
 * It covers every running container a DB discovery of the stack can reach: the primary, its compose project's containers,
 * and every container on a network one of those is on (a DSN alias anchors a database outside the project). Each one is
 * identified by its engine id (which fixes its image, env and mounts), its current start and its network endpoints, so a
 * recreated, restarted, added, removed or re-networked container is another topology. Unrelated containers are not in it.
 */
import type { DbPlantExecutor } from './db-plant.ts'
import { containerGone } from './lab-fork-pg-mounts.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'
import { composeProjectsOf } from './target-log-reader.ts'

export type AttachTopologyReading =
  | { readonly kind: 'observed'; readonly key: string }
  /** The engine did not identify every container's current start: equal to no other reading, itself included. */
  | { readonly kind: 'unattested' }

const asRecord = (value: unknown): Record<string, unknown> =>
  value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {}
const sortedNames = (value: unknown): unknown[] => (Array.isArray(value) ? [...value].sort() : [])

interface RunningContainer {
  readonly id: unknown
  readonly startedAt: unknown
  readonly state: readonly unknown[]
  readonly projects: readonly string[]
  readonly networks: Readonly<Record<string, unknown>>
}

function runningContainerOf(line: string): RunningContainer {
  const doc = asRecord(JSON.parse(line) as unknown)
  const state = asRecord(doc.State)
  return {
    id: doc.Id,
    startedAt: state.StartedAt,
    state: [state.Status ?? null, doc.RestartCount ?? null],
    projects: composeProjectsOf(asRecord(asRecord(doc.Config).Labels)),
    networks: asRecord(asRecord(doc.NetworkSettings).Networks),
  }
}

const endpointsOf = ({ networks }: RunningContainer): unknown[] =>
  Object.keys(networks)
    .sort()
    .map(name => {
      const { NetworkID, Aliases, DNSNames } = asRecord(networks[name])
      return [name, NetworkID ?? null, sortedNames(Aliases), sortedNames(DNSNames)]
    })

/**
 * The topology `primaryId` (of compose project `project`) runs in now. The listing is host-wide, so a container of any
 * stack may be removed before its `inspect`: that reading is `unattested`. Any other engine fault rejects.
 */
export async function readAttachTopology(
  exec: Pick<DbPlantExecutor, 'run'>,
  input: {
    readonly primaryId: string
    readonly project: string | null
    readonly signal: AbortSignal
  },
): Promise<AttachTopologyReading> {
  const { primaryId, project, signal } = input
  const list = ['ps', '-q', '--no-trunc']
  assertSandboxRuleArgv(list, 'lab')
  const ids = (await exec.run(list, signal)).split('\n').flatMap(id => id.trim() || [])
  if (!ids.includes(primaryId)) return { kind: 'unattested' }
  const argv = ['inspect', '--type', 'container', '--format', '{{json .}}', ...ids]
  assertSandboxRuleArgv(argv, 'lab')
  let inspected: string
  try {
    inspected = await exec.run(argv, signal)
  } catch (err) {
    signal.throwIfAborted()
    if (!containerGone(err)) throw err
    return { kind: 'unattested' }
  }
  const running = inspected
    .split('\n')
    .flatMap(line => (line.trim() === '' ? [] : [runningContainerOf(line)]))
  const own = running.filter(
    c => c.id === primaryId || (project !== null && c.projects.includes(project)),
  )
  const ownNetworks = new Set(own.flatMap(c => Object.keys(c.networks)))
  const reachable = running.filter(
    c => own.includes(c) || Object.keys(c.networks).some(name => ownNetworks.has(name)),
  )
  const identified = reachable.every(
    c => typeof c.id === 'string' && typeof c.startedAt === 'string' && c.startedAt !== '',
  )
  if (!identified || !own.some(c => c.id === primaryId)) return { kind: 'unattested' }
  const containers = reachable
    .map(c => JSON.stringify([c.id, c.startedAt, c.state, endpointsOf(c)]))
    .sort()
  return { kind: 'observed', key: JSON.stringify([primaryId, project, containers]) }
}
