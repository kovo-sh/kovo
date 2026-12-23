/**
 * Why an attached origin has no ONE container behind it (`layer: runtime`): a standing fact only when a healthy engine
 * attests that nothing it manages publishes the port (a host-native loopback server) or that standing containers of
 * several compose projects do. A container about to publish it, or replicas of one project overlapping while they are
 * replaced, is the stack moving (`template_retargeting`). An engine fault rejects.
 */
import type { DbPlantExecutor } from './db-plant.ts'
import { isComposeOneOff } from './lab-container-lifecycle.ts'
import { unsettled } from './lab-s0-forkability.ts'
import type { RefusedFinding } from './lab-s0-forkability.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'
import { attachOriginPort, composeProjectsOf, originPublishers } from './target-log-reader.ts'

const asRecord = (value: unknown): Record<string, unknown> =>
  value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {}

/** Whether a container still publishes, or is yet to: it runs, restarts, or was created and never started. */
const mayPublish = (state: Record<string, unknown>): boolean =>
  state.Running === true || state.Restarting === true || state.Status === 'created'

/** A listed container configured to publish `port` that is not stopped for good, or null. */
async function pendingPublisher(
  exec: DbPlantExecutor,
  port: string,
  signal: AbortSignal,
): Promise<string | null> {
  const list = ['ps', '--all', '--quiet', '--no-trunc']
  assertSandboxRuleArgv(list, 'lab')
  const ids = (await exec.run(list, signal)).split('\n').flatMap(id => id.trim() || [])
  if (ids.length === 0) return null
  const argv = ['inspect', '--type', 'container', '--format', '{{json .}}', ...ids]
  assertSandboxRuleArgv(argv, 'lab')
  for (const line of (await exec.run(argv, signal)).split('\n')) {
    if (line.trim() === '') continue
    const doc = asRecord(JSON.parse(line) as unknown)
    const configured = Object.values(asRecord(asRecord(doc.HostConfig).PortBindings))
      .flatMap(bindings => (Array.isArray(bindings) ? (bindings as unknown[]) : []))
      .some(binding => asRecord(binding).HostPort === port)
    if (configured && mayPublish(asRecord(doc.State))) return String(doc.Name)
  }
  return null
}

/** The finding for an origin `resolveAttachContainersByOrigin` answered `unresolved` for. */
export async function attachUnresolvedFinding(
  exec: DbPlantExecutor,
  origin: string,
  signal: AbortSignal,
): Promise<RefusedFinding> {
  const port = attachOriginPort(origin)
  const publishers = await originPublishers(exec, port, signal)
  if (publishers.length === 0) {
    const pending = await pendingPublisher(exec, port, signal)
    if (pending !== null)
      return unsettled('template_retargeting', `${pending} is about to publish port ${port}`)
    const topology = { kind: 'host_native_loopback', publishingContainers: 0 } as const
    return { kind: 'standing', reason: 'attach_target_unresolvable', topology }
  }
  const byProject = new Map(
    publishers
      .filter(({ labels }) => !isComposeOneOff(labels))
      .flatMap(({ id, labels }) =>
        composeProjectsOf(labels).map(project => {
          const container = { containerId: id, composeOneOff: false } as const
          return [project, { project, container }] as const
        }),
      ),
  )
  const [first, second, ...rest] = byProject.values()
  if (first === undefined || second === undefined)
    return unsettled('template_retargeting', `the holder of port ${port} is changing`)
  const topology = {
    kind: 'several_compose_projects',
    projects: [first, second, ...rest],
  } as const
  return { kind: 'standing', reason: 'attach_target_unresolvable', topology }
}
