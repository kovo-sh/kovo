/**
 * Why an attached origin has no ONE container behind it (`layer: runtime`): a standing fact only when a healthy engine
 * attests that no container it manages, running or not, is configured to publish the port (a host-native loopback
 * server) or that running services of several compose projects do. A container that published it and exited, one about
 * to, or replicas of one project overlapping while they are replaced, is the stack moving (`template_retargeting`). An
 * engine fault rejects.
 */
import type { DbPlantExecutor } from './db-plant.ts'
import { composeServiceOf } from './lab-container-lifecycle.ts'
import { unsettled } from './lab-s0-forkability.ts'
import type { RefusedFinding } from './lab-s0-forkability.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'
import { attachOriginPort, originPublishers } from './target-log-reader.ts'

const asRecord = (value: unknown): Record<string, unknown> =>
  value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {}

/** Whether a configured `HostPort` (one port, or a `from-to` range the engine picks from) can be `port`. */
function coversPort(hostPort: unknown, port: string): boolean {
  if (typeof hostPort !== 'string') return false
  const [from = '', to = from] = hostPort.split('-')
  return from !== '' && Number(from) <= Number(port) && Number(port) <= Number(to)
}

/** A listed container, in any state (an exited one may be restarted), configured to publish `port`, or null. */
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
      .some(binding => coversPort(asRecord(binding).HostPort, port))
    if (configured) return String(doc.Name)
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
      return unsettled('template_retargeting', `${pending} is configured to publish port ${port}`)
    const topology = { kind: 'host_native_loopback', publishingContainers: 0 } as const
    return { kind: 'standing', reason: 'attach_target_unresolvable', topology }
  }
  const byProject = new Map(
    publishers.flatMap(({ id, labels }) => {
      const container = composeServiceOf(id, labels)
      if (container === null) return []
      const { composeProject: project } = container
      return [[project, { project, container }] as const]
    }),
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
