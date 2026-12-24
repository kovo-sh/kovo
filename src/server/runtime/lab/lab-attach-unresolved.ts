/**
 * Why an attached origin has no ONE container behind it (`layer: runtime`): a standing fact only when a healthy engine
 * attests that running services of several compose projects publish the port, or that a host-native server holds it.
 * The second needs positive evidence, since an empty listing is also what a stack between two containers looks like:
 * something accepts connections on the origin while two snapshots around that connect, equal to each other, hold no
 * container that publishes the port or could be about to. An exited container configured to publish it is about to only
 * while the port is free: whoever holds the port keeps that container from starting. Anything else is the stack moving
 * (`template_retargeting`). An engine fault rejects.
 */
import { isDeepStrictEqual } from 'node:util'
import { connectTcp } from '../../boundary/transport/transport-socket.ts'
import { stripBracketsAndZone } from '../../core/ports/floor-and-load.ts'
import type { DbPlantExecutor } from './db-plant.ts'
import { composeServiceOf } from './lab-container-lifecycle.ts'
import { unsettled } from './lab-s0-forkability.ts'
import type { RefusedFinding } from './lab-s0-forkability.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'
import { attachOriginPort, bindReachesLoopback, originPublishers } from './target-log-reader.ts'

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

/** Whether a port map (`HostConfig.PortBindings`, `NetworkSettings.Ports`) has `port` where loopback reaches it. */
const bindsPort = (portMap: unknown, port: string): boolean =>
  Object.values(asRecord(portMap))
    .flatMap(bindings => (Array.isArray(bindings) ? (bindings as unknown[]) : []))
    .map(asRecord)
    .some(b => coversPort(b.HostPort, port) && bindReachesLoopback(String(b.HostIp ?? '')))

/** A listed container configured to publish the port, as one snapshot saw it. */
interface ConfiguredPublisher {
  readonly id: string
  readonly name: string
  /** Exited, holding no port: it publishes again only if it can bind the port. */
  readonly exited: boolean
  readonly startedAt: string
}

/** Every listed container, in any state, configured to publish `port` where the host's loopback reaches it. */
async function configuredPublishers(
  exec: DbPlantExecutor,
  port: string,
  signal: AbortSignal,
): Promise<readonly ConfiguredPublisher[]> {
  const list = ['ps', '--all', '--quiet', '--no-trunc']
  assertSandboxRuleArgv(list, 'lab')
  const ids = (await exec.run(list, signal)).split('\n').flatMap(id => id.trim() || [])
  if (ids.length === 0) return []
  const argv = ['inspect', '--type', 'container', '--format', '{{json .}}', ...ids]
  assertSandboxRuleArgv(argv, 'lab')
  return (await exec.run(argv, signal)).split('\n').flatMap(line => {
    if (line.trim() === '') return []
    const doc = asRecord(JSON.parse(line) as unknown)
    if (!bindsPort(asRecord(doc.HostConfig).PortBindings, port)) return []
    const state = asRecord(doc.State)
    const exited =
      state.Status === 'exited' &&
      state.Running === false &&
      !bindsPort(asRecord(doc.NetworkSettings).Ports, port)
    const startedAt = String(state.StartedAt ?? '')
    return [{ id: String(doc.Id), name: String(doc.Name), exited, startedAt }]
  })
}

/** Whether something accepts a TCP connection on `origin` now; any failure but a refused connect rejects. */
async function originListens(origin: string, port: string, signal: AbortSignal): Promise<boolean> {
  const host = stripBracketsAndZone(new URL(origin).hostname)
  try {
    const socket = await connectTcp(host, Number(port), signal)
    socket.destroy()
    return true
  } catch (err) {
    signal.throwIfAborted()
    if ((err as NodeJS.ErrnoException).code === 'ECONNREFUSED') return false
    throw err
  }
}

/** The finding for an origin no running container publishes: a host-native server, or the stack moving. */
async function unpublishedFinding(
  exec: DbPlantExecutor,
  origin: string,
  port: string,
  signal: AbortSignal,
): Promise<RefusedFinding> {
  const moving = (detail: string): RefusedFinding => unsettled('template_retargeting', detail)
  const before = await configuredPublishers(exec, port, signal)
  const starting = before.find(c => !c.exited)
  if (starting !== undefined)
    return moving(`${starting.name} is configured to publish port ${port}`)
  if (!(await originListens(origin, port, signal))) {
    const [pending] = before
    return moving(
      pending === undefined
        ? `nothing listens on port ${port}`
        : `${pending.name} is configured to publish port ${port}, which is free`,
    )
  }
  const after = await configuredPublishers(exec, port, signal)
  if (!isDeepStrictEqual(after, before) || (await originPublishers(exec, port, signal)).length > 0)
    return moving(`the containers configured to publish port ${port} are changing`)
  const topology = { kind: 'host_native_loopback', publishingContainers: 0 } as const
  return { kind: 'standing', reason: 'attach_target_unresolvable', topology }
}

/** The finding for an origin `resolveAttachContainersByOrigin` answered `unresolved` for. */
export async function attachUnresolvedFinding(
  exec: DbPlantExecutor,
  origin: string,
  signal: AbortSignal,
): Promise<RefusedFinding> {
  const port = attachOriginPort(origin)
  const publishers = await originPublishers(exec, port, signal)
  if (publishers.length === 0) return unpublishedFinding(exec, origin, port, signal)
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
