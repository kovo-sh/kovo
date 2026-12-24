/**
 * Why an attached origin has no ONE container behind it (`layer: runtime`). Only two topologies are standing facts, each
 * read between two snapshots of every container that claims the port, in any state:
 *   - `host_native_loopback`: something accepts connections on the origin while neither snapshot holds a claim;
 *   - `several_compose_projects`: the claims are the running services of several compose projects that publish the
 *     origin, the same starts of them in both snapshots.
 * Anything else (a stopped publisher, a container on the host's network, a free port) is the stack moving
 * (`template_retargeting`): who holds the port is not attested. An engine fault rejects.
 */
import { isDeepStrictEqual } from 'node:util'
import { connectTcp } from '../../boundary/transport/transport-socket.ts'
import type { AttestedStandingContainer } from '../../core/ports/target-forkability.ts'
import { stripBracketsAndZone } from '../../core/ports/floor-and-load.ts'
import type { DbPlantExecutor } from './db-plant.ts'
import { standingServiceOf } from './lab-container-lifecycle.ts'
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

/** Whether a port map (`HostConfig.PortBindings`, `NetworkSettings.Ports`) has host `port`, on any address. */
const bindsPort = (portMap: unknown, port: string): boolean =>
  Object.values(asRecord(portMap))
    .flatMap(bindings => (Array.isArray(bindings) ? (bindings as unknown[]) : []))
    .some(b => coversPort(asRecord(b).HostPort, port))

/** A listed container that holds or could hold the port, as one snapshot saw it. */
interface PortClaim {
  readonly id: string
  readonly name: string
  /** The compose service it is, while it is up. */
  readonly service: AttestedStandingContainer | null
  /** Changes whenever it starts again. */
  readonly incarnation: string
}

/** Every listed container, in any state, that publishes `port`, is configured to, or is on the host's own network. */
async function portClaims(
  exec: DbPlantExecutor,
  port: string,
  signal: AbortSignal,
): Promise<readonly PortClaim[]> {
  const list = ['ps', '--all', '--quiet', '--no-trunc']
  assertSandboxRuleArgv(list, 'lab')
  const ids = (await exec.run(list, signal)).split('\n').flatMap(id => id.trim() || [])
  if (ids.length === 0) return []
  const argv = ['inspect', '--type', 'container', '--format', '{{json .}}', ...ids]
  assertSandboxRuleArgv(argv, 'lab')
  return (await exec.run(argv, signal)).split('\n').flatMap(line => {
    if (line.trim() === '') return []
    const doc = asRecord(JSON.parse(line) as unknown)
    const { PortBindings, NetworkMode } = asRecord(doc.HostConfig)
    const claims =
      NetworkMode === 'host' ||
      bindsPort(PortBindings, port) ||
      bindsPort(asRecord(doc.NetworkSettings).Ports, port)
    if (!claims) return []
    const { Status, StartedAt } = asRecord(doc.State)
    const incarnation = JSON.stringify([Status, StartedAt, doc.RestartCount])
    const service = standingServiceOf(doc)
    return [{ id: String(doc.Id), name: String(doc.Name), service, incarnation }]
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

const moving = (detail: string): RefusedFinding => unsettled('template_retargeting', detail)

/** The finding for an origin `resolveAttachContainersByOrigin` answered `unresolved` for. */
export async function attachUnresolvedFinding(
  exec: DbPlantExecutor,
  origin: string,
  signal: AbortSignal,
): Promise<RefusedFinding> {
  const port = attachOriginPort(origin)
  const before = await portClaims(exec, port, signal)
  const publishers = await originPublishers(exec, port, signal)
  const [claim] = before
  if (publishers.length === 0) {
    if (claim !== undefined) return moving(`${claim.name} may hold port ${port}`)
    if (!(await originListens(origin, port, signal)))
      return moving(`nothing listens on port ${port}`)
  }
  const after = await portClaims(exec, port, signal)
  if (!isDeepStrictEqual(after, before))
    return moving(`the containers that may hold port ${port} are changing`)
  if (publishers.length === 0) {
    const topology = { kind: 'host_native_loopback', publishingContainers: 0 } as const
    return { kind: 'standing', reason: 'attach_target_unresolvable', topology }
  }
  const publishing = new Set(publishers.map(p => p.id))
  const byProject = new Map<
    string,
    { readonly project: string; readonly container: AttestedStandingContainer }
  >()
  for (const { id, name, service } of before) {
    if (service === null || !publishing.delete(id))
      return moving(`${name} is no running compose service that publishes port ${port}`)
    byProject.set(service.composeProject, { project: service.composeProject, container: service })
  }
  const [first, second, ...rest] = byProject.values()
  if (publishing.size > 0 || first === undefined || second === undefined)
    return moving(`the holder of port ${port} is changing`)
  const projects = [first, second, ...rest] as const
  const topology = { kind: 'several_compose_projects', projects } as const
  return { kind: 'standing', reason: 'attach_target_unresolvable', topology }
}
