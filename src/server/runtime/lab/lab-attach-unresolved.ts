/**
 * Why an attached origin has no ONE container behind it (`layer: runtime`). Nothing read here is a standing fact of the
 * target, so every answer is `template_retargeting` with the reason in its `detail`:
 *   - containers that hold or could hold the port (several stacks, a stopped publisher, one on the host's network) say
 *     only that a stack is moving: another compose project's stack is never proof of the target's own topology;
 *   - a listener no container claims is not identified by a connect: a forwarder, another engine's proxy and a
 *     host-native app all accept it alike.
 * An engine fault rejects.
 */
import { connectTcp } from '../../boundary/egress/wire-stream.ts'
import { stripBracketsAndZone } from '../../core/ports/floor-and-load.ts'
import type { DbPlantExecutor } from './db-plant.ts'
import { engineItems, readEngineList } from './lab-engine-list.ts'
import { unsettled } from './lab-s0-forkability.ts'
import type { UnsettledFinding } from './lab-s0-forkability.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'
import { attachOriginPort, bindReachesOrigin } from './target-log-reader.ts'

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

/** Whether a port map (`HostConfig.PortBindings`, `NetworkSettings.Ports`) can answer at `origin`. */
function bindsOrigin(portMap: unknown, origin: string): boolean {
  const port = attachOriginPort(origin)
  return Object.values(asRecord(portMap))
    .flatMap(bindings => engineItems(readEngineList(bindings, 'a port binding')))
    .map(asRecord)
    .some(
      ({ HostPort, HostIp }) =>
        coversPort(HostPort, port) &&
        bindReachesOrigin(typeof HostIp === 'string' ? HostIp : '', origin),
    )
}

/** The name of every listed container, in any state, that publishes `origin`, is configured to, or is on the host's own network. */
async function originClaims(
  exec: DbPlantExecutor,
  origin: string,
  signal: AbortSignal,
): Promise<readonly string[]> {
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
      bindsOrigin(PortBindings, origin) ||
      bindsOrigin(asRecord(doc.NetworkSettings).Ports, origin)
    return claims ? [String(doc.Name)] : []
  })
}

/** Whether something accepts a TCP connection on `origin` now; any failure but a refused connect rejects. */
async function originListens(origin: string, signal: AbortSignal): Promise<boolean> {
  const host = stripBracketsAndZone(new URL(origin).hostname)
  try {
    const socket = await connectTcp(host, Number(attachOriginPort(origin)), signal)
    socket.destroy()
    return true
  } catch (err) {
    signal.throwIfAborted()
    if ((err as NodeJS.ErrnoException).code === 'ECONNREFUSED') return false
    throw err
  }
}

/** The finding for an origin `resolveAttachContainersByOrigin` answered `unresolved` for. */
export async function attachUnresolvedFinding(
  exec: DbPlantExecutor,
  origin: string,
  signal: AbortSignal,
): Promise<UnsettledFinding> {
  const claims = await originClaims(exec, origin, signal)
  if (claims.length > 0)
    return unsettled('template_retargeting', `${claims.join(', ')} may hold ${origin}`)
  const detail = (await originListens(origin, signal))
    ? `an unidentified listener that no container publishes holds ${origin}`
    : `nothing listens on ${origin}`
  return unsettled('template_retargeting', detail)
}
