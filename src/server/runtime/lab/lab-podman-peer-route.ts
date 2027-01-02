/**
 * The routes from this host to the live bridges of a stack (`layer: runtime`), one per network. One to a bridge that is in
 * rootless Podman's network namespace is attested before any clone
 * dials through it: the local store holds the very network the live engine named (by its id), and that namespace has its
 * bridge, address and connected route, with no other interface on the same addresses. Whatever does not add up throws.
 *
 * An `--internal` network is held to the same facts: it only lacks a way out, and its bridge has the gateway address like
 * any other. With `--disable-dns` too, Podman gives it neither a gateway nor a bridge address, so there is no route.
 */
import { channel } from 'node:diagnostics_channel'
import { networkInterfaces } from 'node:os'
import { z } from 'zod'
import type { ConfigEnv } from '../../core/config/index.ts'
import { ROOTLESS_NETNS_HELPER_TIMEOUT_MS } from '../../run-safety-budgets.ts'
import { executableOnPath } from '../sandbox/worker-backend-portability.ts'
import type { DbPlantExecutor } from './db-plant.ts'
import { shortId } from './lab-db-anchor.ts'
import { isPeerBridgeIpv4 } from './sandbox-rule-add-host.ts'
import { parseDottedQuad } from './sandbox-rule-dns.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'
import { errorText, runHostToolCapture } from './vm/vm-guest-engine.ts'
import {
  isBridgeMac,
  isInterfaceName,
  rootlessNetnsArgs,
  rootlessPodmanEnv,
} from './vm/vm-podman-peer-relay.ts'
import type { PodmanNetnsBridge } from './vm/vm-podman-peer-relay.ts'

/** A bridge in the rootless network namespace of the local Podman, and the subnet its containers have. */
export interface PodmanNetnsRoute extends PodmanNetnsBridge {
  readonly subnet: string
}

const localNetwork = z.looseObject({
  id: z.hash('sha256'),
  driver: z.literal('bridge'),
  network_interface: z.string().refine(isInterfaceName),
  subnets: z.array(z.looseObject({ subnet: z.string(), gateway: z.string().optional() })),
})

const namespaceFacts = z.object({
  interfaces: z.record(
    z.string(),
    z.array(
      z.looseObject({
        ...{ family: z.string(), address: z.string(), mac: z.string(), internal: z.boolean() },
        cidr: z.string().nullable(),
      }),
    ),
  ),
  routes: z.string(),
})

/** Read-only: what the namespace itself says of its interfaces and routes. */
const NAMESPACE_PROBE = `
const interfaces = require('node:os').networkInterfaces()
const routes = require('node:fs').readFileSync('/proc/net/route', 'utf8')
process.stdout.write(JSON.stringify({ interfaces, routes }))
`

interface Ipv4Block {
  readonly first: number
  readonly last: number
  readonly prefix: number
}

/** The block `cidr` lies in (its address may be a host's), or null when it is no IPv4 CIDR. */
function ipv4BlockOf(cidr: string): Ipv4Block | null {
  const [address = '', length = '', ...rest] = cidr.split('/')
  const [value, prefix] = [parseDottedQuad(address), Number(length)]
  if (value === null || rest.length > 0 || String(prefix) !== length) return null
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) return null
  const size = 2 ** (32 - prefix)
  const first = value - (value % size)
  return { first, last: first + size - 1, prefix }
}

/** Whether `ip` is an address a container of the bridge can have: in its subnet, and neither its ends nor its gateway. */
export function isPeerAddressOn(
  { subnet, gatewayIp }: Pick<PodmanNetnsRoute, 'subnet' | 'gatewayIp'>,
  ip: string,
): boolean {
  const [block, address] = [ipv4BlockOf(subnet), parseDottedQuad(ip)]
  if (block === null || address === null || !isPeerBridgeIpv4(ip) || ip === gatewayIp) return false
  return address > block.first && address < block.last
}

/** A `/proc/net/route` column: the address in host byte order (little-endian on every CPU a guest boots on). */
const routeColumn = (address: number): string =>
  Buffer.from([24, 16, 8, 0].map(shift => Math.floor(address / 2 ** shift) % 256))
    .reverse()
    .toString('hex')
    .toUpperCase()

/** Whether `routes` has the bridge's own connected route: up, through no gateway, to exactly `block`. */
function hasConnectedRoute(routes: string, bridgeIf: string, block: Ipv4Block): boolean {
  const mask = 2 ** 32 - 2 ** (32 - block.prefix)
  return routes.split('\n').some(line => {
    const [iface, destination, gateway, flags = '', , , , netmask] = line.trim().split(/\s+/)
    return (
      iface === bridgeIf &&
      gateway === '00000000' &&
      (Number.parseInt(flags, 16) & 0x3) === 0x1 &&
      destination === routeColumn(block.first) &&
      netmask === routeColumn(mask)
    )
  })
}

/** The route to the network `networkId`, or null on a host without `podman`. Throws why the bridge is not attested. */
export async function podmanNetnsRouteOf(input: {
  readonly networkName: string
  /** The network's id on the live target's engine. */
  readonly networkId: string
  readonly env: ConfigEnv
  readonly signal: AbortSignal
}): Promise<PodmanNetnsRoute | null> {
  const podmanBinary = executableOnPath('podman', input.env.PATH)
  if (podmanBinary === null) return null
  const env = rootlessPodmanEnv(input.env)
  const signal = AbortSignal.any([
    input.signal,
    AbortSignal.timeout(ROOTLESS_NETNS_HELPER_TIMEOUT_MS),
  ])
  const refuse = (why: string): never => {
    throw new Error(`rootless podman network ${input.networkName}: ${why}`)
  }

  const argv = ['network', 'inspect', '--format', '{{json .}}', input.networkName]
  assertSandboxRuleArgv(argv, 'lab')
  const answer: unknown = JSON.parse(await runHostToolCapture([podmanBinary, ...argv], env, signal))
  const net = localNetwork.parse(Array.isArray(answer) && answer.length === 1 ? answer[0] : answer)
  if (net.id !== input.networkId) refuse(`its id is ${net.id}, not ${input.networkId}`)
  const ipv4 = net.subnets.flatMap(({ subnet, gateway }) => {
    const block = ipv4BlockOf(subnet)
    return block === null ? [] : [{ subnet, gateway, block }]
  })
  const [only] = ipv4
  if (only === undefined || ipv4.length > 1) return refuse('it has not one IPv4 subnet')
  const { subnet, gateway: gatewayIp, block } = only
  const gateway = gatewayIp === undefined ? null : parseDottedQuad(gatewayIp)
  if (gatewayIp === undefined || gateway === null || !isPeerBridgeIpv4(gatewayIp))
    return refuse('its gateway is no private or TEST-NET address')
  if (gateway <= block.first || gateway >= block.last) refuse('its gateway is not in its subnet')

  const probe = [podmanBinary, ...rootlessNetnsArgs(NAMESPACE_PROBE)]
  const { interfaces, routes } = namespaceFacts.parse(
    JSON.parse(await runHostToolCapture(probe, env, signal)),
  )
  const bridgeIf = net.network_interface
  const held = (interfaces[bridgeIf] ?? []).find(
    at =>
      at.family === 'IPv4' &&
      at.address === gatewayIp &&
      at.cidr === `${gatewayIp}/${block.prefix}` &&
      !at.internal &&
      isBridgeMac(at.mac),
  )
  if (held === undefined) return refuse(`${bridgeIf} does not hold ${gatewayIp}`)
  for (const [name, addresses] of Object.entries(interfaces))
    for (const { family, cidr } of addresses) {
      if (name === bridgeIf || family !== 'IPv4') continue
      const other = cidr === null ? null : ipv4BlockOf(cidr)
      if (other === null || (other.first <= block.last && other.last >= block.first))
        refuse(`${name} overlaps ${subnet}`)
    }
  if (!hasConnectedRoute(routes, bridgeIf, block)) refuse(`${bridgeIf} has no route to ${subnet}`)
  return { podmanBinary, bridgeIf, bridgeMac: held.mac, gatewayIp, subnet }
}

/**
 * Whether a guest's app reaches a live peer that the operator's sensors descriptor attests.
 *
 *   - `none`: this host has no route to the live bridge, so a peer that must be dialed there is lost.
 *   - `live_bridge_relay`: each clone relays the peer's TCP ports to its address on the live bridge
 *     (`openCloneRelays`), and a stand-in in the guest leads the peer's names to those relays (`snapshotPodOf`).
 *   - `podman_rootless_netns_relay`: the same, but the bridge is in rootless Podman's network namespace, and each clone's
 *     relay runs in there (`vm-podman-peer-relay.ts`).
 */
export type GuestPeerRoute =
  | { readonly kind: 'none' }
  | { readonly kind: 'live_bridge_relay' }
  | ({ readonly kind: 'podman_rootless_netns_relay' } & PodmanNetnsRoute)

/** The route to the peers on each live network of a stack, by the network's name. */
export type GuestPeerRoutes = ReadonlyMap<string, GuestPeerRoute>

/** One message per live network whose route could not be told: `{ by, peer, detail }`. */
const routeUnresolved = channel('lab.fork.snapshot_peer_unresolved')

/** A network as Docker's API spells it, or Podman's own. */
const bridgeDoc = z.union([
  z.looseObject({ Id: z.hash('sha256'), Driver: z.literal('bridge') }).transform(({ Id }) => Id),
  z.looseObject({ id: z.hash('sha256'), driver: z.literal('bridge') }).transform(({ id }) => id),
])

interface StackNetworks {
  readonly networkNames: readonly string[]
  /** The live target's engine. */
  readonly exec: Pick<DbPlantExecutor, 'run'>
  readonly env: ConfigEnv
  readonly signal: AbortSignal
}

/**
 * The route to the peers on each of a stack's live networks, each attested on its own: one without a route takes none from
 * another. Docker names a bridge after its network's id, so a host interface of that name is the bridge itself. A rootless
 * Podman's is looked for in its own namespace, by the same id. Any other engine's is not on this host, where its addresses
 * may belong to something else.
 */
export async function peerRoutesForStack(
  { networkNames, exec, env, signal }: StackNetworks,
  interfaces: () => Readonly<Record<string, unknown>> = networkInterfaces,
): Promise<GuestPeerRoutes> {
  const routeOf = async (networkName: string): Promise<GuestPeerRoute> => {
    const argv = ['network', 'inspect', '--format', '{{json .}}', networkName]
    assertSandboxRuleArgv(argv, 'lab')
    try {
      const networkId = bridgeDoc.parse(JSON.parse(await exec.run(argv, signal)))
      if (Object.hasOwn(interfaces(), `br-${shortId(networkId)}`))
        return { kind: 'live_bridge_relay' }
      const route = await podmanNetnsRouteOf({ networkName, networkId, env, signal })
      return route === null ? { kind: 'none' } : { kind: 'podman_rootless_netns_relay', ...route }
    } catch (err) {
      signal.throwIfAborted()
      routeUnresolved.publish({ by: 1, peer: networkName, detail: errorText(err) })
      return { kind: 'none' }
    }
  }
  const routes = new Map<string, GuestPeerRoute>()
  for (const networkName of networkNames) routes.set(networkName, await routeOf(networkName))
  return routes
}
