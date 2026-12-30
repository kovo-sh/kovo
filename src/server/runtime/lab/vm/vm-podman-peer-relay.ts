/**
 * The peer streams of one clone where the live bridges are in rootless Podman's own network namespace (`layer: runtime`).
 * This process cannot dial those bridges, and the same private subnet may be another network here, so one unprivileged child
 * per clone dials from inside: `podman unshare --rootless-netns`, where uid 0 is this uid, so QEMU's `guestfwd` relays can
 * dial its `0600` sockets. Nothing is added to the live network and no port is published.
 *
 * The child's command line names its sockets, which are in the VM's claimed directory: crash recovery reaps it like the
 * VM's other processes. Podman counts the users of the namespace, and one ended by a signal may stay counted, which keeps
 * the namespace up for good. So the child ends itself once its stdin closes: at a teardown, which waits for it before it
 * kills anything (`VmCloneRelays.endHelpers`), and whenever this process is gone.
 */
import { setTimeout as delay } from 'node:timers/promises'
import type { ConfigEnv } from '../../../core/config/index.ts'
import type { RunScope } from '../../../core/fx/run-scope.ts'
import {
  PEER_RELAY_EXIT_GRACE_MS,
  ROOTLESS_NETNS_HELPER_TIMEOUT_MS,
} from '../../../run-safety-budgets.ts'
import { spawnDisposable } from '../../disposable-handles.ts'
import { parseDottedQuad } from '../sandbox-rule-dns.ts'
import { assertVmHostPath } from '../sandbox-rule-vm.ts'

/** The bridge as it was attested, and the engine CLI that enters its namespace. */
export interface PodmanNetnsBridge {
  readonly podmanBinary: string
  readonly bridgeIf: string
  readonly bridgeMac: string
  readonly gatewayIp: string
}

/** The peers of one live network, dialed from its own bridge and no other. */
export interface PodmanPeerSegment {
  readonly bridge: PodmanNetnsBridge
  readonly peers: readonly PeerSocket[]
}

/** One socket of the clone, and the peer endpoint behind it. */
interface PeerSocket {
  readonly socketPath: string
  readonly ip: string
  readonly port: number
}

// @syntactic-regex: wire-grammar `IFNAMSIZ` — a Linux interface name of at most 15 bytes
const INTERFACE_NAME = /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}$/
// @syntactic-regex: wire-grammar `ETH_ALEN` — an IEEE 802 MAC address as Linux prints it
const MAC_ADDRESS = /^[0-9a-f]{2}(?::[0-9a-f]{2}){5}$/
const NO_MAC = '00:00:00:00:00:00'
const LAST_TCP_PORT = 65_535

export const isTcpPort = (port: number): boolean =>
  Number.isInteger(port) && port >= 1 && port <= LAST_TCP_PORT
export const isInterfaceName = (name: string): boolean => INTERFACE_NAME.test(name)
export const isBridgeMac = (mac: string): boolean => MAC_ADDRESS.test(mac) && mac !== NO_MAC

/** What the local rootless store is found by, and nothing that would send `podman` to another engine. */
export function rootlessPodmanEnv(env: ConfigEnv): NodeJS.ProcessEnv {
  const { PATH, HOME, XDG_RUNTIME_DIR, XDG_CONFIG_HOME, XDG_DATA_HOME } = env
  const kept = { PATH, HOME, XDG_RUNTIME_DIR, XDG_CONFIG_HOME, XDG_DATA_HOME }
  return Object.fromEntries(Object.entries(kept).filter(([, value]) => value !== undefined))
}

/** The `podman` arguments that run `script` with this Node inside the rootless network namespace. */
export const rootlessNetnsArgs = (script: string, ...args: readonly string[]): string[] => [
  ...['unshare', '--rootless-netns', process.execPath, '-e', script, '--', ...args],
]

/**
 * Listens on every socket of its spec, says `READY`, and splices each connection as `splicePeer` does. A connection is
 * dialed only while the bridge of its peer's network is still the attested one, and from that bridge's own address.
 */
const PODMAN_NETNS_PEER_RELAY_SCRIPT = `
const fs = require('node:fs'), net = require('node:net'), os = require('node:os')
const segments = JSON.parse(process.argv[1])
const bridgeHeld = ({ bridgeIf, bridgeMac, gatewayIp }) => (os.networkInterfaces()[bridgeIf] ?? []).some(
  at => at.family === 'IPv4' && at.mac === bridgeMac && at.address === gatewayIp)
const splice = (client, bridge, host, port) => {
  client.on('error', () => client.destroy())
  if (!bridgeHeld(bridge)) return void client.destroy()
  const peer = net.connect({ host, port, localAddress: bridge.gatewayIp, allowHalfOpen: true })
  peer.on('error', () => client.destroy())
  client.once('close', () => peer.destroy())
  peer.once('close', () => { if (!peer.readableEnded) client.destroy() })
  client.pipe(peer)
  peer.pipe(client)
}
process.stdin.on('close', () => process.exit(0)).resume()
const rows = segments.flatMap(({ bridge, peers }) => peers.map(peer => ({ ...peer, bridge })))
let opening = rows.length
for (const { bridge, socketPath, ip, port } of rows)
  net.createServer({ allowHalfOpen: true }, client => splice(client, bridge, ip, port)).listen(socketPath, () => {
    fs.chmodSync(socketPath, 0o600)
    if (--opening === 0) process.stdout.write('READY\\n')
  })
`

function assertSegment({ bridge, peers }: PodmanPeerSegment): void {
  assertVmHostPath(bridge.podmanBinary, 'podman')
  if (!isInterfaceName(bridge.bridgeIf)) throw new Error(`Bad bridge name "${bridge.bridgeIf}"`)
  if (!isBridgeMac(bridge.bridgeMac)) throw new Error(`Bad bridge MAC "${bridge.bridgeMac}"`)
  if (parseDottedQuad(bridge.gatewayIp) === null)
    throw new Error(`Bad bridge address "${bridge.gatewayIp}"`)
  for (const { socketPath, ip, port } of peers) {
    assertVmHostPath(socketPath, 'peer socket')
    if (parseDottedQuad(ip) === null) throw new Error(`Bad peer address "${ip}"`)
    if (!isTcpPort(port)) throw new Error(`Bad peer port ${port}`)
  }
}

/** The one engine CLI that enters the namespace of all `segments`, which are on a bridge each. */
function podmanBinaryOf(segments: readonly PodmanPeerSegment[]): string {
  segments.forEach(assertSegment)
  if (new Set(segments.map(({ bridge }) => bridge.bridgeIf)).size !== segments.length)
    throw new Error('two live networks name one bridge')
  const [binary, ...others] = new Set(segments.map(({ bridge }) => bridge.podmanBinary))
  if (binary === undefined || others.length > 0)
    throw new Error(`the peer relay needs one podman, not ${others.length + (binary ? 1 : 0)}`)
  return binary
}

/** Serve `segments` from the bridges' namespace until `scope` ends, or the answered function ends it (idempotent). */
export async function openPodmanPeerRelay(
  scope: RunScope,
  input: {
    readonly segments: readonly PodmanPeerSegment[]
    readonly env: ConfigEnv
  },
): Promise<() => Promise<void>> {
  const podmanBinary = podmanBinaryOf(input.segments)
  const args = rootlessNetnsArgs(PODMAN_NETNS_PEER_RELAY_SCRIPT, JSON.stringify(input.segments))
  const { child, killGroup } = spawnDisposable(scope, podmanBinary, args, {
    env: rootlessPodmanEnv(input.env),
    stdio: ['pipe', 'pipe', 'pipe'],
  })
  const { stdin, stdout, stderr } = child
  if (stdin === null || stdout === null || stderr === null)
    throw new Error('the peer relay has no stdio')
  stdin.on('error', () => undefined) // it ended first, which its `close` reports
  let ended = false
  const gone = new Promise<void>(resolve => child.once('close', () => resolve()))
  const end = async (): Promise<void> => {
    ended = true
    stdin.end()
    await Promise.race([gone, delay(PEER_RELAY_EXIT_GRACE_MS, undefined, { ref: false })])
    await killGroup()
  }
  scope.defer(end)
  const starting = AbortSignal.any([
    scope.signal,
    AbortSignal.timeout(ROOTLESS_NETNS_HELPER_TIMEOUT_MS),
  ])
  let said = ''
  let complaint = ''
  const onComplaint = (chunk: Buffer): void => void (complaint += chunk.toString())
  stderr.on('data', onComplaint)
  await new Promise<void>((resolve, reject) => {
    const onAbort = (): void => reject(starting.reason as Error)
    starting.addEventListener('abort', onAbort, { once: true })
    child.on('error', reject)
    child.once('close', (code, killedBy) => {
      const how = `the peer relay ended with ${code ?? killedBy}`
      reject(new Error(`${how}: ${complaint.trim()}`))
      if (said === 'READY\n' && !ended) console.warn(`[lab] ${how}`)
    })
    stdout.on('data', (chunk: Buffer) => {
      said += chunk.toString()
      if (said !== 'READY\n') return
      starting.removeEventListener('abort', onAbort)
      resolve()
    })
  })
  stderr.off('data', onComplaint).resume()
  return end
}
