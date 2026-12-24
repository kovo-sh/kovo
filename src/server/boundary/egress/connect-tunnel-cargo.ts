/**
 * What one connected `CONNECT` tunnel carries, and how it is relayed (`boundary/egress`). Chromium dials `ws://` and
 * `https:` / `wss:` through the same `CONNECT host:port`, so where the policy grants both schemes at one authority only
 * the client's first byte tells them apart: a TLS record opens with `0x16`, an upgrade with `GET `. A plaintext socket is
 * therefore never relayed unread because its TLS twin is granted too.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { isLoopbackOriginGranted, matchesOriginList } from './gateway-address.ts'
import type { EgressPolicy } from './gateway.ts'
import { openPlaintextWsTunnelGate, type PlaintextWsTunnel } from './plaintext-ws-tunnel-gate.ts'

/**
 * `plaintext_ws`: only the plaintext origin is granted, so the gate reads it. `opaque`: a tunnel its judge already
 * admitted, relayed unread. `by_first_byte`: both may arrive; TLS bytes are judged as an opaque tunnel then, and every
 * other byte goes to the gate.
 */
export type TunnelCargoKind = 'plaintext_ws' | 'opaque' | 'by_first_byte'

/** What a tunnel to the host and port of `secure` may carry: whether the policy grants its plaintext twin, and it too. */
export function tunnelCargoOf(policy: EgressPolicy, secure: URL): TunnelCargoKind {
  // Asked as a `GET`: a rule may admit an `https:` CONNECT on behalf of its `http:` twin.
  const grants = (url: URL): boolean => {
    if (
      policy.allowedOrigins !== undefined &&
      !matchesOriginList(url.origin, policy.allowedOrigins)
    )
      return false
    const verdict = policy.allowOrigin?.(url.origin, 'GET', url) ?? true
    return typeof verdict === 'boolean' ? verdict : verdict.allowed
  }
  const plaintext = new URL(secure.href)
  plaintext.protocol = 'http:'
  const loopback = isLoopbackOriginGranted(policy, plaintext.origin)
  if (loopback && !isLoopbackOriginGranted(policy, secure.origin)) return 'plaintext_ws'
  const listed = (policy.allowLocalLab === true || policy.allowHttp === true) && grants(plaintext)
  if (listed && !grants(secure)) return 'plaintext_ws'
  return loopback || listed ? 'by_first_byte' : 'opaque'
}

export interface ConnectedTunnel extends PlaintextWsTunnel {
  /** The tunnel's `https:` URL, which its judge is asked about. */
  readonly url: URL
}

/** RFC 8446 §5.1: the content type of the handshake record every TLS client opens with. */
const TLS_HANDSHAKE_RECORD = 0x16

function relayUnread({ client, target, head, tap }: ConnectedTunnel): void {
  if (tap !== null) {
    tap.fromClient(head)
    client.on('data', tap.fromClient)
    target.on('data', tap.fromTarget)
  }
  if (head.byteLength > 0) target.write(head)
  target.pipe(client)
  client.pipe(target)
}

/** The first bytes the client sends, with its stream paused behind them. */
function firstBytesOf({ client, head }: ConnectedTunnel): Promise<Buffer> {
  if (head.byteLength > 0) return Promise.resolve(head)
  return new Promise(resolve => {
    client.once('data', (chunk: Buffer) => {
      client.pause()
      resolve(chunk)
    })
  })
}

async function relayByFirstByte(tunnel: ConnectedTunnel): Promise<void> {
  const head = await firstBytesOf(tunnel)
  const read = { ...tunnel, head }
  if (head[0] !== TLS_HANDSHAKE_RECORD) return openPlaintextWsTunnelGate(read)
  try {
    await tunnel.admit({ kind: 'tunnel', url: tunnel.url })
  } catch (err) {
    return tunnel.onRefused(err instanceof Error ? err.message : String(err))
  }
  if (!tunnel.client.destroyed) relayUnread(read)
}

/** Relay one connected tunnel; returns at once, the socket events drive it. */
export function relayConnectedTunnel(kind: TunnelCargoKind, tunnel: ConnectedTunnel): void {
  switch (kind) {
    case 'plaintext_ws':
      return openPlaintextWsTunnelGate(tunnel)
    case 'opaque':
      return relayUnread(tunnel)
    case 'by_first_byte':
      return void relayByFirstByte(tunnel)
    default:
      return assertNever(kind, 'TunnelCargoKind')
  }
}
