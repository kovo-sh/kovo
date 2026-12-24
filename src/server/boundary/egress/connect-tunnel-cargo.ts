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
 * admitted, relayed unread once it opens as TLS; no plaintext is granted there, so any other byte ends it.
 * `by_first_byte`: both may arrive; TLS bytes are judged as an opaque tunnel then, and every other byte goes to the gate.
 */
export type TunnelCargoKind = 'plaintext_ws' | 'opaque' | 'by_first_byte'

/** `host_request`: the host's own request behind a single-use ticket, admitted before the dial and relayed unread. */
export type ConnectedCargoKind = TunnelCargoKind | 'host_request'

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
  // The twin is dialed at the tunnel's own port: an `https:` URL leaves 443 unsaid, an `http:` one would read that as 80.
  plaintext.port = secure.port || '443'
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

function relayTargetUnread({ client, target, tap }: ConnectedTunnel): void {
  if (tap !== null) target.on('data', tap.fromTarget)
  target.pipe(client)
}

function relayClientUnread({ client, target, head, tap }: ConnectedTunnel): void {
  if (tap !== null) {
    tap.fromClient(head)
    client.on('data', tap.fromClient)
  }
  target.write(head)
  client.pipe(target)
}

/** The first bytes the client sends, with its stream paused behind them; empty when it ends without sending any. */
function firstBytesOf({ client, head }: ConnectedTunnel): Promise<Buffer> {
  if (head.byteLength > 0) return Promise.resolve(head)
  return new Promise(resolve => {
    const settle = (chunk: Buffer): void => {
      client.pause()
      client.off('data', settle).off('end', onEnd).off('close', onEnd)
      resolve(chunk)
    }
    const onEnd = (): void => settle(head)
    client.on('data', settle).once('end', onEnd).once('close', onEnd)
    client.resume()
  })
}

async function relayByFirstByte(
  kind: Exclude<TunnelCargoKind, 'plaintext_ws'>,
  tunnel: ConnectedTunnel,
): Promise<void> {
  // An admitted tunnel's target may answer, or hang up, before its client speaks.
  if (kind === 'opaque') relayTargetUnread(tunnel)
  const head = await firstBytesOf(tunnel)
  if (head.byteLength === 0) return void tunnel.target.end()
  const read = { ...tunnel, head }
  if (head[0] !== TLS_HANDSHAKE_RECORD) {
    if (kind === 'by_first_byte') return openPlaintextWsTunnelGate(read)
    return tunnel.onRefused(
      'tunnel refused: no plaintext origin is granted, and it opens no TLS handshake',
    )
  }
  // An `opaque` tunnel was judged before it was dialed.
  if (kind === 'by_first_byte') {
    await tunnel.admit({ kind: 'tunnel', url: tunnel.url })
    relayTargetUnread(tunnel)
  }
  if (!tunnel.client.destroyed) relayClientUnread(read)
}

/** Relay one connected tunnel; returns at once, the socket events drive it. */
export function relayConnectedTunnel(kind: ConnectedCargoKind, tunnel: ConnectedTunnel): void {
  switch (kind) {
    case 'host_request':
      relayTargetUnread(tunnel)
      return relayClientUnread(tunnel)
    case 'plaintext_ws':
      return openPlaintextWsTunnelGate(tunnel)
    case 'opaque':
    case 'by_first_byte':
      // A refused admission or a failed relay ends the tunnel; neither is ever an unhandled rejection.
      relayByFirstByte(kind, tunnel).catch((err: unknown) =>
        tunnel.onRefused(err instanceof Error ? err.message : String(err)),
      )
      return
    default:
      return assertNever(kind, 'TunnelCargoKind')
  }
}
