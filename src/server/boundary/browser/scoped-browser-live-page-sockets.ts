/**
 * What a round-bound live page's sockets tell their proof round. Once the script handed the page a sink nonce, any client
 * frame may be carrying it, so each one is handed to the round before it is forwarded: a text frame with its message, a
 * binary one as the bytes it is, which nobody here decodes. Only the exact secrets the host holds are cut out of the text: a
 * guess by key name could hide the very nonce the round looks for.
 */
import { type NamedSecret, redactExactValues } from '../../redact.ts'
import type { LiveExposedSocketFrame, LiveRoundTap } from './scoped-browser-live-page-types.ts'
import { type BrowserWsFrameTap, httpEquivalentOf } from './scoped-browser-ws-tap.ts'

/** The lease's socket tap: the visit ledger's own, its client frames told to the round first. */
export function liveRoundSocketTap(lease: {
  readonly round: LiveRoundTap | null
  readonly ledger: BrowserWsFrameTap
  /** The nonces the script handed the lease so far. */
  readonly exposedNonces: () => readonly string[]
  readonly secrets: () => readonly NamedSecret[]
  /** Runs in the async context that opened the lease (its `kovo.diff` phase). */
  readonly inOpener: (tell: () => void) => void
}): BrowserWsFrameTap {
  const { round, ledger } = lease
  if (round === null) return ledger
  const urls = new Map<string, URL>()
  return {
    open: connection => {
      urls.set(connection.connectionId, httpEquivalentOf(new URL(connection.url)))
      ledger.open(connection)
    },
    close: closed => ledger.close(closed),
    frame: (frame, text) => {
      const nonces = frame.direction === 'c2s' ? lease.exposedNonces() : []
      if (nonces.length > 0) {
        const body: LiveExposedSocketFrame['body'] =
          text === null
            ? { kind: 'binary' }
            : {
                kind: 'text',
                text: redactExactValues(text, lease.secrets()),
                wireText: text,
                byteLength: frame.byteLength,
              }
        const url = urls.get(frame.connectionId) ?? null
        lease.inOpener(() => round.onExposedSocketFrame({ nonces, url, body }))
      }
      ledger.frame(frame, text)
    },
  }
}
