/**
 * What a round-bound live page's sockets tell their proof round. Once the script handed the page a sink nonce, any client
 * frame may be carrying it, so each one is handed to the round before it is forwarded: a text frame with its message, a
 * binary one as the bytes it is, which nobody here decodes. Only the exact secrets the host holds are cut out of the text: a
 * guess by key name could hide the very nonce the round looks for.
 *
 * An editor may send a nonce a few characters at a time while the script still types it. No nonce is whole by then, so the
 * round is told nothing yet: the size of those frames is kept and told with the first frame after it
 * ({@link LiveExposedSocketFrame.sentWhileTyped}).
 */
import { type NamedSecret, redactExactValues } from '../../redact.ts'
import { type SentMessages, sentAfter, sentMessage } from './page-sent-messages.ts'
import type { LiveExecAttestation, NonceHandOver } from './scoped-browser-live-attest.ts'
import type { LiveExposedSocketFrame, LiveRoundTap } from './scoped-browser-live-page-types.ts'
import { type BrowserWsFrameTap, httpEquivalentOf } from './scoped-browser-ws-tap.ts'

/** The page's client frames by how much the script had typed when each was sent. */
class SentByTypedLength {
  readonly #sent = new Map<number, SentMessages>()

  add(typedLength: number, message: SentMessages): void {
    this.#sent.set(typedLength, sentAfter(this.#sent.get(typedLength), message))
  }

  /** What was sent once the script had typed a part of the nonce, but not all of it (`undefined`: nothing). */
  during({ from, to }: NonceHandOver): SentMessages | undefined {
    let sent: SentMessages | undefined
    for (const [typedLength, messages] of this.#sent)
      if (typedLength > from && typedLength < to) sent = sentAfter(sent, messages)
    return sent
  }
}

/** The lease's socket tap: the visit ledger's own, its client frames told to the round first. */
export function liveRoundSocketTap(lease: {
  readonly round: LiveRoundTap | null
  readonly ledger: BrowserWsFrameTap
  /** What the script typed into the lease and handed it so far. */
  readonly witness: Pick<LiveExecAttestation, 'typedLength' | 'exposedNonces' | 'handOverOf'>
  readonly secrets: () => readonly NamedSecret[]
  /** Runs in the async context that opened the lease (its `kovo.diff` phase). */
  readonly inOpener: (tell: () => void) => void
}): BrowserWsFrameTap {
  const { round, ledger, witness } = lease
  if (round === null) return ledger
  const urls = new Map<string, URL>()
  const sent = new SentByTypedLength()
  return {
    open: connection => {
      urls.set(connection.connectionId, httpEquivalentOf(new URL(connection.url)))
      ledger.open(connection)
    },
    close: closed => ledger.close(closed),
    frame: (frame, text) => {
      const nonces = frame.direction === 'c2s' ? witness.exposedNonces() : []
      if (frame.direction === 'c2s')
        sent.add(witness.typedLength(), sentMessage(text, frame.byteLength))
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
        const sentWhileTyped = new Map(
          nonces.flatMap(nonce => {
            const handOver = witness.handOverOf(nonce)
            const messages = handOver && sent.during(handOver)
            return messages === undefined ? [] : [[nonce, messages] as const]
          }),
        )
        lease.inOpener(() => round.onExposedSocketFrame({ nonces, sentWhileTyped, url, body }))
      }
      ledger.frame(frame, text)
    },
  }
}
