/**
 * What a round-bound live page's sockets tell their proof round. Once the script handed the page a sink nonce, any client
 * frame may be carrying it, so each one is handed to the round before it is forwarded: a text frame with its message, a
 * binary one as the bytes it is, which nobody here decodes. Only the exact secrets the host holds are cut out of the text: a
 * guess by key name could hide the very nonce the round looks for.
 *
 * An editor may send a nonce a few characters at a time while the script still types it, so no single frame shows it. The
 * page's client frames are therefore read as one text from the first one on ({@link SpelledNonces}), also while the script
 * has handed over only the start of the nonce and the round is told nothing yet.
 */
import { type NamedSecret, redactExactValues } from '../../redact.ts'
import { spelledLength } from './scoped-browser-live-attest.ts'
import type { LiveExposedSocketFrame, LiveRoundTap } from './scoped-browser-live-page-types.ts'
import { type BrowserWsFrameTap, httpEquivalentOf } from './scoped-browser-ws-tap.ts'

/** How far the page's client frames, read in order as one text, spell each nonce, other characters in between allowed. */
class SpelledNonces {
  readonly #reached = new Map<string, number>()

  /**
   * Read one frame after every frame before it. A frame spells no character the script had not handed over yet
   * (`handed`), so earlier traffic counts for nothing; a binary one (`null`) may have held all that was.
   */
  read(handed: ReadonlyMap<string, number>, text: string | null): void {
    for (const [nonce, length] of handed) {
      const from = this.#reached.get(nonce) ?? 0
      this.#reached.set(nonce, text === null ? length : spelledLength(nonce, text, from, length))
    }
  }

  whole(nonce: string): boolean {
    return this.#reached.get(nonce) === nonce.length
  }
}

/** The lease's socket tap: the visit ledger's own, its client frames told to the round first. */
export function liveRoundSocketTap(lease: {
  readonly round: LiveRoundTap | null
  readonly ledger: BrowserWsFrameTap
  /** The nonces the script handed the lease so far. */
  readonly exposedNonces: () => readonly string[]
  /** Every minted nonce with how many of its first characters the script may have handed the lease so far. */
  readonly handedLengths: () => ReadonlyMap<string, number>
  readonly secrets: () => readonly NamedSecret[]
  /** Runs in the async context that opened the lease (its `kovo.diff` phase). */
  readonly inOpener: (tell: () => void) => void
}): BrowserWsFrameTap {
  const { round, ledger } = lease
  if (round === null) return ledger
  const urls = new Map<string, URL>()
  const spelled = new SpelledNonces()
  return {
    open: connection => {
      urls.set(connection.connectionId, httpEquivalentOf(new URL(connection.url)))
      ledger.open(connection)
    },
    close: closed => ledger.close(closed),
    frame: (frame, text) => {
      if (frame.direction === 'c2s') spelled.read(lease.handedLengths(), text)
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
        const inPieces = nonces.filter(nonce => spelled.whole(nonce))
        lease.inOpener(() => round.onExposedSocketFrame({ nonces, inPieces, url, body }))
      }
      ledger.frame(frame, text)
    },
  }
}
