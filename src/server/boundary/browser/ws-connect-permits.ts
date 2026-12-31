/**
 * The `CONNECT` permits of one browser visit (`layer: boundary`). A `wss://` socket leaves inside a tunnel the visit's
 * proxy cannot read, so the proxy admits that tunnel only for a socket the frame relay already holds: the relay takes a
 * permit for the socket's host and port right before Chromium dials, and the proxy redeems it for exactly one tunnel.
 *
 * Permits are serialized per authority: a second socket waits until the first permit is spent, so an unspent permit
 * never lies around for a tunnel nobody judges. A permit belongs to one socket and is its turn (`socket-turns.ts`):
 * whatever ends that socket spends it.
 */
import type { WsConnectPermit } from '../../core/ports/egress-judge.ts'
import { CredentialMarkers } from './browser-credentials-mode.ts'
import { SocketTurns } from './socket-turns.ts'

/** The host and port a socket or tunnel dials (its scheme says nothing about a tunnel). */
const authorityOf = (url: URL): string =>
  `${url.hostname}:${url.port || (url.protocol === 'https:' ? '443' : '80')}`

interface HeldPermit {
  readonly permit: WsConnectPermit
  readonly spend: () => void
}

export class WsConnectPermits {
  /** The context's marker cookies: every `wss:` socket it dials leaves without them, one that needs no permit included. */
  readonly markers: CredentialMarkers
  readonly #held = new Map<string, HeldPermit>()
  readonly #turns: SocketTurns

  /** `unspentMs`: how long a permit may wait for its tunnel, and the markers for the socket they were put away for. */
  constructor(unspentMs?: number) {
    this.#turns = new SocketTurns(unspentMs)
    this.markers = new CredentialMarkers(new SocketTurns(unspentMs))
  }

  /**
   * Hold the one permit of `url`'s authority once every earlier one is spent. The result spends it (idempotent): the
   * caller calls it however its socket ends.
   */
  async take(url: URL): Promise<() => void> {
    const authority = authorityOf(url)
    const spend = await this.#turns.take(
      authority,
      () => void this.#held.delete(authority),
      'its CONNECT permit was withdrawn.',
    )
    this.#held.set(authority, { permit: { authority } as WsConnectPermit, spend })
    return spend
  }

  /** Spend the permit held for the tunnel's authority; `null` when no relayed socket is dialing it. */
  redeem(tunnel: URL): WsConnectPermit | null {
    const held = this.#held.get(authorityOf(tunnel))
    held?.spend()
    return held?.permit ?? null
  }
}
