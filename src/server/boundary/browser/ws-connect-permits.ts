/**
 * The `CONNECT` permits of one browser visit (`layer: boundary`). A `wss://` socket leaves inside a tunnel the visit's
 * proxy cannot read, so the proxy admits that tunnel only for a socket the frame relay already holds: the relay takes a
 * permit for the socket's host and port right before Chromium dials, and the proxy redeems it for exactly one tunnel.
 *
 * Permits are serialized per authority: a second socket waits until the first permit is spent, so an unspent permit
 * never lies around for a tunnel nobody judges. A permit belongs to one socket: whatever ends that socket spends it, and
 * one whose socket never dials at all is withdrawn after the proxy's own dial timeout, so the next socket always gets its
 * turn.
 */
import { DEFAULT_TIMEOUT_MS } from '../egress/gateway-headers.ts'
import type { WsConnectPermit } from '../../core/ports/egress-judge.ts'
import { CredentialMarkers } from './browser-credentials-mode.ts'

/** The host and port a socket or tunnel dials (its scheme says nothing about a tunnel). */
const authorityOf = (url: URL): string =>
  `${url.hostname}:${url.port || (url.protocol === 'https:' ? '443' : '80')}`

interface HeldPermit {
  readonly permit: WsConnectPermit
  readonly spend: () => void
}

export class WsConnectPermits {
  /** The context's marker cookies: every socket it dials leaves without them, one that needs no permit included. */
  readonly markers = new CredentialMarkers()
  readonly #held = new Map<string, HeldPermit>()
  readonly #turns = new Map<string, Promise<void>>()
  readonly #unspentMs: number

  /** `unspentMs`: how long a permit may wait for its tunnel. */
  constructor(unspentMs: number = DEFAULT_TIMEOUT_MS) {
    this.#unspentMs = unspentMs
  }

  /**
   * Hold the one permit of `url`'s authority once every earlier one is spent. The result spends it (idempotent): the
   * caller calls it however its socket ends.
   */
  async take(url: URL): Promise<() => void> {
    const authority = authorityOf(url)
    const earlier = this.#turns.get(authority) ?? Promise.resolve()
    const { promise: spent, resolve } = Promise.withResolvers<void>()
    const turn = earlier.then(() => spent)
    this.#turns.set(authority, turn)
    await earlier
    const permit = { authority } as WsConnectPermit
    const spend = (): void => {
      clearTimeout(expiry)
      if (this.#held.get(authority)?.permit === permit) this.#held.delete(authority)
      if (this.#turns.get(authority) === turn) this.#turns.delete(authority)
      resolve()
    }
    const expiry = setTimeout(() => {
      console.warn(
        `WARNING: a WebSocket never dialed ${authority}; its CONNECT permit was withdrawn.`,
      )
      spend()
    }, this.#unspentMs)
    expiry.unref()
    this.#held.set(authority, { permit, spend })
    return spend
  }

  /** Spend the permit held for the tunnel's authority; `null` when no relayed socket is dialing it. */
  redeem(tunnel: URL): WsConnectPermit | null {
    const held = this.#held.get(authorityOf(tunnel))
    held?.spend()
    return held?.permit ?? null
  }
}
