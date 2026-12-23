/**
 * The `CONNECT` permits of one browser visit (`layer: boundary`). A `wss://` socket leaves inside a tunnel the visit's
 * proxy cannot read, so the proxy admits that tunnel only for a socket the frame relay already holds: the relay takes a
 * permit for the socket's host and port right before Chromium dials, and the proxy redeems it for exactly one tunnel.
 *
 * Permits are serialized per authority: a second socket waits until the first permit is spent, so an unspent permit
 * never lies around for a tunnel nobody judges.
 */
import type { WsConnectPermit } from '../../core/ports/egress-judge.ts'

/** The host and port a socket or tunnel dials (its scheme says nothing about a tunnel). */
const authorityOf = (url: URL): string =>
  `${url.hostname}:${url.port || (url.protocol === 'https:' ? '443' : '80')}`

interface HeldPermit {
  readonly permit: WsConnectPermit
  readonly spend: () => void
}

export class WsConnectPermits {
  readonly #held = new Map<string, HeldPermit>()
  readonly #turns = new Map<string, Promise<void>>()

  /** Hold the one permit of `url`'s authority once every earlier one is spent; the result withdraws it if unspent. */
  async take(url: URL): Promise<() => void> {
    const authority = authorityOf(url)
    const earlier = this.#turns.get(authority) ?? Promise.resolve()
    const { promise: spent, resolve } = Promise.withResolvers<void>()
    const turn = earlier.then(() => spent)
    this.#turns.set(authority, turn)
    await earlier
    const permit = { authority } as WsConnectPermit
    const spend = (): void => {
      if (this.#held.get(authority)?.permit === permit) this.#held.delete(authority)
      if (this.#turns.get(authority) === turn) this.#turns.delete(authority)
      resolve()
    }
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
