/**
 * Whose turn it is to dial (`layer: boundary`): sockets that need the same thing take turns with it. A turn always ends:
 * its holder ends it however the socket ends, and one whose socket never dials at all is withdrawn after the proxy's own
 * dial timeout. So nothing ever waits for a socket that is gone.
 */
import { DEFAULT_TIMEOUT_MS } from '../egress/gateway-headers.ts'

export class SocketTurns {
  /** The end of the last turn anybody took, by what it is for; none once that turn is over. */
  readonly #last = new Map<string, Promise<void>>()
  readonly #heldMs: number

  /** `heldMs`: how long a turn may wait for its socket's dial. */
  constructor(heldMs: number = DEFAULT_TIMEOUT_MS) {
    this.#heldMs = heldMs
  }

  /**
   * Hold the turn for `key` once every earlier one is over. The result ends it (idempotent): `giveBack` runs once, and the
   * next turn begins after it. `lapsed` says what a turn that outlived its time took back.
   */
  async take(
    key: string,
    giveBack: () => Promise<void> | void,
    lapsed: string,
  ): Promise<() => void> {
    const earlier = this.#last.get(key) ?? Promise.resolve()
    const { promise: over, resolve } = Promise.withResolvers<void>()
    const turn = earlier.then(() => over)
    this.#last.set(key, turn)
    void turn.then(() => {
      if (this.#last.get(key) === turn) this.#last.delete(key)
    })
    await earlier
    let held = true
    const end = (): void => {
      if (!held) return
      held = false
      clearTimeout(expiry)
      resolve(giveBack())
    }
    const expiry = setTimeout(() => {
      console.warn(`WARNING: a WebSocket never dialed ${key}; ${lapsed}`)
      end()
    }, this.#heldMs)
    expiry.unref()
    return end
  }

  /** Resolves once nobody holds the turn for `key`, nor waits for it. */
  async allOver(key: string): Promise<void> {
    for (let last = this.#last.get(key); last !== undefined; last = this.#last.get(key)) await last
  }
}
