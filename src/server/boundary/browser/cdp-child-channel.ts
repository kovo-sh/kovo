/**
 * One non-flat child CDP session (`layer: boundary`): commands ride `Target.sendMessageToTarget` on the parent session,
 * answers and events come back as `Target.receivedMessageFromTarget`. Playwright's connection drops the traffic of a flat
 * child session it did not create, so every target the host attaches itself (an OOPIF, a popup) is reached this way.
 */
import {
  cdpNum,
  cdpObj,
  cdpStr,
  type CdpJson,
  type CdpSend,
} from './browser-witness-wire-ledger.ts'

export class CdpChildChannel {
  readonly #post: (message: string) => Promise<unknown>
  readonly #pending = new Map<
    number,
    { resolve: (v: CdpJson) => void; reject: (e: Error) => void }
  >()
  readonly #listeners = new Map<string, ((params: CdpJson) => void)[]>()
  readonly #posted = new Set<Promise<unknown>>()
  #seq = 0

  /** `post` sends one raw message to the child over the parent session. */
  constructor(post: (message: string) => Promise<unknown>) {
    this.#post = post
  }

  readonly send: CdpSend = (method, params = {}) =>
    new Promise<CdpJson>((resolve, reject) => {
      const id = ++this.#seq
      this.#pending.set(id, { resolve, reject })
      const posted = this.#post(JSON.stringify({ id, method, params })).catch((err: unknown) => {
        this.#pending.delete(id)
        reject(err instanceof Error ? err : new Error(String(err)))
      })
      this.#posted.add(posted)
      void posted.then(() => this.#posted.delete(posted))
    })

  readonly on = (event: string, listener: (params: CdpJson) => void): void =>
    void this.#listeners.set(event, [...(this.#listeners.get(event) ?? []), listener])

  /**
   * The browser process took every command sent so far, in order. Never waits for the answers: a target whose renderer
   * does not exist yet answers only once its first navigation proceeds.
   */
  async taken(): Promise<void> {
    await Promise.all(this.#posted)
  }

  /** Deliver one message of the child; `onEvent` sees an event before this channel's own listeners. */
  receive(raw: unknown, onEvent: (method: string, params: CdpJson) => void): void {
    const message = cdpObj(JSON.parse(cdpStr(raw) ?? '{}'))
    const id = cdpNum(message.id)
    if (id !== null) {
      const waiter = this.#pending.get(id)
      this.#pending.delete(id)
      if (message.error !== undefined) waiter?.reject(new Error(JSON.stringify(message.error)))
      else waiter?.resolve(cdpObj(message.result))
      return
    }
    const method = cdpStr(message.method)
    if (method === null) return
    const params = cdpObj(message.params)
    onEvent(method, params)
    for (const listener of this.#listeners.get(method) ?? []) listener(params)
  }

  /** The child is gone: every unanswered command fails with `reason`. */
  detached(reason: string): void {
    for (const waiter of this.#pending.values()) waiter.reject(new Error(reason))
    this.#pending.clear()
  }
}
