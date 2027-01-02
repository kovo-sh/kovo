/**
 * The interactive half of one `kovo.ws` conversation (`layer: verify`): the script's `onMessage` handler as the broker's
 * message hook ({@link WsReplyHook}). The script reads each received message scrubbed of minted secrets and returns the
 * next one to send; the host alone resolves the mint handles in it, holds it to the custody a planned message has (the
 * password canary's fork, the viewers' pre-write twins, the nonce ledger) and keeps count, so a conversation that ended
 * before its handler did is never read as a whole one. No application protocol is known here.
 */
import type {
  BrokerWebsocketResult,
  WsOutboundMessage,
} from '../../boundary/transport/broker-ws.ts'
import type { WsReceivedMessage, WsReplyHook } from '../../boundary/transport/broker-ws-script.ts'
import type { NonceRelease } from './prove-handle-subst.ts'
import {
  NO_REALM_HANDLES,
  type RealmSnapshotKey,
  type RealmSnapshotPolicy,
  snapshotRealmInput,
} from './prove-realm-snapshot.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-misuse.ts'
import { KOVO_WS_USAGE } from './prove-ws-external.ts'
import { unboxRealmValue } from './vm-rejection-scope.ts'

/** One received message, as the script's handler is given it. */
type ShownMessage = WsReceivedMessage & { readonly direction: 'received' }

/** A script's `onMessage` as the host calls it: its answer is host-owned data, `null` / `undefined` to send nothing. */
export class WsMessageHandler {
  readonly answer: (message: ShownMessage) => Promise<unknown>

  constructor(answer: (message: ShownMessage) => Promise<unknown>) {
    this.answer = answer
  }
}

/** `kovo.ws(user, req, onMessage)`: the handler the sandbox wrapped crosses by reference, everything else as a plain copy. */
export const WS_CALL_HANDLES: RealmSnapshotPolicy = Object.freeze({
  keepsHandle: (v: object, path: readonly RealmSnapshotKey[]) =>
    path.length === 1 && path[0] === 2 && v instanceof WsMessageHandler,
})

/**
 * The script's `onMessage` wrapped for the host. It runs only as a realm callback (`callScript`), and its answer becomes
 * host-owned plain data before any host promise settles on it, so a script `then` or getter never runs on the host queue.
 * Anything but a function is passed on, for the conversation to refuse.
 */
export function realmMessageHandler(
  onMessage: unknown,
  callScript: (fn: (...args: unknown[]) => unknown, args: readonly unknown[]) => Promise<unknown>,
): unknown {
  if (typeof onMessage !== 'function') return onMessage
  const misuse = (problem: string) =>
    new ProveSandboxApiMisuseError(`kovo.ws: ${problem}`, KOVO_WS_USAGE)
  return new WsMessageHandler(async message => {
    const answer = await callScript(onMessage as (...args: unknown[]) => unknown, [message])
    return snapshotRealmInput(unboxRealmValue(answer), 'onMessage()', NO_REALM_HANDLES, misuse)
  })
}

/** What the host makes of one answer before it is sent. */
export interface WsReplyCustody {
  /** Strips every minted secret from text the script reads. */
  readonly scrub: (text: string) => string
  /** The answer as the message on the wire: handles resolved, every pre-send check passed, its nonces on the ledger. */
  readonly outbound: (answer: unknown) => Promise<{
    readonly message: WsOutboundMessage
    readonly releases: readonly NonceRelease[]
  }>
}

/** The handler's own failure: it ends the conversation, and is raised to the script once what was sent is recorded. */
type WsHandlerOutcome =
  | { readonly kind: 'ok' }
  | { readonly kind: 'failed'; readonly cause: unknown }

/** The handler calls of one conversation. */
export class WsReplyTurns {
  /** The nonces the handler's answers released, in send order. */
  readonly releases: NonceRelease[] = []
  readonly #handler: WsMessageHandler
  readonly #custody: WsReplyCustody
  #finished = 0
  #answers = 0
  #outcome: WsHandlerOutcome = { kind: 'ok' }

  constructor(handler: WsMessageHandler, custody: WsReplyCustody) {
    this.#handler = handler
    this.#custody = custody
  }

  get outcome(): WsHandlerOutcome {
    return this.#outcome
  }

  /** The broker's hook. What the handler threw stays here: the broker reads only that it failed. */
  readonly hook: WsReplyHook = async ({ opcode, data }) => {
    try {
      const shown = { direction: 'received', opcode, data: this.#custody.scrub(data) } as const
      const answer = await this.#handler.answer(Object.freeze(shown))
      if (answer === undefined || answer === null) {
        this.#finished += 1
        return null
      }
      const { message, releases } = await this.#custody.outbound(answer)
      this.releases.push(...releases)
      this.#answers += 1
      this.#finished += 1
      return message
    } catch (cause) {
      this.#outcome = { kind: 'failed', cause }
      throw new Error('kovo.ws: the onMessage handler failed')
    }
  }

  /** Whether the handler finished with every received message of `res`, and its answers left beside `planned` messages. */
  settledIn(res: Pick<BrokerWebsocketResult, 'frames'>, planned: number): boolean {
    const count = (dir: 'sent' | 'received') => res.frames.filter(f => f.direction === dir).length
    return this.#finished >= count('received') && count('sent') >= planned + this.#answers
  }
}
