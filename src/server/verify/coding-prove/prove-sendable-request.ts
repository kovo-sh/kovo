/**
 * A recorded request the host may send again (`layer: verify`, pure). Its text is kept as it was written, or with secrets
 * as handles a send turns back. Whether it is, the commit that recorded it said on its host plane (`prove-host-hop.ts`),
 * which every copy keeps; a role tag, which a copy may lose, is never asked.
 */
import { err, isErr, ok, type Result } from '../../core/fx/result.ts'
import { assertNever } from '../../run-status.ts'
import { hostHopOf } from './prove-host-hop.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { type NoAnswer, noAnswer } from './prove-transport-error.ts'

/** Why a recorded request is not sent again. */
export type NotSendable =
  /** A sign-in: its credentials were masked for good. */
  | { readonly kind: 'request_masked'; readonly exchangeId: string }
  /** A page's request that held the expected answer of a challenge, which the record hides. */
  | { readonly kind: 'request_answer_masked'; readonly exchangeId: string }
  /** The broker sent it with a changed JWT (`authMutation`), which the record does not hold: a repeat would carry the real one. */
  | { readonly kind: 'request_token_changed'; readonly exchangeId: string }
  /** No round commit recorded it, so nobody said how its text was kept. */
  | { readonly kind: 'request_not_committed'; readonly exchangeId: string }

export class SendableRequest {
  readonly #exchange: RecordedProveExchange

  private constructor(exchange: RecordedProveExchange) {
    this.#exchange = exchange
  }

  get exchange(): RecordedProveExchange {
    return this.#exchange
  }

  static of(ex: RecordedProveExchange): Result<SendableRequest, NotSendable> {
    const { exchangeId } = ex
    const hop = hostHopOf(ex)
    if (hop === null) return err({ kind: 'request_not_committed', exchangeId })
    if (hop.derivedJws !== null) return err({ kind: 'request_token_changed', exchangeId })
    switch (hop.keptText) {
      case 'can_be_sent':
        return ok(new SendableRequest(ex))
      case 'credentials_masked':
        return err({ kind: 'request_masked', exchangeId })
      case 'answer_masked':
        return err({ kind: 'request_answer_masked', exchangeId })
      default:
        return assertNever(hop.keptText, 'KeptRequestText')
    }
  }
}

/** A refusal as its caller ends on it: no answer of the app, because nothing was sent. */
function notSentAnswer({ kind, exchangeId }: NotSendable): NoAnswer {
  switch (kind) {
    case 'request_masked':
      return noAnswer(`${exchangeId} is not sent again: its credentials are masked`, kind)
    case 'request_answer_masked':
      return noAnswer(`${exchangeId} is not sent again: it held an expected answer`, kind)
    case 'request_token_changed':
      return noAnswer(`${exchangeId} is not sent again: its JWT was changed on the wire`, kind)
    case 'request_not_committed':
      return noAnswer(`${exchangeId} is not sent again: no round recorded it`, kind)
    default:
      return assertNever(kind, 'NotSendable')
  }
}

/** {@link SendableRequest.of}, a refusal told as the missing answer it leaves. */
export function sendableOf(ex: RecordedProveExchange): Result<SendableRequest, NoAnswer> {
  const source = SendableRequest.of(ex)
  return isErr(source) ? err(notSentAnswer(source.error)) : source
}
