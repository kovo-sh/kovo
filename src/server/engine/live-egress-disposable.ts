/**
 * P24-BS1b: feed every recorded live egress exchange into the run's disposable-object custody port
 * (`RunDisposableObjectLedger`). A `GET`/`HEAD` `2xx` read taints its IDs as baseline; a `POST` create binds the
 * object the run itself created (the ledger filters method + status). Split out of `live-egress.ts` (file cap).
 */
import { assertNever } from '../../shared/run-status.ts'
import { headerCI } from '../core/http/header-read.ts'
import type { RunDisposableObjectPort } from '../boundary/transport/run-disposable-objects.ts'

/** The host-recorded wire facts of one egress exchange the ledger reads (never model claims). */
export interface DisposableEgressExchange {
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  readonly status: number
  readonly respHeaders: Readonly<Record<string, string>>
}

export function feedDisposableObjects(
  port: RunDisposableObjectPort,
  res: DisposableEgressExchange,
  /** Decoded response JSON (`undefined` when truncated / non-JSON: only `Location` may bind). */
  responseJson: unknown,
  exchangeId: string,
  roundMints: readonly string[],
): void {
  switch (port.kind) {
    case 'untracked':
      return
    case 'tracked': {
      const { origin, method, pathAndQuery, status } = res
      port.ledger.recordReadExchange({ origin, method, pathAndQuery, status, responseJson })
      const location = headerCI(res.respHeaders, 'location')
      port.ledger.recordCreateExchange({
        origin,
        method,
        pathAndQuery,
        status,
        locationHeader: location === '' ? null : location,
        responseJson,
        exchangeId,
        roundMints,
      })
      return
    }
    default:
      return assertNever(port)
  }
}
