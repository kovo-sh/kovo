/**
 * P24-BS1b: feed every recorded live egress exchange into the run's disposable-object custody port
 * (`RunDisposableObjectLedger`). A `GET`/`HEAD` `2xx` read taints its IDs as baseline; a `POST` create binds the
 * object the run itself created (the ledger filters method + status). Split out of `live-egress.ts` (file cap).
 *
 * The ledger is the CANONICAL universe's custody: a prove-host fork-dial hop (`kovo.fork`) reaches a lab fork whose
 * rows never exist on the live target, yet its exchange records the canonical origin (and a reverse-mapped `Location`),
 * so it never feeds the ledger. A followed redirect's status / headers / body belong to its final hop, not the `POST`
 * itself: it never binds a create, it only taints the final hop's observed IDs (monotone, fail closed).
 */
import { egressUniverseOf } from '../core/ids/exchange-universe.ts'
import { assertNever } from '../../shared/run-status.ts'
import { headerCI } from '../core/http/header-read.ts'
import { readCompleteBrokerBody } from '../boundary/transport/broker-response-custody.ts'
import type { BrokerExchangeResult } from '../boundary/transport/broker.ts'
import {
  decodedIdReading,
  type ResponseIdReading,
  type RunDisposableObjectPort,
} from '../boundary/transport/run-disposable-objects.ts'
import type { RuntimeForkDial } from '../core/ports/kovo-scan-runtime.ts'

/** The host-recorded wire facts of one egress exchange the ledger reads (never model claims). */
export interface DisposableEgressExchange extends Pick<
  BrokerExchangeResult,
  'body' | 'bodyTruncated' | 'rawResponseBodyBase64'
> {
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  readonly status: number
  readonly respHeaders: Readonly<Record<string, string>>
  /** Origin of the final hop (equals `origin` unless a redirect crossed origins). */
  readonly finalOrigin: string
  /** Path + query of the final hop actually requested (absent / equal when no redirect was followed). */
  readonly finalPathAndQuery?: string
  /** Every redirect target followed during the exchange; non-empty => status / headers / body are the final hop's. */
  readonly redirectPaths?: readonly string[]
}

/** The sending hop's host-stamped fields the feed reads: its fork dial (absent = canonical) and round mints. */
export interface DisposableEgressHop {
  readonly forkDial?: RuntimeForkDial
  readonly roundMints?: readonly string[]
}

/** What the host could read of the response's IDs, from its capture state first (a cut body is never decoded). */
function responseIdReadingOf(
  res: DisposableEgressExchange,
  responseJson: unknown,
): ResponseIdReading {
  const captured = readCompleteBrokerBody(res)
  if (captured.kind === 'truncated') return { kind: 'unobserved', why: 'truncated' }
  if (responseJson !== undefined) return decodedIdReading(responseJson)
  if (captured.text === '') return { kind: 'empty' }
  if (res.rawResponseBodyBase64 !== undefined) return { kind: 'opaque_binary' }
  return { kind: 'unobserved', why: 'undecodable' }
}

export function feedDisposableObjects(
  port: RunDisposableObjectPort,
  hop: DisposableEgressHop,
  res: DisposableEgressExchange,
  /** Decoded response JSON (`undefined` when truncated / non-JSON). */
  responseJson: unknown,
  exchangeId: string,
): void {
  const universe = egressUniverseOf(hop.forkDial)
  const roundMints = hop.roundMints ?? []
  switch (universe.kind) {
    case 'fork':
      return // a fork's rows are not the canonical target's: never taint, never bind
    case 'canonical':
      break
    default:
      return assertNever(universe)
  }
  switch (port.kind) {
    case 'untracked':
      return
    case 'tracked': {
      const { origin, method, pathAndQuery, status } = res
      const response = responseIdReadingOf(res, responseJson)
      if ((res.redirectPaths?.length ?? 0) > 0) {
        // The final hop's response observed these IDs on its own origin; the POST's own create response is unseen.
        port.ledger.recordReadExchange({
          origin: res.finalOrigin === '' ? origin : res.finalOrigin,
          method: 'GET',
          pathAndQuery: res.finalPathAndQuery ?? pathAndQuery,
          status,
          response,
        })
        return
      }
      port.ledger.recordReadExchange({ origin, method, pathAndQuery, status, response })
      const location = headerCI(res.respHeaders, 'location')
      port.ledger.recordCreateExchange({
        origin,
        method,
        pathAndQuery,
        status,
        locationHeader: location === '' ? null : location,
        response,
        exchangeId,
        roundMints,
      })
      return
    }
    default:
      return assertNever(port)
  }
}
