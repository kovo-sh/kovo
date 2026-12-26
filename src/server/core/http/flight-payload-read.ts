/**
 * What one Server Action / RSC Flight reply says, as a closed union. The class label of `./next-flight.ts` folds "the host
 * stopped at its own body ceiling" into `rsc_error`, which reads like a failure of the target; here an unread stream is
 * its own arm and names its reason. Pure, synchronous, zero I/O (kernel-reachable).
 */
import type { FlightCeilingReason } from './flight-framing.ts'
import type { RowDenialKind } from './flight-row-classify.ts'
import { headerCI } from './header-read.ts'
import {
  isHttp2xxStatus,
  type NextActionResponseInput,
  readNextActionResponse,
  scanFlightBody,
} from './next-flight.ts'

export type FlightPayloadRead =
  | { readonly kind: 'data'; readonly value: unknown }
  /** A success that carries no value. */
  | { readonly kind: 'no_data' }
  | {
      readonly kind: 'refused'
      readonly cls: 'auth_redirect' | 'rsc_auth_denial'
      readonly denialKind: RowDenialKind
    }
  /** The status, a header or a row of the target states a failure. */
  | { readonly kind: 'target_error' }
  /** A `2xx` stream with no whole reading. */
  | { readonly kind: 'unread'; readonly reason: FlightCeilingReason }
  /** No Flight stream and no Server Action header: only the HTTP status speaks. */
  | { readonly kind: 'not_flight' }

/** `strict` resolves typed references and drops a value with a missing row; else unresolved tokens stay raw. */
export function readFlightPayload(
  input: NextActionResponseInput,
  strict: boolean,
): FlightPayloadRead {
  const { status, headers, body, requestOrigin } = input
  const read = readNextActionResponse(input)
  switch (read.cls) {
    case 'auth_redirect':
    case 'rsc_auth_denial':
      return { kind: 'refused', cls: read.cls, denialKind: read.denialKind }
    case 'not_next_action':
      return { kind: 'not_flight' }
    case 'rsc_error': {
      // A non-2xx status and the action headers state the failure without the body, whatever its size.
      if (
        !isHttp2xxStatus(status ?? null) ||
        headerCI(headers, 'x-action-redirect') !== '' ||
        headerCI(headers, 'x-nextjs-action-not-found') !== ''
      )
        return { kind: 'target_error' }
      const { failClosed, unread } = scanFlightBody(body, requestOrigin)
      return failClosed && unread !== null
        ? { kind: 'unread', reason: unread }
        : { kind: 'target_error' }
    }
    case 'success': {
      const scan = scanFlightBody(body, requestOrigin, strict)
      // Only a typed reference can fail closed here: the row classifier already read this reply as a success.
      if (scan.failClosed) return { kind: 'no_data' }
      if (scan.firstDataValue !== undefined) return { kind: 'data', value: scan.firstDataValue }
      return scan.unread === null ? { kind: 'no_data' } : { kind: 'unread', reason: scan.unread }
    }
    default:
      return assertNever(read)
  }
}

function assertNever(read: never): never {
  throw new TypeError(`unhandled Flight reply class ${JSON.stringify(read)}`)
}
