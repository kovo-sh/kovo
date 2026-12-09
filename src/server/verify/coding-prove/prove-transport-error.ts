/**
 * Brokered-send transport failures inside a CodingProveHost round, and their fail-closed mapping when one
 * escapes HOST settlement (a settlement replay / control send whose socket errors): the round rejects with a
 * structured `settlement_transport_error` verdict instead of the exception crashing the whole prove call.
 */
import type { ProofScriptErrorClass } from '../../core/ports/kovo-scan-runtime.ts'

/**
 * A brokered-send refusal or failure, thrown INTO the script as a catchable error. `reasonCode` is structural:
 * host-detected refusals name themselves; a transport-raised error contributes its own string `code` when it has one.
 */
export class ProveHttpTransportError extends Error {
  readonly reasonCode: string
  constructor(message: string, reasonCode: string) {
    super(message)
    this.name = 'ProveHttpTransportError'
    this.reasonCode = reasonCode
  }
}

export function transportReasonCodeOf(err: unknown): string {
  const code =
    err !== null && typeof err === 'object' ? (err as { code?: unknown }).code : undefined
  return typeof code === 'string' && code.length > 0 ? code : 'transport_error'
}

export interface SettlementTransportRejection {
  readonly confirmed: false
  readonly pathTemplate: string | undefined
  readonly failedStage: 'settlement_transport_error'
  readonly reasonCode: 'settlement_transport_error'
  readonly errorClass: ProofScriptErrorClass
  readonly hint: string
}

/**
 * Map an error escaping host settlement to a rejecting verdict when it is a brokered-send transport failure
 * (never confirms: the kernel never saw the settlement exchange). Any other error is a host defect and rethrows.
 */
export function settlementTransportRejection(
  err: unknown,
  pathTemplate: string | undefined,
  onCounter: ((name: string, delta?: number) => void) | undefined,
): SettlementTransportRejection {
  if (!(err instanceof ProveHttpTransportError)) throw err
  onCounter?.(`coding_prove.settlement_transport_error.${err.reasonCode}`)
  return {
    confirmed: false,
    pathTemplate,
    failedStage: 'settlement_transport_error',
    reasonCode: 'settlement_transport_error',
    errorClass: 'http_error',
    hint: `host settlement send failed (${err.reasonCode}): ${err.message}`,
  }
}
