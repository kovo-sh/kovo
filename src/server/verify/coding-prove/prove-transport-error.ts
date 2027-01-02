/**
 * Brokered-send transport failures inside a CodingProveHost round, and their fail-closed mapping when one
 * escapes HOST settlement (a settlement replay / control send whose socket errors): the round rejects with a
 * structured `settlement_transport_error` verdict instead of the exception crashing the whole prove call.
 */
import type { ProofScriptErrorClass } from '../../core/ports/kovo-scan-runtime.ts'
import { isBrokerDenied } from '../../boundary/transport/broker-denial.ts'
import { brokerThrottleOf } from '../../boundary/transport/broker-types.ts'
import {
  type NoOriginTurn,
  noTurnText,
  OriginQuiesceError,
} from '../../boundary/transport/origin-quiesce-barrier.ts'
import { isWireTimeout } from '../../boundary/transport/origin-budget-breaker.ts'
import { wasLostOnWire } from '../../boundary/egress/wire-stream.ts'
import { egressDeniedCodeIn } from '../../boundary/transport/broker-lifecycle-custody.ts'
import { MAX_PROVE_ROUND_TIMEOUT_MS } from '../../run-safety-budgets.ts'
import { brokerCircuitOutcomeIn } from '../../boundary/transport/origin-outage-recovery.ts'
import type {
  BrokerCircuitGap,
  BrokerCircuitOutcome,
} from '../../core/coverage/broker-circuit-outcome.ts'
import { errorCodeOf, socketLossOf } from '../../core/coverage/prove-outcome-classifier.ts'
import {
  ProveSettlementPhaseEndedError,
  type SettlementPhaseEndedGap,
} from './prove-settlement-clock.ts'
import { HOST_ERROR_OF_MIRROR } from './prove-sandbox-misuse.ts'
import { rejectedSettlement, type SettlementRejection } from './prove-terminal-evidence.ts'

/**
 * A request the host holds no answer to: refused before the wire, lost on it, or answered under a credential nobody
 * attested. It is never an answer of the app, so it proves nothing and refutes nothing. `reasonCode` is structural:
 * host-detected refusals name themselves; a transport-raised error contributes its own string `code` when it has one.
 */
export interface NoAnswer {
  readonly kind: 'no_answer'
  readonly message: string
  readonly reasonCode: string
  /** Wait (ms) before a retry can be admitted (a `BROKER_THROTTLED` deferral); `null` for every other failure. */
  readonly retryAfterMs: number | null
  /** The open circuit that refused or cut the send; `null` for every other failure. */
  readonly circuit: BrokerCircuitOutcome | null
}

/** Why a control arm holds no answer it can use: none came, or one that says nothing of the object (a gateway flap). */
export type ArmSendFailure =
  | NoAnswer
  | { readonly kind: 'unusable_answer'; readonly reasonCode: string }

/** A {@link NoAnswer} the host itself decides, by its own reason code. */
export const noAnswer = (message: string, reasonCode: string): NoAnswer => ({
  kind: 'no_answer',
  message,
  reasonCode,
  retryAfterMs: null,
  circuit: null,
})

/** How a send on `channel` tells `message` and `code`. */
const toldOn = (channel: 'http' | 'ws', message: string, code: string) =>
  channel === 'ws' ? ([`kovo.ws: ${message}`, `ws_${code}`] as const) : ([message, code] as const)

/** The {@link NoAnswer} of a request that got no turn at its origin: the address was busy, and nothing was sent. */
export const noTurnAnswer = (why: NoOriginTurn, channel: 'http' | 'ws'): NoAnswer =>
  noAnswer(...toldOn(channel, noTurnText(why), why.code))

/** A {@link NoAnswer} as a script's `fetch()` rejects with it, and as it ends a settlement. */
export const noAnswerError = (n: NoAnswer): ProveHttpTransportError =>
  new ProveHttpTransportError(n.message, n.reasonCode, n.retryAfterMs, n.circuit)

/**
 * A {@link NoAnswer}, thrown INTO the script as a catchable error. Its class is read only where a throw ends: what the
 * script let escape, and a host settlement or standalone host send that a leg without an answer ended.
 */
export class ProveHttpTransportError extends Error {
  readonly reasonCode: string
  /**
   * Wait (ms) before a retry can be admitted: the `BROKER_THROTTLED` deferral's server-declared reset / pacing
   * cooldown, readable by the script (`catch (e) { e.retryAfterMs }`); `null` for every other failure.
   */
  readonly retryAfterMs: number | null
  /** The open circuit that refused or cut the send; `null` for every other failure. */
  readonly circuit: BrokerCircuitOutcome | null
  constructor(
    message: string,
    reasonCode: string,
    retryAfterMs: number | null = null,
    circuit: BrokerCircuitOutcome | null = null,
  ) {
    super(message)
    this.name = 'ProveHttpTransportError'
    this.reasonCode = reasonCode
    this.retryAfterMs = retryAfterMs
    this.circuit = circuit
  }
}

/** The typed rejection fact of a send an open circuit refused or cut. */
interface BrokerCircuitFacts {
  readonly kind: 'control_or_budget_gap'
  readonly gap: BrokerCircuitGap
}

/**
 * The rejection fact of a failed send: its circuit's scope and sent state (`undefined`: no circuit was open). A script
 * holds a copy of the error without its object fields, so the circuit is read off the host's own error, which the
 * script cannot change.
 */
export function circuitFactsOf(err: ProveHttpTransportError): BrokerCircuitFacts | undefined {
  const host = HOST_ERROR_OF_MIRROR.get(err) ?? err
  const circuit = host instanceof ProveHttpTransportError ? host.circuit : null
  if (circuit === null) return undefined
  return { kind: 'control_or_budget_gap', gap: { gap: 'broker_circuit_open', ...circuit } }
}

/** A round-timeout message plus its recovery: the `kovo-run` flag that raises one slow round's wall clock. */
export function roundTimeoutHintOf(message: string): string {
  return `${message}; if the round is slow, raise its wall: kovo-run --timeout-ms <ms> (max ${MAX_PROVE_ROUND_TIMEOUT_MS})`
}

/** ` (retryAfterMs=N)` suffix for a throttle deferral's hint, else empty. */
export function retryAfterNoteOf({ retryAfterMs }: Pick<NoAnswer, 'retryAfterMs'>): string {
  return retryAfterMs === null ? '' : ` (retryAfterMs=${retryAfterMs})`
}

/**
 * What a failed brokered send is to the host: a `BrokerThrottled` deferral anywhere on the cause chain is
 * `BROKER_THROTTLED` carrying its `retryAfterMs`; anything else keeps its structural `transportReasonCodeOf` code.
 */
export function proveSendFailureOf(err: unknown, channel: 'http' | 'ws'): NoAnswer {
  if (err instanceof OriginQuiesceError) return noTurnAnswer(err.noTurn, channel)
  const msg = err instanceof Error ? err.message : String(err)
  const throttle = brokerThrottleOf(err)
  const code = throttle === null ? transportReasonCodeOf(err) : throttle.code
  const retryAfterMs = throttle?.retryAfterMs ?? null
  const circuit = brokerCircuitOutcomeIn(err)
  const [message, reasonCode] = toldOn(channel, msg, code)
  return { kind: 'no_answer', message, reasonCode, retryAfterMs, circuit }
}

/** The wire lost the exchange: a timeout, a lost socket, or any other failure of its dial. An abort is none. */
const isWireLoss = (err: unknown): boolean =>
  wasLostOnWire(err) || isWireTimeout(err) || socketLossOf(err) !== null

/** The seam's structured broker refusal (`{ ok: false, error }`): its class ranks above this layer. */
const isSeamRefusal = (err: unknown): boolean =>
  err instanceof Error && 'ok' in err && err.ok === false && 'error' in err

/**
 * What a brokered HTTP send threw, as a {@link NoAnswer}, when the network, the broker or the egress gateway can raise it.
 * `null`: nothing out there can, so it is the stop of the run or a bug of ours, and the caller throws it on.
 */
export function sendFailureIn(err: unknown): NoAnswer | null {
  const isExpected =
    isWireLoss(err) ||
    isBrokerDenied(err) ||
    isSeamRefusal(err) ||
    err instanceof OriginQuiesceError ||
    brokerThrottleOf(err) !== null ||
    brokerCircuitOutcomeIn(err) !== null ||
    egressDeniedCodeIn(err) !== null
  return isExpected ? proveSendFailureOf(err, 'http') : null
}

/**
 * Structural reason code of a send failure: a typed egress-isolation denial (`egress_denied:<code>`, from a gateway
 * `EgressDeniedError` or a broker / seam refusal carrying it), else the error's own string `code`
 * (`BROKER_THROTTLED`, socket codes, an egress run-limit refusal's typed `run_duration_limit` / `run_budget_limit` /
 * `run_aborted` from `engine/run-limit-error.ts`), else a
 * structured broker refusal's code (`{ ok: false, error: 'BROKER_CIRCUIT_OPEN' | ... }`: the seam bridge's
 * `SeamBrokerRefusal`, the shape `readBrokerRefusalCode` reads), else a socket code on its `cause` chain (`fetch
 * failed` over a reset), and only then the generic `transport_error`, so neither a broker refusal nor a mid-flight
 * socket loss (`ECONNRESET` / `EPIPE` / `UND_ERR_SOCKET`: transport-indeterminate, `reachedNoProveRound`) erases to an
 * untyped transport failure.
 */
export function transportReasonCodeOf(err: unknown): string {
  if (err === null || typeof err !== 'object') return 'transport_error'
  const egress = egressDeniedCodeIn(err)
  if (egress !== null) return egress
  const { code, ok, error } = err as { code?: unknown; ok?: unknown; error?: unknown }
  if (typeof code === 'string' && code.length > 0) return code
  // Structured refusal shape read inline: verify/ ranks below engine/, so the engine's closed-enum reader is off-layer.
  if (ok === false && typeof error === 'string' && error.length > 0) return error
  return errorCodeOf(err) ?? 'transport_error'
}

interface BrokeredSendRejection {
  readonly confirmed: false
  readonly pathTemplate: string | undefined
  readonly failedStage: 'settlement_transport_error'
  readonly reasonCode: 'settlement_transport_error'
  readonly errorClass: ProofScriptErrorClass
  /** The failed send's own structural code: `reasonCode` names only the stage, and `hint` is prose. */
  readonly sendCode: string
  readonly hint: string
  /** `undefined`: the send failed for another reason than an open circuit. */
  readonly facts: BrokerCircuitFacts | undefined
}

/** Host settlement ended without a verdict: a brokered-send failure, or the settlement-phase clock ending it. */
export type SettlementTransportRejection =
  | BrokeredSendRejection
  | (SettlementRejection<'settlement_phase_ended'> & {
      readonly errorClass: 'sandbox_timeout'
      /** The durable sub-cause: the clock's `end` and the bounding `budgetKind` (never only the hint prose). */
      readonly facts: {
        readonly kind: 'control_or_budget_gap'
        readonly gap: SettlementPhaseEndedGap
      }
    })

/**
 * Map an error escaping host settlement to a rejecting verdict (never confirms: the kernel never saw the settlement
 * exchange): the settlement-phase clock ending the phase (deadline / lost hold / cancellation) is a typed
 * `settlement_phase_ended`; a brokered-send failure is `settlement_transport_error`. Any other error is a host defect
 * and rethrows.
 */
export function settlementTransportRejection(
  err: unknown,
  pathTemplate: string | undefined,
  onCounter: ((name: string, delta?: number) => void) | undefined,
): SettlementTransportRejection {
  if (err instanceof ProveSettlementPhaseEndedError) {
    onCounter?.(`coding_prove.settlement_phase_ended.${err.end}`)
    const ended = `host settlement phase ended before a verdict (${err.reasonCode}): ${err.message}`
    // Only the operator timeout grows with the flag: a barrier hold, a lost hold or a cancellation does not.
    const raisable = err.end === 'deadline' && err.budget.kind === 'operator_timeout'
    const hint = raisable ? roundTimeoutHintOf(ended) : ended
    return {
      ...rejectedSettlement(pathTemplate, 'settlement_phase_ended', hint),
      errorClass: 'sandbox_timeout',
      facts: { kind: 'control_or_budget_gap', gap: err.gap() },
    }
  }
  if (!(err instanceof ProveHttpTransportError)) throw err
  onCounter?.(`coding_prove.settlement_transport_error.${err.reasonCode}`)
  return {
    confirmed: false,
    pathTemplate,
    failedStage: 'settlement_transport_error',
    reasonCode: 'settlement_transport_error',
    errorClass: 'http_error',
    sendCode: err.reasonCode,
    hint: `host settlement send failed (${err.reasonCode}): ${err.message}${retryAfterNoteOf(err)}`,
    facts: circuitFactsOf(err),
  }
}
