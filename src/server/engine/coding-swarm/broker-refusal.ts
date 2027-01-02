/**
 * The seam bridge's structured broker refusal (`{ ok: false, error, reasonCode, origin }`), thrown by `broker.send`
 * when the run's ONE broker transport (or the bridge's persona gate) refuses a request before / instead of a wire
 * write. Its `error` is a closed code enum, never message matching.
 */

/** Closed refusal code enum: every code the bridge can throw. */
export const SEAM_BROKER_REFUSAL_CODES = [
  'BROKER_DENIED',
  'BROKER_CIRCUIT_OPEN',
  'PRINCIPAL_SCOPE_DENIED',
  'UNKNOWN_PERSONA',
] as const
export type SeamBrokerRefusalCode = (typeof SEAM_BROKER_REFUSAL_CODES)[number]

import type { BrokerCircuitOutcome } from '../../core/coverage/broker-circuit-outcome.ts'
import {
  brokerCircuitOutcomeIn,
  circuitOfNotAsked,
} from '../../boundary/transport/origin-outage-recovery.ts'
import type { HostNotAsked } from '../../boundary/transport/origin-budget-breaker.ts'
import { assertNever } from '../../run-status.ts'
import { isBrokerDenied } from '../../boundary/transport/broker-denial.ts'
import type { BrokerDenied } from '../../boundary/transport/broker-types.ts'
import { isCustodyDenialCode } from '../../boundary/transport/persona-principal-vetoes.ts'
import { CrossTenantSelfGrantBlocked } from '../../verify/cross-tenant-self-grant-guard.ts'
import { normalizeRouteShape } from '../../core/coverage/obligation-priority.ts'
import type {
  RefusedWriteForkFact,
  RuntimeRoundCaller,
} from '../../core/ports/kovo-scan-runtime-http.ts'

/**
 * The refusal's operator/agent-facing detail: an explicit detail wins; otherwise a host guard refusal whose own
 * message is a secret-free diagnostic keeps it instead of collapsing to `BROKER_DENIED: <origin>` (a persona custody
 * shield names the quarantined route or the protected persona and what to target instead, the cross-tenant membership-grant guard the grantor/grantee personas and
 * the legitimate alternative, a caller-header denial how to present the credential, a shared-recon destructive denial
 * how to re-send it in an isolated `kovo-run --prove` round or `kovo.fork()`), so the agent sees WHY instead of
 * retrying blind. Every other denial stays terse.
 */
function refusalDetailOf(cause: unknown, detail: string | undefined): string | undefined {
  if (detail !== undefined) return detail
  return cause instanceof CrossTenantSelfGrantBlocked ||
    isCustodyRefusal(cause) ||
    isCallerHeaderRefusal(cause) ||
    isAuthMutationRefusal(cause) ||
    isSharedReconDestructiveRefusal(cause)
    ? cause.message
    : undefined
}

/** A pre-wire persona custody denial (`CustodyDenialCode`): every one carries its host-authored diagnostic. */
const isCustodyRefusal = (cause: unknown): cause is BrokerDenied =>
  isBrokerDenied(cause) && isCustodyDenialCode(cause.reasonCode)

/**
 * A caller-header admission denial (`forbidden_header`): its message is host-authored static text naming only the header
 * name (`validateCallerHeaders`, never a header value), e.g. how to register an in-round redeemed Bearer.
 */
const isCallerHeaderRefusal = (cause: unknown): cause is BrokerDenied =>
  isBrokerDenied(cause) && cause.reasonCode === 'forbidden_header'

/** An `authMutation` the broker could not make: its message names the change and what the JWT or JWKS lacks, never a token. */
const isAuthMutationRefusal = (cause: unknown): cause is BrokerDenied =>
  isBrokerDenied(cause) && cause.reasonCode === 'auth_mutation_refused'

/**
 * A local-lab shared explore/recon destructive write denial (`shared_recon_destructive_refused`): its message is
 * host-authored guidance naming only the worker's own method + path and the isolated-prove alternative.
 */
const isSharedReconDestructiveRefusal = (cause: unknown): cause is BrokerDenied =>
  isBrokerDenied(cause) && cause.reasonCode === 'shared_recon_destructive_refused'

export class SeamBrokerRefusal extends Error {
  readonly ok = false
  readonly error: SeamBrokerRefusalCode
  readonly reasonCode: string | null
  readonly origin: string
  /** What the open circuit behind the refusal covers and whether the request was sent; `null`: no circuit refused it. */
  readonly circuit: BrokerCircuitOutcome | null
  constructor(
    error: SeamBrokerRefusalCode,
    origin: string,
    reasonCode: string | null,
    cause?: unknown,
    detail?: string,
    circuit: BrokerCircuitOutcome | null = brokerCircuitOutcomeIn(cause),
  ) {
    const note = refusalDetailOf(cause, detail)
    super(
      `${error}${reasonCode ? ` (${reasonCode})` : ''}: ${origin}${note ? ` — ${note}` : ''}`,
      cause === undefined ? undefined : { cause },
    )
    this.name = 'SeamBrokerRefusal'
    this.error = error
    this.reasonCode = reasonCode
    this.origin = origin
    this.circuit = circuit
  }
}

/** A request whose address Kovo did not ask, as `broker.send` refuses it. */
export function notAskedRefusal(why: HostNotAsked, origin: string): SeamBrokerRefusal {
  const { kind, reason } = why
  const refusal = (code: SeamBrokerRefusalCode, reasonCode: string, detail: string) =>
    new SeamBrokerRefusal(code, origin, reasonCode, undefined, detail, circuitOfNotAsked(why))
  switch (kind) {
    case 'quarantined':
    case 'untracked':
      return refusal('BROKER_CIRCUIT_OPEN', reason, 'scope=origin')
    case 'unreadable':
      return refusal('BROKER_DENIED', 'malformed_origin', reason)
    default:
      return assertNever(kind, 'HostNotAsked')
  }
}

/**
 * RECALL-UNLOCK S1 / W5-5: hand a swarm worker's (or the Root's) shared-explore destructive write refusal
 * (`shared_recon_destructive_refused`, read structurally off the refusal's own `reasonCode`) to the caller's
 * `refusedWrites` sink as the raw method, normalized route shape and host fork fact, so the board carries an open
 * obligation instead of the refusal dying in the script. Every other refusal and caller records nothing.
 */
export function recordSharedReconRefusal(
  refusal: SeamBrokerRefusal,
  caller: RuntimeRoundCaller | undefined,
  method: string,
  pathname: string,
  fork: RefusedWriteForkFact,
): void {
  if (refusal.reasonCode !== 'shared_recon_destructive_refused' || caller === undefined) return
  if (caller.kind !== 'swarm_worker' && caller.kind !== 'root_agent') return
  caller.refusedWrites.refusedWrite(method, normalizeRouteShape(pathname), fork, {
    kind: 'shared_recon_destructive',
  })
}
