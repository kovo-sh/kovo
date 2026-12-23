/**
 * The seam bridge's structured broker refusal (`{ ok: false, error, reasonCode, origin }`), thrown by `broker.send`
 * when the run's ONE broker transport (or the bridge's persona gate) refuses a request before / instead of a wire
 * write. Engines classify it structurally (`readBrokerRefusalCode`): a closed code enum, never message matching.
 */

/** Closed refusal code enum: every code the bridge can throw. */
export const SEAM_BROKER_REFUSAL_CODES = [
  'BROKER_DENIED',
  'BROKER_CIRCUIT_OPEN',
  'PRINCIPAL_SCOPE_DENIED',
  'UNKNOWN_PERSONA',
  'SKIP_ORIGIN_UNSUPPORTED',
  'ADJUDICATOR_READ_ONLY',
] as const
export type SeamBrokerRefusalCode = (typeof SEAM_BROKER_REFUSAL_CODES)[number]

import { BrokerDenied } from '../../boundary/transport/broker-types.ts'
import { isOwnPrincipalMutationRefusal } from '../../boundary/transport/persona-self-principal.ts'
import { CrossTenantSelfGrantBlocked } from '../../verify/cross-tenant-self-grant-guard.ts'
import { normalizeRouteShape } from '../../core/coverage/obligation-priority.ts'
import type {
  RefusedWriteForkFact,
  RuntimeRoundCaller,
} from '../../core/ports/kovo-scan-runtime-http.ts'

/**
 * The refusal's operator/agent-facing detail: an explicit detail wins; otherwise a host guard refusal whose own
 * message is a secret-free diagnostic keeps it instead of collapsing to `BROKER_DENIED: <origin>` (the own-principal
 * guard names the persona and principal id, the cross-tenant membership-grant guard the grantor/grantee personas and
 * the legitimate alternative, a caller-header denial how to present the credential, a shared-recon destructive denial
 * how to re-send it in an isolated `kovo-run --prove` round or `kovo.fork()`), so the agent sees WHY instead of
 * retrying blind. Every other denial stays terse.
 */
function refusalDetailOf(cause: unknown, detail: string | undefined): string | undefined {
  if (detail !== undefined) return detail
  return cause instanceof CrossTenantSelfGrantBlocked ||
    isOwnPrincipalMutationRefusal(cause) ||
    isCallerHeaderRefusal(cause) ||
    isSharedReconDestructiveRefusal(cause)
    ? cause.message
    : undefined
}

/**
 * A caller-header admission denial (`forbidden_header`): its message is host-authored static text naming only the header
 * name (`validateCallerHeaders`, never a header value), e.g. how to register an in-round redeemed Bearer.
 */
const isCallerHeaderRefusal = (cause: unknown): cause is BrokerDenied =>
  cause instanceof BrokerDenied && cause.reasonCode === 'forbidden_header'

/**
 * A local-lab shared explore/recon destructive write denial (`shared_recon_destructive_refused`): its message is
 * host-authored guidance naming only the worker's own method + path and the isolated-prove alternative.
 */
const isSharedReconDestructiveRefusal = (cause: unknown): cause is BrokerDenied =>
  cause instanceof BrokerDenied && cause.reasonCode === 'shared_recon_destructive_refused'

export class SeamBrokerRefusal extends Error {
  readonly ok = false
  readonly error: SeamBrokerRefusalCode
  readonly reasonCode: string | null
  readonly origin: string
  constructor(
    error: SeamBrokerRefusalCode,
    origin: string,
    reasonCode: string | null,
    cause?: unknown,
    detail?: string,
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
  }
}

/** The refusal code of a structured broker refusal (`ok === false` + a closed-enum `error`), else `null`. */
export function readBrokerRefusalCode(err: unknown): SeamBrokerRefusalCode | null {
  if (typeof err !== 'object' || err === null) return null
  const { ok, error } = err as { ok?: unknown; error?: unknown }
  if (ok !== false) return null
  return SEAM_BROKER_REFUSAL_CODES.find(code => code === error) ?? null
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
  caller.refusedWrites.refusedWrite(method, normalizeRouteShape(pathname), fork)
}
