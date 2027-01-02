/** Whether the app really answered the accounts of a retest (`layer: verify`): without that, a refusal is no fix. */
import { decodeProtocolResponse } from '../../protocol/operation-ir.ts'
import type { ProtocolRequestInput } from '../../protocol/operation-types.ts'
import { ANONYMOUS_PERSONA, canonicalPersonaId } from './persona-aliases.ts'
import { RATE_LIMITED_STATUS } from './retest-limit-refusal.ts'

/** HTTP `401 Unauthorized`: the target did not authenticate the hop's credential (possibly a dead session). */
const UNAUTHENTICATED_STATUS = 401

/**
 * Same-persona liveness of one retest (`live` = a refutation may be `fixed`): every credentialed persona the target
 * answered `401`, or redirected to a login page, also got at least one `2xx` answer (a WebSocket: an accepted upgrade)
 * of its own, and no hop was throttled. Either answer with no same-persona `2xx` may be a dead session on the patched
 * lab, and a `429` is the target's rate limiter: absence observed through either is not a fix. Only the operation whose
 * own limit refused a request-limit proof may answer `429`. A `403` / `404` is an authenticated refusal (the patched
 * target recognized the session and denied it), the very answer a fix gives.
 */
export type RetestPersonaLiveness =
  | { readonly kind: 'live' }
  | { readonly kind: 'rate_limited'; readonly persona: string }
  | { readonly kind: 'persona_unanswered'; readonly persona: string }

/** One retest hop's liveness facts: who rode it, and its `2xx` / signed-out (`401`, login redirect) / `429` class. */
export interface RetestHopAnswer {
  /** `null`: a WebSocket conversation. */
  readonly exchangeId: string | null
  /** Method, origin and path: what a limit counts. */
  readonly operation: string
  readonly persona: string
  readonly credentialed: boolean
  readonly ok: boolean
  readonly unauthenticated: boolean
  readonly rateLimited: boolean
}

/** What a limit counts a request by: its method, origin and path. */
export const operationOf = (req: Pick<ProtocolRequestInput, 'method' | 'origin' | 'path'>) =>
  `${req.method} ${req.origin}${req.path.split('?')[0]}`

type WireAnswer = Parameters<typeof decodeProtocolResponse>[1]

/** The target did not recognize the hop's session: a `401`, or a redirect (any `3xx`) to its login page. */
function isSignedOutAnswer(req: ProtocolRequestInput, res: WireAnswer): boolean {
  if (res.status === UNAUTHENTICATED_STATUS) return true
  const decoded = decodeProtocolResponse(req, res)
  return decoded.outcome === 'denied' && decoded.denial.basis === 'auth_redirect'
}

const isCredentialedPersona = (persona: string | null): persona is string =>
  persona !== null && canonicalPersonaId(persona) !== ANONYMOUS_PERSONA

/** The liveness facts of one hop (`res`: `null` when the target gave no status). */
export function hopAnswerOf(
  exchangeId: string | null,
  persona: string | null,
  req: ProtocolRequestInput,
  res: WireAnswer | null,
  ok: boolean,
): RetestHopAnswer {
  const credentialed = isCredentialedPersona(persona)
  return {
    exchangeId,
    operation: operationOf(req),
    persona: credentialed ? canonicalPersonaId(persona) : ANONYMOUS_PERSONA,
    credentialed,
    ok,
    unauthenticated: res !== null && isSignedOutAnswer(req, res),
    rateLimited: res?.status === RATE_LIMITED_STATUS,
  }
}

/**
 * The {@link RetestPersonaLiveness} over every hop of the retest (host order). `limitedId`: the hop whose operation's own
 * limit refused a request-limit proof, `null` for every other rejection.
 */
export function personaLivenessOf(
  hops: readonly RetestHopAnswer[],
  limitedId: string | null,
): RetestPersonaLiveness {
  const limited = limitedId === null ? undefined : hops.find(h => h.exchangeId === limitedId)
  const throttled = hops.find(h => h.rateLimited && h.operation !== limited?.operation)
  if (throttled) return { kind: 'rate_limited', persona: throttled.persona }
  const live = new Set(hops.filter(h => h.credentialed && h.ok).map(h => h.persona))
  const dead = hops.find(h => h.credentialed && h.unauthenticated && !live.has(h.persona))
  return dead ? { kind: 'persona_unanswered', persona: dead.persona } : { kind: 'live' }
}
