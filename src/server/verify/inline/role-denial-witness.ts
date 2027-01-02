/**
 * Plain-data witnesses of the live role-denial ledger (`layer: verify`; zero `engine/` imports): one owner exchange served
 * where a same-tenant member was refused, and the shared readings the ledger classifies them with. They order personas and
 * feed the scoped settlement and the Tier 2 review; no kernel premise is built from them.
 */
import { createHash } from 'node:crypto'
import type { ResolvedPersona } from '../../boundary/custody/vault.ts'
import type { RecordedRequestExchange } from '../../core/ports/recorded-exchange.ts'
import { repeatsJsonKey } from '../../kernel/support/json-leaves.ts'
import { canonicalAttestedAuthHeaders } from '../../kernel/support/request-credentials.ts'
import { foldOutcome, foldStatus } from '../../kernel/support/typed-outcome.ts'
import type { DecodedRequest } from '../../protocol/operation-ir.ts'
import { isWireTypedEnvelopeDenial } from './live-wire-typed-denial.ts'

/** `visibility_not_found` (DJ-VIS S1): a member GET 404 vs owner 2xx, never a role denial. */
export type RoleDenialWitnessKind = 'operation_denial' | 'page_denial' | 'visibility_not_found'

/**
 * The ROLE plane of the denial ledger, by explicit allowlist (CE-11): only an `operation_denial` / `page_denial` witness
 * is a role denial. Exhaustive at compile time (a kind added to the ledger must be placed here) and fail closed at
 * runtime (an unlisted kind is never a role witness). A `visibility_not_found` (ownership or visibility 404) never orders
 * personas, never surfaces as a role pair and never feeds a tenant-global dominance consumer.
 */
export function isRoleDenialWitness(w: { readonly kind: RoleDenialWitnessKind }): boolean {
  switch (w.kind) {
    case 'operation_denial':
    case 'page_denial':
      return true
    case 'visibility_not_found':
      return false
    default: {
      const unlisted: never = w.kind
      return unlisted === undefined
    }
  }
}

export interface LiveRoleDenialWitness {
  readonly kind: RoleDenialWitnessKind
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  readonly tenant: string
  readonly ownerExchange: RecordedRequestExchange
  readonly memberExchange: RecordedRequestExchange
  /** C49 Move 1: canonical broker-attested custody header names carried by the witness exchanges. */
  readonly attestedAuthHeaders: readonly string[]
  readonly routeModuleId?: string
  readonly routeExclusiveVerified?: boolean
  readonly sharedScopeIds?: readonly string[]
}

/** Secret-free SHA-256 fingerprint of a persona's session or principal identity. */
export function personaCredentialFingerprint(p: ResolvedPersona): string {
  const material =
    p.session?.value?.trim() || `${p.id || p.handle}\u0000${p.loginConfig?.email ?? ''}`
  return createHash('sha256').update(material).digest('hex').slice(0, 32)
}

/**
 * The ledger's member denial leg: a wire 403, a REST 400 / 422 whose raw body (no repeated JSON key) the typed fold reads
 * `forbidden` (a plain 400 never passes), or a `2xx` GraphQL / tRPC typed-envelope `forbidden`
 * ({@link isWireTypedEnvelopeDenial}) over the complete raw body; a broker-cut body or one only kept pre-parsed fails
 * closed.
 */
export function isWireAuthzDenial(
  ex: Pick<RecordedRequestExchange, 'status' | 'responseHeaders'> & {
    readonly responseBody?: string | null
  },
  decodedRequest: DecodedRequest,
): boolean {
  const { status, responseHeaders, responseBody: body } = ex
  if (typeof body === 'string' && repeatsJsonKey(body)) return false
  const wire = foldStatus(status)
  if (wire.kind === 'ok') return isWireTypedEnvelopeDenial(ex, decodedRequest)
  if (wire.kind === 'forbidden') return true
  if (wire.kind !== 'refused' || wire.refusal !== 'validation') return false
  const res = {
    status,
    responseHeaders,
    ...(typeof body === 'string' ? { responseBody: body } : {}),
  }
  return foldOutcome(res, { decodedRequest }).kind === 'forbidden'
}

/** C49 Move 1: canonical broker-attested custody header names (kernel predicate; shaping / volatile names dropped). */
export const attestedAuthHeaderNames = (
  raw: readonly unknown[] | null | undefined,
): readonly string[] => canonicalAttestedAuthHeaders(raw)
