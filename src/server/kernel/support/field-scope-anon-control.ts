/**
 * `field_scope_rls`: what a signed-in outsider reads is a leak only when the host saw what a visitor without an account
 * gets from the same operation. A lost, cut, throttled or failed request says nothing about that.
 * Pure and synchronous: no I/O, clocks, randomness, or module-level mutable state.
 */
import type { EvidenceView } from '../evidence-view/types.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import { anonIdentityOf, isFollowedLoginBounceRefusal } from './anon-replay-refusal.ts'
import { bindEvidence, operationRequirement } from './evidence-binding.ts'
import { nonCredHeadersCover } from './request-credentials.ts'
import {
  isMethodOverridden,
  requestContainsLiteral,
  sameBodyReading,
  sameConcreteTarget,
  sameQueryReading,
} from './tenancy-visibility-helpers.ts'
import { foldSealedOutcome, isWholeOkStatus, outcomeAdmits } from './typed-outcome.ts'
import { isBrowserAmbientHeader } from './viewer-planes.ts'

/** `ex` sends `low`'s request without an account: same operation, target, query, headers and, where the body names it, object. */
export const asksAnonymously = (ex: FactExchange, low: FactExchange, objectId: string): boolean =>
  anonIdentityOf({ labelledAnon: ex.isAnonymous, fingerprint: null, fact: ex }) !==
    'credentialed' &&
  ex.method === low.method &&
  !isMethodOverridden(ex) &&
  bindEvidence([operationRequirement(low, ex)]).bound &&
  sameConcreteTarget(ex, low) &&
  sameQueryReading(ex.pathAndQuery, low.pathAndQuery) &&
  // A visitor holds another anti-forgery token than the account, or none; such a header never names the object.
  nonCredHeadersCover(low, ex, isBrowserAmbientHeader) &&
  // The host blanks its mints in a replayed REST body, so the two texts may differ, but never in the object they name.
  sameBodyReading(ex, low) &&
  (!requestContainsLiteral(low, objectId) || requestContainsLiteral(ex, objectId))

/**
 * `ex` is an answer that says what a visitor gets: complete, and a clean refusal (`401`, `403`, `404`, a sign-in redirect)
 * or a whole `2xx`. The caller has checked what a `2xx` shows.
 */
export function isUsableAnonAnswer(
  view: EvidenceView,
  graph: EvidenceFactGraph,
  ex: FactExchange,
): boolean {
  const r = view.ref(ex.exchangeId)
  if ('kind' in r || view.envelope(r).kind !== 'complete') return false
  if (isWholeOkStatus(ex.status)) return !ex.isJobStub
  const o = foldSealedOutcome(view, r)
  return (
    outcomeAdmits(o, 'denied', 'credit') ||
    outcomeAdmits(o, 'not_found', 'credit') ||
    isFollowedLoginBounceRefusal(ex, graph)
  )
}
