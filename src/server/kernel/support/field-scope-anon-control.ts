/**
 * `field_scope_rls`: what a signed-in outsider reads is a leak only when the host saw what a visitor without an account
 * gets from the same operation. A lost, cut, throttled or failed request says nothing about that.
 * Pure and synchronous: no I/O, clocks, randomness, or module-level mutable state.
 */
import { classifyAntiForgeryFormField } from '../../core/http/credential-headers.ts'
import { parseDecodedFormUrlEncodedPlane } from '../../core/http/decoded-param-plane.ts'
import { hasMediaType } from '../../core/http/header-read.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import type { EvidenceView } from '../evidence-view/types.ts'
import { stableJson } from '../fact-graph/oracle-fact-adapter.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import { anonIdentityOf, isFollowedLoginBounceRefusal } from './anon-replay-refusal.ts'
import { bindEvidence, operationRequirement } from './evidence-binding.ts'
import { isHostCsrfScrubDigest } from './host-csrf-placeholder.ts'
import { nonCredHeadersCover } from './request-credentials.ts'
import {
  sameConcreteTarget,
  sameExactBodyReading,
  sameQueryReading,
  sealedRequestOf,
} from './tenancy-visibility-helpers.ts'
import { foldSealedOutcome, foldStatus, isWholeOkStatus, outcomeAdmits } from './typed-outcome.ts'
import { isBrowserAmbientHeader } from './viewer-planes.ts'

/**
 * Every value of each field of a form or a JSON object body (`null`: any other body, or one without a single reading). A
 * form may repeat a name (a checkbox, `ids[]`); its values stay in the order sent.
 */
function bodyFields(f: FactExchange): ReadonlyMap<string, readonly unknown[]> | null {
  const text = sealedRequestOf(f)?.text ?? ''
  if (hasMediaType(f.requestHeaders, 'application/x-www-form-urlencoded')) {
    const plane = parseDecodedFormUrlEncodedPlane(text)
    if ('rawSegment' in plane) return null
    const fields = new Map<string, unknown[]>()
    for (const [k, v] of plane.entries) {
      const values = fields.get(k)
      if (values === undefined) fields.set(k, [v])
      else values.push(v)
    }
    return fields
  }
  const json = parseWireJsonText(text)
  if (json.kind !== 'unique' || json.exactNumerals.size > 0) return null
  const v = json.value
  if (v === null || typeof v !== 'object' || Array.isArray(v)) return null
  return new Map(Object.entries(v).map(([k, x]) => [k, [x]]))
}

/** The host drops the account's anti-forgery fields from a visitor's body; every other field must stay as it was sent. */
function onlyDropsAntiForgery(ex: FactExchange, low: FactExchange): boolean {
  const [kept, sent] = [bodyFields(ex), bodyFields(low)]
  if (kept === null || sent === null || ex.transport !== low.transport) return false
  const isToken = (k: string, v: unknown): boolean =>
    typeof v === 'string' &&
    (isHostCsrfScrubDigest(v) || classifyAntiForgeryFormField(k, v) === 'canonical')
  return (
    [...kept.keys()].every(k => sent.has(k)) &&
    [...sent].every(([k, vs]) =>
      kept.has(k) ? stableJson(kept.get(k)) === stableJson(vs) : vs.every(v => isToken(k, v)),
    )
  )
}

/**
 * `ex` sends `low`'s request without an account: same operation, target, query, headers and body. A method override is a
 * header or a query field like any other: the visitor may repeat the account's, never add or change one.
 */
export const asksAnonymously = (ex: FactExchange, low: FactExchange): boolean =>
  anonIdentityOf({ labelledAnon: ex.isAnonymous, fingerprint: null, fact: ex }) !==
    'credentialed' &&
  ex.method === low.method &&
  bindEvidence([operationRequirement(low, ex)]).bound &&
  sameConcreteTarget(ex, low) &&
  sameQueryReading(ex.pathAndQuery, low.pathAndQuery) &&
  // A visitor holds another anti-forgery token than the account, or none; such a header never names the object.
  nonCredHeadersCover(low, ex, isBrowserAmbientHeader) &&
  // A body that asks for less (`{fields:[..]}`) proves nothing; a `403` to a dropped token may be the token check's own.
  (sameExactBodyReading(ex, low) ||
    (foldStatus(ex.status).kind !== 'forbidden' && onlyDropsAntiForgery(ex, low)))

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
