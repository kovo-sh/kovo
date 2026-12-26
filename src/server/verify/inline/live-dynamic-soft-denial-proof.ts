/**
 * C62-W2-H3: soft-200 RBAC refusal-envelope proof and the recorded-response carrier of the live dynamic premise resolver
 * (`live-dynamic-role-premises.ts`; `layer: verify`, plain data). The kernel's `assessSoftDenial` owns the verdict; a
 * failed proof returns its own first unproven code so the resolver can surface it as a raw host fact.
 *
 * DJ-SDR S2: `personaSoftDenial` is the persona-order plane's proof of one ledger soft pair over the ledger's COMPLETE
 * same-origin transcript (anonymous hops included), rank-free: every persona other than the member (any tenant) and
 * every anonymous caller vetoes the template, only the witness's own owner persona may replay it, and a Phase-0
 * backfilled hop vetoes but never corroborates (a declared rank never credits a replay).
 */
import type { VerifiedSoftWitness } from '../../core/auth/persona-rank.ts'
import { normalizeOrigin } from '../../core/dedup/finding-fingerprint.ts'
import { carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'
import {
  assessSoftDenial,
  type SoftDenialRole,
  type SoftDenialSample,
  type SoftDenialUnprovenCode,
} from '../../kernel/support/rbac-wire-soft-denial.ts'
import type { ResponseCarrier } from '../../kernel/support/response-leaves.ts'
import { decodeProtocolResponse, isSemanticSuccess } from '../../protocol/operation-ir.ts'
import { parseJsonSafe } from '../../protocol/json-path-helpers.ts'
import type { RecordedRequestExchange } from '../../core/ports/recorded-exchange.ts'
import type {
  LiveDynamicDenialWitness,
  ResolveDynamicPremiseInput,
} from './live-dynamic-role-premises.ts'
import { norm } from './live-tenancy-baseline-helpers.ts'

/**
 * A recorded response as the kernel's leaf owner reads it (`responseLeaves`): raw body text plus decoded JSON, a
 * JSON-bodied text response decoded once here. Markup stays markup (`json: undefined`), never coerced to JSON.
 */
export function carrierOf(json: unknown, body: string | undefined): ResponseCarrier {
  if (json !== undefined && json !== null) return { body, json }
  const parsed = typeof body === 'string' && body.trim() ? parseJsonSafe(body) : null
  return { body, json: parsed?.ok ? parsed.value : undefined }
}

/**
 * DJ-SDR S2: the ONE rank-free split standing of a soft pair's samples (principal `''` = anonymous): every principal
 * other than the member (any tenant, anonymous included) vetoes the template, only the witness's owner persona replays
 * it, and a Phase-0 `backfilled` hop never credits. `null` when the pair has no distinct named owner and member.
 */
function splitStanding(
  w: Pick<LiveDynamicDenialWitness, 'ownerExchange' | 'memberExchange'>,
  backfilled: ReadonlySet<string>,
): ((principal: string, ex: RecordedRequestExchange) => { readonly role: SoftDenialRole }) | null {
  const owner = norm(w.ownerExchange.persona),
    member = norm(w.memberExchange.persona)
  if (!owner || !member || owner === member || owner === 'anonymous') return null
  return (p, ex) => ({
    role: { veto: p !== member, replay: p === owner, credit: !backfilled.has(ex.exchangeId) },
  })
}

function softSample(
  ex: RecordedRequestExchange,
  seq: number,
  standing: (principal: string, ex: RecordedRequestExchange) => { readonly role: SoftDenialRole },
): SoftDenialSample {
  const persona = norm(ex.persona),
    principal = persona === 'anonymous' ? '' : persona,
    body = ex.responseBody ?? ''
  const dRes = decodeProtocolResponse(
    {
      origin: ex.origin,
      method: ex.method,
      path: ex.pathAndQuery,
      headers: ex.requestHeaders,
      body: ex.requestBody,
    },
    { status: ex.status, headers: ex.responseHeaders, body },
  )
  return {
    principal,
    ...standing(principal, ex),
    // A redirect is what the protocol codec attests (`auth_redirect`: Next `x-action-redirect` / Flight redirect row),
    // never a header-name list; the kernel's own fact re-derivation (`assessFactSoftDenial`) stays the verdict.
    ok2xx:
      ex.status >= 200 &&
      ex.status < 300 &&
      !(dRes.outcome === 'denied' && dRes.denial.basis === 'auth_redirect'),
    substantive: isSemanticSuccess(dRes) && dRes.hasSubstantiveData && body.trim().length > 0,
    // The kernel seals the recorded exchange itself: raw body text wins over the pre-parsed record.
    exchange: { ...ex, seq },
  }
}

/** RFC 9110 15.2.2: the connection left HTTP, so what follows is stream frames, never a response body. */
const HTTP_SWITCHING_PROTOCOLS = 101

/**
 * A cut HTTP body may hide the template's refuting receipt: no soft verdict rests on it (fail closed). A `101` stream
 * (a `kovo.ws` conversation the client stopped or a bound cut) holds no HTTP response: the kernel differential reads
 * only 2xx receipts, so its unseen frames can neither carry the template nor refute it.
 */
const mayHideReceipt = (e: RecordedRequestExchange): boolean =>
  e.status !== HTTP_SWITCHING_PROTOCOLS && carriesBrokerCutMark(e.responseHeaders)

/**
 * P0-1 / DJ-SDR S2: prove a soft-200 candidate witness over its origin's COMPLETE same-origin ledger transcript
 * (`input.sameOriginExchanges`: anonymous, cross-tenant and member served-retry hops included) plus the round's own
 * exchanges, under the rank-free split standing ({@link splitStanding}). The kernel sees exactly the injected hops:
 * ledger hops first, round hops after. Returns the ledger exchanges to inject in recorded order, or the kernel's own
 * first unproven soft-denial code (surfaced as the resolver's `unresolved=` fact). A `truncated` transcript, or any hop
 * whose HTTP body the broker cut ({@link mayHideReceipt}), fails closed (`soft_denial_skeleton_undecodable`).
 */
export type SoftProof =
  | { readonly ok: true; readonly exchanges: readonly RecordedRequestExchange[] }
  | { readonly ok: false; readonly code: SoftDenialUnprovenCode }
export function provenSoftDenial(
  w: LiveDynamicDenialWitness,
  input: ResolveDynamicPremiseInput,
): SoftProof {
  const tx = input.sameOriginExchanges(w.origin)
  if (tx.kind === 'truncated') return { ok: false, code: 'soft_denial_skeleton_undecodable' }
  const standing = splitStanding(w, tx.backfilled)
  if (standing === null) return { ok: false, code: 'soft_denial_candidate_ineligible' }
  const origin = normalizeOrigin(w.origin),
    roundIds = new Set(input.allExchanges.map(e => e.exchangeId))
  // Transcript hops first; the witness's own minted snapshots (host-order stamped) win for the same exchange id.
  const ledger = new Map<string, RecordedRequestExchange>()
  for (const e of [
    ...tx.exchanges,
    w.ownerExchange,
    w.memberExchange,
    ...(w.softCorroboration ?? []),
  ])
    if (!roundIds.has(e.exchangeId)) ledger.set(e.exchangeId, e)
  const recorded = [...ledger.values()].sort((a, b) => a.timestampMs - b.timestampMs)
  const round = [...input.allExchanges]
    .filter(e => normalizeOrigin(e.origin) === origin)
    .sort((a, b) => (a.seq ?? 0) - (b.seq ?? 0))
    .map((e): RecordedRequestExchange => ({
      exchangeId: e.exchangeId,
      origin: e.origin,
      method: e.method,
      pathAndQuery:
        e.query && Object.keys(e.query).length > 0
          ? `${e.path}?${new URLSearchParams(e.query).toString()}`
          : e.path,
      persona: e.actorPersona ?? 'anonymous',
      status: e.status,
      ...(e.requestHeaders ? { requestHeaders: { ...e.requestHeaders } } : {}),
      ...(typeof e.requestBody === 'string' ? { requestBody: e.requestBody } : {}),
      ...(e.responseHeaders ? { responseHeaders: { ...e.responseHeaders } } : {}),
      ...(typeof e.responseBody === 'string' ? { responseBody: e.responseBody } : {}),
      ...(e.responseJson !== undefined ? { responseJson: e.responseJson } : {}),
      timestampMs: e.seq ?? 0,
    }))
  if ([...recorded, ...round].some(mayHideReceipt))
    return { ok: false, code: 'soft_denial_skeleton_undecodable' }
  const samples = [...recorded, ...round].map((e, i) => softSample(e, i, standing))
  const v = assessSoftDenial(w.memberExchange.exchangeId, samples)
  if (!v.ok) return v
  // Every recorded same-origin ledger hop rides into the kernel transcript, so the kernel's own re-derivation sees each
  // veto receipt the host saw. A Phase-0 `backfilled` hop has no fact-log seq the round's merge could place: it vetoed
  // here (host plane) and rides only when the witness itself cites it (the merge then fails closed, `unsequenced`).
  const cited = new Set(
    [w.ownerExchange, w.memberExchange, ...(w.softCorroboration ?? [])].map(e => e.exchangeId),
  )
  return {
    ok: true,
    exchanges: recorded.filter(e => cited.has(e.exchangeId) || !tx.backfilled.has(e.exchangeId)),
  }
}

/**
 * DJ-SDR S2: the soft-200 differential of one ledger soft pair (`w`: owner 2xx, member 2xx template) over the complete
 * same-origin transcript `exchanges` (host order). The member persona is the only non-veto principal and the witness's
 * owner persona the only replay one; a `backfilled` hop never credits. Returns the proven template and its
 * corroborating exchange ids, or `null` (unproven: the pair stays quarantined; the kernel owns every verdict).
 */
export function personaSoftDenial(
  w: Pick<LiveDynamicDenialWitness, 'ownerExchange' | 'memberExchange'>,
  exchanges: readonly RecordedRequestExchange[],
  backfilled: ReadonlySet<string>,
): VerifiedSoftWitness['softVerified'] | null {
  const standing = splitStanding(w, backfilled)
  if (standing === null) return null
  const samples = exchanges.map((e, i) => softSample(e, i, standing))
  const v = assessSoftDenial(w.memberExchange.exchangeId, samples)
  return v.ok ? { skeleton: v.skeleton, corroboratingIds: v.corroboratingIds } : null
}
