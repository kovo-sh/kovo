/**
 * P0-1 differentially derived soft-200 denial witness (`layer: kernel`; pure, sync, zero-regex, zero-wordlist, locale
 * independent). Some apps refuse a lower persona with a 2xx HTML refusal page or a 2xx JSON error envelope, never a
 * 401/403. The refusal template is learned from the run's own exchanges and never from denial text. A lower-persona
 * 2xx is `soft_denied` only when all of the following hold:
 *  (a) its structural skeleton (markup tag/text skeleton with id-like tokens masked, or the JSON key shape with all
 *      leaf values dropped) is identical on >= 2 operation-distinct requests of the same principal. On each of those
 *      requests a strictly outranking owner replayed the exact same inputs and got a substantive 2xx whose structure
 *      differs even after collections are collapsed. A JSON receipt whose collapsed shape is contained in the owner's
 *      (every key path present there with the same type, `null` matching any) is the owner's own resource with less
 *      data (an empty or filtered view with empty-only keys omitted), never a refusal template;
 *  (b) it shares no content atom with those owner 2xx responses once owner chrome is removed (owner chrome = atoms
 *      present in every corroborating owner response);
 *  (c) no outranking owner 2xx and no anonymous 2xx anywhere in the run carries that skeleton (shared empty-list,
 *      validation, login-shell and request-reflected templates);
 *  (d) the same principal still gets a substantive 2xx with a different skeleton after its last template receipt
 *      (the session is alive, so an expired-session shell never qualifies).
 * The host ledger / resolver and the kernel premise validators call this same function.
 */
import { sealLiveEvidenceView } from '../evidence-view/seal.ts'
import {
  assessDecodedValue,
  type EvidenceMiss,
  type EvidenceView,
  type LiveSealSource,
  type OutcomeOracleSealExchange,
} from '../evidence-view/types.ts'
import { isHttp2xx, isSubstantiveSuccess } from '../fact-graph/predicates.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import type { AttestedExchangeRef } from '../../../shared/brands.ts'
import type { EvidenceBindingDimension } from '../support/evidence-binding.ts'
import {
  decodeResponse,
  responseTemplate,
  structureContained,
  type DecodedResponse,
} from '../support/response-skeleton.ts'
import { canonicalBodyText } from '../fact-graph/oracle-fact-adapter.ts'

/** One recorded exchange as the differential sees it; the caller decides principal identity and rank. */
export interface SoftDenialSample {
  /** Credential identity; `''` = anonymous / credential-free. */
  readonly principal: string
  /** Strictly outranks the candidate's principal in the candidate's tenant. */
  readonly outranks: boolean
  /** 2xx with no redirect header. */
  readonly ok2xx: boolean
  /** Decoded semantic success carrying substantive data. */
  readonly substantive: boolean
  /** The recorded exchange (`seq` = recorded order). Its order and bodies are read only through a sealed view. */
  readonly exchange: OutcomeOracleSealExchange
}
export type SoftDenialUnprovenCode =
  | 'soft_denial_candidate_ineligible'
  | 'soft_denial_skeleton_undecodable'
  | 'soft_denial_template_seen_by_owner'
  | 'soft_denial_template_seen_anonymously'
  | 'soft_denial_owner_replay_missing'
  | 'soft_denial_single_operation'
  | 'soft_denial_owner_structure_shared'
  | 'soft_denial_shares_owner_content'
  | 'soft_denial_session_unproven'
export type SoftDenialVerdict =
  | {
      readonly ok: true
      readonly skeleton: string
      /** Every lower template receipt and owner replay that corroborates the template, plus the liveness read. */
      readonly corroboratingIds: readonly string[]
    }
  | { readonly ok: false; readonly code: SoftDenialUnprovenCode }

const unproven = (code: SoftDenialUnprovenCode): SoftDenialVerdict => ({ ok: false, code })

const SOFT_DENIAL_EPOCH = Object.freeze({ id: 'c60-rbac-soft-denial' })
/** A response body the view cannot show whole (pre-parsed-only, truncated, unsealed): it may hold any template. */
const UNSEEN = 'unseen'
/** A body-free request (distinct from an empty body). */
const NO_REQUEST_BODY = '\u0000none'
const OPERATION: readonly EvidenceBindingDimension[] = ['operation']

/** One differential sample bound to its sealed ref (`null` = the seal left it out: it reads as unseen). */
interface ViewSample {
  readonly id: string
  readonly principal: string
  readonly outranks: boolean
  readonly ok2xx: boolean
  readonly substantive: boolean
  readonly method: string
  readonly pathAndQuery: string
}
/** A sample whose response the view shows whole and decodes (the only kind that may credit). */
interface Seen {
  readonly ref: AttestedExchangeRef
  readonly res: DecodedResponse
}
interface Sealed {
  readonly s: ViewSample
  /** Decoded whole-wire response; `null` = no body, undecodable, or unseen. */
  readonly seen: Seen | null
  /** A body the view cannot show whole (cut, pre-parsed-only, unsealed): it may hold any template. */
  readonly unseen: boolean
  /** Exact-input identity (`null` = unseen request: never an exact replay). */
  readonly input: string | null
}
/** A decoded sample: its whole-wire response beside the sample it came from. */
interface Decoded {
  readonly e: Sealed
  readonly seen: Seen
}
const decodedOf = (e: Sealed): Decoded[] => (e.seen ? [{ e, seen: e.seen }] : [])

function sealSource(source: LiveSealSource): EvidenceView | null {
  try {
    return sealLiveEvidenceView(source)
  } catch (err) {
    if (err instanceof TypeError) return null // empty / duplicate / unsequenced exchange id
    throw err
  }
}

/** The response as the sealed view shows it: complete raw-wire text, decoded JSON beside it when it parses. */
function viewResponse(
  view: EvidenceView,
  ref: AttestedExchangeRef,
): DecodedResponse | null | typeof UNSEEN {
  const text = view.rawBodyText(ref, 'response')
  if ('kind' in text) return text.suffix === 'envelope_absent' ? null : UNSEEN
  const json = view.responseJson(ref)
  return decodeResponse(view.read(text), 'kind' in json ? undefined : view.read(json))
}

/**
 * Exact-input identity: method, path with sorted query, canonical raw-wire request body. A lossy or absent request
 * record, or a request the wire reads two ways (repeated JSON / query key, second `?`), is unseen.
 */
function inputKey(view: EvidenceView, ref: AttestedExchangeRef, s: ViewSample): string | null {
  if (assessDecodedValue(view.decodedOperation(ref)).kind === 'contradicted') return null
  const text = view.rawBodyText(ref, 'request')
  if ('kind' in text && text.suffix !== 'envelope_absent') return null
  const body = 'kind' in text ? NO_REQUEST_BODY : canonicalBodyText(view.read(text))
  const raw = s.pathAndQuery.split('#')[0] ?? '',
    q = raw.indexOf('?')
  let path = q >= 0 ? raw.slice(0, q) : raw
  while (path.length > 1 && path.endsWith('/')) path = path.slice(0, -1)
  const query =
    q >= 0
      ? [...new URLSearchParams(raw.slice(q + 1))]
          .map(([k, v]) => `${k}=${v}`)
          .sort()
          .join('&')
      : ''
  return `${s.method.trim().toUpperCase()} ${path}?${query} ${body}`
}

/** Differential soft-denial verdict for `candidateId` over every same-origin sample, read through one sealed view. */
function assessViewSoftDenial(
  candidateId: string,
  samples: readonly ViewSample[],
  view: EvidenceView | null,
): SoftDenialVerdict {
  if (view === null) return unproven('soft_denial_candidate_ineligible')
  const all = samples.map((s): Sealed => {
    const r = view.ref(s.id)
    if ('kind' in r) return { s, seen: null, unseen: true, input: null }
    const res = viewResponse(view, r)
    const seen = res === null || res === UNSEEN ? null : { ref: r, res }
    return { s, seen, unseen: res === UNSEEN, input: inputKey(view, r, s) }
  })
  const opBind = (a: Decoded, b: Decoded) =>
    view.bind(a.seen.ref, b.seen.ref, OPERATION, { baseline: null })
  const isMiss = (b: ReturnType<typeof opBind>): b is EvidenceMiss => 'kind' in b
  const replays = (lower: Decoded, owner: Decoded): boolean =>
    lower.e.input !== null && lower.e.input === owner.e.input && !isMiss(opBind(lower, owner))
  /** Operation-distinct only on a decoded contradiction; an unobserved operation never counts as distinct. */
  const operationDistinct = (a: Decoded, b: Decoded): boolean => {
    const m = opBind(a, b)
    return isMiss(m) && m.fact.kind === 'contradicted' && m.fact.suffix === 'operation_unbound'
  }
  const candE = all.find(e => e.s.id === candidateId)
  if (!candE || !candE.s.principal || candE.s.outranks || !candE.s.ok2xx)
    return unproven('soft_denial_candidate_ineligible')
  const cand = decodedOf(candE)[0]
  if (!cand) return unproven('soft_denial_skeleton_undecodable')
  const tpl = cand.seen.res.skeleton
  const isTemplate = (d: Decoded): boolean => d.e.s.ok2xx && d.seen.res.skeleton === tpl
  const decodedAll = all.flatMap(decodedOf)
  // (c) The template never reaches an outranking owner or an anonymous caller anywhere in the run. An unseen owner /
  // anonymous 2xx body may carry it, so it vetoes too (never credits).
  for (const e of all) {
    if (!(e.s.ok2xx && (e.unseen || decodedOf(e).some(isTemplate)))) continue
    if (e.s.outranks) return unproven('soft_denial_template_seen_by_owner')
    if (!e.s.principal) return unproven('soft_denial_template_seen_anonymously')
  }
  const lows: Decoded[] = [
    cand,
    ...decodedAll.filter(
      d => d.e !== candE && d.e.s.principal === candE.s.principal && isTemplate(d),
    ),
  ]
  // (a) + (d) One owner exact-input replay per operation-distinct lower template receipt.
  const pairs: { readonly low: Decoded; readonly owner: Decoded }[] = []
  for (const low of lows) {
    if (pairs.some(p => !operationDistinct(p.low, low))) continue
    const owner = decodedAll.find(
      o =>
        o.e.s.outranks &&
        o.e.s.principal !== '' &&
        o.e.s.principal !== candE.s.principal &&
        o.e.s.ok2xx &&
        o.e.s.substantive &&
        replays(low, o),
    )
    if (owner) pairs.push({ low, owner })
    else if (low === cand) return unproven('soft_denial_owner_replay_missing')
  }
  if (pairs.length < 2) return unproven('soft_denial_single_operation')
  // A lower structure equal to (collections collapsed) or contained in the owner's is never a refusal template.
  if (
    pairs.some(
      p =>
        p.low.seen.res.structure === p.owner.seen.res.structure ||
        structureContained(p.low.seen.res, p.owner.seen.res),
    )
  )
    return unproven('soft_denial_owner_structure_shared')
  // (b) No owner content atom (owner chrome removed) reaches any lower template receipt.
  const ownerAtoms = pairs.map(p => p.owner.seen.res.atoms)
  const chrome = (a: string): boolean => ownerAtoms.every(set => set.has(a))
  for (const low of lows)
    for (const a of low.seen.res.atoms)
      if (!chrome(a) && ownerAtoms.some(set => set.has(a)))
        return unproven('soft_denial_shares_owner_content')
  // (d) Session liveness: a substantive 2xx of the same principal off the template, host-ordered after every receipt.
  const alive = decodedAll.find(
    d =>
      d.e.s.principal === candE.s.principal &&
      d.e.s.ok2xx &&
      d.e.s.substantive &&
      !isTemplate(d) &&
      lows.every(l => view.order(d.seen.ref, l.seen.ref) === 'after'),
  )
  if (!alive) return unproven('soft_denial_session_unproven')
  return {
    ok: true,
    skeleton: tpl,
    corroboratingIds: [...pairs.flatMap(p => [p.low.e.s.id, p.owner.e.s.id]), alive.e.s.id],
  }
}

/** Differential soft-denial verdict for `candidateId` over every same-origin recorded sample of the run. */
export function assessSoftDenial(
  candidateId: string,
  samples: readonly SoftDenialSample[],
): SoftDenialVerdict {
  const view = sealSource({
    kind: 'outcome_oracle_exchanges',
    epoch: SOFT_DENIAL_EPOCH,
    custody: 'legacy_host_window',
    exchanges: samples.map(s => s.exchange),
  })
  return assessViewSoftDenial(
    candidateId,
    samples.map(s => ({
      id: s.exchange.exchangeId,
      principal: s.principal,
      outranks: s.outranks,
      ok2xx: s.ok2xx,
      substantive: s.substantive,
      method: s.exchange.method,
      pathAndQuery: s.exchange.pathAndQuery,
    })),
    view,
  )
}

/** Re-exported for the host ledger's rank-free soft-candidate prefilter (`live-dynamic-role-premises.ts`). */
export { responseTemplate }
const sealFacts = (exchanges: readonly FactExchange[]): EvidenceView | null =>
  sealSource({
    kind: 'fact_exchanges',
    epoch: SOFT_DENIAL_EPOCH,
    custody: 'legacy_host_window',
    exchanges,
  })
/**
 * {@link responseTemplate} of a fact read through a sealed view, for contradiction checks that must skip the refusal
 * template itself. A body the view cannot show whole is `null`: never the template, so it still contradicts.
 */
export function softTemplateOf(f: FactExchange): string | null {
  const view = sealFacts([f]),
    r = view?.ref(f.exchangeId)
  if (!view || !r || 'kind' in r) return null
  const res = viewResponse(view, r)
  return res === null || res === UNSEEN ? null : res.skeleton
}

const hasRedirectHeader = (f: FactExchange): boolean =>
  ['location', 'x-nextjs-redirect', 'x-action-redirect'].some(h =>
    Boolean((f.responseHeaders[h] ?? '').trim()),
  )

/**
 * Kernel re-derivation over the transcript facts: `denied` is soft-denied iff the differential holds over every
 * same-origin fact (sealed as one view), with `principalOf` the credential identity and `outranks` the strict
 * same-tenant rank order.
 */
export function assessFactSoftDenial(
  denied: FactExchange,
  exchanges: readonly FactExchange[],
  principalOf: (f: FactExchange) => string,
  outranks: (f: FactExchange) => boolean,
): SoftDenialVerdict {
  const facts = exchanges.filter(f => f.origin === denied.origin)
  const samples = facts.map((f): ViewSample => ({
    id: f.exchangeId,
    principal: f.isAnonymous ? '' : principalOf(f),
    outranks: !f.isAnonymous && outranks(f),
    ok2xx: isHttp2xx(f.status) && !hasRedirectHeader(f),
    substantive: isSubstantiveSuccess(f),
    method: f.method,
    pathAndQuery: f.pathAndQuery,
  }))
  return assessViewSoftDenial(denied.exchangeId, samples, sealFacts(facts))
}
