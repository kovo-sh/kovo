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
 *      (the session is alive, so an expired-session shell never qualifies);
 *  (e) no template receipt's exact input is ever answered to the same principal with a 2xx not shown to carry the
 *      template (a served retry proves that shell transient, never a capability refusal).
 * The host ledger / resolver, the kernel premise validators and the role-order sealer call this same core.
 *
 * DJ-SDR S2: a caller may split the rank predicate in two (`SoftDenialRole`): `veto` (whose 2xx carrying the template
 * refutes it, condition (c)) and `replay` (whose exact-input 2xx may corroborate it, condition (a)), so a persona order
 * never has to be known before it is proven. A `credit: false` sample (a hop after the role-order probe, a Phase-0
 * backfill the round never sequenced) still vetoes but never corroborates.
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

/**
 * The split differential role of one sample (DJ-SDR S2): `veto` = its 2xx carrying the template refutes it (c);
 * `replay` = its exact-input substantive 2xx may stand as the owner replay (a); `credit` = it may corroborate at all.
 */
export interface SoftDenialRole {
  readonly veto: boolean
  readonly replay: boolean
  readonly credit: boolean
}
interface SoftDenialSampleBase {
  /** Credential identity; `''` = anonymous / credential-free. */
  readonly principal: string
  /** 2xx with no redirect header. */
  readonly ok2xx: boolean
  /** Decoded semantic success carrying substantive data. */
  readonly substantive: boolean
  /** The recorded exchange (`seq` = recorded order). Its order and bodies are read only through a sealed view. */
  readonly exchange: OutcomeOracleSealExchange
}
/**
 * One recorded exchange as the differential sees it; the caller decides principal identity and rank: either one
 * `outranks` flag (strictly outranks the candidate's principal in its tenant: vetoes AND may replay) or a split
 * {@link SoftDenialRole}.
 */
export type SoftDenialSample =
  | (SoftDenialSampleBase & { readonly outranks: boolean })
  | (SoftDenialSampleBase & { readonly role: SoftDenialRole })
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
  | 'soft_denial_corroboration_post_probe'
  | 'soft_denial_replay_unbound'
  | 'soft_denial_template_input_served'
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
  readonly role: SoftDenialRole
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
/**
 * Credit bounds of one judgement: `legacy` (every sample may credit; a missing non-candidate replay is just a lost
 * pair) or `bound` (DJ-SDR S2: the candidate's owner replay is exactly `replayId`, and a pair lost to a non-credit
 * sample names `soft_denial_corroboration_post_probe`).
 */
type CreditBounds =
  | { readonly kind: 'legacy' }
  | { readonly kind: 'bound'; readonly replayId: string }
const LEGACY: CreditBounds = Object.freeze({ kind: 'legacy' })
const singleFlagRole = (outranks: boolean): SoftDenialRole => ({
  veto: outranks,
  replay: outranks,
  credit: true,
})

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
  // A repeated JSON key (two readings) never falls through to the markup reading.
  if ('kind' in json && json.kind === 'contradicted') return UNSEEN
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
  bounds: CreditBounds,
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
  if (!candE || !candE.s.principal || candE.s.role.replay || !candE.s.ok2xx)
    return unproven('soft_denial_candidate_ineligible')
  const cand = decodedOf(candE)[0]
  if (!cand) return unproven('soft_denial_skeleton_undecodable')
  if (!candE.s.role.credit) return unproven('soft_denial_corroboration_post_probe')
  const tpl = cand.seen.res.skeleton
  const isTemplate = (d: Decoded): boolean => d.e.s.ok2xx && d.seen.res.skeleton === tpl
  const decodedAll = all.flatMap(decodedOf)
  // (c) The template never reaches an outranking owner or an anonymous caller anywhere in the run. An unseen owner /
  // anonymous 2xx body may carry it, so it vetoes too (never credits).
  for (const e of all) {
    if (!(e.s.ok2xx && (e.unseen || decodedOf(e).some(isTemplate)))) continue
    if (e.s.role.veto) return unproven('soft_denial_template_seen_by_owner')
    if (!e.s.principal) return unproven('soft_denial_template_seen_anonymously')
  }
  const sameLow = (d: Decoded): boolean =>
    d.e !== candE && d.e.s.principal === candE.s.principal && isTemplate(d)
  // (e) A receipt is a refusal only while its principal is never served on its exact input: any same-principal 2xx
  // there that the view does not show carrying the template (a retry, a non-credit hop included) proves it transient.
  const served = (low: Decoded): boolean =>
    low.e.input !== null &&
    all.some(
      e =>
        e !== low.e &&
        e.s.principal === candE.s.principal &&
        e.s.ok2xx &&
        e.input === low.e.input &&
        !decodedOf(e).some(isTemplate),
    )
  if ([cand, ...decodedAll.filter(sameLow)].some(served))
    return unproven('soft_denial_template_input_served')
  const lows: Decoded[] = [cand, ...decodedAll.filter(d => sameLow(d) && d.e.s.role.credit)]
  const ownerOf = (low: Decoded, credit: boolean): Decoded | undefined =>
    decodedAll.find(
      o =>
        o.e.s.role.replay &&
        o.e.s.role.credit === credit &&
        o.e.s.principal !== '' &&
        o.e.s.principal !== candE.s.principal &&
        o.e.s.ok2xx &&
        o.e.s.substantive &&
        replays(low, o) &&
        (bounds.kind === 'legacy' || low !== cand || o.e.s.id === bounds.replayId),
    )
  if (bounds.kind === 'bound') {
    const bound = decodedAll.find(d => d.e.s.id === bounds.replayId)
    const replayed =
      bound !== undefined &&
      bound.e.s.role.replay &&
      bound.e.s.ok2xx &&
      bound.e.s.substantive &&
      replays(cand, bound)
    if (!replayed) return unproven('soft_denial_replay_unbound')
    if (!bound.e.s.role.credit) return unproven('soft_denial_corroboration_post_probe')
  }
  // (a) + (d) One owner exact-input replay per operation-distinct lower template receipt.
  const pairs: { readonly low: Decoded; readonly owner: Decoded }[] = []
  for (const low of lows) {
    if (pairs.some(p => !operationDistinct(p.low, low))) continue
    const owner = ownerOf(low, true)
    if (owner) pairs.push({ low, owner })
    else if (low === cand) return unproven('soft_denial_owner_replay_missing')
  }
  if (pairs.length < 2) {
    if (bounds.kind === 'legacy') return unproven('soft_denial_single_operation')
    // Bound: a second operation the bounds withheld (a receipt or its replay past the cutoff) or one no replay persona
    // replayed is named, never read as a single operation.
    const others = decodedAll.filter(
      d => sameLow(d) && pairs.every(p => operationDistinct(p.low, d)),
    )
    if (others.some(d => !d.e.s.role.credit || ownerOf(d, false) !== undefined))
      return unproven('soft_denial_corroboration_post_probe')
    return unproven(
      others.length > 0 ? 'soft_denial_owner_replay_missing' : 'soft_denial_single_operation',
    )
  }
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
  // Every receipt of the template counts here, a non-credit one included (it only ever refutes).
  for (const low of [cand, ...decodedAll.filter(sameLow)])
    for (const a of low.seen.res.atoms)
      if (!chrome(a) && ownerAtoms.some(set => set.has(a)))
        return unproven('soft_denial_shares_owner_content')
  // (d) Session liveness: a substantive 2xx of the same principal off the template, host-ordered after every receipt.
  const live = (d: Decoded, credit: boolean): boolean =>
    d.e.s.role.credit === credit &&
    d.e.s.principal === candE.s.principal &&
    d.e.s.ok2xx &&
    d.e.s.substantive &&
    !isTemplate(d)
  const after = (d: Decoded): boolean =>
    lows.every(l => view.order(d.seen.ref, l.seen.ref) === 'after')
  const alive = decodedAll.find(d => live(d, true) && after(d))
  if (!alive) {
    if (bounds.kind === 'legacy') return unproven('soft_denial_session_unproven')
    // Bound: a credit read the clock cannot order against a receipt is a session gap; otherwise a live read only past
    // the cutoff (the probe itself included) is post-probe corroboration.
    const straddles = decodedAll.some(
      d =>
        live(d, true) &&
        lows.some(l => {
          const o = view.order(d.seen.ref, l.seen.ref)
          return o === 'concurrent' || o === 'unordered'
        }),
    )
    const late = decodedAll.some(d => live(d, false) && after(d))
    return unproven(
      !straddles && late ? 'soft_denial_corroboration_post_probe' : 'soft_denial_session_unproven',
    )
  }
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
      role: 'role' in s ? s.role : singleFlagRole(s.outranks),
      ok2xx: s.ok2xx,
      substantive: s.substantive,
      method: s.exchange.method,
      pathAndQuery: s.exchange.pathAndQuery,
    })),
    view,
    LEGACY,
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
  return !view || !r || 'kind' in r ? null : sealedViewTemplate(view, r)
}

/** {@link responseTemplate} of one arm read through the caller's own sealed view (`null`: no whole decodable body). */
export function sealedViewTemplate(view: EvidenceView, ref: AttestedExchangeRef): string | null {
  const res = viewResponse(view, ref)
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
  const samples = facts.map((f): ViewSample =>
    factSample(f, principalOf, singleFlagRole(!f.isAnonymous && outranks(f))),
  )
  return assessViewSoftDenial(denied.exchangeId, samples, sealFacts(facts), LEGACY)
}

function factSample(
  f: FactExchange,
  principalOf: (f: FactExchange) => string,
  role: SoftDenialRole,
): ViewSample {
  return {
    id: f.exchangeId,
    principal: f.isAnonymous ? '' : principalOf(f),
    role,
    ok2xx: isHttp2xx(f.status) && !hasRedirectHeader(f),
    substantive: isSubstantiveSuccess(f),
    method: f.method,
    pathAndQuery: f.pathAndQuery,
  }
}

/** The caller's own sealed view, its credit cutoff and split persona-only predicates (DJ-SDR S2). */
export interface SealedSoftDenialInput {
  /** The caller's sealed view (never re-sealed here: one clock axis for the verdict and its caller). */
  readonly view: EvidenceView
  /** Every credit arm must sit strictly before it (`null`: unbounded); the cutoff itself never credits. */
  readonly cutoff: AttestedExchangeRef | null
  readonly principalOf: (f: FactExchange) => string
  /** A credentialed sender whose 2xx carrying the template refutes it (anonymous senders always veto). */
  readonly vetoPrincipal: (f: FactExchange) => boolean
  /** A credentialed sender whose exact-input substantive 2xx may corroborate (never by a declared rank). */
  readonly replayPrincipal: (f: FactExchange) => boolean
}

/**
 * DJ-SDR S2: the soft-denial differential of `denied` read through the caller's own sealed `input.view` (never a fresh
 * `legacy_host_window` seal), with `replay` its one bound owner replay: every corroborating receipt, owner replay and
 * the liveness read sit strictly before `input.cutoff`, the veto scan (c) covers the whole same-origin transcript, and
 * veto / replay are separate persona-only predicates (a role name never enters).
 */
export function assessSealedViewSoftDenial(
  denied: FactExchange,
  replay: FactExchange,
  exchanges: readonly FactExchange[],
  input: SealedSoftDenialInput,
): SoftDenialVerdict {
  const { view, cutoff } = input
  const credit = (f: FactExchange): boolean => {
    if (cutoff === null) return true
    const r = view.ref(f.exchangeId)
    return !('kind' in r) && view.order(r, cutoff) === 'before'
  }
  const samples = exchanges
    .filter(f => f.origin === denied.origin)
    .map(f =>
      factSample(f, input.principalOf, {
        veto: !f.isAnonymous && input.vetoPrincipal(f),
        replay: !f.isAnonymous && input.replayPrincipal(f),
        credit: credit(f),
      }),
    )
  return assessViewSoftDenial(denied.exchangeId, samples, view, {
    kind: 'bound',
    replayId: replay.exchangeId,
  })
}
