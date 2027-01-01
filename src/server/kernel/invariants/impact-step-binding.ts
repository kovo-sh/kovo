/**
 * BH47-ORACLE-INVARIANTS-BINDING: the shared object / principal / operation binders of the `oracle-invariants.ts` impact
 * assessors. A readback or refusal control counts only when it is bound to the claim's exact request target
 * (never a route family), the same principal (actor handle plus principal-credential headers) and the same decoded
 * protocol operation (`protocolOperationsAgree`, so one GraphQL / JSON-RPC path never stands in for another operation).
 *
 * Pure and synchronous: no I/O, clocks, randomness, or module-level mutable state.
 */
import { observedCustodyText } from '../../core/http/body-observation.ts'
import { isPrincipalCredentialHeader } from '../../core/http/credential-headers.ts'
import { decodeProtocolRequest, type DecodedRequest } from '../../protocol/operation-ir.ts'
import { decodeRawWireJson, parseQueryPairs } from '../evidence-view/wire-completeness.ts'
import { leafVisitor, walkJsonBounded } from '../support/bounded-json-walk.ts'
import { partReadings } from '../support/decoded-request-plane.ts'
import { repeatsJsonKey, stableCanonicalJson } from '../support/json-leaves.ts'
import { exactResourceKey } from '../support/resource-identity.ts'
import { foldStatus, outcomeIsNotFound, outcomeIsOk } from '../support/typed-outcome.ts'
import { stepRequestBody } from '../../core/receipts/recorded-request-body.ts'
import { protocolOperationsAgree } from '../support/protocol-operation-agree.ts'
import { stepHostOrder, type ClockedStep, type HostOrderVerdict } from '../support/host-order.ts'
import { normalizedReadTarget, sameReadTarget, type BindingStep } from '../support/impact-target.ts'
import { negotiationLinesOf, negotiationPlanesBind } from '../support/negotiation-binding.ts'

export { normalizedReadTarget, sameReadTarget, type BindingStep } from '../support/impact-target.ts'

/** C60: one decoded request reading as the wire carried it (`wireRequest`). */
interface WireRequest {
  readonly decoded: DecodedRequest
  /** Key-order-canonical JSON when the raw text parses losslessly, else the raw text (`''` = no body). */
  readonly payload: string
}

const sortedKeys = (_k: string, v: unknown): unknown =>
  v && typeof v === 'object' && !Array.isArray(v)
    ? Object.fromEntries(Object.entries(v).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)))
    : v
/** Every numeric token of the raw text re-serializes to itself (no digit a parsed double would drop or reshape). */
const numbersExact = (raw: string): boolean =>
  (raw.match(/-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/g) ?? []).every(t => String(Number(t)) === t)

/** Key-sorted JSON of a body that parses with every number exact, else the raw text itself (byte-exact binding). */
function canonicalPayload(raw: string): string {
  if (!numbersExact(raw)) return raw
  try {
    return JSON.stringify(JSON.parse(raw), sortedKeys)
  } catch (err) {
    if (err instanceof SyntaxError) return raw // a non-JSON body binds byte-exact
    throw err
  }
}

/** The step's custody body text as observed (`null`: unread, or any digest-only leaf: `observedCustodyText`). */
const custodyBody = (text: string | null): string | null =>
  text === null ? null : observedCustodyText(text)

/**
 * C60: the step's request as the wire carried it, or `null` when it has no single reading. The body is the seal's
 * custody text (`stepRequestBody`: raw text always wins over a pre-parsed `requestJson` record, so a key the record
 * folded stays visible; a lossy record is unread). c60-9eb05ce9a4: so is a body with a digest-only leaf
 * (`observedCustodyText`): its stand-in spelling is no reading of the hashed bytes (recorded bytes are read). A raw
 * JSON body repeating a key, or a target that is not one lossless query (`parseQueryPairs`: undecodable part, second
 * `?`, repeated key) is contradicted, exactly as `EvidenceView.decodedOperation` reads it: the server may act on a
 * reading the fold hid.
 */
function wireRequest(s: BindingStep): WireRequest | null {
  const path = s.pathAndQuery ?? s.route ?? '/'
  const body = custodyBody(stepRequestBody({ step: s }))
  if (body === null || repeatsJsonKey(body)) return null
  const query = parseQueryPairs(path)
  if (query.kind === 'undecodable' || query.secondQuestionMark) return null
  if (new Set(query.pairs.map(([k]) => k)).size !== query.pairs.length) return null
  const decoded = decodeProtocolRequest({
    method: s.method,
    path,
    headers: s.requestHeaders ?? {},
    body,
  })
  return { decoded, payload: canonicalPayload(body) }
}

/**
 * The one ImpactStep object / operation binder (BH47, BH48, C-BIND-2C): same method, same exact request target (both the
 * normalized target and the byte-exact resource key, so a host-stamped route template never folds two objects), the same
 * decoded protocol operation, and the same canonical decoded arguments on EVERY transport. A REST body or query can
 * address the object (`POST /redeem {id}`), so REST arguments bind too, and the raw payload must be identical on every
 * transport (an array, scalar or text body decodes to no arguments but still addresses the object). C60: both requests
 * are read from wire text with no second reading (`wireRequest`); a contradicted or unread request binds nothing.
 */
export function sameImpactTarget(a: BindingStep, b: BindingStep): boolean {
  if (a.method.toUpperCase() !== b.method.toUpperCase() || !sameReadTarget(a, b)) return false
  if (exactResourceKey(a) !== exactResourceKey(b)) return false
  const [wa, wb] = [wireRequest(a), wireRequest(b)]
  if (wa === null || wb === null) return false
  const [da, db] = [wa.decoded, wb.decoded]
  const args = stableCanonicalJson(da.args)
  return (
    protocolOperationsAgree(da, db) &&
    da.transport === db.transport &&
    da.operationKey === db.operationKey &&
    args !== null &&
    args === stableCanonicalJson(db.args) &&
    wa.payload === wb.payload
  )
}

/**
 * COUNCIL-ARM-IDENTITY W2: two reads of one readback pair carry the same RFC 9110 §12 proactive negotiation
 * (`negotiationPlanesBind` over the raw recorded lines: a one-sided, repeated or drifted `Accept` /
 * `Accept-Language` never binds, so a vendor media type selecting another representation behind one route is no
 * readback of the same object). Kept beside, never inside, {@link sameImpactTarget}: several guards read that binder
 * negated (publicness, churn and contradiction controls), where a stricter target would loosen them. A pair whose
 * header planes were BOTH never recorded carries no negotiation to compare and binds as before; one recorded plane
 * beside an unrecorded one never binds (`negotiation_unobserved`).
 */
export function sameReadbackNegotiation(a: BindingStep, b: BindingStep): boolean {
  const unrecorded = (s: BindingStep): boolean =>
    s.requestHeaders === null || s.requestHeaders === undefined
  if (unrecorded(a) && unrecorded(b)) return true
  return negotiationPlanesBind(
    negotiationLinesOf(a.requestHeaders && Object.entries(a.requestHeaders)),
    negotiationLinesOf(b.requestHeaders && Object.entries(b.requestHeaders)),
  ).ok
}

const NO_ATTESTED: ReadonlySet<string> = new Set()
const credentialEntries = (s: BindingStep): Array<readonly [string, string]> =>
  Object.entries(s.requestHeaders ?? {})
    .map(([k, v]) => [k.trim().toLowerCase(), v.trim()] as const)
    .filter(([k, v]) => v !== '' && isPrincipalCredentialHeader(k, NO_ATTESTED))
    .sort(([a, x], [b, y]) => (a < b ? -1 : a > b ? 1 : x < y ? -1 : x > y ? 1 : 0))

/** Canonical multiset of the step's recorded principal-credential request headers (`'[]'` = none recorded). */
const credentialKey = (s: BindingStep): string => JSON.stringify(credentialEntries(s))
/** `null` or `''`: no persona label (a whitespace label stays a literal label, as every peer-denial guard reads it). */
const unlabeled = (s: BindingStep): boolean => !s.actor.handle

/**
 * Same principal: the same literal persona label (its session credentials may rotate; never trimmed or alias-folded, so
 * two labels are never merged into one principal), or, for unlabeled (`null` / `''`) actors of one kind, the same
 * non-empty multiset of principal-credential request headers. Two unlabeled, credential-less steps are never one
 * principal. C79-K3: `''` binds like `null` (it used to bind as a persona label, so two empty labels were one principal);
 * every peer-denial reading of `!sameImpactPrincipal` already rejects an unlabeled control.
 */
export function sameImpactPrincipal(a: BindingStep, b: BindingStep): boolean {
  const handle = a.actor.handle ?? null
  if (handle !== (b.actor.handle ?? null)) return false
  if (!unlabeled(a)) return true
  const key = credentialKey(a)
  return key !== '[]' && key === credentialKey(b)
}

/**
 * C79-K3: one readback reader (positive-only, never negated). Both reads are one principal (`sameImpactPrincipal`)
 * with a non-blank label or a recorded credential, and they present the same recorded principal credentials: a
 * same-label read that carries another credential is another reader.
 */
function sameReadbackReader(a: BindingStep, b: BindingStep): boolean {
  const bound = !!a.actor.handle?.trim() || credentialKey(a) !== '[]'
  return bound && sameImpactPrincipal(a, b) && credentialKey(a) === credentialKey(b)
}

/** Tri-state host order of two steps (`stepHostOrder`; `'concurrent'` vetoes every strict check). */
export type HostOrderOf<S> = (a: S, b: S) => HostOrderVerdict

/**
 * C78-W3E: the order of two steps of one cited impact chain. Called, it is `'before'` / `'after'` only when host custody
 * (`stepHostOrder`: sealed host-order rank, transcript position for an unsequenced transcript, host clock spans on top)
 * orders the pair AND the chain cites it the same way round; anything else is `'concurrent'` (a host-concurrent pair, a
 * pair cited against host order, a self pair, an uncited step). `citedBefore(a, b)` nominates a single candidate (a
 * `find` / `findLast` pick) exactly as the chain cites it: re-picking by host order would move a pick, and a moved
 * pick can drop a confounder veto or swap a contradicting baseline for an earlier one. A nomination is never proof:
 * the caller's strict host check (`HostOrderOf`) still judges every confirming pair, and vetoes read the chain order
 * (a `'concurrent'` pair counts).
 */
export type ChainOrder<S> = HostOrderOf<S> & { readonly citedBefore: (a: S, b: S) => boolean }

/** `host` under citation agreement over `chain` (first citation; see `ChainOrder`). */
export function citedHostOrder<S>(chain: readonly S[], host: HostOrderOf<S>): ChainOrder<S> {
  const cited = new Map<S, number>()
  chain.forEach((s, i) => cited.has(s) || cited.set(s, i))
  const citedBefore = (a: S, b: S): boolean => {
    const [x, y] = [cited.get(a), cited.get(b)]
    return x !== undefined && y !== undefined && x < y
  }
  const order = (a: S, b: S): HostOrderVerdict => {
    if (citedBefore(a, b)) return host(a, b) === 'before' ? 'before' : 'concurrent'
    if (citedBefore(b, a)) return host(a, b) === 'after' ? 'after' : 'concurrent'
    return 'concurrent'
  }
  return Object.assign(order, { citedBefore })
}

/**
 * The chain order of a chain judged without its recorded transcript: `stepHostOrder`'s own transcript-position domain
 * over the chain (one fresh arm per citation, so an id-less or id-sharing step is still one arm) with every step's host
 * clock span on top, so an overlapping, straddling or malformed span is `'concurrent'`. Sealed host-order ranks are
 * read by the callers' `impactHostOrder` (`readback-record-binding.ts`), never here (`seal.ts` imports this module).
 */
export function chainHostOrder<S extends object>(chain: readonly S[]): ChainOrder<S> {
  const arms = new Map<S, ClockedStep>(),
    position = new Map<ClockedStep, number>()
  chain.forEach((s, i) => {
    if (arms.has(s)) return
    const arm: ClockedStep = { ...s, id: `chain-arm-${i}` }
    arms.set(s, arm)
    position.set(arm, i)
  })
  const host = stepHostOrder<ClockedStep>([
    {
      own: false,
      rel: (a, b) => {
        const [x, y] = [position.get(a), position.get(b)]
        if (x === undefined || y === undefined) return 'unordered'
        return x < y ? 'before' : x > y ? 'after' : 'concurrent'
      },
    },
  ])
  return citedHostOrder(chain, (a: S, b: S) => {
    const [x, y] = [arms.get(a), arms.get(b)]
    return x && y ? host(x, y) : 'concurrent'
  })
}

/**
 * a51932b468b7: two pre-probe reads served one view: the same 2xx status and byte-identical observed response bodies
 * (`observedCustodyText`; an unread or digest-only body binds nothing, so any doubt keeps the latest baseline).
 */
function sameServedView(a: BindingStep, b: BindingStep): boolean {
  const [x, y] = [custodyBody(a.body ?? null), custodyBody(b.body ?? null)]
  return x !== null && y !== null && x === y && a.status === b.status
}

/** A post-mutation readback is a 2xx read; a 404/410 counts only after a DELETE (an error envelope is no record). */
function isAdmissibleReadback(read: BindingStep, probeIsDelete: boolean): boolean {
  const outcome = foldStatus(read.status)
  return outcomeIsOk(outcome) || (probeIsDelete && outcomeIsNotFound(outcome))
}

/**
 * The first admissible post-probe readback that has a pre-probe 2xx read of the same target and operation, and that
 * baseline (reads of two different objects differ by construction). `anyBaseline(after)` (a create the readback is bound
 * to) lets the baseline be any pre-probe 2xx read. With no readback the baseline is the last pre-probe 2xx read.
 * C79-K3: a pair by one reader (`sameReadbackReader`) wins, so an interleaved other-reader read never hides it. With no
 * one-reader pair the pair is base's: a two-principal pair is left for the caller's reader check to reject, and a
 * one-principal pair by two readers (another recorded credential, or a blank uncredentialed label) keeps its readback
 * but loses its baseline, so it is no delta and never reaches a removal-tombstone fallback.
 */
export function boundReadbackPair<S extends BindingStep>(
  steps: readonly S[],
  reads: readonly S[],
  probe: S,
  opts: { readonly probeIsDelete: boolean; readonly anyBaseline: (after: S) => boolean },
): { before: S | null; after: S | null } {
  return readbackPairInOrder(chainHostOrder(steps), reads, probe, opts)
}

/**
 * `boundReadbackPair` in one chain order: baselines and readbacks are nominated by `citedBefore` (cited before / after
 * the probe); the caller's strict host check still judges the chosen pair.
 */
export function readbackPairInOrder<S extends BindingStep>(
  order: ChainOrder<S>,
  reads: readonly S[],
  probe: S,
  opts: { readonly probeIsDelete: boolean; readonly anyBaseline: (after: S) => boolean },
): { before: S | null; after: S | null } {
  const pairBy = (oneReader: (r: S, t: S) => boolean, negotiated: boolean) => {
    // recall-373d5e0562: a one-reader baseline negotiating the readback's own Accept wins over a later drifted read
    // (which W2 `sameReadbackNegotiation` vetoes); with none, the last candidate stays the pick, so the veto still runs.
    // a51932b468b7: only when every skipped later candidate served that baseline's exact body (`sameServedView`): a
    // skipped read already showing another state (the probe value, unrecorded drift) keeps the last pick, so W2 vetoes.
    const baselineOf = (t: S | null): S | null => {
      const candidates = [...reads]
        .reverse()
        .filter(
          r =>
            order.citedBefore(r, probe) &&
            outcomeIsOk(foldStatus(r.status)) &&
            (!t || (oneReader(r, t) && (opts.anyBaseline(t) || sameImpactTarget(r, t)))),
        )
      const at = t && negotiated ? candidates.findIndex(r => sameReadbackNegotiation(r, t)) : -1
      const bound = at < 0 ? undefined : candidates[at]
      const skippedAgree =
        bound !== undefined && candidates.slice(0, at).every(r => sameServedView(r, bound))
      return (skippedAgree ? bound : candidates[0]) ?? null
    }
    const after =
      reads.find(
        r =>
          order.citedBefore(probe, r) &&
          isAdmissibleReadback(r, opts.probeIsDelete) &&
          baselineOf(r) !== null,
      ) ?? null
    return { before: baselineOf(after), after }
  }
  const own = pairBy(sameReadbackReader, true)
  if (own.after) return own
  const base = pairBy(() => true, false)
  return base.before && base.after && sameImpactPrincipal(base.before, base.after)
    ? { before: null, after: base.after }
    : base
}

/** True when the probe creates a new collection member (POST with no id-like final segment). */
function isCreateShapedProbe(step: Pick<BindingStep, 'method' | 'route'>): boolean {
  if ((step.method ?? '').toUpperCase() !== 'POST') return false
  const last = (step.route ?? '').replace(/\/+$/, '').split('/').filter(Boolean).pop() ?? ''
  return !/\d/.test(last)
}

/**
 * What a match leads to: `veto` refuses a finding on it, `credit` supports one with it or lifts a veto. A caller that
 * lifts a veto on a match (a client-chosen id, a peer's claim to the object) is `credit`, whatever rule it sits in.
 */
export type MatchPolarity = 'veto' | 'credit'

/**
 * The readings of one path segment. One whose escapes all decode has one reading, exactly decoded. Servers disagree on a
 * broken `%` escape: a `credit` reads the segment as sent, a `veto` that and every other reading, so a veto match never
 * does less than a credit match. `&` is plain text in a path, so it is escaped for the query-plane reader.
 */
export function segmentReadings(
  segment: string,
  polarity: MatchPolarity,
): readonly [first: string, ...others: string[]] {
  try {
    return [decodeURIComponent(segment)]
  } catch (err) {
    if (!(err instanceof URIError)) throw err
  }
  if (polarity === 'credit') return [segment]
  const [kept, , units = kept] = partReadings(segment.replaceAll('&', '%26'), 'literal')
  return [kept, segment, units]
}

/**
 * A path segment of `pathAndQuery` names `id`. The default is `credit`, so a caller that states no polarity never
 * confirms on a second spelling; a caller that refuses on a match must pass `veto`.
 */
export function pathAddressesResource(
  pathAndQuery: string | null | undefined,
  id: string,
  polarity: MatchPolarity = 'credit',
): boolean {
  if (!pathAndQuery) return false
  return pathAndQuery
    .split('?')[0]!
    .split('/')
    .some(segment => segmentReadings(segment, polarity).includes(id))
}

type IdsOf = (json: unknown) => ReadonlySet<string>

const isAllDigits = (v: string): boolean => v.length > 0 && [...v].every(c => c >= '0' && c <= '9')

const isIdTokenChar = (ch: string | undefined): boolean =>
  ch !== undefined &&
  ((ch >= '0' && ch <= '9') ||
    (ch >= 'A' && ch <= 'Z') ||
    (ch >= 'a' && ch <= 'z') ||
    ch === '_' ||
    ch === '-')

function textContainsToken(text: string, token: string): boolean {
  if (!text || !token) return false
  for (let at = text.indexOf(token); at >= 0; at = text.indexOf(token, at + 1)) {
    if (!isIdTokenChar(text[at - 1]) && !isIdTokenChar(text[at + token.length])) return true
  }
  return false
}

const stripFragment = (raw: string): string => {
  const at = raw.indexOf('#')
  return at < 0 ? raw : raw.slice(0, at)
}

const targetPathAddressesResource = (
  raw: string | undefined,
  id: string,
  polarity: MatchPolarity,
): boolean =>
  !!raw &&
  (pathAddressesResource(raw, id, polarity) ||
    pathAddressesResource(stripFragment(raw), id, polarity))

const stripLeadingQuestions = (raw: string): string => {
  let s = raw.trim()
  while (s.startsWith('?')) s = s.slice(1).trim()
  return s
}

function jsonMayNameId(
  value: unknown,
  id: string,
  idsOf: IdsOf,
  numericKeyedOnly: boolean,
  polarity: MatchPolarity,
): boolean {
  if (value === undefined || value === null) return false
  const numeric = isAllDigits(id),
    numId = numeric ? Number(id) : Number.NaN
  let found = false
  const walk = walkJsonBounded(
    value,
    leafVisitor(
      (leaf, key) => {
        if (
          numeric &&
          typeof leaf === 'number' &&
          Number.isInteger(leaf) &&
          !Number.isSafeInteger(leaf) &&
          leaf === numId
        ) {
          found = true
          return
        }
        const v = String(leaf).trim()
        if (String(leaf) === id || v === id) {
          if (!numeric || !numericKeyedOnly || idsOf({ [key.trim()]: v }).has(id)) found = true
        } else if (
          (v.includes('?') &&
            queryMayNameId(v, id, idsOf, {
              polarity,
              failClosedOnUndecodable: false,
              numericKeyedOnly,
            })) ||
          (!numeric &&
            ((v.includes('/') && targetPathAddressesResource(v, id, polarity)) ||
              textContainsToken(v, id)))
        ) {
          found = true
        }
      },
      {
        onEntry: key => {
          const k = key.trim()
          if (
            (k.includes('?') &&
              queryMayNameId(k, id, idsOf, {
                polarity,
                failClosedOnUndecodable: false,
                numericKeyedOnly,
              })) ||
            ((!numeric || !numericKeyedOnly) &&
              (key === id ||
                k === id ||
                (!numeric &&
                  ((k.includes('/') && targetPathAddressesResource(k, id, polarity)) ||
                    textContainsToken(k, id)))))
          ) {
            found = true
            return 'halt'
          }
          return 'descend'
        },
      },
    ),
  )
  return found || walk.kind !== 'complete'
}

function queryMayNameId(
  target: string | undefined,
  id: string,
  idsOf: IdsOf,
  opts: {
    readonly polarity: MatchPolarity
    readonly failClosedOnUndecodable?: boolean
    readonly numericKeyedOnly?: boolean
  },
): boolean {
  if (!target) return false
  const numeric = isAllDigits(id),
    failClosed = opts.failClosedOnUndecodable ?? true,
    numericKeyedOnly = opts.numericKeyedOnly ?? true,
    { polarity } = opts
  const pairHits = ([k, v]: readonly [string, string]): boolean => {
    const nk = stripLeadingQuestions(k),
      nv = v.trim(),
      nvNoFrag = stripFragment(nv)
    if (k === id || nk === id) return true
    if (v === id || nv === id || nvNoFrag === id)
      return !numeric || !numericKeyedOnly || idsOf({ [nk]: nvNoFrag }).has(id)
    if (
      nvNoFrag.includes('?') &&
      queryMayNameId(nvNoFrag, id, idsOf, {
        polarity,
        failClosedOnUndecodable: false,
        numericKeyedOnly,
      })
    )
      return true
    return (
      !numeric &&
      (targetPathAddressesResource(nv, id, polarity) ||
        targetPathAddressesResource(nk, id, polarity) ||
        textContainsToken(nv, id) ||
        textContainsToken(nk, id))
    )
  }
  const qAt = target.indexOf('?')
  if (qAt < 0) return false
  const rawQuery = target.slice(qAt + 1)
  const variants = rawQuery.includes(';') ? [rawQuery, rawQuery.replaceAll(';', '&')] : [rawQuery]
  for (const q of variants) {
    const parsed = parseQueryPairs(`?${q}`)
    if (parsed.kind === 'parsed') {
      if (parsed.pairs.some(pairHits)) return true
      continue
    }
    if (failClosed) return true
    for (const seg of q.split('&')) {
      if (!seg) continue
      const single = parseQueryPairs(`?${seg}`)
      if (single.kind === 'parsed' && single.pairs.some(pairHits)) return true
    }
  }
  return false
}

/** R3-05 review: a header plane names `id` (a value/path segment, query/cookie pair, or standalone token; an all-digit id only under an id key). */
function headersMayNameId(
  headers: Readonly<Record<string, string>> | null | undefined,
  id: string,
  idsOf: IdsOf,
  polarity: MatchPolarity,
): boolean {
  const numeric = isAllDigits(id)
  return Object.entries(headers ?? {}).some(([k, v]) => {
    const t = v.trim()
    if (!t) return false
    if (
      (t.includes('?') &&
        queryMayNameId(t, id, idsOf, {
          polarity,
          failClosedOnUndecodable: false,
          numericKeyedOnly: true,
        })) ||
      (t.includes('=') &&
        queryMayNameId(`?${t}`, id, idsOf, {
          polarity,
          failClosedOnUndecodable: false,
          numericKeyedOnly: true,
        }))
    )
      return true
    if (numeric) return t === id && idsOf({ [k.trim().toLowerCase()]: t }).has(id)
    return targetPathAddressesResource(t, id, polarity) || textContainsToken(t, id)
  })
}

/**
 * PMR-92B358965831: the one authoritative "does this step name `id`" primitive of the kernel (veto polarity: `true`
 * whenever a plane may name `id`, so a created object is never called fresh on an ambiguous reading). QA-A306F7B55 /
 * R3-05: `s`'s request may name `id`: its path, a request header, a decoded query pair (including `;`-delimited and
 * leading-`?` / trimmed spellings), its wire body text (`stepRequestBody`), decoded form body pairs, or decoded JSON
 * keys/leaves. An undecodable query, a lossy/unreadable body (c60-9eb05ce9a4: any digest-only leaf,
 * `observedCustodyText`: the hashed bytes may hold `id`), a body repeating a JSON key (folded reading), an
 * undecodable declared form body, or an over-ceiling JSON body fails closed (names every id). An all-digit id names a
 * query value only under a key the caller's `idsOf` reads as a resource id (`?page=1` never names created id `1`;
 * `?id=1` / `??id=1` do). A caller that lifts a veto on `true` passes `credit`:
 * every plane then reads a path with a broken escape as sent.
 */
export function requestMayNameId(
  s: BindingStep,
  id: string,
  idsOf: IdsOf,
  polarity: MatchPolarity = 'veto',
): boolean {
  const target = s.pathAndQuery ?? s.route
  if (
    targetPathAddressesResource(target, id, polarity) ||
    queryMayNameId(target, id, idsOf, { polarity }) ||
    headersMayNameId(s.requestHeaders, id, idsOf, polarity)
  )
    return true
  const body = custodyBody(stepRequestBody({ step: s }))
  if (body === null || repeatsJsonKey(body)) return true
  if (body.includes(id)) return true
  if (!body) return false
  const ct = Object.entries(s.requestHeaders ?? {})
    .find(([k]) => k.trim().toLowerCase() === 'content-type')?.[1]
    ?.toLowerCase()
  if (
    queryMayNameId(`?${body}`, id, idsOf, {
      polarity,
      failClosedOnUndecodable: Boolean(ct?.includes('application/x-www-form-urlencoded')),
      numericKeyedOnly: false,
    })
  )
    return true
  const decoded = decodeRawWireJson({
    kind: 'raw_wire',
    text: body,
    wireBytes: new TextEncoder().encode(body).length,
    declaredBytes: null,
    captureTruncated: false,
  })
  return decoded.ok
    ? jsonMayNameId(decoded.value, id, idsOf, false, polarity)
    : decoded.reason === 'envelope_truncated' || decoded.reason === 'json_duplicate_key'
}

/**
 * Unparsed response text names `id` raw, or as a JSON key/leaf once decoded (escaped spellings); fails closed on
 * truncation and on a repeated JSON key (two readings).
 */
function responseTextMayNameId(
  body: string,
  id: string,
  idsOf: IdsOf,
  polarity: MatchPolarity,
): boolean {
  if (!body) return false
  if (body.includes(id)) return true
  const decoded = decodeRawWireJson({
    kind: 'raw_wire',
    text: body,
    wireBytes: new TextEncoder().encode(body).length,
    declaredBytes: null,
    captureTruncated: false,
  })
  return decoded.ok
    ? jsonMayNameId(decoded.value, id, idsOf, true, polarity)
    : decoded.reason === 'envelope_truncated' || decoded.reason === 'json_duplicate_key'
}

/** QA-A306F7B55 / R3-05: `s`'s response may name `id`: JSON, headers, folded JSON body, or unparsed text. */
function responseMayNameId(
  s: BindingStep & { readonly json?: unknown },
  id: string,
  idsOf: IdsOf,
  polarity: MatchPolarity,
): boolean {
  if (
    idsOf(s.json).has(id) ||
    repeatsJsonKey(s.body) ||
    headersMayNameId(s.responseHeaders, id, idsOf, polarity)
  )
    return true
  for (const [k, v] of Object.entries(s.responseHeaders ?? {})) {
    const lk = k.trim().toLowerCase()
    if (
      (lk === 'location' || lk === 'content-location') &&
      (targetPathAddressesResource(v, id, polarity) || queryMayNameId(v, id, idsOf, { polarity }))
    )
      return true
  }
  if (s.json !== undefined && s.json !== null)
    return jsonMayNameId(s.json, id, idsOf, true, polarity)
  return responseTextMayNameId(s.body ?? '', id, idsOf, polarity)
}

/** PMR-92B358965831: any request or response plane of `s` may name `id` (see `requestMayNameId`). */
export function stepMayNameId(
  s: BindingStep & { readonly json?: unknown },
  id: string,
  idsOf: IdsOf,
  polarity: MatchPolarity = 'veto',
): boolean {
  return requestMayNameId(s, id, idsOf, polarity) || responseMayNameId(s, id, idsOf, polarity)
}

/**
 * A read of the object a create-shaped probe returned may diff against any pre-probe read (it did not exist before),
 * but only for a fresh id (`idsOf` = the caller's resource-id extractor). QA-A306F7B55: the probe is a cited step that
 * succeeded, the id is server-minted (absent from the probe's own request: a client-chosen id may name an existing
 * object), and absent from every pre-probe request and response plane (query, body, headers, unparsed text included).
 */
export function readsCreatedObject<S extends BindingStep & { readonly json?: unknown }>(
  steps: readonly S[],
  probe: S,
  read: S,
  idsOf: IdsOf,
): boolean {
  if (
    !isCreateShapedProbe(probe) ||
    !outcomeIsOk(foldStatus(probe.status)) ||
    repeatsJsonKey(probe.body)
  )
    return false
  if (!steps.includes(probe)) return false
  const ids = [...idsOf(probe.json)].filter(
    id =>
      pathAddressesResource(read.pathAndQuery ?? read.route, id, 'credit') &&
      !requestMayNameId(probe, id, idsOf, 'credit'),
  )
  if (ids.length === 0) return false
  // R3-05 (C78-W3E): this feeds nominations (`anyBaseline`, `readBindsProbe`), so pre-probe stays the citation split
  // (`citedBefore`); narrowing it by host order would move a pick. The host-order freshness veto is `unseenBeforeProbe`.
  // A second spelling of a broken escape moves a pick the same way, so ids compare as sent here and every way there.
  const { citedBefore } = chainHostOrder(steps),
    prior = steps.filter(s => citedBefore(s, probe))
  return ids.some(id => !prior.some(s => stepMayNameId(s, id, idsOf, 'credit')))
}

/** Last key of a flattened JSON path (`a.b[0].owner_id` -> `owner_id`). */
const leafKey = (path: string): string =>
  path
    .replace(/\[\d+\]/g, '')
    .split('.')
    .pop() ?? ''

/**
 * True when ONE JSON object carries a marker value and every `[path, value]` pair as direct scalar entries (keyed by the
 * path's leaf). A budget-exhausted walk proves nothing and returns false.
 */
export function someRecordCarries(
  json: unknown,
  pairs: ReadonlyArray<readonly [string, string]>,
  markers: readonly string[],
): boolean {
  let found = false
  const walk = walkJsonBounded(
    json,
    leafVisitor(() => undefined, {
      onObjectEnd: obj => {
        const scalars = new Map<string, string>()
        for (const [k, v] of Object.entries(obj))
          if (v !== null && typeof v !== 'object') scalars.set(k, String(v))
        const values = new Set(scalars.values())
        found ||=
          markers.some(m => values.has(m)) &&
          pairs.every(([path, value]) => scalars.get(leafKey(path)) === value)
      },
    }),
  )
  return found && walk.kind === 'complete'
}
