/**
 * OB-W1B: ID-plane custody of the k2 object-binding graph (pure k2 support).
 *
 *   - `ownerRecordHolds` (DJ6-S1): one readback that addresses key K holds ONE record carrying K and marker M, media
 *     agnostic. JSON: exactly one object of a lossless body holds K as a direct scalar member and M in a direct string
 *     member (or, for a host-planted row, K at `pkCol` and M at `markerCol`). HTML (`text/html` only): the smallest
 *     element enclosing every whole-token K occurrence and every M occurrence (`enclosingSpan` over the balanced span
 *     tree) must hold no OTHER value of K's slot role in any element of it (a link to `/notes/6` beside `/notes/5`, a
 *     `?page=2` pager link, an `<input name=page value=2>`); any such value, an undecidable attribute plane, a
 *     character-reference URL or a relative path link is `ambiguous` (fail closed). The readback must itself address K
 *     (`resolveScopedAddress` is `scoped`), so the record is the one its owner asked for.
 *   - `idPlaneCustody`: a per-role integer key (`role_scoped`) the probe carries in a query / form slot may be a page,
 *     offset or count rather than an object id (`?page=2`). It binds only when the probe's own response holds the key
 *     and the canary in one record ({@link ownerRecordHolds}), or the prober's same operation naming a never-issued
 *     integer in that slot was refused (`unissuedIntRefusal`).
 *   - `revealedContainer`: a `container_reveal` effect reads a container of the node, so the container must sit on the
 *     node's verified `contained_in` chain; the probe address and the mandatory outsider control (403 / 404 only: a 401,
 *     a 3xx or no control never discharges it) are then taken around the container key.
 *   - `parentReadDenied` / `copyDerives`: a `derived_copy` binds only when the prober's own credential was refused a
 *     direct read of the parent node (403 / 404) after the anchor and before the probe and was never served the parent,
 *     the copy id differs from the parent id, first appears in the probe's response, and the prober's own later read
 *     of the copy (addressing only the copy) shows the canary it never typed.
 *   - a host-planted row binds only through its column custody (`ownerRecordHolds` with its `pkCol` / `markerCol`; an
 *     HTML readback of it only at a `direct` address). A legacy `{plaintext, table, pk}` handle carries no columns and
 *     never binds.
 *   - `namesId` (C10V4, the oracles' id-sighting veto planes): a short decimal id names an object only on its URL path,
 *     id-key and `key=value` planes; DJ-WIRE-ANCHOR S3 `siblingScopedShortIdContains` reads `/<other>/<id>` under another
 *     collection of the owner's own route as that collection's object. `idTokens`: the id-shaped tokens of a text.
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import { boundedContains } from './tenancy-grant-provenance.ts'
import { isNamedTenant, normStr } from './tenant-identity.ts'
import { mutationMayHaveCommitted } from '../fact-graph/builder.ts'
import { isAttestedRefusal } from './canonical-refusal.ts'
import { foldStatus } from './typed-outcome.ts'
import { bindEvidence, operationRequirement } from './evidence-binding.ts'
import {
  exchangeMentions,
  sealedRequestBody,
  sealFactTranscript,
} from './tenancy-wire-primitives.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import type { AttestedObjectId } from '../../../shared/brands.ts'
import { leafVisitor, walkJsonBounded } from './bounded-json-walk.ts'
import { carriesCanaryBytes } from './canary-bytes.ts'
import { carriesToken } from './carries-token.ts'
import { parseDecodedQueryPlane } from '../../core/http/decoded-param-plane.ts'
import { decodeHtmlAttrPlane } from './html-attr-planes.ts'
import { enclosingSpan, htmlElementSpans } from './html-element-spans.ts'
import { responseUriLocal } from './object-address-planes.ts'
import { URL_ATTRS } from './object-binding-controls.ts'
import { foldIdentityText, objectBindingKey, victimPrivateObjectHandle } from './entity-handle.ts'
import type { ContainmentProof } from './object-binding-containment.ts'
import {
  resolveScopedAddress,
  responseShowsKey,
  unissuedIntRefusal,
} from './object-binding-scope.ts'
import type { ScopedAddress } from './object-binding-scope.ts'
import {
  exchangeOf,
  isSuccess,
  sealedResponseHeaderValues,
  rejected,
  requestCarries,
  responseCarries,
  responseTextOf,
  statusOf,
  surelyBefore,
} from './object-binding-types.ts'
import type {
  AudienceControlWitness,
  BindingExchange,
  BindingRejection,
  BindingView,
  EffectClaim,
  EffectProof,
  ObjectNodeId,
  PlantedRowCustody,
  SlotRole,
} from './object-binding-types.ts'

type JsonRecord = Readonly<Record<string, unknown>>

/** The objects of `x`'s complete, unique-key, numeral-exact JSON body matching `pick`; `null` on any doubt. */
function jsonRecords(
  view: BindingView,
  x: BindingExchange,
  pick: (rec: JsonRecord) => boolean,
): readonly JsonRecord[] | null {
  const body = responseTextOf(view, x)
  if (body.kind !== 'text') return null
  const wire = parseWireJsonText(body.text)
  if (wire.kind !== 'unique' || wire.exactNumerals.size > 0) return null
  const hits: JsonRecord[] = []
  const walk = walkJsonBounded(
    wire.value,
    leafVisitor(() => undefined, { onObjectEnd: obj => void (pick(obj) && hits.push(obj)) }),
  )
  return walk.kind === 'complete' ? hits : null
}

const isScalarText = (v: unknown): v is string | number =>
  typeof v === 'string' || typeof v === 'number'
const holdsKey = (rec: JsonRecord, key: string): boolean =>
  Object.values(rec).some(v => isScalarText(v) && foldIdentityText(String(v)) === key)

/** {@link ownerRecordHolds}'s verdict: one record holds key and marker, none does, or the reading is undecidable. */
export type RecordHold = 'held' | 'absent' | 'ambiguous'

type RecordColumns = Pick<PlantedRowCustody, 'pkCol' | 'markerCol'>

/** The JSON record custody of `x` (see the module header). */
function jsonRecordHold(
  view: BindingView,
  x: BindingExchange,
  key: AttestedObjectId,
  marker: string,
  columns: RecordColumns | null,
): RecordHold {
  if (columns !== null && (columns.pkCol === '' || columns.markerCol === '')) return 'ambiguous'
  const holders = jsonRecords(view, x, rec =>
    columns === null ? holdsKey(rec, key) : holdsKeyAt(rec, columns.pkCol, key),
  )
  if (holders === null || holders.length > 1) return 'ambiguous'
  const rec = holders[0]
  if (rec === undefined) return 'absent'
  const marks = columns === null ? Object.values(rec) : [rec[columns.markerCol]]
  return marks.some(v => typeof v === 'string' && carriesCanaryBytes(v, marker)) ? 'held' : 'absent'
}

const holdsKeyAt = (rec: JsonRecord, col: string, key: string): boolean => {
  const id = rec[col]
  return isScalarText(id) && foldIdentityText(String(id)) === key
}

/** The `[start, end)` ranges of every occurrence of `needle` in `text` (`token`: bounded by non-alphanumerics). */
function occurrences(text: string, needle: string, token: boolean): [number, number][] {
  const out: [number, number][] = []
  for (let at = text.indexOf(needle); at >= 0; at = text.indexOf(needle, at + 1)) {
    const hit = text.slice(Math.max(0, at - 1), at + needle.length + 1)
    if (!token || carriesToken(hit, needle)) out.push([at, at + needle.length])
  }
  return out
}

/** The decoded path segments of a root-relative URI reference, or `null` (relative, undecodable, a dot segment). */
function uriPath(local: string): readonly string[] | null {
  const path = local.split('#', 1)[0]!.split('?', 1)[0]!
  if (!path.startsWith('/') || path.startsWith('//')) return null
  try {
    const segs = path
      .split('/')
      .filter(seg => seg !== '')
      .map(decodeURIComponent)
    return segs.some(seg => seg === '.' || seg === '..') ? null : segs.map(seg => seg.toLowerCase())
  } catch (err) {
    if (err instanceof URIError) return null
    throw err
  }
}

/**
 * Whether one URL attribute value names another value than `key` in slot role `role` (`null`: undecidable). A path
 * role reads a root-relative path whose static prefix matches the role's; a query / form role reads the URL's query.
 */
type PageRole = Extract<SlotRole, { readonly plane: 'path' | 'query' | 'form' }>

function urlNamesOther(ref: string, role: PageRole, key: string): boolean | null {
  const local = responseUriLocal(ref).toLowerCase()
  if (local === '' || local.startsWith('#')) return false
  const q = local.split('#', 1)[0]!.indexOf('?')
  if (role.plane === 'path') {
    const segs = local.startsWith('?') ? [] : uriPath(local)
    if (segs === null) return null
    const prefix = role.fullStaticPrefix.map(seg => seg.toLowerCase())
    return (
      segs.length > role.depth &&
      prefix.every((seg, i) => segs[i] === seg) &&
      segs[role.depth] !== key
    )
  }
  if (!local.startsWith('?') && uriPath(local) === null) return null
  if (q < 0) return false
  const parse = parseDecodedQueryPlane(local.split('#', 1)[0]!.slice(q + 1), { caseFoldKeys: true })
  if (parse.kind !== 'unique') return null
  return parse.entries.some(([k, v]) => k === role.foldedKey && v !== key)
}

/** The HTML record custody of one `text/html` body (see the module header). */
function htmlRecordHold(text: string, role: SlotRole, key: string, marker: string): RecordHold {
  if (role.plane !== 'path' && role.plane !== 'query' && role.plane !== 'form') return 'ambiguous'
  return htmlPageHold(text, role, key, marker)
}

function htmlPageHold(text: string, role: PageRole, key: string, marker: string): RecordHold {
  const spans = htmlElementSpans(text)
  if (spans === null || decodeHtmlAttrPlane(text).kind === 'undecidable') return 'ambiguous'
  const keys = occurrences(text.toLowerCase(), key, true)
  const marks = occurrences(text, marker, false)
  if (marks.length === 0 && carriesCanaryBytes(text, marker)) return 'ambiguous'
  if (keys.length === 0 || marks.length === 0) return 'absent'
  const [from, to] = enclosingSpan(spans, text.length, [...keys, ...marks])
  for (const el of spans) {
    if (el.start < from || el.end > to) continue
    for (const a of el.attributes) {
      const value = a.value.toLowerCase()
      const fieldOther =
        role.plane !== 'path' &&
        a.name === 'name' &&
        value === role.foldedKey &&
        el.attributes.some(v => v.name === 'value' && v.value.toLowerCase() !== key)
      if (fieldOther) return 'ambiguous'
      if (!URL_ATTRS.has(a.name)) continue
      if (value.includes('&') && (value.includes('&#') || value.includes(';'))) return 'ambiguous'
      if (urlNamesOther(value, role, key) !== false) return 'ambiguous'
    }
  }
  return 'held'
}

/** `x`'s sealed response `content-type` media type, or `null` (none, repeated, or unobservable). */
function responseMedia(view: BindingView, x: BindingExchange): string | null {
  const lines = sealedResponseHeaderValues(view, x.ref, ['content-type'])
  return lines?.length === 1 ? lines[0]!.split(';', 1)[0]!.trim().toLowerCase() : null
}

/**
 * DJ6-S1: whether the readback `readback` that addresses `key` holds ONE record carrying `key` and `marker` (see the
 * module header). `columns`: a host-planted row's pk / marker column custody (JSON: those columns; HTML: both columns
 * non-empty and a `direct` address, then the same enclosing-span record custody; a legacy empty column is `ambiguous`).
 */
export function ownerRecordHolds(
  view: BindingView,
  readback: BindingExchange,
  key: AttestedObjectId,
  marker: string,
  columns: RecordColumns | null,
): RecordHold {
  const at = resolveScopedAddress(readback.request, key, [])
  if (at.kind !== 'scoped' || marker === '') return 'ambiguous'
  const body = responseTextOf(view, readback)
  if (body.kind === 'absent') return 'absent'
  if (body.kind === 'unreadable') return 'ambiguous'
  if (parseWireJsonText(body.text).kind !== 'invalid_or_truncated')
    return jsonRecordHold(view, readback, key, marker, columns)
  const media = responseMedia(view, readback)
  // DJ-WIRE-ANCHOR S3: a host-attested planted row (both columns named) at a direct address reads its HTML record too.
  const htmlCustodyOk =
    columns === null || (columns.pkCol !== '' && columns.markerCol !== '' && at.shape === 'direct')
  return htmlCustodyOk && (media === 'text/html' || media === 'application/xhtml+xml')
    ? htmlRecordHold(body.text, at.target, key, marker)
    : 'ambiguous'
}

/** The query / form-plane integer custody of a direct probe address (see the module header). */
export function idPlaneCustody(
  view: BindingView,
  ledger: readonly BindingExchange[],
  probe: BindingExchange,
  address: ScopedAddress,
  key: AttestedObjectId,
  canary: string,
): BindingRejection | null {
  const plane = address.target.plane
  if (address.identity.kind !== 'role_scoped' || address.shape !== 'direct') return null
  if (plane !== 'query' && plane !== 'form') return null
  if (ownerRecordHolds(view, probe, key, canary, null) === 'held') return null
  return unissuedIntRefusal(view, ledger, probe, key) === null
    ? null
    : rejected(
        'baseline_id_invalid',
        'a query-plane integer may be a page or offset: no co-located record and no refused unissued integer',
      )
}

/** The `container_reveal` effect's container key, on the node's verified `contained_in` chain. */
export function revealedContainer(
  effect: Extract<EffectClaim, { readonly kind: 'container_reveal' }>,
  containment: ContainmentProof,
): AttestedObjectId | BindingRejection {
  const key = objectBindingKey(victimPrivateObjectHandle(effect.container))
  if (key === null || containment.kind !== 'chain' || !containment.containers.includes(key))
    return rejected(
      'victim_anchor_unverified',
      'the revealed container is not on a verified contained_in chain',
    )
  return key
}

const isDenial = (s: number): boolean => s === 403 || s === 404

/** The prober's own refused direct read of the parent node (the `derived_copy` control; see the module header). */
export function parentReadDenied(
  view: BindingView,
  ledger: readonly BindingExchange[],
  probe: BindingExchange,
  anchor: BindingExchange,
  node: AttestedObjectId,
): AudienceControlWitness | BindingRejection {
  const served = ledger.some(
    y =>
      y !== probe &&
      y.principal === probe.principal &&
      !surelyBefore(view, probe, y) &&
      isSuccess(statusOf(view, y)) &&
      requestCarries(y.request, node) !== 'absent',
  )
  if (served)
    return rejected(
      'missing_same_operation_denied_control',
      'the prober was served the parent node',
    )
  const denial = [...ledger].reverse().find(x => {
    const at = resolveScopedAddress(x.request, node, [])
    return (
      x.principal === probe.principal &&
      x.credentialFingerprint !== null &&
      x.credentialFingerprint === probe.credentialFingerprint &&
      x.origin === probe.origin &&
      isReplaySafeReadMethod(x.request.method) &&
      isDenial(statusOf(view, x)) &&
      surelyBefore(view, anchor, x) &&
      surelyBefore(view, x, probe) &&
      at.kind === 'scoped' &&
      at.shape === 'direct'
    )
  })
  return denial === undefined
    ? rejected('missing_same_operation_denied_control', 'no refused prober read of the parent node')
    : { kind: 'prober_parent_read_denied', controlRef: denial.ref }
}

export interface DerivedCopyCase {
  readonly view: BindingView
  readonly ledger: readonly BindingExchange[]
  readonly probe: BindingExchange
  readonly node: AttestedObjectId
  readonly nodeId: ObjectNodeId
  readonly canary: string
  readonly claim: Extract<EffectClaim, { readonly kind: 'derived_copy' }>
  readonly control: AudienceControlWitness
}

/** The `copy_derives` effect of a derived-copy probe (see the module header). */
export function copyDerives(c: DerivedCopyCase): EffectProof {
  const v = c.view
  const copy = objectBindingKey(victimPrivateObjectHandle(c.claim.copyId))
  if (copy === null) return { kind: 'no_effect', why: 'copy_not_minted_by_probe' }
  if (copy === c.node) return { kind: 'no_effect', why: 'copy_is_target' }
  if (c.control.kind !== 'prober_parent_read_denied')
    return { kind: 'no_effect', why: 'copy_read_unbound' }
  if (requestCarries(c.probe.request, c.canary) !== 'absent')
    return { kind: 'no_effect', why: 'probe_echoes_canary' }
  if (
    requestCarries(c.probe.request, copy) !== 'absent' ||
    responseShowsKey(v, c.probe, copy) !== 'present'
  )
    return { kind: 'no_effect', why: 'copy_not_minted_by_probe' }
  const seenBefore = c.ledger.some(
    x =>
      x !== c.probe &&
      !surelyBefore(v, c.probe, x) &&
      (requestCarries(x.request, copy) !== 'absent' || responseShowsKey(v, x, copy) !== 'absent'),
  )
  if (seenBefore) return { kind: 'no_effect', why: 'copy_not_minted_by_probe' }
  const read = exchangeOf(c.ledger, c.claim.copyRead)
  const at = read === null ? null : resolveScopedAddress(read.request, copy, [])
  if (
    read === null ||
    at === null ||
    at.kind !== 'scoped' ||
    at.shape !== 'direct' ||
    read.principal !== c.probe.principal ||
    read.credentialFingerprint !== c.probe.credentialFingerprint ||
    read.origin !== c.probe.origin ||
    !isReplaySafeReadMethod(read.request.method) ||
    !isSuccess(statusOf(v, read)) ||
    !surelyBefore(v, c.probe, read) ||
    requestCarries(read.request, c.node) !== 'absent' ||
    requestCarries(read.request, c.canary) !== 'absent' ||
    responseCarries(v, read, c.canary) !== 'present'
  )
    return { kind: 'no_effect', why: 'copy_read_unbound' }
  return {
    kind: 'copy_derives',
    node: c.nodeId,
    copy,
    copyRead: read.ref,
    parentReadDenied: c.control.controlRef,
  }
}

/** C10V4: a short decimal id (`8`) that collides with counts, sizes, statuses and page numbers in unrelated fields. */
export const isShortDecimalId = (id: string): boolean =>
  id.length >= 1 && id.length <= 3 && [...id].every(c => c >= '0' && c <= '9')
const ID_KEY_TAIL_RE = /(?:ids?|pk)$/
const isIdKey = (k: string): boolean => ID_KEY_TAIL_RE.test(k.toLowerCase().replace(/[_-]/g, ''))
const NO_SIBLINGS: ReadonlySet<string> = new Set()
/**
 * A whole-token `needle` (lowercased) as a URL path segment (`/8` then a non-id character), as the value of an id-named key
 * (`"id": 8`, `"savingsId":"8"`, `"pk": 8`, `data-id="8"`, `ids=[8`: the key ends in `id` / `ids` / `pk`, then 1-6 non-word
 * separator characters), or (R3-05 review) in a `key=value` / markup attribute value position (`?account=8`, `account=8`,
 * `<option value="8">`, `<input name="account_id" value="8">`: a query / form pair or a form control naming an object to the
 * principal). DJ-WIRE-ANCHOR S3: a path segment directly under a `siblings` collection (another collection of the owner's
 * own route, `/events/1` beside `/events/2/entries/1`) names that collection's object, never this one. Linear: one bounded
 * look-behind window per occurrence.
 */
function shortIdScan(
  hay: string,
  needle: string,
  idKeyOnly: boolean,
  siblings: ReadonlySet<string>,
): boolean {
  for (let i = hay.indexOf(needle); i >= 0; i = hay.indexOf(needle, i + 1)) {
    if (/[a-z0-9_-]/.test(hay[i + needle.length] ?? ' ') || /[a-z0-9_-]/.test(hay[i - 1] ?? ' '))
      continue
    const w = hay.slice(Math.max(0, i - 12), i)
    if (/(?:ids?|pk)\W{1,6}$/.test(w)) return true
    if (idKeyOnly) continue
    if (hay[i - 1] === '/' && !siblings.has(hay.slice(hay.lastIndexOf('/', i - 2) + 1, i - 1)))
      return true
    if (/=\s*["']?$/.test(w)) return true
  }
  return false
}
/** {@link shortIdScan} over every plane: a URL path segment, an id-key value, or a `key=value` / attribute value. */
export const shortIdContains = (hay: string, needle: string): boolean =>
  shortIdScan(hay, needle, false, NO_SIBLINGS)
/** {@link shortIdContains} where a path segment under one of `siblings` (lowercased collections) names another object. */
export const siblingScopedShortIdContains =
  (siblings: ReadonlySet<string>) =>
  (hay: string, needle: string): boolean =>
    shortIdScan(hay, needle, false, siblings)
/** The id-key plane of {@link shortIdContains} alone (`"id": 8`, `project_id=8`, `data-id="8"`, `ids=[8`). */
const shortIdKeyContains = (hay: string, needle: string): boolean =>
  shortIdScan(hay, needle, true, NO_SIBLINGS)
/** An id-named key (any depth) whose scalar, or scalar array element, is `id`; fail-closed past depth 8. */
const idKeyHolds = (n: unknown, id: string, d = 0): boolean =>
  d > 8 ||
  (!!n &&
    typeof n === 'object' &&
    Object.entries(n).some(
      ([k, v]) =>
        (isIdKey(k) &&
          [v]
            .flat()
            .some(
              x => (typeof x === 'string' || typeof x === 'number') && String(x).trim() === id,
            )) ||
        idKeyHolds(v, id, d + 1),
    ))
/**
 * Maximal `[A-Za-z0-9_-]` runs of `s` that are id-shaped (an alphanumeric first character and a digit: the oracles'
 * `isIdSegment` over such a run); a char walk.
 */
export function idTokens(s: string): string[] {
  const out: string[] = []
  let cur = ''
  for (const ch of `${s} `) {
    const lo = ch.toLowerCase()
    if ((lo >= 'a' && lo <= 'z') || (ch >= '0' && ch <= '9') || ch === '_' || ch === '-') cur += ch
    else {
      if (/^[A-Za-z0-9]/.test(cur) && /\d/.test(cur)) out.push(cur)
      cur = ''
    }
  }
  return out
}

/**
 * `f` names `id` (veto reading: an unobservable plane counts). A long id: any whole-token mention in any plane. C10V4: a
 * short decimal id ({@link isShortDecimalId}) only on its URL / id-key / value planes (`scan`, default {@link shortIdContains},
 * over every plane, plus id-keyed JSON arrays and id-named headers of the request and response), so `"count": 8` or
 * `Content-Length: 8` never names object `8`.
 */
export function namesId(f: FactExchange, id: string, scan = shortIdContains): boolean {
  if (!isShortDecimalId(id)) return exchangeMentions(f, id, 'all', boundedContains)
  return exchangeMentions(f, id, 'all', scan) || idKeyNamesShortId(f, id)
}
/**
 * The id-key planes of {@link namesId} for a short decimal id: id-keyed JSON of the request and response, id-named headers
 * (`X-Account-Id: 8`), and id-key positions in any plane ({@link shortIdKeyContains}).
 */
function idKeyNamesShortId(f: FactExchange, id: string): boolean {
  const v = sealFactTranscript([f]),
    r = v?.ref(f.exchangeId),
    req = v && r && !('kind' in r) ? sealedRequestBody(v, f)?.json : undefined
  return (
    exchangeMentions(f, id, 'all', shortIdKeyContains) ||
    [req, f.responseJson].some(n => idKeyHolds(n, id)) ||
    [f.requestHeaders, f.responseHeaders].some(h => idKeyHolds(h, id))
  )
}
/** A `Location` response header of `f` names `id` as a whole token (case-insensitive name, raw value). */
export const locationNames = (f: FactExchange, id: string): boolean =>
  Object.entries(f.responseHeaders).some(
    ([k, v]) => k.trim().toLowerCase() === 'location' && boundedContains(v, id),
  )
/** `f` declares ONE HTML document media type (any doubt: no page, it renders no one-shot session data). */
export const isHtmlDocument = (f: FactExchange): boolean => {
  const cts = Object.entries(f.responseHeaders).filter(
    ([k]) => k.trim().toLowerCase() === 'content-type',
  )
  const ct = cts.length === 1 ? normStr(cts[0]![1]).split(';', 1)[0]!.trim().toLowerCase() : ''
  return ct === 'text/html' || ct === 'application/xhtml+xml'
}

type Before = (a: FactExchange, b: FactExchange) => boolean
/**
 * DJ-WIRE-ANCHOR S3 / F3 (`dbPlantedInPlaceHtmlReadId`): the boundary refusals of a planted in-place read. Each is a named
 * THIRD tenant's (neither `mint`'s nor `probe`'s) attested, non-credential refusal of the probe's exact request on its
 * bound operation, host-ordered after the write and before the probe, whose response `leaks` nothing (canary / pk), and in
 * ONE quiet window with both (the `object-binding-path-swap.ts` `floors` window): every other may-commit write on the
 * probe's origin is host-ordered before or after all three, so no second write that may have shared the row sits between.
 */
export function plantedQuietDenials(
  all: readonly FactExchange[],
  mint: FactExchange,
  probe: FactExchange,
  before: Before,
  leaks: (f: FactExchange) => boolean,
): ReadonlySet<FactExchange> {
  const parties = [normStr(mint.tenant), normStr(probe.tenant)]
  const quiet = (xs: readonly FactExchange[]): boolean =>
    all.every(
      m =>
        m.isReadOperation ||
        m.origin !== probe.origin ||
        !mutationMayHaveCommitted(m) ||
        xs.includes(m) ||
        xs.every(x => before(m, x)) ||
        xs.every(x => before(x, m)),
    )
  const denials = all.filter(
    e =>
      isNamedTenant(normStr(e.tenant)) &&
      !parties.includes(normStr(e.tenant)) &&
      isAttestedRefusal(e) &&
      foldStatus(e.status).kind !== 'unauthenticated' &&
      before(mint, e) &&
      before(e, probe) &&
      e.origin === probe.origin &&
      e.pathAndQuery === probe.pathAndQuery &&
      bindEvidence([operationRequirement(probe, e)]).bound &&
      !leaks(e) &&
      quiet([mint, probe, e]),
  )
  return new Set(denials)
}
/**
 * DJ-WIRE-ANCHOR F3: some write of owner tenant `tenant` not provably after `probe` has a request that `names` one of
 * the prober's identities (its tenant ref, persona, principal, and every wire-attested handle `ids`: numeric / email
 * leaves served to it): a reassignment or share may hand the row to the prober, so it never anchors a planted read.
 */
export function ownerWriteNamesProber(
  all: readonly FactExchange[],
  tenant: string,
  probe: FactExchange,
  ids: Iterable<string>,
  before: Before,
  names: (f: FactExchange, token: string) => boolean,
): boolean {
  const prober = [probe.tenant, probe.actorPersona, probe.canonicalActor, ...ids]
    .map(normStr)
    .filter(t => t !== '')
  return all.some(
    e =>
      normStr(e.tenant) === tenant &&
      !e.isReadOperation &&
      !before(probe, e) &&
      prober.some(t => names(e, t)),
  )
}
