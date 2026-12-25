/**
 * C84-W1 (M4): first-sight wire provenance of one value (pure k2 support leaf).
 *
 * The caller hands the exchanges strictly before the evaluated probe, in host order, as refs of ONE sealed
 * `EvidenceView`; consecutive refs must be `before` in the view's host order. The response plane is read only through
 * the seal (`rawBodyText`, complete envelopes only), decoded losslessly (`core/json/wire-json.ts`). The value's
 * provenance is decided by where the wire FIRST showed it, never by its key name or shape:
 *   - `requester_supplied`: a request carried it (any decoded form, any address plane or credential header) before any
 *     response showed it, including a response that only echoes what its own request sent. A value a requester could
 *     type (or a credential it carried, e.g. a cookie-held selector) is never a mint.
 *   - `value_collision`: the first response showed it in >= 2 slots (`multi_slot`: which one minted it is unknowable),
 *     or responses to >= 2 distinct principals showed it (`multi_principal`: ownership is ambiguous). No length floor:
 *     a small integer collides exactly when the wire shows it twice.
 *   - `public`: a credential-free response showed it before the probe (veto polarity: anyone could have named it).
 *   - `observer_owns_mint`: one exact JSON leaf of a response to the observer itself minted it (the observer's own id).
 *   - `server_minted`: one exact JSON leaf of a response to one other principal minted it, and nothing above applies.
 *   - `unsighted` / `unplaceable`: never shown, or the order or a plane cannot be read (`unordered`, `unreadable_plane`,
 *     `unslotted` = first shown only embedded in a string or key, or in a body that has no lossless JSON reading).
 *     Both fail closed.
 * Values compare after the entity-handle fold (`foldIdentityText`), so a sighting and a handle id agree by construction.
 * A decimal-integer value is read on response planes through `int-key-plane.ts` (a decimal numeral such as `3.5` never
 * shows `3`; every markup context, `class` / `style` values and `<style>` bodies included, still does); request planes
 * keep the raw scan, so `requester_supplied` never narrows.
 * C106 response planes beside the JSON body (veto polarity: every one counts toward `public` / `multi_principal`):
 *   - every `Location` value of every exchange (`wireHeaders`, never last-wins), origin authority dropped; its terminal path segment
 *     (`responseUriSlot`) is an exact slot only when it is the value's sole occurrence there, any other mention a slot of
 *     its own. One exchange's single exact JSON
 *     leaf and single exact `Location` terminal are ONE slot (a create echoing `{id}` + `Location: /x/<id>`);
 *   - a body with no lossless JSON reading is read through its HTML start-tag attributes (`htmlAttrAddressSlots`): the
 *     value's sole raw occurrence being one exact attribute value (or attribute URL terminal) is an exact slot.
 *   A `Location` / `html_attr` exact slot MINTS only on a non-safe create ({@link isCreate}, per {@link CreateReading}) or
 *   on a verified owner chain: the safe read immediately host-ordered after the same principal's create, at exactly that
 *   create's sole origin-form `Location` target. Anywhere else it is `unslotted` (a GET page's link or form chrome).
 * Residuals: the sealed view exposes header values per name only, so response header fields other than `Location` are
 * not enumerable here; a response-only custody source that never recorded its header plane reads body-only (the pre-C106
 * reading: no `Location` slot can mint, dedup or chain there).
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import type { Attested, AttestedExchangeRef, EvidenceViewSeal } from '../../../shared/brands.ts'
import { leafVisitor, walkJsonBounded } from './bounded-json-walk.ts'
import { carriesToken, isDecimalIntKey } from './carries-token.ts'
import { foldIdentityText } from './entity-handle.ts'
import { carriesIntKey } from './int-key-plane.ts'
import { isCanonicalPathMove } from '../../core/http/canonical-path-redirect.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import {
  foldOutcome,
  foldStatus,
  outcomeIsOk,
  outcomeIsRedirect,
  outcomeIsWholeOk,
} from '../../protocol/wire-outcome.ts'
import { extractRequestAddressSurface } from './object-address.ts'
import {
  htmlAttrAddressSlots,
  responseUriLocal,
  responseUriSlot,
  type AddressRequest,
} from './object-address-planes.ts'
import { searchDecodedPlane } from './plane-decode.ts'

/**
 * The sealed-view reads first sight needs, as a local structural port carrying the nominal `EvidenceViewSeal` brand:
 * the sealed `EvidenceView` satisfies it while no unsealed object literal can, and this k2 leaf carries no edge into
 * `evidence-view/types.ts` (a kernel file-SCC member) and stays outside the SCC.
 */
interface SightingView extends EvidenceViewSeal {
  read<T>(att: Attested<T>): T
  order(
    a: AttestedExchangeRef,
    b: AttestedExchangeRef,
  ): 'before' | 'after' | 'concurrent' | 'unordered'
  rawBodyText(
    x: AttestedExchangeRef,
    plane: 'response',
  ): Attested<string> | { readonly kind: 'unobserved'; readonly suffix: string }
  status(x: AttestedExchangeRef): Attested<number>
  /** Every value of one response header (case-insensitive name) in recorded order, never last-wins. */
  wireHeaders(
    x: AttestedExchangeRef,
    plane: 'response',
    name: string,
  ): readonly Attested<string>[] | { readonly kind: 'unobserved'; readonly suffix: string }
}

/** Host credential-custody key of a principal; `null` = a credential-free (anonymous) exchange. */
export type PrincipalCustodyKey = string

export interface SightingExchange {
  readonly ref: AttestedExchangeRef
  readonly principal: PrincipalCustodyKey | null
  /** The request planes of `ref` as host custody recorded them (the address surface input). */
  readonly request: AddressRequest
}

export type ValueProvenance =
  | {
      readonly kind: 'server_minted'
      readonly at: AttestedExchangeRef
      readonly owner: PrincipalCustodyKey
    }
  | { readonly kind: 'observer_owns_mint'; readonly at: AttestedExchangeRef }
  | { readonly kind: 'requester_supplied'; readonly at: AttestedExchangeRef }
  | { readonly kind: 'public'; readonly at: AttestedExchangeRef }
  | { readonly kind: 'value_collision'; readonly reason: 'multi_slot' | 'multi_principal' }
  | { readonly kind: 'unsighted' }
  | { readonly kind: 'unplaceable'; readonly why: 'unordered' | 'unreadable_plane' | 'unslotted' }

type Presence = 'found' | 'absent' | 'unreadable'
/**
 * One plane's sighting: exact slot hits plus every other occurrence (embedded leaf, any object key, raw bytes). `uri`:
 * the exact hits sit in a `Location` / HTML attribute slot, which mints only under the module header's create rule.
 */
type ResponseSighting =
  | { readonly kind: 'none' }
  | { readonly kind: 'unreadable' }
  | {
      readonly kind: 'seen'
      readonly exactLeaves: number
      readonly otherSlots: number
      readonly uri: boolean
    }
type Seen = Extract<ResponseSighting, { kind: 'seen' }>
const seenOther = (uri: boolean): Seen => ({ kind: 'seen', exactLeaves: 0, otherSlots: 1, uri })

const isAsciiDigit = (code: number): boolean => code >= 48 && code <= 57
const isAsciiLetter = (code: number): boolean =>
  (code >= 65 && code <= 90) || (code >= 97 && code <= 122)

/** A request plane (raw scan: a value a requester typed is never a mint) or a response plane (`int-key-plane.ts`). */
type Side = 'request' | 'response'

/** `view[at]` is a decimal point: `.` with an ASCII digit on both sides (the `int-key-plane.ts` rule 1 point). */
const isDecimalPoint = (view: string, at: number): boolean =>
  view.charCodeAt(at) === 46 &&
  isAsciiDigit(view.charCodeAt(at - 1)) &&
  isAsciiDigit(view.charCodeAt(at + 1))

/** The digit run after the decimal point at `at` holds a non-zero digit (`3.5`, `3.05`; never `3.0`). */
function nonZeroFraction(view: string, at: number): boolean {
  for (let i = at + 1; isAsciiDigit(view.charCodeAt(i)); i++)
    if (view.charCodeAt(i) !== 48) return true
  return false
}

/**
 * `view` carries the decimal-integer `needle` as a numeral at least `times` times. A numeral is a maximal ASCII digit
 * run not preceded by a letter whose integer reading (leading zeros dropped) is `needle`: `3`, `/items/3`, `003`,
 * `#3`, `3abc` and `3rd` all read as 3 (veto polarity: a padded label or an integer-coerced `3abc` names the same id),
 * while `h3`, `r305`, `#333`, `2023` and `0x3` do not. A letter-prefixed digit run is a name, never an integer reading.
 * On a response plane a digit run that is part of a decimal number (`2.3`, `3.5`, `003.5`) is not the integer either
 * (`int-key-plane.ts` rule 1; `3.0` still is), so every response numeral hit is a superset of a `carriesIntKey` hit.
 */
export function carriesNumeral(view: string, needle: string, times: 1 | 2, side: Side): boolean {
  let hits = 0
  for (let i = 0; i < view.length;) {
    if (!isAsciiDigit(view.charCodeAt(i))) {
      i += 1
      continue
    }
    const start = i
    while (i < view.length && isAsciiDigit(view.charCodeAt(i))) i += 1
    if (start > 0 && isAsciiLetter(view.charCodeAt(start - 1))) continue
    if (side === 'response' && isDecimalPoint(view, start - 1)) continue
    if (side === 'response' && isDecimalPoint(view, i) && nonZeroFraction(view, i)) continue
    let lead = start
    while (lead < i - 1 && view.charCodeAt(lead) === 48) lead += 1
    if (i - lead === needle.length && view.startsWith(needle, lead) && ++hits >= times) return true
  }
  return false
}

const isAsciiAlnum = (code: number): boolean => isAsciiDigit(code) || isAsciiLetter(code)

/**
 * R5B-01: whether lowercased `hay` names the lowercased id `needle` (one custody reading for every oracle's mention scan).
 * A decimal-integer needle ({@link isDecimalIntKey}) is named by a request-side numeral ({@link carriesNumeral}: `42`,
 * `/x/42`, `0042`, `42abc`, `42.5`, `2.42`; veto polarity against a float-truncating or integer-coercing parser) or by an
 * ASCII alphanumeric run that is letters, optional zeros, then the needle (`inv42`, `inv0042`). A longer number (`1420`,
 * `142`), a hex run (`5dbd42b7`, a `kovo_tc_<hex>` canary) or a letter-led run with more after the needle (`a42cf`) never
 * names it. Any other needle (`0`, a leading-zero `042`, a slug, a uuid) is an exact substring (fail closed). Linear.
 */
export function namesHandle(hay: string, needle: string): boolean {
  if (!isDecimalIntKey(needle)) return hay.includes(needle)
  if (carriesNumeral(hay, needle, 1, 'request')) return true
  for (let i = hay.indexOf(needle); i >= 0; i = hay.indexOf(needle, i + 1)) {
    if (isAsciiAlnum(hay.charCodeAt(i + needle.length))) continue
    let j = i
    while (j > 0 && hay.charCodeAt(j - 1) === 48) j -= 1
    if (j === 0 || !isAsciiLetter(hay.charCodeAt(j - 1))) continue
    while (j > 0 && isAsciiLetter(hay.charCodeAt(j - 1))) j -= 1
    if (j === 0 || !isAsciiDigit(hay.charCodeAt(j - 1))) return true
  }
  return false
}

/**
 * How a decimal-integer needle is read on the wire. `numeral` (`carriesNumeral`) is the wide veto reading; `token`
 * (`carriesToken` on a request plane, `carriesIntKey` on a response plane: whole token only, `003` is not 3) is the
 * narrow one. Widening drops an id OUT of
 * `observer_owns_mint`, and an own mint is itself a veto source (an own-record denial vetoes a live-session claim), so
 * `firstSight` keeps an own mint the token reading resolves and reads every other provenance as numerals.
 */
type Reading = 'token' | 'numeral'

/**
 * `view` carries `needle` at least `times` times: a decimal-integer needle per `side` and `reading`, any other needle
 * as a raw substring.
 */
function occursIn(
  view: string,
  needle: string,
  times: 1 | 2,
  side: Side,
  reading: Reading,
): boolean {
  if (!isDecimalIntKey(needle)) {
    const first = view.indexOf(needle)
    return first >= 0 && (times === 1 || view.indexOf(needle, first + needle.length) >= 0)
  }
  if (reading === 'numeral') return carriesNumeral(view, needle, times, side)
  return side === 'request' ? carriesToken(view, needle, times) : carriesIntKey(view, needle, times)
}

function presenceIn(
  planes: readonly string[],
  needle: string,
  side: Side,
  reading: Reading,
): Presence {
  let unreadable = false
  for (const plane of planes) {
    const s = searchDecodedPlane(plane, view =>
      occursIn(view.toLowerCase(), needle, 1, side, reading),
    )
    if (s.kind === 'found') return 'found'
    if (s.kind === 'inconclusive') unreadable = true
  }
  return unreadable ? 'unreadable' : 'absent'
}

/** The response value is in `text` exactly once on every decoded view (`unreadable` on an inconclusive decode). */
function soleOccurrence(text: string, needle: string, reading: Reading): boolean | 'unreadable' {
  const twice = searchDecodedPlane(text, view =>
    occursIn(view.toLowerCase(), needle, 2, 'response', reading),
  )
  return twice.kind === 'inconclusive' ? 'unreadable' : twice.kind !== 'found'
}

/** A body with no lossless JSON reading: one exact HTML attribute slot holding the sole occurrence, else unslotted. */
function nonJsonBodySighting(text: string, needle: string, reading: Reading): ResponseSighting {
  const found = presenceIn([text], needle, 'response', reading)
  if (found !== 'found') return found === 'unreadable' ? { kind: 'unreadable' } : { kind: 'none' }
  const hits = htmlAttrAddressSlots(text)?.filter(s => s === needle).length ?? 0
  const sole = soleOccurrence(text, needle, reading)
  if (sole === 'unreadable') return { kind: 'unreadable' }
  return hits === 1 && sole
    ? { kind: 'seen', exactLeaves: 1, otherSlots: 0, uri: true }
    : seenOther(false)
}

function bodySighting(
  view: SightingView,
  ref: AttestedExchangeRef,
  needle: string,
  reading: Reading,
): ResponseSighting {
  const body = view.rawBodyText(ref, 'response')
  if ('kind' in body)
    return body.suffix === 'envelope_absent' ? { kind: 'none' } : { kind: 'unreadable' }
  const text = view.read(body)
  const wire = parseWireJsonText(text)
  if (wire.kind !== 'unique' || wire.exactNumerals.size > 0)
    return nonJsonBodySighting(text, needle, reading)
  // Every object entry's key is a slot whatever its value (nested object, null, empty array: no leaf carries it), so
  // keys are read per entry, values per scalar leaf, by the one budgeted walker.
  let exactLeaves = 0
  let otherSlots = 0
  const walk = walkJsonBounded(
    wire.value,
    leafVisitor(
      value => {
        const raw = String(value)
        if (typeof value !== 'boolean' && raw.toLowerCase() === needle) exactLeaves += 1
        else if (presenceIn([raw], needle, 'response', reading) !== 'absent') otherSlots += 1
      },
      {
        onEntry: key => {
          if (presenceIn([key], needle, 'response', reading) !== 'absent') otherSlots += 1
          return 'descend'
        },
      },
    ),
  )
  if (walk.kind === 'budget_exhausted') return { kind: 'unreadable' }
  if (exactLeaves === 1 && otherSlots === 0) {
    // A single decoded leaf must still collide if the raw wire carries a second occurrence no decoded slot saw
    // (a reformatted numeral such as `1.50` -> `1.5`, a `null` leaf, or a cross-token span).
    const sole = soleOccurrence(text, needle, reading)
    if (sole === 'unreadable') return { kind: 'unreadable' }
    if (!sole) otherSlots += 1
  }
  if (exactLeaves + otherSlots) return { kind: 'seen', exactLeaves, otherSlots, uri: false }
  // Backstop over the raw bytes: an occurrence no decoded slot carries (a reformatted numeral, a cross-token span) is
  // seen but unslotted, never `none`, so it can still veto (public / multi_principal) and never lets a later leaf mint.
  const raw = presenceIn([text], needle, 'response', reading)
  if (raw === 'unreadable') return { kind: 'unreadable' }
  return raw === 'found' ? seenOther(false) : { kind: 'none' }
}

/** Every recorded `Location` value of `ref` (`null` = the response header plane was never recorded). */
function locationValues(view: SightingView, ref: AttestedExchangeRef): readonly string[] | null {
  const lines = view.wireHeaders(ref, 'response', 'location')
  return 'kind' in lines ? null : lines.map(a => view.read(a))
}

/** The `Location` plane: each value is one exact slot (sole occurrence = its terminal) or one other slot. */
function locationSighting(
  values: readonly string[],
  needle: string,
  reading: Reading,
): ResponseSighting {
  let exactLeaves = 0
  let otherSlots = 0
  for (const v of values.map(responseUriLocal)) {
    const found = presenceIn([v], needle, 'response', reading)
    if (found === 'unreadable') return { kind: 'unreadable' }
    if (found === 'absent') continue
    const sole = soleOccurrence(v, needle, reading)
    if (sole === 'unreadable') return { kind: 'unreadable' }
    if (sole && responseUriSlot(v) === needle) exactLeaves += 1
    else otherSlots += 1
  }
  return exactLeaves + otherSlots === 0
    ? { kind: 'none' }
    : { kind: 'seen', exactLeaves, otherSlots, uri: true }
}

/** Body + `Location` of one response; one exact JSON leaf and one exact `Location` terminal are one slot. */
function responseSighting(body: ResponseSighting, location: ResponseSighting): ResponseSighting {
  if (body.kind === 'unreadable' || location.kind === 'unreadable') return { kind: 'unreadable' }
  if (location.kind === 'none') return body
  if (body.kind === 'none') return location
  const echo = !body.uri && body.exactLeaves === 1 && location.exactLeaves === 1
  return {
    kind: 'seen',
    exactLeaves: echo ? 1 : body.exactLeaves + location.exactLeaves,
    otherSlots: body.otherSlots + location.otherSlots,
    uri: echo ? false : body.uri || location.uri,
  }
}

/** Placeholder origin: the sighting port carries none, so both sides of a redirect compare as local references. */
const LOCAL_ORIGIN = new URL('http://kernel.invalid')

/** A `Location` that only canonicalizes `target` (P25-1: the server answered before routing, so nothing was created). */
function isCanonicalMove(target: string, location: string): boolean {
  const request = URL.parse(target, LOCAL_ORIGIN)
  const to = request && URL.parse(responseUriLocal(location), request)
  return to !== null && isCanonicalPathMove(target, LOCAL_ORIGIN, to)
}

/**
 * Which answers to a non-replay-safe method count as a create. A mint is read under both polarities, so tightening the
 * credit must never silence a veto that reads the same mint:
 *  - `credited`: the wire proves the write ran ({@link isCreate}); the reading of every positive claim;
 *  - `answered`: any `2xx` / `3xx`, so the write MAY have run; a claim an `answered` mint defeats is no claim.
 */
export type CreateReading = 'credited' | 'answered'

/**
 * A `credited` non-safe create: a non-replay-safe method answered by a whole-request `2xx` (never a per-item `207` / `208`), or by
 * a `3xx` whose every recorded `Location` is neither a login / SSO sink nor a canonical-path move of the request. A
 * `3xx` with no recorded `Location` creates nothing the wire names. A same-path bounce (`POST /notes -> 303 /notes`)
 * stays a Post-Redirect-Get.
 */
function isCreate(view: SightingView, ex: SightingExchange, creates: CreateReading): boolean {
  if (isReplaySafeReadMethod(ex.request.method)) return false
  const status = view.read(view.status(ex.ref))
  const outcome = foldStatus(status)
  if (creates === 'answered') return outcomeIsOk(outcome) || outcomeIsRedirect(outcome)
  if (!outcomeIsRedirect(outcome)) return outcomeIsWholeOk(outcome)
  const locations = locationValues(view, ex.ref) ?? []
  return (
    locations.length > 0 &&
    locations.every(location => {
      const o = foldOutcome({ status, responseHeaders: { location } })
      return (
        o.kind === 'redirect' &&
        o.redirect !== 'auth_sink' &&
        !isCanonicalMove(ex.request.target, location)
      )
    })
  )
}

/** Whether some write of `ledger` is a create under one {@link CreateReading} only (else both read every mint alike). */
export function createReadingsDiffer(
  view: SightingView,
  ledger: readonly SightingExchange[],
): boolean {
  return ledger.some(ex => isCreate(view, ex, 'answered') !== isCreate(view, ex, 'credited'))
}

/** `ledger[i]` is a safe read by the principal of the create right before it, at that create's sole origin-form `Location`. */
function ownerChained(
  view: SightingView,
  ledger: readonly SightingExchange[],
  i: number,
  creates: CreateReading,
): boolean {
  const [create, read] = [ledger[i - 1], ledger[i]!]
  if (!create || read.principal === null || create.principal !== read.principal) return false
  if (!isReplaySafeReadMethod(read.request.method) || !isCreate(view, create, creates)) return false
  const loc = locationValues(view, create.ref)
  const target = loc?.length === 1 ? loc[0]!.split('#', 1)[0]! : null
  return (
    target !== null &&
    target.startsWith('/') &&
    !target.startsWith('//') &&
    target === read.request.target
  )
}

/**
 * How `sightAs` reads a response that, after the value's first sight, echoes a value its own request carried:
 *  - `counted`: every response sighting counts (the strict `firstSight` reading);
 *  - `create_echo_immune` (the CE-01 create mint, `firstCreateMint`): the first sight must be one exact leaf of a
 *    non-safe create, and a later response to a request that itself carried the value only echoes what its requester
 *    already named: never a second principal's sighting (a credential-free echo still makes the value `public`).
 */
type EchoReading = 'counted' | 'create_echo_immune'

/**
 * First-sight provenance of `value` over `ledger` (one view, host order, strictly before the probe) for `observer`.
 * Every numeral sighting is also a token sighting, so a numeral-read own mint is always a token-read one: an own mint
 * resolves exactly as the token reading does, and every other provenance is read as numerals (`Reading`).
 */
export function firstSight(
  view: SightingView,
  value: string,
  ledger: readonly SightingExchange[],
  observer: PrincipalCustodyKey,
): ValueProvenance {
  return provenance(view, value, ledger, observer, 'counted', 'credited')
}

/** {@link firstSight} under an explicit {@link CreateReading} (a caller that both credits and vetoes on one mint). */
export function firstSightUnder(
  view: SightingView,
  value: string,
  ledger: readonly SightingExchange[],
  observer: PrincipalCustodyKey,
  creates: CreateReading,
): ValueProvenance {
  return provenance(view, value, ledger, observer, 'counted', creates)
}

/**
 * CE-01 create mint: `firstSight` where the value's first sight must be one exact leaf of a non-safe create (anything
 * else is `unslotted`), and a later response echoing a value its own request carried never counts as a second
 * principal (a served read of `/x/<id>` answering `{ "id": "<id>" }` names nothing its requester did not already send).
 * Every other veto stands: a multi-slot first sight, a credential-free sighting, a second principal's un-requested
 * sighting, and any unreadable or unordered plane.
 */
export function firstCreateMint(
  view: SightingView,
  value: string,
  ledger: readonly SightingExchange[],
  observer: PrincipalCustodyKey,
  creates: CreateReading,
): ValueProvenance {
  return provenance(view, value, ledger, observer, 'create_echo_immune', creates)
}

function provenance(
  view: SightingView,
  value: string,
  ledger: readonly SightingExchange[],
  observer: PrincipalCustodyKey,
  echoes: EchoReading,
  creates: CreateReading,
): ValueProvenance {
  const needle = foldIdentityText(value)
  if (needle === null) return { kind: 'unsighted' }
  if (ledger.some((ex, i) => i > 0 && view.order(ledger[i - 1]!.ref, ex.ref) !== 'before'))
    return { kind: 'unplaceable', why: 'unordered' }
  const own = sightAs(view, needle, ledger, observer, 'token', echoes, creates)
  return own.kind === 'observer_owns_mint'
    ? own
    : sightAs(view, needle, ledger, observer, 'numeral', echoes, creates)
}

/**
 * Whether some response of `ledger` shows `value` at an exact slot (one exact JSON leaf, `Location` terminal or HTML
 * attribute slot), the shape every mint takes: the wire names it as an object, never a route literal. Veto polarity:
 * an unreadable plane reads as shown. Values compare after the entity-handle fold.
 */
export function shownAtExactSlot(
  view: SightingView,
  value: string,
  ledger: readonly SightingExchange[],
): boolean {
  const needle = foldIdentityText(value)
  if (needle === null) return false
  return ledger.some(ex => {
    const seen = responseSighting(
      bodySighting(view, ex.ref, needle, 'token'),
      locationSighting(locationValues(view, ex.ref) ?? [], needle, 'token'),
    )
    return seen.kind === 'unreadable' || (seen.kind === 'seen' && seen.exactLeaves > 0)
  })
}

/** Whether `ex`'s own request carried `needle` (`unreadable`: a plane that cannot be read). */
function requestCarries(ex: SightingExchange, needle: string, reading: Reading): Presence {
  const surface = extractRequestAddressSurface(ex.request)
  if (surface.kind === 'undecidable') return 'unreadable'
  return presenceIn(surface.rawPlanes, needle, 'request', reading)
}

function sightAs(
  view: SightingView,
  needle: string,
  ledger: readonly SightingExchange[],
  observer: PrincipalCustodyKey,
  reading: Reading,
  echoes: EchoReading,
  creates: CreateReading,
): ValueProvenance {
  let first: { readonly at: number; readonly seen: Seen } | null = null
  const principals = new Set<PrincipalCustodyKey | null>()
  let firstPublic: AttestedExchangeRef | null = null
  for (const [i, ex] of ledger.entries()) {
    if (first === null) {
      const supplied = requestCarries(ex, needle, reading)
      if (supplied === 'unreadable') return { kind: 'unplaceable', why: 'unreadable_plane' }
      if (supplied === 'found') return { kind: 'requester_supplied', at: ex.ref }
    }
    const seen = responseSighting(
      bodySighting(view, ex.ref, needle, reading),
      locationSighting(locationValues(view, ex.ref) ?? [], needle, reading),
    )
    if (seen.kind === 'unreadable') return { kind: 'unplaceable', why: 'unreadable_plane' }
    if (seen.kind === 'none') continue
    if (ex.principal === null) firstPublic ??= ex.ref
    if (first !== null && echoes === 'create_echo_immune') {
      const echo = requestCarries(ex, needle, reading)
      if (echo === 'unreadable') return { kind: 'unplaceable', why: 'unreadable_plane' }
      if (echo === 'found') continue
    }
    first ??= { at: i, seen }
    principals.add(ex.principal)
  }
  if (first === null) return { kind: 'unsighted' }
  if (first.seen.exactLeaves + first.seen.otherSlots >= 2)
    return { kind: 'value_collision', reason: 'multi_slot' }
  if (firstPublic !== null) return { kind: 'public', at: firstPublic }
  const ex = ledger[first.at]!
  if (echoes === 'create_echo_immune' && !isCreate(view, ex, creates))
    return { kind: 'unplaceable', why: 'unslotted' }
  if (principals.size >= 2) return { kind: 'value_collision', reason: 'multi_principal' }
  const owner = ex.principal
  const mintable =
    !first.seen.uri || isCreate(view, ex, creates) || ownerChained(view, ledger, first.at, creates)
  if (first.seen.exactLeaves !== 1 || owner === null || !mintable)
    return { kind: 'unplaceable', why: 'unslotted' }
  return owner === observer
    ? { kind: 'observer_owns_mint', at: ex.ref }
    : { kind: 'server_minted', at: ex.ref, owner }
}
