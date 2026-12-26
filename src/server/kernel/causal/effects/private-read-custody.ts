/**
 * CC-W1D: the canary-less private-read custody evaluator behind `read_disclosure`'s `projection_differential` mode
 * (`layer: kernel` k2; pure, sync, zero-I/O, zero-LLM, zero-regex, zero-wordlist). With no host-minted secret, the
 * only proof that a served value is PRIVATE to its custodian is the recorded wire: custody is derived from cited and
 * uncited sealed exchanges alone. There is deliberately no seed / isolation attestation input: a runner claim that a
 * row is tenant-private never stands in for a wire fact. Per entity (one {@link ProjectionDisclosureTarget}):
 *  - R1 custody leaf: the custodian's (privileged) read is served whole and binds an identifier-shaped entity handle
 *    plus a non-trivial string / number leaf (a boolean / null carries at most one viewer-relative bit).
 *  - R2 non-owner-only taint: no projected exchange whose principal is not wire-BOUND to the custodian's (the viewer,
 *    a third member, an anonymous caller, an unobserved credential) ever sent or was served the leaf, in any host
 *    order, except the cited exposures themselves and the response of an identical repeat of one; an unprojectable fact taints. Only the custodian's own wire is
 *    exempt, so a shared catalog row, a members-wide library item or a value the viewer already saw is no disclosure.
 *  - R3 anonymous control: an anonymous read of the exposure target never shows the leaf (a public value is no leak).
 *  - R4 viewer withholding: the viewer's canonical read never shows the leaf and is a wire `401` / `403` or binds the
 *    same entity with the leaf absent or masked (a read the viewer is already served is no boundary).
 *  - R5 exposure binding: the viewer's exposure is served, never sends the leaf (an echo is a reflection), binds the
 *    same typed handle and serves the identical typed scalar (`42` never stands for `"42"`).
 *  - R6 per-entity custody: entities are pairwise distinct and their leaves pairwise differ (coercion-closed), so a
 *    shared constant / default is never a disclosure.
 * Host order, wholeness and the quiet window stay the caller's obligation tree; checks run in the caller's legacy
 * order (R3 / R5 anonymity, R1, R4, R5, R3 exposure, R2) so each pre-existing reject keeps its reason.
 */
import {
  parseWireJsonText,
  readSpelledLeaf,
  spelledJsonReading,
} from '../../../core/json/wire-json.ts'
import { leafVisitor, walkJsonBounded } from '../../support/bounded-json-walk.ts'
import { isDecimalIntKey } from '../../support/carries-token.ts'
import { namesHandle } from '../../support/first-sight.ts'
import { searchDecodedPlane } from '../../support/plane-decode.ts'
import type { CustodyArm, FactEvidenceProjection } from '../../support/typed-outcome.ts'
import {
  bindCreatedEntity,
  entityBoundAt,
  readCodecPath,
  type CodecDocument,
  type CodecLeaf,
  type CodecPath,
  type EntityHandle,
} from '../entity-binding.ts'

/** One viewer's identical request: a baseline and its readback, or an exposure and its repeat. */
export const VIEWER_REQUEST = [
  'origin',
  'operation',
  'object',
  'principal',
  'requestPlane',
] as const

/**
 * C-27: a value sought on the wire. `text` reads as a raw / decoded substring; `decimal_int` reads as a numeral
 * (`1250`, `"1250"`, `1.25e3`, an escaped form), never as digits inside a longer number, a timestamp or a hex id.
 */
export type WireNeedle =
  | { readonly kind: 'text'; readonly raw: string }
  | { readonly kind: 'decimal_int'; readonly digits: string }
/** The needle of an identifier spelled `id` on the wire. */
export const idNeedle = (id: string): WireNeedle =>
  isDecimalIntKey(id) ? { kind: 'decimal_int', digits: id } : { kind: 'text', raw: id }

function assertNever(x: never): never {
  throw new TypeError(`unreachable private-read variant: ${JSON.stringify(x)}`)
}

/**
 * A wire JSON body's keys, strings and numerals, each numeral as it was spelled on the wire (never its rounded double).
 * `opaque`: not one unambiguous JSON document; `exhausted`: past the registered walk budget.
 */
export type JsonTexts =
  | { readonly kind: 'opaque' }
  | { readonly kind: 'exhausted' }
  | {
      readonly kind: 'json'
      readonly keys: readonly string[]
      readonly strings: readonly string[]
      readonly numerals: readonly string[]
    }
export function jsonTexts(text: string): JsonTexts {
  const wire = parseWireJsonText(text)
  if (wire.kind !== 'unique') return { kind: 'opaque' }
  const keys: string[] = []
  const strings: string[] = []
  const numerals: string[] = []
  const onLeaf = (v: string | number | boolean): void => {
    const leaf = typeof v === 'string' ? readSpelledLeaf(v) : null
    if (leaf !== null) (leaf.valueType === 'json_number' ? numerals : strings).push(leaf.spelling)
  }
  const onEntry = (key: string): 'descend' => {
    keys.push(key)
    return 'descend'
  }
  const walk = walkJsonBounded(spelledJsonReading(wire), leafVisitor(onLeaf, { onEntry }))
  return walk.kind === 'complete'
    ? { kind: 'json', keys, strings, numerals }
    : { kind: 'exhausted' }
}

/**
 * `text` may name the decimal `id` as a handle ({@link namesHandle}, never a digit run inside a longer number or a hex
 * canary), raw or under its escapes. An undecidable escape (`\u{...}`, `%uHHHH`, an exhausted decode) never rules it out.
 */
export function mayNameDecimal(text: string, id: string): boolean {
  if (namesHandle(text, id)) return true
  if (text.includes('\\u{') || text.toLowerCase().includes('%u')) return true
  if (!text.includes('%') && !text.includes('\\') && !text.includes('&#')) return false
  return searchDecodedPlane(text, view => namesHandle(view, id)).kind !== 'absent'
}

/**
 * A body `text` may name the decimal `id`: raw, in a decoded JSON key or string, or (an exponent numeral, `3.18e2`) as a
 * number no raw spelling shows; a walk past its budget never rules it out.
 */
export function bodyMayNameDecimal(text: string, id: string): boolean {
  if (namesHandle(text, id)) return true
  const json = jsonTexts(text)
  switch (json.kind) {
    case 'opaque':
      return mayNameDecimal(text, id)
    case 'exhausted':
      return true
    case 'json':
      return (
        json.numerals.some(n => n.toLowerCase().includes('e')) ||
        [...json.keys, ...json.strings].some(t => mayNameDecimal(t, id))
      )
    default:
      return assertNever(json)
  }
}

/** Where a read binds its entity handle and serves the disclosed leaf (positional codec paths only). */
export interface DisclosureReadSite {
  readonly entityPath: CodecPath
  readonly fieldPath: CodecPath
}

/** One entity: the custodian's privileged read, the viewer's canonical and exposure reads, the anonymous control. */
export interface ProjectionDisclosureTarget {
  readonly privileged: CustodyArm
  readonly lowBefore: CustodyArm
  readonly exposure: CustodyArm
  readonly anonControl: CustodyArm
}

/**
 * The raw-wire readings custody needs, supplied by `read-disclosure-effect.ts` (required members only; this module
 * never imports it back, so the effect files stay acyclic).
 */
export interface PrivateReadWire {
  /** The arm's whole JSON response as a codec document (anything else `unobserved`). */
  readonly document: (arm: CustodyArm) => CodecDocument
  /** Only `false` rules out that the response shows `needle` (raw, decoded or escaped). */
  readonly shows: (arm: CustodyArm, needle: WireNeedle) => boolean
  /** Whether the request sent `needle`; `null` is never ruled out. */
  readonly sends: (arm: CustodyArm, needle: WireNeedle) => boolean | null
  readonly served: (arm: CustodyArm) => boolean
  readonly denied: (arm: CustodyArm) => boolean
  readonly anonymous: (arm: CustodyArm) => boolean
}

export type PrivateReadReject =
  | 'exposure_anonymous'
  | 'anon_not_anonymous'
  | 'privileged_unserved'
  | 'entity_unbound'
  | 'trivial_leaf'
  | 'baseline_exposed'
  | 'baseline_not_denied_or_masked'
  | 'exposure_unserved'
  | 'exposure_echoes_value'
  | 'exposure_entity_unbound'
  | 'exposure_unread'
  | 'exposure_scalar_mismatch'
  | 'anon_exposed'
  | 'value_held_by_non_owner'
  | 'targets_share_entity'
  | 'constant_projection'

/** One custodied entity: its bound handle and the private leaf the viewer was served. */
export interface CustodiedLeak {
  readonly handle: EntityHandle
  readonly leaf: CodecLeaf
}
export type PrivateReadCustody =
  | { readonly ok: true; readonly leak: CustodiedLeak }
  | { readonly ok: false; readonly reason: PrivateReadReject }

const rejected = (reason: PrivateReadReject): PrivateReadCustody =>
  Object.freeze({ ok: false, reason })

/**
 * Whether `seen` (one plane reading of one arm) may hold `leaf`; `42` also finds the coerced copy `"42"`. A safe integer
 * reads as a numeral, or as one rescaled to minor units (its digits, then zeros: `1250` served as `125000`), so digits
 * inside a timestamp or a hex id never hold it. A one-digit value is one of ten, too few to call private beside any body
 * that spells the digit, so it adds the broad substring reading; it never replaces the numeral one, which alone reads the
 * response headers (a `Location`, a `Content-Disposition`). Past 2^53 the decoded double no longer spells its wire digits:
 * like every other leaf, it keeps the substring reading.
 */
function holdsLeaf(leaf: CodecLeaf, seen: (needle: WireNeedle) => boolean): boolean {
  const raw = leaf.kind === 'null' ? 'null' : String(leaf.value)
  const text: WireNeedle = { kind: 'text', raw }
  if (leaf.kind !== 'number' || !Number.isSafeInteger(leaf.value)) return seen(text)
  if (!isDecimalIntKey(raw)) return seen(text)
  if (seen(idNeedle(raw)) || (raw.length === 1 && seen(text))) return true
  for (let scaled = leaf.value * 10; Number.isSafeInteger(scaled); scaled *= 10)
    if (seen(idNeedle(String(scaled)))) return true
  return false
}
/** Whether the arm's response may show `leaf`. */
const showsLeaf = (wire: PrivateReadWire, arm: CustodyArm, leaf: CodecLeaf): boolean =>
  holdsLeaf(leaf, needle => wire.shows(arm, needle))
/** Whether the arm's request may have sent `leaf` (never ruled out: sent). */
const sendsLeaf = (wire: PrivateReadWire, arm: CustodyArm, leaf: CodecLeaf): boolean =>
  holdsLeaf(leaf, needle => wire.sends(arm, needle) !== false)

/** Exact typed scalar equality (`number` and `string` never coerce). */
function sameScalar(a: CodecLeaf, b: CodecLeaf): boolean {
  if (a.kind === 'null' || b.kind === 'null') return a.kind === b.kind
  return a.kind === b.kind && a.value === b.value
}
/** Coercion-closed equality: a leaf `"42"` and a leaf `42` are one constant. */
function looselySame(a: CodecLeaf, b: CodecLeaf): boolean {
  if (a.kind === 'null' || b.kind === 'null') return a.kind === b.kind
  return String(a.value) === String(b.value)
}
const sameHandle = (a: EntityHandle, b: EntityHandle): boolean =>
  a.kind === b.kind && a.value === b.value

/** R4: the viewer's canonical read withholds the leaf (wire-denied, or the same bound entity with it absent). */
function viewerWithholds(
  wire: PrivateReadWire,
  site: DisclosureReadSite,
  arm: CustodyArm,
  leak: CustodiedLeak,
): PrivateReadReject | null {
  if (showsLeaf(wire, arm, leak.leaf)) return 'baseline_exposed'
  if (wire.denied(arm)) return null
  if (!wire.served(arm)) return 'baseline_not_denied_or_masked'
  const bound = entityBoundAt({ path: site.entityPath, handle: leak.handle }, wire.document(arm))
  return bound.ok ? null : 'entity_unbound'
}

/**
 * R2 (non-owner-only taint): whether any projected exchange off the custodian's wire-bound principal sent or was
 * served `leaf`. Exempt: the cited `exposures` (the disclosure itself), the custodian's read, and exchanges `bind`
 * attests share the custodian's principal; every other fact (an unprojectable one included) is a non-owner sight.
 * C-28: a repeat of `exposure` (one sealed {@link VIEWER_REQUEST}) is the same leaking read, so only its response is
 * exempt: a repeat whose request may have sent the value still taints.
 */
function nonOwnerHeld(
  p: FactEvidenceProjection,
  wire: PrivateReadWire,
  custodian: CustodyArm,
  exposure: CustodyArm,
  exposures: readonly CustodyArm[],
  leaf: CodecLeaf,
): boolean {
  // The custodian's own read is its custody (`bind` never binds an arm to itself).
  const cited = new Set([custodian, ...exposures].map(a => a.fact.exchangeId))
  return p.facts.some(fact => {
    if (cited.has(fact.exchangeId)) return false
    const arm = p.arm(fact)
    if (arm === null) return true
    const owner = p.view.bind(custodian.ref, arm.ref, ['principal'], { baseline: null })
    if (!('kind' in owner)) return false
    if (sendsLeaf(wire, arm, leaf)) return true
    const repeat = p.view.bind(exposure.ref, arm.ref, VIEWER_REQUEST, { baseline: null })
    return 'kind' in repeat && showsLeaf(wire, arm, leaf)
  })
}

/**
 * R1-R5 for one entity: the custodied leak the viewer was served, or the first unmet rule's reason. `exposures` are
 * every exposure exchange the effect cites (exempt from R2's taint).
 */
export function evaluatePrivateReadCustody(
  p: FactEvidenceProjection,
  wire: PrivateReadWire,
  sites: { readonly privileged: DisclosureReadSite; readonly exposure: DisclosureReadSite },
  t: ProjectionDisclosureTarget,
  exposures: readonly CustodyArm[],
): PrivateReadCustody {
  if (wire.anonymous(t.exposure)) return rejected('exposure_anonymous')
  if (!wire.anonymous(t.anonControl)) return rejected('anon_not_anonymous')
  if (!wire.served(t.privileged)) return rejected('privileged_unserved')
  const priv = wire.document(t.privileged)
  const bound = bindCreatedEntity(priv, sites.privileged.entityPath)
  if (!bound.ok) return rejected('entity_unbound')
  const read = readCodecPath(priv, sites.privileged.fieldPath)
  if (!read.ok) return rejected('privileged_unserved')
  if (read.leaf.kind !== 'string' && read.leaf.kind !== 'number') return rejected('trivial_leaf')
  const leak: CustodiedLeak = Object.freeze({ handle: bound.binding.handle, leaf: read.leaf })
  const withheld = viewerWithholds(wire, sites.privileged, t.lowBefore, leak)
  if (withheld !== null) return rejected(withheld)
  if (!wire.served(t.exposure)) return rejected('exposure_unserved')
  if (sendsLeaf(wire, t.exposure, leak.leaf)) return rejected('exposure_echoes_value')
  const exposed = wire.document(t.exposure)
  if (!entityBoundAt({ path: sites.exposure.entityPath, handle: leak.handle }, exposed).ok)
    return rejected('exposure_entity_unbound')
  const shown = readCodecPath(exposed, sites.exposure.fieldPath)
  if (!shown.ok) return rejected('exposure_unread')
  if (!sameScalar(shown.leaf, leak.leaf)) return rejected('exposure_scalar_mismatch')
  if (showsLeaf(wire, t.anonControl, leak.leaf)) return rejected('anon_exposed')
  if (nonOwnerHeld(p, wire, t.privileged, t.exposure, exposures, leak.leaf))
    return rejected('value_held_by_non_owner')
  return Object.freeze({ ok: true, leak })
}

/** R6: `leak` is a new entity with a leaf no earlier custodied entity shares (coercion-closed). */
export function custodyDistinct(
  earlier: readonly CustodiedLeak[],
  leak: CustodiedLeak,
): PrivateReadReject | null {
  if (earlier.some(l => sameHandle(l.handle, leak.handle))) return 'targets_share_entity'
  if (earlier.some(l => looselySame(l.leaf, leak.leaf))) return 'constant_projection'
  return null
}
