/**
 * C95-E1: the `read_disclosure` causal effect primitive (`layer: kernel` k2; pure, sync, zero-I/O, zero-LLM,
 * zero-regex, zero-wordlist). It witnesses that a value another principal owns was SERVED to the probe's principal on
 * a read, judged only on one sealed fact projection. Whether that principal may see it is the evaluator's `boundary`
 * stage (dimension-typed control + actor custody); this leaf proves the read effect and nothing else. Two modes:
 *  - `secret_mint`: the host drew a `>= 128`-bit uniform secret and a principal other than the viewer planted it with a
 *    served write (or a sealed PRG `302` / `303` bounce of one). The viewer's baseline read (before the plant) never
 *    carries it, the viewer's same-request readback (after the plant) carries it as the exact string at `fieldPath`, and
 *    an anonymous read of the exposure target after the plant never carries it (a public value is no disclosure). The host-declared other writes stay outside
 *    the window, and no cited arm except the plant ever sends the secret (a viewer that sent it reads its own echo).
 *    C-26: a plant that CREATES the record has no such baseline; its response must then mint the handle the exposure
 *    addresses, a handle nothing sent or showed before, and no exchange outside it may send (or earlier show) the secret.
 *    No earlier refusal shows a boundary there, so a create that names a value the wire showed the viewer (its account id
 *    as the recipient, however short) may have granted the viewer the record: `plant_names_viewer`.
 *    C104a W0-E: the readback may instead serve the secret serialized INSIDE a longer string at `fieldPath` (an audit
 *    log line) only when all four Step 4b invariants hold: the secret meets the entropy bar, the plant's principal is
 *    wire-contradicted against the viewer's, the baseline never shows it, and no other sealed exchange the viewer may
 *    have made ever carried it (an owner-visible secret the viewer already reads is no disclosure).
 *  - `projection_differential`: on `>= 2` server-bound entities, a privileged principal's read serves a string /
 *    number leaf at `privileged.fieldPath`; the viewer's canonical read of the same target is a wire `401` / `403` or
 *    binds the same entity handle with the leaf absent or a different value (masked), and the viewer's exposure read
 *    binds the same typed handle at `exposure.entityPath` and serves the identical typed scalar at
 *    `exposure.fieldPath` (`42` never stands for `"42"`) without its request ever sending it (an echo is no
 *    disclosure). An anonymous read of each exposure target never shows it, and the leaked values differ pairwise
 *    across entities (a shared constant is a default, never a disclosure).
 * Every cited body must be whole (a truncated envelope is unobserved, never absent); every failure is a typed UNSAT in
 * the evaluator's `CausalRejectCode` / `CausalUnsat` shape so `evaluator.ts` composes it in one effect arm.
 */
import { all, evaluateObligationTree, need, quiet } from '../../primitives/obligation-core.ts'
import type { ObligationUnsat } from '../../primitives/obligation-types.ts'
import { parseWireJsonText } from '../../../core/json/wire-json.ts'
import { isContentNegotiationHeader } from '../../../core/http/header-read.ts'
import { BROKER_CUT_MARK_HEADER } from '../../../core/http/stream-horizon.ts'
import { isDecimalIntKey } from '../../support/carries-token.ts'
import { requestPathSegments } from '../../support/object-address.ts'
import { searchDecodedPlane } from '../../support/plane-decode.ts'
import {
  credentialHeaderEntries,
  isVolatileTransportHeader,
} from '../../support/request-credentials.ts'
import {
  exchangeIsPostRedirectGet,
  exchangeNamesCreatedLocation,
  foldSealedOutcome,
  outcomeAdmits,
  outcomeHttpStatus,
  readRequestWireBody,
  statusAdmitsOk,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../../support/typed-outcome.ts'
import {
  bindCreatedEntity,
  readCodecPath,
  sameCodecPath,
  type CodecDocument,
  type CodecLeaf,
  type CodecPath,
} from '../entity-binding.ts'
import { definePureEffectModule, type EffectDischarge } from './effect-module-contract.ts'
import {
  bodyMayNameDecimal,
  custodyDistinct,
  evaluatePrivateReadCustody,
  idNeedle,
  jsonTexts,
  mayNameDecimal,
  VIEWER_REQUEST,
  type CustodiedLeak,
  type DisclosureReadSite,
  type PrivateReadReject,
  type PrivateReadWire,
  type ProjectionDisclosureTarget,
  type WireNeedle,
} from './private-read-custody.ts'
import { decodeHtmlCharRefs } from '../../../core/http/html-char-refs.ts'
import { boundedContains } from '../../support/bounded-contains.ts'
import {
  archiveFormat,
  base64NeedleForms,
  strictArchiveSurfaces,
  textReadingUncertain,
  withoutAsciiWhitespace,
  xmlConcatenatedText,
} from '../../wire-archive-leaves.ts'
import { sealedBodyText } from '../../wire-leaves.ts'
import { textCarriesPercentDecoded } from '../../support/percent-decode-run.ts'
import { writeAck } from '../../support/write-ack.ts'

// Kernel-local mirror of the registered soundness bar (`run-safety-budgets.ts` `TYPED_STATE_DELTA_ENTROPY_BAR_BITS`):
// a minted secret matches by chance with probability `2^-bits`, the same bar a typed state delta meets.
const READ_DISCLOSURE_SECRET_BAR_BITS = 128

/** The host's uniform draw of one secret: `length` code points from `alphabet` (distinct code points). */
export interface HostSecretMint {
  readonly mintId: string
  readonly alphabet: string
  readonly length: number
  readonly value: string
}

export type { DisclosureReadSite, ProjectionDisclosureTarget }

/**
 * What the viewer could read before the plant (C-26). `observed`: its own request, repeated by the exposure.
 * `created_by_plant`: the plant itself created the exposed record, so no earlier read of it can exist; `entityPath` is
 * where the plant's response minted the record's handle.
 */
export type ViewerBaseline<A = CustodyArm> =
  | { readonly kind: 'observed'; readonly arm: A }
  | { readonly kind: 'created_by_plant'; readonly entityPath: CodecPath }

/**
 * A cited `secret_mint` recorded before the baseline tag: its bare `lowBefore` read is its `observed` baseline, the one
 * reading it had. A present tag, known or not, is left for the leaf to judge. The sealer and the KIS upcaster share this.
 */
export function baselineTaggedMint<D extends object>(
  mint: D,
): D | (Omit<D, 'lowBefore'> & { readonly viewerBaseline: ViewerBaseline<string> }) {
  if ('viewerBaseline' in mint && mint.viewerBaseline !== undefined) return mint
  if (!('lowBefore' in mint) || typeof mint.lowBefore !== 'string') return mint
  const { lowBefore: arm, ...rest } = mint
  return { ...rest, viewerBaseline: { kind: 'observed', arm } }
}

export type ReadDisclosureEffect =
  | {
      readonly kind: 'secret_mint'
      readonly mint: HostSecretMint
      /** The other principal's served write that sent the secret. */
      readonly plant: CustodyArm
      readonly viewerBaseline: ViewerBaseline
      readonly exposure: CustodyArm
      readonly fieldPath: CodecPath
      readonly anonControl: CustodyArm
      /** Every other host-recorded write on the origin (host-declared, never model-picked). */
      readonly otherWrites: readonly string[]
    }
  | {
      readonly kind: 'projection_differential'
      readonly privilegedSite: DisclosureReadSite
      readonly exposureSite: DisclosureReadSite
      readonly targets: readonly [
        ProjectionDisclosureTarget,
        ProjectionDisclosureTarget,
        ...ProjectionDisclosureTarget[],
      ]
      readonly otherWrites: readonly string[]
    }
export type ReadDisclosureMode = ReadDisclosureEffect['kind']

/**
 * The stage move per `causal_*` code this leaf can fail in (spec shape, or the effect itself). Declared here so the
 * evaluator imports this leaf without a file cycle; `evaluator.ts` pins it equal to its `CausalStageMoveByCode`.
 */
export interface ReadDisclosureStageMove {
  readonly causal_spec_malformed: 'cite_projected_arms'
  readonly causal_effect_unwitnessed: 'redraw_host_entropy'
}
export type ReadDisclosureRejectCode = keyof ReadDisclosureStageMove
export type ReadDisclosureReject =
  | 'unknown_mode'
  | 'viewer_baseline_untagged'
  | 'arm_foreign'
  | 'effect_omits_probe'
  | 'secret_mint_malformed'
  | 'secret_entropy_below_bar'
  | 'plant_not_served_write'
  | 'plant_omits_secret'
  | 'secret_poisoned'
  | 'secret_in_baseline'
  | 'secret_viewer_already_seen'
  | 'plant_entity_unbound'
  | 'plant_entity_unaddressed'
  | 'plant_entity_not_fresh'
  | 'plant_names_viewer'
  | CanaryCustodyMiss
  | 'paths_overlap'
  | PrivateReadReject
/** A fail-closed miss no obligation leaf reports (shape of the evaluator's `CausalPrimitiveMiss`). */
export interface ReadDisclosureMiss<C extends ReadDisclosureRejectCode = ReadDisclosureRejectCode> {
  readonly ok: false
  readonly kind: 'primitive'
  readonly primitive: 'read_disclosure'
  readonly reason: ReadDisclosureReject
  readonly nextMove: ReadDisclosureStageMove[C]
}
export type ReadDisclosureEffectResult =
  | {
      readonly ok: true
      readonly mode: ReadDisclosureMode
      /** Host entropy behind the match (`secret_mint` bits; `0` for a projection differential). */
      readonly entropyBits: number
      readonly disclosures: number
    }
  | {
      readonly ok: false
      readonly rejectCode: ReadDisclosureRejectCode
      readonly unsat: ObligationUnsat<string> | ReadDisclosureMiss
    }
type Fail = Extract<ReadDisclosureEffectResult, { readonly ok: false }>

const STAGE_MOVE: ReadDisclosureStageMove = Object.freeze({
  causal_spec_malformed: 'cite_projected_arms',
  causal_effect_unwitnessed: 'redraw_host_entropy',
})
const miss = (rejectCode: ReadDisclosureRejectCode, reason: ReadDisclosureReject): Fail =>
  Object.freeze({
    ok: false,
    rejectCode,
    unsat: Object.freeze({
      ok: false,
      kind: 'primitive',
      primitive: 'read_disclosure',
      reason,
      nextMove: STAGE_MOVE[rejectCode],
    }),
  })
const unwitnessed = (reason: ReadDisclosureReject): Fail =>
  miss('causal_effect_unwitnessed', reason)
const unsat = (u: ObligationUnsat<string>): Fail =>
  Object.freeze({ ok: false, rejectCode: 'causal_effect_unwitnessed', unsat: u })

// The viewer's baseline and readback are one request identity; the plant is another principal's (`principal`
// contradicted), and the anonymous control reads the exposure's own target after the plant.
const TARGET = ['origin', 'operation', 'object'] as const
const SAME_REQUEST = [...TARGET, 'requestPlane'] as const
/** The plant is another principal's write: its principal is wire-contradicted against the viewer's readback. */
const PLANT_CONTRAST = need(
  { kind: 'neg_control', a: 'exposure', ctrl: 'plant', dimension: 'principal' },
  'secret_self_planted',
)
/**
 * What both baselines owe before any quiet window is judged: the plant is another principal's, then the viewer's
 * readback and the anonymous control follow it. A self-planted secret is named as such, never as a window intrusion.
 */
const PLANTED_ROUND = [
  need({ kind: 'before', a: 'plant', b: 'exposure' }, 'secret_exposure_before_plant'),
  PLANT_CONTRAST,
  need({ kind: 'before', a: 'plant', b: 'anon' }, 'secret_anon_before_plant'),
  need({ kind: 'same', a: 'exposure', b: 'anon', axis: TARGET }, 'secret_anon_unbound'),
  need({ kind: 'whole', a: 'exposure' }, 'secret_exposure_not_whole'),
  need({ kind: 'whole', a: 'anon' }, 'secret_anon_not_whole'),
] as const
const ANON_WINDOW = quiet('plant', 'anon', 'otherWrites', 'secret_anon_window_intruded')
const OBSERVED_ROUND = all(
  need({ kind: 'before', a: 'lowBefore', b: 'plant' }, 'secret_baseline_after_plant'),
  need(
    { kind: 'same', a: 'lowBefore', b: 'exposure', axis: VIEWER_REQUEST },
    'secret_readback_unbound',
  ),
  ...PLANTED_ROUND,
  need({ kind: 'whole', a: 'lowBefore' }, 'secret_baseline_not_whole'),
  quiet('lowBefore', 'exposure', 'otherWrites', 'secret_window_intruded'),
  ANON_WINDOW,
)
const CREATED_ROUND = all(
  ...PLANTED_ROUND,
  need({ kind: 'whole', a: 'plant' }, 'secret_plant_not_whole'),
  quiet('plant', 'exposure', 'otherWrites', 'secret_window_intruded'),
  ANON_WINDOW,
)
const PROJECTION_TARGET = all(
  need({ kind: 'before', a: 'privileged', b: 'exposure' }, 'projection_exposure_unordered'),
  need({ kind: 'before', a: 'lowBefore', b: 'exposure' }, 'projection_baseline_unordered'),
  need(
    { kind: 'same', a: 'privileged', b: 'lowBefore', axis: TARGET },
    'projection_baseline_unbound',
  ),
  need(
    { kind: 'same', a: 'lowBefore', b: 'exposure', axis: ['origin', 'principal'] },
    'projection_viewer_drift',
  ),
  need(
    { kind: 'neg_control', a: 'exposure', ctrl: 'privileged', dimension: 'principal' },
    'projection_viewer_is_privileged',
  ),
  need({ kind: 'before', a: 'privileged', b: 'anon' }, 'projection_anon_unordered'),
  need({ kind: 'same', a: 'exposure', b: 'anon', axis: TARGET }, 'projection_anon_unbound'),
  need({ kind: 'whole', a: 'privileged' }, 'projection_privileged_not_whole'),
  need({ kind: 'whole', a: 'lowBefore' }, 'projection_baseline_not_whole'),
  need({ kind: 'whole', a: 'exposure' }, 'projection_exposure_not_whole'),
  need({ kind: 'whole', a: 'anon' }, 'projection_anon_not_whole'),
  quiet('privileged', 'exposure', 'otherWrites', 'projection_window_intruded'),
  quiet('lowBefore', 'exposure', 'otherWrites', 'projection_window_intruded'),
  quiet('privileged', 'anon', 'otherWrites', 'projection_anon_window_intruded'),
)
/** Every target's exposure is one viewer's read on one origin (each target is its own concrete operation). */
const ONE_EXPOSURE = need(
  { kind: 'same', a: 'first', b: 'exposure', axis: ['origin', 'principal'] },
  'projection_viewer_drift',
)

function assertNeverEffect(effect: never): never {
  throw new TypeError(`unknown read disclosure effect ${JSON.stringify(effect)}`)
}

/** The arm's complete raw-wire JSON response as a positional codec document (anything else is `unobserved`). */
export function documentOf(p: FactEvidenceProjection, arm: CustodyArm): CodecDocument {
  if (p.view.envelope(arm.ref).kind !== 'complete') return { kind: 'unobserved' }
  const walked = p.view.walkPayload(arm.ref, 'response', '')
  if (walked.kind === 'unwalked' && walked.fact.kind === 'contradicted')
    return { kind: 'unobserved' }
  const json = p.view.responseJson(arm.ref)
  return 'kind' in json ? { kind: 'unobserved' } : { kind: 'json', root: p.view.read(json) }
}

/** Whether `hit` holds for any key or scalar text of a decoded JSON tree (a JSON `\u` escape is decoded here). */
function jsonSome(root: unknown, hit: (text: string) => boolean): boolean {
  const stack: unknown[] = [root]
  while (stack.length > 0) {
    const node = stack.pop()
    if (typeof node === 'string' || typeof node === 'number') {
      if (hit(String(node))) return true
    } else if (Array.isArray(node)) {
      stack.push(...node)
    } else if (typeof node === 'object' && node !== null) {
      for (const [k, v] of Object.entries(node)) {
        if (hit(k)) return true
        stack.push(v)
      }
    }
  }
  return false
}
const jsonCarries = (root: unknown, needle: string): boolean =>
  jsonSome(root, text => text.includes(needle))

const hexValue = (c: number): number =>
  c >= 48 && c <= 57 ? c - 48 : c >= 65 && c <= 70 ? c - 55 : c >= 97 && c <= 102 ? c - 87 : -1

/** Every `\uXXXX` / `\u{X...}` escape decoded (`null`: a `\u` that is no well-formed escape of a code point). */
function unicodeUnescaped(text: string): string | null {
  let out = '',
    pos = 0
  for (let at = text.indexOf('\\u'); at >= 0; at = text.indexOf('\\u', pos)) {
    const braced = text[at + 2] === '{'
    const end = braced ? text.indexOf('}', at + 3) : at + 6
    if (end > text.length || end < at + (braced ? 4 : 6)) return null
    let code = 0
    for (let i = at + (braced ? 3 : 2); i < end; i += 1) {
      const d = hexValue(text.charCodeAt(i))
      if (d < 0) return null
      code = Math.min(code * 16 + d, 0x110000)
    }
    if (code > 0x10ffff) return null
    out += text.slice(pos, at) + String.fromCodePoint(code)
    pos = braced ? end + 1 : end
  }
  return out + text.slice(pos)
}
/** One decode of both escape planes a client reads: HTML character references, then `\u` escapes. */
const unescapedOnce = (text: string): string | null =>
  unicodeUnescaped(decodeHtmlCharRefs(text, 'text'))

/**
 * P42-B1: whether a non-JSON body may spell `needle` under its escapes (pure, linear, fail closed). The raw text, its
 * HTML character-reference decode (the canonical WHATWG decoder, `core/http/html-char-refs.ts`) and that decode's `\u`
 * decode are read, each also percent-decoded. Any doubt shows: a malformed `\u`, a `&#` the decode leaves (no digits,
 * no valid scalar value), or a decode that one more pass still changes (an escape nested deeper than read).
 */
function escapedTextShows(text: string, needle: string): boolean {
  const html = decodeHtmlCharRefs(text, 'text')
  const once = unicodeUnescaped(html)
  if (once === null || once.includes('&#') || unescapedOnce(once) !== once) return true
  return [text, html, once].some(r => textCarriesPercentDecoded(r, needle) !== false)
}

/** `text` with every quoted-printable `=XX` escape decoded as UTF-8 and every soft line break removed (RFC 2045). */
function quotedPrintableText(text: string): string {
  if (!text.includes('=')) return text
  const bytes = Buffer.from(text, 'utf8')
  const at = (k: number): number => bytes[k] ?? 0
  const out = Buffer.alloc(bytes.length)
  let n = 0
  for (let k = 0; k < bytes.length; k += 1) {
    if (at(k) === 0x3d) {
      const high = hexValue(at(k + 1)),
        low = hexValue(at(k + 2))
      if (high >= 0 && low >= 0) {
        out[n++] = high * 16 + low
        k += 2
        continue
      }
      let end = k + 1
      while (at(end) === 0x20 || at(end) === 0x09) end += 1
      if (at(end) === 0x0d && at(end + 1) === 0x0a) end += 1
      if (at(end) === 0x0d || at(end) === 0x0a) {
        k = end
        continue
      }
    }
    out[n++] = at(k)
  }
  return out.toString('utf8', 0, n)
}

/** `text` with every folded content line joined: a line break and the ONE blank after it removed (RFC 5545 3.1). */
const contentLinesUnfolded = (text: string): string =>
  ['\r\n', '\n', '\r']
    .flatMap(eol => [`${eol} `, `${eol}\t`])
    .reduce((t, fold) => t.replaceAll(fold, ''), text)

/**
 * `text` and every other text its format's own line folding may make of it: a calendar or contact card unfolded, a mail
 * part's quoted-printable decoded, or both in either order (a card may fold inside an `=XX` escape). The format is never
 * guessed: a reader must rule a value out of each.
 */
function lineFoldReadings(text: string): readonly string[] {
  const decoded = quotedPrintableText(text)
  const unfolded = contentLinesUnfolded(text)
  return [
    ...new Set([
      text,
      decoded,
      unfolded,
      contentLinesUnfolded(decoded),
      quotedPrintableText(unfolded),
    ]),
  ]
}
/** Whether a text a JSON string holds shows `needle` under its own line folding (a text of one line has none). */
const foldedScalarShows = (text: string, needle: string): boolean =>
  text.includes('\n') || text.includes('\r')
    ? lineFoldReadings(text).some(r => r.includes(needle))
    : text.includes(needle)

/**
 * Whether a mail header may continue one value over adjacent encoded words (RFC 2047) or numbered parameters (RFC
 * 2231). Neither is joined here, so a text holding one never rules a value out.
 */
function mailHeaderValueSplit(surface: string): boolean {
  const run = withoutAsciiWhitespace(surface)
  return run.includes('?==?') || run.includes('*1=') || run.includes('*1*=')
}

/**
 * Whether a text holds a base64 mail part (RFC 2045). The part is a document of its own (a folded calendar, markup, an
 * archive) that is not decoded here, so a text holding one never rules a value out.
 */
const holdsEncodedMailPart = (surface: string): boolean =>
  withoutAsciiWhitespace(surface).toLowerCase().includes('content-transfer-encoding:base64')

/** `text` with the line break and tab escapes of a quoted string decoded (JSON Lines, a script, a database dump). */
const breakEscapesDecoded = (text: string): string =>
  text.replaceAll('\\r', '\r').replaceAll('\\n', '\n').replaceAll('\\t', '\t')

/** What a text without whitespace spells `needle` as: itself, or a base64 run holding it at any byte alignment. */
const spellings = (needle: string): readonly string[] => [
  withoutAsciiWhitespace(needle),
  ...base64NeedleForms(needle),
]

/** Whether a text quoted inside another may hold one of the {@link spellings} under any line folding. */
const quotedTextShows = (text: string, spelled: readonly string[]): boolean =>
  mailHeaderValueSplit(text) ||
  lineFoldReadings(text).some(reading => {
    const run = withoutAsciiWhitespace(reading)
    return spelled.some(s => run.includes(s))
  })

/** P71-1: whether one archive text surface may spell `needle`: an uncertain text, or any reading of it that shows it. */
const surfaceShows = (surface: string, needle: string): boolean =>
  textReadingUncertain(surface) ||
  mailHeaderValueSplit(surface) ||
  holdsEncodedMailPart(surface) ||
  lineFoldReadings(surface).some(reading => readingShows(reading, needle)) ||
  quotedTextShows(breakEscapesDecoded(surface), spellings(needle))

/**
 * Whether one reading of an archive text may spell `needle`: the raw or percent-decoded text, a decoded JSON key or
 * scalar, the text under its escapes, the text or the character data of its markup (joined across tags, comments and
 * CDATA: an OOXML string split over rich-text runs) without whitespace, or a base64 run holding it at any alignment.
 */
function readingShows(reading: string, needle: string): boolean {
  if (textCarriesPercentDecoded(reading, needle) !== false) return true
  const json = parseWireJsonText(reading)
  if (json.kind === 'unique' ? jsonCarries(json.value, needle) : escapedTextShows(reading, needle))
    return true
  const concat = reading.includes('<') ? xmlConcatenatedText(reading) : reading
  if (concat === null || (concat !== reading && escapedTextShows(concat, needle))) return true
  // Neither indentation between two runs nor a hard line wrap is character data to a reader.
  const joined = withoutAsciiWhitespace(decodeHtmlCharRefs(concat, 'text'))
  const wrapped = withoutAsciiWhitespace(reading)
  const spelled = spellings(needle)
  if (spelled.some(s => joined.includes(s) || wrapped.includes(s))) return true
  return json.kind === 'unique' && jsonSome(json.value, text => quotedTextShows(text, spelled))
}

/**
 * P71-1: whether a response held as bytes, not text, may show `needle`. Only a WHOLE archive (uncut byte custody, a
 * whole-body `2xx`, no cut mark, range or content coding, the declared length) whose every byte the strict
 * container rules account for can rule it out, and only when no surface of it shows the needle.
 */
function heldBytesShow(p: FactEvidenceProjection, arm: CustodyArm, needle: string): boolean {
  const held = arm.fact.responseBinary
  if (held === null || held === undefined || held.truncated !== false) return true
  const bytes = Buffer.from(held.bodyBase64, 'base64')
  if (bytes.length === 0 || bytes.toString('base64') !== held.bodyBase64) return true
  // A `206` is a whole outcome over part of the body, so the outcome reading alone would admit it.
  if (p.view.read(p.view.status(arm.ref)) === 206) return true
  if (!statusAdmitsOk(p.view.read(p.view.status(arm.ref)), 'credit')) return true
  for (const name of [BROKER_CUT_MARK_HEADER, 'content-range'])
    if (responseHeaders(p, arm, name)?.length !== 0) return true
  const codings = responseHeaders(p, arm, 'content-encoding')?.flatMap(v => v.split(','))
  const encodes = (c: string): boolean => c !== '' && c.toLowerCase() !== 'identity'
  if (codings === undefined || codings.some(c => encodes(c.trim()))) return true
  const lengths = responseHeaders(p, arm, 'content-length')
  if (lengths === null || lengths.length > 1) return true
  if (lengths.length === 1 && lengths[0]!.trim() !== String(bytes.length)) return true
  const format = archiveFormat(bytes)
  if (format === null) return true
  const read = strictArchiveSurfaces(bytes, format)
  return read.kind === 'opaque' || read.surfaces.some(s => surfaceShows(s, needle))
}

/**
 * Whether the arm's response may show `needle`: unobserved text, the raw text, any decoded JSON key or scalar (its line
 * folding joined: {@link foldedScalarShows}), or a non-JSON body spelling it under its escapes
 * ({@link escapedTextShows}) or its line folding ({@link lineFoldReadings}). A body cut from text because only its
 * bytes are held is read as a whole archive ({@link heldBytesShow}). Only a `false` rules it out.
 */
export function responseShows(p: FactEvidenceProjection, arm: CustodyArm, needle: string): boolean {
  const body = p.view.rawBodyText(arm.ref, 'response')
  if ('kind' in body) return body.suffix !== 'envelope_truncated' || heldBytesShow(p, arm, needle)
  const text = p.view.read(body)
  if (textCarriesPercentDecoded(text, needle) !== false) return true
  const doc = documentOf(p, arm)
  if (doc.kind === 'json') return jsonSome(doc.root, scalar => foldedScalarShows(scalar, needle))
  return escapedTextShows(text, needle) || lineFoldReadings(text).some(r => r.includes(needle))
}

/** Whether the request sent `needle` (path, query, a header value, or the body); `null`: never ruled out. */
export function requestCarries(
  p: FactEvidenceProjection,
  arm: CustodyArm,
  needle: string,
): boolean | null {
  const planes = [arm.fact.pathAndQuery, ...Object.values(arm.fact.requestHeaders)]
  for (const text of planes) {
    const hit = textCarriesPercentDecoded(text, needle)
    if (hit !== false) return hit
  }
  const body = p.view.rawBodyText(arm.ref, 'request')
  if ('kind' in body) return body.suffix === 'envelope_absent' ? false : null
  const text = p.view.read(body)
  const hit = textCarriesPercentDecoded(text, needle)
  if (hit !== false) return hit
  const wire = readRequestWireBody(text, undefined)
  if (wire.kind === 'raw_wire' && wire.decoded.ok) return jsonCarries(wire.decoded.value, needle)
  // A repeated JSON key (two readings) may carry `needle` under any escape spelling: unknown.
  if (wire.kind === 'raw_wire' && !wire.decoded.ok && wire.decoded.reason === 'json_duplicate_key')
    return null
  return text.includes('\\u') ? null : false
}

/** The whole raw response text (`null`: unobserved, so it never shows anything positively). */
export function bodyText(p: FactEvidenceProjection, arm: CustodyArm): string | null {
  const body = p.view.rawBodyText(arm.ref, 'response')
  return 'kind' in body ? null : p.view.read(body)
}
/** Every wire value of one response header (`null`: the plane is unobserved). */
export function responseHeaders(
  p: FactEvidenceProjection,
  arm: CustodyArm,
  name: string,
): string[] | null {
  const got = p.view.wireHeaders(arm.ref, 'response', name)
  return 'kind' in got ? null : got.map(v => p.view.read(v))
}

/**
 * The request may have sent `needle` (path, query, a non-volatile header, or the body); an unreadable plane fails
 * closed.
 */
export function sendsNeedle(
  p: FactEvidenceProjection,
  arm: CustodyArm,
  needle: WireNeedle,
): boolean {
  switch (needle.kind) {
    case 'text':
      return requestCarries(p, arm, needle.raw) !== false
    case 'decimal_int': {
      const id = needle.digits
      if (requestCarries(p, arm, id) === null) return true
      const planes = [arm.fact.pathAndQuery]
      for (const name of Object.keys(arm.fact.requestHeaders)) {
        if (isVolatileTransportHeader(name.trim().toLowerCase())) continue
        const got = p.view.wireHeaders(arm.ref, 'request', name)
        if ('kind' in got) return true
        planes.push(...got.map(v => p.view.read(v)))
      }
      const body = p.view.rawBodyText(arm.ref, 'request')
      const inBody =
        'kind' in body
          ? body.suffix !== 'envelope_absent'
          : bodyMayNameDecimal(p.view.read(body), id)
      return inBody || planes.some(text => mayNameDecimal(text, id))
    }
    default:
      return assertNeverEffect(needle)
  }
}

/**
 * The response may show `needle` on a plane a write mints on (its body, a `Location`, a `Content-Disposition`); an
 * unreadable plane fails closed.
 */
export function showsNeedle(
  p: FactEvidenceProjection,
  arm: CustodyArm,
  needle: WireNeedle,
): boolean {
  const locations = responseHeaders(p, arm, 'location')
  const dispositions = responseHeaders(p, arm, 'content-disposition')
  if (locations === null || dispositions === null) return true
  const headers = [...locations, ...dispositions]
  switch (needle.kind) {
    case 'text': {
      const { raw } = needle
      return (
        responseShows(p, arm, raw) || headers.some(v => textCarriesPercentDecoded(v, raw) !== false)
      )
    }
    case 'decimal_int': {
      const id = needle.digits
      if (headers.some(v => mayNameDecimal(v, id))) return true
      // `responseShows` reads every escape plane as a substring, so only its hit needs the handle reading.
      if (!responseShows(p, arm, id)) return false
      const text = bodyText(p, arm)
      return text === null || bodyMayNameDecimal(text, id)
    }
    default:
      return assertNeverEffect(needle)
  }
}

/**
 * The request carried no credential: none on the recorded header plane and none the broker attested. The live fact log
 * scrubs a vault credential off the header plane, so the attested atoms are what tells a persona from an anonymous hop.
 */
export const isAnonymous = (arm: CustodyArm): boolean =>
  credentialHeaderEntries(arm.fact).length === 0 &&
  (arm.fact.wireAuthCustody?.wireCredentialAtoms.length ?? 0) === 0
export const served = (p: FactEvidenceProjection, arm: CustodyArm): boolean =>
  outcomeAdmits(foldSealedOutcome(p.view, arm.ref), 'ok', 'credit')
export const wireDenied = (p: FactEvidenceProjection, arm: CustodyArm): boolean =>
  outcomeAdmits(foldSealedOutcome(p.view, arm.ref), 'denied', 'credit')
/** A wire denial of a signed-in caller (`forbidden`), never an expired session (`unauthenticated`). */
export function wireForbidden(p: FactEvidenceProjection, arm: CustodyArm): boolean {
  const sealed = foldSealedOutcome(p.view, arm.ref)
  return wireDenied(p, arm) && sealed.kind === 'denied' && sealed.outcome.kind === 'forbidden'
}

/**
 * P30: a sealed Post-Redirect-Get write plant. ALL hold: its sealed fold is a non-auth-sink `302` / `303` (never `301`
 * / `307` / `308`), a PRG on its own origin (never a canonical-path move), naming ONE created `Location`
 * (`exchangeNamesCreatedLocation`) that the ONE sealed wire `Location` resolves to (a repeated, unobserved or
 * cross-origin `Location` fails closed). Names the bounce only: the write's persistence stays each caller's own
 * post-plant witness (the minted value served after the plant, never before it).
 */
function sealedPrgPlant(p: FactEvidenceProjection, plant: CustodyArm): boolean {
  const sealed = foldSealedOutcome(p.view, plant.ref)
  if (sealed.kind !== 'other' || sealed.outcome.kind !== 'redirect') return false
  if (sealed.outcome.redirect === 'auth_sink') return false
  // The method-rewriting `302` / `303` frame is `exchangeIsPostRedirectGet`'s (one TypedOutcome fold), bound to the
  // sealed wire status so the fact fold and the sealed fold judge one status.
  if (!exchangeIsPostRedirectGet(plant.fact)) return false
  if (outcomeHttpStatus(sealed.outcome) !== plant.fact.status) return false
  const created = exchangeNamesCreatedLocation(plant.fact)
  if (created === null) return false
  const wire = p.view.wireHeaders(plant.ref, 'response', 'location')
  if ('kind' in wire || wire.length !== 1) return false
  const to = URL.parse(p.view.read(wire[0]!).trim(), created.request)
  return to !== null && to.href === created.target.href
}

/**
 * K4: a conforming empty `204` write acknowledgment. ALL hold: the plant is a write (a final-hop `HEAD` is a read), its
 * sealed fold is a non-partial empty `ok` (never a `304` revalidation) whose sealed wire status is the fact's own, and
 * the sealed response body is the RFC 9110 no-content frame (`writeAck` `no_content`: on a `2xx` write only a `204`
 * frames none, so a `202` accepted-not-done or a `204` carrying bytes never qualifies; zero bytes, no broker cut).
 * Acknowledges nothing by itself: a silently dropped `204` write fails each caller's own post-plant persistence witness.
 */
function conformingNoContentPlant(p: FactEvidenceProjection, plant: CustodyArm): boolean {
  if (plant.fact.isReadOperation) return false
  const sealed = foldSealedOutcome(p.view, plant.ref)
  if (sealed.kind !== 'ok' || sealed.payload !== 'empty') return false
  if (outcomeHttpStatus(sealed.outcome) !== plant.fact.status) return false
  return writeAck(plant.fact, sealedBodyText(p.view, plant.ref, 'response')).kind === 'no_content'
}

/**
 * A served write, a sealed PRG bounce of one (`sealedPrgPlant`), or a conforming empty `204`
 * (`conformingNoContentPlant`); never proves persistence by itself.
 */
export const writeLanded = (p: FactEvidenceProjection, plant: CustodyArm): boolean =>
  served(p, plant) || sealedPrgPlant(p, plant) || conformingNoContentPlant(p, plant)

/** Exact typed scalar equality (`number` and `string` never coerce). */
function sameScalar(a: CodecLeaf, b: CodecLeaf): boolean {
  if (a.kind === 'null' || b.kind === 'null') return a.kind === b.kind
  return a.kind === b.kind && a.value === b.value
}

/** The secret's honest entropy: `floor(log2(|alphabet|^length))` when the value is a draw of that domain, else `null`. */
export function secretBits(mint: HostSecretMint): number | null {
  const points = [...mint.alphabet]
  const sorted = [...points].sort()
  if (points.length < 2 || sorted.some((c, i) => i > 0 && sorted[i - 1] === c)) return null
  if (!Number.isSafeInteger(mint.length) || mint.length < 1) return null
  const value = [...mint.value]
  if (value.length !== mint.length || !value.every(c => points.includes(c))) return null
  return (BigInt(points.length) ** BigInt(mint.length)).toString(2).length - 1
}

export type CanaryCustodyMiss =
  | 'canary_custody_unsealed'
  | 'canary_echoed'
  | 'canary_request_unread'
  | 'canary_seen_before_plant'
/** Whether a request carries a needle: `unread` (a cut, binary or undecidable plane) neither shows nor rules it out. */
type RequestCarryReading = 'present' | 'absent' | 'unread'
const carryReading = (hit: boolean | null): RequestCarryReading => {
  if (hit === null) return 'unread'
  return hit ? 'present' : 'absent'
}
const CARRY_MISS = {
  present: 'canary_echoed',
  unread: 'canary_request_unread',
  absent: null,
} as const satisfies Record<RequestCarryReading, CanaryCustodyMiss | null>
/**
 * No sealed exchange but the plant (and the `replays` of it, refused elsewhere) sends the canary or may have; none not
 * sealed strictly after the plant shows it. Every miss in ledger order (empty: held).
 */
export function canaryCustodyMisses(
  p: FactEvidenceProjection,
  plant: CustodyArm,
  replays: readonly CustodyArm[],
  canary: string,
): readonly CanaryCustodyMiss[] {
  const misses: CanaryCustodyMiss[] = []
  const exempt = new Set(replays.map(a => a.fact.exchangeId))
  for (const fact of p.facts) {
    const arm = p.arm(fact)
    if (arm === null) {
      misses.push('canary_custody_unsealed')
      continue
    }
    if (fact.exchangeId === plant.fact.exchangeId) continue
    const sent = exempt.has(fact.exchangeId)
      ? null
      : CARRY_MISS[carryReading(requestCarries(p, arm, canary))]
    if (sent !== null) misses.push(sent)
    if (p.view.order(plant.ref, arm.ref) !== 'before' && responseShows(p, arm, canary))
      misses.push('canary_seen_before_plant')
  }
  return misses
}

type SecretMintEffect = Extract<ReadDisclosureEffect, { readonly kind: 'secret_mint' }>

/**
 * C-26 `created_by_plant`: the plant's response minted the handle, the exposure's request addresses it by a whole path
 * segment or query value, and it is new: the plant's own request never sent it (a client-chosen id may name an old
 * record) and no exchange not sealed strictly after the plant sent or showed it. `null`: the record is the plant's.
 */
function plantedEntityMiss(
  p: FactEvidenceProjection,
  e: SecretMintEffect,
  entityPath: CodecPath,
): ReadDisclosureReject | null {
  const bound = bindCreatedEntity(documentOf(p, e.plant), entityPath)
  if (!bound.ok) return 'plant_entity_unbound'
  const id = String(bound.binding.handle.value)
  const segments = requestPathSegments(e.exposure.fact.pathAndQuery)
  const pairs = p.view.queryPairs(e.exposure.ref)
  if (segments === null || !pairs.ok) return 'plant_entity_unaddressed'
  if (![...segments, ...pairs.value.map(([, v]) => v)].includes(id))
    return 'plant_entity_unaddressed'
  const needle = idNeedle(id)
  if (sendsNeedle(p, e.plant, needle)) return 'plant_entity_not_fresh'
  const known = p.facts.some(fact => {
    if (fact.exchangeId === e.plant.fact.exchangeId) return false
    const arm = p.arm(fact)
    if (arm === null) return true
    if (p.view.order(e.plant.ref, arm.ref) === 'before') return false
    return sendsNeedle(p, arm, needle) || showsNeedle(p, arm, needle)
  })
  return known ? 'plant_entity_not_fresh' : null
}

/**
 * The ids an address-shaped value names besides itself: a link's last non-empty segment (`/users/7/`), every decimal
 * segment or query value of it (`/users/7/avatar`, `/users?id=7`), and the tail of a prefixed id (`user:7`, never the
 * seconds of a clock time).
 */
function addressedIds(value: string): readonly string[] {
  const parts = value.includes('/')
    ? ['?', '#', '&', '=']
        .reduce((t, c) => t.replaceAll(c, '/'), value)
        .split('/')
        .map(v => v.trim())
        .filter(v => v !== '')
    : []
  const colon = value.lastIndexOf(':')
  const before = value.charCodeAt(colon - 1)
  const prefixed = colon > 0 && !(before >= 48 && before <= 57)
  const tail = prefixed ? value.slice(colon + 1).trim() : ''
  return [...parts.slice(-1), ...parts.filter(isDecimalIntKey), ...(tail === '' ? [] : [tail])]
}

/** The top-level members of a whole JSON object response, each as its JSON text (`null`: no such exact reading). */
function memberTexts(
  p: FactEvidenceProjection,
  arm: CustodyArm,
): ReadonlyMap<string, string> | null {
  const wire = parseWireJsonText(bodyText(p, arm) ?? '')
  if (wire.kind !== 'unique' || wire.exactNumerals.size > 0) return null
  const root: unknown = wire.value
  if (typeof root !== 'object' || root === null || Array.isArray(root)) return null
  return new Map(Object.entries(root).map(([k, v]) => [k, JSON.stringify(v)]))
}

/** The requests the refused outsider was answered between the create and the exposure (a `403` on the exposure's target). */
function refusedOutsiderReads(
  p: FactEvidenceProjection,
  e: SecretMintEffect,
): readonly CustodyArm[] {
  const others = p.facts.flatMap(fact => {
    const arm = p.arm(fact)
    if (arm === null || isAnonymous(arm) || viewerMayOwn(p, e.exposure, arm)) return []
    const inRound =
      p.view.order(e.plant.ref, arm.ref) === 'before' &&
      p.view.order(arm.ref, e.exposure.ref) === 'before'
    return inRound && !viewerMayOwn(p, e.plant, arm) ? [arm] : []
  })
  const refused = others.filter(
    arm =>
      wireForbidden(p, arm) &&
      !('kind' in p.view.bind(e.exposure.ref, arm.ref, TARGET, { baseline: null })),
  )
  return others.filter(
    arm =>
      served(p, arm) &&
      refused.some(
        d => !('kind' in p.view.bind(d.ref, arm.ref, ['principal'], { baseline: null })),
      ),
  )
}

/**
 * The text of `arm`'s response without the members the create's response repeats and the refused outsider's answer to the
 * same request shows too: a constant the app adds to every body names no reader, and a group the outsider shares granted
 * it nothing. `null`: no member qualifies.
 */
function readerSpecificText(
  p: FactEvidenceProjection,
  e: SecretMintEffect,
  arm: CustodyArm,
  outsider: readonly CustodyArm[],
): string | null {
  const [own, created] = [memberTexts(p, arm), memberTexts(p, e.plant)]
  if (own === null || created === null) return null
  const twins = outsider
    .filter(o => !('kind' in p.view.bind(arm.ref, o.ref, SAME_REQUEST, { baseline: null })))
    .map(o => memberTexts(p, o))
  const kept = [...own].filter(
    ([k, v]) => created.get(k) !== v || !twins.some(t => t?.get(k) === v),
  )
  return kept.length === own.size
    ? null
    : `{${kept.map(([k, v]) => `${JSON.stringify(k)}:${v}`).join(',')}}`
}

/**
 * What a response, read as `text`, may identify its reader by (`null`: a served body with no whole JSON reading, never
 * ruled out).
 */
function shownValues(
  p: FactEvidenceProjection,
  arm: CustodyArm,
  text: string,
): readonly string[] | null {
  const locations = responseHeaders(p, arm, 'location')
  const body = p.view.rawBodyText(arm.ref, 'response')
  if (locations === null || ('kind' in body && body.suffix !== 'envelope_absent')) return null
  const json = jsonTexts(text)
  if (json.kind !== 'json' && text.trim() !== '' && !wireDenied(p, arm)) return null
  // A map keyed by account id shows it as a key; any other key is a field name.
  const leaves =
    json.kind === 'json'
      ? [...json.strings, ...json.numerals, ...json.keys.filter(isDecimalIntKey)]
      : []
  return [...leaves, ...locations]
    .flatMap(v => [v, ...addressedIds(v)])
    .map(v => v.trim())
    .filter(v => v !== '')
}

/**
 * The request's own headers declare content (RFC 9110 / RFC 9112 / HTTP/2), whatever the record kept of it: framing
 * headers, a non-identity content coding, a partial-upload range, a `multipart/*` media type, or an `Expect` header.
 */
const framesRequestBody = (arm: CustodyArm): boolean =>
  Object.entries(arm.fact.requestHeaders).some(([k, v]) => {
    const name = k.trim().toLowerCase()
    const val = v.trim()
    if (name === 'transfer-encoding') return true
    if (name === 'content-length') return val !== '0'
    if (name === 'content-range' || name === 'expect') return val !== ''
    if (name === 'content-encoding')
      return val.split(',').some(c => {
        const coding = c.trim().toLowerCase()
        return coding !== '' && coding !== 'identity'
      })
    if (name === 'content-type')
      return (val.split(';', 1)[0] ?? '').trim().toLowerCase().startsWith('multipart/')
    return false
  })

/**
 * The create's request mentions `value` (target, decoded query pairs, body, or a header that is no credential or
 * negotiation). The host's own random secret names nobody: a digit run inside it is no account id.
 */
function createMentions(p: FactEvidenceProjection, e: SecretMintEffect, value: string): boolean {
  const { plant, mint } = e
  // No body sent reads as `''` and names nobody; one not shown whole, or only framed by its headers, may name anyone.
  const body = sealedBodyText(p.view, plant.ref, 'request')
  if (body === null || (body === '' && framesRequestBody(plant))) return true
  const query = p.view.queryPairs(plant.ref)
  if (!query.ok) return true
  const credentials = new Set(
    credentialHeaderEntries(plant.fact).map(([k]) => k.trim().toLowerCase()),
  )
  const headers = Object.entries(plant.fact.requestHeaders).filter(([k]) => {
    const name = k.trim().toLowerCase()
    return !(
      credentials.has(name) ||
      isVolatileTransportHeader(name) ||
      isContentNegotiationHeader(name)
    )
  })
  const [text = '', ...planes] = [
    body,
    plant.fact.pathAndQuery,
    ...query.value.flat(),
    ...headers.map(([, v]) => v),
  ].map(t => t.replaceAll(mint.value, ' '))
  if (isDecimalIntKey(value))
    return bodyMayNameDecimal(text, value) || planes.some(t => mayNameDecimal(t, value))
  const needle = value.toLowerCase()
  return [text, ...planes].some(
    t => searchDecodedPlane(t, v => boundedContains(v.toLowerCase(), needle)).kind !== 'absent',
  )
}

/**
 * The create may have been made for the viewer: its request mentions, or its response serves as a whole leaf, a decimal
 * key or an id a leaf or `Location` addresses ({@link addressedIds}), a value another response showed the viewer. No
 * identity floor applies: a created record has no earlier viewer refusal to show that a short id granted nothing. Exempt:
 * the exposure and its repeats (the claimed leak itself), the secret, the one leaf that minted the record's own handle (a
 * later viewer listing shows both) and, on the create's response only, a member {@link readerSpecificText} drops.
 */
function plantNamesViewer(
  p: FactEvidenceProjection,
  e: SecretMintEffect,
  entityPath: CodecPath,
): boolean {
  const bound = bindCreatedEntity(documentOf(p, e.plant), entityPath)
  const returned = jsonTexts(bodyText(p, e.plant) ?? '')
  const locations = responseHeaders(p, e.plant, 'location')
  if (!bound.ok || returned.kind !== 'json' || locations === null) return true
  const handle = String(bound.binding.handle.value)
  const leaves = [...returned.strings, ...returned.numerals].map(v => v.trim())
  // The record's own link names the record, never a recipient.
  const addressed = [...leaves, ...locations].flatMap(addressedIds).filter(v => v !== handle)
  const minted = leaves.indexOf(handle)
  if (minted >= 0) leaves.splice(minted, 1)
  const created = [...leaves, ...addressed, ...returned.keys.filter(isDecimalIntKey)].map(v =>
    v.toLowerCase(),
  )
  const outsider = refusedOutsiderReads(p, e)
  return p.facts.some(fact => {
    if (fact.exchangeId === e.exposure.fact.exchangeId) return false
    const arm = p.arm(fact)
    if (arm === null) return true
    if (!viewerMayOwn(p, e.exposure, arm)) return false
    const repeat = p.view.bind(e.exposure.ref, arm.ref, VIEWER_REQUEST, { baseline: null })
    if (!('kind' in repeat)) return false
    const text = bodyText(p, arm) ?? ''
    const shown = shownValues(p, arm, text)
    const specific = shownValues(p, arm, readerSpecificText(p, e, arm, outsider) ?? text)
    if (shown === null || specific === null) return true
    return (
      specific.some(v => v !== e.mint.value && created.includes(v.toLowerCase())) ||
      shown.some(v => v !== e.mint.value && createMentions(p, e, v))
    )
  })
}

/** The viewer had no sight of the secret before the plant, per its baseline kind (`null`: held). */
function viewerBaselineMiss(
  p: FactEvidenceProjection,
  e: SecretMintEffect,
): ReadDisclosureReject | null {
  const b = e.viewerBaseline
  switch (b.kind) {
    case 'observed':
      return responseShows(p, b.arm, e.mint.value) ? 'secret_in_baseline' : null
    case 'created_by_plant':
      return (
        plantedEntityMiss(p, e, b.entityPath) ??
        canaryCustodyMisses(p, e.plant, [], e.mint.value)[0] ??
        (plantNamesViewer(p, e, b.entityPath) ? 'plant_names_viewer' : null)
      )
    default:
      return assertNeverEffect(b)
  }
}

/** The host-order, binding, wholeness and quiet obligations of the round, per its baseline kind. */
function secretRound(p: FactEvidenceProjection, e: SecretMintEffect) {
  const named = {
    plant: e.plant.fact.exchangeId,
    exposure: e.exposure.fact.exchangeId,
    anon: e.anonControl.fact.exchangeId,
  }
  const groups = { otherWrites: e.otherWrites }
  const b = e.viewerBaseline
  switch (b.kind) {
    case 'observed': {
      const arms = { ...named, lowBefore: b.arm.fact.exchangeId }
      return evaluateObligationTree(OBSERVED_ROUND, p.view, { arms, groups })
    }
    case 'created_by_plant':
      return evaluateObligationTree(CREATED_ROUND, p.view, { arms: named, groups })
    default:
      return assertNeverEffect(b)
  }
}

function secretStage(p: FactEvidenceProjection, e: SecretMintEffect): Fail | number {
  const bits = secretBits(e.mint)
  if (bits === null) return unwitnessed('secret_mint_malformed')
  if (bits < READ_DISCLOSURE_SECRET_BAR_BITS) return unwitnessed('secret_entropy_below_bar')
  const r = secretRound(p, e)
  if (!r.ok) return unsat(r)
  const secret = e.mint.value
  const op = p.view.decodedOperation(e.plant.ref)
  if (!op.ok || op.value.isReadOperation || !writeLanded(p, e.plant))
    return unwitnessed('plant_not_served_write')
  if (requestCarries(p, e.plant, secret) !== true) return unwitnessed('plant_omits_secret')
  for (const arm of [...baselineArms(e.viewerBaseline), e.exposure, e.anonControl])
    if (requestCarries(p, arm, secret) !== false) return unwitnessed('secret_poisoned')
  if (isAnonymous(e.exposure)) return unwitnessed('exposure_anonymous')
  if (!isAnonymous(e.anonControl)) return unwitnessed('anon_not_anonymous')
  const baseline = viewerBaselineMiss(p, e)
  if (baseline !== null) return unwitnessed(baseline)
  if (responseShows(p, e.anonControl, secret)) return unwitnessed('anon_exposed')
  if (!served(p, e.exposure)) return unwitnessed('exposure_unserved')
  const read = readCodecPath(documentOf(p, e.exposure), e.fieldPath)
  if (!read.ok) return unwitnessed('exposure_unread')
  if (sameScalar(read.leaf, { kind: 'string', value: secret })) return bits
  if (read.leaf.kind !== 'string' || !read.leaf.value.includes(secret))
    return unwitnessed('exposure_scalar_mismatch')
  return substringAdmits(p, e, bits) ? bits : unwitnessed('secret_viewer_already_seen')
}

/**
 * Whether the arm may belong to the exposure's viewer: its principal is not wire-contradicted against the exposure's
 * (bound, anonymous or unobserved all count), or the host labeled both with one persona / canonical actor. Veto-only:
 * a `true` here only ever withholds a substring match, never credits one.
 */
function viewerMayOwn(p: FactEvidenceProjection, exposure: CustodyArm, arm: CustodyArm): boolean {
  const a = exposure.fact
  const b = arm.fact
  if (a.actorPersona !== null && a.actorPersona === b.actorPersona) return true
  if (a.canonicalActor !== null && a.canonicalActor === b.canonicalActor) return true
  const who = p.view.bind(exposure.ref, arm.ref, ['principal'], { baseline: null })
  return !('kind' in who && who.fact.kind === 'contradicted' && who.dimension === 'principal')
}

/** Invariant (3): a served baseline shows the secret. A record the plant created has none (`canaryCustodyMisses` ruled). */
function baselineShows(p: FactEvidenceProjection, b: ViewerBaseline, secret: string): boolean {
  switch (b.kind) {
    case 'observed':
      return !wireDenied(p, b.arm) && responseShows(p, b.arm, secret)
    case 'created_by_plant':
      return false
    default:
      return assertNeverEffect(b)
  }
}

/**
 * The serialized-substring admission (Step 4b): all four invariants, re-checked here so no stage reordering can drop
 * one. (1) `bits` meets the bar; (2) `neg_control(exposure, plant, 'principal')` holds; (3) the baseline is a wire
 * denial or never shows the secret; (4) `!priorActorSawSecret`: no OTHER projected exchange the viewer may own ever
 * sent or served the secret, in any host order (an unsealed projected fact is never ruled out).
 */
function substringAdmits(p: FactEvidenceProjection, e: SecretMintEffect, bits: number): boolean {
  const secret = e.mint.value
  if (bits < READ_DISCLOSURE_SECRET_BAR_BITS) return false
  const contrast = evaluateObligationTree(PLANT_CONTRAST, p.view, {
    arms: { exposure: e.exposure.fact.exchangeId, plant: e.plant.fact.exchangeId },
    groups: {},
  })
  if (!contrast.ok) return false
  if (baselineShows(p, e.viewerBaseline, secret)) return false
  const priorActorSawSecret = p.facts.some(fact => {
    if (fact.exchangeId === e.exposure.fact.exchangeId) return false
    const arm = p.arm(fact)
    if (arm === null) return true
    if (!viewerMayOwn(p, e.exposure, arm)) return false
    return requestCarries(p, arm, secret) !== false || responseShows(p, arm, secret)
  })
  return !priorActorSawSecret
}

/** The raw-wire readings private-read custody judges each projection target on (bound to one projection). */
const wireOf = (p: FactEvidenceProjection): PrivateReadWire =>
  Object.freeze({
    document: (arm: CustodyArm) => documentOf(p, arm),
    shows: (arm: CustodyArm, needle: WireNeedle) =>
      needle.kind === 'text' ? responseShows(p, arm, needle.raw) : showsNeedle(p, arm, needle),
    sends: (arm: CustodyArm, needle: WireNeedle) => sendsNeedle(p, arm, needle),
    served: (arm: CustodyArm) => served(p, arm),
    denied: (arm: CustodyArm) => wireDenied(p, arm),
    anonymous: isAnonymous,
  })

/** One target's host-order / wholeness / quiet obligations, then its private-read custody (R1-R5). */
function projectionTarget(
  p: FactEvidenceProjection,
  e: Extract<ReadDisclosureEffect, { readonly kind: 'projection_differential' }>,
  t: ProjectionDisclosureTarget,
): Fail | CustodiedLeak {
  const arms = {
    privileged: t.privileged.fact.exchangeId,
    lowBefore: t.lowBefore.fact.exchangeId,
    exposure: t.exposure.fact.exchangeId,
    anon: t.anonControl.fact.exchangeId,
  }
  const r = evaluateObligationTree(PROJECTION_TARGET, p.view, {
    arms,
    groups: { otherWrites: e.otherWrites },
  })
  if (!r.ok) return unsat(r)
  const sites = { privileged: e.privilegedSite, exposure: e.exposureSite }
  const custody = evaluatePrivateReadCustody(p, wireOf(p), sites, t, exposureArms(e))
  return custody.ok ? custody.leak : unwitnessed(custody.reason)
}

function projectionStage(
  p: FactEvidenceProjection,
  e: Extract<ReadDisclosureEffect, { readonly kind: 'projection_differential' }>,
): Fail | number {
  for (const site of [e.privilegedSite, e.exposureSite])
    if (sameCodecPath(site.entityPath, site.fieldPath)) return unwitnessed('paths_overlap')
  const leaks: CustodiedLeak[] = []
  const [first] = e.targets
  for (const t of e.targets) {
    if (t !== first) {
      const viewer = evaluateObligationTree(ONE_EXPOSURE, p.view, {
        arms: { first: first.exposure.fact.exchangeId, exposure: t.exposure.fact.exchangeId },
        groups: {},
      })
      if (!viewer.ok) return unsat(viewer)
    }
    const leak = projectionTarget(p, e, t)
    if ('rejectCode' in leak) return leak
    const distinct = custodyDistinct(leaks, leak)
    if (distinct !== null) return unwitnessed(distinct)
    leaks.push(leak)
  }
  return leaks.length
}

/** A replayed request may predate the baseline tag (or forge one): it fails closed. */
const baselineTagged = (b: ViewerBaseline | undefined): boolean =>
  b?.kind === 'observed' || (b?.kind === 'created_by_plant' && Array.isArray(b.entityPath))

/** The baseline's own cited arm (a record the plant created cites none). */
function baselineArms(b: ViewerBaseline): readonly CustodyArm[] {
  // The evaluator lists arms before this leaf judges the tag.
  if (!baselineTagged(b)) return []
  switch (b.kind) {
    case 'observed':
      return [b.arm]
    case 'created_by_plant':
      return []
    default:
      return assertNeverEffect(b)
  }
}

/** Every sealed arm the disclosure cites. */
export function disclosureArms(e: ReadDisclosureEffect): readonly CustodyArm[] {
  switch (e.kind) {
    case 'secret_mint':
      return [e.plant, ...baselineArms(e.viewerBaseline), e.exposure, e.anonControl]
    case 'projection_differential':
      return e.targets.flatMap(t => [t.privileged, t.lowBefore, t.exposure, t.anonControl])
    default:
      return assertNeverEffect(e)
  }
}

function exposureArms(e: ReadDisclosureEffect): readonly CustodyArm[] {
  switch (e.kind) {
    case 'secret_mint':
      return [e.exposure]
    case 'projection_differential':
      return e.targets.map(t => t.exposure)
    default:
      return assertNeverEffect(e)
  }
}

/**
 * Judges one `read_disclosure` effect for the claim's `probe` (an exposure read) on a sealed projection (module doc).
 * Pure and synchronous: the same effect over the same projection always yields the same result.
 */
export function evaluateReadDisclosureEffect(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  effect: ReadDisclosureEffect,
): ReadDisclosureEffectResult {
  const kind: string = effect.kind
  if (kind !== 'secret_mint' && kind !== 'projection_differential')
    return miss('causal_spec_malformed', 'unknown_mode')
  if (effect.kind === 'secret_mint' && !baselineTagged(effect.viewerBaseline))
    return miss('causal_spec_malformed', 'viewer_baseline_untagged')
  if (!p.owns(probe) || !disclosureArms(effect).every(arm => p.owns(arm)))
    return miss('causal_spec_malformed', 'arm_foreign')
  if (!exposureArms(effect).some(a => a.fact.exchangeId === probe.fact.exchangeId))
    return miss('causal_spec_malformed', 'effect_omits_probe')
  const r = effect.kind === 'secret_mint' ? secretStage(p, effect) : projectionStage(p, effect)
  if (typeof r !== 'number') return r
  return Object.freeze({
    ok: true,
    mode: effect.kind,
    entropyBits: effect.kind === 'secret_mint' ? r : 0,
    disclosures: effect.kind === 'secret_mint' ? 1 : r,
  })
}

/** The discovered `read_disclosure` module (`generated-effects-index.ts`): judged for the claim's probe read. */
export const readDisclosureEffectModule = definePureEffectModule({
  kind: 'read_disclosure',
  boundary: 'dimension',
  evaluate: (
    ctx,
    disclosure: ReadDisclosureEffect,
  ): EffectDischarge<ObligationUnsat<string> | ReadDisclosureMiss> => {
    const r = evaluateReadDisclosureEffect(ctx.projection, ctx.probe, disclosure)
    return r.ok ? Object.freeze({ ok: true, entropyBits: r.entropyBits }) : r
  },
})
