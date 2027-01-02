/**
 * KIS replay-fidelity primitives for `kis-sanitize.ts`: canary-shielded redaction that survives key-based value
 * overwrites, and declared `Content-Length` re-derivation so a sanitized body keeps the exact envelope completeness
 * (complete / truncated) the kernel's seal derived from the original wire body.
 *
 * Binary custody (W0-A) is never rewritten: redacting a secret inside a ZIP / PDF breaks its CRCs / offsets, and a secret
 * inside a deflated member is invisible to a scan of the raw bytes. The detector reads a byte-exact Latin-1 view of the
 * raw bytes AND of every ZIP / gzip / tar member (`archive-member-bytes.ts`, nested archives included); any hit, or any
 * archive it cannot fully open, withholds the bytes; the broker's equal-length mask is no hit. Pure, idempotent, zero I/O.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { archiveMemberBytes } from '../../core/http/archive-member-bytes.ts'
import type { WireHeadersLike } from '../../kernel/wire-leaves.ts'
import { redact, redactExactValues, type NamedSecret } from '../../redact.ts'
import {
  BROKER_RESPONSE_BODY_HARD_MAX_BYTES,
  KIS_ARCHIVE_MEMBER_INFLATE_MAX_BYTES,
  KIS_SECRET_SCAN_OVERLAP_BYTES,
  KIS_SECRET_SCAN_WINDOW_BYTES,
} from '../../run-safety-budgets.ts'
import { BROKER_CUT_MARK_HEADER, carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'
import { mintWireSpellings } from '../coding-prove/prove-handle-subst.ts'
import type { KernelInputSnapshotV1 } from './kernel-input-snapshot.ts'
import { causalCapsuleShieldStrings } from './kis-causal-canaries.ts'
import { isBareLabel } from './kis-scrubbed-tokens.ts'
import { DIRECT_TEXT_WORK, type KisTextWork } from './kis-text-work.ts'

const PLACEHOLDER = '[redacted]'

const shieldToken = (i: number): string => `KISCANARYSHIELD${i}X`
// @syntactic-regex: canary `shieldToken()` — host-minted shield-token grammar (its exact inverse), not semantic
const SHIELD_RE = /KISCANARYSHIELD(\d+)X/g

/** `[start, end)` spans of live shield tokens in `text`. */
function shieldSpans(text: string, live: number): (readonly [number, number])[] {
  // @syntactic-regex: canary `SHIELD_RE` — host-minted shield-token grammar
  return [...text.matchAll(SHIELD_RE)]
    .filter(m => Number(m[1]) < live)
    .map(m => [m.index, m.index + m[0].length] as const)
}

/**
 * What becomes of the bare label (`token=`) of a shielded value. `kept`: free text, where it holds no secret. `cut`: a plane
 * of `name=value` pairs, whose own seal alone decides which name stays (one that did not decode live must not on replay).
 */
export type ShieldedLabels = 'kept' | 'cut'

/** A redacted hunk that swallowed shields: each shield kept, each other run one placeholder, but for a `kept` label. */
function rebuildHunk(deleted: string, live: number, labels: ShieldedLabels): string {
  if (shieldSpans(deleted, live).length === 0) return PLACEHOLDER
  const kept = (run: string): string => (labels === 'kept' && isBareLabel(run) ? run : PLACEHOLDER)
  let out = ''
  let cursor = 0
  for (const [s, e] of shieldSpans(deleted, live)) {
    if (s > cursor) out += kept(deleted.slice(cursor, s))
    out += deleted.slice(s, e)
    cursor = e
  }
  return cursor < deleted.length ? `${out}${kept(deleted.slice(cursor))}` : out
}

/** The placeholder `text` spells at `at` (the longest one, so no placeholder is read as a shorter prefix of it). */
const placeholderAt = (
  text: string,
  at: number,
  placeholders: readonly string[],
): string | undefined => placeholders.find(p => text.startsWith(p, at))

/** The first index at or after `from` where `text` spells any placeholder (`-1`: none). */
function nextPlaceholder(text: string, from: number, placeholders: readonly string[]): number {
  const hits = placeholders.map(p => text.indexOf(p, from)).filter(i => i >= 0)
  return hits.length === 0 ? -1 : Math.min(...hits)
}

/**
 * Re-inserts shields a key-based redaction overwrote (`"secret":"<shield>"` -> `"secret":"[redacted]"`). Aligns the
 * redacted `output` against the shielded `input`: verbatim runs, `[redacted]` hunks and named-secret hunks (`named`: the
 * placeholders of the exact secrets, kept as written). Every emitted char comes from `output` or is a shield token, so no
 * secret byte can leak; any inconsistent alignment (a hunk that is not a placeholder, a shield straddling a hunk edge or
 * touching a named-secret hunk) yields `null` and the caller keeps `output` (canary lost: fail closed).
 */
function restoreOverwrittenShields(
  input: string,
  output: string,
  live: number,
  named: readonly string[],
  labels: ShieldedLabels,
): string | null {
  const spans = shieldSpans(input, live)
  if (shieldSpans(output, live).length === spans.length) return output
  const placeholders = [...new Set([PLACEHOLDER, ...named])].sort((a, b) => b.length - a.length)
  const hunks: (readonly [number, number])[] = []
  let out = ''
  let i = 0
  let j = 0
  while (i < input.length || j < output.length) {
    const placeholder = placeholderAt(output, j, placeholders)
    if (placeholder !== undefined && input.startsWith(placeholder, i)) {
      out += placeholder
      i += placeholder.length
      j += placeholder.length
      continue
    }
    if (placeholder !== undefined) {
      const segStart = j + placeholder.length
      const next = nextPlaceholder(output, segStart, placeholders)
      const seg = output.slice(segStart, next < 0 ? output.length : next)
      if (next >= 0 && seg === '') return null
      const end =
        next < 0
          ? input.endsWith(seg)
            ? input.length - seg.length
            : -1
          : input.indexOf(seg, i + 1)
      if (end <= i) return null
      if (placeholder === PLACEHOLDER) out += rebuildHunk(input.slice(i, end), live, labels)
      else if (spans.some(([s, e]) => s < end && e > i)) return null
      else out += placeholder
      hunks.push([i, end])
      i = end
      j = segStart
      continue
    }
    if (i >= input.length || j >= output.length || input[i] !== output[j]) return null
    out += output[j]
    i++
    j++
  }
  const straddles = spans.some(([s, e]) =>
    hunks.some(([a, b]) => s < b && e > a && (s < a || e > b)),
  )
  return straddles ? null : out
}

/**
 * Every host-minted value redaction must keep verbatim in a capsule: its canary records, the claims' own canaries and
 * marker, a header contract's canary origin and a causal request's own shielded values, each in every wire spelling (the kernel's leaf readers decode `%XX`).
 */
export function capsuleShieldedCanariesOf(
  s: Pick<KernelInputSnapshotV1, 'canaries' | 'claims' | 'headerContract' | 'causal'>,
): readonly string[] {
  const { victimCanary, mutationCanary, readbackMarker } = s.claims
  const minted = [
    ...s.canaries.map(c => c.value),
    victimCanary,
    mutationCanary,
    readbackMarker,
    s.headerContract?.canaryOrigin,
    ...(s.causal === undefined ? [] : causalCapsuleShieldStrings(s.causal)),
  ].filter((v): v is string => typeof v === 'string' && v !== '')
  return [...new Set(minted.flatMap(mintWireSpellings))]
}

/** Whether a minted value is long enough to keep wherever it is spelled (a shorter one can occur by chance). */
export const isShieldableMint = (canary: string): boolean => canary.length >= 8

/**
 * `redact()` with host-minted canaries, recorded digest stand-ins and already sealed values shielded (kernel evidence,
 * never credentials: a stand-in is the host's mark that a slot was hashed, never read), even as a secret key's value.
 */
export function redactKeepingCanaries(
  text: string,
  canaries: readonly string[],
  secrets: readonly NamedSecret[] = [],
  texts: KisTextWork = DIRECT_TEXT_WORK,
  labels: ShieldedLabels = 'cut',
): string {
  if (!text) return text
  // A shield inside a named secret would hide that secret from its exact match: only a value the named secrets leave
  // whole is shielded (an overlapping one is redacted with the secret: fail closed).
  const exact = redactExactValues(text, secrets)
  const occurrences = (t: string, c: string): number => t.split(c).length
  const scrub = (t: string): string => (secrets.length === 0 ? texts.redact(t) : redact(t, secrets))
  const live = [...new Set([...canaries, ...texts.keptRuns(text)])].filter(
    c => isShieldableMint(c) && text.includes(c) && occurrences(exact, c) === occurrences(text, c),
  )
  if (live.length === 0) return scrub(text)
  let shielded = text
  live.forEach((c, i) => {
    shielded = shielded.split(c).join(shieldToken(i))
  })
  const redacted = scrub(shielded)
  const named = secrets.map(s => s.placeholder).filter(p => p !== '')
  let out = restoreOverwrittenShields(shielded, redacted, live.length, named, labels) ?? redacted
  live.forEach((c, i) => {
    out = out.split(shieldToken(i)).join(c)
  })
  return out
}

/** The persisted binary custody fields of one KIS wire exchange. */
export interface KisBinaryCustody {
  readonly responseBodyBase64: string
  readonly responseBodyTruncated: boolean
}

/** `withheld` custody: zero bytes held, flagged as a cut prefix (`decodeWireBodyCustody` -> `withheld`). */
const WITHHELD: KisBinaryCustody = Object.freeze({
  responseBodyBase64: '',
  responseBodyTruncated: true,
})

/** What a custody scan found: only `clean` bytes may persist. A size limit is never reported as a secret. */
export type BinarySecretScanResult =
  | { readonly kind: 'clean' }
  | { readonly kind: 'secret' }
  | { readonly kind: 'unscannable'; readonly reason: string }
const CLEAN: BinarySecretScanResult = Object.freeze({ kind: 'clean' })

/** `redact()`'s own clip mark: U+2026 never occurs in a Latin-1 view, so it proves the text was cut, not matched. */
const CLIP_MARK = '\u2026'
/** `name=****`, `"name": "****"`: a field whose whole value is the broker's equal-length mask (`*`), so no secret. */
const MASKED_FIELD_RE =
  // @syntactic-regex: redaction broker equal-length mask under a `name=value` or quoted JSON field
  /(?<![\w-])(["']?)[A-Za-z][\w-]*\1\s*(?:=\s*(["']?)\*+\2|:\s*(["'])\*+\3)(?=[\s\p{Cc}&,;}"']|$)/gu
/** `Name: ****` to the end of its line, after an optional auth scheme. */
const MASKED_LINE_RE =
  // @syntactic-regex: redaction broker equal-length mask as a whole RFC 9110 field line
  /(?<![\w-])[A-Za-z][\w-]*[ \t]*:[ \t]*(?:(?:Bearer|Basic|Token)[ \t]+)?\*+(?=[\p{Cc}"]|$)/giu

/** `text` with every wholly masked field blanked, its name included: what is left is all a scan has to judge. */
const withoutMaskedFields = (text: string): string => {
  const blank = (m: string): string => '*'.repeat(m.length)
  // @syntactic-regex: redaction `MASKED_FIELD_RE` / `MASKED_LINE_RE`
  return text.replace(MASKED_FIELD_RE, blank).replace(MASKED_LINE_RE, blank)
}

function scanWindow(
  text: string,
  keep: readonly string[],
  texts: KisTextWork,
): BinarySecretScanResult {
  const redacted = redactKeepingCanaries(text, keep, [], texts)
  if (redacted === text) return CLEAN
  if (redacted.includes(CLIP_MARK)) return { kind: 'unscannable', reason: 'scan_window_clipped' }
  const unmasked = text.includes('*') ? withoutMaskedFields(text) : text
  return unmasked !== text && redactKeepingCanaries(unmasked, keep, [], texts) === unmasked
    ? CLEAN
    : { kind: 'secret' }
}

/**
 * One view in overlapping windows, each below the redactor's input ceiling. A hit that disappears when the window ends
 * half an overlap earlier was made by the cut (half a canary, half a literal) or lies whole in the next window, which
 * then reports it.
 */
function scanView(
  view: Uint8Array,
  keep: readonly string[],
  texts: KisTextWork,
): BinarySecretScanResult {
  const text = Buffer.from(view.buffer, view.byteOffset, view.byteLength).toString('latin1')
  const overlap = KIS_SECRET_SCAN_OVERLAP_BYTES
  for (let at = 0; ; at += KIS_SECRET_SCAN_WINDOW_BYTES - overlap) {
    const end = at + KIS_SECRET_SCAN_WINDOW_BYTES
    const isLast = end >= text.length
    const found = scanWindow(text.slice(at, end), keep, texts)
    const settled =
      found.kind === 'clean' || isLast
        ? found
        : scanWindow(text.slice(at, end - overlap / 2), keep, texts)
    if (settled.kind !== 'clean' || isLast) return settled
  }
}

/**
 * Whether `bytes` may persist verbatim: `clean` when neither the raw bytes nor any (nested) archive member carries a
 * secret and every archive they open as was read whole. Anything else is withheld, never rewritten.
 */
export function scanKisBytes(
  bytes: Uint8Array,
  keep: readonly string[],
  texts: KisTextWork = DIRECT_TEXT_WORK,
): BinarySecretScanResult {
  const raw = scanView(bytes, keep, texts)
  if (raw.kind !== 'clean') return raw
  const members = archiveMemberBytes(bytes, KIS_ARCHIVE_MEMBER_INFLATE_MAX_BYTES)
  if (members.kind === 'unscannable') return { kind: 'unscannable', reason: 'archive_unreadable' }
  for (const view of members.views) {
    const member = scanView(view, keep, texts)
    if (member.kind !== 'clean') return member
  }
  return CLEAN
}

/**
 * Sanitized binary custody: byte-identical when {@link scanKisBytes} reads them `clean`, else `withheld` (so is a custody without
 * its boolean cut flag). A recorded cut prefix stays cut either way.
 */
export function sanitizeKisBinaryCustody(
  base64: string,
  truncated: unknown,
  keep: readonly string[],
  scan: (bytes: Uint8Array) => BinarySecretScanResult = bytes => scanKisBytes(bytes, keep),
): KisBinaryCustody {
  if (typeof truncated !== 'boolean') return WITHHELD
  const found = scan(Buffer.from(base64, 'base64'))
  switch (found.kind) {
    case 'clean':
      return { responseBodyBase64: base64, responseBodyTruncated: truncated }
    case 'secret':
    case 'unscannable':
      return WITHHELD
    default:
      return assertNever(found, 'BinarySecretScanResult')
  }
}

/** Every JSON string token in order; a member name also takes its `:` and, when that is a string or number, its value. */
// @syntactic-regex: wire-grammar JSON (RFC 8259 §7 string tokens, §6 numbers, §4 name separator)
const JSON_STRING_TOKEN_RE =
  /"([^"\\]*(?:\\.[^"\\]*)*)"(?:(\s*:\s*)(?:"([^"\\]*(?:\\.[^"\\]*)*)"|(-?\d[\d.eE+-]*))?)?/g

/** One recorded text body's rewrites (`null`: keep the bytes as recorded). */
export interface BodyTextSeal {
  /** A named field's value (a JSON number arrives as the number it decodes to). */
  readonly field: (name: string, value: string | number) => string | null
  /** A JSON string that `field` left as recorded, or that no member names. */
  readonly leaf: (value: string) => string
}

/** Whether the whole text is one JSON document. */
export const isJsonText = DIRECT_TEXT_WORK.isJson

/**
 * A recorded JSON document ({@link isJsonText}) with each field `seal` rewrites replaced in place, every other byte
 * verbatim: its strings and named numbers, never a member name.
 */
export function sealJsonTextFields(text: string, seal: BodyTextSeal): string {
  const decoded = (raw: string): string =>
    raw.includes('\\') ? (JSON.parse(`"${raw}"`) as string) : raw
  const leaf = (raw: string): string => {
    const value = decoded(raw)
    const sealed = seal.leaf(value)
    return sealed === value ? `"${raw}"` : JSON.stringify(sealed)
  }
  return text.replace(
    // @syntactic-regex: wire-grammar JSON
    JSON_STRING_TOKEN_RE,
    (token: string, name: string, colon?: string, value?: string, number?: string) => {
      if (colon === undefined) return leaf(name)
      const recorded =
        value !== undefined ? decoded(value) : number !== undefined ? Number(number) : null
      if (recorded === null) return token
      const sealed = seal.field(decoded(name), recorded)
      if (sealed !== null && sealed !== recorded)
        return `"${name}"${colon}${JSON.stringify(sealed)}`
      return value === undefined ? token : `"${name}"${colon}${leaf(value)}`
    },
  )
}

/** The raw `"name":"value"` members of a JSON text whose name `named` accepts, each exactly as spelled. */
export const jsonStringMembers = (json: string, named: (name: string) => boolean): string[] =>
  // @syntactic-regex: wire-grammar JSON
  [...json.matchAll(JSON_STRING_TOKEN_RE)].flatMap(([token, name, , value]) =>
    value !== undefined && named(JSON.parse(`"${name}"`) as string) ? [token] : [],
  )

const utf8Bytes = (text: string): number => Buffer.byteLength(text, 'utf8')

/** UTF-8 bytes of a recorded text body, else of a base64 body (`null`: no body recorded). */
function recordedBodyBytes({ text, base64 }: RecordedBodyPlanes): number | null {
  if (typeof text === 'string') return utf8Bytes(text)
  return typeof base64 === 'string' ? Buffer.from(base64, 'base64').length : null
}

type HeaderValue = WireHeadersLike[string]
interface DeclaredLengthPatch {
  /** The re-derived `Content-Length` (`null`: keep every declaration verbatim). */
  readonly contentLength: string | null
  /** The body crossed below the broker capture ceiling: add the broker's reserved cut marker (fail closed). */
  readonly markCut: boolean
}
const named = (name: string, target: string): boolean => name.trim().toLowerCase() === target
const valuesOf = (v: HeaderValue): readonly string[] =>
  typeof v === 'string' ? [v] : Array.isArray(v) ? v.filter(x => typeof x === 'string') : []

/**
 * Keeps the seal's envelope completeness invariant across sanitization: one consistent decimal `Content-Length` on an
 * identity-coded body is shifted by the sanitized byte delta, so a complete body (declared == wire) stays complete and a
 * cut body keeps its exact byte deficit (never un-truncated). A declaration the seal already reads as a mismatch (repeated
 * and differing, non-decimal) or a content-coded body (length counts encoded bytes) stays verbatim.
 */
function declaredLengthPatch(
  headers: WireHeadersLike,
  before: number,
  after: number,
  response: boolean,
): DeclaredLengthPatch {
  const entries = Object.entries(headers)
  const markCut =
    response &&
    before >= BROKER_RESPONSE_BODY_HARD_MAX_BYTES &&
    after < BROKER_RESPONSE_BODY_HARD_MAX_BYTES &&
    !carriesBrokerCutMark(headers)
  const coded = entries
    .filter(([k]) => named(k, 'content-encoding'))
    .flatMap(([, v]) => valuesOf(v).flatMap(x => x.split(',').map(c => c.trim().toLowerCase())))
    .some(c => c !== '' && c !== 'identity')
  const lengths = entries
    .filter(([k]) => named(k, 'content-length'))
    .flatMap(([, v]) => valuesOf(v))
  const first = lengths[0]?.trim()
  if (before === after || coded || first === undefined) return { contentLength: null, markCut }
  // @syntactic-regex: rfc RFC 9110 §8.6 Content-Length = 1*DIGIT
  if (lengths.some(v => v.trim() !== first) || !/^\d+$/.test(first))
    return { contentLength: null, markCut }
  const declared = Number(first)
  if (!Number.isSafeInteger(declared)) return { contentLength: null, markCut }
  const shifted = declared + (after - before)
  // A body longer than declared that shrank past zero keeps a (mirrored) mismatch: still read as cut.
  return { contentLength: String(shifted >= 0 ? shifted : after + (before - declared)), markCut }
}

/** One recorded body: its text, else its base64 bytes. */
export interface RecordedBodyPlanes {
  readonly text: unknown
  readonly base64?: unknown
}

/** {@link declaredLengthPatch} applied to recorded headers (multi-valued entries keep their arity). */
export function syncDeclaredLength(
  headers: WireHeadersLike,
  recorded: RecordedBodyPlanes,
  sealed: RecordedBodyPlanes,
  response: boolean,
): WireHeadersLike {
  // The same bytes have the same length: nothing to measure.
  if (recorded.text === sealed.text && recorded.base64 === sealed.base64) return headers
  const before = recordedBodyBytes(recorded)
  const after = recordedBodyBytes(sealed)
  if (before === null || after === null) return headers
  const { contentLength, markCut } = declaredLengthPatch(headers, before, after, response)
  if (contentLength === null && !markCut) return headers
  const out = Object.fromEntries(
    Object.entries(headers).map(([k, v]): [string, HeaderValue] => [
      k,
      contentLength === null || !named(k, 'content-length')
        ? v
        : Array.isArray(v)
          ? v.map(x => (typeof x === 'string' ? contentLength : x))
          : typeof v === 'string'
            ? contentLength
            : v,
    ]),
  )
  return markCut ? { ...out, [BROKER_CUT_MARK_HEADER]: 'kis-sanitized' } : out
}
