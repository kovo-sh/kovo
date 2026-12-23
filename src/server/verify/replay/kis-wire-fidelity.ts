/**
 * KIS replay-fidelity primitives for `kis-sanitize.ts`: canary-shielded redaction that survives key-based value
 * overwrites, and declared `Content-Length` re-derivation so a sanitized body keeps the exact envelope completeness
 * (complete / truncated) the kernel's seal derived from the original wire body. Pure, idempotent, zero I/O.
 */
import type { HeaderBag } from '../../core/http/header-read.ts'
import type { WireHeadersLike } from '../../kernel/wire-leaves.ts'
import { redact, type NamedSecret } from '../../redact.ts'
import { BROKER_RESPONSE_BODY_HARD_MAX_BYTES } from '../../run-safety-budgets.ts'
import { BROKER_CUT_MARK_HEADER, carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'
import { digestStandInRuns } from './kis-digest-stand-ins.ts'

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

/** A redacted hunk that swallowed shields: each shield kept, each non-shield run of the hunk one placeholder. */
function rebuildHunk(deleted: string, live: number): string {
  if (shieldSpans(deleted, live).length === 0) return PLACEHOLDER
  let out = ''
  let cursor = 0
  for (const [s, e] of shieldSpans(deleted, live)) {
    if (s > cursor) out += PLACEHOLDER
    out += deleted.slice(s, e)
    cursor = e
  }
  return cursor < deleted.length ? `${out}${PLACEHOLDER}` : out
}

/**
 * Re-inserts shields a key-based redaction overwrote (`"secret":"<shield>"` -> `"secret":"[redacted]"`). Aligns the
 * redacted `output` against the shielded `input`: verbatim runs and `[redacted]` hunks. Every emitted char comes from
 * `output` or is a shield token, so no secret byte can leak; any inconsistent alignment (a hunk that is not a
 * placeholder, a shield straddling a hunk edge) yields `null` and the caller keeps `output` (canary lost: fail closed).
 */
function restoreOverwrittenShields(input: string, output: string, live: number): string | null {
  const spans = shieldSpans(input, live)
  if (shieldSpans(output, live).length === spans.length) return output
  const hunks: (readonly [number, number])[] = []
  let out = ''
  let i = 0
  let j = 0
  while (i < input.length || j < output.length) {
    const outPlaceholder = output.startsWith(PLACEHOLDER, j)
    if (outPlaceholder && input.startsWith(PLACEHOLDER, i)) {
      out += PLACEHOLDER
      i += PLACEHOLDER.length
      j += PLACEHOLDER.length
      continue
    }
    if (outPlaceholder) {
      const segStart = j + PLACEHOLDER.length
      const next = output.indexOf(PLACEHOLDER, segStart)
      const seg = output.slice(segStart, next < 0 ? output.length : next)
      if (next >= 0 && seg === '') return null
      const end =
        next < 0
          ? input.endsWith(seg)
            ? input.length - seg.length
            : -1
          : input.indexOf(seg, i + 1)
      if (end <= i) return null
      out += rebuildHunk(input.slice(i, end), live)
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
 * `redact()` with host-minted canaries and recorded digest stand-ins shielded (kernel evidence, never credentials: a
 * stand-in is the host's mark that a slot was hashed, never read), even as a secret key's value.
 */
export function redactKeepingCanaries(
  text: string,
  canaries: readonly string[],
  secrets: readonly NamedSecret[] = [],
): string {
  if (!text) return text
  const live = [...canaries, ...digestStandInRuns(text)].filter(
    c => c.length >= 8 && text.includes(c),
  )
  if (live.length === 0) return redact(text, secrets)
  let shielded = text
  live.forEach((c, i) => {
    shielded = shielded.split(c).join(shieldToken(i))
  })
  // A named-secret placeholder is not `[redacted]`, so a shield it overwrote fails alignment closed (canary lost).
  const redacted = redact(shielded, secrets)
  let out = restoreOverwrittenShields(shielded, redacted, live.length) ?? redacted
  live.forEach((c, i) => {
    out = out.split(shieldToken(i)).join(c)
  })
  return out
}

const utf8Bytes = (text: string): number => Buffer.byteLength(text, 'utf8')

/** UTF-8 bytes of a recorded text body, else of a base64 body (`null`: no body recorded). */
export function recordedBodyBytes(text: unknown, base64?: unknown): number | null {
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

/** The flat header record a KIS fact / causal ledger exchange carries. */
type KisHeaderRecord = NonNullable<HeaderBag>

/** {@link declaredLengthPatch} applied to a flat header record. */
export function syncHeaderRecordLength(
  headers: KisHeaderRecord,
  before: number | null,
  after: number | null,
  response: boolean,
): KisHeaderRecord {
  if (before === null || after === null) return headers
  const { contentLength, markCut } = declaredLengthPatch(headers, before, after, response)
  if (contentLength === null && !markCut) return headers
  const out = Object.fromEntries(
    Object.entries(headers).map(([k, v]) => [
      k,
      contentLength !== null && named(k, 'content-length') ? contentLength : v,
    ]),
  )
  return markCut ? { ...out, [BROKER_CUT_MARK_HEADER]: 'kis-sanitized' } : out
}

/** {@link declaredLengthPatch} applied to wire headers (multi-valued entries keep their arity). */
export function syncWireHeadersLength(
  headers: WireHeadersLike | null | undefined,
  before: number | null,
  after: number | null,
  response: boolean,
): WireHeadersLike | null | undefined {
  if (!headers || typeof headers !== 'object' || before === null || after === null) return headers
  const { contentLength, markCut } = declaredLengthPatch(headers, before, after, response)
  if (contentLength === null && !markCut) return headers
  const out = Object.fromEntries(
    Object.entries(headers).map(([k, v]): [string, HeaderValue] => [
      k,
      contentLength === null || !named(k, 'content-length')
        ? v
        : Array.isArray(v)
          ? v.map(() => contentLength)
          : contentLength,
    ]),
  )
  return markCut ? { ...out, [BROKER_CUT_MARK_HEADER]: 'kis-sanitized' } : out
}
