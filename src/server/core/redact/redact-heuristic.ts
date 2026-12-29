import {
  isTokenShaped,
  redactInlineCookiePairs,
  redactPemPrivateKeys,
  redactUrlPasswords,
  SECRET_QUERY_PARAM_RE,
  SENSITIVE_HTTP_HEADER_RE,
} from '../../../secret-redaction.ts'
import type { RedactedWireBody } from '../../../shared/brands.ts'
import { RESERVED_PROTO_KEYS } from '../js/proto-keys.ts'
import { redactHost } from './redact-host.ts'
import { compileSecretMatcher, type SecretMatcher } from './redact-matcher.ts'
import {
  BASIC_AUTH_TOKEN_RE,
  isSyntheticProbeSentinelKeyValue,
  isSyntheticProbeSentinelMatch,
  isSyntheticProbeSentinelValue,
  OPAQUE_V9_CAP_FOLLOWING_RE,
  OPAQUE_V9_CAP_HANDLE_QUOTED_RE,
  OPAQUE_V9_CAP_HANDLE_RE,
  OPAQUE_V9_CAP_HEADER_RE,
} from './redact-sentinel.ts'
import type { NamedSecret } from './redact-types.ts'

/**
 * Heuristic text / header / JSON redaction over the exact-secret matcher (split from `src/server/redact.ts`).
 * Sole minter of the Plane-2 `RedactedWireBody` brand: only text that finished `applyHeuristicRedaction` carries it.
 */

function replacePatternOnView(
  text: string,
  view: string,
  pattern: RegExp,
  renderReplacement: (match: RegExpExecArray, origText: string) => string,
): string {
  const re = redactHost().cloneRegExp(pattern)
  let match = re.exec(view)
  if (!match) return text
  const parts: string[] = []
  let cursor = 0
  while (match) {
    const start = match.index
    const end = start + match[0].length
    parts.push(text.slice(cursor, start), renderReplacement(match, text))
    cursor = end
    if (match[0].length === 0) re.lastIndex += 1
    match = re.exec(view)
  }
  parts.push(text.slice(cursor))
  return parts.join('')
}

export const MAX_REDACT_INPUT_BYTES = 4_194_304

/** Renders one matched run: its first `keep` characters stay, the rest is the secret. */
export type RenderHit = (match: string, keep: number, placeholder: string) => string

export const withPlaceholder: RenderHit = (match, keep, placeholder) =>
  match.slice(0, keep) + placeholder
const atEqualLength: RenderHit = (match, keep) =>
  match.slice(0, keep) + '*'.repeat(match.length - keep)

const PLACEHOLDER = '[redacted]'

/** Opaque v9 capability handles and the public anon probe sentinel are never secrets. */
const isOpaqueHandleOrSentinel = (value: string): boolean =>
  OPAQUE_V9_CAP_HANDLE_RE.test(value) ||
  value.startsWith('cap:hop_') ||
  isSyntheticProbeSentinelValue(value)

function applyHeuristicRedaction(
  text: string,
  render: RenderHit = withPlaceholder,
): RedactedWireBody {
  const whole = (match: string): string => render(match, 0, PLACEHOLDER)
  const { credentialPatterns, maskStructuredCapabilityTags, redactHeaderLineMatch } = redactHost()
  // Shorter than the smallest credential pattern: nothing to scrub, the text is already wire-safe.
  if (!text || text.length < 7) return text as RedactedWireBody
  let out = text
  out = out.replace(credentialPatterns[0]!, whole)
  if (out.includes('eyJ')) {
    out = out.replace(credentialPatterns[1]!, whole)
  }
  out = redactPemPrivateKeys(out, whole)
  out = redactUrlPasswords(out, password =>
    isOpaqueHandleOrSentinel(password) ? password : whole(password),
  )
  // Structured capability tags are masked from the heuristic header / key-value patterns; replacements always render from
  // the original text, so an unmasked view (no `cap:` tag present) behaves exactly like a plain `replace`.
  if (out.includes(':')) {
    out = replacePatternOnView(
      out,
      maskStructuredCapabilityTags(out),
      credentialPatterns[2]!,
      (m, orig) => {
        const origMatch = orig.slice(m.index, m.index + m[0].length)
        const colon = origMatch.indexOf(':')
        const hdrVal = colon >= 0 ? origMatch.slice(colon + 1).trim() : ''
        if (OPAQUE_V9_CAP_HEADER_RE.test(hdrVal)) return origMatch
        // A redacted line is a verbatim prefix of the match, then the placeholder.
        const line = redactHeaderLineMatch(origMatch)
        return line === origMatch
          ? line
          : render(origMatch, line.length - PLACEHOLDER.length, PLACEHOLDER)
      },
    )
    // The header-line pattern skips a name right after `"`, so quoted cookie headers in saved traffic are scrubbed here.
    out = redactInlineCookiePairs(out, (prefix, value) => whole(prefix + value))
  }
  out = out.replace(credentialPatterns[3]!, (m: string, index: number, orig: string) =>
    isSyntheticProbeSentinelMatch(orig, m, index) ? m : whole(m),
  )
  out = out.replace(BASIC_AUTH_TOKEN_RE, (m: string, value: string) =>
    isTokenShaped(value) ? whole(m) : m,
  )
  if (out.includes(':') || out.includes('=')) {
    out = replacePatternOnView(
      out,
      maskStructuredCapabilityTags(out),
      credentialPatterns[4]!,
      (m, orig) => {
        const origMatch = orig.slice(m.index, m.index + m[0].length)
        const following = orig.slice(m.index + m[0].length)
        const jsonPrefix = m[1]
        if (isSyntheticProbeSentinelKeyValue(origMatch, jsonPrefix, following)) return origMatch
        if (!jsonPrefix) {
          const sep = origMatch.search(/[:=]/)
          let kvVal = sep >= 0 ? origMatch.slice(sep + 1).trim() : ''
          if (
            kvVal.length >= 2 &&
            ((kvVal[0] === '"' && kvVal[kvVal.length - 1] === '"') ||
              (kvVal[0] === "'" && kvVal[kvVal.length - 1] === "'"))
          ) {
            kvVal = kvVal.slice(1, -1)
          }
          if (OPAQUE_V9_CAP_HANDLE_RE.test(kvVal)) return origMatch
          if (/^bearer$/i.test(kvVal) && OPAQUE_V9_CAP_FOLLOWING_RE.test(following))
            return origMatch
          return whole(origMatch)
        }
        const origPrefix = orig.slice(m.index, m.index + jsonPrefix.length)
        const origValue = orig.slice(m.index + jsonPrefix.length, m.index + m[0].length)
        if (OPAQUE_V9_CAP_HANDLE_QUOTED_RE.test(origValue)) return `${origPrefix}${origValue}`
        const preserved = m[2]
        return preserved !== undefined
          ? `${origPrefix}${preserved}`
          : render(origMatch, origPrefix.length, `"${PLACEHOLDER}"`)
      },
    )
  }
  return out as RedactedWireBody
}

/** The credential shapes alone, without the exact secrets, each hit written by `render`. */
export const redactCredentialShapes = (text: string, render: RenderHit): string =>
  applyHeuristicRedaction(text, render)

/**
 * Export-only scrub of signed-URL / secret query parameters (`X-Amz-Signature`, `X-Goog-Credential`, `sig`, `key`, …)
 * to `name=[redacted]`, keeping redaction placeholders, opaque v9 capability handles and the anon probe sentinel.
 *
 * Deliberately NOT part of write-time `redact()`: `recordExchange()` persists `broker_exchanges.response_body` through
 * `redact()`, and the `signed_url_mint` confirmation oracle must read the minted signature there to prove a real
 * cryptographic grant. Every user-facing / external surface goes through `redactForExport*` instead.
 */
export function redactSignedUrlQueryParams(
  text: string,
  render: RenderHit = withPlaceholder,
): string {
  if (!text || !text.includes('=')) return text
  return text.replace(
    SECRET_QUERY_PARAM_RE,
    (m: string, lead: string, name: string, value: string) =>
      value.startsWith('[') || isOpaqueHandleOrSentinel(value)
        ? m
        : render(m, `${lead}${name}=`.length, PLACEHOLDER),
  )
}

export function redactWithMatcher(text: string, matcher?: SecretMatcher): RedactedWireBody {
  return redactClippedWithMatcher(text, matcher, false)
}

/** `sourceClipped`: `text` was already cut from a longer source, so a secret cut at its end is masked (fail closed). */
function redactClippedWithMatcher(
  text: string,
  matcher: SecretMatcher | undefined,
  sourceClipped: boolean,
): RedactedWireBody {
  if (!text) return applyHeuristicRedaction(text)
  // Past the input ceiling the text is clipped before the exact match, so a secret cut by the clip is masked too.
  const overCeiling = text.length > MAX_REDACT_INPUT_BYTES
  const head = overCeiling ? text.slice(0, MAX_REDACT_INPUT_BYTES) : text
  const exact = matcher ? matcher.redactPreview(head, overCeiling || sourceClipped) : head
  return applyHeuristicRedaction(overCeiling ? `${exact}…[truncated]` : exact)
}

/**
 * Declared `string` (not `RedactedWireBody`) on purpose: callers that post-process the result (IAST pattern scrub,
 * kernel canary re-insertion) reassign it to plain text; brand-requiring sinks use `redactForExport` / the sanitizer.
 */
export function redact(text: string, secrets: readonly NamedSecret[] = []): string {
  if (!text) return text
  const matcher = secrets.length > 0 ? compileSecretMatcher(secrets, { minLength: 4 }) : undefined
  return redactWithMatcher(text, matcher)
}

/**
 * {@link redact} for text cut from a longer source before it reaches redaction (a capped wire body, a page-side
 * preview). `clipped` is required: when true, a secret straddling the cut is masked from its first visible char.
 */
export function redactClipped(
  text: string,
  secrets: readonly NamedSecret[],
  clipped: boolean,
): string {
  if (!text) return text
  const matcher = secrets.length > 0 ? compileSecretMatcher(secrets, { minLength: 4 }) : undefined
  return redactClippedWithMatcher(text, matcher, clipped)
}

/**
 * Equal-length twin of {@link redactClipped} for a byte view: the same exact and credential-shaped runs, overwritten with
 * `*`. `exactText` has only the exact secrets masked. Repeated until the redactor finds nothing more, so the result
 * passes a later redaction unchanged; each pass only adds `*`, which ends the loop. `null`: over the input ceiling or
 * the matcher's secret cap, where no result can be vouched for.
 */
export function maskSecretSpans(
  text: string,
  secrets: readonly NamedSecret[],
  clipped: boolean,
): { readonly text: string; readonly exactText: string } | null {
  if (text.length > MAX_REDACT_INPUT_BYTES) return null
  const exactText =
    secrets.length > 0 ? compileSecretMatcher(secrets, { minLength: 4 }).mask(text, clipped) : text
  if (exactText === null) return null
  let masked = exactText
  for (;;) {
    const next: string = applyHeuristicRedaction(masked, atEqualLength)
    if (next === masked) return { text: masked, exactText }
    masked = next
  }
}

/**
 * User-facing / external redaction (SARIF, v9 narratives & corroborated copy, proof display text): everything `redact()`
 * scrubs plus signed-URL query parameters. Never use on write-time evidence an oracle re-reads (see `redactSignedUrlQueryParams`).
 */
export function redactForExport(
  text: string,
  secrets: readonly NamedSecret[] = [],
): RedactedWireBody {
  const matcher = secrets.length > 0 ? compileSecretMatcher(secrets, { minLength: 4 }) : undefined
  // The signed-URL scrub only replaces query values inside already-redacted text, so the result stays Plane-2.
  return redactSignedUrlQueryParams(redactWithMatcher(text, matcher)) as RedactedWireBody
}

export function createSafeRedactedObject<T extends Record<string, unknown>>(
  source: Record<string, unknown>,
): T {
  if (Object.getPrototypeOf(source) === null) {
    return Object.create(null) as T
  }
  for (const key of Object.keys(source)) {
    if (RESERVED_PROTO_KEYS.has(key)) {
      return Object.create(null) as T
    }
  }
  return {} as T
}

export function defineSafeOwnProperty(
  target: Record<string, unknown>,
  key: string,
  value: unknown,
): void {
  Object.defineProperty(target, key, {
    value,
    enumerable: true,
    writable: true,
    configurable: true,
  })
}

export function redactHeaders(
  headers: Record<string, string | string[] | undefined>,
  secrets: readonly NamedSecret[] = [],
): Record<string, string> {
  const matcher = secrets.length > 0 ? compileSecretMatcher(secrets, { minLength: 4 }) : undefined
  const out = createSafeRedactedObject<Record<string, string>>(headers as Record<string, unknown>)
  for (const [key, rawValue] of Object.entries(headers)) {
    if (rawValue === undefined) continue
    const value = Array.isArray(rawValue) ? rawValue.join(', ') : String(rawValue)
    // C15-A: the fixed public synthetic probe sentinel on `Authorization` is not a secret; keep it verbatim so recorded
    // anon header-presence variants stay replayable. Every other value (and every other sensitive header) still redacts.
    const keepSentinel =
      /^authorization$/i.test(key) &&
      /^[ \t]*Bearer[ \t]/i.test(value) &&
      isSyntheticProbeSentinelValue(value)
    defineSafeOwnProperty(
      out,
      key,
      keepSentinel
        ? value
        : SENSITIVE_HTTP_HEADER_RE.test(key)
          ? '[redacted]'
          : redactWithMatcher(value, matcher),
    )
  }
  return out
}

/** One open container of a {@link scrubSensitiveSubtree} walk; `next` indexes `keys`. */
interface ScrubFrame {
  readonly source: object
  readonly out: object
  readonly keys: readonly string[]
  next: number
}

function openScrubFrame(source: object): ScrubFrame {
  return {
    source,
    out: Array.isArray(source)
      ? new Array<unknown>(source.length)
      : createSafeRedactedObject<Record<string, unknown>>(source as Record<string, unknown>),
    keys: Object.keys(source),
    next: 0,
  }
}

/**
 * Scrubs every scalar under a credential-named key: strings AND numeric literals (a numeric PIN/OTP is still a secret).
 * The walk keeps its own stack, so nesting depth never overflows the call stack; a cycle throws instead of never ending.
 */
export function scrubSensitiveSubtree(value: unknown): unknown {
  if (typeof value === 'string' || typeof value === 'number' || typeof value === 'bigint')
    return '[redacted]'
  if (value === null || typeof value !== 'object') return value
  const root = openScrubFrame(value)
  const stack = [root]
  const ancestors = new Set<object>([value])
  for (let frame = stack.at(-1); frame; frame = stack.at(-1)) {
    if (frame.next === frame.keys.length) {
      ancestors.delete(frame.source)
      stack.pop()
      continue
    }
    const key = frame.keys[frame.next++]!
    const item = (frame.source as Record<string, unknown>)[key]
    let scrubbed: unknown
    if (item !== null && typeof item === 'object') {
      if (ancestors.has(item)) throw new TypeError('cannot scrub a cyclic value')
      const child = openScrubFrame(item)
      ancestors.add(item)
      stack.push(child)
      scrubbed = child.out
    } else scrubbed = scrubSensitiveSubtree(item)
    defineSafeOwnProperty(frame.out as Record<string, unknown>, key, scrubbed)
  }
  return root.out
}

/** Per-key walk decision: recurse normally, omit the key, or keep a caller-scrubbed subtree verbatim. */
export type JsonSubtreeAction = 'walk' | 'drop' | { readonly value: unknown }

/** Per-pass scrubbers for one structural JSON walk (secret-only redaction, export policy, or the ZDR PII layer). */
export interface JsonLeafScrub {
  /** Scrubs a decoded string leaf AND every object key. */
  readonly text: (value: string) => string
  /** Scrubs the literal text of a number / boolean leaf; a changed literal becomes its redacted string. */
  readonly literal: (literal: string) => string
  /** PII-named key class (ZDR) whose scalar becomes `[pii:redacted]`; `null` when the pass has none. */
  readonly piiKey: RegExp | null
  /** Per-key override (e.g. verified SARIF fix code); credential-named keys always scrub. `null`: walk every key. */
  readonly subtree: ((key: string, value: unknown) => JsonSubtreeAction) | null
}

/**
 * Structural JSON redaction: every string leaf AND object key is scrubbed as decoded text, and a numeric/boolean
 * leaf whose literal text carries a needle becomes its redacted string. Redaction therefore never runs over
 * serialized JSON syntax, so a needle can never eat a quote/escape or replace a bare token (`true`, a number) with an
 * unquoted placeholder — the result always re-serializes to valid JSON. Prefer this over
 * `JSON.parse(redact(JSON.stringify(x)))`, which corrupts the document whenever a needle meets JSON syntax.
 */
export function redactJsonTree<T>(value: T, scrub: JsonLeafScrub): T {
  const { sensitiveCredentialKeyPattern } = redactHost()
  if (typeof value === 'string') return scrub.text(value) as unknown as T
  if (typeof value === 'number' || typeof value === 'boolean') {
    const literal = String(value)
    const scrubbed = scrub.literal(literal)
    return (scrubbed === literal ? value : scrubbed) as unknown as T
  }
  if (Array.isArray(value)) return value.map(item => redactJsonTree(item, scrub)) as unknown as T
  if (value && typeof value === 'object') {
    const src = value as Record<string, unknown>
    const out = createSafeRedactedObject<Record<string, unknown>>(src)
    for (const [k, v] of Object.entries(src)) {
      const action = scrub.subtree ? scrub.subtree(k, v) : 'walk'
      if (action === 'drop') continue
      defineSafeOwnProperty(
        out,
        scrub.text(k),
        sensitiveCredentialKeyPattern.test(k) || SENSITIVE_HTTP_HEADER_RE.test(k)
          ? scrubSensitiveSubtree(v)
          : action !== 'walk'
            ? action.value
            : scrub.piiKey?.test(k)
              ? typeof v === 'string' || typeof v === 'number'
                ? '[pii:redacted]'
                : scrubSensitiveSubtree(v)
              : redactJsonTree(v, scrub),
      )
    }
    return out as T
  }
  return value
}

/** Secret-only leaf scrubbers (`forExport` adds the signed-URL query-param scrub to every string). */
export function secretJsonScrub(
  secrets: readonly NamedSecret[],
  forExport: boolean,
): JsonLeafScrub {
  const matcher = secrets.length > 0 ? compileSecretMatcher(secrets, { minLength: 4 }) : undefined
  return {
    text: forExport
      ? text => redactSignedUrlQueryParams(redactWithMatcher(text, matcher))
      : text => redactWithMatcher(text, matcher),
    literal: literal => (matcher ? matcher.redact(literal) : literal),
    piiKey: null,
    subtree: null,
  }
}

export function redactJsonValue<T>(value: T, secrets: readonly NamedSecret[] = []): T {
  return redactJsonTree(value, secretJsonScrub(secrets, false))
}

/** `redactJsonValue` for user-facing / external JSON (adds the export-only signed-URL query-param scrub to every string). */
export function redactJsonValueForExport<T>(value: T, secrets: readonly NamedSecret[] = []): T {
  return redactJsonTree(value, secretJsonScrub(secrets, true))
}

/**
 * Value-shape redaction of the display-only free text on a persisted agent-script proof row
 * (`receipt.verification.{reason,observed,expected}`, `receipt.receipt.claimedDelta`). Replay-critical fields
 * (targets, exchange ids, proof patterns, the compiled Verify Fix predicate) are intentionally never rewritten:
 * they carry persona placeholders, not raw secrets, and re-verification replays them verbatim.
 */
export function redactProofReceiptDisplayText<T extends { receipt?: unknown } | null | undefined>(
  proof: T,
): T {
  const row = proof?.receipt
  if (!row || typeof row !== 'object') return proof
  const { verification, receipt } = row as {
    verification?: Record<string, unknown>
    receipt?: Record<string, unknown>
  }
  const scrub = (
    rec: Record<string, unknown> | undefined,
    keys: readonly string[],
  ): Record<string, unknown> | undefined => {
    if (!rec || typeof rec !== 'object') return rec
    return Object.fromEntries(
      Object.entries(rec).map(([k, v]) => [
        k,
        typeof v === 'string' && keys.includes(k) ? redactForExport(v) : v,
      ]),
    )
  }
  return {
    ...proof,
    receipt: {
      ...(row as Record<string, unknown>),
      ...(verification
        ? { verification: scrub(verification, ['reason', 'observed', 'expected']) }
        : {}),
      ...(receipt ? { receipt: scrub(receipt, ['claimedDelta']) } : {}),
    },
  } as T
}
