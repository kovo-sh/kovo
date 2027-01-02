import { createHash } from 'node:crypto'
import { findPemPrivateKeySpans } from '../../../secret-redaction.ts'
import { REDACT_SCAN_BUDGETS } from '../budgets/run-safety-budgets-redact.ts'
import { decodeRefs } from './redact-char-refs.ts'
import { redactHost } from './redact-host.ts'
import { compileSecretMatcher, type SecretMatcher } from './redact-matcher.ts'
import {
  isSyntheticProbeSentinelValue,
  OPAQUE_V9_CAP_HANDLE_RE,
  OPAQUE_V9_CAP_HEADER_RE,
} from './redact-sentinel.ts'
import type {
  NamedSecret,
  SecretMatch,
  SecretMatchKind,
  SecretScanOptions,
} from './redact-types.ts'
import { getCachedEncodingVariants } from './redact-variants.ts'

/** Structural secret-shape scanning that emits only redacted fingerprints (split from `src/server/redact.ts`). */

const {
  maxBodyScanBytes: MAX_BODY_SCAN_BYTES,
  defaultMaxMatches,
  defaultMaxCountPerMatch,
  maxScannedMatchLength,
  maxJsonBodyScanBytes,
  maxJsonNodes,
  maxJsonDepth,
  maxFieldPathLength,
  maxHeaderScanLength,
} = REDACT_SCAN_BUDGETS

/**
 * Visits every credential-descriptor hit in `text` with its extracted raw value. Capability-tag masking only hides
 * structured tags from the heuristic patterns; hits are always sliced from the original text (identical when unmasked).
 * Stops early when `visit` returns true.
 */
function forEachCredentialHit(
  text: string,
  visit: (kind: SecretMatchKind, raw: string) => boolean | void,
): void {
  const { cloneRegExp, credentialDescriptors, maskStructuredCapabilityTags } = redactHost()
  let maskedView: string | undefined
  for (const descriptor of credentialDescriptors) {
    const view = descriptor.maskCapabilityTags
      ? (maskedView ??= maskStructuredCapabilityTags(text))
      : text
    for (const match of view.matchAll(cloneRegExp(descriptor.pattern))) {
      const origMatch = text.slice(match.index, match.index + match[0].length)
      const raw = descriptor.extract ? descriptor.extract(origMatch) : origMatch
      if (raw && raw.length >= descriptor.minValueLength && visit(descriptor.kind, raw) === true)
        return
    }
  }
}

/** True when the text itself contains a redactable credential shape (used to keep field paths clean). */
function containsSecretShape(text: string): boolean {
  if (!text) return false
  if (findPemPrivateKeySpans(text, 1).length > 0) return true
  let found = false
  forEachCredentialHit(text, () => (found = true))
  return found
}

/** Stable fingerprint used by verifiers to compare against a locally held secret. */
export function sha256Prefix(value: string): string {
  const bounded =
    value.length > maxScannedMatchLength ? value.slice(0, maxScannedMatchLength) : value
  return createHash('sha256').update(bounded, 'utf8').digest('hex').slice(0, 12)
}

interface CompiledScanContext {
  matcher: SecretMatcher
  fingerprints: readonly string[]
  variantsBySecret: ReadonlyArray<readonly string[]>
}

function buildScanContext(secrets: readonly NamedSecret[]): CompiledScanContext | null {
  const { MAX_SECRET_VARIANT_INPUT_CHARS } = redactHost()
  if (secrets.length === 0) return null
  const matcher = compileSecretMatcher(secrets, { minLength: 4 })
  if (matcher.secretCount === 0) return null
  const fingerprints = matcher.dedupedSecrets.map(s => sha256Prefix(s.value))
  const variantsBySecret = matcher.dedupedSecrets.map(s =>
    s.value.length > MAX_SECRET_VARIANT_INPUT_CHARS
      ? [s.value]
      : getCachedEncodingVariants(s.value, 4),
  )
  return { matcher, fingerprints, variantsBySecret }
}

interface BodySecretScanOptions extends SecretScanOptions {
  /**
   * Caller-attested secret-bearing JSON keys beyond the host credential-key grammar: string leaves under a matching key
   * are fingerprinted as `key_value` at their own path (JSON walk only).
   */
  secretLeafKey?: (key: string) => boolean
}

/**
 * Scans a pre-redaction text body for secret-shaped values and registered named secrets,
 * returning redacted structural metadata only. Call this before `redact()`; the original
 * string is never mutated and never returned.
 */
export function scanSecrets(text: string, options: BodySecretScanOptions = {}): SecretMatch[] {
  if (!text) return []
  const boundedText = text.length > MAX_BODY_SCAN_BYTES ? text.slice(0, MAX_BODY_SCAN_BYTES) : text
  const acc = new MatchAccumulator(
    options.maxMatches ?? defaultMaxMatches,
    options.maxCountPerMatch ?? defaultMaxCountPerMatch,
  )
  const named = options.secrets ?? []
  const scanCtx = buildScanContext(named)
  const leaves = options.jsonPaths === false ? null : tryJsonStringLeaves(boundedText)
  if (leaves) {
    const { sensitiveCredentialKeyPattern } = redactHost()
    for (const leaf of leaves) {
      scanRegion(acc, leaf.text, leaf.path, named, scanCtx)
      // A string leaf under a credential-named key (the key grammar `redactJsonValue` scrubs, plus any caller-attested
      // secret key) is a `key_value` disclosure at its own path, unless a sharper kind already fingerprinted it.
      if (!leaf.key || !isSecretLeafValue(leaf.text)) continue
      if (!sensitiveCredentialKeyPattern.test(leaf.key) && !options.secretLeafKey?.(leaf.key))
        continue
      const fingerprint = sha256Prefix(leaf.text)
      if (!acc.fingerprints().has(fingerprint))
        acc.add('key_value', fingerprint, safeMetadataPathOrGeneric(leaf.path, named))
    }
    // Whole-body pass only fills in shapes that JSON leaves could not attribute
    // (e.g. a PEM block spanning string boundaries, or malformed JSON).
    scanRegion(acc, boundedText, 'body', named, scanCtx, acc.fingerprints())
    return acc.list()
  }
  scanRegion(acc, boundedText, 'body', named, scanCtx)
  return acc.list()
}

/** Same structural scan for response headers (pass the pre-redaction header map). */
export function scanSecretHeaders(
  headers: Record<string, string | string[] | undefined>,
  options: SecretScanOptions = {},
): SecretMatch[] {
  const acc = new MatchAccumulator(
    options.maxMatches ?? defaultMaxMatches,
    options.maxCountPerMatch ?? defaultMaxCountPerMatch,
  )
  const named = options.secrets ?? []
  const scanCtx = buildScanContext(named)
  for (const [name, rawValue] of Object.entries(headers)) {
    if (rawValue === undefined) continue
    const value = (Array.isArray(rawValue) ? rawValue.join(', ') : String(rawValue)).slice(
      0,
      maxHeaderScanLength,
    )
    if (!value) continue
    scanRegion(acc, value, `headers.${cleanPathSegment(name).toLowerCase()}`, named, scanCtx)
  }
  return acc.list()
}

class MatchAccumulator {
  private readonly entries = new Map<string, SecretMatch>()
  private readonly fingerprintsSeen = new Set<string>()
  private readonly maxMatches: number
  private readonly maxCount: number

  constructor(maxMatches: number, maxCount: number) {
    this.maxMatches = maxMatches
    this.maxCount = maxCount
  }

  fingerprints(): ReadonlySet<string> {
    return this.fingerprintsSeen
  }

  countCap(): number {
    return this.maxCount
  }

  add(kind: SecretMatchKind, sha256PrefixValue: string, fieldPath: string, count = 1): void {
    const key = `${kind}\u0000${sha256PrefixValue}\u0000${fieldPath}`
    const existing = this.entries.get(key)
    if (existing) {
      existing.count = Math.min(this.maxCount, existing.count + count)
      return
    }
    this.fingerprintsSeen.add(sha256PrefixValue)
    if (this.entries.size >= this.maxMatches) return
    this.entries.set(key, {
      kind,
      sha256Prefix: sha256PrefixValue,
      fieldPath,
      count: Math.min(count, this.maxCount),
    })
  }

  list(): SecretMatch[] {
    return [...this.entries.values()]
  }
}

function scanRegion(
  acc: MatchAccumulator,
  text: string,
  fieldPath: string,
  namedSecrets: readonly NamedSecret[],
  scanCtx: CompiledScanContext | null,
  skipFingerprints?: ReadonlySet<string>,
): void {
  if (!text) return
  const safeFieldPath = safeMetadataPathOrGeneric(fieldPath, namedSecrets)
  for (const span of findPemPrivateKeySpans(text)) {
    // A cut-off key is redacted but not fingerprinted: its digest depends on where the text was cut, not on the key.
    if (!span.closed) continue
    const raw = text.slice(span.start, span.end)
    const fingerprint = sha256Prefix(raw)
    if (skipFingerprints?.has(fingerprint)) continue
    acc.add('private_key', fingerprint, safeFieldPath)
  }
  forEachCredentialHit(text, (kind, raw) => {
    const fingerprint = sha256Prefix(raw)
    if (!skipFingerprints?.has(fingerprint)) acc.add(kind, fingerprint, safeFieldPath)
  })
  if (!scanCtx) return
  const matchedIndices = scanCtx.matcher.findMatchedSecretIndices(text)
  if (matchedIndices.size === 0) return
  const views = [text, decodeRefs(text)?.text ?? '']
  for (const si of matchedIndices) {
    const fingerprint = scanCtx.fingerprints[si]!
    if (skipFingerprints?.has(fingerprint)) continue
    // The decoded text holds each plain occurrence again, so the larger count is the number of occurrences.
    const occurrences = Math.max(
      ...views.map(view => countForms(view, scanCtx.variantsBySecret[si]!, acc.countCap())),
    )
    if (occurrences === 0) continue
    acc.add('named_secret', fingerprint, safeFieldPath, occurrences)
  }
}

/** Mirrors `extractKeyValue`'s floor for a decoded JSON leaf: no short values, opaque handles, or redaction literals. */
function isSecretLeafValue(value: string): boolean {
  return (
    value.length >= 6 &&
    !OPAQUE_V9_CAP_HANDLE_RE.test(value) &&
    !isSyntheticProbeSentinelValue(value) &&
    !/^(?:\[redacted\]|undefined)$/i.test(value)
  )
}

/**
 * Field paths derive from caller-influenceable JSON keys / header names. Never let a secret value ride along inside
 * structured metadata: drop to a generic path when the path itself looks like (or contains) a secret.
 */
function safeMetadataPathOrGeneric(
  fieldPath: string,
  namedSecrets: readonly NamedSecret[],
): string {
  if (isSafeMetadataPath(fieldPath, namedSecrets)) return fieldPath
  return fieldPath.startsWith('headers.') ? 'headers' : 'body'
}

const metadataPathPattern = /^[A-Za-z0-9_.\[\]<> -]{1,256}$/

/**
 * Field paths are caller-influenced (JSON keys / header names), so metadata paths must be
 * structurally boring: printable identifiers only, no secret shapes, no registered secrets, and no
 * high-entropy blobs. Anything else is dropped by callers rather than persisted.
 */
export function isSafeMetadataPath(
  fieldPath: string,
  namedSecrets: readonly NamedSecret[] = [],
): boolean {
  if (!fieldPath || !metadataPathPattern.test(fieldPath)) return false
  if (containsSecretShape(fieldPath)) return false
  if (looksHighEntropy(fieldPath)) return false
  for (const secret of namedSecrets) {
    if (secret.value && secret.value.length >= 4 && fieldPath.includes(secret.value)) return false
  }
  return true
}

function looksHighEntropy(segment: string): boolean {
  if (segment.length < 24) return false
  const digits = segment.match(/\d/g)?.length ?? 0
  const letters = segment.match(/[A-Za-z]/g)?.length ?? 0
  return digits >= 6 && letters >= 6
}

function countForms(text: string, forms: readonly string[], cap: number): number {
  let count = 0
  for (const form of forms) {
    count += countOccurrences(text, form, cap)
    if (count >= cap) break
  }
  return count
}

function countOccurrences(haystack: string, needle: string, cap: number): number {
  if (cap <= 0) return 0
  let count = 0
  let index = 0
  while (count < cap) {
    index = haystack.indexOf(needle, index)
    if (index === -1) break
    count += 1
    index += needle.length
  }
  return count
}

export function extractHeaderValue(match: string): string | null {
  const index = match.indexOf(':')
  if (index === -1) return null
  const value = match.slice(index + 1).trim()
  if (!value || OPAQUE_V9_CAP_HEADER_RE.test(value) || isSyntheticProbeSentinelValue(value))
    return null
  return value
}

export function extractBearerValue(match: string): string | null {
  const parsed = /^\s*Bearer\s+(\S+)\s*$/i.exec(match)
  return parsed?.[1] && !isSyntheticProbeSentinelValue(parsed[1]) ? parsed[1] : null
}

export function extractKeyValue(match: string): string | null {
  const separator = match.search(/[:=]/)
  if (separator === -1) return null
  let value = match.slice(separator + 1).trim()
  if (value.length >= 2) {
    const first = value[0]
    const last = value[value.length - 1]
    if ((first === '"' && last === '"') || (first === "'" && last === "'"))
      value = value.slice(1, -1)
  }
  if (!value || OPAQUE_V9_CAP_HANDLE_RE.test(value)) return null
  return value
}

interface JsonStringLeaf {
  path: string
  /** Raw nearest object key (array elements inherit their parent's); `''` for a top-level leaf. Never persisted. */
  key: string
  text: string
}

/**
 * Parses a JSON body and returns its string leaves with bounded key paths. Returns null when the
 * body is not JSON or exceeds the scan budget, in which case callers attribute matches to `body`.
 */
function tryJsonStringLeaves(text: string): JsonStringLeaf[] | null {
  const trimmed = text.trim()
  if (trimmed.length < 2 || trimmed.length > maxJsonBodyScanBytes) return null
  if (trimmed[0] !== '{' && trimmed[0] !== '[') return null
  let root: unknown
  try {
    root = JSON.parse(trimmed)
  } catch {
    return null
  }
  const leaves: JsonStringLeaf[] = []
  let nodes = 0
  const walk = (value: unknown, path: string, key: string, depth: number): void => {
    if (nodes >= maxJsonNodes || depth > maxJsonDepth || path.length > maxFieldPathLength) return
    nodes += 1
    if (typeof value === 'string') {
      if (value) leaves.push({ path, key, text: value })
      return
    }
    if (Array.isArray(value)) {
      for (let index = 0; index < value.length; index += 1) {
        walk(value[index], `${path}[${index}]`, key, depth + 1)
        if (nodes >= maxJsonNodes) return
      }
      return
    }
    if (value && typeof value === 'object') {
      for (const [childKey, child] of Object.entries(value as Record<string, unknown>)) {
        const segment = cleanPathSegment(childKey)
        if (!segment) continue
        walk(child, path ? `${path}.${segment}` : segment, childKey, depth + 1)
        if (nodes >= maxJsonNodes) return
      }
    }
  }
  walk(root, 'body', '', 0)
  return leaves
}

function cleanPathSegment(key: string): string {
  // Key names are caller-influenced. Strip control characters, bound length, and replace
  // high-entropy blobs so the metadata stays log-safe even when a response uses pathological keys.
  const cleaned = key
    .replace(/[\u0000-\u001f\u007f]/g, '')
    .replace(/\s+/g, ' ')
    .trim()
  if (looksHighEntropy(cleaned)) return '<key>'
  return cleaned.slice(0, 48)
}
