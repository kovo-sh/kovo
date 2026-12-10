/**
 * Single typed egress sanitization boundary for every byte crossing out of the host kernel:
 * LLM context, LLM tool-call arguments, Docker worker RPC responses, Browser tool results,
 * SQLite/UI logs, and exports.
 *
 * Orthogonal guarantees:
 *   1. Exact-value redaction (`redactSecrets`): redacts registered vault secrets, active session
 *      tokens, provider keys, and sealed capability values (>= 8 chars) across raw, URL-encoded
 *      (upper/lower/form), base64 (padded/unpadded/URL-encoded), base64url, JSON-escaped, PHP
 *      slash-escaped, and HTML-entity encodings — with ZERO heuristic keyword regexes on tool
 *      arguments or code (preserves H-25, fixes M-13/M-14).
 *   2. Uniform structural header stripping (`EgressSanitizer.sanitizeHttpHeaders`): strips sensitive auth/session
 *      headers (`Authorization`, `Cookie`, `Set-Cookie`, `X-Auth-Token`, `X-API-Key`,
 *      `Proxy-Authorization`, CSRF/session headers) identically across HTTP/1, HTTP/2, and Browser
 *      results (fixes H-7/H-8).
 *   3. Worker-facing opaque capability metadata (`toPublicCapabilityMeta`) and anti-oracle guards
 *      (`validateCapabilitySealValue`, `checkSealRateLimit`) so `capability.seal` never exposes
 *      raw-secret SHA-256 digests or acts as a byte-level extraction oracle (fixes C-3/H-10).
 */
import type { DerivedCapabilityMeta, DerivedCapabilityVault } from '../custody/derived.ts'
import type { KernelEgressChannel } from '../../core/ports/kernel-host-ports.ts'
import { vaultScrubDescriptors } from '../custody/derived.ts'
import {
  DEFAULT_MAX_EXACT_SECRETS,
  SENSITIVE_HTTP_HEADER_RE,
  SecretMatcher,
  buildSecretEncodingVariants,
  compileSecretMatcher,
  redactExactValues,
  redactHeaders,
  redactWithMatcher,
  type NamedSecret,
} from '../../redact.ts'
import { extractEnvelopeEntityIds } from '../../protocol/entity-slot.ts'
import type { RedactedWireBody } from '../../../shared/brands.ts'

export { SENSITIVE_HTTP_HEADER_RE, buildSecretEncodingVariants }

/** Single definition lives in the kernel host port so the kernel and the sanitizer cannot drift. */
export type EgressChannel = KernelEgressChannel

/** Every channel except `llm_tool_args` gets heuristic redaction and therefore yields Plane-2 `RedactedWireBody`. */
export type EgressWireChannel = Exclude<EgressChannel, 'llm_tool_args'>

export type PublicDerivedCapabilityMeta = Omit<DerivedCapabilityMeta, 'sha256' | 'sha256Prefix'>

export type CapabilitySealSelectorKind = 'jsonPath' | 'header' | 'cookie' | 'regex' | 'value'

export const DEFAULT_MIN_CAPABILITY_SECRET_LENGTH = 6
export const MIN_STRUCTURED_SEAL_LENGTH = 6
export const MIN_ORACLE_SELECTOR_SEAL_LENGTH = 8
export const DEFAULT_MAX_SEALS_PER_EXCHANGE = 12
export const DEFAULT_MAX_SEALS_PER_SESSION = 128

const EPHEMERAL_CAP_PLACEHOLDER_RE = /\[persona:(cap:hop_[A-Za-z0-9._-]+:[A-Za-z0-9._-]+):secret\]/g
const RAW_COOKIE_FIELD_RE = /^(?:cookie|set-cookie)$/i
const HEADER_OBJECT_KEYS = new Set(['headers', 'reqHeaders', 'respHeaders', 'requestHeaders', 'responseHeaders', 'upgradeHeaders'])
const REPEATED_SINGLE_CHAR_RE = /^(.)\1+$/

export interface EgressSanitizerOptions {
  /** Static or dynamically-resolved registered vault/persona/session secrets. */
  secrets?: readonly NamedSecret[] | (() => readonly NamedSecret[])
  /** Optional provider API key (redacted as `[redacted]`). */
  providerKey?: string
  /** Optional capability vaults whose sealed values (>= minCapabilityLength) are scrubbed on egress. */
  capabilityVaults?: readonly DerivedCapabilityVault[] | (() => readonly DerivedCapabilityVault[])
  /** Minimum length for explicitly registered named secrets (default 4). */
  minSecretLength?: number
  /** Minimum length for sealed capability values redacted on egress (default 8). */
  minCapabilityLength?: number
  /** Maximum deduplicated secrets compiled into the exact-match automaton (default 5000). */
  maxSecrets?: number
}

export interface RedactSecretsOptions {
  providerKey?: string
  capabilityVaults?: readonly DerivedCapabilityVault[]
  minSecretLength?: number
  minCapabilityLength?: number
  maxSecrets?: number
}

function normalizeEphemeralCapPlaceholders(text: string): string {
  return text.includes('[persona:cap:hop_')
    ? text.replace(EPHEMERAL_CAP_PLACEHOLDER_RE, '[redacted:$1]')
    : text
}

function collectDedupedSecrets(
  secrets: readonly NamedSecret[],
  options: {
    providerKey?: string
    capabilityVaults?: readonly DerivedCapabilityVault[]
    minSecretLength: number
    minCapLength: number
    maxSecrets: number
  },
): NamedSecret[] {
  const combined: NamedSecret[] = []
  const seenValues = new Set<string>()
  const pushUnique = (entry: NamedSecret): void => {
    if (!entry.value || seenValues.has(entry.value)) return
    seenValues.add(entry.value)
    combined.push(entry)
  }

  if (options.providerKey && options.providerKey.length >= 4) {
    pushUnique({ value: options.providerKey, placeholder: '[redacted]' })
  }
  for (const vault of options.capabilityVaults ?? []) {
    for (const desc of vaultScrubDescriptors(vault, options.minCapLength)) {
      if (desc.value.length >= options.minCapLength) pushUnique(desc)
    }
  }
  const secretLimit = Math.max(options.maxSecrets, combined.length)
  for (const s of secrets) {
    if (combined.length >= secretLimit) break
    if (s.value && s.value.length >= options.minSecretLength) pushUnique(s)
  }
  return combined
}

/**
 * Exact-value redaction across raw, URL-encoded, base64, base64url, JSON-escaped, and HTML-entity
 * encodings with ZERO heuristic keyword regexes. Safe for model tool arguments and code.
 */
export function redactSecrets(
  text: string,
  secrets: readonly NamedSecret[] = [],
  options: RedactSecretsOptions = {},
): string {
  if (!text) return text
  const minSecretLength = Math.max(1, options.minSecretLength ?? 4)
  const minCapLength = Math.max(1, options.minCapabilityLength ?? DEFAULT_MIN_CAPABILITY_SECRET_LENGTH)
  const maxSecrets = Math.max(1, options.maxSecrets ?? DEFAULT_MAX_EXACT_SECRETS)
  const combined = collectDedupedSecrets(secrets, {
    ...(options.providerKey ? { providerKey: options.providerKey } : {}),
    ...(options.capabilityVaults ? { capabilityVaults: options.capabilityVaults } : {}),
    minSecretLength,
    minCapLength,
    maxSecrets,
  })
  if (combined.length === 0) return normalizeEphemeralCapPlaceholders(text)
  const matcher = compileSecretMatcher(combined, { minLength: 1, maxSecrets: combined.length })
  return normalizeEphemeralCapPlaceholders(matcher.redact(text))
}

/**
 * Worker-facing opaque capability metadata (C-3): strips raw-secret `sha256` and `sha256Prefix`
 * digests so `capability.seal` never acts as a hash/byte oracle over hidden response bytes.
 */
export function toPublicCapabilityMeta(meta: DerivedCapabilityMeta): PublicDerivedCapabilityMeta {
  const { sha256: _omitDigest, sha256Prefix: _omitPrefix, ...pub } = meta
  return {
    ...pub,
    ...(pub.allowedOrigins ? { allowedOrigins: [...pub.allowedOrigins] } : {}),
  }
}

function shannonEntropyBitsPerChar(value: string): number {
  if (!value.length) return 0
  const freq = new Map<string, number>()
  for (const ch of value) freq.set(ch, (freq.get(ch) ?? 0) + 1)
  let entropy = 0
  for (const count of freq.values()) {
    const p = count / value.length
    entropy -= p * Math.log2(p)
  }
  return entropy
}

/**
 * C-3 / H-8 anti-oracle validation on `capability.seal` extracted values:
 * rejects 1-char / short / trivial repeated-character / low-entropy probes so workers cannot
 * recover hidden response bytes character-by-character via regex or substring membership queries.
 */
export function validateCapabilitySealValue(rawValue: string, selector: CapabilitySealSelectorKind): void {
  const trimmed = rawValue.trim()
  const minLength = (selector === 'regex' || selector === 'value')
    ? MIN_ORACLE_SELECTOR_SEAL_LENGTH
    : MIN_STRUCTURED_SEAL_LENGTH
  if (!trimmed || trimmed.length < minLength) {
    throw new Error(
      `capability.seal rejected extracted value: minimum length is ${minLength} characters for "${selector}" selector (prevents byte-oracle probing).`,
    )
  }
  if (REPEATED_SINGLE_CHAR_RE.test(trimmed)) {
    throw new Error('capability.seal rejected trivial repeated-character value.')
  }
  const distinctChars = new Set(trimmed).size
  if (distinctChars < 3) {
    throw new Error('capability.seal rejected low-entropy extracted value (fewer than 3 distinct characters).')
  }
  const minEntropy = (selector === 'regex' || selector === 'value') ? 1.5 : 1.2
  if (shannonEntropyBitsPerChar(trimmed) < minEntropy) {
    throw new Error(`capability.seal rejected low-entropy extracted value for "${selector}" selector.`)
  }
}

/** C-3 per-exchange and per-session seal rate-limit guard (counts every attempt, hit or miss). */
export function checkSealRateLimit(
  perExchangeCounts: Map<string, number>,
  exchangeId: string,
  sessionTotal: number,
  limits: { maxPerExchange?: number; maxPerSession?: number } = {},
): number {
  const maxPerExchange = limits.maxPerExchange ?? DEFAULT_MAX_SEALS_PER_EXCHANGE
  const maxPerSession = limits.maxPerSession ?? DEFAULT_MAX_SEALS_PER_SESSION
  if (sessionTotal >= maxPerSession) {
    throw new Error(`capability.seal session rate limit exceeded (max ${maxPerSession} seals per verification session).`)
  }
  const nextCount = (perExchangeCounts.get(exchangeId) ?? 0) + 1
  if (nextCount > maxPerExchange) {
    throw new Error(`capability.seal rate limit exceeded for exchange "${exchangeId}" (max ${maxPerExchange} attempts per exchange).`)
  }
  perExchangeCounts.set(exchangeId, nextCount)
  return sessionTotal + 1
}

function isPlainStringHeaderMap(value: unknown): value is Record<string, string | string[] | undefined> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false
  for (const v of Object.values(value as Record<string, unknown>)) {
    if (v !== undefined && typeof v !== 'string' && !Array.isArray(v)) return false
  }
  return true
}

interface SanitizerMatcherCache {
  rawSecretsSnapshot: readonly NamedSecret[]
  vaultDescriptorsSnapshot: readonly NamedSecret[]
  matcher: SecretMatcher
}

function sameNamedSecretList(a: readonly NamedSecret[], b: readonly NamedSecret[]): boolean {
  if (a.length !== b.length) return false
  for (let i = 0; i < a.length; i += 1) {
    if (a[i]!.value !== b[i]!.value || a[i]!.placeholder !== b[i]!.placeholder) return false
  }
  return true
}

export class EgressSanitizer {
  private readonly getSecretsFn: () => readonly NamedSecret[]
  private readonly getVaultsFn: () => readonly DerivedCapabilityVault[]
  private readonly providerKey: string | undefined
  private readonly minSecretLength: number
  private readonly minCapabilityLength: number
  private readonly maxSecrets: number
  private cachedMatcher: SanitizerMatcherCache | null = null

  constructor(options: EgressSanitizerOptions = {}) {
    const rawSecrets = options.secrets
    this.getSecretsFn = typeof rawSecrets === 'function' ? rawSecrets : () => (rawSecrets ?? [])
    const rawVaults = options.capabilityVaults
    this.getVaultsFn = typeof rawVaults === 'function' ? rawVaults : () => (rawVaults ?? [])
    this.providerKey = options.providerKey
    this.minSecretLength = Math.max(1, options.minSecretLength ?? 4)
    this.minCapabilityLength = Math.max(1, options.minCapabilityLength ?? DEFAULT_MIN_CAPABILITY_SECRET_LENGTH)
    this.maxSecrets = Math.max(1, options.maxSecrets ?? DEFAULT_MAX_EXACT_SECRETS)
  }

  private getCompiledMatcher(): SecretMatcher {
    const rawSecrets = this.getSecretsFn()
    const vaults = this.getVaultsFn()
    const vaultDescriptors: NamedSecret[] = []
    for (const vault of vaults) {
      for (const desc of vaultScrubDescriptors(vault, this.minCapabilityLength)) {
        if (desc.value.length >= this.minCapabilityLength) vaultDescriptors.push(desc)
      }
    }

    if (
      this.cachedMatcher &&
      sameNamedSecretList(rawSecrets, this.cachedMatcher.rawSecretsSnapshot) &&
      sameNamedSecretList(vaultDescriptors, this.cachedMatcher.vaultDescriptorsSnapshot)
    ) {
      return this.cachedMatcher.matcher
    }

    const combined = collectDedupedSecrets(rawSecrets, {
      ...(this.providerKey ? { providerKey: this.providerKey } : {}),
      ...(vaultDescriptors.length > 0 ? { capabilityVaults: vaults } : {}),
      minSecretLength: this.minSecretLength,
      minCapLength: this.minCapabilityLength,
      maxSecrets: this.maxSecrets,
    })
    const matcher = compileSecretMatcher(combined, {
      minLength: 1,
      maxSecrets: Math.max(this.maxSecrets, combined.length),
    })
    this.cachedMatcher = {
      rawSecretsSnapshot: rawSecrets.map(s => ({ value: s.value, placeholder: s.placeholder })),
      vaultDescriptorsSnapshot: vaultDescriptors,
      matcher,
    }
    return matcher
  }

  private redactExactWithMatcher(text: string, matcher: SecretMatcher): string {
    if (!text) return text
    return normalizeEphemeralCapPlaceholders(matcher.redact(text))
  }

  /** Exact + heuristic redaction; heuristic output only emits `[redacted]` forms, never a persona cap placeholder. */
  private redactWireWithMatcher(text: string, matcher: SecretMatcher): RedactedWireBody {
    return redactWithMatcher(this.redactExactWithMatcher(text, matcher))
  }

  private redactTextWithMatcher(text: string, channel: EgressChannel, matcher: SecretMatcher): string {
    if (!text) return text
    if (channel === 'llm_tool_args') return this.redactExactWithMatcher(text, matcher)
    return this.redactWireWithMatcher(text, matcher)
  }

  private sanitizeHttpHeadersWithMatcher(
    headers: Record<string, string | string[] | undefined>,
    channel: EgressChannel,
    matcher: SecretMatcher,
  ): Record<string, string> {
    if (channel === 'llm_tool_args') {
      const out: Record<string, string> = {}
      for (const [k, rawValue] of Object.entries(headers)) {
        if (rawValue === undefined) continue
        const v = Array.isArray(rawValue) ? rawValue.join(', ') : String(rawValue)
        out[this.redactExactWithMatcher(k, matcher)] = RAW_COOKIE_FIELD_RE.test(k)
          ? '[redacted]'
          : this.redactExactWithMatcher(v, matcher)
      }
      return out
    }
    const out: Record<string, string> = {}
    for (const [key, rawValue] of Object.entries(headers)) {
      if (rawValue === undefined) continue
      const value = Array.isArray(rawValue) ? rawValue.join(', ') : String(rawValue)
      if (SENSITIVE_HTTP_HEADER_RE.test(key)) {
        out[key] = '[redacted]'
        continue
      }
      out[key] = this.redactWireWithMatcher(value, matcher)
    }
    return out
  }

  private sanitizeNode<T>(value: T, channel: EgressChannel, matcher: SecretMatcher): T {
    if (typeof value === 'string') return this.redactTextWithMatcher(value, channel, matcher) as unknown as T
    if (Array.isArray(value)) return value.map(item => this.sanitizeNode(item, channel, matcher)) as unknown as T
    if (!value || typeof value !== 'object') return value
    const out: Record<string, unknown> = {}
    for (const [key, item] of Object.entries(value as Record<string, unknown>)) {
      const safeKey = channel === 'llm_tool_args'
        ? this.redactExactWithMatcher(key, matcher)
        : this.redactTextWithMatcher(key, channel, matcher)
      if (channel === 'llm_tool_args') {
        out[safeKey] = RAW_COOKIE_FIELD_RE.test(key) && typeof item === 'string'
          ? '[redacted]'
          : this.sanitizeNode(item, channel, matcher)
      } else if (HEADER_OBJECT_KEYS.has(key) && isPlainStringHeaderMap(item)) {
        out[safeKey] = this.sanitizeHttpHeadersWithMatcher(item, channel, matcher)
      } else {
        out[safeKey] = this.sanitizeNode(item, channel, matcher)
      }
    }
    return out as T
  }

  /** Operation 1: Exact-value secret redaction ONLY (zero heuristic keyword regexes). */
  redactSecrets(text: string): string {
    if (!text) return text
    return this.redactExactWithMatcher(text, this.getCompiledMatcher())
  }

  /**
   * Channel-aware text sanitization:
   * - `llm_tool_args`: exact-value redaction ONLY (preserves H-25 tool arguments & code).
   * - All other channels: exact-value redaction + heuristic credential pattern redaction, typed as the Plane-2
   *   `RedactedWireBody` so wire sinks can require it without a cast.
   */
  redactText(text: string, channel?: EgressWireChannel): RedactedWireBody
  redactText(text: string, channel: EgressChannel): string
  redactText(text: string, channel: EgressChannel = 'worker_rpc'): string {
    if (!text) return channel === 'llm_tool_args' ? text : redactWithMatcher(text)
    const matcher = this.getCompiledMatcher()
    return channel === 'llm_tool_args'
      ? this.redactExactWithMatcher(text, matcher)
      : this.redactWireWithMatcher(text, matcher)
  }

  /** Operation 2: Uniform structural HTTP header stripping across HTTP/1, HTTP/2, and Browser. */
  sanitizeHttpHeaders(
    headers: Record<string, string | string[] | undefined>,
    channel: EgressChannel = 'worker_rpc',
  ): Record<string, string> {
    return this.sanitizeHttpHeadersWithMatcher(headers, channel, this.getCompiledMatcher())
  }

  /**
   * Recursively sanitizes structured payloads crossing out of the host kernel:
   * - On `llm_tool_args`: exact-value scrubbing only (preserving H-25 tool args/code), stripping
   *   only raw `cookie`/`set-cookie` string properties.
   * - On `worker_rpc`, `browser_result`, `llm_context`, `storage_log`, `export`: strips sensitive
   *   HTTP header maps uniformly via `sanitizeHttpHeaders` and scrubs every string leaf via
   *   `redactText` (without clobbering benign structured fields like `canaryCheck.token`).
   */
  sanitizeValue<T>(value: T, channel: EgressChannel = 'worker_rpc'): T {
    return this.sanitizeNode(value, channel, this.getCompiledMatcher())
  }

  /** Dedicated typed choke point for all Browser tool results (H-8). */
  sanitizeBrowserResult<T>(result: T): T {
    return this.sanitizeValue(result, 'browser_result')
  }
}

export function createEgressSanitizer(options: EgressSanitizerOptions = {}): EgressSanitizer {
  return new EgressSanitizer(options)
}

/** Re-export helper for direct HTTP header redaction callers migrating from `redactHeaders`. */
export { redactHeaders }

// ---------------------------------------------------------------------------
// Capability seal & RPC metadata extraction helpers (shared with verify-rpc)
// ---------------------------------------------------------------------------

const DERIVED_SECRET_KINDS = new Set([
  'bearer_token', 'api_token', 'cookie', 'signed_url', 'oidc_assertion',
  'signing_salt', 'hmac_key', 'jwt', 'header_secret', 'generic_secret',
] as const)

export function extractRequestEntityIds(
  args: Record<string, unknown>,
  pathAndQuery: string,
  rawBody?: string,
  headers?: Readonly<Record<string, string>>,
): string[] {
  const method =
    typeof args.method === 'string' && args.method.trim()
      ? args.method.trim().toUpperCase()
      : rawBody
        ? 'POST'
        : 'GET'
  const effHeaders =
    headers ??
    (args.headers && typeof args.headers === 'object' && !Array.isArray(args.headers)
      ? (args.headers as Readonly<Record<string, string>>)
      : undefined)
  return extractEnvelopeEntityIds({
    method,
    path: pathAndQuery,
    ...(effHeaders ? { headers: effHeaders } : {}),
    ...(rawBody !== undefined ? { body: rawBody } : {}),
    ...(typeof args.entityId === 'string' && args.entityId.trim()
      ? { explicitEntityId: args.entityId.trim() }
      : {}),
  })
}

export function resolveSealJsonPath(
  root: unknown,
  rawPath: string,
  fallback: (root: unknown, path: string) => { found: boolean; value?: unknown },
): { found: boolean; value?: unknown } {
  const cleaned = rawPath.trim().replace(/^\$/, '')
  if (!cleaned) return { found: root !== undefined, value: root }
  const tokens: Array<string | number> = []
  const re = /\.?([^.[\]]+)|\[(\d+|'(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*")\]/g
  let m: RegExpExecArray | null, consumed = 0
  while ((m = re.exec(cleaned)) !== null) {
    if (m.index !== consumed && cleaned.slice(consumed, m.index).replace(/^\.+/, '') !== '') return fallback(root, rawPath)
    consumed = re.lastIndex
    if (m[1] !== undefined) tokens.push(/^\d+$/.test(m[1]) ? Number(m[1]) : m[1])
    else if (m[2] !== undefined) tokens.push((m[2].startsWith("'") || m[2].startsWith('"')) ? m[2].slice(1, -1).replace(/\\(.)/g, '$1') : Number(m[2]))
  }
  if (consumed < cleaned.length) return fallback(root, rawPath)
  let cur: unknown = root
  for (const tok of tokens) {
    if (Array.isArray(cur)) { if (typeof tok !== 'number' || tok < 0 || tok >= cur.length) return { found: false }; cur = cur[tok] }
    else if (cur && typeof cur === 'object') { const rec = cur as Record<string, unknown>, k = String(tok); if (!Object.prototype.hasOwnProperty.call(rec, k)) return { found: false }; cur = rec[k] }
    else return { found: false }
    if (cur === undefined) return { found: false }
  }
  return { found: true, value: cur }
}

export function normalizeDerivedSecretKind(raw: unknown): DerivedCapabilityMeta['kind'] | undefined {
  if (raw === undefined || raw === null) return undefined
  if (typeof raw !== 'string') throw new Error(`Unsupported capability kind "${String(raw)}".`)
  const norm = raw.trim().toLowerCase().replace(/[\s-]+/g, '_')
  if (!norm) return undefined
  if (DERIVED_SECRET_KINDS.has(norm as DerivedCapabilityMeta['kind'])) return norm as DerivedCapabilityMeta['kind']
  if (/(?:^|_)jwt(?:$|_)/.test(norm)) return 'jwt'
  if (/oidc|assertion/.test(norm)) return 'oidc_assertion'
  if (/salt/.test(norm)) return 'signing_salt'
  if (/cookie/.test(norm)) return 'cookie'
  if (/signed.*url|presigned|url/.test(norm)) return 'signed_url'
  if (/header/.test(norm)) return 'header_secret'
  if (/bearer|access_token|session_token|identity_session/.test(norm)) return 'bearer_token'
  if (/signing|hmac|secret_key|private_key|mac_key|key_material/.test(norm)) return 'hmac_key'
  if (/api_key|token|pat/.test(norm)) return 'api_token'
  if (/secret|key/.test(norm)) return 'hmac_key'
  return 'generic_secret'
}
