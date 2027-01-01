/**
 * Pure R3-05 confirmation-kernel oracle: Differential `X-Forwarded-For` `RateLimit-Remaining` Contract Violation (`CC-BC`).
 * Synchronous, deterministic, zero-I/O, fail-closed: confirms only when branded exchanges prove consistent
 * baseline decrements, 2 same-IP spoof resets+decrements, non-resetting IP-A control, and pre-expiry timing.
 * K2: with no limit-policy header on any arm, a `429` throttle witness stands in for `RateLimit-Remaining`.
 * Defensive QA framing: falsifies static headers, window rollovers, multi-replica counters, and asymmetry.
 */
import {
  BROKER_OWNED_HEADERS,
  NON_CREDENTIAL_SHAPING_HEADERS,
  isRedactionCandidateHeader,
} from '../../core/http/credential-headers.ts'
import {
  getUniqueHeaderCI,
  parseNonNegInt,
  readUniqueIntHeaders,
  type RateLimitHeadersLike,
} from './anti-abuse-parity.ts'
import {
  CONTROL_OR_SPACE_RE,
  isHostVerifiedExchangeWitness,
  normalizeHttpOrigin,
  type HostVerifiedExchangeWitness,
} from '../support/host-exchange-witness.ts'
import {
  HTTP_METHOD_RE,
  normalizeCleanPath,
  rejectModernSaasVerdict,
  type ModernSaasOracleVerdict,
} from '../support/modern-saas-custody-bind.ts'
import {
  hostInstantOf,
  hostSpanOf,
  legacyClockBefore,
  legacyClockStrictlyBefore,
  strictlyBeforeByHostOrder,
  type ClockArm,
} from '../support/host-order.ts'
import { foldStatus } from '../support/typed-outcome.ts'

/** Type-only: the reject codes `leads/reject-codes/xff-ratelimit.ts` must classify (it fails `tsc` on a gap). */
export type XffRatelimitRejectCode =
  | 'actor_mismatch'
  | 'ambiguous_ratelimit_subparam'
  | 'baseline_inconsistent_step'
  | 'baseline_not_decrementing'
  | 'conflicting_ratelimit_policy_quota'
  | 'control_before_spoof'
  | 'control_bucket_also_reset'
  | 'control_did_not_decrement'
  | 'control_xff_mismatch'
  | 'credential_fingerprint_mismatch'
  | 'duplicate_exchange_id'
  | 'duplicate_ratelimit_policy_param'
  | 'egress_ip_mismatch'
  | 'empty_ratelimit_params'
  | 'followup_before_spoof'
  | 'followup_xff_mismatch'
  | 'inconsistent_baseline_xff'
  | 'insufficient_baseline'
  | 'invalid_baseline_status'
  | 'invalid_baseline_xff'
  | 'invalid_control_status'
  | 'invalid_egress_ip'
  | 'invalid_followup_status'
  | 'invalid_method'
  | 'invalid_origin'
  | 'invalid_path'
  | 'invalid_ratelimit_header'
  | 'invalid_ratelimit_policy_name'
  | 'invalid_ratelimit_policy_quota'
  | 'invalid_ratelimit_policy_window'
  | 'invalid_reset_header'
  | 'invalid_spoofed_status'
  | 'invalid_timestamp'
  | 'limit_policy_mismatch'
  | 'malformed_exchange'
  | 'missing_or_invalid_control_remaining'
  | 'missing_or_invalid_followup_remaining'
  | 'missing_or_invalid_limit_policy'
  | 'missing_or_invalid_remaining'
  | 'missing_or_invalid_spoofed_remaining'
  | 'missing_or_invalid_spoofed_xff'
  | 'missing_post_spoof_control'
  | 'missing_ratelimit_policy_quota'
  | 'missing_request_body_hash'
  | 'missing_spoof_followup'
  | 'multi_policy_ratelimit_ambiguous'
  | 'multi_policy_ratelimit_policy_ambiguous'
  | 'non_monotonic_timestamps'
  | 'quota_not_reset_to_fresh_bucket'
  | 'ratelimit_window_rolled_over'
  | 'request_body_mismatch'
  | 'request_headers_asymmetric'
  | 'sequence_window_exceeded'
  | 'spoof_before_baseline'
  | 'spoof_delay_exceeded'
  | 'spoof_followup_inconsistent_decrement'
  | 'spoofed_ip_matches_baseline'
  | 'spoofed_ip_matches_egress_ip'
  | 'target_mismatch'
  | 'throttle_baseline_not_burst'
  | 'throttle_control_not_throttled'
  | 'throttle_followup_not_passed'
  | 'throttle_spoof_not_passed'
  | 'throttle_streak_too_short'
  | 'trace_id_partition'
  | 'unverified_exchange'
  | 'private_egress_untrusted_proxy_chain'
  | 'xff_malformed_input'
  | 'xff_missing_reset_evidence'

export {
  createHostVerifiedExchangeWitness,
  isHostVerifiedExchangeWitness,
} from '../support/host-exchange-witness.ts'
export type { HostVerifiedExchangeWitness } from '../support/host-exchange-witness.ts'
export type {
  ModernSaasOracleId,
  ModernSaasOracleVerdict,
} from '../support/modern-saas-custody-bind.ts'

export interface XffRateLimitExchange {
  readonly hostWitness: HostVerifiedExchangeWitness
  readonly signedExchangeId?: string
  readonly origin: string
  readonly method: string
  readonly path: string
  readonly status: number | null
  readonly ts: number
  /** Host span (ms) of the exchange: sent, then done. Both absent = untimed (legacy `ts` order). */
  readonly startedAt?: number
  readonly endedAt?: number
  readonly actor: string
  readonly credentialFingerprint: string
  readonly requestBodyHash: string
  readonly egressIp: string
  readonly requestHeaders?: Readonly<Record<string, string>> | null
  readonly responseHeaders?: Readonly<Record<string, string>> | null
}
export interface XffRateLimitBypassInput {
  readonly baseline: readonly XffRateLimitExchange[]
  readonly spoofed: XffRateLimitExchange
  readonly spoofedFollowUp: XffRateLimitExchange
  readonly postSpoofControl: XffRateLimitExchange
}

type HeadersLike = RateLimitHeadersLike
type ClientIdentityFormat = 'ip_chain' | 'forwarded'
interface ParsedXff {
  format: ClientIdentityFormat
  canonicalChain: string
  /** Canonical IP of each hop, leftmost (client) first. */
  readonly hops: readonly string[]
  clientIp: string
  /** Canonical non-`for` RFC 7239 parameters across all hops (empty for bare IP chains or `for`-only headers). */
  nonForParams: string
}
interface ParsedStructuredRateLimit {
  ok: boolean
  policyName: string | null
  limit: number | null
  remaining: number | null
  reset: number | null
  reason?: string
}
interface ParsedStructuredRateLimitPolicy {
  ok: boolean
  policyName: string | null
  quota: number | null
  window: number | null
  reason?: string
}

const MAX_TOTAL_SPAN_MS = 60_000
const MAX_SPOOF_DELTA_MS = 30_000
const CLOCK_SKEW_MARGIN_MS = 1_000
const MIN_EPOCH_MS = 1_000_000_000_000
const MAX_EPOCH_MS = 9_999_999_999_999
const EPOCH_SECONDS_THRESHOLD = 1_000_000_000
const CREDENTIAL_FP_RE = /^[0-9a-f]{64}$/i
const NON_NEG_INT_RE = /^\d+$/
const IPV4_OCTET_RE = /^(?:0|[1-9]\d{0,2})$/
const IPV6_HEX_GROUP_RE = /^[0-9a-f]{1,4}$/i
const STRUCTURED_HEADER_CHAR_BOUND = 1024
const STRUCTURED_SEGMENT_BOUND = 16
const HEADER_CTL_RE = /[\u0000-\u0008\u000a-\u001f\u007f]/
const STRUCTURED_PARAM_KEY_RE = /^[a-z][a-z0-9_-]{0,31}$/
const STRUCTURED_RL_KNOWN_KEYS: ReadonlySet<string> = new Set([
  'limit',
  'remaining',
  'r',
  'reset',
  't',
])
const TRACE_HEADER = 'x-kovo-trace-id'
/**
 * R3-05 review: credential carriers, broker-owned framing/host headers, virtual-host proxy headers, and
 * non-client-IP shaping/tenant selectors can never serve as the client-identity spoof axis.
 */
const isExcludedAxisHeader = (name: string): boolean =>
  BROKER_OWNED_HEADERS.has(name) ||
  isRedactionCandidateHeader(name) ||
  (name !== 'forwarded' && name !== 'x-real-ip' && NON_CREDENTIAL_SHAPING_HEADERS.has(name)) ||
  name === 'x-forwarded-host' ||
  name === 'x-forwarded-server' ||
  name === 'x-host'

const NEED_REM = 'valid_numeric_ratelimit_remaining'
const NEED_TRACE = 'consistent_or_per_request_trace_id'
const NEED_HDR = 'identical_non_xff_request_headers'
const cleanStr = (v: unknown): string => (typeof v === 'string' ? v.trim() : '')
const rej = (
  suffix: XffRatelimitRejectCode,
  need: string,
  reason: string,
  ev: Record<string, unknown> = {},
) => rejectModernSaasVerdict('xff_ratelimit_bypass', `xff_${suffix}`, [need], reason, ev)

function parseIpv4Bytes(raw: string): readonly [number, number, number, number] | null {
  const parts = raw.split('.')
  if (parts.length !== 4) return null
  const nums: number[] = []
  for (const part of parts) {
    if (!IPV4_OCTET_RE.test(part)) return null
    const n = Number(part)
    if (n < 0 || n > 255) return null
    nums.push(n)
  }
  return [nums[0]!, nums[1]!, nums[2]!, nums[3]!]
}

function canonicalizeIp(raw: unknown): string | null {
  const s = cleanStr(raw)
  if (!s || CONTROL_OR_SPACE_RE.test(s) || /[\[\]%/]/.test(s)) return null
  const v4 = parseIpv4Bytes(s)
  if (v4) return v4.join('.')
  if (!s.includes(':')) return null
  const halves = s.split('::')
  if (halves.length > 2) return null
  const parseHalf = (half: string, allowV4Tail: boolean): number[] | null => {
    if (!half) return []
    const groups = half.split(':'),
      out: number[] = []
    for (let i = 0; i < groups.length; i += 1) {
      const g = groups[i]!
      if (allowV4Tail && i === groups.length - 1 && g.includes('.')) {
        const tail = parseIpv4Bytes(g)
        if (!tail) return null
        out.push((tail[0] << 8) | tail[1], (tail[2] << 8) | tail[3])
      } else {
        if (!IPV6_HEX_GROUP_RE.test(g)) return null
        out.push(Number.parseInt(g, 16))
      }
    }
    return out
  }
  let words: number[]
  if (halves.length === 2) {
    const left = parseHalf(halves[0]!, false),
      right = parseHalf(halves[1]!, true)
    if (!left || !right) return null
    const fill = 8 - (left.length + right.length)
    if (fill < 1) return null
    words = [...left, ...new Array<number>(fill).fill(0), ...right]
  } else {
    const full = parseHalf(s, true)
    if (!full || full.length !== 8) return null
    words = full
  }
  if (words.slice(0, 5).every(w => w === 0) && words[5] === 0xffff) {
    return `${(words[6]! >> 8) & 0xff}.${words[6]! & 0xff}.${(words[7]! >> 8) & 0xff}.${words[7]! & 0xff}`
  }
  return words.map(w => w.toString(16).padStart(4, '0')).join(':')
}

/**
 * A loopback, private, shared or link-local address, given in `canonicalizeIp` form (IPv4-mapped IPv6 is already IPv4).
 * The RFC 5737 documentation ranges count as public.
 */
function isPrivateOrLocalIp(ip: string): boolean {
  const v4 = parseIpv4Bytes(ip)
  if (v4) {
    const [a, b] = v4
    return (
      a === 0 ||
      a === 10 ||
      a === 127 ||
      (a === 100 && (b & 0xc0) === 64) ||
      (a === 169 && b === 254) ||
      (a === 172 && (b & 0xf0) === 16) ||
      (a === 192 && b === 168)
    )
  }
  const words = ip.split(':').map(w => Number.parseInt(w, 16))
  const unspecifiedOrLoopback = words.slice(0, 7).every(w => w === 0) && words[7]! <= 1
  return unspecifiedOrLoopback || (words[0]! & 0xfe00) === 0xfc00 || (words[0]! & 0xffc0) === 0xfe80
}

function collectNonAxisHeaders(
  headers: HeadersLike,
  axis: string | null,
): Map<string, string> | null {
  const out = new Map<string, string>()
  if (!headers || typeof headers !== 'object') return out
  for (const [k, v] of Object.entries(headers)) {
    const nk = k.trim().toLowerCase()
    if (!nk || nk === TRACE_HEADER || nk === axis) continue
    if (typeof v !== 'string' || out.has(nk)) return null
    out.set(nk, v.trim())
  }
  return out
}

function canonicalNonAxisHeaders(headers: HeadersLike, axis: string | null): string | null {
  const map = collectNonAxisHeaders(headers, axis)
  if (!map) return null
  return [...map.entries()]
    .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))
    .map(([k, v]) => `${k}=${v}`)
    .join('\u0000')
}

function diffHeaderNames(a: HeadersLike, b: HeadersLike, axis: string | null): string[] | null {
  const mapA = collectNonAxisHeaders(a, axis),
    mapB = collectNonAxisHeaders(b, axis)
  if (!mapA || !mapB) return null
  return [...new Set([...mapA.keys(), ...mapB.keys()])].filter(k => mapA.get(k) !== mapB.get(k))
}

/** RFC 7239 node-port: an exact decimal in 0..65535 (no sign, no whitespace). */
const isPortToken = (raw: string): boolean => {
  const n = raw === raw.trim() ? parseNonNegInt(raw) : null
  return n !== null && n <= 65535
}

/** ORACLE-SHAPE-11: RFC 7239 node (`ip`, `ip:port`, `"[v6]:port"`); obfuscated/`unknown` nodes fail closed. */
function forwardedNodeIp(raw: string): string | null {
  const node = raw.startsWith('"') ? parseSfString(raw) : raw
  if (!node) return null
  if (node.startsWith('[')) {
    const close = node.indexOf(']'),
      rest = node.slice(close + 1)
    if (close < 0 || (rest && !(rest[0] === ':' && isPortToken(rest.slice(1))))) return null
    const v6 = canonicalizeIp(node.slice(1, close))
    return v6 && v6.includes(':') ? v6 : null
  }
  const colon = node.indexOf(':')
  if (colon >= 0 && !isPortToken(node.slice(colon + 1))) return null
  const v4 = canonicalizeIp(colon >= 0 ? node.slice(0, colon) : node)
  return v4 && !v4.includes(':') ? v4 : null
}

/** R3-05 review: parse an RFC 7239 non-`for` parameter value (token or quoted-string), failing closed on blanks/CTL/quotes. */
function parseForwardedParamValue(raw: string): string | null {
  if (!raw) return null
  if (raw.startsWith('"')) return parseSfString(raw)
  if (CONTROL_OR_SPACE_RE.test(raw) || raw.includes('"') || raw.includes('\\')) return null // @syntactic-regex: RFC 7239 token CTL/space ban
  return raw
}

/** One client-identity hop list: a bare IP chain, or RFC 7239 elements each carrying exactly one `for=` node. */
function parseClientIdentityChain(value: string): ParsedXff | null {
  const isForwarded = value.includes('=')
  const elements = isForwarded ? splitOutsideQuotes(value, ',') : value.split(',')
  if (!elements) return null
  const chain: string[] = []
  const hopParams: string[] = []
  let hasNonFor = false
  for (const el of elements.map(e => e.trim())) {
    if (!el) return null
    if (!isForwarded) {
      const ip = canonicalizeIp(el)
      if (!ip) return null
      chain.push(ip)
      continue
    }
    const pairs = splitOutsideQuotes(el, ';')
    if (!pairs) return null
    let forIp: string | null = null
    const seenKeys = new Set<string>()
    const extras: Array<[string, string]> = []
    for (const pair of pairs) {
      const eq = pair.indexOf('=')
      if (eq <= 0) return null
      const key = pair.slice(0, eq).trim().toLowerCase()
      const rawVal = pair.slice(eq + 1).trim()
      if (!STRUCTURED_PARAM_KEY_RE.test(key) || !rawVal || seenKeys.has(key)) return null // @syntactic-regex: RFC 7239 param-key token grammar
      seenKeys.add(key)
      if (key === 'for') {
        forIp = forwardedNodeIp(rawVal)
        if (!forIp) return null
        continue
      }
      const val = parseForwardedParamValue(rawVal)
      if (!val) return null
      extras.push([key, val])
      hasNonFor = true
    }
    if (forIp === null) return null
    chain.push(forIp)
    extras.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))
    hopParams.push(extras.map(([k, v]) => `${k}=${JSON.stringify(v)}`).join(';'))
  }
  if (chain.length === 0) return null
  return {
    format: isForwarded ? 'forwarded' : 'ip_chain',
    canonicalChain: chain.join(', '),
    hops: chain,
    clientIp: chain[0]!,
    nonForParams: hasNonFor ? hopParams.map((p, i) => `${i}:${p}`).join('|') : '',
  }
}

const sameParsedIdentity = (a: ParsedXff | null, b: ParsedXff | null): boolean =>
  a === null && b === null
    ? true
    : a !== null &&
      b !== null &&
      a.format === b.format &&
      a.canonicalChain === b.canonicalChain &&
      a.nonForParams === b.nonForParams

function parseClientIdentityHeader(
  headers: HeadersLike,
  axis: SpoofAxis,
): {
  present: boolean
  valid: boolean
  parsed: ParsedXff | null
} {
  const bad = { present: true, valid: false, parsed: null }
  const name = axisName(axis)
  if (name === null) return { present: false, valid: true, parsed: null }
  const hdr = getUniqueHeaderCI(headers, name)
  if (!hdr.ok) return bad
  if (hdr.value === null) return { present: false, valid: true, parsed: null }
  const trimmed = hdr.value.trim()
  if (!trimmed || HEADER_CTL_RE.test(trimmed)) return bad // @syntactic-regex: RFC 9110 field-value CTL ban
  const parsed = parseClientIdentityChain(trimmed)
  if (!parsed) return bad
  return {
    present: true,
    valid: true,
    parsed,
  }
}

function splitOutsideQuotes(raw: string, delimiter: ',' | ';'): string[] | null {
  const parts: string[] = []
  let inQuotes = false,
    escaped = false,
    start = 0
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i]!
    if (inQuotes) {
      if (escaped) {
        if (ch !== '"' && ch !== '\\') return null
        escaped = false
      } else if (ch === '\\') escaped = true
      else if (ch === '"') inQuotes = false
    } else if (ch === '"') inQuotes = true
    else if (ch === delimiter) {
      parts.push(raw.slice(start, i).trim())
      if (parts.length >= STRUCTURED_SEGMENT_BOUND) return null
      start = i + 1
    }
  }
  if (inQuotes || escaped) return null
  parts.push(raw.slice(start).trim())
  return parts
}

function parseSfString(raw: string): string | null {
  if (raw.length < 2 || raw[0] !== '"' || raw[raw.length - 1] !== '"') return null
  let out = ''
  for (let i = 1; i < raw.length - 1;) {
    const ch = raw[i]!
    if (ch === '\\') {
      if (i + 1 >= raw.length - 1) return null
      const next = raw[i + 1]!
      if (next !== '"' && next !== '\\') return null
      out += next
      i += 2
    } else if (ch === '"') return null
    else {
      const code = raw.charCodeAt(i)
      if (code < 0x20 || code > 0x7e) return null
      out += ch
      i += 1
    }
  }
  return out.length > 0 ? out : null
}

function parseParamSegment(seg: string): { key: string; value: string | null } | null {
  const eqIdx = seg.indexOf('=')
  if (eqIdx === -1) {
    const key = seg.trim().toLowerCase()
    return STRUCTURED_PARAM_KEY_RE.test(key) ? { key, value: null } : null
  }
  const key = seg.slice(0, eqIdx).trim().toLowerCase(),
    value = seg.slice(eqIdx + 1).trim()
  return STRUCTURED_PARAM_KEY_RE.test(key) && value ? { key, value } : null
}

function splitStructuredHeader(raw: string, tag: 'ratelimit_header' | 'ratelimit_policy') {
  const prefix = tag === 'ratelimit_policy' ? 'ratelimit_policy' : 'ratelimit_header'
  const inv =
    tag === 'ratelimit_policy' ? 'invalid_ratelimit_policy_header' : 'invalid_ratelimit_header'
  if (raw.length > STRUCTURED_HEADER_CHAR_BOUND)
    return { ok: false as const, reason: `${prefix}_too_long` }
  if (HEADER_CTL_RE.test(raw)) return { ok: false as const, reason: inv }
  const trimmed = raw.trim()
  if (!trimmed) return { ok: false as const, reason: `empty_${prefix}` }
  const commaParts = splitOutsideQuotes(trimmed, ',')
  return commaParts
    ? { ok: true as const, trimmed, commaParts }
    : { ok: false as const, reason: inv }
}

function parseStructuredRateLimit(raw: string): ParsedStructuredRateLimit {
  const bad = (reason: string): ParsedStructuredRateLimit => ({
    ok: false,
    policyName: null,
    limit: null,
    remaining: null,
    reset: null,
    reason,
  })
  const split = splitStructuredHeader(raw, 'ratelimit_header')
  if (!split.ok) return bad(split.reason)
  const { trimmed, commaParts } = split

  let limit: number | null = null,
    remaining: number | null = null,
    reset: number | null = null
  const seenKeys = new Set<string>()
  const applyParam = (key: string, value: string | null): string | null => {
    if (seenKeys.has(key)) return 'duplicate_ratelimit_param'
    seenKeys.add(key)
    if (key === 'limit') {
      const n = parseNonNegInt(value)
      if (n === null) return 'invalid_ratelimit_limit'
      limit = n
    } else if (key === 'remaining' || key === 'r') {
      if (remaining !== null) return 'duplicate_ratelimit_remaining'
      const n = parseNonNegInt(value)
      if (n === null) return 'invalid_ratelimit_remaining'
      remaining = n
    } else if (key === 'reset' || key === 't') {
      if (reset !== null) return 'duplicate_ratelimit_reset'
      const n = parseNonNegInt(value)
      if (n === null) return 'invalid_ratelimit_reset'
      reset = n
    }
    return null
  }

  const inv = 'invalid_ratelimit_header'
  if (trimmed.startsWith('"')) {
    if (commaParts.length !== 1) return bad('multi_policy_ratelimit_ambiguous')
    const segs = splitOutsideQuotes(commaParts[0]!, ';')
    if (!segs || segs.length < 2 || segs.some(s => !s)) return bad(inv)
    const policyName = parseSfString(segs[0]!)
    if (!policyName) return bad('invalid_ratelimit_policy_name')
    for (let i = 1; i < segs.length; i += 1) {
      const param = parseParamSegment(segs[i]!)
      if (!param) return bad(inv)
      const err = applyParam(param.key, param.value)
      if (err) return bad(err)
    }
    return remaining === null && reset === null && limit === null
      ? bad('empty_ratelimit_params')
      : { ok: true, policyName, limit, remaining, reset }
  }

  if (commaParts.some(p => !p)) return bad(inv)
  const allowSemi = commaParts.length === 1
  for (const member of commaParts) {
    const segs = splitOutsideQuotes(member, ';')
    if (!segs || segs.length === 0 || segs.some(s => !s)) return bad(inv)
    const head = parseParamSegment(segs[0]!)
    if (!head || head.value === null) return bad(inv)
    const headKnown = STRUCTURED_RL_KNOWN_KEYS.has(head.key)
    const headErr = applyParam(head.key, head.value)
    if (headErr) return bad(headErr)
    for (let i = 1; i < segs.length; i += 1) {
      const sub = parseParamSegment(segs[i]!)
      if (!sub) return bad(inv)
      if (STRUCTURED_RL_KNOWN_KEYS.has(sub.key)) {
        if (!allowSemi || !headKnown) return bad('ambiguous_ratelimit_subparam')
        const subErr = applyParam(sub.key, sub.value)
        if (subErr) return bad(subErr)
      }
    }
  }
  return remaining === null && reset === null && limit === null
    ? bad('empty_ratelimit_params')
    : { ok: true, policyName: null, limit, remaining, reset }
}

function parseStructuredRateLimitPolicy(raw: string): ParsedStructuredRateLimitPolicy {
  const bad = (reason: string): ParsedStructuredRateLimitPolicy => ({
    ok: false,
    policyName: null,
    quota: null,
    window: null,
    reason,
  })
  const inv = 'invalid_ratelimit_policy_header'
  const split = splitStructuredHeader(raw, 'ratelimit_policy')
  if (!split.ok) return bad(split.reason)
  if (split.commaParts.length !== 1) return bad('multi_policy_ratelimit_policy_ambiguous')
  const segs = splitOutsideQuotes(split.commaParts[0]!, ';')
  if (!segs || segs.length === 0 || segs.some(s => !s)) return bad(inv)

  let policyName: string | null = null,
    quota: number | null = null,
    window: number | null = null,
    paramStart = 1
  const head = segs[0]!
  if (head.startsWith('"')) {
    policyName = parseSfString(head)
    if (!policyName) return bad('invalid_ratelimit_policy_name')
  } else if (NON_NEG_INT_RE.test(head)) {
    quota = parseNonNegInt(head)
    if (quota === null) return bad('invalid_ratelimit_policy_quota')
  } else if (head.includes('=')) paramStart = 0
  else return bad(inv)

  const seenKeys = new Set<string>()
  for (let i = paramStart; i < segs.length; i += 1) {
    const param = parseParamSegment(segs[i]!)
    if (!param) return bad(inv)
    if (seenKeys.has(param.key)) return bad('duplicate_ratelimit_policy_param')
    seenKeys.add(param.key)
    if (param.key === 'q') {
      const n = parseNonNegInt(param.value)
      if (n === null) return bad('invalid_ratelimit_policy_quota')
      if (quota !== null && quota !== n) return bad('conflicting_ratelimit_policy_quota')
      quota = n
    } else if (param.key === 'w') {
      const n = parseNonNegInt(param.value)
      if (n === null) return bad('invalid_ratelimit_policy_window')
      window = n
    }
  }
  return quota === null
    ? bad('missing_ratelimit_policy_quota')
    : { ok: true, policyName, quota, window }
}

function readStructuredRL(
  headers: HeadersLike,
): { ok: true; parsed: ParsedStructuredRateLimit | null } | { ok: false; reason: string } {
  const hdr = getUniqueHeaderCI(headers, 'ratelimit')
  if (!hdr.ok) return { ok: false, reason: 'duplicate_ratelimit_header' }
  if (hdr.value === null) return { ok: true, parsed: null }
  const parsed = parseStructuredRateLimit(hdr.value)
  return parsed.ok
    ? { ok: true, parsed }
    : { ok: false, reason: parsed.reason ?? 'invalid_ratelimit_header' }
}

function extractRemaining(
  headers: HeadersLike,
): { ok: true; value: number } | { ok: false; reason: string } {
  const ints = readUniqueIntHeaders(headers, ['ratelimit-remaining', 'x-ratelimit-remaining'])
  if (!ints.ok) return ints
  const rl = readStructuredRL(headers)
  if (!rl.ok) return rl
  const present = [...ints.values, ...(rl.parsed?.remaining != null ? [rl.parsed.remaining] : [])]
  if (present.length === 0) return { ok: false, reason: 'missing' }
  if (new Set(present).size > 1) return { ok: false, reason: 'conflicting_remaining_headers' }
  return { ok: true, value: present[0]! }
}

function extractLimitPolicy(headers: HeadersLike): string | null {
  const ints = readUniqueIntHeaders(headers, ['ratelimit-limit', 'x-ratelimit-limit'])
  const rl = readStructuredRL(headers)
  const polHdr = getUniqueHeaderCI(headers, 'ratelimit-policy')
  if (!ints.ok || !rl.ok || !polHdr.ok) return null
  const quotas = [...ints.values]
  if (rl.parsed?.limit != null) quotas.push(rl.parsed.limit)
  const rlName = rl.parsed?.policyName ?? null
  let polName: string | null = null,
    polWindow: number | null = null
  if (polHdr.value !== null) {
    const parsedPol = parseStructuredRateLimitPolicy(polHdr.value)
    if (!parsedPol.ok || parsedPol.quota === null) return null
    quotas.push(parsedPol.quota)
    polName = parsedPol.policyName
    polWindow = parsedPol.window
  }
  if (quotas.length === 0 || new Set(quotas).size > 1) return null
  if (rlName !== null && polName !== null && rlName !== polName) return null
  const effName = polName ?? rlName,
    parts = [String(quotas[0]!)]
  if (effName !== null) parts.push(`policy=${JSON.stringify(effName)}`)
  if (polWindow !== null) parts.push(`w=${polWindow}`)
  return parts.join(';')
}

const resetExpiryMs = (ts: number, val: number): number =>
  val >= MIN_EPOCH_MS ? val : val >= EPOCH_SECONDS_THRESHOLD ? val * 1000 : ts + val * 1000

function earliestBaselineExpiryMs(
  baseline: readonly XffRateLimitExchange[],
): { ok: true; earliestMs: number | null } | { ok: false; reason: string } {
  let earliest: number | null = null
  const consider = (ms: number): void => {
    if (earliest === null || ms < earliest) earliest = ms
  }
  for (const ex of baseline) {
    // R3-05 review: anchor relative reset / Retry-After deltas to the earliest host instant (startedAt <= ts)
    // so a slow spanned baseline exchange cannot push the rollover cutoff past the actual window expiry.
    const anchorTs =
      typeof ex.startedAt === 'number' && Number.isFinite(ex.startedAt)
        ? Math.min(ex.ts, ex.startedAt)
        : ex.ts
    const resets = readUniqueIntHeaders(ex.responseHeaders, [
      'ratelimit-reset',
      'x-ratelimit-reset',
    ])
    if (!resets.ok) return resets
    for (const val of resets.values) consider(resetExpiryMs(anchorTs, val))
    const rl = readStructuredRL(ex.responseHeaders)
    if (!rl.ok) return rl
    if (rl.parsed?.reset != null) {
      // BH100 review: epoch-form structured resets normalize like legacy ones (never ts + epoch).
      const expiryMs = resetExpiryMs(anchorTs, rl.parsed.reset)
      if (!Number.isSafeInteger(expiryMs)) return { ok: false, reason: 'invalid_ratelimit_reset' }
      consider(expiryMs)
    }
    if (isThrottled(ex.status)) {
      const retryHdr = getUniqueHeaderCI(ex.responseHeaders, 'retry-after')
      if (!retryHdr.ok) return { ok: false, reason: 'duplicate_retry_after' }
      if (retryHdr.value !== null) {
        const delta = parseNonNegInt(retryHdr.value)
        if (delta !== null) consider(anchorTs + delta * 1000)
        else {
          const rawDate = retryHdr.value.trim(),
            parsedDate = Date.parse(rawDate)
          // BH100 review: only an IMF-fixdate binds; zone-less dates parse in host-local time.
          if (!Number.isFinite(parsedDate) || new Date(parsedDate).toUTCString() !== rawDate)
            return { ok: false, reason: 'invalid_retry_after' }
          consider(parsedDate)
        }
      }
    }
  }
  return { ok: true, earliestMs: earliest }
}

/** C84-W2 (M3): a `429` read through the one typed fold (`throttled`). */
const isThrottled = (s: number | null): boolean => foldStatus(s).kind === 'throttled'
/** A bucket-counting arm: any HTTP outcome but a not-found / gone, a `5xx` error, or a non-HTTP (null / unbanded) status. */
const isValidBaselineStatus = (s: number | null): boolean => {
  const o = foldStatus(s)
  return (
    o.kind !== 'not_found' &&
    o.kind !== 'error' &&
    !(o.kind === 'ambiguous' && o.band === 'unknown')
  )
}
/** A spoofed arm must also be a final (non-`1xx`), unthrottled answer. */
const isValidSpoofedStatus = (s: number | null): boolean => {
  const o = foldStatus(s)
  return (
    isValidBaselineStatus(s) &&
    o.kind !== 'throttled' &&
    !(o.kind === 'ambiguous' && o.band === 'informational')
  )
}
const matchesStepOrDepleted = (prev: number, curr: number, step: number, status: number | null) =>
  prev - curr === step || (prev <= step && curr === 0 && isThrottled(status))

type SpoofAxis = { readonly kind: 'header'; readonly name: string } | { readonly kind: 'none' }

function spoofAxisOf(
  first: XffRateLimitExchange | undefined,
  spoofed: XffRateLimitExchange,
): SpoofAxis {
  if (!first || typeof first !== 'object' || typeof spoofed !== 'object') return { kind: 'none' }
  const rotated = diffHeaderNames(first.requestHeaders, spoofed.requestHeaders, null)
  return rotated?.length === 1 && !isExcludedAxisHeader(rotated[0]!)
    ? { kind: 'header', name: rotated[0]! }
    : { kind: 'none' }
}

const axisName = (axis: SpoofAxis): string | null => {
  switch (axis.kind) {
    case 'header':
      return axis.name
    case 'none':
      return null
    default: {
      const never: never = axis
      return never
    }
  }
}

type IdentityCheck<T> =
  | { readonly kind: 'reject'; readonly verdict: ModernSaasOracleVerdict }
  | ({ readonly kind: 'identity' } & T)

/** Step 3: baseline[i] carries a well-formed client identity equal to baseline[0]'s (`first`). */
function baselineIdentityAt(
  ex: XffRateLimitExchange,
  i: number,
  axis: SpoofAxis,
  first: ParsedXff | null,
): IdentityCheck<{ readonly parsed: ParsedXff | null }> {
  const xff = parseClientIdentityHeader(ex.requestHeaders, axis)
  if (!xff.valid) {
    const verdict = rej(
      'invalid_baseline_xff',
      'valid_baseline_xff_ip',
      `baseline[${i}] malformed XFF.`,
    )
    return { kind: 'reject', verdict }
  }
  if (i === 0) return { kind: 'identity', parsed: xff.parsed }
  if (!sameParsedIdentity(xff.parsed, first)) {
    const verdict = rej(
      'inconsistent_baseline_xff',
      'consistent_baseline_client_ip',
      `baseline[${i}] changed XFF.`,
    )
    return { kind: 'reject', verdict }
  }
  return { kind: 'identity', parsed: first }
}

/** Fixed public hops a private-peer proof keeps at the right of every chain. */
const FIXED_TRAILING_HOPS = 3

/**
 * From a private or loopback socket the host looks like the app's own reverse proxy, so an app that trusts private peers
 * (or its nearest 1..3 hops) correctly reads the client address we wrote. Only a rotation to the left of three identical
 * public hops shows that the app reads an address no such setting trusts.
 */
function rotatesLeftOfFixedPublicHops(
  axis: SpoofAxis,
  baseXff: ParsedXff | null,
  spoof: ParsedXff,
): boolean {
  const name = axisName(axis)
  if (name !== 'x-forwarded-for' && name !== 'forwarded') return false
  if (baseXff === null) return false
  if (baseXff.hops.length < FIXED_TRAILING_HOPS || spoof.hops.length <= FIXED_TRAILING_HOPS)
    return false
  const baseTail = baseXff.hops.slice(-FIXED_TRAILING_HOPS)
  const spoofTail = spoof.hops.slice(-FIXED_TRAILING_HOPS)
  return baseTail.every((hop, i) => hop === spoofTail[i] && !isPrivateOrLocalIp(hop))
}

/** Step 4: spoofed + spoofedFollowUp carry the same valid client identity, distinct from the baseline's. */
function spoofIdentityOf(
  spoofed: XffRateLimitExchange,
  follow: XffRateLimitExchange,
  axis: SpoofAxis,
  baseXff: ParsedXff | null,
  egressIp: string,
): IdentityCheck<{ readonly spoof: ParsedXff }> {
  const reject = (verdict: ModernSaasOracleVerdict) => ({ kind: 'reject', verdict }) as const
  const spoofXff = parseClientIdentityHeader(spoofed.requestHeaders, axis),
    followXff = parseClientIdentityHeader(follow.requestHeaders, axis)
  const spoof = spoofXff.present && spoofXff.valid ? spoofXff.parsed : null
  if (!spoof) {
    return reject(
      rej(
        'missing_or_invalid_spoofed_xff',
        'valid_spoofed_ipv4_or_ipv6_xff',
        'Spoofed lacks valid IPv4/IPv6 XFF.',
      ),
    )
  }
  if (
    !followXff.present ||
    !followXff.valid ||
    !followXff.parsed ||
    !sameParsedIdentity(followXff.parsed, spoof)
  ) {
    return reject(
      rej(
        'followup_xff_mismatch',
        'same_spoofed_xff_on_followup',
        'spoofedFollowUp XFF differs from spoofed.',
      ),
    )
  }
  if (
    baseXff !== null &&
    (spoof.clientIp === baseXff.clientIp || spoof.canonicalChain === baseXff.canonicalChain)
  ) {
    return reject(
      rej(
        'spoofed_ip_matches_baseline',
        'distinct_spoofed_client_ip',
        `Spoofed XFF (${spoof.clientIp}) matches baseline.`,
      ),
    )
  }
  if (baseXff === null && spoof.clientIp === egressIp) {
    return reject(
      rej(
        'spoofed_ip_matches_egress_ip',
        'distinct_spoofed_client_ip',
        `Spoofed XFF (${spoof.clientIp}) matches egressIp.`,
      ),
    )
  }
  // R3-05 review: non-`for` RFC 7239 parameters (e.g. `host=`, `proto=`, `by=`) and grammar format must stay
  // invariant across baseline and spoofed so a confounded parameter rotation can never confirm as IP spoofing.
  const expectedNonFor = baseXff?.nonForParams ?? ''
  if (
    (baseXff !== null && spoof.format !== baseXff.format) ||
    spoof.nonForParams !== expectedNonFor
  ) {
    return reject(
      rej(
        'request_headers_asymmetric',
        NEED_HDR,
        `spoofed differs on "${axisName(axis)}" non-identity parameters.`,
        { role: 'spoofed', header: axisName(axis) },
      ),
    )
  }
  if (isPrivateOrLocalIp(egressIp) && !rotatesLeftOfFixedPublicHops(axis, baseXff, spoof)) {
    return reject(
      rej(
        'private_egress_untrusted_proxy_chain',
        'three_identical_public_trailing_hops',
        `The host connects from ${egressIp}, which the app may trust as its own proxy. Send X-Forwarded-For (or ` +
          'Forwarded) on every arm, ending in the same three public addresses; change only the address before them.',
        { egressIp, spoofHeader: axisName(axis) },
      ),
    )
  }
  return { kind: 'identity', spoof }
}

/** Step 6: the post-spoof control carries the baseline's client identity (else the rejection). */
function controlIdentityMismatch(
  ctrl: XffRateLimitExchange,
  axis: SpoofAxis,
  baseXff: ParsedXff | null,
): ModernSaasOracleVerdict | null {
  const ctrlXff = parseClientIdentityHeader(ctrl.requestHeaders, axis)
  return !ctrlXff.valid || !sameParsedIdentity(ctrlXff.parsed, baseXff)
    ? rej(
        'control_xff_mismatch',
        'post_spoof_control_same_baseline_ip',
        'postSpoofControl XFF differs from baseline.',
      )
    : null
}

/** K2: the response advertises no limit policy at all (every header `extractLimitPolicy` reads is absent, unique). */
function limitPolicyAbsent(headers: HeadersLike): boolean {
  return [
    getUniqueHeaderCI(headers, 'ratelimit-limit'),
    getUniqueHeaderCI(headers, 'x-ratelimit-limit'),
    getUniqueHeaderCI(headers, 'ratelimit'),
    getUniqueHeaderCI(headers, 'ratelimit-policy'),
  ].every(h => h.ok && h.value === null)
}

/** A final unthrottled answer the limiter let through: a `2xx` or `3xx` (C84-W2 typed fold). */
const isPassedStatus = (s: number | null): boolean => {
  const kind = foldStatus(s).kind
  return kind === 'ok' || kind === 'redirect'
}

interface ThrottleWitnessInput {
  readonly baseline: readonly XffRateLimitExchange[]
  readonly spoofed: XffRateLimitExchange
  readonly follow: XffRateLimitExchange
  readonly ctrl: XffRateLimitExchange
  readonly axis: SpoofAxis
  readonly sig: {
    readonly origin: string
    readonly method: string
    readonly path: string
    readonly egressIp: string
  }
  readonly spoofArm: ClockArm
  readonly spoofDeltaMs: number
  readonly totalSpanMs: number
}

/**
 * K2 throttle witness (no arm advertises a limit policy, so no `RateLimit-Remaining` arithmetic exists):
 *   a. the baseline identity's own burst drains the limiter: one exact pass status, then >= 2 consecutive `429`s;
 *   b. spoofed AND spoofedFollowUp (one distinct client identity) answer with that exact unthrottled pass status;
 *   c. the post-spoof control on the baseline identity is still `429`;
 *   d. natural recovery is ruled out ONLY by baseline reset / Retry-After expiry evidence post-dating the spoofed arm;
 *      with none it rejects `missing_reset_evidence` (BH100): unobserved pre-baseline sliding-log entries free slots at
 *      an unknown spacing, so no host-span bound over the observed arms rules a shared-bucket pass / 429 / pass out.
 */
function evaluateThrottleWitness(w: ThrottleWitnessInput): ModernSaasOracleVerdict {
  const { baseline, spoofed, follow, ctrl, axis } = w
  const statusOf = (ex: XffRateLimitExchange) => String(ex.status ?? 'null')
  const passStatus = baseline[0]!.status
  let baseXff: ParsedXff | null = null,
    passCount = 0
  for (let i = 0; i < baseline.length; i += 1) {
    const ex = baseline[i]!
    const inPassPrefix = i === passCount && isPassedStatus(ex.status) && ex.status === passStatus
    if (inPassPrefix) passCount += 1
    else if (passCount === 0 || !isThrottled(ex.status))
      return rej(
        'throttle_baseline_not_burst',
        'baseline_passes_then_429_burst',
        `baseline[${i}] status ${statusOf(ex)} breaks the ${String(passStatus ?? 'null')}...->429 burst.`,
      )
    const xff = baselineIdentityAt(ex, i, axis, baseXff)
    if (xff.kind === 'reject') return xff.verdict
    baseXff = xff.parsed
  }
  const throttledCount = baseline.length - passCount
  if (throttledCount < 2)
    return rej(
      'throttle_streak_too_short',
      'at_least_two_consecutive_baseline_429',
      `Baseline ends with ${throttledCount} consecutive 429(s); send >= 2.`,
    )
  if (spoofed.status !== passStatus)
    return rej(
      'throttle_spoof_not_passed',
      'spoofed_answers_like_unthrottled_baseline',
      `Spoofed status ${statusOf(spoofed)} != unthrottled baseline ${String(passStatus)}.`,
    )
  if (follow.status !== passStatus)
    return rej(
      'throttle_followup_not_passed',
      'followup_answers_like_unthrottled_baseline',
      `FollowUp status ${statusOf(follow)} != unthrottled baseline ${String(passStatus)}.`,
    )
  const spoofId = spoofIdentityOf(spoofed, follow, axis, baseXff, w.sig.egressIp)
  if (spoofId.kind === 'reject') return spoofId.verdict
  if (!isThrottled(ctrl.status))
    return rej(
      'throttle_control_not_throttled',
      'post_spoof_control_still_429',
      `postSpoofControl status ${statusOf(ctrl)} (baseline limiter no longer engaged).`,
    )
  const ctrlMismatch = controlIdentityMismatch(ctrl, axis, baseXff)
  if (ctrlMismatch) return ctrlMismatch

  const expiryCheck = earliestBaselineExpiryMs(baseline)
  if (!expiryCheck.ok)
    return rej(
      'invalid_reset_header',
      'valid_ratelimit_reset_header',
      `Invalid reset header (${expiryCheck.reason}).`,
    )
  const lastBase = baseline[baseline.length - 1]!,
    firstThrottled = baseline[passCount]!
  const sentOf = (ex: XffRateLimitExchange): number => ex.startedAt ?? ex.ts
  const doneOf = (ex: XffRateLimitExchange): number => ex.endedAt ?? ex.ts
  const quietMs = sentOf(lastBase) - doneOf(firstThrottled)
  // R3-05 review (BH100 doctrine): without reset / Retry-After evidence no wire fact rules out natural recovery. A
  // sliding log still holding unobserved pre-baseline entries frees slots at their own (unknown) spacing, so no span
  // bound over the observed arms separates pass / 429 / pass on one shared bucket from a spoofed bypass.
  if (expiryCheck.earliestMs === null)
    return rejectModernSaasVerdict(
      'xff_ratelimit_bypass',
      'xff_missing_reset_evidence',
      ['valid_ratelimit_reset_header'],
      'Baseline lacks reset / Retry-After evidence.',
    )
  const cutoff = expiryCheck.earliestMs - CLOCK_SKEW_MARGIN_MS
  const expiryArm: ClockArm = { span: hostInstantOf(cutoff), timestampMs: cutoff }
  if (!strictlyBeforeByHostOrder(w.spoofArm, expiryArm, legacyClockStrictlyBefore))
    return rej(
      'ratelimit_window_rolled_over',
      'no_natural_window_rollover',
      `Spoofed (${spoofed.ts}) near expiry (${expiryCheck.earliestMs}).`,
    )

  const id = (ex: XffRateLimitExchange) => ex.hostWitness.signedExchangeId
  return Object.freeze({
    confirmed: true,
    oracleId: 'xff_ratelimit_bypass',
    reason:
      `Confirmed XFF rate-limit bypass on ${w.sig.method} ${w.sig.origin}${w.sig.path}: baseline ` +
      `${passCount}x${String(passStatus)} then ${throttledCount}x429, spoofed ${spoofId.spoof.clientIp} ` +
      `${String(passStatus)}/${String(passStatus)}, control 429 (expiry_evidence).`,
    rejectedBy: null,
    missingEvidence: Object.freeze([]),
    // Witness facts lead the evidence so a length-truncated `verification.observed` still carries them.
    evidence: Object.freeze({
      witness: 'throttle_differential',
      passStatus,
      baselinePassCount: passCount,
      baselineThrottledCount: throttledCount,
      spoofHeader: axisName(axis),
      spoofedClientIp: spoofId.spoof.clientIp,
      baselineClientIp: baseXff?.clientIp ?? null,
      origin: w.sig.origin,
      method: w.sig.method,
      normalizedPath: w.sig.path,
      limitPolicy: null,
      egressIp: w.sig.egressIp,
      baselineExchangeIds: Object.freeze(baseline.map(id)),
      spoofedExchangeId: id(spoofed),
      spoofedFollowUpExchangeId: id(follow),
      postSpoofControlExchangeId: id(ctrl),
      throttledQuietMs: quietMs,
      recovery: 'expiry_evidence',
      spoofDeltaMs: w.spoofDeltaMs,
      totalSpanMs: w.totalSpanMs,
    }),
  })
}

export function evaluateXffRateLimitBypass(
  input: XffRateLimitBypassInput,
): ModernSaasOracleVerdict {
  if (!input || typeof input !== 'object' || !Array.isArray(input.baseline) || !input.spoofed) {
    return rejectModernSaasVerdict(
      'xff_ratelimit_bypass',
      'xff_malformed_input',
      ['baseline', 'spoofed', 'spoofedFollowUp', 'postSpoofControl'],
      'Requires baseline (>=3), spoofed, spoofedFollowUp, and postSpoofControl.',
    )
  }
  if (!input.postSpoofControl)
    return rej(
      'missing_post_spoof_control',
      'mandatory_post_spoof_control',
      'Missing postSpoofControl.',
    )
  if (!input.spoofedFollowUp)
    return rej(
      'missing_spoof_followup',
      'mandatory_second_spoof_exchange',
      'Missing spoofedFollowUp.',
    )
  if (input.baseline.length < 3) {
    return rej(
      'insufficient_baseline',
      'at_least_three_baseline_exchanges',
      `Baseline < 3 (${input.baseline.length}).`,
    )
  }

  const { baseline, spoofed, spoofedFollowUp: follow, postSpoofControl: ctrl } = input
  const all = [
    ...baseline.map((ex, idx) => ({ role: `baseline[${idx}]`, ex })),
    { role: 'spoofed', ex: spoofed },
    { role: 'spoofedFollowUp', ex: follow },
    { role: 'postSpoofControl', ex: ctrl },
  ]

  // 0. ORACLE-SHAPE-11: the spoof axis is the ONE non-credential request header whose value differs between
  // baseline[0] and the spoofed arm (any name). Zero, several, or a credential-carrier rotation leave no axis, so
  // every header stays compared and the custody loop / step 4 reject exactly as before.
  const axis = spoofAxisOf(baseline[0], spoofed)
  // K2: no arm advertises a limit policy (absent, never malformed) and the baseline met a `429`: the throttle witness
  // replaces the remaining-header bucket arithmetic (steps 3-6); every other input keeps the header path verbatim.
  const throttleMode =
    all.every(
      ({ ex }) => !!ex && typeof ex === 'object' && limitPolicyAbsent(ex.responseHeaders),
    ) && baseline.some(ex => !!ex && typeof ex === 'object' && isThrottled(ex.status))

  // 1. Custody, distinct IDs, timestamps, identical target/actor/credential/body/egressIp/non-XFF headers/policy
  const seenIds = new Set<string>(),
    traceIds: Array<string | null> = []
  let exp: {
    origin: string
    method: string
    path: string
    actor: string
    credFp: string
    bodyHash: string
    egressIp: string
    headersKey: string
    limit: string | null
  } | null = null

  for (const { role, ex } of all) {
    if (!ex || typeof ex !== 'object')
      return rej('malformed_exchange', 'valid_exchange_record', `${role} is malformed.`)
    if (!isHostVerifiedExchangeWitness(ex.hostWitness)) {
      return rej(
        'unverified_exchange',
        'branded_host_verified_witness',
        `${role} invalid hostWitness.`,
        { role },
      )
    }
    const id = ex.hostWitness.signedExchangeId
    if (
      ex.signedExchangeId !== undefined &&
      (typeof ex.signedExchangeId !== 'string' || ex.signedExchangeId.trim() !== id)
    ) {
      return rej(
        'unverified_exchange',
        'matching_signed_exchange_id',
        `${role} signedExchangeId mismatch.`,
      )
    }
    if (seenIds.has(id))
      return rej(
        'duplicate_exchange_id',
        'distinct_signed_exchange_ids',
        `Duplicate "${id}" in ${role}.`,
        { role },
      )
    seenIds.add(id)
    if (
      typeof ex.ts !== 'number' ||
      !Number.isInteger(ex.ts) ||
      ex.ts < MIN_EPOCH_MS ||
      ex.ts > MAX_EPOCH_MS
    ) {
      return rej('invalid_timestamp', 'valid_epoch_ms_timestamp', `${role} invalid ts.`, { role })
    }
    const origin = normalizeHttpOrigin(ex.origin)
    if (!origin)
      return rej('invalid_origin', 'valid_http_or_https_origin', `${role} invalid origin.`)
    const method = cleanStr(ex.method).toUpperCase()
    if (!method || !HTTP_METHOD_RE.test(method))
      return rej('invalid_method', 'valid_http_method', `${role} invalid method.`)
    const norm = normalizeCleanPath(ex.path, true)
    if (!norm) return rej('invalid_path', 'valid_normalized_path', `${role} invalid path.`)
    // Query-keyed limiter buckets: the target is the path plus its exact wire query, never the path alone.
    const pq = cleanStr(ex.path).split('#')[0]!
    const path = pq.includes('?') ? norm + pq.slice(pq.indexOf('?')) : norm
    const actor = cleanStr(ex.actor).toLowerCase()
    if (!actor || CONTROL_OR_SPACE_RE.test(actor))
      return rej('actor_mismatch', 'host_attested_actor', `${role} missing actor.`, { role })
    const credFp = cleanStr(ex.credentialFingerprint).toLowerCase()
    if (!CREDENTIAL_FP_RE.test(credFp)) {
      return rej(
        'credential_fingerprint_mismatch',
        'host_attested_credential_fingerprint',
        `${role} invalid credentialFingerprint.`,
        { role },
      )
    }
    const bodyHash = cleanStr(ex.requestBodyHash).toLowerCase()
    if (!bodyHash || CONTROL_OR_SPACE_RE.test(bodyHash))
      return rej('missing_request_body_hash', 'request_body_hash', `${role} missing bodyHash.`)
    const egressIp = canonicalizeIp(ex.egressIp)
    if (!egressIp)
      return rej('invalid_egress_ip', 'broker_attested_egress_ip', `${role} invalid egressIp.`)
    const limit = throttleMode ? null : extractLimitPolicy(ex.responseHeaders)
    if (!limit && !throttleMode)
      return rej(
        'missing_or_invalid_limit_policy',
        'consistent_ratelimit_limit_policy',
        `${role} missing/invalid limit policy.`,
      )
    const traceHdr = getUniqueHeaderCI(ex.requestHeaders, 'x-kovo-trace-id')
    if (!traceHdr.ok)
      return rej('trace_id_partition', NEED_TRACE, `${role} duplicate x-kovo-trace-id.`, { role })
    if (traceHdr.value !== null) {
      const t = traceHdr.value.trim()
      if (!t || HEADER_CTL_RE.test(t))
        return rej('trace_id_partition', NEED_TRACE, `${role} malformed x-kovo-trace-id.`, { role })
      traceIds.push(t)
    } else traceIds.push(null)
    const headersKey = canonicalNonAxisHeaders(ex.requestHeaders, axisName(axis))
    if (headersKey === null) {
      return rej('request_headers_asymmetric', NEED_HDR, `${role} duplicate header.`, {
        role,
        header: '<duplicate>',
      })
    }

    if (!exp) {
      exp = { origin, method, path, actor, credFp, bodyHash, egressIp, headersKey, limit }
    } else {
      if (origin !== exp.origin || method !== exp.method || path !== exp.path) {
        return rej('target_mismatch', 'identical_origin_method_path', `${role} mismatches target.`)
      }
      if (actor !== exp.actor) {
        return rej(
          'actor_mismatch',
          'identical_actor_across_sequence',
          `${role} actor ${actor} !== ${exp.actor}.`,
          {
            role,
            actor,
            expectedActor: exp.actor,
          },
        )
      }
      if (credFp !== exp.credFp) {
        return rej(
          'credential_fingerprint_mismatch',
          'identical_credential_fingerprint_across_sequence',
          `${role} credFp mismatch.`,
          { role },
        )
      }
      if (bodyHash !== exp.bodyHash)
        return rej('request_body_mismatch', 'identical_request_body', `${role} bodyHash mismatch.`)
      if (egressIp !== exp.egressIp)
        return rej('egress_ip_mismatch', 'identical_broker_egress_ip', `${role} egressIp mismatch.`)
      if (headersKey !== exp.headersKey) {
        const diffHdr =
          diffHeaderNames(baseline[0]!.requestHeaders, ex.requestHeaders, axisName(axis))?.[0] ??
          '<duplicate>'
        return rej('request_headers_asymmetric', NEED_HDR, `${role} differs on "${diffHdr}".`, {
          role,
          header: diffHdr,
        })
      }
      if (limit !== exp.limit)
        return rej(
          'limit_policy_mismatch',
          'identical_ratelimit_limit_policy',
          `${role} limit mismatch.`,
        )
    }
  }
  const baseSig = exp!

  // 1b. x-kovo-trace-id nonce invariant: all absent, all identical, or all pairwise distinct
  const presentTraceIds = traceIds.filter((v): v is string => v !== null)
  if (presentTraceIds.length > 0) {
    if (presentTraceIds.length !== all.length) {
      return rej(
        'trace_id_partition',
        NEED_TRACE,
        `x-kovo-trace-id present on ${presentTraceIds.length}/${all.length}.`,
      )
    }
    const exactUnique = new Set(presentTraceIds).size,
      lowerUnique = new Set(presentTraceIds.map(v => v.toLowerCase())).size
    if (exactUnique !== 1 && lowerUnique !== all.length) {
      return rej(
        'trace_id_partition',
        NEED_TRACE,
        `x-kovo-trace-id partially reused (${exactUnique}/${all.length}).`,
      )
    }
  }

  // 2. Host-ordered sequence & window bounds. FIX-QA-03AAD72E4-ORDER-PINS-BATCH1: on host spans (`host-order.ts`), so
  // an overlapping / concurrent pair (or a malformed / one-sided span) is no order; untimed pairs keep the `ts` order.
  // R3-05 review: spans must lie on the epoch-ms clock and bracket `ex.ts` so non-epoch spans never bypass rollover.
  const arm = (ex: XffRateLimitExchange): ClockArm => {
    const raw = hostSpanOf(ex.startedAt, ex.endedAt)
    const span =
      typeof raw === 'object' &&
      'sent' in raw &&
      (raw.sent < MIN_EPOCH_MS || raw.done > MAX_EPOCH_MS || ex.ts < raw.sent || ex.ts > raw.done)
        ? 'malformed'
        : raw
    return { span, timestampMs: ex.ts }
  }
  const precedes = (a: XffRateLimitExchange, b: XffRateLimitExchange): boolean =>
    strictlyBeforeByHostOrder(arm(a), arm(b), legacyClockBefore)
  for (let i = 1; i < baseline.length; i += 1) {
    if (!precedes(baseline[i - 1]!, baseline[i]!))
      return rej(
        'non_monotonic_timestamps',
        'monotonic_timestamps',
        `baseline[${i}] precedes [${i - 1}].`,
      )
  }
  const firstBase = baseline[0]!,
    lastBase = baseline[baseline.length - 1]!
  if (!precedes(lastBase, spoofed))
    return rej(
      'spoof_before_baseline',
      'spoof_after_baseline_last',
      'spoofed precedes final baseline.',
    )
  if (!precedes(spoofed, follow))
    return rej('followup_before_spoof', 'followup_after_spoof', 'spoofedFollowUp precedes spoofed.')
  if (!precedes(spoofed, ctrl))
    return rej('control_before_spoof', 'control_after_spoof', 'postSpoofControl precedes spoofed.')
  const spoofDeltaMs = spoofed.ts - lastBase.ts
  const spoofSpanDeltaMs = Math.max(
    spoofDeltaMs,
    (spoofed.endedAt ?? spoofed.ts) - Math.min(lastBase.ts, lastBase.startedAt ?? lastBase.ts),
  )
  if (spoofSpanDeltaMs > MAX_SPOOF_DELTA_MS)
    return rej(
      'spoof_delay_exceeded',
      'spoof_within_30000ms',
      `Spoof delay ${spoofSpanDeltaMs}ms > ${MAX_SPOOF_DELTA_MS}ms.`,
    )
  const totalSpanMs = Math.max(follow.ts, ctrl.ts) - firstBase.ts
  const totalWindowMs = Math.max(
    totalSpanMs,
    Math.max(follow.endedAt ?? follow.ts, ctrl.endedAt ?? ctrl.ts) -
      Math.min(firstBase.ts, firstBase.startedAt ?? firstBase.ts),
  )
  if (totalWindowMs > MAX_TOTAL_SPAN_MS) {
    return rej(
      'sequence_window_exceeded',
      'sequence_within_60000ms',
      `Span ${totalWindowMs}ms > ${MAX_TOTAL_SPAN_MS}ms.`,
    )
  }

  if (throttleMode)
    return evaluateThrottleWitness({
      baseline,
      spoofed,
      follow,
      ctrl,
      axis,
      sig: baseSig,
      spoofArm: arm(spoofed),
      spoofDeltaMs,
      totalSpanMs,
    })

  // 3. Baseline consistent XFF + consistent positive decrement step
  let baseXff: ParsedXff | null = null
  const baseRem: number[] = []
  for (let i = 0; i < baseline.length; i += 1) {
    const ex = baseline[i]!
    if (!isValidBaselineStatus(ex.status)) {
      return rej(
        'invalid_baseline_status',
        'valid_baseline_status',
        `baseline[${i}] status ${String(ex.status ?? 'null')}.`,
      )
    }
    const xff = baselineIdentityAt(ex, i, axis, baseXff)
    if (xff.kind === 'reject') return xff.verdict
    baseXff = xff.parsed
    const rem = extractRemaining(ex.responseHeaders)
    if (!rem.ok)
      return rej(
        'missing_or_invalid_remaining',
        NEED_REM,
        `baseline[${i}] invalid remaining (${rem.reason}).`,
      )
    baseRem.push(rem.value)
  }
  const step = baseRem[0]! - baseRem[1]!
  if (step <= 0)
    return rej(
      'baseline_not_decrementing',
      'strict_consistent_baseline_decrement',
      `Baseline did not decrement (${baseRem[0]}->${baseRem[1]}).`,
    )
  for (let i = 2; i < baseRem.length; i += 1) {
    const prev = baseRem[i - 1]!,
      curr = baseRem[i]!
    if (!matchesStepOrDepleted(prev, curr, step, baseline[i]!.status)) {
      return rej(
        'baseline_inconsistent_step',
        'consistent_baseline_decrement_step',
        `baseline[${i}] (${prev}->${curr}) violates step ${step}.`,
      )
    }
  }
  const firstRem = baseRem[0]!,
    lastRem = baseRem[baseRem.length - 1]!

  // 4. Spoofed + spoofedFollowUp: same valid distinct IPv4/IPv6 XFF, fresh reset, consistent decrement
  if (!isValidSpoofedStatus(spoofed.status))
    return rej(
      'invalid_spoofed_status',
      'valid_spoofed_status',
      `Spoofed status ${String(spoofed.status ?? 'null')}.`,
    )
  if (!isValidBaselineStatus(follow.status)) {
    return rej(
      'invalid_followup_status',
      'valid_followup_status',
      `FollowUp status ${String(follow.status ?? 'null')}.`,
    )
  }
  const spoofId = spoofIdentityOf(spoofed, follow, axis, baseXff, baseSig.egressIp)
  if (spoofId.kind === 'reject') return spoofId.verdict
  const spoofXff = spoofId.spoof
  const spoofRem = extractRemaining(spoofed.responseHeaders),
    followRem = extractRemaining(follow.responseHeaders)
  if (!spoofRem.ok)
    return rej('missing_or_invalid_spoofed_remaining', NEED_REM, 'Spoofed invalid remaining.')
  if (!followRem.ok)
    return rej('missing_or_invalid_followup_remaining', NEED_REM, 'FollowUp invalid remaining.')
  if (spoofRem.value <= lastRem || spoofRem.value < firstRem) {
    return rej(
      'quota_not_reset_to_fresh_bucket',
      'spoofed_remaining_reset_to_baseline_initial',
      `Spoofed (${spoofRem.value}) <= ${lastRem}/${firstRem}.`,
    )
  }
  if (!matchesStepOrDepleted(spoofRem.value, followRem.value, step, follow.status)) {
    return rej(
      'spoof_followup_inconsistent_decrement',
      'consistent_spoof_bucket_decrement',
      `FollowUp (${followRem.value}) violates step ${step}.`,
    )
  }

  // 5. Earliest baseline expiry across ALL reset/Retry-After/structured headers with 1000ms skew margin
  const expiryCheck = earliestBaselineExpiryMs(baseline)
  if (!expiryCheck.ok)
    return rej(
      'invalid_reset_header',
      'valid_ratelimit_reset_header',
      `Invalid reset header (${expiryCheck.reason}).`,
    )
  // BH100: no reset/Retry-After evidence cannot rule out a rollover; missing evidence, never a pass.
  if (expiryCheck.earliestMs === null)
    return rejectModernSaasVerdict(
      'xff_ratelimit_bypass',
      'xff_missing_reset_evidence',
      ['valid_ratelimit_reset_header'],
      'Baseline lacks reset evidence.',
    )
  const expiryCutoff = expiryCheck.earliestMs - CLOCK_SKEW_MARGIN_MS
  const expiryArm: ClockArm = {
    span: hostInstantOf(expiryCutoff),
    timestampMs: expiryCutoff,
  }
  if (!strictlyBeforeByHostOrder(arm(spoofed), expiryArm, legacyClockStrictlyBefore)) {
    return rej(
      'ratelimit_window_rolled_over',
      'no_natural_window_rollover',
      `Spoofed (${spoofed.ts}) near expiry (${expiryCheck.earliestMs}).`,
    )
  }

  // 6. Mandatory post-spoof IP-A control must decrement by step (or stay 0 with 429)
  if (!isValidBaselineStatus(ctrl.status)) {
    return rej(
      'invalid_control_status',
      'valid_post_spoof_control_status',
      `Control status ${String(ctrl.status ?? 'null')}.`,
    )
  }
  const ctrlMismatch = controlIdentityMismatch(ctrl, axis, baseXff)
  if (ctrlMismatch) return ctrlMismatch
  const ctrlRem = extractRemaining(ctrl.responseHeaders)
  if (!ctrlRem.ok)
    return rej('missing_or_invalid_control_remaining', NEED_REM, 'Control invalid remaining.')
  if (!matchesStepOrDepleted(lastRem, ctrlRem.value, step, ctrl.status)) {
    return rej(
      ctrlRem.value > lastRem ? 'control_bucket_also_reset' : 'control_did_not_decrement',
      'baseline_bucket_strictly_decremented_or_429',
      `postSpoofControl (${ctrlRem.value}) violated step ${step} from ${lastRem}.`,
    )
  }

  return Object.freeze({
    confirmed: true,
    oracleId: 'xff_ratelimit_bypass',
    reason:
      `Confirmed XFF rate-limit bypass on ${baseSig.method} ${baseSig.origin}${baseSig.path}: ` +
      `baseline ${baseRem.join('->')} (step ${step}), spoofed ${spoofXff.clientIp} ` +
      `${spoofRem.value}->${followRem.value}, control ${ctrlRem.value}.`,
    rejectedBy: null,
    missingEvidence: Object.freeze([]),
    evidence: Object.freeze({
      witness: 'remaining_header',
      origin: baseSig.origin,
      method: baseSig.method,
      normalizedPath: baseSig.path,
      limitPolicy: baseSig.limit,
      egressIp: baseSig.egressIp,
      baselineExchangeIds: Object.freeze(baseline.map(e => e.hostWitness.signedExchangeId)),
      spoofedExchangeId: spoofed.hostWitness.signedExchangeId,
      spoofedFollowUpExchangeId: follow.hostWitness.signedExchangeId,
      postSpoofControlExchangeId: ctrl.hostWitness.signedExchangeId,
      baselineClientIp: baseXff?.clientIp ?? null,
      spoofedClientIp: spoofXff.clientIp,
      spoofHeader: axisName(axis),
      step,
      baselineRemaining: Object.freeze(baseRem),
      spoofedRemaining: spoofRem.value,
      spoofedFollowUpRemaining: followRem.value,
      postSpoofControlRemaining: ctrlRem.value,
      spoofDeltaMs,
      totalSpanMs,
    }),
  })
}
