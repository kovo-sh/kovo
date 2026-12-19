/**
 * Source-IP helpers for OOB callback ingest: IP normalization + allowlist matching (via ipaddr.js), and the
 * bounded-memory (LRU) per-IP rate limiter.
 */
import ipaddr from 'ipaddr.js'
import type { OobIpRateLimitResult } from './oob-relay-types.ts'

const HARD_MAX_TRACKED_SOURCE_IPS = 65_536
const LRU_EXPIRED_PROBE_LIMIT = 8

interface IpWindowEntry {
  windowStart: number
  count: number
}

/**
 * Bounded-memory (LRU) per-IP fixed-window rate limiter for OOB callback ingest.
 *
 * Guarantees O(1) memory and O(1) time per check even under spoofed-IP floods:
 *  - Active entries are refreshed to the MRU tail on every access.
 *  - When full, up to `LRU_EXPIRED_PROBE_LIMIT` oldest entries are checked for expiry before
 *    evicting the least-recently-used entry.
 */
export class BoundedIpRateLimiter {
  private readonly entries = new Map<string, IpWindowEntry>()
  readonly maxPerWindow: number
  readonly windowMs: number
  readonly maxTrackedIps: number

  constructor(options: { maxPerWindow: number; windowMs: number; maxTrackedIps: number }) {
    this.maxPerWindow = Math.max(1, Math.trunc(options.maxPerWindow))
    this.windowMs = Math.max(100, Math.trunc(options.windowMs))
    this.maxTrackedIps = Math.max(
      1,
      Math.min(HARD_MAX_TRACKED_SOURCE_IPS, Math.trunc(options.maxTrackedIps)),
    )
  }

  get size(): number {
    return this.entries.size
  }

  consume(rawIp: string | undefined, now: number): OobIpRateLimitResult {
    const key = normalizeIp(rawIp) || '(unknown)'
    let entry = this.entries.get(key)
    if (entry) {
      // Refresh LRU position.
      this.entries.delete(key)
      if (now - entry.windowStart >= this.windowMs) {
        entry = { windowStart: now, count: 0 }
      }
      this.entries.set(key, entry)
    } else {
      if (this.entries.size >= this.maxTrackedIps) {
        this.evictOne(now)
      }
      entry = { windowStart: now, count: 0 }
      this.entries.set(key, entry)
    }

    const resetAt = entry.windowStart + this.windowMs
    if (entry.count >= this.maxPerWindow) {
      return {
        allowed: false,
        sourceIp: key,
        count: entry.count,
        limit: this.maxPerWindow,
        resetAt,
      }
    }
    entry.count += 1
    return {
      allowed: true,
      sourceIp: key,
      count: entry.count,
      limit: this.maxPerWindow,
      resetAt,
    }
  }

  private evictOne(now: number): void {
    let checked = 0
    let oldestKey: string | undefined
    for (const [k, v] of this.entries) {
      if (oldestKey === undefined) oldestKey = k
      if (now - v.windowStart >= this.windowMs) {
        this.entries.delete(k)
        return
      }
      checked += 1
      if (checked >= LRU_EXPIRED_PROBE_LIMIT) break
    }
    if (oldestKey !== undefined) {
      this.entries.delete(oldestKey)
    }
  }
}

/** Strict parse (four-part decimal IPv4 or IPv6); IPv4-mapped IPv6 unwraps to IPv4. `null` for anything else. */
function parseIp(raw: string): ipaddr.IPv4 | ipaddr.IPv6 | null {
  if (ipaddr.IPv4.isValidFourPartDecimal(raw)) return ipaddr.IPv4.parse(raw)
  return ipaddr.IPv6.isValid(raw) ? ipaddr.process(raw) : null
}

/** Canonical IP text (lower-case, IPv6 compressed, IPv4-mapped unwrapped); non-IP input is only trimmed/lower-cased. */
export function normalizeIp(raw: string | undefined): string {
  const ip = (raw ?? '').trim().toLowerCase()
  return parseIp(ip)?.toString() ?? ip
}

/**
 * Exact IP, IPv4/IPv6 CIDR, or `*` wildcard. Fail closed: an empty allowlist admits nothing — allow-all requires an
 * explicit operator `*` entry; malformed entries and cross-family CIDRs never match. The host-attested
 * `AF_UNIX_RELAY_SOURCE` class is admitted: a stored callback carries it only through attested ingest
 * (`resolveIngestSource`), which rejects every unattested claim before this gate.
 */
export function ipInAllowlist(rawIp: string | undefined, allowlist: readonly string[]): boolean {
  const ip = normalizeIp(rawIp)
  if (!ip) return false
  if (ip === AF_UNIX_RELAY_SOURCE) return true
  const addr = parseIp(ip)
  for (const entryRaw of allowlist) {
    const entry = entryRaw.trim().toLowerCase()
    if (entry === '*') return true
    const [baseRaw = '', bitsRaw, ...rest] = entry.split('/')
    if (bitsRaw === undefined) {
      if (entry && normalizeIp(entry) === ip) return true
      continue
    }
    const base = parseIp(baseRaw)
    if (
      !addr ||
      !base ||
      rest.length > 0 ||
      addr.kind() !== base.kind() ||
      !/^\d{1,3}$/.test(bitsRaw)
    )
      continue
    const bits = Number(bitsRaw)
    if (bits <= (base.kind() === 'ipv4' ? 32 : 128) && addr.match(base, bits)) return true
  }
  return false
}

/**
 * Reserved source class of a callback that arrived over a host-bound AF_UNIX relay listener. It is never an IP, so no
 * TCP `getpeername` / UDP `recvfrom` peer can carry it; ingest admits it only alongside a host-minted attestation.
 */
export const AF_UNIX_RELAY_SOURCE = 'af_unix-relay'

/** Host attestation that a listener accepting callbacks is bound to an AF_UNIX path (minted only here). */
export interface OobAfUnixRelayAttestation {
  readonly kind: 'af_unix_relay'
  readonly sourceClass: typeof AF_UNIX_RELAY_SOURCE
  readonly socketPath: string
}

/** Identity registry of minted attestations: a structurally identical object built elsewhere never verifies. */
const mintedRelayAttestations = new WeakSet<object>()

/**
 * Attest a listening server bound to an AF_UNIX path (`server.address()` is the kernel-reported socket path, never an
 * object as for TCP). `null` for TCP listeners or servers not listening yet: an IP listener can never be attested.
 */
export function attestAfUnixRelayListener(server: {
  readonly listening: boolean
  address(): unknown
}): OobAfUnixRelayAttestation | null {
  const address = server.listening ? server.address() : null
  if (typeof address !== 'string' || address === '') return null
  const attestation: OobAfUnixRelayAttestation = Object.freeze({
    kind: 'af_unix_relay',
    sourceClass: AF_UNIX_RELAY_SOURCE,
    socketPath: address,
  })
  mintedRelayAttestations.add(attestation)
  return attestation
}

/** The callback's ingest source class: the single authoritative input to the source allowlist gate. */
export type OobIngestSource =
  | { readonly kind: 'network'; readonly sourceIp: string }
  | {
      readonly kind: 'af_unix_relay'
      readonly sourceIp: typeof AF_UNIX_RELAY_SOURCE
      readonly socketPath: string
    }
  /** The reserved relay class claimed without a minted attestation (forged object or bare label): deny. */
  | { readonly kind: 'unattested_relay_claim'; readonly sourceIp: string }

export function resolveIngestSource(
  rawIp: string | undefined,
  relayAttestation: OobAfUnixRelayAttestation | undefined,
): OobIngestSource {
  const sourceIp = normalizeIp(rawIp)
  if (relayAttestation !== undefined) {
    return mintedRelayAttestations.has(relayAttestation)
      ? {
          kind: 'af_unix_relay',
          sourceIp: AF_UNIX_RELAY_SOURCE,
          socketPath: relayAttestation.socketPath,
        }
      : { kind: 'unattested_relay_claim', sourceIp }
  }
  return sourceIp === AF_UNIX_RELAY_SOURCE
    ? { kind: 'unattested_relay_claim', sourceIp }
    : { kind: 'network', sourceIp }
}
