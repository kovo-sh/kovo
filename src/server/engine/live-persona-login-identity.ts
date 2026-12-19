/**
 * Per-principal login identity of the live role-denial ledger (`layer: engine`, run-scoped). Two typed sources:
 * the vault custody a persona's credentials attest (login identifier, RFC 7519 `sub`), and caller-relative identities
 * learned from live reads, the only source for cookie-session personas whose vault record attests none (no login
 * identifier, opaque session cookie): a username login resolves exactly like an email or JWT `sub`, never by guessing.
 *
 * Learning is differential and framework-agnostic: when two distinct principals of the same tenant `GET` the exact
 * same origin + path + query and each gets a `2xx` JSON body, a singleton leaf of principal A's body (outside every
 * JSON array) whose string value appears nowhere in any peer's body is caller-relative, so it is A's own identity. It
 * is dropped (fail closed) when the request names it (the requested resource, never the caller), when it is numeric
 * (a per-table sequence value, not collection-unique), when two principals would both learn it, or when another
 * principal's vault custody holds it. C62: a value a principal's own credential ever sent (its request plane: path,
 * query, header and body values) is never its identity: a learned leaf echoing it is withdrawn (`conflicted`), and a
 * principal whose request plane outgrows the key budget learns nothing more. A walk past the registered `VERIFY_PAYLOAD_MAX_LEAF_DEPTH` learns nothing from
 * that request and is telemetered. Budgets: `LIVE_ROLE_DENIAL_LEDGER_BUDGETS`.
 */
import { decodeJwtPayloadObject } from '../boundary/auth/persona-auth-tokens.ts'
import type { ResolvedPersona } from '../boundary/custody/vault.ts'
import { LIVE_ROLE_DENIAL_LEDGER_BUDGETS } from '../core/budgets/run-safety-budgets-witness.ts'
import { decodeURIComponentSafe } from '../core/dedup/dedupe.ts'
import { parseJsonSafe } from '../protocol/slot-codec-framings.ts'
import {
  NonAuthzLeafDepthExceededError,
  scalarLeaves,
} from '../verify/coding-prove/support/json-leaves.ts'

const B = LIVE_ROLE_DENIAL_LEDGER_BUDGETS
const NUMERIC = /^[+-]?\d+(?:\.\d+)?(?:e[+-]?\d+)?$/
/** Identity normalization shared with the kernel's custody anchors (string / finite number, trimmed, lowercased). */
const norm = (v: unknown): string =>
  typeof v === 'string' || (typeof v === 'number' && Number.isFinite(v))
    ? String(v).trim().toLowerCase()
    : ''

/**
 * C50: custody identifiers carried by vault credentials: the login identifier plus the RFC 7519 `sub` of each JWT
 * credential value (an optional `Bearer ` scheme is stripped). Opaque credentials attest no identity.
 */
function credentialCustodyIdentifiers(
  login: string | undefined,
  credentials: readonly (string | undefined)[],
): readonly string[] {
  const out = new Set<string>()
  const id = login?.trim()
  if (id) out.add(id)
  for (const tok of credentials) {
    const raw = (tok ?? '').trim()
    const jwt = raw.toLowerCase().startsWith('bearer ') ? raw.slice(7).trim() : raw
    if (jwt.split('.').length !== 3) continue
    const sub = decodeJwtPayloadObject(jwt)?.sub
    if ((typeof sub === 'string' && sub.trim()) || typeof sub === 'number')
      out.add(String(sub).trim())
  }
  return Object.freeze([...out].sort())
}

/** C50: vault custody identifiers of a run persona (login identifier, JWT `sub` of its session / secret). */
export function personaCustodyIdentifiers(p: ResolvedPersona | undefined): readonly string[] {
  if (!p) return []
  return credentialCustodyIdentifiers(p.loginConfig?.email, [p.session?.value, p.secret])
}

interface Leaf {
  readonly value: string
  /** JSON string leaf (numbers are per-table sequence values, never an identity). */
  readonly text: boolean
  /** Below some JSON array: a collection item, never the caller's singleton field. */
  readonly inArray: boolean
}
/** Normalized scalar leaves; `null` past the registered `VERIFY_PAYLOAD_MAX_LEAF_DEPTH` ceiling (fail closed). */
function leavesOf(root: unknown): readonly Leaf[] | null {
  let leaves: ReturnType<typeof scalarLeaves>
  try {
    leaves = scalarLeaves(root)
  } catch (err) {
    if (err instanceof NonAuthzLeafDepthExceededError) return null
    throw err
  }
  return leaves.flatMap(([path, raw]) => {
    const value = norm(raw)
    if (!value) return []
    let node = root,
      inArray = Array.isArray(root)
    for (const k of path.slice(0, -1)) {
      node = (node as Record<string, unknown>)[k]
      inArray ||= Array.isArray(node)
    }
    return [{ value, text: typeof raw === 'string', inArray }]
  })
}

/** One principal `GET` 2xx JSON read; `payload` is the caller's own record of the exchange (returned on growth). */
export interface CallerRelativeRead<T> {
  readonly credKey: string
  readonly tenant: string
  readonly origin: string
  readonly pathAndQuery: string
  readonly responseJson: unknown
  readonly payload: T
}

/** Normalized path segments (raw + decoded) and query values the request names. */
function namedValues(pathAndQuery: string): ReadonlySet<string> {
  const qi = pathAndQuery.indexOf('?')
  const out = new Set<string>()
  for (const seg of (qi >= 0 ? pathAndQuery.slice(0, qi) : pathAndQuery).split('/')) {
    if (seg) out.add(norm(seg)).add(norm(decodeURIComponentSafe(seg)))
  }
  if (qi >= 0) for (const [, v] of new URLSearchParams(pathAndQuery.slice(qi + 1))) out.add(norm(v))
  return out
}

/** Normalized values one request sends: named path / query values, header values (cookie pairs split), body values. */
function requestPlaneValues(
  pathAndQuery: string,
  headers: Readonly<Record<string, string>> | undefined,
  body: string | null | undefined,
): ReadonlySet<string> | null {
  const out = new Set(namedValues(pathAndQuery))
  for (const [k, v] of Object.entries(headers ?? {})) {
    out.add(norm(v))
    if (k.trim().toLowerCase() === 'cookie')
      for (const pair of v.split(';')) out.add(norm(pair.slice(pair.indexOf('=') + 1)))
  }
  const raw = typeof body === 'string' ? body.trim() : ''
  if (raw) {
    out.add(norm(raw))
    const parsed = parseJsonSafe(raw)
    const leaves = parsed.ok ? leavesOf(parsed.value) : []
    if (!leaves) return null
    for (const l of leaves) out.add(l.value)
    if (!parsed.ok) for (const [, v] of new URLSearchParams(raw)) out.add(norm(v))
  }
  out.delete('')
  return out
}

export class PersonaLoginIdentities<T> {
  private readonly vault = new Map<string, readonly string[]>()
  private readonly reads = new Map<string, Map<string, CallerRelativeRead<T>>>()
  private readonly learned = new Map<string, Set<string>>()
  private readonly conflicted = new Set<string>()
  /** C62: values each credential's own requests sent; `planeOverflow` = past the budget (learns nothing more). */
  private readonly planes = new Map<string, Set<string>>()
  private readonly planeOverflow = new Set<string>()
  private readonly custodyOf: (credKey: string) => readonly string[]
  private readonly truncated: () => void

  constructor(custodyOf: (credKey: string) => readonly string[], truncated: () => void) {
    this.custodyOf = custodyOf
    this.truncated = truncated
  }

  /** C50 custody of `credKey`: its vault identifiers plus learned ids no other principal's vault custody holds. */
  custodyFor(credKey: string): readonly string[] {
    const vault = this.vaultCustodyFor(credKey)
    const learned = [...(this.learned.get(credKey) ?? [])]
    if (learned.length === 0) return vault
    const foreign = new Set<string>()
    for (const [k, ids] of this.vault) if (k !== credKey) for (const v of ids) foreign.add(norm(v))
    return Object.freeze([...new Set([...vault, ...learned.filter(v => !foreign.has(v))])].sort())
  }

  /**
   * Record `read` (latest per principal per request) and re-derive the request's caller-relative identities. Returns
   * the stored reads of every principal whose learned identity grew (each one is an anchored self read).
   */
  observe(read: CallerRelativeRead<T>): readonly CallerRelativeRead<T>[] {
    if (!read.tenant) return []
    const key = `${read.origin}|${read.tenant}|${read.pathAndQuery}`
    const slot = this.reads.get(key) ?? new Map<string, CallerRelativeRead<T>>()
    const full =
      (!this.reads.has(key) && this.reads.size >= B.maxIndexedKeys) ||
      (!slot.has(read.credKey) && slot.size >= B.maxEntriesPerKey)
    if (full) {
      this.truncated()
      return []
    }
    slot.set(read.credKey, read)
    this.reads.set(key, slot)
    if (slot.size < 2) return []
    const parsed = new Map<CallerRelativeRead<T>, readonly Leaf[]>()
    for (const r of slot.values()) {
      const leaves = leavesOf(r.responseJson)
      // A walk past the ceiling could hide any value: learn nothing from this request.
      if (!leaves) {
        this.truncated()
        return []
      }
      parsed.set(r, leaves)
    }
    const excluded = new Set([...namedValues(read.pathAndQuery), norm(read.tenant)])
    const grown: CallerRelativeRead<T>[] = []
    for (const [own, leaves] of parsed) {
      // Absent from every peer body (any path) implies it differs from each peer's value at the same path.
      const inPeer = new Set<string>()
      for (const [r, peer] of parsed) if (r !== own) for (const l of peer) inPeer.add(l.value)
      let grew = false
      for (const l of leaves) {
        if (l.inArray || !l.text || l.value.length < 2 || NUMERIC.test(l.value)) continue
        if (!excluded.has(l.value) && !inPeer.has(l.value) && this.learn(own.credKey, l.value))
          grew = true
      }
      if (grew) grown.push(own)
    }
    return grown
  }

  /** C62: record what `credKey` itself sent; any learned identity of it the request echoes is withdrawn. */
  notePlane(
    credKey: string,
    pathAndQuery: string,
    headers: Readonly<Record<string, string>> | undefined,
    body: string | null | undefined,
  ): void {
    if (this.planeOverflow.has(credKey)) return
    const values = requestPlaneValues(pathAndQuery, headers, body)
    const plane = this.planes.get(credKey) ?? new Set<string>()
    const fresh = values ? [...values].filter(v => !plane.has(v)) : null
    if (fresh?.length === 0) return
    const overflow =
      !fresh ||
      plane.size + fresh.length > B.maxIndexedKeys ||
      (plane.size === 0 && this.planes.size >= B.maxIndexedKeys)
    if (overflow) {
      this.truncated()
      this.planeOverflow.add(credKey)
      this.planes.delete(credKey)
      for (const v of this.learned.get(credKey) ?? []) this.conflicted.add(v)
      this.learned.delete(credKey)
      return
    }
    const learned = this.learned.get(credKey)
    for (const v of fresh) {
      plane.add(v)
      if (learned?.delete(v)) this.conflicted.add(v)
    }
    this.planes.set(credKey, plane)
  }

  dispose(): void {
    this.vault.clear()
    this.reads.clear()
    this.learned.clear()
    this.conflicted.clear()
    this.planes.clear()
    this.planeOverflow.clear()
  }

  /** `true` when `value` is newly `credKey`'s; a value two principals learn is withdrawn from both (fail closed). */
  private learn(credKey: string, value: string): boolean {
    if (this.conflicted.has(value) || this.planeOverflow.has(credKey)) return false
    if (this.planes.get(credKey)?.has(value)) {
      this.conflicted.add(value)
      return false
    }
    for (const [other, ids] of this.learned) {
      if (other === credKey || !ids.has(value)) continue
      ids.delete(value)
      this.conflicted.add(value)
      return false
    }
    const ids = this.learned.get(credKey) ?? new Set<string>()
    if (ids.has(value)) return false
    if (ids.size >= B.maxIndexedKeys || (ids.size === 0 && this.learned.size >= B.maxIndexedKeys)) {
      this.truncated()
      return false
    }
    ids.add(value)
    this.learned.set(credKey, ids)
    return true
  }

  /** C50: `credKey`'s vault custody identifiers (memoized per run; past the key budget computed uncached). */
  private vaultCustodyFor(credKey: string): readonly string[] {
    const hit = this.vault.get(credKey)
    if (hit) return hit
    const ids = Object.freeze(
      [
        ...new Set(
          this.custodyOf(credKey)
            .map(v => v.trim())
            .filter(Boolean),
        ),
      ].sort(),
    )
    if (this.vault.size < B.maxIndexedKeys) this.vault.set(credKey, ids)
    else this.truncated()
    return ids
  }
}
