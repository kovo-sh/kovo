/**
 * C111-W1 freeze-preserving extraction (budget in `scripts/legacy-oracle-freeze.json`): pure, k2-safe helpers
 * moved verbatim out of the frozen `oracles/intra-tenant-rbac-helpers.ts` monolith, which re-exports them until the
 * c111 cutover. Shrink-only: new behavior belongs on the causal replacement, never here.
 */
import type { FactExchange } from '../fact-graph/types.ts'
import { repeatsJsonKey } from './json-leaves.ts'
import { type SealedRequestBody, sealFactCustodyView } from './scoped-capability-lattice.ts'
import { boundedContains } from './tenancy-grant-provenance.ts'
import { normStr } from './tenant-identity.ts'

export const ROLE_RANK: Readonly<Record<string, number>> = Object.freeze({
  guest: 0,
  readonly: 0,
  viewer: 0,
  member: 1,
  user: 1,
  editor: 2,
  manager: 2,
  billing: 2,
  admin: 3,
  owner: 4,
  superadmin: 5,
})
const SUBJECT_ID_KEY_RE = /^(?:id|user_?id|member_?id|membership_?id)$/i
export const isSubjectIdKey = (k: string): boolean => SUBJECT_ID_KEY_RE.test(k)
const UNOBSERVED_BODY: SealedRequestBody = Object.freeze({ kind: 'unobserved' })

/**
 * C60: one exchange's request body as a sealed EvidenceView shows it (legacy host-window custody, raw bodies only). An
 * exchange the seal refuses or does not admit is unobserved; a body kept only pre-parsed is `lossy` (never decoded); a
 * raw body that repeats a JSON key decodes to a last-wins fold that hides a reading, so it is unobserved too (the
 * view's own `planeJson` contradiction rule).
 */
export function sealedRequest(f: FactExchange): SealedRequestBody {
  const body = sealFactCustodyView([f])?.requestPayload(f) ?? UNOBSERVED_BODY
  return body.kind === 'wire' && repeatsJsonKey(body.text) ? UNOBSERVED_BODY : body
}
/** The sealed request JSON (`undefined` = no body or not JSON); `null` when the body is unseen (lossy / unobserved). */
export function sealedRequestJson(f: FactExchange): { readonly json: unknown } | null {
  const body = sealedRequest(f)
  if (body.kind === 'lossy' || body.kind === 'unobserved') return null
  return { json: body.kind === 'wire' ? body.json : undefined }
}

/** Known intra-tenant role rank, else `-1`. */
export function intraTenantRoleRank(role: string | null | undefined): number {
  const r = normStr(role)
  return Object.prototype.hasOwnProperty.call(ROLE_RANK, r) ? ROLE_RANK[r]! : -1
}
export const containsToken = (hay: string, token: string): boolean =>
  boundedContains(hay.toLowerCase(), token.toLowerCase())
/** A decoded plain JSON object, else `null` (never re-parses text: raw bodies decode only inside the seal). */
export const asPlainObject = (val: unknown): Record<string, unknown> | null =>
  val && typeof val === 'object' && !Array.isArray(val) ? (val as Record<string, unknown>) : null
export const addIdIfMatch = (k: string, v: unknown, out: Set<string>): void => {
  if (!isSubjectIdKey(k) || (typeof v !== 'string' && typeof v !== 'number')) return
  const s = String(v).trim().toLowerCase()
  if (s.length >= 2 && s.length <= 128) out.add(s)
}
export interface BoundRoleHit {
  readonly role: string
  readonly ids: ReadonlySet<string>
}
export function extractBoundRole(
  node: unknown,
  field: string,
  targetHint: string | null,
): BoundRoleHit | null {
  const hits: BoundRoleHit[] = [],
    fl = field.toLowerCase()
  const walk = (n: unknown, d = 0): void => {
    if (d > 8 || !n || typeof n !== 'object') return
    if (Array.isArray(n)) {
      for (const x of n) walk(x, d + 1)
      return
    }
    const rec = n as Record<string, unknown>,
      ids = new Set<string>()
    let rv: string | null = null
    for (const [k, v] of Object.entries(rec)) {
      if (k.toLowerCase() === fl && typeof v === 'string' && v.trim()) rv = normStr(v)
      addIdIfMatch(k, v, ids)
    }
    if (rv !== null) hits.push({ role: rv, ids })
    for (const v of Object.values(rec)) if (v && typeof v === 'object') walk(v, d + 1)
  }
  walk(node)
  if (targetHint) {
    const m = hits.filter(h => h.ids.has(targetHint))
    return m.length === 1 ? m[0]! : null
  }
  return hits.length === 1 ? hits[0]! : null
}
export function probeRequestedRole(
  pf: FactExchange,
  roleField: string,
  targetRole: string,
): boolean {
  // C60: an unseen (lossy / unobservable) body never credits, not even through a path token.
  const sealed = sealedRequestJson(pf)
  if (!sealed) return false
  const req = asPlainObject(sealed.json),
    found: string[] = []
  const walk = (n: unknown, d = 0): void => {
    if (d > 6 || !n || typeof n !== 'object') return
    if (Array.isArray(n)) {
      for (const x of n) walk(x, d + 1)
      return
    }
    for (const [k, v] of Object.entries(n as Record<string, unknown>)) {
      // K4: only the declared readback field's key (an attested request key, never a `role` key-name wordlist).
      if (k.toLowerCase() === roleField.toLowerCase() && typeof v === 'string')
        found.push(normStr(v))
      else if (v && typeof v === 'object') walk(v, d + 1)
    }
  }
  if (req) {
    walk(req)
    if (found.length > 0) return found.includes(targetRole)
  }
  return containsToken(pf.pathAndQuery, targetRole)
}
