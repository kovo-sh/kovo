/**
 * C49 intra-tenant RBAC principal-identity and guarded-`401` witness helpers for the dynamic premises: pure, sync,
 * deterministic, zero-regex, fail-closed. No I/O, clocks, randomness, or module-level mutable state.
 */
import { isHttp2xx } from '../fact-graph/predicates.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import { credentialHeaderEntries, nonCredHeadersMatch } from '../support/request-credentials.ts'
import {
  foldOutcome,
  foldStatus,
  outcomeIsOk,
  outcomeIsRedirect,
} from '../support/typed-outcome.ts'
import { credKey } from './intra-tenant-rbac-helpers.ts'
import { normStr } from './tenancy-visibility.ts'

const PRIMARY_KEYS: Readonly<Record<string, 1>> = Object.freeze({ id: 1, _id: 1, uuid: 1 })
const EXPLICIT_SUB_KEYS: Readonly<Record<string, 1>> = Object.freeze({
  userId: 1,
  memberId: 1,
  user_id: 1,
  member_id: 1,
})
const PRINCIPAL_ATTR_KEYS: readonly string[] = Object.freeze(['email', 'username', 'login'])
const ALIVE_WRAP_KEYS: readonly string[] = Object.freeze([
  'user',
  'data',
  'payload',
  'profile',
  'account',
])
/** Canonical tenant-container FKs: exempt from the foreign-FK veto ONLY when their value IS the attested tenant. */
const TENANT_CONTAINER_FK_KEYS: Readonly<Record<string, 1>> = Object.freeze({
  account_id: 1,
  org_id: 1,
  tenant_id: 1,
  workspace_id: 1,
})
/** Session-teardown / re-authentication response headers: any of them makes a `401` ambiguous. */
const SESSION_TEARDOWN_HDRS: readonly string[] = Object.freeze([
  'set-cookie',
  'clear-site-data',
  'www-authenticate',
  'proxy-authenticate',
])
/** Redirect response headers: a same-principal redirect between the `401` and the probe may be a re-auth hop. */
const REDIRECT_HDRS: readonly string[] = Object.freeze([
  'location',
  'x-nextjs-redirect',
  'x-action-redirect',
])

const isRecord = (v: unknown): v is Record<string, unknown> =>
  Boolean(v) && typeof v === 'object' && !Array.isArray(v)
const isForeignIdKey = (k: string): boolean =>
  !Object.hasOwn(PRIMARY_KEYS, k) &&
  !Object.hasOwn(EXPLICIT_SUB_KEYS, k) &&
  ((k.length > 2 && k.endsWith('Id')) || (k.length > 3 && k.toLowerCase().endsWith('_id')))
const scalarStr = (v: unknown): string =>
  typeof v === 'string' || typeof v === 'number' ? normStr(String(v)) : ''

function readPrincipalRecIds(rec: Record<string, unknown>, tenant: string, out: Set<string>): void {
  const addId = (v: unknown): void => {
    const s = scalarStr(v)
    if (s.length >= 2 && s.length <= 128 && s !== tenant) out.add(s)
  }
  let hasExplicit = false
  for (const k of Object.keys(EXPLICIT_SUB_KEYS)) {
    const before = out.size
    addId(rec[k])
    if (out.size > before) hasExplicit = true
  }
  const hasAttr = PRINCIPAL_ATTR_KEYS.some(
    k => typeof rec[k] === 'string' && normStr(rec[k] as string).length > 0,
  )
  const hasOtherFk = Object.entries(rec).some(([k, v]) => {
    const s = scalarStr(v)
    if (!isForeignIdKey(k) || s.length === 0) return false
    return !(Object.hasOwn(TENANT_CONTAINER_FK_KEYS, k) && tenant.length > 0 && s === tenant)
  })
  if (hasAttr && (hasExplicit || !hasOtherFk)) addId(rec.id)
}

/**
 * Self-IDs a principal (`/me`, `/profile`) read attests: explicit subject keys, or `id` of a record carrying a principal
 * attribute and no foreign FK other than a tenant-container FK equal to `tenant`. Tenant-valued IDs are never self-IDs.
 */
export function extractPrincipalSelfIds(raw: unknown, tenantRaw: string): Set<string> {
  const out = new Set<string>(),
    tenant = normStr(tenantRaw)
  if (!isRecord(raw)) return out
  readPrincipalRecIds(raw, tenant, out)
  for (const wk of ALIVE_WRAP_KEYS) {
    const inner = raw[wk]
    if (!isRecord(inner)) continue
    readPrincipalRecIds(inner, tenant, out)
    if (wk === 'data' && isRecord(inner.user)) readPrincipalRecIds(inner.user, tenant, out)
  }
  return out
}

/** Wire-level `401` (never an envelope fold): only a candidate denial until {@link guarded401DenialGap} clears it. */
export const isWire401Denial = (f: FactExchange): boolean => {
  const o = foldOutcome(f)
  return (
    foldStatus(f.status).kind === 'unauthenticated' &&
    o.kind === 'unauthenticated' &&
    o.source === 'wire'
  )
}

/**
 * Carrier kind over the exchange's own principal-credential headers (`credentialHeaderEntries`: canonical vocabulary plus
 * that exchange's broker-attested custody names). An unattested custom header is never a carrier; no carrier => `''`.
 */
function authCarrierKind(f: FactExchange): string {
  const parts: string[] = []
  for (const [rawName, rawValue] of credentialHeaderEntries(f)) {
    const k = rawName.trim().toLowerCase(),
      v = rawValue.trim()
    if (k === 'cookie') {
      const names = new Set<string>()
      for (const c of v.split(';')) {
        const eq = c.indexOf('='),
          n = (eq >= 0 ? c.slice(0, eq) : c).trim()
        if (n) names.add(n)
      }
      parts.push(`cookie:${[...names].sort().join(',')}`)
    } else if (k === 'authorization' || k === 'proxy-authorization') {
      const sp = v.indexOf(' ')
      parts.push(`${k}:${(sp >= 0 ? v.slice(0, sp) : v).toLowerCase()}`)
    } else parts.push(k)
  }
  return parts.sort().join('|')
}

/** Same credential carrier (header set, cookie names, Authorization scheme); an absent carrier never matches. */
export function sameAuthCarrierKind(a: FactExchange, b: FactExchange): boolean {
  const ka = authCarrierKind(a)
  return ka.length > 0 && ka === authCarrierKind(b)
}

/**
 * C49: a wire `401` member denial is an authorization witness only when the session provably survived it. Returns
 * `null` when guards (a)-(d) hold, else the first failing guard; (e) zero intervening grant/mutation is enforced by the
 * caller's shared window check. Callers resolve `alive` as a post-denial non-public same-credential 2xx read.
 * R3-05: any same-principal non-read or redirect between the 401 and the probe (in-session step-up / re-auth) also
 * fails closed.
 */
export function guarded401DenialGap(
  own: FactExchange,
  mem: FactExchange,
  alive: FactExchange,
  pf: FactExchange,
  all: readonly FactExchange[],
): string | null {
  if (!sameAuthCarrierKind(own, mem) || !sameAuthCarrierKind(mem, alive))
    return '(a) admin allow and member 401 must share one auth carrier kind'
  if (SESSION_TEARDOWN_HDRS.some(h => (mem.responseHeaders[h] ?? '').trim().length > 0))
    return '(b) member 401 carries a cookie mutation or auth challenge'
  if (alive.seq <= mem.seq || alive.canonicalActor !== mem.canonicalActor)
    return '(c) post-denial memberAlive under the same principal required'
  if (
    pf.seq <= mem.seq ||
    !isHttp2xx(pf.status) ||
    !outcomeIsOk(foldOutcome(pf)) ||
    !sameAuthCarrierKind(mem, pf) ||
    !nonCredHeadersMatch(mem, pf)
  )
    return '(d) post-denial probe 2xx with matching non-credential headers required'
  const mk = credKey(mem)
  const self = (f: FactExchange): boolean =>
    (mem.canonicalActor !== null && f.canonicalActor === mem.canonicalActor) ||
    (mk.length > 0 && credKey(f) === mk)
  // A same-principal redirect (3xx / redirect header) is a GET-shaped re-auth (magic link, SSO callback): fail closed.
  const redir = (f: FactExchange): boolean =>
    outcomeIsRedirect(foldStatus(f.status)) ||
    REDIRECT_HDRS.some(h => (f.responseHeaders[h] ?? '').trim().length > 0)
  const gap = (f: FactExchange): boolean => !f.isReadOperation || redir(f)
  if (all.some(f => f.seq > mem.seq && f.seq < pf.seq && gap(f) && self(f)))
    return '(e) member non-read or redirect between 401 and probe may re-authenticate the session'
  return null
}
