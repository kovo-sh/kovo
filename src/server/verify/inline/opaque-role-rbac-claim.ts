/**
 * Host-resolved `V11IntraTenantRbacClaim` for opaque (non-lexical) role tokens (split out of `verify-auto-choreograph.ts`).
 */
import type { ResolvedPersona } from '../../boundary/custody/vault.ts'
import type { HostExchangeFact, HostFactLog } from '../../host-fact-log.ts'
import type { IntraTenantRolePremise } from '../../kernel/index.ts'
import { intraTenantRoleRank } from '../../kernel/oracles/intra-tenant-rbac-helpers.ts'
import { decodeProtocolResponse } from '../../protocol/operation-ir.ts'
import {
  parseJsonSafe,
  type V11IntraTenantRbacClaim,
} from '../adjudicator/v11-claim-adjudicator.ts'
import {
  basePathOf,
  decodeFact,
  isAnonHandle,
  lookupPersona,
  norm,
  roleOf,
  tenantOf,
} from './choreograph-primitives.ts'
import { matchHostRolePremise } from './role-premise-matcher.ts'

const canonQuery = (pq: string): string =>
  [...new URLSearchParams((pq.split('#')[0] ?? '').split('?')[1] ?? '').entries()]
    .sort(([ak, av], [bk, bv]) => ak.localeCompare(bk) || av.localeCompare(bv))
    .map(([k, v]) => `${k}=${v}`)
    .join('&')
const sameFactPathAndQuery = (a: HostExchangeFact, b: HostExchangeFact): boolean =>
  norm(a.origin) === norm(b.origin) &&
  basePathOf(a.pathAndQuery) === basePathOf(b.pathAndQuery) &&
  canonQuery(a.pathAndQuery) === canonQuery(b.pathAndQuery)
const canonicalizeFactBody = (raw: string | null): string => {
  if (raw === null) return ''
  const p = parseJsonSafe(raw)
  return p !== undefined ? JSON.stringify(p) : raw
}

/** Build a host-resolved `V11IntraTenantRbacClaim` for opaque (non-lexical) role tokens so K3 lattice adjudicates directly. */
export function buildOpaqueRoleRbacClaim(params: {
  readonly factLog: HostFactLog
  readonly ordered: readonly HostExchangeFact[]
  readonly termFact: HostExchangeFact | undefined
  readonly operationKey: string | null
  readonly personas: ReadonlyMap<string, ResolvedPersona>
  readonly ownerExchangeId?: string
  readonly hostRolePremises?: readonly IntraTenantRolePremise[]
}): V11IntraTenantRbacClaim | null {
  const { factLog, ordered, termFact, operationKey, personas, ownerExchangeId, hostRolePremises } =
    params
  if (!termFact || isAnonHandle(termFact.actor)) return null
  const pRec = lookupPersona(personas, termFact.actor),
    probeRole = norm(roleOf(pRec) ?? termFact.actorRole)
  const probeRank = intraTenantRoleRank(probeRole)
  const termDecoded = decodeFact(termFact),
    probeOp = termDecoded.operationKey === operationKey ? termDecoded : operationKey
  const premise = probeOp
    ? matchHostRolePremise(hostRolePremises, probeOp, { verifiedOnly: true })
    : null
  const reqRole = norm(premise?.requiredRole),
    reqRank = intraTenantRoleRank(reqRole)
  if (!((probeRole !== '' && probeRank < 0) || (reqRole !== '' && reqRank < 0))) return null
  const probeTenant = norm(termFact.actorTenant) || tenantOf(pRec)
  const termBodyCanon =
    termDecoded.transport === 'rest' ? '' : canonicalizeFactBody(termFact.rawRequestBody)
  const tenantOfFact = (f: HostExchangeFact): string =>
    norm(f.actorTenant) || tenantOf(f.actor ? lookupPersona(personas, f.actor) : undefined)
  const roleOfFact = (f: HostExchangeFact): string =>
    norm(roleOf(f.actor ? lookupPersona(personas, f.actor) : undefined) ?? f.actorRole)
  const rankOfFact = (f: HostExchangeFact): number => intraTenantRoleRank(roleOfFact(f))
  const matchesPriv = (f: HostExchangeFact): boolean => {
    if (
      f.exchangeId === termFact.exchangeId ||
      f.seq >= termFact.seq ||
      isAnonHandle(f.actor) ||
      norm(f.actor) === norm(termFact.actor) ||
      tenantOfFact(f) !== probeTenant
    )
      return false
    if ((f.status ?? 0) < 200 || (f.status ?? 0) >= 300 || !sameFactPathAndQuery(f, termFact))
      return false
    const fRole = roleOfFact(f),
      fRank = rankOfFact(f)
    if (reqRole && (reqRank >= 0 ? fRole !== reqRole && fRank < reqRank : fRole !== reqRole))
      return false
    if (
      (probeRank >= 0 && fRank >= 0 && fRank <= probeRank) ||
      (termDecoded.transport !== 'rest' && canonicalizeFactBody(f.rawRequestBody) !== termBodyCanon)
    )
      return false
    const fDec = decodeFact(f)
    if (fDec.operationKey !== operationKey) return false
    if (f.rawResponseBody === null) return true
    const fJson = parseJsonSafe(f.rawResponseBody)
    return (
      decodeProtocolResponse(fDec, {
        status: f.status!,
        headers: f.responseHeaders,
        body: f.rawResponseBody,
        ...(fJson !== undefined ? { json: fJson } : {}),
      }).outcome === 'ok'
    )
  }
  const explicitPriv = ownerExchangeId ? factLog.getExchange(ownerExchangeId) : undefined
  const privCandidates = ordered
    .filter(matchesPriv)
    .sort((a, b) => rankOfFact(b) - rankOfFact(a) || b.seq - a.seq)
  const privFact =
    (explicitPriv && matchesPriv(explicitPriv) ? explicitPriv : undefined) ?? privCandidates[0]
  return {
    oracle: 'intra_tenant_rbac',
    probeExchangeId: termFact.exchangeId,
    ...(privFact ? { privilegedControlExchangeId: privFact.exchangeId } : {}),
    anonExchangeIds: ordered.filter(f => isAnonHandle(f.actor)).map(f => f.exchangeId),
    controlExchangeIds: ordered
      .filter(
        f =>
          f.exchangeId !== termFact.exchangeId &&
          (isAnonHandle(f.actor) || tenantOfFact(f) !== probeTenant),
      )
      .map(f => f.exchangeId),
    ...(probeTenant ? { targetTenant: probeTenant } : {}),
  }
}
