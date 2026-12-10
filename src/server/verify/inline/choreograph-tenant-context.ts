/**
 * Tenant-context keys and SlotTree-level tenant rewrites of replayed requests for host auto-choreography
 * (split out of `verify-auto-choreograph.ts`).
 */
import type { HostExchangeFact } from '../../host-fact-log.ts'
import { BidirectionalSlotCodec, type SlotNode, type SlotTree } from '../../protocol/slot-codec.ts'
import type {
  ExperimentArm,
  ExperimentArmRole,
} from '../adjudicator/transcript-adjudicator-types.ts'
import {
  isNamedTenant,
  norm,
  requestFromArm as rawArmReq,
  requestFromFact as rawFactReq,
  sanitizeReplayHeaders as rawSanitizeHeaders,
  type ChoreographRequest,
  type PersonaTenantContext,
} from './choreograph-primitives.ts'

const NON_TENANT_TOKENS: ReadonlySet<string> = new Set([
  'me',
  'self',
  'default',
  'new',
  'create',
  'list',
  'all',
  'true',
  'false',
  'api',
  'v1',
  'v2',
  'v3',
  'trpc',
  'graphql',
])
export const TENANT_CONTEXT_HEADERS: ReadonlySet<string> = new Set([
  'x-tenant-id',
  'x-org-id',
  'x-organization-id',
  'x-team-id',
  'x-workspace-id',
  'x-project-id',
  'x-environment-id',
  'x-account-id',
  'x-tenant',
  'x-org',
  'x-workspace',
  'x-team',
  'x-project',
  'x-environment',
])
export const sanitizeReplayHeaders = (
  raw: Readonly<Record<string, string>> | undefined,
  method: string,
  hasBody: boolean,
  stripTenant = false,
) => rawSanitizeHeaders(raw, method, hasBody, stripTenant ? TENANT_CONTEXT_HEADERS : undefined)
export const requestFromFact = (
  f: HostExchangeFact,
  role: ExperimentArmRole,
  stripMarkers = false,
  crossPersona = false,
) => rawFactReq(f, role, stripMarkers, crossPersona, TENANT_CONTEXT_HEADERS)
export const requestFromArm = (arm: ExperimentArm, role: ExperimentArmRole, crossPersona = false) =>
  rawArmReq(arm, role, crossPersona, TENANT_CONTEXT_HEADERS)

export const TENANT_CONTAINER_SEG_RE =
  /^(?:orgs?|organizations?|tenants?|workspaces?|teams?|projects?|environments?|envs?|accounts?)$/i

export function tenantKindOfKey(rawKey: string): string | null {
  const k = rawKey
    .trim()
    .toLowerCase()
    .replace(/^x-/, '')
    .replace(/[-_]?(?:id|slug)$/, '')
    .replace(/s$/, '')
  if (k === 'org' || k === 'organization') return 'org'
  if (k === 'tenant' || k === 'workspace' || k === 'team' || k === 'project' || k === 'account')
    return k
  return k === 'environment' || k === 'env' ? 'environment' : null
}
export function isTenantArgKey(rawKey: string): boolean {
  const k = rawKey.trim().toLowerCase()
  return !k.startsWith('x-') && !k.includes('-') && !k.endsWith('s') && tenantKindOfKey(k) !== null
}
export function isUsableTenantVal(raw: unknown): raw is string {
  if (typeof raw !== 'string') return false
  const t = raw.trim()
  return (
    t.length >= 2 &&
    t.length <= 128 &&
    isNamedTenant(t) &&
    !NON_TENANT_TOKENS.has(t.toLowerCase()) &&
    !/\s/.test(t)
  )
}

function toTenantCtx(v: string | PersonaTenantContext): PersonaTenantContext {
  if (typeof v !== 'string') return v
  const t = v.trim()
  return {
    hostTenant: norm(t),
    primary: t || null,
    byKind: new Map(t ? [['org', t]] : []),
    allIds: t ? [t] : [],
  }
}
function buildTenantValueMap(
  fromCtx: PersonaTenantContext,
  toCtx: PersonaTenantContext,
): { valMap: Map<string, string>; toByKind: ReadonlyMap<string, string> } {
  const valMap = new Map<string, string>(),
    toNormSet = new Set(toCtx.allIds.map(norm))
  for (const [kind, fromId] of fromCtx.byKind) {
    const toId = toCtx.byKind.get(kind) ?? toCtx.primary
    if (toId && norm(fromId) !== norm(toId) && !toNormSet.has(norm(fromId)))
      valMap.set(norm(fromId), toId)
  }
  if (
    fromCtx.primary &&
    toCtx.primary &&
    norm(fromCtx.primary) !== norm(toCtx.primary) &&
    !toNormSet.has(norm(fromCtx.primary)) &&
    !valMap.has(norm(fromCtx.primary))
  )
    valMap.set(norm(fromCtx.primary), toCtx.primary)
  for (const fromId of fromCtx.allIds) {
    const fLc = norm(fromId)
    if (valMap.has(fLc) || toNormSet.has(fLc)) continue
    const fallback =
      fLc === fromCtx.hostTenant && isNamedTenant(toCtx.hostTenant)
        ? toCtx.hostTenant
        : toCtx.primary
    if (fallback && norm(fallback) !== fLc) valMap.set(fLc, fallback)
  }
  return { valMap, toByKind: toCtx.byKind }
}
function lookupTenantReplacement(
  val: string,
  key: string | null,
  valMap: ReadonlyMap<string, string>,
  toByKind: ReadonlyMap<string, string>,
): string | null {
  const vLc = norm(val)
  if (!valMap.has(vLc)) return null
  const kind = key ? tenantKindOfKey(key) : null
  return kind && toByKind.has(kind) ? toByKind.get(kind)! : (valMap.get(vLc) ?? null)
}
const SLOT_CODEC = new BidirectionalSlotCodec()

/** Tenant replacement for one decoded SlotTree leaf: path segments by container position, args by tenant key or value. */
function tenantSlotReplacement(
  tree: SlotTree,
  leaf: SlotNode,
  valMap: ReadonlyMap<string, string>,
  toByKind: ReadonlyMap<string, string>,
): string | null {
  if (!leaf.mutable || typeof leaf.value !== 'string') return null
  const val = leaf.value
  if (leaf.location === 'path') {
    const idx = typeof leaf.meta?.pathSegmentIndex === 'number' ? leaf.meta.pathSegmentIndex : -1
    const prev = idx > 0 ? (tree.framing.pathSegments[idx - 1] ?? '') : '',
      isChild = TENANT_CONTAINER_SEG_RE.test(prev)
    if (!isChild && (val.length < 3 || NON_TENANT_TOKENS.has(val.toLowerCase()))) return null
    return lookupTenantReplacement(val, isChild ? prev : null, valMap, toByKind)
  }
  return isTenantArgKey(leaf.name)
    ? lookupTenantReplacement(val, leaf.name, valMap, toByKind)
    : (valMap.get(norm(val)) ?? null)
}

/** Rewrite tenant-scoped SlotTree leaves (path, query, tRPC/GraphQL args, JSON/form/multipart bodies) and tenant headers by observed app tenant ID. */
export function rewriteTenantContext(
  req: ChoreographRequest,
  fromTenant: string | PersonaTenantContext,
  toTenant: string | PersonaTenantContext,
  opts?: { readonly stripUnmatchedTenantHeaders?: boolean },
): ChoreographRequest {
  const { valMap, toByKind } = buildTenantValueMap(toTenantCtx(fromTenant), toTenantCtx(toTenant))
  let nextPath = req.path,
    nextBody = req.body,
    nextQuery = req.query
  if (valMap.size > 0) {
    const hashIdx = req.path.indexOf('#'),
      hash = hashIdx >= 0 ? req.path.slice(hashIdx) : ''
    const original = SLOT_CODEC.decode({
      method: req.method,
      path: hashIdx >= 0 ? req.path.slice(0, hashIdx) : req.path,
      ...(req.headers ? { headers: req.headers } : {}),
      ...(req.body !== undefined ? { body: req.body } : {}),
    })
    let tree = original
    for (const leaf of original.leaves) {
      const rep = tenantSlotReplacement(original, leaf, valMap, toByKind)
      if (rep !== null && rep !== leaf.value) tree = SLOT_CODEC.patchSlot(tree, leaf.path, rep)
    }
    if (tree !== original) {
      const enc = SLOT_CODEC.encode(tree)
      nextPath = `${enc.path}${hash}`
      nextBody = enc.body
    }
    if (req.query) {
      const qOut: Record<string, string> = {}
      let qChanged = false
      for (const [k, v] of Object.entries(req.query)) {
        const rep = isTenantArgKey(k)
          ? lookupTenantReplacement(v, k, valMap, toByKind)
          : (valMap.get(norm(v)) ?? null)
        qOut[k] = rep ?? v
        if (rep) qChanged = true
      }
      if (qChanged) nextQuery = qOut
    }
  }
  let nextHeaders = req.headers
  if (req.headers) {
    const hOut: Record<string, string> = {}
    let hChanged = false
    for (const [k, v] of Object.entries(req.headers)) {
      if (TENANT_CONTEXT_HEADERS.has(k.trim().toLowerCase())) {
        const rep = lookupTenantReplacement(v, k, valMap, toByKind)
        if (rep) {
          hOut[k] = rep
          hChanged = true
        } else if (opts?.stripUnmatchedTenantHeaders) hChanged = true
        else hOut[k] = v
      } else hOut[k] = v
    }
    if (hChanged) nextHeaders = hOut
  }
  return {
    ...req,
    path: nextPath,
    ...(nextQuery ? { query: nextQuery } : {}),
    ...(nextHeaders ? { headers: nextHeaders } : {}),
    ...(nextBody !== undefined ? { body: nextBody } : {}),
  }
}
