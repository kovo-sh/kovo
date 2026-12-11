/**
 * Role-premise operation binding (layer `verify`).
 *
 * ONE matcher binds a canonical operation key (`METHOD /path[#opId]`) to a decoded probe per transport, for the live RBAC
 * verifier's host role premises. Purely structural: no vocabulary, no caps of its own.
 */
import type { IntraTenantRolePremise } from '../../kernel/index.ts'
import type { DecodedRequest } from '../../protocol/operation-ir.ts'
import { DYNAMIC_PARAM_SEG_RE, normalizeTemplatePath } from './role-premise-projection.ts'

export { normalizeTemplatePath }
/** The policy extractor's minted default GraphQL transport path (`policy-schema-premises.ts` `gqlOperationHint`). */
export const GRAPHQL_PLACEHOLDER_PATH = '/graphql'
/** tRPC carries queries on `GET` and mutations on `POST`; the procedure path alone identifies the RPC. */
const TRPC_WIRE_METHODS: ReadonlySet<string> = new Set(['GET', 'POST'])
/** Method parity of a tRPC operation key against a probe: `ANY`, the same method, or either tRPC wire method. */
export const trpcMethodParity = (keyMethod: string, probeMethod: string): boolean =>
  keyMethod === 'ANY' ||
  keyMethod === probeMethod ||
  (TRPC_WIRE_METHODS.has(keyMethod) && TRPC_WIRE_METHODS.has(probeMethod))

/** Concrete id-shaped value: digit-bearing, not a `v1` / `v2.1` version tag (the kernel's lattice-subject shape, no vocabulary). */
export function isConcreteIdValue(v: string): boolean {
  return /\d/.test(v) && !/^v\d+(?:\.\d+)*$/i.test(v)
}
/** A `:id` premise segment binds only dynamic/ID-shaped probe segments (digit-bearing, non-version), never static nouns. */
const idLikeSeg = (seg: string): boolean =>
  seg === ':id' || DYNAMIC_PARAM_SEG_RE.test(seg) || isConcreteIdValue(seg)
/** GraphQL endpoint binder: the minted placeholder path binds any GraphQL endpoint (on operation id); any other path binds exactly. */
export const graphqlEndpointBinds = (premisePath: string, probePath: string): boolean =>
  premisePath === GRAPHQL_PLACEHOLDER_PATH || premisePath === probePath

/** Router scoping runs before any suffix binding: a qualified premise (`router.leaf`) binds the same path under a nested mount;
 * a bare leaf names no router, so it binds only its exact identity or a probe whose router equals the resolved `hintRes`. */
function trpcProcMatches(pProc: string, probeProc: string, hintRes?: string): boolean {
  if (pProc === probeProc) return true
  const tok = (s: string): string => s.toLowerCase().replace(/[^a-z0-9]/g, '')
  const split = (s: string) => {
    const i = s.lastIndexOf('.')
    return i >= 0 ? { r: tok(s.slice(0, i)), l: tok(s.slice(i + 1)) } : { r: '', l: tok(s) }
  }
  const p = split(pProc),
    q = split(probeProc),
    pR = p.r || tok(hintRes ?? '')
  if (!p.r && (!pR || pR !== q.r)) return false
  if (p.r && probeProc.endsWith(`.${pProc}`)) return true
  if (!p.l || !q.l || (!q.r && pR)) return false
  if (pR && q.r && pR !== q.r && !q.r.endsWith(pR) && !pR.endsWith(q.r)) return false
  if (p.l === q.l) return pR === q.r || (!p.r && !q.r)
  const r = q.r || pR
  if (!r) return false
  const strip = (leaf: string): string => {
    const stem = r.endsWith('s') && r.length > 3 ? r.slice(0, -1) : r
    for (const t of [r, stem]) {
      if (t.length >= 2 && leaf.includes(t)) {
        const out = leaf.replace(t, '')
        if (out) return out
      }
    }
    return leaf
  }
  return strip(p.l) === strip(q.l)
}

/** Every match binds the full operation identity per transport (REST path template, multiplexed / RPC opId), so a caller
 * may re-key a hit onto the probe; a bare-path key never covers a multiplexed endpoint. `hintRes` scopes a bare tRPC leaf. */
export function operationKeyMatchesProbe(
  operationKey: string,
  probeReq: DecodedRequest,
  hintRes?: string,
): boolean {
  if (operationKey === probeReq.operationKey) return true
  const raw = operationKey.trim()
  if (probeReq.transport === 'graphql') {
    const m = /^(?:POST|GET|ANY)\s+(\/[^#\s]+)#(.+)$/i.exec(raw)
    if (!m || !graphqlEndpointBinds(normalizeTemplatePath(m[1]!), probeReq.key.pathTemplate))
      return false
    const frag = m[2]!.trim()
    if (frag === probeReq.opId) return true
    if (frag.startsWith('gql:')) return false
    const opMatch = /^gql:(?:query|mutation|subscription):([^,]+)$/.exec(probeReq.opId)
    return opMatch !== null && opMatch[1]!.toLowerCase() === frag.toLowerCase()
  }
  if (probeReq.transport === 'next-action') {
    // C21: the action id binds regardless of the concrete (dynamic / locale) page prefix
    const m =
      /^(?:(GET|POST|ANY)\s+(?:\/[^\s#]*)?#|(?:\/[^\s#]*)?#?)next-action:([0-9a-z_-]+)$/i.exec(raw)
    const method = m?.[1]?.toUpperCase()
    const methodOk = !method || method === 'ANY' || method === probeReq.key.method
    return m !== null && methodOk && `next-action:${m[2]!.toLowerCase()}` === probeReq.opId
  }
  if (probeReq.transport === 'trpc') {
    if (probeReq.isBatch && (probeReq.subOperations?.length ?? 0) !== 1) return false
    const probeProc = (probeReq.isBatch ? probeReq.subOperations![0]! : probeReq.opId).replace(
      /^trpc:/,
      '',
    )
    const m = /^(?:(GET|POST|ANY)\s+)?(?:\/[^?\s]*\/trpc\/|trpc:)([^\s?#]+)$/i.exec(raw)
    if (!m) return false
    const pMethod = m[1]?.toUpperCase(),
      pProc = m[2]!.trim()
    if (pMethod && !trpcMethodParity(pMethod, probeReq.key.method)) return false
    return trpcProcMatches(pProc, probeProc, hintRes)
  }
  if (probeReq.transport === 'jsonrpc' || probeReq.transport === 'ws') {
    // multiplexed: only `METHOD /path#<opId>` binds, never a bare path
    const m = /^(GET|POST|WS|ANY)\s+(\/[^#\s]*)#(.+)$/i.exec(raw),
      pm = m?.[1]!.toUpperCase()
    const methodOk =
      pm === 'ANY' || pm === probeReq.key.method || (pm === 'WS' && probeReq.transport === 'ws')
    return (
      m !== null &&
      methodOk &&
      normalizeTemplatePath(m[2]!) === probeReq.key.pathTemplate &&
      m[3]!.trim() === probeReq.opId
    )
  }
  if (probeReq.transport !== 'rest') return false
  const m = /^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|ANY)\s+(\/[^\s#?]*)$/i.exec(raw)
  if (!m) return false
  const pMethod = m[1]!.toUpperCase()
  if (pMethod !== 'ANY' && pMethod !== probeReq.key.method) return false
  const pSegs = normalizeTemplatePath(m[2]!).split('/').filter(Boolean)
  const qSegs = probeReq.key.pathTemplate.split('/').filter(Boolean)
  return (
    pSegs.length === qSegs.length &&
    pSegs.every((s, i) => s === qSegs[i] || (s === ':id' && idLikeSeg(qSegs[i]!)))
  )
}

export const premiseMatchesProbe = (p: IntraTenantRolePremise, probeReq: DecodedRequest): boolean =>
  operationKeyMatchesProbe(
    p.operationKey,
    probeReq,
    p.kind === 'whitebox_guard' ? p.symbol : undefined,
  )
