/**
 * C56-M2B: the decoded-operation (tRPC / GraphQL / JSON-RPC / body-id REST) twin of the REST W4-03 `siblingAt` body-bound
 * sibling exemption (`tenancy-prior-grant-scope.ts`), for a grant whose path carries no id (any non-REST path: its
 * segments name a procedure). A REST probe addressed by a path id stays with the REST scope. Pure and fail-closed.
 *
 * Grant `g` is an unrelated sibling grant (no veto) only when its caller already ruled out open grants (public intent,
 * share / invite / publish segments), a prober seat and redemption, and every condition below holds; anything
 * undecodable, batched, truncated or ambiguous vetoes:
 * - neither the grant nor the probe request is ambiguous (`decodeSucceeded`), and the grant names no proof object id;
 * - no request id is linked to the proof side;
 * - some grant id `s` (`s !== targetId`) is positively attested in the run: a substantive same-origin exchange bound
 *   to the probe's exact decoded operation (`opId`) carries `s` in the exact argument slot that carries the proof
 *   object id `targetId` (a peer of the same type). A parent container (`docs.permissions({ folderId })`) is never
 *   attested in the child slot: veto;
 * - the grant slot carrying `s` sits in the probe slot's own operation namespace (`docs.permissions` beside `docs.get`;
 *   the REST template prefix rule): a tenant-wide route carrying an incidental sibling id (`org.permissions`) still
 *   vetoes, and a namespace-free procedure (flat GraphQL root field, `next-action` hash) fails closed;
 * - `s` and `targetId` are never co-linked by one run exchange whose request carries either (path, decoded argument);
 * - every other grant id is a sibling or unlinked to the prober side.
 */
import type { FactExchange } from '../fact-graph/types.ts'
import { KERNEL_JSON_WALK_MAX_DEPTH } from '../support/bounded-json-walk.ts'
import { bindEvidence, operationRequirement } from '../support/evidence-binding.ts'
import { normStr } from '../support/tenant-identity.ts'
import type { OracleExchangeLike } from '../fact-graph/oracle-fact-adapter.ts'

/** Scope facts the caller (`grantReachesProof`) already holds; every predicate fails closed on truncation. */
export interface NonRestGrantCtx {
  readonly probe: FactExchange
  /** The probe path carries an id-shaped segment (a REST probe addressed by path is the REST W4-03 scope's case). */
  readonly probePathAddressed: boolean
  /** Normalized prober persona (`''` when unknown): a grant argument naming it seats the prober (REST `r.has(prober)`). */
  readonly prober: string
  readonly run: readonly OracleExchangeLike[]
  readonly factOf: (x: OracleExchangeLike) => FactExchange
  readonly idValue: (v: string) => boolean
  readonly proofLinked: (v: string) => boolean
  readonly proberLinked: (v: string) => boolean
  /** One exchange carries `v` (path, wire body, raw text; too deep = carried). */
  readonly exchangeLinked: (x: OracleExchangeLike, v: string) => boolean
  /** The REST `coLinked` (one run exchange whose path carries `a` or `b` also carries the other). */
  readonly pathCoLinked: (a: string, b: string) => boolean
}

type Slot = readonly [key: string, value: string]

/** Decoded scalar argument slots (`a.b.0` keys); `null` when undecodable or too deep to enumerate. */
function slotsOf(f: FactExchange): Slot[] | null {
  if (!f.decodeSucceeded) return null
  const out: Slot[] = []
  const walk = (node: unknown, key: string, d: number): boolean => {
    if (typeof node === 'string' || typeof node === 'number') {
      const v = normStr(String(node))
      if (v) out.push([key, v])
      return true
    }
    if (!node || typeof node !== 'object') return true
    if (d > KERNEL_JSON_WALK_MAX_DEPTH) return false // registered walk depth; deeper fails closed
    return Object.entries(node).every(([k, v]) => walk(v, key ? `${key}.${k}` : k, d + 1))
  }
  return walk(f.args, '', 0) ? out : null
}

/** Operation path (procedure segments) of a slot; `null` for transports without a structural procedure name. */
function procedureOf(f: FactExchange, key: string): string[] | null {
  switch (f.transport) {
    case 'graphql': {
      // R3-05 review: the field path of the inline-arg key (`docs.share` of `docs.share.id`) only. A variable-rooted key
      // (`input.doc.id`) is a client-chosen name, never a namespace; ambiguous roots and batches fail closed.
      if (f.opId.startsWith('gql:batch')) return null
      const roots = Object.keys(f.args).filter(k => key === k || key.startsWith(`${k}.`))
      return roots.length === 1 && roots[0]!.includes('.')
        ? roots[0]!.split('.').slice(0, -1)
        : null
    }
    case 'rest':
      return f.pathTemplate.split('?', 1)[0]!.split('/').filter(Boolean)
    case 'trpc':
    case 'jsonrpc': {
      const proc = f.opId.slice(f.opId.indexOf(':') + 1)
      return /[,:\s]/.test(proc) ? null : proc.split(/[./]/).filter(Boolean)
    }
    case 'next-action':
    case 'ws':
    case 'socketio':
      return null
  }
}
/** The operation namespace (procedure minus its verb); `null` when there is none (fail closed). */
function namespaceOf(f: FactExchange, key: string): string | null {
  const proc = procedureOf(f, key)
  return proc && proc.length >= 2 ? proc.slice(0, -1).map(normStr).join('/') : null
}

/** C56-M2B: is path-id-free effective owner grant `g` (fact `f`, request scalars `r`) an attested-sibling grant? */
export function nonRestSiblingGrant(
  g: OracleExchangeLike,
  f: FactExchange,
  r: ReadonlySet<string>,
  ids: readonly string[],
  c: NonRestGrantCtx,
): boolean {
  const probeSlots = slotsOf(c.probe),
    grantSlots = slotsOf(f)
  if (!probeSlots || !grantSlots || (c.probe.transport === 'rest' && c.probePathAddressed))
    return false
  // R3-05 review: request leaves plus decoded arguments (GraphQL inline literals live only in the decoded query).
  const gv = new Set([...r, ...grantSlots.map(([, v]) => v)])
  const targets = probeSlots.filter(([, v]) => c.idValue(v))
  if (targets.length === 0 || targets.some(([, t]) => gv.has(t))) return false
  if (
    (c.prober.length > 0 && gv.has(c.prober)) ||
    [...gv].some(v => c.idValue(v) && c.proofLinked(v))
  )
    return false
  const others = c.run.filter(x => x !== g && x.exchangeId !== g.exchangeId)
  const facts = new Map(others.map(x => [x, c.factOf(x)] as const))
  // C-BIND-2: the attesting exchange is the probe's own decoded operation on its origin, with a substantive payload.
  const peerOp = (xf: FactExchange): boolean =>
    xf.isSubstantive &&
    bindEvidence([
      operationRequirement(c.probe, xf),
      { dimension: 'origin', claim: c.probe.origin, citation: xf.origin },
    ]).bound
  const attested = (key: string, s: string): boolean =>
    others.some(x => {
      const xf = facts.get(x)!
      return peerOp(xf) && (slotsOf(xf)?.some(([k, v]) => k === key && v === s) ?? false)
    })
  // Decoded-argument twin of the REST path co-link: an exchange whose request carries `a` or `b` also carries the other.
  const coLinked = (a: string, b: string): boolean =>
    c.pathCoLinked(a, b) ||
    others.some(x => {
      const xs = slotsOf(facts.get(x)!)
      return (
        (xs === null || xs.some(([, v]) => v === a || v === b)) &&
        c.exchangeLinked(x, a) &&
        c.exchangeLinked(x, b)
      )
    })
  const sib = new Set<string>()
  for (const [gk, s] of grantSlots) {
    const ns = namespaceOf(f, gk)
    if (!c.idValue(s) || ns === null) continue
    const peer = targets.some(
      ([pk, t]) => s !== t && namespaceOf(c.probe, pk) === ns && attested(pk, s) && !coLinked(s, t),
    )
    if (peer) sib.add(s)
  }
  const all = new Set([...ids, ...[...gv].filter(c.idValue)])
  return sib.size > 0 && [...all].every(v => sib.has(v) || !c.proberLinked(v))
}
