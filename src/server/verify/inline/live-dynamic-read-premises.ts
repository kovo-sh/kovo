/**
 * C62-W1-K4 (H2): host resolver for the kernel `same_handler_read_framing` premise (`layer: verify`; plain data, zero
 * `engine/` / `discovery/` imports). Pairs a READ probe with a ledger denial witness on the probe's own handler and
 * object in another framing, the probe principal's same-framing 2xx on another object (specificity control), the
 * same denial replayed after the probe, and a custody-bearing residue (the kernel's own `readFramingCustodyResidue`).
 * Diagnostics only name the first missing leg; the untouched kernel re-derives every invariant from the transcript.
 */
import type { IntraTenantRbacExchange } from '../../kernel/oracles/intra-tenant-rbac.ts'
import {
  isReadPremiseDenial,
  readFramingCustodyResidue,
  type SameHandlerReadFramingPremise,
} from '../../kernel/oracles/intra-tenant-rbac-read-premise.ts'
import { repeatsJsonKey } from '../../kernel/support/json-leaves.ts'
import { nonCredHeadersMatch } from '../../kernel/support/request-credentials.ts'
import type { ResponseCarrier } from '../../kernel/support/response-leaves.ts'
import { stableJson } from '../../kernel/fact-graph/oracle-fact-adapter.ts'
import {
  decodeProtocolRequest,
  decodeProtocolResponse,
  isSemanticSuccess,
  type DecodedRequest,
} from '../../protocol/operation-ir.ts'
import { parseJsonSafe } from '../../protocol/slot-codec-framings.ts'
import { decodeURIComponentSafe } from '../../core/dedup/dedupe.ts'
import type { RecordedRequestExchange } from '../../core/ports/recorded-exchange.ts'
import type {
  LiveDynamicDenialWitness,
  ResolveDynamicPremiseInput,
} from './live-dynamic-role-premises.ts'
import { isWireTypedEnvelopeDenial } from './live-wire-typed-denial.ts'
import { attestHostVerifiedPremise } from '../../core/host-verified-premise.ts'

export type ReadPremiseUnresolvedReason =
  | 'read_premise_probe_not_read'
  | 'read_premise_no_same_handler_denial'
  | 'read_premise_no_specificity_control'
  | 'read_premise_no_post_probe_denial'
  | 'read_premise_no_custody_residue'

/** A resolved read premise `P` (+ ledger witnesses to inject), or the first missing leg. */
export type ReadPremiseOutcome<P> =
  | {
      readonly premise: P
      /** Ledger witness exchanges (owner read + member denial) recorded before the proof round. */
      readonly injectedExchanges: readonly RecordedRequestExchange[]
      /** Read framing carries no liveness leg: its post-probe re-denial replaces it. */
      readonly aliveSource: 'none'
      readonly unresolved: null
    }
  | {
      readonly premise: null
      readonly injectedExchanges: readonly []
      readonly aliveSource: null
      readonly unresolved: ReadPremiseUnresolvedReason
    }
export type ReadFramingPremiseOutcome = ReadPremiseOutcome<SameHandlerReadFramingPremise>

const unresolved = (reason: ReadPremiseUnresolvedReason): ReadPremiseOutcome<never> => ({
  premise: null,
  injectedExchanges: [],
  aliveSource: null,
  unresolved: reason,
})
const norm = (s: string | null | undefined): string =>
  typeof s === 'string' ? s.trim().toLowerCase() : ''
const normOrigin = (s: string): string => s.trim().toLowerCase().replace(/\/+$/, '')
const is2xx = (s: number): boolean => s >= 200 && s < 300

/** One request in the shape both sides compare: base path, ordered-free query pairs, header plane, decoded op. */
interface Req {
  readonly base: string
  readonly query: ReadonlyMap<string, string>
  readonly plane: { readonly requestHeaders: Readonly<Record<string, string>> }
  readonly op: DecodedRequest
}
function splitTarget(pq: string): { base: string; query: Map<string, string> } {
  const raw = pq.split('#')[0] ?? '',
    q = raw.indexOf('?'),
    query = new Map<string, string>()
  if (q >= 0) for (const [k, v] of new URLSearchParams(raw.slice(q + 1))) query.set(k, v)
  return { base: q >= 0 ? raw.slice(0, q) : raw, query }
}
function reqOf(
  origin: string,
  method: string,
  pq: string,
  headers: Readonly<Record<string, string>> | undefined,
  body: unknown,
): Req {
  const { base, query } = splitTarget(pq)
  const requestHeaders = headers ?? {}
  return {
    base,
    query,
    plane: { requestHeaders },
    op: decodeProtocolRequest({
      origin,
      method,
      path: base,
      query: Object.fromEntries(query),
      headers: requestHeaders,
      body,
    }),
  }
}
/**
 * The wire target of a kernel RBAC exchange: a repeated-key query already rides losslessly in `path` (H0b
 * `kernelPathOf`), so `query` (its last-value projection) is appended only to a bare pathname.
 */
export const rbacPathAndQuery = (e: Pick<IntraTenantRbacExchange, 'path' | 'query'>): string =>
  !e.path.includes('?') && e.query && Object.keys(e.query).length > 0
    ? `${e.path}?${new URLSearchParams(e.query).toString()}`
    : e.path
const txReq = (e: IntraTenantRbacExchange): Req =>
  reqOf(e.origin, e.method, rbacPathAndQuery(e), e.requestHeaders, e.requestBody)
const ledgerReq = (e: RecordedRequestExchange): Req =>
  reqOf(e.origin, e.method, e.pathAndQuery, e.requestHeaders, e.requestJson ?? e.requestBody)
/**
 * The kernel's own read-premise denial leg (wire 403, raw-wire structured 400 / 422 without repeated JSON keys, or a
 * `2xx` GraphQL / tRPC typed-envelope `forbidden`),
 * over `r`'s decoded request. Pre-parsed `responseJson` never overrides raw wire text.
 */
const deniedOn = (
  e: Pick<RecordedRequestExchange, 'status' | 'responseHeaders' | 'responseBody' | 'responseJson'>,
  r: Req,
): boolean =>
  isWireTypedEnvelopeDenial(e, r.op) ||
  isReadPremiseDenial(
    {
      status: e.status,
      responseHeaders: e.responseHeaders,
      ...(typeof e.responseBody === 'string' && !repeatsJsonKey(e.responseBody)
        ? { responseBody: e.responseBody }
        : {}),
    },
    { decodedRequest: r.op },
  )
/** Header-plane parity modulo credentials; `att`: the witness's broker-attested custody header names. */
type Att = readonly string[]
const planeMatch = (a: Req, b: Req, att: Att): boolean =>
  nonCredHeadersMatch(
    { ...a.plane, attestedAuthHeaders: att },
    { ...b.plane, attestedAuthHeaders: att },
  )
/** Every pair of `sub` in `sup` with the same value (`exact`: and no other pair). */
function pairsWithin(sub: Req, sup: Req, exact: boolean): boolean {
  if (exact && sub.query.size !== sup.query.size) return false
  for (const [k, v] of sub.query) if (sup.query.get(k) !== v) return false
  return true
}
const sameOp = (a: Req, b: Req): boolean =>
  a.op.operationKey === b.op.operationKey && a.op.isReadOperation && b.op.isReadOperation
const sameFraming = (a: Req, w: Req, att: Att): boolean =>
  planeMatch(a, w, att) && pairsWithin(a, w, true)
/**
 * The kernel's object address of a read: REST = the base path; any other transport (GraphQL / tRPC / JSON-RPC, where
 * every operation shares one endpoint) = the exact wire target plus the decoded operation args (variables).
 */
const sameTarget = (a: Req, b: Req): boolean => a.base === b.base && pairsWithin(a, b, true)
const sameObject = (a: Req, b: Req): boolean =>
  a.op.transport === 'rest'
    ? a.base === b.base
    : sameTarget(a, b) && stableJson(a.op.args) === stableJson(b.op.args)
const otherObject = (a: Req, b: Req): boolean =>
  a.op.transport === 'rest'
    ? a.base !== b.base
    : sameTarget(a, b) && stableJson(a.op.args) !== stableJson(b.op.args)
/** A semantic (protocol-envelope) success: a `2xx` GraphQL / tRPC error envelope is never a served read. */
const servedOn = (
  e: Pick<IntraTenantRbacExchange, 'status' | 'responseHeaders' | 'responseBody' | 'responseJson'>,
  r: Req,
): boolean =>
  is2xx(e.status) &&
  isSemanticSuccess(
    decodeProtocolResponse(r.op, {
      status: e.status,
      headers: e.responseHeaders,
      ...(typeof e.responseBody === 'string' ? { body: e.responseBody } : {}),
      ...(e.responseJson !== undefined ? { json: e.responseJson } : {}),
    }),
  )
/** `p` strictly extends `w`'s framing: keeps every header (projected onto `w`'s names) and query pair, adds >= 1. */
function framingExtends(w: Req, p: Req, att: Att): boolean {
  const names = new Set(Object.keys(w.plane.requestHeaders).map(k => k.trim().toLowerCase()))
  const kept = Object.entries(p.plane.requestHeaders).filter(([k]) =>
    names.has(k.trim().toLowerCase()),
  )
  const projected = { ...p, plane: { requestHeaders: Object.fromEntries(kept) } }
  return planeMatch(w, projected, att) && pairsWithin(w, p, false) && !sameFraming(p, w, att)
}

function parsedJson(raw: unknown, body: string | undefined): unknown {
  if (raw !== undefined) return raw
  if (typeof body !== 'string') return undefined
  const parsed = parseJsonSafe(body)
  return parsed.ok ? parsed.value : undefined
}
const carrierOf = (e: {
  readonly responseBody?: string
  readonly responseJson?: unknown
}): ResponseCarrier => ({
  body: e.responseBody ?? null,
  json: parsedJson(e.responseJson, e.responseBody),
})
function namedTokens(reqs: readonly Req[]): Set<string> {
  const out = new Set<string>()
  for (const r of reqs) {
    for (const seg of r.base.split('/')) if (seg) out.add(norm(decodeURIComponentSafe(seg)))
    for (const v of r.query.values()) out.add(norm(v))
  }
  return out
}

/** Resolve a `same_handler_read_framing` premise for a READ probe, else name the first missing leg. */
export function resolveLiveReadFramingPremise(
  input: ResolveDynamicPremiseInput,
): ReadFramingPremiseOutcome {
  const { probe, probeReq, roleOf, probeRank } = input
  if (!probeReq.isReadOperation) return unresolved('read_premise_probe_not_read')
  const tenant = norm(input.tenant),
    actor = norm(probe.actorPersona),
    origin = normOrigin(probe.origin)
  if (!tenant || !actor) return unresolved('read_premise_no_same_handler_denial')
  const pReq = txReq(probe)
  const denials = (input.witnesses ?? []).flatMap((w: LiveDynamicDenialWitness) => {
    if (w.kind !== 'operation_denial' || normOrigin(w.origin) !== origin) return []
    if (norm(w.tenant) !== tenant || norm(w.memberExchange.persona) !== actor) return []
    const owner = roleOf(w.ownerExchange.persona)
    if (!owner?.role || owner.roleRank <= probeRank || norm(owner.tenant) !== tenant) return []
    const m = ledgerReq(w.memberExchange),
      o = ledgerReq(w.ownerExchange),
      att = w.attestedAuthHeaders
    if (!deniedOn(w.memberExchange, m) || !is2xx(w.ownerExchange.status)) return []
    const bound =
      sameOp(m, pReq) &&
      sameObject(m, pReq) &&
      framingExtends(m, pReq, att) &&
      sameObject(o, m) &&
      sameFraming(o, m, att)
    return bound ? [{ w, ownerRole: owner.role, wReq: m }] : []
  })
  if (denials.length === 0) return unresolved('read_premise_no_same_handler_denial')
  const mine = input.allExchanges.filter(
    e =>
      e.exchangeId !== probe.exchangeId &&
      norm(e.actorPersona) === actor &&
      norm(e.actorTenant) === tenant &&
      normOrigin(e.origin) === origin,
  )
  // Already seen: anonymous callers and every same-tenant principal that does not outrank the probe persona.
  const lower = input.allExchanges.filter(
    e =>
      e.exchangeId !== probe.exchangeId &&
      (!e.actorPersona ||
        (norm(e.actorTenant) === tenant && (roleOf(e.actorPersona)?.roleRank ?? 0) <= probeRank)),
  )
  const probeSeq = probe.seq ?? Number.NaN
  let firstMiss: ReadPremiseUnresolvedReason = 'read_premise_no_specificity_control'
  const rank: readonly ReadPremiseUnresolvedReason[] = [
    'read_premise_no_specificity_control',
    'read_premise_no_post_probe_denial',
    'read_premise_no_custody_residue',
  ]
  const missAt = (r: ReadPremiseUnresolvedReason): void => {
    if (rank.indexOf(r) > rank.indexOf(firstMiss)) firstMiss = r
  }
  for (const { w, ownerRole, wReq } of denials) {
    const att = w.attestedAuthHeaders
    // A denial the round itself carries orders the kernel's `precedes(w, s)`: the control must follow it.
    const memInRound = input.allExchanges.find(e => e.exchangeId === w.memberExchange.exchangeId)
    const afterDenial = (e: IntraTenantRbacExchange): boolean =>
      typeof e.seq === 'number' &&
      (memInRound === undefined || (typeof memInRound.seq === 'number' && e.seq > memInRound.seq))
    const controls = mine.filter(e => {
      const r = txReq(e)
      return (
        servedOn(e, r) &&
        sameOp(r, wReq) &&
        otherObject(r, wReq) &&
        sameFraming(r, wReq, att) &&
        afterDenial(e)
      )
    })
    if (controls.length === 0) {
      missAt('read_premise_no_specificity_control')
      continue
    }
    const reDenial = mine.find(e => {
      const r = txReq(e)
      return (
        deniedOn(e, r) &&
        typeof e.seq === 'number' &&
        e.seq > probeSeq &&
        sameOp(r, wReq) &&
        sameObject(r, wReq) &&
        sameFraming(r, wReq, att)
      )
    })
    if (!reDenial) {
      missAt('read_premise_no_post_probe_denial')
      continue
    }
    const control = controls.find(e => typeof e.seq === 'number' && e.seq < (reDenial.seq ?? 0))
    if (!control) {
      missAt('read_premise_no_specificity_control')
      continue
    }
    const seen = [w.memberExchange, ...mine, ...lower].map(carrierOf)
    const residue = readFramingCustodyResidue(
      carrierOf(w.ownerExchange),
      carrierOf(probe),
      seen,
      namedTokens([pReq, wReq]),
    )
    if (!residue || residue.length === 0) {
      missAt('read_premise_no_custody_residue')
      continue
    }
    return {
      unresolved: null,
      premise: {
        kind: 'same_handler_read_framing',
        hostVerified: attestHostVerifiedPremise('same_handler_read_framing'),
        operationKey: probeReq.operationKey,
        requiredRole: ownerRole,
        ownerReadId: w.ownerExchange.exchangeId,
        memberDeniedId: w.memberExchange.exchangeId,
        specificityControlId: control.exchangeId,
        reDeniedId: reDenial.exchangeId,
        sibEffectRank: 0,
        ...(w.attestedAuthHeaders.length > 0
          ? { attestedAuthHeaders: [...w.attestedAuthHeaders] }
          : {}),
      },
      injectedExchanges: [w.ownerExchange, w.memberExchange],
      aliveSource: 'none',
    }
  }
  return unresolved(firstMiss)
}
