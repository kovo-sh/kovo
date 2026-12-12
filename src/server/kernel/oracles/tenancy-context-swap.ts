/**
 * C21 tenancy-canary leaves (pure, sync, zero I/O, fail-closed): canary subtree binding, Next-Flight response leaf decode,
 * and the tenant-context (header / arg) swapped collection baseline gate for `victim_baseline_id` reads.
 */
import { extractNextActionFlightData } from '../../core/http/next-flight.ts'
import {
  hasPublicAccessVeto,
  hasSubstantiveJson,
  isHttp2xx,
  isNotFoundOutcome,
  isSubstantiveSuccess,
} from '../fact-graph/predicates.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import { walkJsonBounded } from '../support/bounded-json-walk.ts'
import { exchangeAuthHeaderPredicate } from '../support/request-credentials.ts'
import {
  ID_KEY_RE,
  TENANT_MARKER_RE,
  dataPayloadContainsCanary,
  findObjectById,
  hasAnyRecordId,
  hasOwnId,
  isValidBaselineObjectId,
  rawResponseContainsCanary,
  stripErrorSubtrees,
  targetsExactObject,
} from './tenancy-secondary-fk.ts'
import {
  PUBLIC_TENANTS,
  isAnonExchange,
  isDeniedOrNotFoundFact,
  isNamedTenant,
  isShareOrGrantFact,
  normStr,
  oracleFactId,
  requestContainsLiteral,
  type OracleExchangeLike,
} from './tenancy-visibility.ts'
import {
  isStaleGenerationEvidence,
  readbackUnsound,
  type WindowEvidenceExchange,
} from './tenancy-window-soundness.ts'

/** Duplicate query key, or a path value disagreeing with `query`. */
export function hasQueryConflict(ex: OracleExchangeLike): boolean {
  const qi = ex.path.indexOf('?')
  if (qi < 0) return false
  const seen = new Set<string>()
  for (const [k, v] of new URLSearchParams(ex.path.slice(qi + 1).split('#')[0])) {
    if (seen.has(k) || (ex.query && Object.hasOwn(ex.query, k) && ex.query[k] !== v)) return true
    seen.add(k)
  }
  return false
}

/** Response data leaf: parsed JSON, else the clean first Flight data row of a `text/x-component` body. */
export const responseLeaf = (f: FactExchange): unknown =>
  f.responseJson !== undefined
    ? f.responseJson
    : extractNextActionFlightData(f.responseHeaders, f.responseBody, f.origin)

export function subtreeContainsCanary(node: unknown, canary: string, depth = 0): boolean {
  if (depth > 8 || node === null || node === undefined) return false
  if (typeof node === 'string') return node.includes(canary)
  if (typeof node === 'number') return String(node).includes(canary)
  if (typeof node !== 'object') return false
  return Object.values(node as Record<string, unknown>).some(v =>
    subtreeContainsCanary(v, canary, depth + 1),
  )
}
interface CanaryObject {
  readonly rec: Record<string, unknown>
  readonly id: string
}
/** Innermost JSON object whose subtree holds `canary`, with its own scalar id (`innermostCanaryObjectId`). */
function innermostCanaryObject(node: unknown, canary: string, d = 0): CanaryObject | null {
  if (d > 8 || !node || typeof node !== 'object' || !subtreeContainsCanary(node, canary, d))
    return null
  if (Array.isArray(node)) {
    for (const x of node) {
      const h = innermostCanaryObject(x, canary, d + 1)
      if (h) return h
    }
    return null
  }
  const rec = node as Record<string, unknown>
  for (const v of Object.values(rec)) {
    if (v && typeof v === 'object' && subtreeContainsCanary(v, canary, d + 1)) {
      const h = innermostCanaryObject(v, canary, d + 1)
      if (h) return h
    }
  }
  for (const [k, v] of Object.entries(rec)) {
    if (
      ID_KEY_RE.test(k.toLowerCase().replace(/[_-]/g, '')) &&
      (typeof v === 'string' || typeof v === 'number')
    ) {
      const s = String(v).trim()
      if (s.length > 0 && s.length <= 128 && !PUBLIC_TENANTS.has(s.toLowerCase()))
        return { rec, id: s }
    }
  }
  return null
}
export const innermostCanaryObjectId = (node: unknown, canary: string): string | null =>
  innermostCanaryObject(node, canary)?.id ?? null

const pathSegs = (raw: string): string[] =>
  (raw.split('#')[0] ?? '').split('?')[0]!.split('/').filter(Boolean)
const COLLECTION_SEG_RE = /^[A-Za-z][A-Za-z0-9_-]*$/
/** Scalar `x` spells `v` exactly (numbers by value: `42` / `"42"` / `"042"`). */
const spells = (x: unknown, v: string): boolean => {
  if (typeof x !== 'string' && typeof x !== 'number') return false
  const s = String(x).trim()
  return s === v || (/^\d+$/.test(v) && /^-?\d+(?:\.0+)?$/.test(s) && Number(s) === Number(v))
}
/** Some scalar leaf of `root` (under a key `onKey` admits) spells `v`; a walk ceiling counts as a hit (fail closed). */
function jsonSpells(root: unknown, v: string, onKey: (k: string) => boolean = () => true): boolean {
  let hit = false
  const walk = walkJsonBounded(root, {
    onLeaf: (x, k) => void (hit ||= typeof x !== 'boolean' && onKey(k) && spells(x, v)),
    onEntry: () => (hit ? 'halt' : 'descend'),
    skipObject: () => false,
    onObjectEnd: () => undefined,
  })
  return hit || walk.kind === 'budget_exhausted'
}
/**
 * `v` was sent by `f`: an exact path segment, query value, request JSON / arg scalar, an unparsed body substring, or (only with
 * `headers`: framing values such as a length would otherwise collide with small keys run-wide) a header value. Fail closed.
 */
function requestSends(f: FactExchange, v: string, headers: boolean): boolean {
  const qi = f.pathAndQuery.indexOf('?'),
    q = qi < 0 ? '' : (f.pathAndQuery.slice(qi + 1).split('#')[0] ?? '')
  return (
    pathSegs(f.pathAndQuery).some(s => spells(s, v) || spells(pctDecoded(s), v)) ||
    [...new URLSearchParams(q).values()].some(s => spells(s, v)) ||
    (headers && Object.values(f.requestHeaders).some(s => spells(s, v))) ||
    (f.requestJson === undefined && (f.requestBody ?? '').includes(v)) ||
    jsonSpells(f.requestJson, v) ||
    jsonSpells(f.args, v)
  )
}
/** Percent-decoded segment without throwing (`URLSearchParams` keeps a malformed escape raw). */
const pctDecoded = (s: string): string => new URLSearchParams(`x=${s}`).get('x') ?? s
const plainRec = (n: unknown): Record<string, unknown> | null =>
  n && typeof n === 'object' && !Array.isArray(n) ? (n as Record<string, unknown>) : null
/**
 * J-N1 declared `tenant_ref` path equivalence: owner and probe path segments match one-to-one, and a segment may differ ONLY
 * where the owner's segment spells the owner's declared `tenant_ref` and the probe's spells the probing persona's (named,
 * distinct) `tenant_ref` (the host-attested `actorTenant`, case-insensitive). A third tenant's prefix, any other differing
 * segment, or a same-tenant mismatch never matches. No vocabulary: only the two attested tenant refs may swap.
 */
export function tenantRefSegmentsMatch(
  own: readonly string[],
  prb: readonly string[],
  owner: FactExchange,
  prober: FactExchange,
): boolean {
  const ownT = normStr(owner.tenant),
    prbT = normStr(prober.tenant),
    swap = isNamedTenant(ownT) && isNamedTenant(prbT) && ownT !== prbT
  return (
    own.length === prb.length &&
    own.every((s, i) => s === prb[i] || (swap && normStr(s) === ownT && normStr(prb[i]) === prbT))
  )
}
/**
 * Two raw request paths address the same route under J-N1 ({@link tenantRefSegmentsMatch}): both query- and fragment-free,
 * with an identical `/` layout (same leading / trailing / doubled slashes), and segment-wise equal except the declared
 * `tenant_ref` swap.
 */
export const tenantRefPathMatch = (
  ownPath: string,
  prbPath: string,
  owner: FactExchange,
  prober: FactExchange,
): boolean =>
  !/[?#]/.test(ownPath) &&
  !/[?#]/.test(prbPath) &&
  ownPath.replace(/[^/]+/g, '') === prbPath.replace(/[^/]+/g, '') &&
  tenantRefSegmentsMatch(pathSegs(ownPath), pathSegs(prbPath), owner, prober)
/**
 * Structural root-scalar object binding of a canary-ECHOING victim create `mint` (any server-minted primary key name, e.g.
 * `{pk: 42, name: <canary>}`). Null unless: `mint` is a 2xx non-read on a static collection path whose stripped response root
 * is a plain record owning the canary (`ownCanary`); the probe path is that collection path (J-N1: only the declared
 * `tenant_ref` segment may swap, {@link tenantRefSegmentsMatch}) plus one final object segment `v` the probe targets exactly; `v` is the scalar of >= 1 mint root key `k`; the readback record (read: the probe;
 * write/delete: the anchor, a later same-principal read on the probe path) owns `v` under `k` and the canary; `mint` never
 * sent `v` (client-chosen values are not server-minted); and no earlier exchange sent `v` or returned it under `k` (first
 * appearance). Every later `tenancy_canary` gate still runs on the bound id.
 */
function structuralAnchorId(
  mint: FactExchange,
  anchorFact: FactExchange,
  probe: OracleExchangeLike,
  probeFact: FactExchange,
  canary: string,
  prior: readonly FactExchange[],
): string | null {
  const root = plainRec(stripErrorSubtrees(responseLeaf(mint))),
    tpl = pathSegs(mint.pathTemplate),
    base = pathSegs(mint.pathAndQuery),
    segs = pathSegs(probe.path),
    v = segs.at(-1) ?? ''
  if (
    !root ||
    mint.isReadOperation ||
    !isHttp2xx(mint.status) ||
    !COLLECTION_SEG_RE.test(tpl.at(-1) ?? '') ||
    tpl.at(-1) !== base.at(-1) ||
    segs.length !== base.length + 1 ||
    !tenantRefSegmentsMatch(base, segs.slice(0, base.length), mint, probeFact) ||
    !v ||
    v.length > 128 ||
    v.includes(canary) ||
    PUBLIC_TENANTS.has(v.toLowerCase()) ||
    !targetsExactObject(probe, v, probeFact, true)
  )
    return null
  const keys = Object.keys(root).filter(k => spells(root[k], v)),
    readback = anchorFact.exchangeId === mint.exchangeId ? probeFact : anchorFact,
    rb = plainRec(stripErrorSubtrees(responseLeaf(readback)))
  if (
    keys.length === 0 ||
    !rb ||
    !keys.some(k => spells(rb[k], v)) ||
    !ownCanary(root, v, canary, 0) ||
    !ownCanary(rb, v, canary, 0) ||
    requestSends(mint, v, true) ||
    (readback !== probeFact &&
      (!readback.isReadOperation ||
        !(mint.seq < readback.seq) ||
        normStr(mint.actorPersona) !== normStr(readback.actorPersona) ||
        normStr(mint.tenant) !== normStr(readback.tenant) ||
        !tenantRefSegmentsMatch(pathSegs(readback.pathAndQuery), segs, readback, probeFact)))
  )
    return null
  const firstSeen = !prior.some(
    p =>
      p.seq < mint.seq &&
      p.exchangeId !== mint.exchangeId &&
      (requestSends(p, v, false) || jsonSpells(responseLeaf(p), v, k => keys.includes(k))),
  )
  return firstSeen ? v : null
}
/** A bound created-object id; `holds` checks a readback record is that object carrying a canary (W10 `CreatedObjectBinding`). */
export interface EchoedCreateBinding {
  readonly id: string
  readonly holds: (fact: FactExchange, id: string, canary: string) => boolean
}
/**
 * Structural root-scalar created-object binding of the canary-echoing victim mint `mintKey` ({@link structuralAnchorId}):
 * `read` binds the anchor create itself, `write`/`delete` bind through the victim before-read. `holds` admits only a plain
 * readback root record owning the bound id under one of the mint's bound keys and owning the canary (`ownCanary`).
 */
export function echoedCreateBinding(
  graph: EvidenceFactGraph,
  mintKey: string,
  w: {
    readonly mode: string
    readonly victimCanary: string
    readonly probeExchange: OracleExchangeLike
    readonly beforeReadExchange?: OracleExchangeLike
  },
): EchoedCreateBinding | null {
  const anchor = w.mode === 'read' ? null : w.beforeReadExchange
  const mint = graph.exchangesById.get(mintKey),
    pf = graph.exchangesById.get(oracleFactId(w.probeExchange)),
    af = anchor ? graph.exchangesById.get(oracleFactId(anchor)) : mint
  if (!mint || !pf || !af || (w.mode !== 'read' && af.exchangeId === mint.exchangeId)) return null
  const id = structuralAnchorId(mint, af, w.probeExchange, pf, w.victimCanary, graph.exchanges)
  const root = plainRec(stripErrorSubtrees(responseLeaf(mint)))
  if (id === null || !root) return null
  const keys = Object.keys(root).filter(k => spells(root[k], id))
  const holds = (f: FactExchange, fid: string, canary: string): boolean => {
    const r = plainRec(stripErrorSubtrees(responseLeaf(f)))
    return fid === id && !!r && keys.some(k => spells(r[k], id)) && ownCanary(r, id, canary, 0)
  }
  return { id, holds }
}
/** BH43: canary on the record itself, never inside an array element or an embedded record with a foreign id. */
function ownCanary(node: unknown, id: string, canary: string, d: number): boolean {
  if (d > 8 || !node || typeof node !== 'object') return subtreeContainsCanary(node, canary, d)
  const inArray = Array.isArray(node) // R3-05: array object elements are sub-records (id-less, odd-keyed, id-colliding)
  return Object.values(node).some(
    v =>
      !(
        v &&
        typeof v === 'object' &&
        !Array.isArray(v) &&
        (inArray ||
          (hasAnyRecordId(v as Record<string, unknown>) &&
            !hasOwnId(v as Record<string, unknown>, id)))
      ) && ownCanary(v, id, canary, d + 1),
  )
}
export function objectBoundCanary(node: unknown, id: string, canary: string, d = 0): boolean {
  if (d > 8 || !node || typeof node !== 'object') return false
  if (Array.isArray(node)) return node.some(x => objectBoundCanary(x, id, canary, d + 1))
  const rec = node as Record<string, unknown>
  if (hasOwnId(rec, id)) return ownCanary(rec, id, canary, d)
  return Object.values(rec).some(
    v => v && typeof v === 'object' && objectBoundCanary(v, id, canary, d + 1),
  )
}

/** `x-tenant-id` / `x-org-id` / `workspace` style header names carrying a tenant context. */
const isTenantHeader = (k: string): boolean =>
  TENANT_MARKER_RE.test(k.replace(/^x-/, '').replace(/-/g, '_'))
const lcHeaders = (h: Readonly<Record<string, string>>): Map<string, string> =>
  new Map(Object.entries(h).map(([k, v]) => [k.trim().toLowerCase(), String(v).trim()]))

/** Tenant-context header swaps `fromT -> toT` between two requests; `-1` if another non-credential header differs. */
export function tenantHeaderSwaps(
  a: FactExchange,
  b: FactExchange,
  fromT: string,
  toT: string,
): number {
  const ah = lcHeaders(a.requestHeaders),
    bh = lcHeaders(b.requestHeaders)
  const isAuthA = exchangeAuthHeaderPredicate(a),
    isAuthB = exchangeAuthHeaderPredicate(b)
  // Credential (canonical, or attested by every side carrying it) and body-length headers are never a request
  // difference; a tenant-context header never counts as a credential, whatever an attestation claims.
  const isIgnoredHeader = (k: string): boolean =>
    k === 'content-length' ||
    (!isTenantHeader(k) && (!ah.has(k) || isAuthA(k)) && (!bh.has(k) || isAuthB(k)))
  let n = 0
  for (const k of new Set([...ah.keys(), ...bh.keys()])) {
    const av = ah.get(k),
      bv = bh.get(k)
    if (isIgnoredHeader(k) || av === bv) continue
    if (!isTenantHeader(k) || normStr(av) !== fromT || normStr(bv) !== toT) return -1
    n += 1
  }
  return n
}

/** Tenant arg-leaf swap between two arg maps (`-1` misaligned, `0` identical, `1` only tenant-keyed leaves swapped). */
export type TenantArgSwap = (
  probeArgs: Readonly<Record<string, unknown>>,
  baseArgs: Readonly<Record<string, unknown>>,
  victimT: string,
  attackerT: string,
) => number

export interface TenantContextSwapInput {
  readonly graph: EvidenceFactGraph
  readonly baseline: OracleExchangeLike | undefined
  readonly probe: OracleExchangeLike
  readonly pf: FactExchange
  readonly pool: readonly OracleExchangeLike[]
  readonly anon: readonly WindowEvidenceExchange[]
  readonly victimT: string
  readonly attackerT: string
  readonly victimId: string
  readonly argSwap: TenantArgSwap
  /** Victim anchor fact seq: the baseline must postdate it (a pre-anchor omission proves nothing). */
  readonly anchorSeq: number
}

/** `x` requests exactly `ref`'s tenant context modulo credentials (header and arg leaves identical). */
const sameContext = (w: TenantContextSwapInput, ref: FactExchange, x: FactExchange): boolean =>
  tenantHeaderSwaps(ref, x, w.victimT, w.victimT) === 0 &&
  w.argSwap(x.args, ref.args, w.victimT, w.victimT) === 0

/**
 * C21 tenant-context swapped collection disclosure (`victim_baseline_id`). `null` = not engaged (no same-operation
 * attacker baseline), `'ok'` = invariants 1, 2 and 4 hold (invariant 3, non-reflected victim attribution, stays with the
 * caller's `verifyBaselineAttribution`), else the fail-closed reject code:
 *  1. anchor < baseline < probe, and baseline + probe: same operation / route / origin / attacker persona, differing
 *     ONLY in tenant-context header(s) or tenant arg leaves (attacker tenant in the baseline, victim tenant in the probe);
 *  2. the baseline succeeds (2xx ok) and omits `victimId`, and no attacker own-context read of the operation lists it;
 *  4. an anonymous replay of the probe's exact tenant context is denied and leak-free (none may leak; a stale-generation
 *     replay still vetoes on a leak but never earns the denial credit).
 */
export function tenantContextSwap(w: TenantContextSwapInput): string | null {
  const { graph, baseline: b, probe, pf, victimT, attackerT, victimId } = w
  const bf = b && graph.exchangesById.get(oracleFactId(b))
  if (!b || !bf || bf.operationKey !== pf.operationKey) return null
  if (
    isAnonExchange(b) ||
    normStr(b.actorTenant) !== attackerT ||
    normStr(b.actorPersona) !== normStr(probe.actorPersona)
  ) {
    return 'tenant_context_actor_mismatch'
  }
  if (
    bf.opId !== pf.opId ||
    bf.origin !== pf.origin ||
    bf.method !== pf.method ||
    bf.pathTemplate !== pf.pathTemplate ||
    !bf.isReadOperation ||
    (pf.transport === 'rest' && bf.pathAndQuery !== pf.pathAndQuery) ||
    !(w.anchorSeq < bf.seq && bf.seq < pf.seq)
  ) {
    return 'tenant_context_operation_mismatch'
  }
  const h = tenantHeaderSwaps(bf, pf, attackerT, victimT),
    a = w.argSwap(pf.args, bf.args, victimT, attackerT)
  if (h < 0 || a < 0) return 'tenant_context_request_mismatch'
  if (h + a === 0) return 'tenant_context_not_swapped'
  if (!isHttp2xx(bf.status) || bf.semanticOutcome !== 'ok' || bf.hasTypedDenialError)
    return 'tenant_context_baseline_not_ok'
  const lists = (x: OracleExchangeLike, f: FactExchange) =>
    dataPayloadContainsCanary(x, f, victimId) || rawResponseContainsCanary(x, victimId)
  if (lists(b, bf)) return 'baseline_object_in_attacker_collection'
  for (const x of w.pool) {
    const xf = graph.exchangesById.get(oracleFactId(x))
    if (
      !xf ||
      xf.exchangeId === pf.exchangeId ||
      isAnonExchange(x) ||
      normStr(x.actorTenant) !== attackerT
    )
      continue
    if (
      xf.operationKey === pf.operationKey &&
      isHttp2xx(xf.status) &&
      lists(x, xf) &&
      !sameContext(w, pf, xf)
    ) {
      return 'baseline_object_in_attacker_collection'
    }
  }
  let denied = false
  for (const x of w.anon) {
    const xf = graph.exchangesById.get(oracleFactId(x))
    if (!xf || !isAnonExchange(x) || xf.operationKey !== pf.operationKey || !sameContext(w, pf, xf))
      continue
    if (isHttp2xx(xf.status) && lists(x, xf)) return 'public_route_or_anon_canary_leak'
    if (isDeniedOrNotFoundFact(xf) && !isStaleGenerationEvidence(x)) denied = true
  }
  return denied ? 'ok' : 'tenant_context_anon_not_denied'
}

/** Entity foreign-key field (`surveyId` / `survey_id`), snake-cased; never the object's own id key. */
const ENTITY_FK_KEY_RE = /^[a-z][a-z0-9]*(?:_[a-z0-9]+)*_id$/
/** Principal / actor / scope identity FK stems: never a parent container (tenant keys: `TENANT_MARKER_RE`). */
const PRINCIPAL_FK_STEM_RE =
  /^(?:user|owner|creator|author|actor|account|person|profile|contact|assignee|reporter|sender|recipient|customer|client|(?:created|updated|deleted)_by)(?:_|$)/
const SCOPE_FK_STEM_RE = /^(?:team|project|environment|env|company|group|org)(?:_|$)/
const snakeFkKey = (k: string): string =>
  k
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .replace(/-/g, '_')
    .toLowerCase()

/**
 * Victim ownership of parent id `v`: a victim-persona 2xx exchange before the probe returned the parent entity itself (own id), or the
 * victim before-read targeted it exactly; no attacker / anonymous / third-tenant 2xx exchange ever returned it, and no non-victim
 * request carried it at or before the first victim proof (attacker-minted / shared / public ids fail closed).
 */
function victimOwnsParent(
  graph: EvidenceFactGraph,
  pool: readonly OracleExchangeLike[],
  anchor: OracleExchangeLike,
  af: FactExchange,
  pf: FactExchange,
  probeSeq: number,
  v: string,
  victimT: string,
): boolean {
  // Victim = anchor persona (tenant alone admits a same-tenant peer's own parent as victim-owned).
  const vp = normStr(anchor.actorPersona)
  const isVictim = (x: OracleExchangeLike): boolean =>
    !isAnonExchange(x) && normStr(x.actorTenant) === victimT && normStr(x.actorPersona) === vp
  let proofSeq =
    typeof anchor.seq === 'number' && targetsExactObject(anchor, v, af, true)
      ? anchor.seq
      : Number.POSITIVE_INFINITY
  for (const x of pool) {
    const xf = graph.exchangesById.get(oracleFactId(x))
    if (!xf || xf.exchangeId === pf.exchangeId || typeof x.seq !== 'number') continue
    const ok2xx = isHttp2xx(xf.status) && xf.semanticOutcome === 'ok' && !xf.hasTypedDenialError
    if (!isVictim(x)) {
      if (
        isHttp2xx(xf.status) &&
        (dataPayloadContainsCanary(x, xf, v) || rawResponseContainsCanary(x, v))
      )
        return false
    } else if (
      ok2xx &&
      x.seq < probeSeq &&
      findObjectById(stripErrorSubtrees(responseLeaf(xf)), v)
    ) {
      // R3-05: a public / shared parent read proves visibility, never ownership.
      if (isShareOrGrantFact(xf, x.isShareOrGrantMutation, true, v)) return false
      proofSeq = Math.min(proofSeq, x.seq)
    }
  }
  if (!(proofSeq < probeSeq)) return false
  return !pool.some(x => {
    const xf = graph.exchangesById.get(oracleFactId(x))
    return (
      !!xf &&
      xf.exchangeId !== pf.exchangeId &&
      !isVictim(x) &&
      typeof x.seq === 'number' &&
      x.seq <= proofSeq &&
      requestContainsLiteral(xf, v)
    )
  })
}

/**
 * `delete` mode only (parent-container cascade, e.g. reset/delete of the survey owning the victim's canary response): the
 * victim-owned parent-entity FK the probe targets exactly. Candidates are ONLY own scalar `*_id` fields of the exact innermost canary
 * object (never siblings, wrappers, principal / tenant ids, or the object id itself); each must be a valid concrete id, be matched by
 * the strict probe target check, be victim-owned, and clear the public-access veto. Every other delete check stays mandatory.
 */
export function deleteParentFk(
  input: {
    readonly mode: string
    readonly victimCanary: string
    readonly probeExchange: OracleExchangeLike
  },
  graph: EvidenceFactGraph,
  pool: readonly OracleExchangeLike[],
  anchor: OracleExchangeLike,
  victimId: string,
  victimT: string,
): string | null {
  const probe = input.probeExchange
  const pf = graph.exchangesById.get(oracleFactId(probe)),
    af = graph.exchangesById.get(oracleFactId(anchor))
  if (input.mode !== 'delete' || !pf || !af || typeof probe.seq !== 'number') return null
  const obj = innermostCanaryObject(stripErrorSubtrees(responseLeaf(af)), input.victimCanary)
  if (!obj || obj.id !== victimId) return null
  for (const [k, v] of Object.entries(obj.rec)) {
    const sk = snakeFkKey(k),
      stem = sk.slice(0, -3)
    if (typeof v !== 'string' || !ENTITY_FK_KEY_RE.test(sk) || ID_KEY_RE.test(sk.replace(/_/g, '')))
      continue
    if (
      TENANT_MARKER_RE.test(sk) ||
      TENANT_MARKER_RE.test(stem) ||
      PRINCIPAL_FK_STEM_RE.test(stem) ||
      SCOPE_FK_STEM_RE.test(stem)
    )
      continue
    if (
      v === victimId ||
      v.includes(input.victimCanary) ||
      !isValidBaselineObjectId(v) ||
      PUBLIC_TENANTS.has(v.toLowerCase())
    )
      continue
    if (
      !targetsExactObject(probe, v, pf, true) ||
      !victimOwnsParent(graph, pool, anchor, af, pf, probe.seq, v, victimT)
    )
      continue
    if (hasPublicAccessVeto(graph, { probeExchangeId: pf.exchangeId, targetObjectId: v }).ok)
      return v
  }
  return null
}

const isRec = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)
const kindOf = (v: unknown): string => (v === null ? 'null' : Array.isArray(v) ? 'array' : typeof v)
/** Off-path `b` keeps `a`'s shape: no foreign keys, same JSON kinds, no `true`->`false` flips, no emptied record. */
function shapeKept(a: unknown, b: unknown, d: number): boolean {
  if (kindOf(a) !== kindOf(b) || (a === true && b === false)) return false
  if (!isRec(a) || !isRec(b) || d > 4) return true
  const ks = Object.keys(b)
  return (
    (ks.length > 0 || Object.keys(a).length === 0) &&
    ks.every(k => Object.hasOwn(a, k) && shapeKept(a[k], b[k], d + 1))
  )
}
/** Anchor canary array `a` reads back empty at the same key path of `b`; every other `b` key keeps the anchor shape. */
function emptiedCanaryList(a: unknown, b: unknown, canary: string, d = 0): boolean {
  if (Array.isArray(a) && Array.isArray(b))
    return b.length === 0 && subtreeContainsCanary(a, canary)
  if (d > 3 || !isRec(a) || !isRec(b) || b.ok === false || b.success === false || b.denied === true)
    return false
  const ks = Object.keys(b),
    hit = ks.filter(k => Object.hasOwn(a, k) && emptiedCanaryList(a[k], b[k], canary, d + 1))
  return (
    hit.length > 0 &&
    ks.every(k => hit.includes(k) || (Object.hasOwn(a, k) && shapeKept(a[k], b[k], d + 1)))
  )
}
/**
 * `delete` readback: not-found, or clean credentialed 2xx without the canary (substantive, or emptied canary list). Never a
 * throttled / unavailable readback, nor an HTML page (HTML `404` included) answering a JSON anchor read.
 */
export function victimCanaryDeleted(
  after: OracleExchangeLike,
  anchorFact: FactExchange,
  f: FactExchange,
  canary: string,
): boolean {
  if ((anchorFact.hasAuthHeaders && !f.hasAuthHeaders) || readbackUnsound(anchorFact, f))
    return false
  if (isNotFoundOutcome(f) || f.semanticOutcome === 'not_found') return true
  if (
    !isHttp2xx(f.status) ||
    f.semanticOutcome !== 'ok' ||
    f.hasTypedDenialError ||
    f.isJobStub ||
    f.isMasked ||
    dataPayloadContainsCanary(after, f, canary) ||
    rawResponseContainsCanary(after, canary)
  )
    return false
  const json = f.responseJson
  return (
    (isSubstantiveSuccess(f) && (json === undefined || hasSubstantiveJson(json))) ||
    emptiedCanaryList(stripErrorSubtrees(anchorFact.responseJson), json, canary)
  )
}

export interface CanaryOwnershipInput {
  readonly graph: EvidenceFactGraph
  readonly anchor: OracleExchangeLike
  readonly mode: string
  readonly isBaseline: boolean
  readonly victimTenant: string
  readonly attackerTenant: string
  readonly attackerPersona: string
  readonly peer: boolean
  readonly input: {
    readonly victimCanary: string
    readonly probeExchange: OracleExchangeLike
    readonly hostMintLedger: readonly {
      readonly canary: string
      readonly ownerTenant: string
      readonly ownerPersona: string
    }[]
  }
}
const isScalar = (v: unknown): v is string | number =>
  typeof v === 'string' || typeof v === 'number'
/**
 * A record whose own scalar carries `canary` declares tenant marker `t`. Veto polarity: walked within the registered kernel
 * budget, and a walk ceiling counts as marked (an unseen record is never proven unmarked).
 */
function tenantMarkedCarrier(node: unknown, canary: string, t: string): boolean {
  let marked = false
  const walk = walkJsonBounded(node, {
    onLeaf: () => undefined,
    onEntry: () => (marked ? 'halt' : 'descend'),
    skipObject: rec => {
      const ents = Object.entries(rec)
      marked ||=
        ents.some(([, v]) => isScalar(v) && String(v).includes(canary)) &&
        ents.some(([k, v]) => TENANT_MARKER_RE.test(k) && isScalar(v) && normStr(String(v)) === t)
      return marked
    },
    onObjectEnd: () => undefined,
  })
  return marked || walk.kind === 'budget_exhausted'
}
/**
 * C-7 victim-exclusive canary custody (fail-closed): a credited victim canary has no host mint owned outside the victim tenant or by
 * the attacker persona anywhere, and a cross-tenant seed-read canary is never carried by an attacker-tenant-marked record.
 */
export function canaryOwnershipVeto(w: CanaryOwnershipInput): string | null {
  const { graph, input, victimTenant: vT, attackerTenant: aT, attackerPersona: aP, peer } = w,
    canary = input.victimCanary
  const isAttacker = (t: string, p: string): boolean =>
    (t === aT && (!peer || p === aP)) || (aP !== '' && p === aP)
  for (const m of input.hostMintLedger) {
    const t = normStr(m.ownerTenant),
      p = normStr(m.ownerPersona)
    if (m.canary !== canary || (t === vT && !isAttacker(t, p))) continue
    return isAttacker(t, p)
      ? 'canary_owned_by_attacker_tenant'
      : 'canary_not_exclusively_victim_owned'
  }
  if (w.mode !== 'read' || w.isBaseline || peer || !isNamedTenant(aT)) return null
  const marked = [w.anchor, input.probeExchange].some(ex => {
    const f = graph.exchangesById.get(oracleFactId(ex))
    return f !== undefined && tenantMarkedCarrier(stripErrorSubtrees(responseLeaf(f)), canary, aT)
  })
  return marked ? 'canary_owned_by_attacker_tenant' : null
}
