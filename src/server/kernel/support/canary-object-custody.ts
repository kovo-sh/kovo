/**
 * C21 tenancy-canary leaves (pure, sync, zero I/O, fail-closed): canary subtree binding, Next-Flight response leaf decode,
 * and the tenant-context (header / arg) swapped collection baseline gate for `victim_baseline_id` reads.
 */
import { parseDecodedFormUrlEncodedPlane } from '../../core/http/decoded-param-plane.ts'
import { extractNextActionFlightData, isFlightMediaType } from '../../core/http/next-flight.ts'
import type { EvidenceView } from '../evidence-view/types.ts'
import { isRpcEventStream, rpcStreamReplyOf } from '../fact-graph/builder.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import {
  KERNEL_JSON_WALK_MAX_DEPTH,
  leafVisitor,
  walkJsonBounded,
  walkJsonLeavesBounded,
} from './bounded-json-walk.ts'
import { isValidBaselineObjectId } from './value-provenance.ts'
import { stripErrorSubtrees } from './tenancy-response-leaf-primitives.ts'
import { targetsExactObject } from './tenancy-secondary-fk-primitives.ts'
import { hasAnyRecordId, hasOwnId, isRecordIdKey } from './tenancy-record-id-keys.ts'
import { buildOracleFactGraph } from './share-grant-visibility.ts'
import { sealFactTranscript } from './created-location-id.ts'
import { type OracleExchangeLike, oracleFactId } from '../fact-graph/oracle-fact-adapter.ts'
import {
  type CanaryOwnershipInput,
  spells,
  subtreeContainsCanary,
} from './tenancy-context-helpers.ts'
import { isNamedTenant, normStr, PUBLIC_TENANTS } from './tenant-identity.ts'

/** The sealed ref of fact `f` in view `v` (`null` = no view, or an exchange the view never admitted). */
function factRef(v: EvidenceView | null, f: FactExchange) {
  const r = v?.ref(f.exchangeId)
  return v && r && !('kind' in r) ? r : null
}
/** One legacy host-window view of distinct facts (a repeated exchange id is sealed once). */
const sealFacts = (fs: readonly FactExchange[]): EvidenceView | null =>
  sealFactTranscript([...new Map(fs.map(f => [f.exchangeId, f] as const)).values()])

/**
 * Duplicate path query key, or a path query value the sealed fact target of `ex` (its `path` merged with the claimed `query` record by the
 * oracle fact builder) disagrees with. An unsealable fact or an undecodable / contradicted sealed query counts (fail closed).
 */
export function hasQueryConflict(ex: OracleExchangeLike): boolean {
  const qi = ex.path.indexOf('?')
  if (qi < 0) return false
  const fact = buildOracleFactGraph([ex]).exchanges[0]
  if (!fact) return true
  const v = sealFacts([fact]),
    r = factRef(v, fact),
    q = v && r ? v.query(r) : null
  if (!v || !q || 'kind' in q) return true
  const sealed = v.read(q),
    plane = parseDecodedFormUrlEncodedPlane(ex.path.slice(qi + 1).split('#', 1)[0]!)
  return plane.kind !== 'unique' || plane.entries.some(([k, val]) => sealed.get(k) !== val)
}

/**
 * Response data leaf of `f` read through view `v`: parsed JSON, else the clean first Flight data row of a
 * `text/x-component` body the view holds whole. `null` = unobservable (a Flight body the view never admitted, kept cut
 * or only pre-parsed, or a JSON-RPC event stream without one trusted reply): veto readers count it as a hit, credit
 * readers as no leaf. WCC-03: a JSON-RPC event stream's leaf is that reply, never a push or comment beside it.
 */
function sealedResponseLeaf(
  v: EvidenceView | null,
  f: FactExchange,
): { readonly leaf: unknown } | null {
  if (f.responseJson !== undefined) return { leaf: f.responseJson }
  const streamed = isRpcEventStream(f)
  if (!streamed && !isFlightMediaType(f.responseHeaders)) return { leaf: undefined }
  const r = factRef(v, f),
    t = v && r ? v.rawBodyText(r, 'response') : null
  if (!v || !t || ('kind' in t && t.suffix !== 'envelope_absent')) return null
  if (streamed) {
    const reply = 'kind' in t ? null : rpcStreamReplyOf(f, v.read(t))
    return reply && { leaf: reply.json }
  }
  return {
    leaf: extractNextActionFlightData(f.responseHeaders, 'kind' in t ? null : v.read(t), f.origin),
  }
}
/**
 * Response data leaf, veto polarity: `null` = an unobservable Flight body (cut, lossy, unsealed), which a veto reader
 * counts as a hit. R3-05 review: a cut Flight delete result read through {@link responseLeaf} lifted the zero-affected veto.
 */
const vetoResponseLeaf = (f: FactExchange): { readonly leaf: unknown } | null =>
  sealedResponseLeaf(f.responseJson === undefined ? sealFacts([f]) : null, f)
/** Response data leaf (credit polarity: an unobservable Flight body has no leaf). */
export const responseLeaf = (f: FactExchange): unknown => vetoResponseLeaf(f)?.leaf
type CanaryObject = { readonly rec: Record<string, unknown>; readonly id: string }
/** Own scalar id of `rec`: its first object-id key holding a non-empty, <=128-char, non-public scalar. */
function ownScalarId(rec: Record<string, unknown>): string | null {
  for (const [k, v] of Object.entries(rec)) {
    if (!isRecordIdKey(k)) continue
    const s = typeof v === 'string' || typeof v === 'number' ? String(v).trim() : ''
    if (s.length > 0 && s.length <= 128 && !PUBLIC_TENANTS.has(s.toLowerCase())) return s
  }
  return null
}
type CanaryChain = { readonly objs: readonly CanaryObject[]; readonly open: boolean }
/**
 * Ordered containment chain of `canary`: the innermost JSON object whose subtree holds it with its own scalar id
 * (`innermostCanaryObjectId`), then each id-bearing ancestor up to, never across, the nearest array above it (a list
 * is a collection, never the record). `open`: no array sits above the outermost entry yet.
 */
function canaryChain(node: unknown, canary: string, d = 0): CanaryChain | null {
  if (d > 8 || !node || typeof node !== 'object' || !subtreeContainsCanary(node, canary, d))
    return null
  if (Array.isArray(node)) {
    for (const x of node) {
      const h = canaryChain(x, canary, d + 1)
      if (h) return { objs: h.objs, open: false }
    }
    return null
  }
  const rec = node as Record<string, unknown>
  // R3-05 review: a JSON-RPC 2.0 response envelope's `id` is a request correlation id, never an entity record.
  const rpcEnvelope = typeof rec.jsonrpc === 'string' && ('result' in rec || 'error' in rec)
  for (const v of Object.values(rec)) {
    const h = v && typeof v === 'object' ? canaryChain(v, canary, d + 1) : null
    const id = h?.open && !rpcEnvelope ? ownScalarId(rec) : null
    if (h) return id === null ? h : { objs: [...h.objs, { rec, id }], open: true }
  }
  const id = rpcEnvelope ? null : ownScalarId(rec)
  return id === null ? null : { objs: [{ rec, id }], open: true }
}
const innermostCanaryObject = (node: unknown, canary: string): CanaryObject | null =>
  canaryChain(node, canary)?.objs[0] ?? null
/** Some leaf of `v` spells `canary`, or the registered bounded walk could not see all of `v` (fail closed). */
function mayHoldCanary(v: unknown, canary: string): boolean {
  let hit = false
  const walk = walkJsonBounded(
    v,
    leafVisitor(x => void (hit ||= typeof x !== 'boolean' && String(x).includes(canary)), {
      onEntry: () => (hit ? 'halt' : 'descend'),
    }),
  )
  return hit || walk.kind === 'budget_exhausted'
}
/** Credit polarity: `rec` holds `canary` within the bounded walk without crossing an array or another id-bearing record. */
function idlessOwnsCanary(rec: Record<string, unknown>, canary: string): boolean {
  let hit = false
  walkJsonBounded(
    rec,
    leafVisitor(x => void (hit ||= typeof x !== 'boolean' && String(x).includes(canary)), {
      onEntry: (_k, v) => (hit ? 'halt' : Array.isArray(v) ? 'skip' : 'descend'),
      skipObject: obj => obj !== rec && hasAnyRecordId(obj),
    }),
  )
  return hit
}
/**
 * C10V12-P1-4: `rec`, then each id-less plain object the canary path descends into while exactly ONE entry of the current record
 * may hold the canary ({@link mayHoldCanary}) and that sub-object owns the canary itself ({@link idlessOwnsCanary}). Never an array,
 * a wrapper over an array, a sibling branch, or another id-bearing record (incl. one whose id `ownScalarId` rejects, e.g. `"public"`).
 */
function canaryPathRecs(rec: Record<string, unknown>, canary: string): Record<string, unknown>[] {
  const out = [rec]
  for (let d = 0; d < KERNEL_JSON_WALK_MAX_DEPTH; d++) {
    const hits = Object.values(out[out.length - 1]!).filter(v => mayHoldCanary(v, canary))
    const next = hits.length === 1 ? plainRec(hits[0]) : null
    if (!next || hasAnyRecordId(next) || !idlessOwnsCanary(next, canary)) break
    out.push(next)
  }
  return out
}
/**
 * FIX-C10V9-NESTED-ENTITY-ID-BINDING: {@link canaryChain} ids (innermost first) + the {@link entityFkFields} values of the
 * innermost record and its id-less sub-objects on the canary path ({@link canaryPathRecs}). PMR-E9AED9593BE3 (R2): FKs are
 * syntactic `<noun>_id` shape only, never key vocabulary; the caller decides binding from wire / custody evidence.
 */
export function canaryEntityIds(
  node: unknown,
  canary: string,
): { readonly chain: readonly [string, ...string[]]; readonly fks: readonly string[] } | null {
  const [inner, ...up] = canaryChain(node, canary)?.objs ?? []
  if (!inner) return null
  const chain: [string, ...string[]] = [inner.id, ...up.map(o => o.id)]
  const fks = canaryPathRecs(inner.rec, canary).flatMap(r =>
    entityFkFields(r, canary).map(([, v]) => v),
  )
  return { chain, fks: fks.filter(v => !chain.includes(v)) }
}
/**
 * C10 cliff 5 (R3-05, veto polarity): `tenancy_canary` read-mode `victimId` (`id`, else the anchor's innermost canary record id `inner`)
 * survives a probe whose JSON data leaf (error subtrees stripped) LISTS the canary only when the canary rides on the target: some scalar
 * leaf carrying it outside every listed record (a scalar array element is its holder's value), or under a listed record (nested arrays
 * included) where some object on the canary's containment chain spells `id` / `inner` in a DIRECT scalar member (R3-05 review: a wrapper
 * element merely holding the target and the canary as sibling records, `[{items: [target, other]}]` / `[[target, other]]`, never credits).
 * Else, when the listing attributes the canary to an id-bearing record ({@link canaryEntityIds}) or names the target id on another element,
 * the canary belongs to another object of the listing (a path-ignoring feed serving the owner's public record) and `id` binds nothing: null
 * (fail closed; a leaf past the walk depth or node budget counts as off-target). Applies only to a read-operation probe (a read mints no record, so
 * another id-bearing record is a pre-existing object; a non-read probe's derived copy faces `assessDerivedCopy`) addressing `id` exactly
 * (`targetsExactObject`, strict: any other probe faces the caller's target-mismatch gate); an id-less listing that never names the target,
 * a non-JSON probe, and every non-read mode keep `id` unchanged.
 */
export function listedCanaryTarget(
  w: {
    readonly mode: string
    readonly probeExchange: Parameters<typeof targetsExactObject>[0]
    readonly victimCanary: string
  },
  pf: FactExchange,
  id: string | null,
  inner: string | null,
): string | null {
  const canary = w.victimCanary
  if (
    w.mode !== 'read' ||
    id === null ||
    !pf.isReadOperation ||
    !targetsExactObject(w.probeExchange, id, pf, true)
  )
    return id
  const leaf = stripErrorSubtrees(responseLeaf(pf))
  if (!leaf || typeof leaf !== 'object') return id
  const ids = [id, ...(inner !== null && inner !== id ? [inner] : [])]
  let root = false,
    onTarget = false,
    listed = false,
    overflow = false
  const walk = (n: unknown, owners: readonly object[], inList: boolean, d: number): void => {
    if (typeof n === 'string' || typeof n === 'number') {
      if (!`${n}`.includes(canary)) return
      if (inList) listed = true
      else root = true
      onTarget ||= owners.some(o => Object.values(o).some(x => ids.some(v => spells(x, v))))
      return
    }
    if (!n || typeof n !== 'object') return
    if (d > 8) overflow = true
    else if (Array.isArray(n))
      for (const el of n) walk(el, owners, inList || (!!el && typeof el === 'object'), d + 1)
    else for (const v of Object.values(n)) walk(v, [...owners, n], inList, d + 1)
  }
  walk(leaf, [], false, 0)
  if (root || onTarget || (!listed && !overflow)) return id
  // QA-12c462955 n3: a target-id search past the walk budget is `exhausted`, never "absent" (veto: unknown names it).
  const namesId = (v: string) => {
    const r = walkJsonLeavesBounded(leaf, l => spells(l.value, v))
    return r.kind === 'exhausted' || r.value
  }
  const attributed = overflow || canaryEntityIds(leaf, canary) !== null || ids.some(namesId)
  return attributed ? null : id
}
export const innermostCanaryObjectId = (node: unknown, canary: string): string | null =>
  innermostCanaryObject(node, canary)?.id ?? null
const plainRec = (n: unknown): Record<string, unknown> | null =>
  n && typeof n === 'object' && !Array.isArray(n) ? (n as Record<string, unknown>) : null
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

/** Entity foreign-key field (`surveyId` / `survey_id`), snake-cased; never the object's own id key. */
const ENTITY_FK_KEY_RE = /^[a-z][a-z0-9]*(?:_[a-z0-9]+)*_id$/
const snakeFkKey = (k: string): string =>
  k
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .replace(/-/g, '_')
    .toLowerCase()

/**
 * Own string entity FK fields (`<noun>_id`) of `rec` as `[snake key, value]`, in key order: syntactic key shape only;
 * never an object id key, the record's own id, a canary-bearing, invalid or public value.
 */
function entityFkFields(rec: Record<string, unknown>, canary: string): [string, string][] {
  const self = ownScalarId(rec)
  return Object.entries(rec).flatMap(([k, v]): [string, string][] => {
    const sk = snakeFkKey(k)
    return ENTITY_FK_KEY_RE.test(sk) &&
      !isRecordIdKey(sk) &&
      typeof v === 'string' &&
      v !== self &&
      !v.includes(canary) &&
      isValidBaselineObjectId(v) &&
      !PUBLIC_TENANTS.has(v.toLowerCase())
      ? [[sk, v]]
      : []
  })
}
const isScalar = (v: unknown): v is string | number =>
  typeof v === 'string' || typeof v === 'number'
/** C-7 custody (fail-closed): no host mint of the victim canary is owned outside the victim tenant or by the attacker persona. */
export function canaryOwnershipVeto(w: CanaryOwnershipInput): string | null {
  const { input, victimTenant: vT, attackerTenant: aT, attackerPersona: aP, peer } = w
  const isAttacker = (t: string, p: string): boolean =>
    (t === aT && (!peer || p === aP)) || (aP !== '' && p === aP)
  for (const m of input.hostMintLedger) {
    const t = normStr(m.ownerTenant),
      p = normStr(m.ownerPersona)
    if (m.canary !== input.victimCanary || (t === vT && !isAttacker(t, p))) continue
    return isAttacker(t, p)
      ? 'canary_owned_by_attacker_tenant'
      : 'canary_not_exclusively_victim_owned'
  }
  return null
}
/**
 * C-7 carrier veto, run after the anchor public / shared gate (a value match cannot tell an attacker-naming audience from an
 * attacker owner): a cross-tenant seed-read canary is never carried by a record holding the attacker tenant value. Veto
 * polarity: an unobservable body, or a walk ceiling within the registered kernel budget, counts as carried.
 */
export function attackerCarrierVeto(w: CanaryOwnershipInput): string | null {
  const { graph, input, attackerTenant: aT } = w
  if (w.mode !== 'read' || w.isBaseline || w.peer || !isNamedTenant(aT)) return null
  const carried = (node: unknown, hit = false): boolean =>
    walkJsonBounded(node, {
      onLeaf: () => undefined,
      onEntry: () => (hit ? 'halt' : 'descend'),
      skipObject: rec => {
        const vs = Object.values(rec).filter(isScalar).map(String)
        return (hit ||=
          vs.some(v => v.includes(input.victimCanary)) && vs.some(v => normStr(v) === aT))
      },
      onObjectEnd: () => undefined,
    }).kind === 'budget_exhausted' || hit
  const leaves = [w.anchor, input.probeExchange].map(ex =>
    graph.exchangesById.get(oracleFactId(ex)),
  )
  const hit = leaves.some(f => {
    const l = f === undefined ? undefined : vetoResponseLeaf(f)
    return l === null || (!!l && carried(stripErrorSubtrees(l.leaf)))
  })
  return hit ? 'canary_owned_by_attacker_tenant' : null
}
