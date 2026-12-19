/**
 * C21 tenancy-canary leaves (pure, sync, zero I/O, fail-closed): canary subtree binding, Next-Flight response leaf decode,
 * and the tenant-context (header / arg) swapped collection baseline gate for `victim_baseline_id` reads.
 */
import { readFlightRows } from '../../core/http/flight-framing.ts'
import { extractNextActionFlightData, isFlightMediaType } from '../../core/http/next-flight.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import type { EvidenceView } from '../evidence-view/types.ts'
import {
  hasPublicAccessVeto,
  hasSubstantiveJson,
  isHttp2xx,
  isNotFoundOutcome,
  isSubstantiveSuccess,
} from '../fact-graph/predicates.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import {
  KERNEL_JSON_WALK_MAX_DEPTH,
  leafVisitor,
  walkJsonBounded,
} from '../support/bounded-json-walk.ts'
import {
  type DecodedPair,
  type UrlencodedPlusReading,
  decodeUrlencodedPlane,
} from '../support/decoded-request-plane.ts'
import { hasAmbiguousQuerySyntax, wireJsonHasCaseCollision } from '../support/capability-lattice.ts'
import { repeatsJsonKey } from '../support/json-leaves.ts'
import {
  exchangeAuthHeaderPredicate,
  isVolatileTransportHeader,
} from '../support/request-credentials.ts'
import { firstSight, type ValueProvenance } from '../support/first-sight.ts'
import { planesWitnessAbsence } from '../support/plane-decode.ts'
import { readbackRecord } from '../support/html-readback-record.ts'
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
  addressesObjectForCredit,
  targetsExactObject,
} from './tenancy-secondary-fk.ts'
import { buildOracleFactGraph, isShareOrGrantFact } from './tenancy-visibility.ts'
import {
  PRG_STATIC_SEGMENT_RE,
  sealFactTranscript,
  sealedRequestBody,
  sightingExchange,
} from './tenancy-location-id.ts'
import { type OracleExchangeLike, oracleFactId } from '../fact-graph/oracle-fact-adapter.ts'
import {
  type CanaryOwnershipInput,
  type EchoedCreateBinding,
  pathSegs,
  responseSpellsValue,
  spells,
  subtreeContainsCanary,
  type TenantContextSwapInput,
  tenantRefSegmentsMatch,
} from '../support/tenancy-context-helpers.ts'
import { requestContainsLiteral } from '../support/tenancy-visibility-helpers.ts'
import { anonArmOf, isAnonReplayRefused } from '../support/anon-replay-refusal.ts'
import {
  deleteProbeZeroAffected,
  isStaleGenerationEvidence,
  readbackUnsound,
} from '../support/tenancy-window-soundness.ts'
import {
  isAnonExchange,
  isNamedTenant,
  normStr,
  PUBLIC_TENANTS,
} from '../support/tenant-identity.ts'

/** C111-W1: helpers moved to `kernel/support/`; re-exported until the c111 cutover deletes this oracle. */
export {
  type CanaryOwnershipInput,
  type EchoedCreateBinding,
  type TenantArgSwap,
  type TenantContextSwapInput,
  canaryMayBeListed,
  pathHasSegment,
  responseSpellsValue,
  subtreeContainsCanary,
  tenantRefPathMatch,
  tenantRefSegmentsMatch,
} from '../support/tenancy-context-helpers.ts'

const DENIED_OR_NOT_FOUND = Object.freeze({ kind: 'denied_or_not_found' as const })

/** The sealed ref of fact `f` in view `v` (`null` = no view, or an exchange the view never admitted). */
function factRef(v: EvidenceView | null, f: FactExchange) {
  const r = v?.ref(f.exchangeId)
  return v && r && !('kind' in r) ? r : null
}
/** Host order places `a` strictly before `b` in view `v` (unsealed, unordered, concurrent or straddled: never). */
function placedBefore(v: EvidenceView | null, a: FactExchange, b: FactExchange): boolean {
  const ra = factRef(v, a),
    rb = factRef(v, b)
  return !!v && !!ra && !!rb && v.order(ra, rb) === 'before'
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
    seen = new Set<string>()
  for (const [k, val] of new URLSearchParams(ex.path.slice(qi + 1).split('#')[0])) {
    if (seen.has(k) || sealed.get(k) !== val) return true
    seen.add(k)
  }
  return false
}

/**
 * Response data leaf of `f` read through view `v`: parsed JSON, else the clean first Flight data row of a
 * `text/x-component` body the view holds whole. `null` = unobservable (a Flight body the view never admitted, kept cut
 * or only pre-parsed): veto readers count it as a hit, credit readers as no leaf.
 */
function sealedResponseLeaf(
  v: EvidenceView | null,
  f: FactExchange,
): { readonly leaf: unknown } | null {
  if (f.responseJson !== undefined) return { leaf: f.responseJson }
  if (!isFlightMediaType(f.responseHeaders)) return { leaf: undefined }
  const r = factRef(v, f),
    t = v && r ? v.rawBodyText(r, 'response') : null
  if (!v || !t || ('kind' in t && t.suffix !== 'envelope_absent')) return null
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
/** The delete result of `f` declares zero affected, or is an unobservable Flight body that may (veto, fail closed). */
export function deleteResultMayDeclareZero(f: FactExchange): boolean {
  const r = vetoResponseLeaf(f)
  return r === null || deleteProbeZeroAffected(r.leaf)
}
/** Response data leaf (credit polarity: an unobservable Flight body has no leaf). */
export const responseLeaf = (f: FactExchange): unknown => vetoResponseLeaf(f)?.leaf
type CanaryObject = { readonly rec: Record<string, unknown>; readonly id: string }
/** `k` (case-folded, `_` / `-` dropped) is an object-id key ({@link ID_KEY_RE}). */
const isObjectIdKey = (k: string): boolean => ID_KEY_RE.test(k.toLowerCase().replace(/[_-]/g, ''))
/** Own scalar id of `rec`: its first object-id key holding a non-empty, <=128-char, non-public scalar. */
function ownScalarId(rec: Record<string, unknown>): string | null {
  for (const [k, v] of Object.entries(rec)) {
    if (!isObjectIdKey(k)) continue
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
 * (fail closed; a leaf past the walk depth counts as off-target). Applies only to a read-operation probe (a read mints no record, so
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
  const attributed =
    overflow ||
    canaryEntityIds(leaf, canary) !== null ||
    ids.some(v => responseSpellsValue(leaf, v))
  return attributed ? null : id
}
export const innermostCanaryObjectId = (node: unknown, canary: string): string | null =>
  innermostCanaryObject(node, canary)?.id ?? null
const COLLECTION_SEG_RE = /^[A-Za-z][A-Za-z0-9_-]*$/
/** Veto-polarity scalar match: exact / numeric-value {@link spells}, or case-folded string match (a server may fold id case). */
const vetoSpells = (x: unknown, v: string): boolean =>
  spells(x, v) || (typeof x === 'string' && x.trim().toLowerCase() === v.toLowerCase())
/** Some scalar leaf or (when `keys`) object key of `root` spells `v` (C69 G2: key-blind, case-folded); a walk ceiling counts as a hit (fail closed). */
function jsonSpells(root: unknown, v: string, keys = true): boolean {
  let hit = false
  const walk = walkJsonBounded(root, {
    onLeaf: x => void (hit ||= typeof x !== 'boolean' && vetoSpells(x, v)),
    onEntry: k => {
      if (keys && vetoSpells(k, v)) hit = true
      return hit ? 'halt' : 'descend'
    },
    skipObject: () => false,
    onObjectEnd: () => undefined,
  })
  return hit || walk.kind === 'budget_exhausted'
}
/**
 * `v` was sent by `f`: an exact path segment, query key/value, request JSON key/leaf or arg scalar, an unparsed body
 * substring, a repeated-key JSON body (folded by `JSON.parse`), or (only with `headers`: framing values such as a length
 * would otherwise collide with small keys run-wide) a header value. The body is read only through the sealed `view`; an
 * unobservable body (lossy, unsealed) counts as sent. Fail closed.
 */
function requestSends(
  view: EvidenceView | null,
  f: FactExchange,
  v: string,
  headers: boolean,
): boolean {
  const qi = f.pathAndQuery.indexOf('?'),
    q = qi < 0 ? '' : (f.pathAndQuery.slice(qi + 1).split('#')[0] ?? ''),
    body = view ? sealedRequestBody(view, f) : null
  return (
    pathSegs(f.pathAndQuery).some(s => vetoSpells(s, v) || vetoSpells(pctDecoded(s), v)) ||
    [...new URLSearchParams(q).entries()].some(
      ([k, val]) => vetoSpells(k, v) || vetoSpells(val, v),
    ) ||
    (headers && Object.values(f.requestHeaders).some(s => vetoSpells(s, v))) ||
    body === null ||
    repeatsJsonKey(body.text) ||
    (body.json === undefined && body.text.toLowerCase().includes(v.toLowerCase())) ||
    jsonSpells(body.json, v, true) ||
    jsonSpells(f.args, v, false)
  )
}
/** Percent-decoded segment without throwing (`URLSearchParams` keeps a malformed escape raw). */
const pctDecoded = (s: string): string => new URLSearchParams(`x=${s}`).get('x') ?? s
/** Decoded `&` pairs of `raw` under `plus`; null = unreadable (malformed escape, invalid UTF-8), `;` delimiter, bare/empty key, or PHP/bracket/dot ambiguity. */
function planePairs(raw: string, plus: UrlencodedPlusReading): readonly DecodedPair[] | null {
  if (raw.includes(';') || raw.split('&').some(part => part.indexOf('=') <= 0)) return null
  const r = decodeUrlencodedPlane(raw, plus)
  return r.kind === 'pairs' && !hasAmbiguousQuerySyntax(raw, r.pairs) ? r.pairs : null
}
/** Top-level decoded request fields of REST `pf` (query pairs, then body fields); null = any doubt (fail closed). */
function decodedRequestFields(pf: FactExchange): (readonly [string, unknown])[] | null {
  const pq = pf.pathAndQuery.split('#', 1)[0] ?? '',
    qi = pq.indexOf('?'),
    q = qi < 0 ? '' : pq.slice(qi + 1)
  const out: (readonly [string, unknown])[] = []
  if (q) {
    const form = planePairs(q, 'form'),
      lit = q.includes('+') ? planePairs(q, 'literal') : form
    if (!form || JSON.stringify(form) !== JSON.stringify(lit)) return null
    out.push(...form)
  }
  const view = sealFacts([pf]),
    body = view && sealedRequestBody(view, pf)
  if (!body) return null
  if (body.text.trim()) {
    const cts = Object.entries(pf.requestHeaders)
      .filter(([k]) => k.trim().toLowerCase() === 'content-type')
      .map(([, v]) => v.toLowerCase())
    if (cts.length > 1) return null
    const ct = cts[0] ?? ''
    const wj = parseWireJsonText(body.text),
      rec =
        !ct.includes('x-www-form-urlencoded') &&
        wj.kind === 'unique' &&
        wj.exactNumerals.size === 0 &&
        !wireJsonHasCaseCollision(body.text)
          ? plainRec(wj.value)
          : null
    const c = body.text.trimStart().charAt(0)
    const form =
      (!ct || ct.includes('x-www-form-urlencoded')) &&
      wj.kind === 'invalid_or_truncated' &&
      wj.reason !== 'budget_exceeded' &&
      c !== '{' &&
      c !== '[' &&
      c !== '"' &&
      planePairs(body.text, 'form')
    if (rec) out.push(...Object.entries(rec))
    else if (form) out.push(...form)
    else return null
  }
  const folded = out.map(([k]) => k.toLowerCase())
  if (new Set(folded).size !== folded.length) return null
  return hasAmbiguousQuerySyntax(
    '',
    out.map(([k]) => [k, ''] as const),
  )
    ? null
    : out
}
/**
 * ORACLE-SHAPE-14: the key of the ONE decoded query pair or top-level REST JSON / form body field of the probe whose key
 * `idKey` admits and whose value spells `id` exactly, else null. Fail closed: a non-REST transport; a query conflict
 * ({@link hasQueryConflict}); an unreadable, `;`-delimited, bare/empty-key, PHP/bracket-ambiguous or `+`-ambiguous query;
 * an unobservable, duplicate-key, case-colliding, lossy-numeral, media-type-contradicting or cut body, or one that is neither
 * a JSON object nor urlencoded pairs; a case-folded / PHP / bracket key collision in or across planes; `id` spelled (veto
 * polarity) in any path segment, key or other leaf; a second `idKey` or generic object-id key at any depth.
 */
export function planeCarriedIdKey(
  probe: OracleExchangeLike,
  pf: FactExchange,
  id: string,
  idKey: (k: string) => boolean,
): string | null {
  if (pf.transport !== 'rest' || !id || hasQueryConflict(probe)) return null
  if (pathSegs(pf.pathAndQuery).some(s => vetoSpells(s, id) || vetoSpells(pctDecoded(s), id)))
    return null
  const fields = decodedRequestFields(pf)
  const foreign = (v: unknown): boolean => {
    let hit = false
    const walk = walkJsonBounded(v, {
      onLeaf: x => void (hit ||= typeof x !== 'boolean' && vetoSpells(x, id)),
      onEntry: k => (
        (hit ||= idKey(k) || isObjectIdKey(k) || vetoSpells(k, id)),
        hit ? 'halt' : 'descend'
      ),
      skipObject: () => false,
      onObjectEnd: () => undefined,
    })
    return hit || walk.kind === 'budget_exhausted'
  }
  const exact = (v: unknown): boolean =>
    typeof v === 'string' ? v === id : Number.isSafeInteger(v) && String(v) === id
  const hits =
    fields?.filter(([k, v]) => idKey(k) || isObjectIdKey(k) || vetoSpells(k, id) || foreign(v)) ??
    []
  const [hit] = hits
  return fields && hits.length === 1 && idKey(hit![0]) && exact(hit![1]) ? hit![0] : null
}
const plainRec = (n: unknown): Record<string, unknown> | null =>
  n && typeof n === 'object' && !Array.isArray(n) ? (n as Record<string, unknown>) : null
/** Root-scalar object binding of a canary-ECHOING victim create `mint` (any server-minted key name, e.g. `{pk: 42, name: <canary>}`).
 * Null unless: `mint` is a 2xx non-read on a static collection path whose stripped response root is a plain record owning the canary
 * (`ownCanary`); the probe path is that collection path (J-N1: only the declared `tenant_ref` segment may swap) plus one final object
 * segment `v` the probe targets exactly, or (B3: a write's before-read `readbackEx` in its own) `v` in ONE plane field; `v` is the
 * scalar of >= 1 mint root key `k`; the readback record (read: the probe; else the anchor, a later same-principal read on the probe
 * path; JSON or one HTML table record) owns `v` under `k` and the canary; and `v` is server-minted on first sight (later gates run). */
function structuralAnchorId(
  view: EvidenceView | null,
  mint: FactExchange,
  anchorFact: FactExchange,
  probe: OracleExchangeLike,
  probeFact: FactExchange,
  canary: string,
  prior: readonly FactExchange[],
  readbackEx: OracleExchangeLike | null,
): string | null {
  const root = plainRec(stripErrorSubtrees(responseLeaf(mint))),
    rpcEnvelope =
      !!root && typeof root.jsonrpc === 'string' && ('result' in root || 'error' in root),
    tpl = pathSegs(mint.pathTemplate),
    base = pathSegs(mint.pathAndQuery),
    segs = pathSegs(probe.path),
    n = base.length,
    onRoute = segs.length >= n && tenantRefSegmentsMatch(base, segs.slice(0, n), mint, probeFact),
    isStatic = (x: string | undefined): boolean => COLLECTION_SEG_RE.test(x ?? '')
  // ORACLE-SHAPE-14: a `read` probe on the collection route plus digit-free static segments may carry the root id in ONE plane field.
  const last = segs.length === n + 1 ? (segs.at(-1) ?? '') : ''
  const byPlane =
    !!root &&
    !rpcEnvelope &&
    (anchorFact.exchangeId === mint.exchangeId || readbackEx !== null) &&
    probeFact.origin === mint.origin &&
    onRoute &&
    !(last !== '' && Object.values(root).some(x => spells(x, last))) &&
    segs.slice(n).every(s => PRG_STATIC_SEGMENT_RE.test(s))
  const v = (byPlane && planeRootId(root, probe, probeFact)) || last
  if (
    !root ||
    rpcEnvelope ||
    mint.isReadOperation ||
    !isHttp2xx(mint.status) ||
    !isStatic(tpl.at(-1)) ||
    tpl.at(-1) !== base.at(-1) ||
    !onRoute ||
    !v ||
    v.length > 128 ||
    v.includes(canary) ||
    PUBLIC_TENANTS.has(v.toLowerCase()) ||
    !addressesObjectForCredit(probe, v, probeFact)
  )
    return null
  const keys = Object.keys(root).filter(k => spells(root[k], v)),
    readback = anchorFact.exchangeId === mint.exchangeId ? probeFact : anchorFact,
    rb = readbackRecord(view, readback, responseLeaf(readback), stripErrorSubtrees)
  if (
    keys.length === 0 ||
    !rb ||
    !keys.some(k => spells(rb[k], v)) ||
    !ownCanary(root, v, canary, 0) ||
    !ownCanary(rb, v, canary, 0) ||
    (readback !== probeFact &&
      (!readback.isReadOperation ||
        (v !== last && (!readbackEx || planeRootId(root, readbackEx, readback) !== v)) ||
        !placedBefore(view, mint, readback) ||
        normStr(mint.actorPersona) !== normStr(readback.actorPersona) ||
        normStr(mint.tenant) !== normStr(readback.tenant) ||
        !tenantRefSegmentsMatch(pathSegs(readback.pathAndQuery), segs, readback, probeFact)))
  )
    return null
  return mintedOnFirstSight(view, mint, v, prior) ? v : null
}
/** The ONE root id scalar of `root` the probe carries under that same key in one decoded plane field ({@link planeCarriedIdKey}). */
function planeRootId(
  root: Record<string, unknown>,
  probe: OracleExchangeLike,
  pf: FactExchange,
): string {
  const ids = Object.entries(root).flatMap(([k, x]) => {
    const v = typeof x === 'string' || Number.isSafeInteger(x) ? String(x) : ''
    const key = v && isObjectIdKey(k) ? planeCarriedIdKey(probe, pf, v, isObjectIdKey) : null
    return key !== null && key.toLowerCase() === k.toLowerCase() ? [v] : []
  })
  return ids.length === 1 ? ids[0]! : ''
}
/** JSON-shaped media type or text prefix (zero regexes). */
function isJsonResponse(headers: Readonly<Record<string, string>>, raw: string): boolean {
  const s = raw.trimStart()
  if (s.startsWith('{') || s.startsWith('[')) return true
  for (const [k, val] of Object.entries(headers))
    if (k.trim().toLowerCase() === 'content-type' && val.toLowerCase().includes('json')) return true
  return false
}
/** `Location` response header carries `v` as a path segment or query value (origin authority excluded). */
function locationSightsValue(p: FactExchange, v: string): boolean {
  for (const [k, raw] of Object.entries(p.responseHeaders)) {
    if (k.trim().toLowerCase() !== 'location') continue
    let target = raw.trim()
    try {
      const u = new URL(target, p.origin || 'http://kernel.invalid')
      target = `${u.pathname}${u.search}`
    } catch {
      // Unparseable Location: fall through to segment / query scan on the raw value.
    }
    const qi = target.indexOf('?'),
      q = qi < 0 ? '' : (target.slice(qi + 1).split('#')[0] ?? '')
    if (
      pathSegs(target).some(s => vetoSpells(s, v) || vetoSpells(pctDecoded(s), v)) ||
      [...new URLSearchParams(q).entries()].some(
        ([qk, val]) => vetoSpells(qk, v) || vetoSpells(val, v),
      )
    )
      return true
  }
  return false
}
/** Flight text row payload repeats a JSON key (each row is `<id>:<json>`). */
const flightRepeatsJsonKey = (raw: string): boolean =>
  raw.split('\n').some(line => {
    const i = line.indexOf(':')
    return i >= 0 && repeatsJsonKey(line.slice(i + 1))
  })
/**
 * R3-05 review: Flight stream is unobservable for veto-polarity sighting when cut mid length-prefixed chunk or over the
 * Flight framing ceiling (`readFlightRows`), or when any JSON-framed row (including `E{...}`) repeats a key or fails
 * lossless wire-JSON parsing (`parseWireJsonText`).
 */
function flightStreamUnobservable(raw: string): boolean {
  const { rows, truncated } = readFlightRows(raw)
  if (truncated) return true
  for (const { payload, text } of rows) {
    if (text !== undefined || !payload) continue
    const json = payload.startsWith('E{') ? payload.slice(1) : payload
    const c = json[0]!
    if (c !== '{' && c !== '[' && c !== '"' && c !== '-' && (c < '0' || c > '9')) continue
    const wj = parseWireJsonText(json)
    if (
      wj.kind === 'duplicate_key' ||
      (wj.kind === 'invalid_or_truncated' &&
        (c === '{' || c === '[' || c === '"' || wj.reason !== 'malformed'))
    )
      return true
  }
  return false
}
/**
 * Response-side veto-polarity sighting through sealed `view`: `Location` segment/query, truncated / unobservable / malformed-JSON /
 * repeated-JSON-key / cut-Flight response bodies fail closed; complete JSON / Flight payloads and pre-parsed lossy JSON scan all keys,
 * leaves, and decoded planes; a complete non-JSON body (HTML / text) and every Flight stream are scanned as decoded text.
 */
function sightsResponseValue(view: EvidenceView | null, p: FactExchange, v: string): boolean {
  if (locationSightsValue(p, v)) return true
  const r = factRef(view, p)
  if (!view || !r) return true
  const needle = v.trim().toLowerCase()
  const t = view.rawBodyText(r, 'response')
  if ('kind' in t) {
    if (t.suffix === 'envelope_absent') return false
    if (t.suffix === 'pre_parsed_lossy') {
      // QA a1a78da5d + R3-05 review: a lossy body with no pre-parsed JSON is unobservable; a pre-parsed JSON tree also
      // runs the decoded-plane veto scan so embedded / encoded sightings (e.g. via `timelineSightedValue`) fail closed.
      return (
        !needle ||
        p.responseJson === undefined ||
        p.responseJson === null ||
        jsonSpells(p.responseJson, v) ||
        jsonPlanesSightValue(p.responseJson, needle)
      )
    }
    return true
  }
  const raw = view.read(t)
  if (isFlightMediaType(p.responseHeaders)) {
    // QA a1a78da5d + R3-05 review: a cut Flight chunk / JSON row is unobservable; text / error / later rows and an
    // undecodable stream are non-JSON planes, so the whole stream is also scanned as decoded text (a decode ceiling sights).
    if (
      !needle ||
      flightStreamUnobservable(raw) ||
      flightRepeatsJsonKey(raw) ||
      rawPlanesSightValue([raw], needle)
    )
      return true
    if (p.responseJson !== undefined)
      return (
        repeatsJsonKey(raw) ||
        jsonSpells(p.responseJson, v) ||
        jsonPlanesSightValue(p.responseJson, needle)
      )
    return jsonSpells(extractNextActionFlightData(p.responseHeaders, raw, p.origin), v)
  }
  if (p.responseJson !== undefined)
    return (
      !needle ||
      repeatsJsonKey(raw) ||
      jsonSpells(p.responseJson, v) ||
      rawPlanesSightValue([raw], needle)
    )
  if (raw.trim() === '') return false
  // QA a1a78da5d: a complete readable non-JSON body (HTML / text) has no JSON slots, so its decoded text is scanned
  // whole (case-folded, every decoded view); only a decode proven free of `v` is unsighted, a decode ceiling sights.
  if (!isJsonResponse(p.responseHeaders, raw)) {
    return !needle || rawPlanesSightValue([raw], needle)
  }
  const decoded = view.responseJson(r)
  if ('kind' in decoded) return true
  return (
    !needle ||
    repeatsJsonKey(raw) ||
    jsonSpells(view.read(decoded), v) ||
    rawPlanesSightValue([raw], needle)
  )
}
/**
 * C69 G2 key-blind sighting (veto polarity): `p` sent `v`, or its response is unobservable (truncated / malformed /
 * repeated-key JSON) or spells `v` in `Location` or under ANY JSON key or leaf.
 */
function sightsValue(view: EvidenceView | null, p: FactExchange, v: string): boolean {
  return requestSends(view, p, v, false) || sightsResponseValue(view, p, v)
}
/**
 * `v`, returned by `mint`, is server-minted on first sight: `mint` never sent it (headers included: client-chosen values are
 * not server-minted) and no exchange host order cannot place strictly after `mint` sighted `v` ({@link sightsValue}: any key,
 * an unobservable body counts). Read only through the sealed `view`; fail closed.
 */
function mintedOnFirstSight(
  view: EvidenceView | null,
  mint: FactExchange,
  v: string,
  prior: readonly FactExchange[],
): boolean {
  if (requestSends(view, mint, v, true)) return false
  const unplacedAfter = prior.filter(
    p => p.exchangeId !== mint.exchangeId && !placedBefore(view, mint, p),
  )
  return (
    !unplacedAfter.some(p => sightsValue(view, p, v)) &&
    !firstSightRefutesMint(view, mint, v, unplacedAfter)
  )
}
/** First-sight outcomes that prove the wire already showed a value (an undecidable arm proves nothing). */
const isSighting = (p: ValueProvenance): boolean =>
  p.kind !== 'unsighted' && !(p.kind === 'unplaceable' && p.why !== 'unslotted')
/** Decoded-plane veto scan: true on any raw/decoded hit or decode ceiling (`!planesWitnessAbsence`). */
const rawPlanesSightValue = (planes: readonly string[], needle: string): boolean =>
  !planesWitnessAbsence(planes, text => text.toLowerCase().includes(needle))
/** Non-volatile request header values of `f` (address headers + credentials), matching `extractRequestAddressSurface`. */
const nonVolatileRequestHeaders = (f: FactExchange): string[] =>
  Object.entries(f.requestHeaders).flatMap(([k, val]) =>
    isVolatileTransportHeader(k.trim().toLowerCase()) ? [] : [val],
  )
/**
 * Raw request planes of `f` (target, sealed body, and non-volatile headers including credentials), matching the raw
 * planes `extractRequestAddressSurface` builds; `null` when the sealed body is lossy / unobservable (fail closed).
 */
function requestRawPlanes(
  f: FactExchange,
  req: {
    readonly target: string
    readonly body: string | null | { readonly kind: 'pre_parsed_lossy' }
  },
): string[] | null {
  if (req.body !== null && typeof req.body !== 'string') return null
  return [
    req.target,
    ...(typeof req.body === 'string' ? [req.body] : []),
    ...nonVolatileRequestHeaders(f),
  ]
}
/** Decoded-plane veto scan over every key and scalar leaf of a pre-parsed JSON tree; walk ceiling fails closed. */
function jsonPlanesSightValue(root: unknown, needle: string): boolean {
  let hit = false
  const walk = walkJsonBounded(
    root,
    leafVisitor(
      x => void (hit ||= typeof x !== 'boolean' && rawPlanesSightValue([String(x)], needle)),
      {
        onEntry: k => {
          if (rawPlanesSightValue([k], needle)) hit = true
          return hit ? 'halt' : 'descend'
        },
      },
    ),
  )
  return hit || walk.kind === 'budget_exhausted'
}
/** Sealed response-body decoded-plane veto scan for an earlier exchange whose request or response plane was undecidable. */
function sealedResponseSights(view: EvidenceView, p: FactExchange, needle: string): boolean {
  const ref = factRef(view, p)
  if (!ref) return true
  const body = view.rawBodyText(ref, 'response')
  if ('kind' in body) {
    if (body.suffix === 'envelope_absent') return false
    if (body.suffix === 'pre_parsed_lossy' && p.responseJson !== undefined)
      return jsonPlanesSightValue(p.responseJson, needle)
    return true
  }
  return rawPlanesSightValue([view.read(body)], needle)
}
/**
 * C84-W2 (M4): the k2 {@link firstSight} refutation of the same mint (veto polarity, conjoined with the structural check above). It refutes
 * when `mint` is credential-free (`public`), when `mint`'s own request supplied `v` in any decoded plane, credential header values included
 * (`requester_supplied`), or when an exchange host order cannot place strictly after `mint` already showed `v` in any decoded form. When
 * `firstSight` returns `unplaceable`/`unreadable_plane`, the raw request planes (including the sealed request body even on an untyped
 * `unmodeled_envelope` create, and, for earlier exchanges, the sealed response body or pre-parsed `responseJson`) are still decoded-plane
 * scanned so a missing media type, repeated query param, decode ceiling, or pre-parsed prior response can never disable requester-supplied
 * or prior-sighting refutation. `multi_slot` on `mint` still refutes nothing here: a hyperlinked create echo (`{pk, url}`) is one object,
 * not two.
 */
function firstSightRefutesMint(
  view: EvidenceView | null,
  mint: FactExchange,
  v: string,
  unplacedAfter: readonly FactExchange[],
): boolean {
  const own = view && sightingExchange(view, mint)
  const needle = v.trim().toLowerCase()
  if (!view || !own || own.principal === null || !needle) return true
  const observer = own.principal
  const sight = firstSight(view, v, [own], observer)
  if (sight.kind === 'requester_supplied' || sight.kind === 'public') return true
  if (sight.kind === 'unplaceable' && sight.why === 'unreadable_plane') {
    const planes = requestRawPlanes(mint, own.request)
    if (planes === null || rawPlanesSightValue(planes, needle)) return true
  }
  return unplacedAfter.some(p => {
    const row = sightingExchange(view, p)
    if (row === null) return true
    const priorSight = firstSight(view, v, [row], observer)
    if (isSighting(priorSight)) return true
    if (priorSight.kind === 'unplaceable' && priorSight.why === 'unreadable_plane') {
      const planes = requestRawPlanes(p, row.request)
      return (
        planes === null ||
        rawPlanesSightValue(planes, needle) ||
        sealedResponseSights(view, p, needle)
      )
    }
    return false
  })
}
/** {@link mintedOnFirstSight} over sealed `exchanges` (W10 `pk`). C69 G2: key-blind, `_retired` key scope is ignored. */
export const serverMintedOnFirstSight = (
  mint: FactExchange,
  v: string,
  _retired: (k: string) => boolean,
  exchanges: readonly FactExchange[],
): boolean => mintedOnFirstSight(sealFacts(exchanges), mint, v, exchanges)
/**
 * R3-05 review: veto-polarity sighting scan over an independent timeline (`priorRunGrants`). Each exchange seals on its
 * own so colliding ids never drop a sighting; an unsealable exchange or unobservable body counts as sighted (fail closed).
 */
export function timelineSightedValue(
  exchanges: readonly OracleExchangeLike[],
  v: string,
  _retired: (k: string) => boolean,
): boolean {
  return exchanges.some(ex => {
    const p = buildOracleFactGraph([ex]).exchanges[0]
    return !p || sightsValue(sealFacts([p]), p, v)
  })
}
/** Structural root-scalar created-object binding of the canary-echoing victim mint `mintKey` ({@link structuralAnchorId}):
 * `read` binds the anchor create itself, `write`/`delete` bind through the victim before-read. `holds` admits only a plain
 * readback root record owning the bound id under one of the mint's bound keys and owning the canary (`ownCanary`). */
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
  const view = sealFacts(graph.exchanges)
  const id = structuralAnchorId(
    view,
    mint,
    af,
    w.probeExchange,
    pf,
    w.victimCanary,
    graph.exchanges,
    anchor ?? null,
  )
  const root = plainRec(stripErrorSubtrees(responseLeaf(mint)))
  if (id === null || !root) return null
  const keys = Object.keys(root).filter(k => spells(root[k], id))
  const holds = (f: FactExchange, fid: string, canary: string): boolean => {
    const r = readbackRecord(view, f, responseLeaf(f), stripErrorSubtrees)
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

/** Sealed host order places `a` < `b` < `c` (each strictly). */
const inOrder = (v: EvidenceView | null, a: FactExchange, b: FactExchange, c: FactExchange) =>
  placedBefore(v, a, b) && placedBefore(v, b, c)
/** `x` requests exactly `ref`'s tenant context modulo credentials (header and arg leaves identical). */
const sameContext = (w: TenantContextSwapInput, ref: FactExchange, x: FactExchange): boolean =>
  tenantHeaderSwaps(ref, x, w.victimT, w.victimT) === 0 &&
  w.argSwap(x.args, ref.args, w.victimT, w.victimT) === 0

/**
 * C21 tenant-context swapped collection disclosure (`victim_baseline_id`). `null` = not engaged (no same-operation
 * attacker baseline), `'ok'` = invariants 1, 2 and 4 hold (invariant 3, non-reflected victim attribution, stays with the
 * caller's `verifyBaselineAttribution`), else the fail-closed reject code:
 *  1. anchor < baseline < probe (sealed host order), and baseline + probe: same operation / route / origin / attacker persona, differing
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
    !inOrder(sealFacts([w.anchor, bf, pf]), w.anchor, bf, pf)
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
    // c60-4dbb02aa5b: the canonical anon refusal (credential-free, never a text-basis or write 2xx soft denial).
    const refused = isAnonReplayRefused(anonArmOf(x, xf), DENIED_OR_NOT_FOUND, lists(x, xf))
    if (refused && !isStaleGenerationEvidence(x)) denied = true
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
 * Victim owns parent id `v`: a victim-persona 2xx placed before the probe returned it (own id) or, as the anchor, addressed it as its
 * terminal path object; no attacker / anon / third-tenant 2xx ever returned it, and no non-victim request carried it unless placed
 * after some victim proof (attacker-minted / shared / public ids, unordered or straddling carriers fail closed). Order only via `view`.
 */
function victimOwnsParent(
  view: EvidenceView | null,
  graph: EvidenceFactGraph,
  pool: readonly OracleExchangeLike[],
  anchor: OracleExchangeLike,
  af: FactExchange,
  pf: FactExchange,
  v: string,
  victimT: string,
): boolean {
  // Victim = anchor persona (tenant alone admits a same-tenant peer's own parent as victim-owned).
  const vp = normStr(anchor.actorPersona)
  const isVictim = (x: OracleExchangeLike): boolean =>
    !isAnonExchange(x) && normStr(x.actorTenant) === victimT && normStr(x.actorPersona) === vp
  // QA-55351BC6B n10: credit `v` only as the terminal object (`/p/<v>`); reaching a child (`/p/<v>/c/<r>`) proves no ownership.
  const terminal = (raw: string): boolean => {
    const segs = pathSegs(raw)
    return segs[segs.length - 1] === v && segs.indexOf(v) === segs.length - 1
  }
  const proofs: FactExchange[] =
    terminal(anchor.path) &&
    terminal(af.pathAndQuery) &&
    addressesObjectForCredit(anchor, v, af) &&
    placedBefore(view, af, pf)
      ? [af]
      : []
  for (const x of pool) {
    const xf = graph.exchangesById.get(oracleFactId(x))
    if (!xf || xf.exchangeId === pf.exchangeId) continue
    const ok2xx = isHttp2xx(xf.status) && xf.semanticOutcome === 'ok' && !xf.hasTypedDenialError
    if (!isVictim(x)) {
      if (
        isHttp2xx(xf.status) &&
        (dataPayloadContainsCanary(x, xf, v) || rawResponseContainsCanary(x, v))
      )
        return false
    } else if (
      ok2xx &&
      placedBefore(view, xf, pf) &&
      findObjectById(stripErrorSubtrees(responseLeaf(xf)), v)
    ) {
      // R3-05: a public / shared parent read proves visibility, never ownership.
      if (isShareOrGrantFact(xf, x.isShareOrGrantMutation, true, v)) return false
      proofs.push(xf)
    }
  }
  if (proofs.length === 0) return false
  return !pool.some(x => {
    const xf = graph.exchangesById.get(oracleFactId(x))
    return (
      !!xf &&
      xf.exchangeId !== pf.exchangeId &&
      !isVictim(x) &&
      !proofs.some(p => placedBefore(view, p, xf)) &&
      requestContainsLiteral(xf, v)
    )
  })
}

/**
 * Own string entity FK fields (`<noun>_id`) of `rec` as `[snake key, value]`, in key order: syntactic key shape only;
 * never an object id key, the record's own id, a canary-bearing, invalid or public value.
 */
function entityFkFields(rec: Record<string, unknown>, canary: string): [string, string][] {
  const self = ownScalarId(rec)
  return Object.entries(rec).flatMap(([k, v]): [string, string][] => {
    const sk = snakeFkKey(k)
    return ENTITY_FK_KEY_RE.test(sk) &&
      !ID_KEY_RE.test(sk.replace(/_/g, '')) &&
      typeof v === 'string' &&
      v !== self &&
      !v.includes(canary) &&
      isValidBaselineObjectId(v) &&
      !PUBLIC_TENANTS.has(v.toLowerCase())
      ? [[sk, v]]
      : []
  })
}
/** `delete` mode's pre-existing parent-cascade key gate: never a tenant marker, principal / actor or scope stem. */
const deleteParentKeyOk = (sk: string, stem = sk.slice(0, -3)): boolean =>
  ![sk, stem].some(x => TENANT_MARKER_RE.test(x)) &&
  !PRINCIPAL_FK_STEM_RE.test(stem) &&
  !SCOPE_FK_STEM_RE.test(stem)
/**
 * `delete` mode only (parent-container cascade): the victim-owned parent FK the probe targets exactly. Candidates: ONLY own scalar
 * `*_id` fields of the exact innermost canary object (no siblings, wrappers, principal / tenant ids, or object id), each a valid id
 * matching the strict probe target check, victim-owned, and clear of the public-access veto. All other delete checks still apply.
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
  if (input.mode !== 'delete' || !pf || !af) return null
  const obj = innermostCanaryObject(stripErrorSubtrees(responseLeaf(af)), input.victimCanary)
  if (!obj || obj.id !== victimId) return null
  const view = sealFacts(graph.exchanges)
  for (const [sk, v] of entityFkFields(obj.rec, input.victimCanary)) {
    if (!deleteParentKeyOk(sk)) continue
    if (
      !addressesObjectForCredit(probe, v, pf) ||
      !victimOwnsParent(view, graph, pool, anchor, af, pf, v, victimT)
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
    const leaf = f === undefined ? undefined : vetoResponseLeaf(f)
    return (
      leaf === null || (!!leaf && tenantMarkedCarrier(stripErrorSubtrees(leaf.leaf), canary, aT))
    )
  })
  return marked ? 'canary_owned_by_attacker_tenant' : null
}
