/**
 * V10-P2 intra-tenant RBAC/BFLA oracle, Stage 3a (strangler split of `intra-tenant-rbac.ts`; pure, sync, fail-closed):
 * host-marker write custody. `verifyTenantResourceAdminMarker` binds a tenant-resource-admin readback to the non-self
 * subject, `verifyWriteMarkerReadback` proves a host-minted marker landed durably in the record slot the readback reads,
 * and `committed4xxWrite` lets a wire-4xx write stand in for an ok probe only via that same marker custody.
 */
import { hasReflectionInRequest } from '../fact-graph/predicates.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import { repeatsJsonKey } from '../support/json-leaves.ts'
import { sealFactCustodyView } from '../evidence-view/custody-view.ts'
import {
  markerReadbackOutcome,
  markerReading,
  readerIsolatedFromProber,
  type MarkerReading,
  type MarkerReadbackOutcome,
} from '../support/rbac-markup-readback.ts'
import {
  bindProbeReadbackMarker,
  hasFieldWithMarker,
  valueAt,
} from '../support/rbac-probe-marker.ts'
import { assessRowCreationSlotDelta } from '../support/rbac-slot-delta.ts'
import { foldStatus, outcomeIsClientRejection } from '../support/typed-outcome.ts'
import { samePathAndQuery, serializedState } from '../support/rbac-wire-premise-kit.ts'
import { markerReplacedPriorScalar } from '../support/rbac-wire-readback.ts'
import { sealedRequestBody } from './tenancy-location-id.ts'
import { oracleFactId, requestContainsLiteral, sameQueryReading } from './tenancy-visibility.ts'
import {
  admitsHostReadbackMarker,
  type Ex,
  type IntraTenantRbacInput,
  type IntraTenantRbacVerdict,
  isOk,
  isOk2xx,
  type ReadbackChain,
  sameReadbackObject,
  slotPorts,
  traceReadbackChain,
  type View,
} from './intra-tenant-rbac-primitives.ts'
import type { AdmittedFacts } from './intra-tenant-rbac-premise.ts'

/** The evidence a Stage 3 reject reports (the admitted base plus the anon control). */
export type RbacReadbackEvidence = Partial<IntraTenantRbacVerdict['evidence']>
/**
 * The reject of a marker readback that is not `observed` (exhaustive over the closed `MarkerReadbackOutcome`): decoded
 * JSON without the marker refutes the write; an unbound markup readback is inconclusive (pmr-59b3c9f2a1b5).
 */
function markerReadbackReject(seen: MarkerReadbackOutcome): { code: string; msg: string } | null {
  switch (seen) {
    case 'observed':
      return null
    case 'json_marker_absent':
      return { code: 'readback_marker_not_observed', msg: 'marker not observed' }
    case 'markup_unbound':
      return { code: 'markup_readback_unbound', msg: 'markup readback binds no record' }
    default: {
      const unreachable: never = seen
      return unreachable
    }
  }
}
/**
 * R3-05 (`kernel-r305-fix-p0-kernel-r3-4e28de2eb1da-p0-7894bf2587`): a probe whose own wire does not answer the write
 * leaves the marker readback as the sole witness, and a decoded JSON readback read in the prober's own session can show
 * a session-scoped echo of the refused submission (sticky form / old-input stash, flash, per-session draft) with no
 * durable write. Such a readback credits only readers isolated from the prober (`committed4xxWrite` already requires
 * them for a `4xx`). Never a refutation (unregistered code, `inconclusive`). A reader-unbound chain is left to
 * `settlePair`. R3-05 (`kernel-r305-fix-p0-kernel-r3-9f93a405d119-p0-3480115ccc`): the probe answers the write only
 * when it is a host-ok `2xx` whose own decoded JSON carries the marker in the cited field of the record slot the
 * readback reads (`probeAnswersWrite`); a success-shaped `3xx`, a `200` server-rendered page or an empty `204` answers
 * refused and committed writes alike.
 */
function proberSessionReject(
  chain: ReadbackChain,
  p: {
    before: Ex
    bFact: FactExchange
    after: Ex
    aFact: FactExchange
    probe: Ex
    probeFact: FactExchange
  },
  m: { readonly field: string; readonly marker: string },
): { code: string; msg: string } | null {
  const { before, bFact, after, aFact, probe, probeFact } = p
  return chain.reader !== null &&
    !probeAnswersWrite(probeFact, aFact, m.field, m.marker) &&
    (!readerIsolatedFromProber(before, bFact, probe, probeFact) ||
      !readerIsolatedFromProber(after, aFact, probe, probeFact))
    ? { code: 'readback_prober_session_unbound', msg: 'marker read back in the prober session' }
    : null
}
/**
 * The probe's own wire answers the durable write to the record slot. R3-05
 * (`kernel-r305-fix-p0-kernel-r3-f49629125f9a-p0-4f927fd522`): a same-named key anywhere in a `200` JSON is no answer,
 * since a refused write can echo its submission into a non-record session slot (sticky form, draft, old-input stash).
 * The host-ok `2xx` probe JSON and the after-read each carry the marker in exactly one member keyed `field`, at the same
 * exact JSON path, inside the same record: an object holding a scalar equal to the probe target's id, which is the sole
 * container naming that id in both JSONs (`idNamingContainers`). R3-05
 * (`kernel-r305-fix-p0-kernel-r3-a9e9871d9b7b-p0-e4544052f7`, `kernel-r305-fix-p0-kernel-r3-bc7e249645cc-p0-cfb38ddc53`):
 * the id is the probe's target id (`probeTargetSlotId`), never an action or route segment beside a parameter slot, since
 * a session stash tagged with one is the sole container naming it. Any doubt (no or several marker slots, a second
 * container keyed by or carrying the id, depth overflow) fails closed to reader isolation.
 */
function probeAnswersWrite(
  pf: FactExchange,
  af: FactExchange,
  field: string,
  marker: string,
): boolean {
  const pj = pf.responseJson,
    aj = af.responseJson
  if (!isOk2xx(pf) || pj === undefined || aj === undefined) return false
  const slots = markerFieldPaths(pj, field, marker),
    aSlots = markerFieldPaths(aj, field, marker)
  if (slots?.length !== 1 || aSlots?.length !== 1) return false
  const at = slots[0]!
  if (JSON.stringify(aSlots[0]) !== JSON.stringify(at)) return false
  const rec = valueAt(pj, at.slice(0, -1)),
    aRec = valueAt(aj, at.slice(0, -1))
  if (!isJsonObject(rec) || !isJsonObject(aRec)) return false
  const target = probeTargetSlotId(pf, af)
  if (target.kind === 'none') return false
  if (target.kind === 'leaf' && !(servesAsResource(pj, at) && servesAsResource(aj, at)))
    return false
  const id = target.id
  return Object.entries(rec).some(
    ([k, v]) =>
      k !== at[at.length - 1] &&
      (typeof v === 'string' || typeof v === 'number') &&
      String(v) === id &&
      aRec[k] === v &&
      idNamingContainers(pj, String(v)) === 1 &&
      idNamingContainers(aj, String(v)) === 1,
  )
}
/**
 * The probe's target id: the concrete segment at the last parameter slot (`:x` / `{x}`) of the probe's host-derived
 * `pathTemplate` (`slot`), so a literal route word beside a slot (an action suffix such as the leaf of `/boards/1/feeds`,
 * a collection or route root) never names the target. A slot-free template (an opaque prefixed id the host leaves
 * literal) yields the probe leaf (`leaf`) only when it is also the after-read path's own leaf. R3-05
 * (`kernel-r305-fix-p0-kernel-r3-38819b7bc5f2-p0-811b51a2aa`): a slot-free leaf may be a literal route word
 * (`/boards/feeds` read back on the same path), so `probeAnswersWrite` credits a `leaf` only on the record each read
 * serves as its own resource (`servesAsResource`). `none` (binds nothing) on a template / path arity split, a
 * slot-free leaf the after-read path does not end in, or a percent-encoded segment.
 */
type ProbeTargetSlot =
  | { readonly kind: 'slot'; readonly id: string }
  | { readonly kind: 'leaf'; readonly id: string }
  | { readonly kind: 'none' }
function probeTargetSlotId(pf: FactExchange, af: FactExchange): ProbeTargetSlot {
  const segs = (p: string): string[] => p.slice(0, pathEnd(p)).split('/').filter(Boolean)
  const tpl = segs(pf.pathTemplate),
    raw = segs(pf.pathAndQuery)
  if (tpl.length !== raw.length) return { kind: 'none' }
  const k = tpl.findLastIndex(s => s.startsWith(':') || s.startsWith('{'))
  const leaf = raw.at(-1)
  const id =
    k >= 0 ? raw[k] : leaf !== undefined && segs(af.pathAndQuery).at(-1) === leaf ? leaf : undefined
  if (!id || id.includes('%')) return { kind: 'none' }
  return { kind: k >= 0 ? 'slot' : 'leaf', id }
}
/**
 * The record holding the member at `slot` is the read's own resource: the JSON root, or a record behind single-key
 * response envelopes (`{data: record}`), never a stash, form or summary slot beside other members.
 */
const servesAsResource = (json: unknown, slot: readonly JsonSeg[]): boolean =>
  slot.slice(0, -1).every((_, i) => {
    const o = valueAt(json, slot.slice(0, i))
    return isJsonObject(o) && Object.keys(o).length === 1
  })
/** End of the path part of `pq` (before the first `?` or `#`). */
function pathEnd(pq: string): number {
  const q = pq.indexOf('?'),
    h = pq.indexOf('#')
  return Math.min(q < 0 ? pq.length : q, h < 0 ? pq.length : h)
}
type JsonSeg = string | number
const isJsonObject = (v: unknown): v is Record<string, unknown> =>
  !!v && typeof v === 'object' && !Array.isArray(v)
const carriesMarker = (v: unknown, marker: string): boolean =>
  (JSON.stringify(v) ?? '').includes(marker)
const jsonEntries = (node: object): [JsonSeg, unknown][] =>
  Array.isArray(node) ? node.map((v, i): [JsonSeg, unknown] => [i, v]) : Object.entries(node)
/** Exact paths of every member keyed `field` (case-insensitive) carrying `marker`; `null` past `hasFieldWithMarker`'s depth. */
function markerFieldPaths(
  node: unknown,
  field: string,
  marker: string,
  at: JsonSeg[] = [],
): JsonSeg[][] | null {
  if (!node || typeof node !== 'object') return []
  if (at.length > 8) return null
  const out: JsonSeg[][] = []
  for (const [k, v] of jsonEntries(node)) {
    if (
      typeof k === 'string' &&
      k.toLowerCase() === field.toLowerCase() &&
      carriesMarker(v, marker)
    )
      out.push([...at, k])
    const sub = markerFieldPaths(v, field, marker, [...at, k])
    if (sub === null) return null
    out.push(...sub)
  }
  return out
}
const isIdTokenCode = (c: number): boolean =>
  (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95 || c === 45
/** `text` carries `id` as a whole `[A-Za-z0-9_-]` token (the bare id, an href segment or a composite key part). */
function mentionsIdToken(text: string, id: string): boolean {
  for (let i = text.indexOf(id); i >= 0; i = text.indexOf(id, i + 1)) {
    const end = i + id.length
    if (
      (i === 0 || !isIdTokenCode(text.charCodeAt(i - 1))) &&
      (end === text.length || !isIdTokenCode(text.charCodeAt(end)))
    )
      return true
  }
  return false
}
/**
 * How many containers of `node` name `id`: an object with an own key equal to `id`, or a container with an own scalar
 * member / item equal to `id` or carrying it as a whole token. Past the walk depth the count is `Infinity` (fail closed).
 */
function idNamingContainers(node: unknown, id: string, depth = 0): number {
  if (!node || typeof node !== 'object') return 0
  if (depth > 8) return Number.POSITIVE_INFINITY
  let n = 0,
    named = false
  for (const [k, v] of jsonEntries(node)) {
    if (
      k === id ||
      (typeof v === 'number' && String(v) === id) ||
      (typeof v === 'string' && mentionsIdToken(v, id))
    )
      named = true
    n += idNamingContainers(v, id, depth + 1)
  }
  return n + (named ? 1 : 0)
}
/**
 * EXP-UC-G2: a wire-4xx write (never 5xx, never a 2xx envelope denial) stands in for an ok probe only via host-marker
 * persistence custody: a REST probe read back on its own path, lossless 2xx read arms, every arm sealed in host order
 * before < probe < after, the submitted marker value replacing a prior field value, and only the marker readback
 * branch (no delete / twin / capability-unlock / enum-role proof). Taint, delta, controls and intervening writes run
 * unchanged. R3-05 review: both readbacks come from a named non-anonymous principal other than the prober (distinct
 * persona, never provably the probe's credential), so a session-scoped echo of the rejected input (draft / old-input
 * stash, per-session cache) is not shared committed state. C60: the probe's request JSON is read only through the seal;
 * an unobservable or repeated-key body binds nothing.
 */
export function committed4xxWrite(
  view: View,
  input: IntraTenantRbacInput,
  g: EvidenceFactGraph,
  pf: FactExchange,
): boolean {
  const { beforeReadExchange: b, afterReadExchange: a, readbackMarker: mark = '' } = input
  const fact = (x: Ex) => g.exchangesById.get(oracleFactId(x))
  const bf = b && fact(b),
    af = a && fact(a),
    req = view && sealedRequestBody(view, pf)
  const lossless = (f: FactExchange) => !f.isMasked && !f.isJobStub && f.hostOrder !== null
  const okRead = (f: FactExchange) => f.isReadOperation && isOk2xx(f) && lossless(f)
  const otherReader = (x: Ex, f: FactExchange) =>
    readerIsolatedFromProber(x, f, input.probeExchange, pf)
  return Boolean(
    b &&
    a &&
    bf &&
    af &&
    req &&
    !repeatsJsonKey(req.text) &&
    !pf.isReadOperation &&
    outcomeIsClientRejection(foldStatus(pf.status)) &&
    lossless(pf) &&
    okRead(bf) &&
    okRead(af) &&
    otherReader(b, bf) &&
    otherReader(a, af) &&
    traceReadbackChain(view, g, b, input.probeExchange, a) !== null &&
    input.capabilityUnlockBeforeExchange === undefined &&
    input.capabilityUnlockAfterExchange === undefined &&
    pf.transport === 'rest' &&
    samePathAndQuery(bf, pf) &&
    sameQueryReading(bf.pathAndQuery, pf.pathAndQuery) &&
    samePathAndQuery(af, pf) &&
    sameQueryReading(af.pathAndQuery, pf.pathAndQuery) &&
    admitsHostReadbackMarker(input, mark) &&
    requestContainsLiteral(pf, mark) &&
    markerReplacedPriorScalar(
      bf.responseJson,
      af.responseJson,
      input.readbackField ?? '',
      mark,
      req.json,
    ),
  )
}
/**
 * K4 G5: a REST collection `POST` binds the host marker in its privileged `readbackField` (the probe alone submitted it)
 * only through a verified new-row slot delta (`assessRowCreationSlotDelta`; distinct non-prober custody session).
 */
function restCreateSlotMarker(
  view: View,
  graph: EvidenceFactGraph,
  input: IntraTenantRbacInput,
  pf: FactExchange,
): { readonly marker: string; readonly field: string } | null {
  const [b, a] = [input.beforeReadExchange, input.afterReadExchange].map(
    x => x && graph.exchangesById.get(oracleFactId(x)),
  )
  const body = view && sealedRequestBody(view, pf)
  if (!b || !a || !body || repeatsJsonKey(body.text) || pf.transport !== 'rest') return null
  if (pf.method.toUpperCase() !== 'POST') return null
  const claim = { marker: input.readbackMarker ?? '', field: input.readbackField ?? '' }
  // CFVC R3: the slot delta judges the landing of a marker this one gate already admitted as the host's.
  if (!admitsHostReadbackMarker(input, claim.marker)) return null
  const slot = assessRowCreationSlotDelta(
    graph.exchanges,
    pf,
    b,
    a,
    { ...claim, submitted: body.json },
    slotPorts(view),
  )
  return slot.kind === 'verified' ? claim : null
}
/**
 * C21: tenant resource state is a host-marker readback bound to the non-self subject, not actor rows (`null`: holds, or
 * the premise is not `tenant_resource_admin`).
 */
export function verifyTenantResourceAdminMarker(
  c: AdmittedFacts,
  evRb: RbacReadbackEvidence,
): IntraTenantRbacVerdict | null {
  const { input, graph, fail } = c
  if (c.eff !== 'tenant_resource_admin') return null
  const { targetSubject: ts = '', actorSubject: as = '' } = input.premise as {
    targetSubject?: string
    actorSubject?: string
  }
  const unbound = (x: Ex | undefined) => {
    const f = x && graph.exchangesById.get(oracleFactId(x))
    return (
      !f || !f.isReadOperation || !requestContainsLiteral(f, ts) || requestContainsLiteral(f, as)
    )
  }
  if (
    !admitsHostReadbackMarker(input, input.readbackMarker ?? '') ||
    unbound(input.beforeReadExchange) ||
    unbound(input.afterReadExchange)
  ) {
    return fail(
      'tenant_resource_readback_unbound',
      'marker readback must bind the shared resource subject',
      evRb,
    )
  }
  return null
}
/** The JSON a marker reading binds (`undefined` when unbound: the caller then rejects under its own code). */
function readingJson(r: MarkerReading): { readonly responseJson: unknown } {
  switch (r.kind) {
    case 'native':
    case 'embedded':
      return { responseJson: r.json }
    case 'unbound':
      return { responseJson: undefined }
    default: {
      const unreachable: never = r
      return unreachable
    }
  }
}
/** A traced before / after readback pair around the probe (both facts in the graph). */
export interface MarkerReadbackPair {
  readonly chain: ReadbackChain
  readonly before: Ex
  readonly bFact: FactExchange
  readonly after: Ex
  readonly aFact: FactExchange
}
/**
 * Host-marker write readback (no delete custody, no enum-role delta): the probe alone submitted a host-minted marker
 * that the after-read shows in the bound field of the record the before-read showed without it, in a durable delta
 * (`null`: verified; the chain's origin legs and reader still settle in `settlePair`).
 */
export function verifyWriteMarkerReadback(
  c: AdmittedFacts,
  r: MarkerReadbackPair,
  evRb: RbacReadbackEvidence,
): IntraTenantRbacVerdict | null {
  const { input, graph, view, probe, probeKey, probeFact, fail } = c
  const { chain, before, bFact, after, aFact } = r
  if (!isOk(bFact) || !sameReadbackObject(view, bFact, aFact)) {
    return fail('readback_operation_mismatch', 'readback object mismatch', evRb)
  }
  const sb = view && sealedRequestBody(view, probeFact)
  // DJ7-S3: a page's embedded JSON (SV05 `storeJsonOf`) binds through the same one target-record primitive.
  const cv = sealFactCustodyView(graph.exchanges)
  const unbound: MarkerReading = { kind: 'unbound' }
  const [rb, ra] = cv ? [markerReading(cv, bFact), markerReading(cv, aFact)] : [unbound, unbound]
  const mb =
    bindProbeReadbackMarker(sb, readingJson(ra), readingJson(rb), input, (f, m) =>
      probeAnswersWrite(probeFact, aFact, f, m),
    ) ?? restCreateSlotMarker(view, graph, input, probeFact)
  if (!mb) return fail('missing_readback_field', 'readbackField required', evRb)
  const { marker, field } = mb
  if (!admitsHostReadbackMarker(input, marker))
    return fail('readback_marker_missing_or_weak', 'readbackMarker required', evRb)
  if (!requestContainsLiteral(probeFact, marker))
    return fail('readback_marker_not_submitted', 'probe omitted marker', evRb)
  for (const ef of graph.exchanges) {
    if (ef.exchangeId !== probeKey && hasReflectionInRequest(ef, marker))
      return fail('readback_marker_provenance_tainted', 'tainted marker', evRb)
  }
  if (!isOk(aFact)) return fail('readback_no_state_delta', 'afterRead not ok', evRb)
  const unseen =
    markerReadbackReject(markerReadbackOutcome(rb, ra, field, marker)) ??
    proberSessionReject(chain, { before, bFact, after, aFact, probe, probeFact }, mb)
  if (unseen !== null) return fail(unseen.code, unseen.msg, evRb)
  // BH42: the marker binds a role_defining_mutation only inside the premise changedField. DJ7-S3: an embedded page
  // reading that misses it stays unbound (markup never refutes).
  const cf = input.premise?.kind === 'role_defining_mutation' ? input.premise.changedField : ''
  if (
    cf &&
    (!hasFieldWithMarker(readingJson(ra).responseJson, cf, marker) ||
      hasFieldWithMarker(readingJson(rb).responseJson, cf, marker))
  )
    return ra.kind === 'embedded'
      ? fail('markup_readback_unbound', 'markup readback binds no record', evRb)
      : fail('readback_field_not_premise_effect', 'marker not in changedField', evRb)
  if (serializedState(bFact) === serializedState(aFact))
    return fail('readback_no_state_delta', 'no durable delta', evRb)
  return null
}
