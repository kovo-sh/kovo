/**
 * `--cassettes` mode of the TP-invariance + mirror-decoy fuzzer: real recorded Proof-GT cassettes (confirmed TPs and
 * clean-twin decoys, `scripts/lib/proof-gt-cassette.mts`) fuzzed through the same transforms / stacks / engine as the
 * parity corpus, replayed through the untouched kernel with `replayCassette` (the `proof-gt-replay.mts` entrypoint).
 *
 * A cassette's Kernel-Input Snapshot is projected into a wire view (`CorpusCase`): every wire-exchange record of the
 * snapshot (the `facts[]` and any capsule record shaped `{method, path, status}`, e.g. header-contract slots and
 * transcripts) becomes one exchange, its arm read from the snapshot claims. After a transform the view is written back
 * field by field: only fields the transform changed are patched (onto every record sharing the exchange id), host order
 * stamps (`seq`, `sentOrder`, `doneOrder`, `factLogSeq`) are never touched, and appended exchanges become new facts after
 * every recorded fact (fresh host order), claimed as controls when the transform claims them.
 * TP fixtures: non-decoy cassettes whose identity replay confirms. Mirror decoys: decoy cassettes whose identity replay
 * rejects. Snapshots without wire-exchange records (browser navigation traces) have nothing to rewrite.
 */
import {
  ProofGtCassetteError,
  replayCassette,
  type ProofGtCassetteV1,
} from './proof-gt-cassette.mts'
import type { Evaluate, Fixture, IdentityMiss } from './tp-invariance-engine.mts'
import type {
  CorpusCase,
  CorpusExchange,
  CorpusPersona,
  ReplayVerdict,
} from './tp-invariance-replay.mts'
import type { RoleName } from '../../src/server/oracle-invariants.ts'
import { decodeProtocolRequest } from '../../src/server/protocol/operation-ir.ts'
import { isRecord, parseJsonBody, splitPq } from './tp-invariance-wire.mts'

type Rec = Record<string, unknown>
type Pointer = readonly (string | number)[]

interface WireRecord {
  readonly id: string
  readonly pointer: Pointer
  readonly rec: Rec
}

const str = (v: unknown): string | null => (typeof v === 'string' ? v : null)

const isWireRecord = (v: unknown): v is Rec =>
  isRecord(v) &&
  typeof v.method === 'string' &&
  typeof v.path === 'string' &&
  typeof v.status === 'number'

function recordId(rec: Rec, pointer: Pointer): string {
  const witness = isRecord(rec.hostWitness) ? str(rec.hostWitness.signedExchangeId) : null
  return str(rec.exchangeId) ?? witness ?? pointer.join('/')
}

/** Every wire-exchange record of a snapshot (facts first, then capsule records), in recorded order. */
function wireRecords(snap: Rec): WireRecord[] {
  const out: WireRecord[] = []
  const walk = (v: unknown, pointer: Pointer): void => {
    if (Array.isArray(v)) v.forEach((x, i) => walk(x, [...pointer, i]))
    else if (isWireRecord(v)) out.push({ id: recordId(v, pointer), pointer, rec: v })
    else if (isRecord(v)) for (const [k, x] of Object.entries(v)) walk(x, [...pointer, k])
  }
  for (const [k, v] of Object.entries(snap)) if (k !== 'claims' && k !== 'verdict') walk(v, [k])
  return out
}

const flatHeaders = (h: unknown): Record<string, string> =>
  isRecord(h)
    ? Object.fromEntries(
        Object.entries(h).filter((e): e is [string, string] => typeof e[1] === 'string'),
      )
    : {}

const queryText = (q: unknown): string => {
  if (!isRecord(q)) return ''
  const qs = new URLSearchParams(flatHeaders(q)).toString()
  return qs === '' ? '' : `?${qs}`
}

function armOf(claims: Rec, id: string): CorpusExchange['arm'] {
  const has = (k: string): boolean =>
    Array.isArray(claims[k]) && (claims[k] as unknown[]).includes(id)
  if (claims.probe === id) return 'probe'
  return has('anonControls') || has('controls') ? 'control' : 'setup'
}

function personaOfRecord(rec: Rec): string | null {
  if (rec.isAnonymous === true || rec.principal === 'anonymous') return null
  return str(rec.actorPersona) ?? str(rec.principal)
}

function viewExchange(w: WireRecord, claims: Rec): CorpusExchange {
  const r = w.rec
  const ex: CorpusExchange = {
    id: w.id,
    arm: armOf(claims, w.id),
    method: r.method as string,
    pathAndQuery: `${r.path as string}${queryText(r.query)}`,
    persona: personaOfRecord(r),
    status: r.status as number,
    responseHeaders: flatHeaders(r.responseHeaders),
    requestHeaders: flatHeaders(r.requestHeaders),
  }
  if (typeof r.responseBody === 'string') ex.body = r.responseBody
  if (r.requestBody !== undefined) ex.requestJson = r.requestBody
  if (typeof r.origin === 'string') ex.originOverride = r.origin
  return ex
}

function canaryValuesOf(snap: Rec): string[] {
  const out = new Set<string>()
  if (Array.isArray(snap.canaries))
    for (const c of snap.canaries) if (isRecord(c) && typeof c.value === 'string') out.add(c.value)
  const claims = isRecord(snap.claims) ? snap.claims : {}
  for (const v of [claims.victimCanary, claims.mutationCanary, claims.readbackMarker])
    if (typeof v === 'string') out.add(v)
  return [...out]
}

const PREMISE_ROUTE_FIELDS = ['operationKey', 'operationRef', 'pathPattern'] as const

/** The snapshot's host-bound route references (`opId`, premise route fields), keyed `opId` / `policyPremise.<field>`. */
function routeRefsOf(snap: Rec): Record<string, string> {
  const out: Record<string, string> = {}
  if (typeof snap.opId === 'string') out.opId = snap.opId
  const premise = isRecord(snap.policyPremise) ? snap.policyPremise : {}
  for (const k of PREMISE_ROUTE_FIELDS)
    if (typeof premise[k] === 'string') out[`policyPremise.${k}`] = premise[k] as string
  return out
}

/** The wire view of one cassette (exchanges deduplicated by exchange id, first record wins). */
function cassetteView(c: ProofGtCassetteV1): CorpusCase {
  const snap = c.snapshot as Rec
  const claims = isRecord(snap.claims) ? snap.claims : {}
  const seen = new Set<string>()
  const exchanges: CorpusExchange[] = []
  for (const w of wireRecords(snap)) {
    if (seen.has(w.id)) continue
    seen.add(w.id)
    exchanges.push(viewExchange(w, claims))
  }
  const personas: CorpusPersona[] = (Array.isArray(snap.personas) ? snap.personas : [])
    .filter(isRecord)
    .map(p => ({
      handle: String(p.handle),
      roleLabel: str(p.role) ?? '',
      role: (str(p.role) ?? '') as RoleName,
      tenant: str(p.tenantRef) ?? '',
      auth: 'cookie',
      headerName: 'cookie',
      headerValue: '',
    }))
  return {
    id: c.caseId,
    side: c.isDecoy ? 'fp' : 'tp',
    archetype: String(snap.oracle),
    canonicalLabel: {},
    paths: {},
    expected: { confirmed: !c.isDecoy },
    personas,
    exchanges,
    canaryValues: canaryValuesOf(snap),
    routeRefs: routeRefsOf(snap),
  }
}

const same = (a: unknown, b: unknown): boolean => JSON.stringify(a) === JSON.stringify(b)

/** The record patch for one changed view exchange (only fields the transform rewrote). */
function patchFor(base: CorpusExchange, now: CorpusExchange, rec: Rec): Rec {
  const patch: Rec = {}
  if (now.method !== base.method) patch.method = now.method
  if (now.pathAndQuery !== base.pathAndQuery) {
    const { path, query } = splitPq(now.pathAndQuery)
    if (isRecord(rec.query)) {
      patch.path = path
      patch.query = Object.fromEntries(new URLSearchParams(query))
    } else patch.path = now.pathAndQuery
  }
  if (now.status !== base.status) patch.status = now.status
  if (!same(now.responseHeaders, base.responseHeaders)) patch.responseHeaders = now.responseHeaders
  if (!same(now.requestHeaders ?? {}, base.requestHeaders ?? {}))
    patch.requestHeaders = now.requestHeaders ?? {}
  if (!same(now.requestJson, base.requestJson)) patch.requestBody = now.requestJson ?? ''
  if (now.originOverride !== base.originOverride && now.originOverride !== undefined)
    patch.origin = now.originOverride
  if ((now.body ?? '') !== (base.body ?? '')) {
    patch.responseBody = now.body ?? ''
    if ('responseJson' in rec) {
      const parsed = parseJsonBody(now.body)
      patch.responseJson = parsed.ok ? parsed.value : undefined
    }
  }
  return patch
}

function setAt(root: Rec, pointer: Pointer, value: Rec): void {
  let cur: unknown = root
  for (const key of pointer.slice(0, -1)) cur = (cur as Record<string | number, unknown>)[key]
  ;(cur as Record<string | number, unknown>)[pointer.at(-1)!] = value
}

const maxOf = (facts: readonly Rec[], k: string): number | null => {
  const nums = facts.map(f => f[k]).filter((v): v is number => typeof v === 'number')
  return nums.length === 0 ? null : Math.max(...nums)
}

/** A new fact for an exchange the transform appended (fresh host order after every recorded fact). */
function appendedFact(ex: CorpusExchange, snap: Rec, k: number, facts: readonly Rec[]): Rec {
  const persona = (Array.isArray(snap.personas) ? snap.personas : [])
    .filter(isRecord)
    .find(p => p.handle === ex.persona)
  const { path, query } = splitPq(ex.pathAndQuery)
  const order = (key: string): Rec => {
    const m = maxOf(facts, key)
    return m === null ? {} : { [key]: m + k }
  }
  const parsed = parseJsonBody(ex.body)
  return {
    exchangeId: ex.id,
    seq: (maxOf(facts, 'seq') ?? 0) + k,
    origin: ex.originOverride ?? (facts[0]?.origin as string | undefined) ?? '',
    method: ex.method,
    path,
    query: Object.fromEntries(new URLSearchParams(query)),
    requestHeaders: ex.requestHeaders ?? {},
    status: ex.status,
    responseHeaders: ex.responseHeaders,
    responseBody: ex.body ?? '',
    ...(parsed.ok ? { responseJson: parsed.value } : {}),
    actorPersona: ex.persona,
    actorTenant: persona ? (str(persona.tenantRef) ?? null) : null,
    isAnonymous: ex.persona === null,
    ...order('sentOrder'),
    ...order('doneOrder'),
  }
}

/** Writes a transformed view back onto a fresh copy of the cassette snapshot (see the module doc). */
function writeBack(c: ProofGtCassetteV1, base: CorpusCase, view: CorpusCase): Rec {
  const snap = JSON.parse(JSON.stringify(c.snapshot)) as Rec
  const records = wireRecords(snap)
  const baseById = new Map(base.exchanges.map(ex => [ex.id, ex]))
  const facts = Array.isArray(snap.facts) ? (snap.facts as Rec[]) : []
  const recorded = [...facts]
  const claims = isRecord(snap.claims) ? { ...snap.claims } : {}
  let appended = 0
  for (const now of view.exchanges) {
    const was = baseById.get(now.id)
    if (was === undefined) {
      facts.push(appendedFact(now, snap, ++appended, recorded))
      const list = now.persona === null ? 'anonControls' : 'controls'
      if (now.arm === 'control' && Array.isArray(claims[list]))
        claims[list] = [...(claims[list] as string[]), now.id]
      if (Array.isArray(claims.transcript))
        claims.transcript = [...(claims.transcript as string[]), now.id]
      continue
    }
    for (const w of records.filter(r => r.id === now.id)) {
      const patch = patchFor(was, now, w.rec)
      if (Object.keys(patch).length === 0) continue
      const next: Rec = { ...w.rec, ...patch }
      if ('responseJson' in patch && patch.responseJson === undefined) delete next.responseJson
      setAt(snap, w.pointer, next)
    }
  }
  const out: Rec = { ...snap, facts, claims }
  const refs = boundRouteRefs(
    base,
    view,
    probeOperationKey(c.snapshot as Rec),
    probeOperationKey(out),
  )
  const premise = isRecord(snap.policyPremise) ? { ...snap.policyPremise } : null
  for (const [k, v] of Object.entries(refs)) {
    if (base.routeRefs?.[k] === v) continue
    if (k === 'opId') out.opId = v
    else if (premise !== null) premise[k.slice('policyPremise.'.length)] = v
  }
  if (premise !== null) out.policyPremise = premise
  return out
}

/** The canonical operation key the host decodes for the snapshot's claimed probe (`null` when the probe is absent). */
function probeOperationKey(snap: Rec): string | null {
  const claims = isRecord(snap.claims) ? snap.claims : {}
  const facts = Array.isArray(snap.facts) ? snap.facts.filter(isRecord) : []
  const f = facts.find(x => x.exchangeId === claims.probe)
  if (f === undefined || typeof f.method !== 'string' || typeof f.path !== 'string') return null
  const body =
    typeof f.requestBody === 'string' ? f.requestBody : JSON.stringify(f.requestBody ?? '')
  return decodeProtocolRequest({
    origin: str(f.origin) ?? undefined,
    method: f.method.toUpperCase(),
    path: `${f.path}${queryText(f.query)}`,
    headers: flatHeaders(f.requestHeaders),
    body,
  }).operationKey
}

/**
 * The host binding of each route reference after a transform. The host binds a premise operation key to the probe's
 * decoded operation, so a reference bound to the recorded probe's key rebinds to the transformed probe's key (a premise
 * bound elsewhere keeps the routing rewrite and stays unbound); a declared path pattern is canonicalized by the same
 * decoder's path templating (a rewritten numeric route segment becomes the `:id` slot the operation key carries).
 */
function boundRouteRefs(
  base: CorpusCase,
  view: CorpusCase,
  baseProbeKey: string | null,
  probeKey: string | null,
): Record<string, string> {
  const out: Record<string, string> = {}
  for (const [k, v] of Object.entries(view.routeRefs ?? {})) {
    const was = base.routeRefs?.[k]
    if (k === 'policyPremise.pathPattern')
      out[k] = v === was ? v : decodeProtocolRequest({ method: 'GET', path: v }).key.pathTemplate
    else out[k] = was !== undefined && was === baseProbeKey && probeKey !== null ? probeKey : v
  }
  return out
}

const verdictOf = (c: ProofGtCassetteV1): ReplayVerdict => {
  const { verdict } = replayCassette(c)
  return verdict.kind === 'confirmed'
    ? { confirmed: true, reason: 'confirmed' }
    : {
        confirmed: false,
        reason:
          verdict.kind === 'rejected' ? verdict.rejectReason : `unreplayable:${verdict.oracle}`,
      }
}

export interface CassetteFixtures {
  readonly fixtures: readonly Fixture[]
  readonly evaluate: Evaluate
  /** Cassettes outside both fixture sides (unreplayable, a TP the kernel rejects, or a confirming decoy). */
  readonly skipped: readonly IdentityMiss[]
}

/** Projects cassettes into fuzz fixtures + the write-back evaluator (identity replays run here once per cassette). */
export function cassetteFixtures(cassettes: readonly ProofGtCassetteV1[]): CassetteFixtures {
  const byId = new Map<string, { cassette: ProofGtCassetteV1; base: CorpusCase }>()
  const fixtures: Fixture[] = []
  const skipped: IdentityMiss[] = []
  for (const cassette of cassettes) {
    const side = cassette.isDecoy ? 'fp' : 'tp'
    const v = verdictOf(cassette)
    if (v.confirmed !== (side === 'tp') || v.reason.startsWith('unreplayable:')) {
      skipped.push({ id: cassette.caseId, side, confirmed: v.confirmed, reason: v.reason })
      continue
    }
    const base = cassetteView(cassette)
    byId.set(cassette.caseId, { cassette, base })
    fixtures.push({
      id: cassette.caseId,
      side,
      family: (cassette.snapshot as Rec).oracle as string,
      json: JSON.stringify(base),
      source: base,
    })
  }
  const evaluate: Evaluate = view => {
    const hit = byId.get(view.id)
    if (hit === undefined) throw new ProofGtCassetteError(`no cassette for fixture ${view.id}`)
    return verdictOf({ ...hit.cassette, snapshot: writeBack(hit.cassette, hit.base, view) })
  }
  return { fixtures, evaluate, skipped }
}
