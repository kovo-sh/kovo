/**
 * `--cassettes` mode of the TP-invariance + mirror-decoy fuzzer: real recorded Proof-GT cassettes (confirmed TPs and
 * clean-twin decoys, `scripts/lib/proof-gt-cassette.mts`) fuzzed through the same transforms / stacks / engine as the
 * parity corpus, replayed through the untouched kernel with `replayCassette` (the `proof-gt-replay.mts` entrypoint).
 *
 * A cassette's Kernel-Input Snapshot is projected into a wire view (`CorpusCase`) through the ONE typed arm walker
 * (`kisArmsOf` / `mapKisArms`, `kis-capsule-arms.ts`): every recorded exchange of every capsule family (facts, causal
 * ledgers and run-wide windows, header-contract slots, scenario rounds) becomes one exchange, its arm read from the
 * snapshot claims. After a transform the view is written back field by field: only fields the transform changed are
 * patched (onto every record sharing the exchange id; a multi-value header or repeated query name it left alone keeps its
 * recorded plane), host order stamps are never touched, and an appended exchange joins the plane the capsule's own
 * kernel input reads (the causal ledger, else `facts`) after every recorded one, claimed as a control when the transform
 * claims it.
 * TP fixtures: non-decoy cassettes whose identity replay confirms. Mirror decoys: decoy cassettes whose identity replay
 * rejects. A confirming cassette that exposes no exchange is unfuzzable and throws, never a silent zero-transform pass.
 */
import { createHash } from 'node:crypto'

import {
  ProofGtCassetteError,
  replayCassette,
  type ProofGtCassetteV1,
} from './proof-gt-cassette.mts'
import { legacyV1FamilyOf } from './proof-gt-legacy-v1-upcast.mts'
import type { NoiseSeed } from './clean-twin-noise-lane.mts'
import type { IdentityMiss } from './tp-invariance-baseline.mts'
import type { Evaluate, Fixture } from './tp-invariance-engine.mts'
import type {
  CorpusCase,
  CorpusExchange,
  CorpusPersona,
  ReplayVerdict,
} from './tp-invariance-replay.mts'
import type { RoleName } from '../../src/server/oracle-invariants.ts'
import { decodeProtocolRequest } from '../../src/server/protocol/operation-ir.ts'
import {
  kisArmsOf,
  kisPayloadOf,
  kisQueryPairsOf,
  mapKisArms,
  type KisArm,
} from '../../src/server/verify/replay/kis-capsule-arms.ts'
import type {
  KernelInputSnapshotV1,
  KisClaims,
  KisFact,
} from '../../src/server/verify/replay/kernel-input-snapshot.ts'
import { isRecord, parseJsonBody, splitPq } from './tp-invariance-wire.mts'

type Rec = Record<string, unknown>

const str = (v: unknown): string | null => (typeof v === 'string' ? v : null)

/** The stderr-safe name of a cassette (case ids name the recorded app): its id's SHA-256 prefix. */
export const cassetteAlias = (caseId: string): string =>
  `cassette-${createHash('sha256').update(caseId).digest('hex').slice(0, 12)}`

// ---------------------------------------------------------------- recorded arm -> view exchange

/** The exchange id every copy of an arm shares. */
const armIdOf = (a: KisArm): string =>
  a.kind === 'wire' ? a.arm.hostWitness.signedExchangeId : a.arm.exchangeId

/** The arm's request target: path plus its whole recorded query, every repeated name kept. */
function armTargetOf(a: KisArm): string {
  switch (a.kind) {
    case 'fact': {
      const pairs = kisQueryPairsOf(a.arm).map(([k, v]) => [k, v])
      return pairs.length === 0 ? a.arm.path : `${a.arm.path}?${new URLSearchParams(pairs)}`
    }
    case 'raw':
      return a.arm.pathAndQuery ?? a.arm.route ?? ''
    case 'enrollment':
      return a.arm.pathAndQuery
    case 'wire':
      return a.arm.path
    case 'query_diff':
      return a.arm.pathAndQuery
  }
}

/** The arm's host persona (`null`: anonymous, or a query-differential arm, which records none). */
function armPersonaOf(a: KisArm): string | null {
  switch (a.kind) {
    case 'fact':
      return a.arm.isAnonymous === true ? null : a.arm.actorPersona
    case 'raw':
      return a.arm.actorPersona === 'anonymous' ? null : (a.arm.actorPersona ?? null)
    case 'enrollment':
      return a.arm.armIdentity?.kind === 'attested' &&
        a.arm.armIdentity.principal.kind === 'persona'
        ? a.arm.armIdentity.principal.handle
        : null
    case 'wire':
      return a.arm.principal === 'anonymous' ? null : a.arm.principal
    case 'query_diff':
      return null
  }
}

/** The view's single-string header plane: a multi-value header joins its values as one field line. */
function headerView(h: unknown): Record<string, string> {
  if (!isRecord(h)) return {}
  return Object.fromEntries(
    Object.entries(h).flatMap(([k, v]): [string, string][] =>
      typeof v === 'string' ? [[k, v]] : Array.isArray(v) ? [[k, v.map(String).join(', ')]] : [],
    ),
  )
}

/** A causal arm records its request body as wire text; the view parses the JSON it is the exact serialization of. */
function requestView(a: KisArm): unknown {
  const body: unknown = a.arm.requestBody
  if (a.kind !== 'raw' || typeof body !== 'string') return body ?? undefined
  const parsed = parseJsonBody(body)
  return parsed.ok && isRecord(parsed.value) && JSON.stringify(parsed.value) === body
    ? parsed.value
    : body
}

function armOf(claims: Rec, id: string): CorpusExchange['arm'] {
  const has = (k: string): boolean =>
    Array.isArray(claims[k]) && (claims[k] as unknown[]).includes(id)
  if (claims.probe === id) return 'probe'
  return has('anonControls') || has('controls') ? 'control' : 'setup'
}

/** `null`: the arm recorded no answered status, so it is no whole exchange a transform could rewrite. */
function viewExchange(a: KisArm, claims: Rec): CorpusExchange | null {
  const { status, method, responseBody } = a.arm
  if (typeof status !== 'number') return null
  const id = armIdOf(a)
  const ex: CorpusExchange = {
    id,
    arm: armOf(claims, id),
    method,
    pathAndQuery: armTargetOf(a),
    persona: armPersonaOf(a),
    status,
    responseHeaders: headerView(a.arm.responseHeaders),
    requestHeaders: headerView(a.arm.requestHeaders),
  }
  if (typeof responseBody === 'string') ex.body = responseBody
  const request = requestView(a)
  if (request !== undefined) ex.requestJson = request
  if ('origin' in a.arm && typeof a.arm.origin === 'string') ex.originOverride = a.arm.origin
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

/** One replayable cassette: the snapshot transforms are written back onto, and that snapshot's wire view. */
interface LoadedCassette {
  readonly cassette: ProofGtCassetteV1
  readonly snapshot: KernelInputSnapshotV1
  readonly view: CorpusCase
}

/** The wire view of one cassette (exchanges deduplicated by exchange id, first record wins). */
function cassetteView(c: ProofGtCassetteV1, snapshot: KernelInputSnapshotV1): CorpusCase {
  const claims: Rec = { ...snapshot.claims }
  const exchanges = new Map<string, CorpusExchange>()
  for (const arm of kisArmsOf(snapshot)) {
    const ex = viewExchange(arm, claims)
    if (ex !== null && !exchanges.has(ex.id)) exchanges.set(ex.id, ex)
  }
  const personas: CorpusPersona[] = snapshot.personas.map(p => ({
    handle: p.handle,
    roleLabel: p.role ?? '',
    role: (p.role ?? '') as RoleName,
    tenant: p.tenantRef ?? '',
    auth: 'cookie',
    headerName: 'cookie',
    headerValue: '',
  }))
  const snap: Rec = { ...snapshot }
  return {
    id: c.caseId,
    side: c.isDecoy ? 'fp' : 'tp',
    archetype: snapshot.oracle,
    canonicalLabel: {},
    paths: {},
    expected: { confirmed: !c.isDecoy },
    personas,
    exchanges: [...exchanges.values()],
    canaryValues: canaryValuesOf(snap),
    routeRefs: routeRefsOf(snap),
  }
}

// ---------------------------------------------------------------- transformed view -> snapshot

const same = (a: unknown, b: unknown): boolean => JSON.stringify(a) === JSON.stringify(b)

/** The transformed header plane; a header whose view value is unchanged keeps its recorded (maybe multi-value) form. */
function patchedHeaders(
  recorded: unknown,
  base: Readonly<Record<string, string>>,
  now: Readonly<Record<string, string>>,
): Rec {
  const plane = isRecord(recorded) ? recorded : {}
  const baseKey = new Map(Object.keys(base).map(k => [k.toLowerCase(), k]))
  return Object.fromEntries(
    Object.entries(now).map(([k, v]) => {
      const was = baseKey.get(k.toLowerCase())
      return [k, was !== undefined && base[was] === v ? plane[was] : v]
    }),
  )
}

/** The rewritten target on the arm's own path plane. */
function targetPatch(a: KisArm, pathAndQuery: string): Rec {
  if (a.kind === 'raw' || a.kind === 'enrollment' || a.kind === 'query_diff')
    return { pathAndQuery }
  if (a.kind === 'wire' || (a.arm.query === undefined && a.arm.queryPairs === undefined))
    return { path: pathAndQuery }
  const { path, query } = splitPq(pathAndQuery)
  const pairs = [...new URLSearchParams(query)]
  const repeats = new Set(pairs.map(([k]) => k)).size !== pairs.length
  return repeats
    ? { path, query: undefined, queryPairs: pairs }
    : { path, query: Object.fromEntries(pairs), queryPairs: undefined }
}

/** The rewritten request body as the arm records one: wire text on a causal arm, the view's value elsewhere. */
function requestPatch(a: KisArm, requestJson: unknown): Rec {
  if (a.kind !== 'raw') return { requestBody: requestJson ?? '' }
  const text = typeof requestJson === 'string' ? requestJson : JSON.stringify(requestJson ?? '')
  const parsed = parseJsonBody(text)
  return {
    requestBody: requestJson === undefined ? '' : text,
    ...('requestJson' in a.arm ? { requestJson: parsed.ok ? parsed.value : undefined } : {}),
  }
}

/** The arm patch for one changed view exchange (only fields the transform rewrote; `undefined` removes the field). */
function patchFor(base: CorpusExchange, now: CorpusExchange, a: KisArm): Rec {
  const patch: Rec = {}
  if (now.method !== base.method) patch.method = now.method
  if (now.pathAndQuery !== base.pathAndQuery) Object.assign(patch, targetPatch(a, now.pathAndQuery))
  if (now.status !== base.status) patch.status = now.status
  if (!same(now.responseHeaders, base.responseHeaders))
    patch.responseHeaders = patchedHeaders(
      a.arm.responseHeaders,
      base.responseHeaders,
      now.responseHeaders,
    )
  const [wasSent, nowSent] = [base.requestHeaders ?? {}, now.requestHeaders ?? {}]
  if (!same(nowSent, wasSent))
    patch.requestHeaders = patchedHeaders(a.arm.requestHeaders, wasSent, nowSent)
  if (!same(now.requestJson, base.requestJson))
    Object.assign(patch, requestPatch(a, now.requestJson))
  if (now.originOverride !== base.originOverride && now.originOverride !== undefined)
    patch.origin = now.originOverride
  if ((now.body ?? '') !== (base.body ?? '')) {
    patch.responseBody = now.body ?? ''
    if ('responseJson' in a.arm) {
      const parsed = parseJsonBody(now.body)
      patch.responseJson = parsed.ok ? parsed.value : undefined
    }
  }
  return patch
}

/** `arm` with `patch` applied; a patch member set to `undefined` removes the field, as a JSON capsule would lack it. */
function patched<T extends object>(arm: T, patch: Rec): T {
  const next = Object.entries({ ...arm, ...patch }).filter(
    ([k, v]) => v !== undefined || !(k in patch),
  )
  // The patch only ever rewrites wire fields the arm's own shape records; the reader re-validates the capsule.
  return Object.fromEntries(next) as T
}

const maxOf = (facts: readonly Rec[], k: string): number | null => {
  const nums = facts.map(f => f[k]).filter((v): v is number => typeof v === 'number')
  return nums.length === 0 ? null : Math.max(...nums)
}

/** A new fact for the `k`-th exchange the transform appended (fresh host order after every recorded fact). */
function appendedFact(
  ex: CorpusExchange,
  snap: KernelInputSnapshotV1,
  k: number,
  recorded: readonly KisFact[],
): KisFact {
  const persona = snap.personas.find(p => p.handle === ex.persona)
  const { path, query } = splitPq(ex.pathAndQuery)
  const stamps = recorded.map((f): Rec => ({ ...f }))
  const order = (key: string): Rec => {
    const m = maxOf(stamps, key)
    return m === null ? {} : { [key]: m + k }
  }
  const parsed = parseJsonBody(ex.body)
  return {
    exchangeId: ex.id,
    seq: (maxOf(stamps, 'seq') ?? 0) + k,
    origin: ex.originOverride ?? recorded[0]?.origin ?? '',
    method: ex.method,
    path,
    query: Object.fromEntries(new URLSearchParams(query)),
    requestHeaders: ex.requestHeaders ?? {},
    status: ex.status,
    responseHeaders: ex.responseHeaders,
    responseBody: ex.body ?? '',
    ...(parsed.ok ? { responseJson: parsed.value } : {}),
    actorPersona: ex.persona,
    actorTenant: persona?.tenantRef ?? null,
    isAnonymous: ex.persona === null,
    ...order('sentOrder'),
    ...order('doneOrder'),
  }
}

type LedgerArm = Extract<KisArm, { readonly kind: 'raw' }>['arm']

/** The same exchange as a causal ledger arm: fresh host order past every recorded stamp, no host-attested identity. */
function appendedLedgerArm(ex: CorpusExchange, k: number, ledger: readonly LedgerArm[]): LedgerArm {
  const stamps = ledger.map((a): Rec => ({ ...a }))
  const clock = Math.max(maxOf(stamps, 'sentOrder') ?? 0, maxOf(stamps, 'doneOrder') ?? 0) + 2 * k
  const stamped = maxOf(stamps, 'doneOrder') !== null
  const { requestJson: sent } = ex
  return {
    exchangeId: ex.id,
    seq: (maxOf(stamps, 'seq') ?? 0) + k,
    origin: ex.originOverride ?? ledger[0]?.origin ?? null,
    method: ex.method,
    pathAndQuery: ex.pathAndQuery,
    actorPersona: ex.persona,
    requestHeaders: ex.requestHeaders ?? {},
    ...(sent === undefined
      ? {}
      : { requestBody: typeof sent === 'string' ? sent : JSON.stringify(sent) }),
    status: ex.status,
    responseHeaders: ex.responseHeaders,
    responseBody: ex.body ?? '',
    ...(stamped ? { sentOrder: clock - 1, doneOrder: clock } : {}),
    armIdentity: { kind: 'unattested', reason: 'fact_log_unbound' },
  }
}

/** `snap` with the exchanges a transform appended, on the plane the capsule's own kernel input reads. */
function withAppended(
  snap: KernelInputSnapshotV1,
  added: readonly CorpusExchange[],
): KernelInputSnapshotV1 {
  if (added.length === 0) return snap
  const claimed = added.filter(ex => ex.arm === 'control')
  const idsOf = (xs: readonly CorpusExchange[]): string[] => xs.map(ex => ex.id)
  const { controls, anonControls, transcript } = snap.claims
  const claims: KisClaims = {
    ...snap.claims,
    controls: [...controls, ...idsOf(claimed.filter(ex => ex.persona !== null))],
    anonControls: [...anonControls, ...idsOf(claimed.filter(ex => ex.persona === null))],
    transcript: transcript === null ? null : [...transcript, ...idsOf(added)],
  }
  const payload = kisPayloadOf(snap)
  const plane =
    payload.kind === 'causal'
      ? {
          causal: {
            ...payload.capsule.causal,
            ledger: [
              ...payload.capsule.causal.ledger,
              ...added.map((ex, i) => appendedLedgerArm(ex, i + 1, payload.capsule.causal.ledger)),
            ],
          },
        }
      : {
          facts: [
            ...snap.facts,
            ...added.map((ex, i) => appendedFact(ex, snap, i + 1, snap.facts)),
          ],
        }
  return { ...snap, ...plane, claims } as KernelInputSnapshotV1
}

/** Writes a transformed view back onto a copy of the cassette snapshot (see the module doc). */
function writeBack({ snapshot, view: base }: LoadedCassette, view: CorpusCase): Rec {
  const baseById = new Map(base.exchanges.map(ex => [ex.id, ex]))
  const nowById = new Map(view.exchanges.map(ex => [ex.id, ex]))
  const rewrite = (a: KisArm): Rec => {
    const [was, now] = [baseById.get(armIdOf(a)), nowById.get(armIdOf(a))]
    return was === undefined || now === undefined ? {} : patchFor(was, now, a)
  }
  const rewritten = mapKisArms(snapshot, {
    fact: arm => patched(arm, rewrite({ kind: 'fact', arm })),
    raw: (arm, plane) => patched(arm, rewrite({ kind: 'raw', plane, arm })),
    enrollment: arm => patched(arm, rewrite({ kind: 'enrollment', arm })),
    wire: arm => patched(arm, rewrite({ kind: 'wire', arm })),
    queryDiff: (arm, sender) => patched(arm, rewrite({ kind: 'query_diff', sender, arm })),
  })
  const out: Rec = {
    ...withAppended(
      rewritten,
      view.exchanges.filter(ex => !baseById.has(ex.id)),
    ),
  }
  const refs = boundRouteRefs(base, view, probeOperationKey(base), probeOperationKey(view))
  const premise = isRecord(snapshot.policyPremise) ? { ...snapshot.policyPremise } : null
  for (const [k, v] of Object.entries(refs)) {
    if (base.routeRefs?.[k] === v) continue
    if (k === 'opId') out.opId = v
    else if (premise !== null) (premise as Rec)[k.slice('policyPremise.'.length)] = v
  }
  if (premise !== null) out.policyPremise = premise
  return out
}

/** The canonical operation key the host decodes for the view's claimed probe (`null` when the probe is absent). */
function probeOperationKey(view: CorpusCase): string | null {
  const probe = view.exchanges.find(ex => ex.arm === 'probe')
  if (probe === undefined) return null
  const sent = probe.requestJson
  return decodeProtocolRequest({
    origin: probe.originOverride,
    method: probe.method.toUpperCase(),
    path: probe.pathAndQuery,
    headers: probe.requestHeaders ?? {},
    body: typeof sent === 'string' ? sent : JSON.stringify(sent ?? ''),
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

const verdictOf = ({ verdict }: ReturnType<typeof replayCassette>): ReplayVerdict =>
  verdict.kind === 'confirmed'
    ? { confirmed: true, reason: 'confirmed' }
    : {
        confirmed: false,
        reason:
          verdict.kind === 'rejected' ? verdict.rejectReason : `unreplayable:${verdict.oracle}`,
      }

export interface CassetteFixtures {
  readonly fixtures: readonly Fixture[]
  readonly evaluate: Evaluate
  /** Cassettes outside both fixture sides (unreplayable, a TP the kernel rejects, or a confirming decoy). */
  readonly skipped: readonly IdentityMiss[]
  /** Every fixture's recorded capsule, for the benign-noise lane. */
  readonly noiseSeeds: readonly NoiseSeed[]
  /** Fuzzed cassettes that carry a causal capsule. */
  readonly causal: number
}

/** Projects cassettes into fuzz fixtures + the write-back evaluator (identity replays run here once per cassette). */
export function cassetteFixtures(cassettes: readonly ProofGtCassetteV1[]): CassetteFixtures {
  const byId = new Map<string, LoadedCassette>()
  const fixtures: Fixture[] = []
  const noiseSeeds: NoiseSeed[] = []
  const skipped: IdentityMiss[] = []
  let causal = 0
  for (const cassette of cassettes) {
    const { caseId: id } = cassette
    const side = cassette.isDecoy ? 'fp' : 'tp'
    const replayed = replayCassette(cassette)
    const v = verdictOf(replayed)
    if (v.confirmed !== (side === 'tp') || v.reason.startsWith('unreplayable:')) {
      skipped.push({ id, side, confirmed: v.confirmed, reason: v.reason })
      continue
    }
    // The recorded capsule, never the reader's normalized one: a pre-W1 capsule the reader has already stamped is not the
    // capsule it would read again. A retired v1 family has no arms of its own to map, so its causal upcast stands in.
    // `replayCassette` accepted `cassette.snapshot` through the single reader, so it has the persisted envelope's shape.
    const snapshot =
      legacyV1FamilyOf(cassette.snapshot) === null
        ? (cassette.snapshot as KernelInputSnapshotV1)
        : replayed.snapshot
    const view = cassetteView(cassette, snapshot)
    if (v.confirmed && view.exchanges.length === 0)
      throw new ProofGtCassetteError(
        `UNFUZZABLE_CASSETTE ${cassetteAlias(id)}: a confirming ${kisPayloadOf(snapshot).kind} capsule ` +
          `(${snapshot.oracle}) exposes 0 wire exchanges`,
      )
    byId.set(id, { cassette, snapshot, view })
    const family = snapshot.causal?.family ?? snapshot.oracle
    if (snapshot.causal !== undefined) causal++
    fixtures.push({ id, side, family, json: JSON.stringify(view), source: view })
    noiseSeeds.push({
      id,
      side,
      family,
      capture: () => ({
        subject: { kind: 'kis', snapshot: replayed.snapshot },
        causalProof: null,
      }),
    })
  }
  const evaluate: Evaluate = view => {
    const hit = byId.get(view.id)
    if (hit === undefined) throw new ProofGtCassetteError(`no cassette for fixture ${view.id}`)
    return verdictOf(replayCassette({ ...hit.cassette, snapshot: writeBack(hit, view) }))
  }
  return { fixtures, evaluate, skipped, noiseSeeds, causal }
}
