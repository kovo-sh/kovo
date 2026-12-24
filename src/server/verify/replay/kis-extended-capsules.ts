/**
 * C103-W0-D: Kernel-Input Snapshot capsules for the scenario oracle families whose kernel input is neither exchange
 * facts nor a `CausalProofRequest`: `same_tenant_refused_then_done` (tracked Residual Heuristic Debt until it migrates
 * to `CausalProofRequest`), `economic_conservation` and `query_differential` (`kis-query-differential-capsule.ts`).
 * One `scenario` capsule (a tagged union per family) carries the
 * exact evaluated kernel input, so `evaluateSnapshot(sanitizeKernelInputSnapshot(kis))` re-derives the live verdict
 * offline instead of returning `null`.
 *
 * Capture keeps the input verbatim (conservation's host witnesses as plain `KisWireWitness` data, the symbol-keyed seal
 * dropped); hydrate re-mints every witness and re-seals every wire exchange; the parse gate refuses a capsule whose
 * family / scenario body disagree or whose witnesses are not re-mintable. Diagnostic data only: never a finding or verdict.
 */
import {
  createHostVerifiedExchangeWitness,
  type BoundKernel,
  type EconomicConservationInput,
  type RefusedThenDoneInput,
} from '../../kernel/index.ts'
import type { HostVerifiedExchangeWitness } from '../../kernel/support/host-exchange-witness.ts'
import {
  sealWitnessedWireExchange,
  type WireHeadersLike,
  type WitnessedWireExchange,
} from '../../kernel/wire-leaves.ts'
import type { ArmIdentitySchema } from '../../core/ports/arm-identity-port.ts'
import {
  KIS_ARM_IDENTITY_SCHEMA_VERSION,
  kisArmIdentityOf,
  kisCapturedArmIdentityOf,
  withKisArmIdentities,
  withKisArmIdentity,
} from './kis-arm-identity.ts'
import type { QueryDiffRound } from '../../kernel/causal/adapters/observational-quotient-adapter.ts'
import { assertNever } from '../../../shared/run-status.ts'
import type { KisCausalProofInput } from './kis-causal-capsule.ts'
import {
  queryDiffRoundParses,
  replayQueryDifferentialRound,
} from './kis-query-differential-capsule.ts'
import type {
  KisCanary,
  KisCaptureMeta,
  KisFact,
  KisHeaderContractInput,
  KisKernelResult,
  KisPersona,
  KisSnapshotEnvelope,
  KisWireExchange,
  KisWireWitness,
} from './kernel-input-snapshot.ts'

/** A conservation twin with every arm as persisted wire data (witness re-minted on hydrate). */
export interface KisConservationTwin {
  readonly before: KisWireExchange
  readonly mutations: readonly KisWireExchange[]
  readonly after: KisWireExchange
  /** The twin's settled tail read (`EconomicConservationInput` Trap A1), when the live evaluation carried one. */
  readonly afterConfirm?: KisWireExchange
}
/** The persisted `economic_conservation` kernel input (every twin arm a `KisWireExchange`). */
export type KisConservationInput = Omit<
  EconomicConservationInput,
  'serialTwin' | 'concurrentBurst' | 'transcript'
> & {
  readonly serialTwin: KisConservationTwin
  readonly concurrentBurst: KisConservationTwin & { readonly concurrency: number }
  /** The host round transcript (Trap A2), when the live evaluation carried one. */
  readonly transcript?: readonly KisWireExchange[]
}
/** The persisted kernel input of one scenario oracle family. */
export type KisScenarioCapsule =
  | { readonly family: 'same_tenant_refused_then_done'; readonly input: RefusedThenDoneInput }
  | { readonly family: 'economic_conservation'; readonly input: KisConservationInput }
  | { readonly family: 'query_differential'; readonly input: QueryDiffRound }
export type KisScenarioFamily = KisScenarioCapsule['family']

/** A `schemaVersion: 1` scenario capsule (`oracle` = its family, discriminated by `scenario`). */
export interface KisScenarioSnapshotV1 extends KisSnapshotEnvelope {
  readonly scenario: KisScenarioCapsule
  readonly custody?: never
  readonly browserExec?: never
  readonly headerContract?: never
  readonly causal?: never
}

/** The kernel verdict fields a scenario capsule records (both families share them). */
interface ScenarioVerdict {
  readonly confirmed: boolean
  readonly rejectedBy: string | null
  readonly reason: string
}
/**
 * One live scenario kernel evaluation the scenario tap captures: the exact native input + the kernel's verdict
 * (`query_differential` is captured by its projector: `captureQueryDifferentialSnapshot`).
 */
export type KisScenarioEvaluation =
  | {
      readonly family: 'same_tenant_refused_then_done'
      readonly input: RefusedThenDoneInput
      readonly verdict: ScenarioVerdict & { readonly operationKey: string | null }
    }
  | {
      readonly family: 'economic_conservation'
      readonly input: EconomicConservationInput
      readonly verdict: ScenarioVerdict
    }
/** The hydrated native kernel request of a scenario capsule. */
export type KisScenarioRequest =
  | { readonly family: 'same_tenant_refused_then_done'; readonly input: RefusedThenDoneInput }
  | { readonly family: 'economic_conservation'; readonly input: EconomicConservationInput }
  | { readonly family: 'query_differential'; readonly input: QueryDiffRound }

const isRec = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)
const isStr = (v: unknown): v is string => typeof v === 'string'

// ------------------------------------------------------------------------------------------------
// Host witness codec (shared with the `header_contract` capsule)
// ------------------------------------------------------------------------------------------------

export const kisWireWitness = (w: HostVerifiedExchangeWitness): KisWireWitness => ({
  signedExchangeId: w.signedExchangeId,
  verifiedBy: w.verifiedBy,
  ...(w.contentDigest !== undefined ? { contentDigest: w.contentDigest } : {}),
})
/**
 * Own enumerable fields only: the symbol-keyed seal digest and witness brand are dropped (hydrate re-mints them). The
 * arm's identity is recorded explicitly (systemic-7f3a7c1298: a live arm with none is `fact_log_unbound`, never legacy).
 */
export const kisWireExchange = (e: WitnessedWireExchange): KisWireExchange => ({
  ...e,
  hostWitness: kisWireWitness(e.hostWitness),
  ...kisCapturedArmIdentityOf(e),
})
/** Re-mint a persisted host witness brand (the capsule is host-written evidence); `null` when it is not re-mintable. */
export function remintWireWitness(w: unknown): HostVerifiedExchangeWitness | null {
  if (!isRec(w) || !isStr(w.signedExchangeId) || !isStr(w.verifiedBy)) return null
  try {
    return createHostVerifiedExchangeWitness(
      w.signedExchangeId,
      w.verifiedBy as KisWireWitness['verifiedBy'],
      isStr(w.contentDigest) ? w.contentDigest : undefined,
    )
  } catch (err) {
    if (err instanceof TypeError) return null
    throw err
  }
}
/** A parsed capsule's witness (the parse gate refused every non-re-mintable one, so this never throws for one). */
export function remintedWitness(w: KisWireWitness): HostVerifiedExchangeWitness {
  const minted = remintWireWitness(w)
  if (minted === null) throw new TypeError('kis: host witness is not re-mintable')
  return minted
}
/**
 * The kernel's witnessed wire exchange carries no arm identity (the seal never reads one): the capsule records it
 * version-gated, and the re-sealed kernel exchange is exactly the live one.
 */
export const resealWireExchange = ({
  armIdentity: _recorded,
  ...e
}: KisWireExchange): WitnessedWireExchange =>
  sealWitnessedWireExchange({ ...e, hostWitness: remintedWitness(e.hostWitness) })

// ------------------------------------------------------------------------------------------------
// Capture
// ------------------------------------------------------------------------------------------------

const conservationArms = (i: {
  readonly serialTwin: KisConservationTwin
  readonly concurrentBurst: KisConservationTwin
}): KisWireExchange[] =>
  [i.serialTwin, i.concurrentBurst].flatMap(t => [
    t.before,
    ...t.mutations,
    t.after,
    ...(t.afterConfirm === undefined ? [] : [t.afterConfirm]),
  ])
const captureTwin = (t: EconomicConservationInput['serialTwin']): KisConservationTwin => ({
  before: kisWireExchange(t.before),
  mutations: t.mutations.map(kisWireExchange),
  after: kisWireExchange(t.after),
  ...(t.afterConfirm === undefined ? {} : { afterConfirm: kisWireExchange(t.afterConfirm) }),
})

/** A live raw fact-ledger arm (causal ledger, refused-then-done transcript) with its identity recorded explicitly. */
export const capturedLedgerArm = <T extends object>(
  arm: T,
): T & ReturnType<typeof kisCapturedArmIdentityOf> => ({
  ...arm,
  ...kisCapturedArmIdentityOf(arm),
})

/** The capsule families the scenario tap captures. */
type TappedCapsule = Extract<
  KisScenarioCapsule,
  { readonly family: KisScenarioEvaluation['family'] }
>

/** The persisted capsule of one live evaluation (conservation witnesses as plain data). */
function capsuleOf(e: KisScenarioEvaluation): TappedCapsule {
  switch (e.family) {
    case 'same_tenant_refused_then_done':
      return {
        family: e.family,
        input: { ...e.input, transcript: e.input.transcript.map(capturedLedgerArm) },
      }
    case 'economic_conservation': {
      const { serialTwin, concurrentBurst, transcript, ...rest } = e.input
      const burst = { ...captureTwin(concurrentBurst), concurrency: concurrentBurst.concurrency }
      return {
        family: e.family,
        input: {
          ...rest,
          serialTwin: captureTwin(serialTwin),
          concurrentBurst: burst,
          ...(transcript === undefined ? {} : { transcript: transcript.map(kisWireExchange) }),
        },
      }
    }
  }
}

/** Host-minted canaries the sanitizer must keep verbatim (the refused write's effect canaries). */
function scenarioCanaries(c: TappedCapsule): KisCanary[] {
  if (c.family !== 'same_tenant_refused_then_done') return []
  const fx = c.input.effect
  const values =
    fx.kind === 'canary_readback'
      ? [fx.canary]
      : fx.kind === 'alternate_route_readback'
        ? [fx.canary, fx.roleCanary, fx.anonCanary]
        : [fx.canary, fx.peerCanary, fx.anonCanary]
  return values.map(value => ({
    value,
    purpose: 'refused_then_done_canary',
    ownerPersona: 'host',
    ownerTenant: null,
    mintedInExchangeId: null,
    mintedSeq: null,
  }))
}

/** Claim ids (probe = the refused write / the burst's first arm) and personas of one capsule. */
function scenarioClaims(c: TappedCapsule): {
  claims: KisScenarioSnapshotV1['claims']
  personas: KisPersona[]
} {
  if (c.family === 'same_tenant_refused_then_done') {
    const i = c.input
    const fx = i.effect
    const personas = new Map<string, KisPersona>()
    for (const x of i.transcript) {
      const h = x.actorPersona
      if (h && !personas.has(h))
        personas.set(h, { handle: h, tenantRef: x.tenant ?? null, role: x.role ?? null })
    }
    const controls =
      fx.kind === 'canary_readback'
        ? []
        : fx.kind === 'alternate_route_readback'
          ? [fx.roleWitnessId, fx.baselineId, fx.alternateId]
          : [fx.beforePeerReadId, fx.peerWriteId, fx.baselineId, fx.alternateId]
    const anonControls =
      fx.kind === 'canary_readback'
        ? []
        : fx.kind === 'alternate_route_readback'
          ? [fx.anonControlId]
          : [fx.anonReadId, fx.anonControlId]
    return {
      claims: {
        probe: i.deniedId,
        anchor: i.replayId,
        after: fx.readbackId,
        controls,
        anonControls,
        transcript: i.transcript.map(x => x.exchangeId),
      },
      personas: [...personas.values()],
    }
  }
  const id = (e: KisWireExchange) => e.hostWitness.signedExchangeId
  const { serialTwin: s, concurrentBurst: b } = c.input
  const personas = new Map<string, KisPersona>()
  for (const { principal: h } of conservationArms(c.input)) {
    if (h && !personas.has(h)) personas.set(h, { handle: h, tenantRef: null, role: null })
  }
  return {
    claims: {
      probe: id(b.mutations[0] ?? b.before),
      before: id(b.before),
      after: id(b.after),
      controls: [s.before, ...s.mutations, s.after].map(id),
      anonControls: [],
      transcript: [
        ...new Set([...conservationArms(c.input), ...(c.input.transcript ?? [])].map(id)),
      ],
    },
    personas: [...personas.values()],
  }
}

/** One live scenario kernel evaluation (the exact input) + its verdict, as a replayable capsule. */
export function captureScenarioSnapshot(
  e: KisScenarioEvaluation,
  meta: KisCaptureMeta = {},
): KisScenarioSnapshotV1 {
  const scenario = capsuleOf(e)
  const { claims, personas } = scenarioClaims(scenario)
  const merged = new Map((meta.personas ?? []).map(p => [p.handle, p]))
  for (const p of personas) if (!merged.has(p.handle)) merged.set(p.handle, p)
  const v = e.verdict
  const reasonCode = v.confirmed ? null : v.rejectedBy
  const opKey = e.family === 'same_tenant_refused_then_done' ? e.verdict.operationKey : null
  return {
    schemaVersion: 1,
    armIdentitySchemaVersion: KIS_ARM_IDENTITY_SCHEMA_VERSION,
    oracle: e.family,
    opId: meta.opId ?? opKey,
    outcome: v.confirmed ? 'confirmed' : 'rejected',
    reasonCode,
    failedStage: meta.failedStage ?? null,
    facts: [],
    personas: [...merged.values()],
    claims,
    canaries: scenarioCanaries(scenario),
    policyPremise: null,
    verdict: { confirmed: v.confirmed, reasonCode, rejectedBy: reasonCode, reason: v.reason },
    scenario,
  }
}

// ------------------------------------------------------------------------------------------------
// Parse gate, hydrate, evaluate
// ------------------------------------------------------------------------------------------------

/** Exhaustive over {@link KisScenarioFamily}: a new capsule family without a row is a `tsc` error. */
const SCENARIO_FAMILIES: Readonly<Record<KisScenarioFamily, true>> = {
  same_tenant_refused_then_done: true,
  economic_conservation: true,
  query_differential: true,
}
export const isKisScenarioFamily = (oracle: string): oracle is KisScenarioFamily =>
  Object.hasOwn(SCENARIO_FAMILIES, oracle)
/** Parse gate: every arm (and the browser witness) of a persisted header-contract capsule carries a re-mintable witness. */
export function headerContractRemintable(h: Record<string, unknown>): boolean {
  const arms =
    h.mode === 'open_redirect'
      ? [h.variantProbe, h.benignControl, ...(Array.isArray(h.transcript) ? h.transcript : [null])]
      : [h.victimRead, h.anonControl]
  const witness = [h.browserExecWitness, h.browserNavWitness].filter(
    w => w !== null && w !== undefined,
  )
  return [...arms, ...witness].every(e => isRec(e) && remintWireWitness(e.hostWitness) !== null)
}
const isWireArm = (e: unknown): boolean => isRec(e) && remintWireWitness(e.hostWitness) !== null
const isTwin = (t: unknown): boolean =>
  isRec(t) &&
  isWireArm(t.before) &&
  isWireArm(t.after) &&
  Array.isArray(t.mutations) &&
  t.mutations.every(isWireArm) &&
  (t.afterConfirm === undefined || isWireArm(t.afterConfirm))

/**
 * Parse gate of a persisted capsule's `scenario` field: a scenario-family oracle carries exactly its own well-formed
 * scenario body (conservation witnesses re-mintable) and no other oracle carries one. Never coerces.
 */
export function scenarioCapsuleParses(v: Readonly<Record<string, unknown>>): boolean {
  if (!isKisScenarioFamily(String(v.oracle))) return v.scenario === undefined
  const c = v.scenario
  // A `query_differential` row older than its codec carries no round: readable, but `evaluateSnapshot` has nothing to
  // replay (`null`), so its recorded verdict is never trusted. Refusing it would fail the whole run's leads closed.
  if (v.oracle === 'query_differential' && c === undefined) return true
  if (!isRec(c) || c.family !== v.oracle || !isRec(c.input)) return false
  const i = c.input
  if (c.family === 'query_differential') return queryDiffRoundParses(i)
  if (c.family === 'economic_conservation')
    return (
      isTwin(i.serialTwin) &&
      isTwin(i.concurrentBurst) &&
      (i.transcript === undefined || (Array.isArray(i.transcript) && i.transcript.every(isWireArm)))
    )
  return (
    Array.isArray(i.transcript) &&
    i.transcript.every(isRec) &&
    isStr(i.deniedId) &&
    isStr(i.replayId) &&
    isRec(i.effect) &&
    isRec(i.quiesce)
  )
}

const resealTwin = (t: KisConservationTwin): EconomicConservationInput['serialTwin'] => ({
  before: resealWireExchange(t.before),
  mutations: t.mutations.map(resealWireExchange),
  after: resealWireExchange(t.after),
  ...(t.afterConfirm === undefined ? {} : { afterConfirm: resealWireExchange(t.afterConfirm) }),
})

/** The captured native kernel request (conservation witnesses re-minted, every wire exchange re-sealed). */
export function hydrateScenarioRequest(s: KisScenarioSnapshotV1): KisScenarioRequest {
  const c = s.scenario
  switch (c.family) {
    case 'same_tenant_refused_then_done':
      return { family: c.family, input: c.input }
    case 'query_differential':
      return { family: c.family, input: c.input }
    case 'economic_conservation': {
      const { serialTwin, concurrentBurst, transcript, ...rest } = c.input
      const burst = { ...resealTwin(concurrentBurst), concurrency: concurrentBurst.concurrency }
      return {
        family: c.family,
        input: {
          ...rest,
          serialTwin: resealTwin(serialTwin),
          concurrentBurst: burst,
          ...(transcript === undefined ? {} : { transcript: transcript.map(resealWireExchange) }),
        },
      }
    }
  }
}

/** The kernel facade members a scenario capsule replays through (the live settlement's own calls). */
export type ScenarioReplayKernel = Pick<
  BoundKernel,
  'evaluateSameTenantRefusedThenDone' | 'evaluateUniversalImpact'
>

/** Re-evaluate a scenario capsule against the unchanged kernel. */
export function evaluateScenarioSnapshot(
  kernel: ScenarioReplayKernel,
  s: KisScenarioSnapshotV1,
): KisKernelResult {
  const r = hydrateScenarioRequest(s)
  if (r.family === 'query_differential') return replayQueryDifferentialRound(r.input)
  const v =
    r.family === 'same_tenant_refused_then_done'
      ? kernel.evaluateSameTenantRefusedThenDone(r.input)
      : kernel.evaluateUniversalImpact({ oracle: r.family, input: r.input })
  const reasonCode = v.confirmed ? null : v.rejectedBy
  return { confirmed: v.confirmed, reasonCode, rejectedBy: reasonCode, reason: v.reason }
}

// ------------------------------------------------------------------------------------------------
// Tier 2 fact view of a capsule whose kernel input is not exchange facts
// ------------------------------------------------------------------------------------------------

/** One sealed raw fact-ledger arm (a causal request's `ledger`, a refused-then-done `transcript`). */
type KisRawLedgerFact =
  | KisCausalProofInput['ledger'][number]
  | RefusedThenDoneInput['transcript'][number]

/**
 * `path` + its decoded query record of a recorded `path?query` request line; `null` when a query name repeats (a
 * record cannot carry both values: the fact stays out of the view, fail closed) or the line is no absolute path.
 */
function splitPathAndQuery(
  raw: string,
): { readonly path: string; readonly query?: Readonly<Record<string, string>> } | null {
  const hash = raw.indexOf('#')
  const line = hash === -1 ? raw : raw.slice(0, hash)
  const at = line.indexOf('?')
  const path = at === -1 ? line : line.slice(0, at)
  if (!path.startsWith('/')) return null
  if (at === -1 || at === line.length - 1) return { path }
  const query = new Map<string, string>()
  for (const [k, v] of new URLSearchParams(line.slice(at + 1))) {
    if (query.has(k)) return null
    query.set(k, v)
  }
  return { path, query: Object.fromEntries(query) }
}

/**
 * A recorded wire header map as a single-value `HeaderBag`: a list value is combined with `, ` (RFC 9110 field
 * combination), except a repeated singleton `Location` (an ambiguous redirect target), which is left out (fail closed).
 */
function headerBagOf(h: WireHeadersLike | null | undefined): Record<string, string> | undefined {
  if (h === null || h === undefined) return undefined
  const out = new Map<string, string>()
  for (const [name, value] of Object.entries(h)) {
    if (value === null || value === undefined) continue
    if (typeof value === 'string') out.set(name, value)
    else if (value.length === 1 || name.toLowerCase() !== 'location')
      out.set(name, value.join(', '))
  }
  return Object.fromEntries(out)
}

const orderOf = (e: {
  readonly sentOrder?: number | null
  readonly doneOrder?: number | null
}) => ({
  ...(typeof e.sentOrder === 'number' ? { sentOrder: e.sentOrder } : {}),
  ...(typeof e.doneOrder === 'number' ? { doneOrder: e.doneOrder } : {}),
})

/** A sealed raw ledger arm as a `KisFact` (`null`: no origin, status or absolute path recorded). */
function rawLedgerFactOf(e: KisRawLedgerFact, schema: ArmIdentitySchema): KisFact | null {
  const line = e.pathAndQuery ? splitPathAndQuery(e.pathAndQuery) : null
  if (!e.origin || line === null || typeof e.status !== 'number') return null
  const requestBody = e.requestBody ?? e.requestJson
  return {
    exchangeId: e.exchangeId,
    seq: e.seq,
    origin: e.origin,
    method: e.method,
    ...line,
    ...(e.requestHeaders ? { requestHeaders: { ...e.requestHeaders } } : {}),
    ...(requestBody !== undefined && requestBody !== null ? { requestBody } : {}),
    status: e.status,
    ...(e.responseHeaders ? { responseHeaders: { ...e.responseHeaders } } : {}),
    ...(typeof e.responseBody === 'string' ? { responseBody: e.responseBody } : {}),
    ...(e.responseJson !== undefined ? { responseJson: e.responseJson } : {}),
    ...(e.responseBinary ? { responseBinary: { ...e.responseBinary } } : {}),
    actorPersona: e.actorPersona || null,
    actorTenant: e.tenant ?? null,
    ...(e.role !== undefined ? { actorRole: e.role } : {}),
    ...(e.wireAuthCustody !== undefined ? { wireAuthCustody: e.wireAuthCustody } : {}),
    // COUNCIL-ARM-IDENTITY W1 (systemic-7f3a7c1298): the arm's sealed identity rides its fact, version-gated.
    ...kisArmIdentityOf(e, schema),
    ...orderOf(e),
  }
}

/** A persisted host-witnessed wire exchange as a `KisFact` (`null`: no status or absolute path recorded). */
function wireExchangeFactOf(e: KisWireExchange, schema: ArmIdentitySchema): KisFact | null {
  const line = splitPathAndQuery(e.path)
  if (line === null || typeof e.status !== 'number') return null
  const anonymous = e.principal === '' || e.principal === 'anonymous'
  const requestHeaders = headerBagOf(e.requestHeaders)
  const responseHeaders = headerBagOf(e.responseHeaders)
  return {
    exchangeId: e.hostWitness.signedExchangeId,
    seq: e.seq,
    origin: e.origin,
    method: e.method,
    ...line,
    ...(requestHeaders ? { requestHeaders } : {}),
    ...(typeof e.requestBody === 'string' ? { requestBody: e.requestBody } : {}),
    status: e.status,
    ...(responseHeaders ? { responseHeaders } : {}),
    ...(typeof e.responseBody === 'string' ? { responseBody: e.responseBody } : {}),
    // An absent truncation flag beside binary custody fails closed as a prefix.
    ...(typeof e.responseBodyBase64 === 'string'
      ? {
          responseBinary: {
            bodyBase64: e.responseBodyBase64,
            truncated: e.responseBodyTruncated !== false,
          },
        }
      : {}),
    actorPersona: anonymous ? null : e.principal,
    actorTenant: null,
    ...(anonymous ? { isAnonymous: true } : {}),
    ...(e.credentialFingerprint !== undefined
      ? { credentialFingerprint: e.credentialFingerprint }
      : {}),
    ...(e.wireAuthCustody !== undefined ? { wireAuthCustody: e.wireAuthCustody } : {}),
    // COUNCIL-ARM-IDENTITY W1 (systemic-7f3a7c1298): the arm's sealed identity rides its fact, version-gated.
    ...kisArmIdentityOf(e, schema),
    ...orderOf(e),
  }
}

/** First-seen per exchange id (kernel input order), unprojectable arms left out. */
function factsOf<T>(
  arms: readonly T[],
  project: (arm: T, schema: ArmIdentitySchema) => KisFact | null,
  schema: ArmIdentitySchema,
): KisFact[] {
  const out = new Map<string, KisFact>()
  for (const arm of arms) {
    const f = project(arm, schema)
    if (f !== null && !out.has(f.exchangeId)) out.set(f.exchangeId, f)
  }
  return [...out.values()]
}

/**
 * The Tier 2 fact view (`facts`) of a capsule whose kernel input is not exchange facts, derived on read from the ONE
 * persisted copy of each arm (a causal request's sealed ledger, a header-contract input's wire arms, a scenario's round
 * transcript / conservation arms), so the wire selector, wire gate and case file read the probe the kernel judged.
 * Never persisted (capture writes `facts: []`): two copies of one exchange would drift. `null`: an exchange-fact family
 * (flow / tenancy / RBAC), whose `facts` ARE its kernel input.
 */
export function capsuleFactViewOf(
  s: {
    readonly causal?: KisCausalProofInput
    readonly headerContract?: KisHeaderContractInput
    readonly scenario?: KisScenarioCapsule
  },
  schema: ArmIdentitySchema,
): KisFact[] | null {
  if (s.causal !== undefined) return factsOf(s.causal.ledger, rawLedgerFactOf, schema)
  if (s.headerContract !== undefined) return headerContractFactsOf(s.headerContract, schema)
  if (s.scenario !== undefined) return scenarioFactsOf(s.scenario, schema)
  return null
}

/** Every wire arm of a `header_contract` kernel input (witness ids). */
function headerContractFactsOf(h: KisHeaderContractInput, schema: ArmIdentitySchema): KisFact[] {
  const arms =
    h.mode === 'cors_credentialed_read'
      ? [h.victimRead, h.anonControl]
      : [h.variantProbe, h.benignControl, ...h.transcript]
  return factsOf(arms, wireExchangeFactOf, schema)
}

/** A scenario capsule's raw round transcript, every conservation wire arm, or none (`query_differential`: no actor). */
function scenarioFactsOf(c: KisScenarioCapsule, schema: ArmIdentitySchema): KisFact[] {
  switch (c.family) {
    case 'same_tenant_refused_then_done':
      return factsOf(c.input.transcript, rawLedgerFactOf, schema)
    case 'economic_conservation':
      return factsOf(
        [...conservationArms(c.input), ...(c.input.transcript ?? [])],
        wireExchangeFactOf,
        schema,
      )
    case 'query_differential':
      return []
    default:
      return assertNever(c, 'KisScenarioCapsule')
  }
}

// ------------------------------------------------------------------------------------------------
// Version-gated arm identities of a persisted kernel input (systemic-7f3a7c1298)
// ------------------------------------------------------------------------------------------------

const twinArms = (t: KisConservationTwin, schema: ArmIdentitySchema): KisConservationTwin => ({
  ...t,
  before: withKisArmIdentity(t.before, schema),
  mutations: withKisArmIdentities(t.mutations, schema),
  after: withKisArmIdentity(t.after, schema),
  ...(t.afterConfirm === undefined
    ? {}
    : { afterConfirm: withKisArmIdentity(t.afterConfirm, schema) }),
})

function headerContractArms(
  h: KisHeaderContractInput,
  schema: ArmIdentitySchema,
): KisHeaderContractInput {
  return h.mode === 'cors_credentialed_read'
    ? {
        ...h,
        victimRead: withKisArmIdentity(h.victimRead, schema),
        anonControl: withKisArmIdentity(h.anonControl, schema),
      }
    : {
        ...h,
        variantProbe: withKisArmIdentity(h.variantProbe, schema),
        benignControl: withKisArmIdentity(h.benignControl, schema),
        transcript: withKisArmIdentities(h.transcript, schema),
      }
}

function scenarioArms(c: KisScenarioCapsule, schema: ArmIdentitySchema): KisScenarioCapsule {
  switch (c.family) {
    case 'same_tenant_refused_then_done':
      return {
        family: c.family,
        input: { ...c.input, transcript: withKisArmIdentities(c.input.transcript, schema) },
      }
    case 'economic_conservation': {
      const { transcript } = c.input
      return {
        family: c.family,
        input: {
          ...c.input,
          serialTwin: twinArms(c.input.serialTwin, schema),
          concurrentBurst: {
            ...twinArms(c.input.concurrentBurst, schema),
            concurrency: c.input.concurrentBurst.concurrency,
          },
          ...(transcript === undefined
            ? {}
            : { transcript: withKisArmIdentities(transcript, schema) }),
        },
      }
    }
    // A query-differential round carries no actor arm: nothing to stamp.
    case 'query_differential':
      return c
    default:
      return assertNever(c, 'KisScenarioCapsule')
  }
}

/**
 * Every kernel-input arm of a persisted capsule with its identity explicit under the capsule's schema: the exchange
 * facts, a causal request's ledger, a header-contract input's wire arms, a scenario's transcript / conservation arms.
 * The kernel reads these fields directly (not only the derived fact view), so a stamped capsule's stripped identity
 * reads `fact_log_unbound` there too, and only an unstamped one reads `legacy_pre_w1`.
 */
export function withCapsuleArmIdentities<
  S extends {
    readonly facts: readonly KisFact[]
    readonly causal?: KisCausalProofInput
    readonly headerContract?: KisHeaderContractInput
    readonly scenario?: KisScenarioCapsule
  },
>(s: S, schema: ArmIdentitySchema): S {
  return {
    ...s,
    facts: withKisArmIdentities(s.facts, schema),
    ...(s.causal === undefined
      ? {}
      : { causal: { ...s.causal, ledger: withKisArmIdentities(s.causal.ledger, schema) } }),
    ...(s.headerContract === undefined
      ? {}
      : { headerContract: headerContractArms(s.headerContract, schema) }),
    ...(s.scenario === undefined ? {} : { scenario: scenarioArms(s.scenario, schema) }),
  }
}
