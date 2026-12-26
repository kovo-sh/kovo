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
  type CausalProofFacadeResult,
  type EconomicConservationInput,
  type HeaderContractInput,
  type HeaderContractVerdict,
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
  withKisArmIdentity,
} from './kis-arm-identity.ts'
import type { ArmSenders } from './kis-arm-sender.ts'
import type { QueryDiffRound } from '../../kernel/causal/adapters/observational-quotient-adapter.ts'
import { assertNever } from '../../../shared/run-status.ts'
import {
  isRec,
  isStr,
  kisArmsOf,
  mapKisArms,
  type KisArm,
  type KisArmHolder,
} from './kis-capsule-arms.ts'
import { causalCapsuleCanaries } from './kis-causal-canaries.ts'
import {
  causalCapsuleClaimsOf,
  causalKisVerdictOf,
  causalLeafReasonOf,
  KIS_CAUSAL_ORACLE,
  KIS_CAUSAL_SCHEMA_VERSION,
  type KisCausalProofInput,
} from './kis-causal-capsule.ts'
import {
  armSendersParse,
  queryDiffFactOf,
  queryDiffRoundParses,
  replayQueryDifferentialRound,
} from './kis-query-differential-capsule.ts'
import type {
  KisCanary,
  KisCaptureMeta,
  KisCausalSnapshotV3,
  KisClaims,
  KisFact,
  KisHeaderContractInput,
  KisHeaderContractSnapshotV1,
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
  | {
      readonly family: 'query_differential'
      readonly input: QueryDiffRound
      /** Who sent each arm; absent only on a capsule persisted before the host recorded it (every arm `unrecorded`). */
      readonly senders?: ArmSenders
    }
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
      : fx.kind === 'removal_readback'
        ? [fx.canary, fx.siblingCanary]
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
        : fx.kind === 'removal_readback'
          ? [
              fx.siblingCreateId,
              fx.targetCreateId,
              fx.firstPreReadId,
              fx.secondPreReadId,
              fx.siblingAfterReadId,
            ]
          : fx.kind === 'alternate_route_readback'
            ? [fx.roleWitnessId, fx.baselineId, fx.alternateId]
            : [fx.beforePeerReadId, fx.peerWriteId, fx.baselineId, fx.alternateId]
    const anonControls =
      fx.kind === 'canary_readback' || fx.kind === 'removal_readback'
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

/** One `kernel.evaluateCausalProof` evaluation (the exact settled request) + its verdict, as a `schemaVersion: 3` capsule. */
export function captureCausalProofSnapshot(
  request: KisCausalProofInput,
  result: CausalProofFacadeResult,
  meta: KisCaptureMeta = {},
): KisCausalSnapshotV3 {
  const v = causalKisVerdictOf(result)
  const personas = new Map((meta.personas ?? []).map(p => [p.handle, p]))
  for (const { actorPersona: h } of request.ledger) {
    if (h && !personas.has(h)) personas.set(h, { handle: h, tenantRef: null, role: null })
  }
  return {
    schemaVersion: KIS_CAUSAL_SCHEMA_VERSION,
    armIdentitySchemaVersion: KIS_ARM_IDENTITY_SCHEMA_VERSION,
    oracle: KIS_CAUSAL_ORACLE,
    opId: meta.opId ?? null,
    outcome: v.confirmed ? 'confirmed' : 'rejected',
    reasonCode: v.reasonCode,
    failedStage: meta.failedStage ?? causalLeafReasonOf(result),
    facts: [],
    personas: [...personas.values()],
    claims: {
      ...causalCapsuleClaimsOf(request),
      transcript: request.ledger.map(e => e.exchangeId),
    },
    canaries: causalCapsuleCanaries(request, personas),
    policyPremise: null,
    verdict: {
      confirmed: v.confirmed,
      reasonCode: v.reasonCode,
      rejectedBy: v.reasonCode,
      reason: v.reason,
    },
    // systemic-7f3a7c1298: every ledger arm records its identity explicitly (a live arm with none: `fact_log_unbound`).
    causal: { ...request, ledger: request.ledger.map(capturedLedgerArm) } as KisCausalProofInput,
  }
}

/** One `header_contract` kernel evaluation (the exact evaluated input, browser witness included) + its verdict. */
export function captureHeaderContractSnapshot(
  input: HeaderContractInput,
  verdict: HeaderContractVerdict,
  meta: KisCaptureMeta = {},
): KisHeaderContractSnapshotV1 {
  const cors = input.mode === 'cors_credentialed_read'
  const headerContract: KisHeaderContractInput = cors
    ? {
        mode: input.mode,
        canaryOrigin: input.canaryOrigin,
        victimRead: kisWireExchange(input.victimRead),
        anonControl: kisWireExchange(input.anonControl),
        browserExecWitness: input.browserExecWitness
          ? {
              ...input.browserExecWitness,
              hostWitness: kisWireWitness(input.browserExecWitness.hostWitness),
            }
          : null,
      }
    : {
        mode: input.mode,
        canaryOrigin: input.canaryOrigin,
        variantProbe: kisWireExchange(input.variantProbe),
        benignControl: kisWireExchange(input.benignControl),
        transcript: input.transcript.map(kisWireExchange),
        browserNavWitness: input.browserNavWitness
          ? {
              ...input.browserNavWitness,
              hostWitness: kisWireWitness(input.browserNavWitness.hostWitness),
            }
          : null,
      }
  const arms =
    headerContract.mode === 'cors_credentialed_read'
      ? [headerContract.victimRead, headerContract.anonControl]
      : [headerContract.variantProbe, ...headerContract.transcript]
  const personas = new Map((meta.personas ?? []).map(p => [p.handle, p]))
  for (const { principal: h } of arms) {
    if (h && h !== 'anonymous' && !personas.has(h))
      personas.set(h, { handle: h, tenantRef: null, role: null })
  }
  const id = (e: KisWireExchange) => e.hostWitness.signedExchangeId
  return {
    schemaVersion: 1,
    armIdentitySchemaVersion: KIS_ARM_IDENTITY_SCHEMA_VERSION,
    oracle: 'header_contract',
    opId: meta.opId ?? null,
    outcome: verdict.confirmed ? 'confirmed' : 'rejected',
    reasonCode: verdict.rejectedBy,
    failedStage: meta.failedStage ?? null,
    facts: [],
    personas: [...personas.values()],
    claims:
      headerContract.mode === 'cors_credentialed_read'
        ? {
            mode: headerContract.mode,
            probe: id(headerContract.victimRead),
            controls: [],
            anonControls: [id(headerContract.anonControl)],
            transcript: null,
          }
        : {
            mode: headerContract.mode,
            probe: id(headerContract.variantProbe),
            controls: [id(headerContract.benignControl)],
            anonControls: [],
            transcript: headerContract.transcript.map(id),
          },
    canaries: [],
    policyPremise: null,
    verdict: {
      confirmed: verdict.confirmed,
      reasonCode: verdict.rejectedBy,
      rejectedBy: verdict.rejectedBy,
      reason: verdict.reason,
    },
    headerContract,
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
  if (c.family === 'query_differential')
    return queryDiffRoundParses(i) && armSendersParse(c.senders)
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
  if (c.family === 'same_tenant_refused_then_done') return { family: c.family, input: c.input }
  if (c.family === 'query_differential') return { family: c.family, input: c.input }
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
 * `path` + its decoded query of a recorded `path?query` request line: a single-value record, or the ordered pairs when a
 * name repeats (never a dropped or collapsed copy). `null` when the line is no absolute path.
 */
export function splitPathAndQuery(
  raw: string,
): Pick<KisFact, 'path' | 'query' | 'queryPairs'> | null {
  const hash = raw.indexOf('#')
  const line = hash === -1 ? raw : raw.slice(0, hash)
  const at = line.indexOf('?')
  const path = at === -1 ? line : line.slice(0, at)
  if (!path.startsWith('/')) return null
  const pairs = at === -1 ? [] : [...new URLSearchParams(line.slice(at + 1))]
  if (pairs.length === 0) return { path }
  const repeats = new Set(pairs.map(([name]) => name)).size < pairs.length
  return repeats ? { path, queryPairs: pairs } : { path, query: Object.fromEntries(pairs) }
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

/** One walked arm's fact (`null`: unprojectable). */
function factOfArm(a: KisArm, schema: ArmIdentitySchema): KisFact | null {
  switch (a.kind) {
    case 'fact':
      return a.arm
    case 'raw':
      return rawLedgerFactOf(a.arm, schema)
    case 'wire':
      return wireExchangeFactOf(a.arm, schema)
    case 'query_diff':
      return queryDiffFactOf(a.arm, splitPathAndQuery(a.arm.pathAndQuery), schema, a.sender)
    default:
      return assertNever(a, 'KisArm')
  }
}

/** The kernel input of a capsule whose `facts` are only a derived view. */
type CapsuleBody = Pick<KisArmHolder, 'causal' | 'headerContract' | 'scenario'>

/**
 * The Tier 2 fact view (`facts`) of a capsule whose kernel input is not exchange facts, derived on read from the ONE
 * persisted copy of each arm (`kis-capsule-arms.ts`: a causal request's sealed ledger and run-wide exchanges, a
 * header-contract input's wire arms, a scenario's transcript / conservation arms), so the wire selector, thin wire and
 * case file read the probe the kernel judged. First-seen per exchange id, in kernel input order.
 * Never persisted (capture writes `facts: []`): two copies of one exchange would drift. `null`: an exchange-fact family
 * (flow / tenancy / RBAC), whose `facts` ARE its kernel input.
 */
export function capsuleFactViewOf(
  { causal, headerContract, scenario }: CapsuleBody,
  schema: ArmIdentitySchema,
): KisFact[] | null {
  if (causal === undefined && headerContract === undefined && scenario === undefined) return null
  const out = new Map<string, KisFact>()
  for (const arm of kisArmsOf({
    ...(causal ? { causal } : {}),
    ...(headerContract ? { headerContract } : {}),
    ...(scenario ? { scenario } : {}),
  })) {
    const f = factOfArm(arm, schema)
    if (f !== null && !out.has(f.exchangeId)) out.set(f.exchangeId, f)
  }
  return [...out.values()]
}

/**
 * The claim half of that view: a causal request's run-wide exchanges are cited as `priorRunGrants`, exactly like an
 * exchange family's, so no reader takes a sibling exchange of the run for an arm of the judged round.
 */
export function capsuleRunWideClaimOf({ causal }: CapsuleBody): Pick<KisClaims, 'priorRunGrants'> {
  if (causal === undefined) return {}
  const round = new Set(causal.ledger.map(e => e.exchangeId))
  const runWide = kisArmsOf({ causal }).flatMap(a =>
    a.kind === 'raw' && a.plane === 'run_wide' && !round.has(a.arm.exchangeId)
      ? [a.arm.exchangeId]
      : [],
  )
  return runWide.length === 0 ? {} : { priorRunGrants: runWide }
}

/**
 * Every judged arm of a persisted capsule with its identity explicit under the capsule's schema (systemic-7f3a7c1298).
 * The kernel reads these fields directly (not only the derived fact view), so a stamped capsule's stripped identity
 * reads `fact_log_unbound` there too, and only an unstamped one reads `legacy_pre_w1`. Two arm kinds stay verbatim: a
 * run-wide exchange (capture records it exactly as the live kernel read it) and a query-differential arm (its sender is recorded beside the round).
 */
export function withCapsuleArmIdentities<S extends KisArmHolder>(
  s: S,
  schema: ArmIdentitySchema,
): S {
  return mapKisArms(s, {
    fact: f => withKisArmIdentity(f, schema),
    raw: (e, plane) => (plane === 'round' ? withKisArmIdentity(e, schema) : e),
    wire: e => withKisArmIdentity(e, schema),
    queryDiff: e => e,
  })
}
