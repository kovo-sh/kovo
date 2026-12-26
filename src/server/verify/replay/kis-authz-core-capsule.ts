/**
 * The AuthZ core capsule codec: the exact input `settleAuthzEffect` / `settleWireRbac` judged, as plain versioned data
 * (`kis-authz-core-shape.ts`) beside the round's sealed `facts` (`KisExchangeSnapshotV1.authzCore`).
 *
 * No seal, brand or view is ever persisted. An exchange handle is its exchange id, and hydrate rebuilds the one
 * `EvidenceView` from the facts and resolves every id in it, so a replay judges evidence the kernel sealed itself. A
 * round a fact cannot carry whole refuses the capture (it throws), and a forged capsule hydrates to `null`.
 *
 * Two host values are not carried: the DB snapshot signing key (`null`: a replay outside host custody) and the
 * planted-row seal (a class instance no JSON holds: recorded `unattested`; no AuthZ core reads it). Pure, zero I/O.
 */
import type { AttestedExchangeRef } from '../../../shared/brands.ts'
import type { AuthzEffectClaim, AuthzEffectInput } from '../../kernel/authz/authz-effect-witness.ts'
import type { WireRbacInput } from '../../kernel/authz/wire-rbac-core.ts'
import { sealLiveEvidenceView } from '../../kernel/evidence-view/seal.ts'
import type { EvidenceView } from '../../kernel/evidence-view/types.ts'
import { buildEvidenceFactGraph } from '../../kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../../kernel/fact-graph/types.ts'
import type { WitnessedAuthzOutcome } from '../../kernel/index.ts'
import type { SightingExchange } from '../../kernel/support/first-sight.ts'
import {
  projectFactEvidence,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../../kernel/support/typed-outcome.ts'
import type { KisProberIdentity } from './kernel-input-custody-codec.ts'
import type {
  KernelInputSnapshotV1,
  KisCanary,
  KisCaptureMeta,
  KisClaims,
  KisExchangeSnapshotV1,
  KisFact,
  KisKernelResult,
  KisPersona,
} from './kernel-input-snapshot.ts'
import {
  KIS_ARM_IDENTITY_SCHEMA_VERSION,
  kisCapturedArmIdentityOf,
  kisHydratedArmIdentityOf,
} from './kis-arm-identity.ts'
import {
  authzCoreOf,
  authzCoreParses,
  coreMintsOf,
  KIS_AUTHZ_CORE_VERSION,
  mapEffectCore,
  mapRbacCore,
  type Effect,
  type EffectCore,
  type KisAuthzCoreCapsule,
  type KisAuthzSighting,
  type RbacCore,
  type To,
} from './kis-authz-core-shape.ts'

type Ref = AttestedExchangeRef

// ---- the round's facts ----

/** Whether a fact carries each raw member. One it does not carry, but the round recorded, refuses the capture. */
const FACT_CARRIES: Readonly<Record<keyof RawFactExchangeInput, boolean>> = {
  exchangeId: true,
  seq: true,
  sentOrder: true,
  doneOrder: true,
  origin: true,
  method: true,
  pathAndQuery: true,
  actorPersona: true,
  tenant: true,
  role: true,
  status: true,
  requestHeaders: true,
  attestedAuthHeaders: true,
  wireAuthCustody: true,
  armIdentity: true,
  requestBody: true,
  responseHeaders: true,
  responseBody: true,
  responseJson: true,
  responseBinary: true,
  timestampMs: false,
  startedAtMs: false,
  endedAtMs: false,
  route: false,
  arm: false,
  cleanSession: false,
  entityId: false,
  requestJson: false,
  emittedCapabilities: false,
  consumedCapabilities: false,
  isJobStub: false,
  isMasked: false,
}
const UNCARRIED = (Object.keys(FACT_CARRIES) as (keyof RawFactExchangeInput)[]).filter(
  k => !FACT_CARRIES[k],
)

const refused = (why: string): TypeError => new TypeError(`KIS authz core capture: ${why}`)

/** One sealed exchange as a fact, its request line verbatim (a split query would not re-spell byte for byte). */
function factOf(e: RawFactExchangeInput): KisFact {
  const lost = UNCARRIED.find(k => e[k] !== undefined && e[k] !== null)
  if (lost !== undefined) throw refused(`a fact cannot carry ${lost} of exchange ${e.exchangeId}`)
  if (!e.origin || !e.pathAndQuery || typeof e.status !== 'number')
    throw refused(`exchange ${e.exchangeId} records no origin, target or status`)
  return {
    exchangeId: e.exchangeId,
    seq: e.seq,
    origin: e.origin,
    method: e.method,
    path: e.pathAndQuery,
    ...(e.requestHeaders ? { requestHeaders: { ...e.requestHeaders } } : {}),
    ...(typeof e.requestBody === 'string' ? { requestBody: e.requestBody } : {}),
    status: e.status,
    ...(e.responseHeaders ? { responseHeaders: { ...e.responseHeaders } } : {}),
    ...(typeof e.responseBody === 'string' ? { responseBody: e.responseBody } : {}),
    ...(e.responseJson !== undefined ? { responseJson: e.responseJson } : {}),
    ...(e.responseBinary ? { responseBinary: { ...e.responseBinary } } : {}),
    actorPersona: e.actorPersona ?? null,
    actorTenant: e.tenant ?? null,
    actorRole: e.role ?? null,
    ...(e.attestedAuthHeaders ? { attestedAuthHeaders: [...e.attestedAuthHeaders] } : {}),
    ...(e.wireAuthCustody ? { wireAuthCustody: e.wireAuthCustody } : {}),
    ...kisCapturedArmIdentityOf(e),
    ...(typeof e.sentOrder === 'number' ? { sentOrder: e.sentOrder } : {}),
    ...(typeof e.doneOrder === 'number' ? { doneOrder: e.doneOrder } : {}),
  }
}

/** The exact inverse of {@link factOf}. */
const rawOf = (f: KisFact, seq: number): RawFactExchangeInput => ({
  exchangeId: f.exchangeId,
  seq,
  sentOrder: f.sentOrder ?? null,
  doneOrder: f.doneOrder ?? null,
  origin: f.origin,
  method: f.method,
  pathAndQuery: f.path,
  actorPersona: f.actorPersona,
  tenant: f.actorTenant,
  role: f.actorRole ?? null,
  status: f.status,
  requestHeaders: f.requestHeaders ?? null,
  attestedAuthHeaders: f.attestedAuthHeaders ?? null,
  wireAuthCustody: f.wireAuthCustody ?? null,
  ...kisHydratedArmIdentityOf(f),
  requestBody: typeof f.requestBody === 'string' ? f.requestBody : null,
  responseHeaders: f.responseHeaders ?? null,
  responseBody: f.responseBody ?? null,
  ...(f.responseJson !== undefined ? { responseJson: f.responseJson } : {}),
  responseBinary: f.responseBinary ?? null,
})

// ---- capture ----

/** The capture metadata, plus the raw exchanges the round's view was sealed over. */
export interface KisAuthzCaptureMeta extends KisCaptureMeta {
  readonly exchanges: readonly RawFactExchangeInput[]
}

const sightingOf = ({ ref, principal, request }: SightingExchange, id: To<Ref, string>) => {
  const { headers, ...planes } = request
  return {
    exchangeId: id(ref),
    principal,
    request: {
      ...planes,
      headers:
        headers.kind === 'folded'
          ? { kind: headers.kind, entries: Object.fromEntries(headers.entries) }
          : { kind: headers.kind },
    },
  } satisfies KisAuthzSighting
}

/** The replayed and the recorded verdict of an AuthZ core. An open policy is never a confirmation. */
export function authzOutcomeVerdictOf(o: WitnessedAuthzOutcome): KisKernelResult {
  if (o.kind === 'effect_policy_open')
    return { confirmed: false, reasonCode: o.kind, rejectedBy: o.kind, reason: o.reason }
  const { confirmed, rejectedBy, reason } = o.verdict
  return { confirmed, reasonCode: rejectedBy, rejectedBy, reason }
}

/** The arms a reader of the capsule finds by claim (each one is also in the ledger). */
function claimsOf(c: KisAuthzCoreCapsule): KisClaims {
  const lists = {
    anonControls: c.ledger.filter(x => x.principal === null).map(x => x.exchangeId),
    transcript: c.ledger.map(x => x.exchangeId),
  }
  if (c.family === 'authz_effect') {
    const { scope } = c
    const denied =
      scope.kind === 'same_operation_refusal'
        ? [scope.deniedBeforeRef, scope.deniedAfterRef]
        : scope.kind === 'audience_flip'
          ? [scope.deniedAfterRef, scope.deniedVerifyRef]
          : []
    const controls = [c.proberOwnControlRef, ...denied]
    return { probe: c.probeRef, anchor: c.ownerPlantRef, controls, ...lists }
  }
  const { claim } = c
  const controls =
    claim.kind === 'canonical_refusal'
      ? [claim.deniedBefore, claim.deniedAfter, claim.superior]
      : [claim.assigned, claim.refused, claim.unlocked, claim.superior]
  return { probe: c.probe, controls, ...lists }
}

function captureCore(
  view: EvidenceView,
  ledger: readonly SightingExchange[],
  outcome: WitnessedAuthzOutcome,
  meta: KisAuthzCaptureMeta,
  coreOf: (id: To<Ref, string>) => EffectCore<string> | RbacCore<string>,
): KernelInputSnapshotV1 {
  const ids = new Map<Ref, string>()
  for (const { exchangeId } of meta.exchanges) {
    const ref = view.ref(exchangeId)
    if ('kind' in ref) throw refused(`the round's view never sealed exchange ${exchangeId}`)
    ids.set(ref, exchangeId)
  }
  const id = (ref: Ref): string => {
    const known = ids.get(ref)
    if (known === undefined) throw refused('the input cites a handle of no recorded exchange')
    return known
  }
  const authzCore: KisAuthzCoreCapsule = {
    ...coreOf(id),
    version: KIS_AUTHZ_CORE_VERSION,
    ledger: ledger.map(x => sightingOf(x, id)),
  }
  const facts = meta.exchanges.map(factOf)
  const byId = new Map(facts.map(f => [f.exchangeId, f]))
  const personas = new Map<string, KisPersona>()
  for (const { actorPersona: handle, actorTenant, actorRole } of facts)
    if (handle) personas.set(handle, { handle, tenantRef: actorTenant, role: actorRole ?? null })
  for (const p of meta.personas ?? []) personas.set(p.handle, p)
  const canaries = coreMintsOf(authzCore).map(({ value, purpose, sentBy }): KisCanary => {
    const arm = sentBy === null ? undefined : byId.get(sentBy)
    return {
      value,
      purpose,
      ownerPersona: arm?.actorPersona ?? 'host',
      ownerTenant: arm?.actorTenant ?? null,
      mintedInExchangeId: arm?.exchangeId ?? null,
      mintedSeq: arm?.seq ?? null,
    }
  })
  const verdict = authzOutcomeVerdictOf(outcome)
  const snapshot: KisExchangeSnapshotV1 = {
    schemaVersion: 1,
    armIdentitySchemaVersion: KIS_ARM_IDENTITY_SCHEMA_VERSION,
    oracle: authzCore.family,
    opId: meta.opId ?? null,
    outcome: verdict.confirmed ? 'confirmed' : 'rejected',
    reasonCode: verdict.reasonCode,
    failedStage: meta.failedStage ?? null,
    facts,
    personas: [...personas.values()],
    claims: claimsOf(authzCore),
    canaries,
    policyPremise: null,
    verdict,
    authzCore,
  }
  if (!authzCoreParses({ ...snapshot }))
    throw refused('the ledger is not exactly the recorded exchanges')
  return snapshot
}

/** The kernel's claim with its handles bare; the DB stage must judge the round's own view. */
function bareEffectOf(claim: AuthzEffectClaim, view: EvidenceView): Effect<Ref> {
  if (claim.kind !== 'db_row_diff') return claim
  const { p, probe, controls, round, run, victimTenancy } = claim.stage
  if (p.view !== view) throw refused('the DB stage judges another view')
  const refs = (arms: readonly CustodyArm[]): readonly Ref[] => arms.map(a => a.ref)
  const bracket = { ...claim.effect.bracket, grantPremise: { kind: 'unattested' } as const }
  return {
    kind: claim.kind,
    effect: { kind: claim.effect.kind, bracket, mode: claim.effect.mode },
    stage: {
      probe: probe.ref,
      controls: refs(controls),
      round: refs(round),
      run: refs(run),
      victimTenancy,
    },
  }
}

const identityOf = (i: AuthzEffectInput['identity']): KisProberIdentity =>
  i.kind === 'attested'
    ? { kind: i.kind, persona: i.persona, identities: [...i.identities].sort() }
    : { kind: i.kind, persona: i.persona, reason: 'host_unattested' }

/** One live `settleAuthzEffect` evaluation as a replayable capsule. Throws when a fact cannot carry the round. */
export function captureAuthzEffectSnapshot(
  { round, claim, identity }: AuthzEffectInput,
  outcome: WitnessedAuthzOutcome,
  meta: KisAuthzCaptureMeta,
): KernelInputSnapshotV1 {
  const { view, universe, template, ledger, ownerPlantRef, ownerLocatorRef, probeRef } = round
  const { proberOwnControlRef, bornInRoundAddressAtoms } = template
  const core: EffectCore<Ref> = {
    family: 'authz_effect',
    ...{ universe, proberOwnControlRef, ownerPlantRef, ownerLocatorRef, probeRef },
    bornInRoundAddressAtoms: [...bornInRoundAddressAtoms],
    scope: round.scope,
    claim: bareEffectOf(claim, view),
    identity: identityOf(identity),
  }
  return captureCore(view, ledger, outcome, meta, id => mapEffectCore(core, id))
}

/** One live `settleWireRbac` evaluation as a replayable capsule. Throws when a fact cannot carry the round. */
export function captureWireRbacSnapshot(
  { view, universe, ledger, probe, anon, claim }: WireRbacInput,
  outcome: WitnessedAuthzOutcome,
  meta: KisAuthzCaptureMeta,
): KernelInputSnapshotV1 {
  const core: RbacCore<Ref> = { family: 'wire_rbac', universe, probe, anon, claim }
  return captureCore(view, ledger, outcome, meta, id => mapRbacCore(core, id))
}

// ---- hydrate ----

/** The capsule's core over one view sealed from its facts (`null`: a forged or unsealable capsule). */
function resealed(s: KernelInputSnapshotV1): {
  readonly core: KisAuthzCoreCapsule
  readonly p: FactEvidenceProjection
  readonly ledger: readonly SightingExchange[]
  readonly ref: To<string, Ref>
} | null {
  const core = authzCoreOf(s)
  if (core === undefined || !authzCoreParses({ ...s })) return null
  const exchanges = s.facts.flatMap(f => (f.seq === null ? [] : [rawOf(f, f.seq)]))
  const p = projectFactEvidence(
    buildEvidenceFactGraph({ exchanges }).exchanges,
    sealLiveEvidenceView,
  )
  if (p === null) return null
  const refs = new Map<string, Ref>()
  for (const { exchangeId } of exchanges) {
    const ref = p.view.ref(exchangeId)
    if ('kind' in ref) return null
    refs.set(exchangeId, ref)
  }
  // The gate proved every cited id is a recorded fact, and every fact is sealed above.
  const ref = (id: string): Ref => refs.get(id)!
  const ledger = core.ledger.map(({ exchangeId, principal, request }): SightingExchange => {
    const { headers: h } = request
    const headers =
      h.kind === 'folded'
        ? { kind: h.kind, entries: new Map(Object.entries(h.entries)) }
        : { kind: h.kind }
    return { ref: ref(exchangeId), principal, request: { ...request, headers } }
  })
  return { core, p, ledger, ref }
}

/** The claim with its DB stage arms minted by `p`, the projection that sealed the round. */
function kernelEffectOf(claim: Effect<Ref>, p: FactEvidenceProjection): AuthzEffectClaim | null {
  if (claim.kind !== 'db_row_diff') return claim
  const minted = new Map(p.facts.flatMap(f => p.arm(f) ?? []).map(a => [a.ref, a]))
  const arms = (refs: readonly Ref[]): readonly CustodyArm[] =>
    refs.flatMap(r => minted.get(r) ?? [])
  const { probe, controls, round, run, victimTenancy } = claim.stage
  const [probed] = arms([probe])
  if (probed === undefined) return null
  const cited = { controls: arms(controls), round: arms(round), run: arms(run) }
  const stage = { p, probe: probed, ...cited, victimTenancy, signingKey: null }
  return { kind: claim.kind, effect: claim.effect, stage }
}

/** The captured `settleAuthzEffect` input over a view re-sealed from the facts (`null`: the capsule is refused). */
export function hydrateAuthzEffectInput(s: KernelInputSnapshotV1): AuthzEffectInput | null {
  const r = resealed(s)
  if (r === null || r.core.family !== 'authz_effect') return null
  const core = mapEffectCore(r.core, r.ref)
  const claim = kernelEffectOf(core.claim, r.p)
  if (claim === null) return null
  const { universe, ownerPlantRef, ownerLocatorRef, probeRef, scope, identity: i } = core
  const template = {
    kind: 'g_template_address_only',
    proberOwnControlRef: core.proberOwnControlRef,
    bornInRoundAddressAtoms: core.bornInRoundAddressAtoms,
  } as const
  const arms = { ownerPlantRef, ownerLocatorRef, probeRef }
  return {
    round: { view: r.p.view, universe, template, ledger: r.ledger, ...arms, scope },
    claim,
    identity:
      i.kind === 'attested'
        ? { kind: i.kind, persona: i.persona, identities: new Set(i.identities) }
        : { kind: i.kind, persona: i.persona },
  }
}

/** The captured `settleWireRbac` input over a view re-sealed from the facts (`null`: the capsule is refused). */
export function hydrateWireRbacInput(s: KernelInputSnapshotV1): WireRbacInput | null {
  const r = resealed(s)
  if (r === null || r.core.family !== 'wire_rbac') return null
  const { universe, probe, anon, claim } = mapRbacCore(r.core, r.ref)
  return { view: r.p.view, universe, ledger: r.ledger, probe, anon, claim }
}
