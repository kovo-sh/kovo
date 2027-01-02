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
import { sealLedger } from '../../kernel/causal/adapters/authz-causal-bridge.ts'
import type { EvidenceView } from '../../kernel/evidence-view/types.ts'
import { sessionEvidenceTagsOf, type RawFactExchangeInput } from '../../kernel/fact-graph/types.ts'
import type { WitnessedAuthzOutcome } from '../../kernel/index.ts'
import type { SightingExchange } from '../../kernel/support/first-sight.ts'
import type { CustodyArm, FactEvidenceProjection } from '../../kernel/support/typed-outcome.ts'
import { capturedCustodyOf, type KisProberIdentity } from './kernel-input-custody-codec.ts'
import type {
  KernelInputSnapshotV1,
  KisCanary,
  KisClaims,
  KisExchangeSnapshotV1,
  KisFact,
  KisKernelResult,
  KisPersona,
  KisReadbackCaptureMeta,
} from './kernel-input-snapshot.ts'
import { withJarTakeovers } from './kis-takeover-db-codecs.ts'
import { withZeroMutationPosts } from './kis-zero-mutation-post-codec.ts'
import { withUnfetchedListing } from './kis-unfetched-listing-codec.ts'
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

const refused = (why: string): TypeError => new TypeError(`KIS authz core capture: ${why}`)

/**
 * One sealed exchange as a fact, its request line verbatim (a split query would not re-spell byte for byte). Any recorded
 * member a fact has no place for (`rest`) refuses the capture: the replay would judge an exchange the live core never saw.
 */
function factOf(e: RawFactExchangeInput): KisFact {
  const { exchangeId, seq, origin, method, pathAndQuery: path, status, ...planes } = e
  const { requestHeaders, requestBody, attestedAuthHeaders, wireAuthCustody, ...answer } = planes
  const { responseHeaders, responseBody, responseJson, responseBinary, ...actor } = answer
  const {
    actorPersona,
    tenant,
    role,
    armIdentity: _identity,
    sentOrder,
    doneOrder,
    evidenceInvalid,
    sessionDoubt,
    ...rest
  } = actor
  const lost = Object.entries(rest).find(([, v]) => v !== undefined && v !== null)
  if (lost !== undefined) throw refused(`a fact cannot carry ${lost[0]} of exchange ${exchangeId}`)
  if (!origin || !path || typeof status !== 'number')
    throw refused(`exchange ${exchangeId} records no origin, target or status`)
  return {
    ...{ exchangeId, seq, origin, method, path, status },
    ...(requestHeaders ? { requestHeaders: { ...requestHeaders } } : {}),
    ...(typeof requestBody === 'string' ? { requestBody } : {}),
    ...(responseHeaders ? { responseHeaders: { ...responseHeaders } } : {}),
    ...(typeof responseBody === 'string' ? { responseBody } : {}),
    ...(responseJson !== undefined ? { responseJson } : {}),
    ...(responseBinary ? { responseBinary: { ...responseBinary } } : {}),
    actorPersona: actorPersona ?? null,
    actorTenant: tenant ?? null,
    actorRole: role ?? null,
    ...(attestedAuthHeaders ? { attestedAuthHeaders: [...attestedAuthHeaders] } : {}),
    ...(wireAuthCustody ? { wireAuthCustody } : {}),
    ...kisCapturedArmIdentityOf(e),
    ...(typeof sentOrder === 'number' ? { sentOrder } : {}),
    ...(typeof doneOrder === 'number' ? { doneOrder } : {}),
    ...sessionEvidenceTagsOf({ evidenceInvalid, sessionDoubt }),
  }
}

/**
 * An earlier exchange of the run beside the round. Its host span is on the run-wide axis and the round's facts keep the
 * round ticks the core judged, so the two never compare: it moves to `runSpan`, which orders the earlier exchanges among
 * themselves (a grant sent after an explore read) and is never read as provably after the probe.
 */
const besideRound = ({ sentOrder, doneOrder, ...fact }: KisFact): KisFact =>
  typeof sentOrder === 'number' && typeof doneOrder === 'number'
    ? { ...fact, runSpan: { sentOrder, doneOrder } }
    : fact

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
  ...sessionEvidenceTagsOf(f),
})

// ---- capture ----

/** The capture metadata, plus the exchanges the capsule records. */
export interface KisAuthzCaptureMeta extends KisReadbackCaptureMeta {
  /** The raw exchanges the round's view was sealed over. */
  readonly exchanges: readonly RawFactExchangeInput[]
  /**
   * The run's exchanges outside the round. No core judges them, but a grant among them may explain the access, so the
   * capsule carries them for the state-pollution scan like every tenancy capsule does.
   */
  readonly priorRunGrants: readonly KisFact[]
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
  const round = meta.exchanges.map(factOf)
  const prior = meta.priorRunGrants.map(besideRound)
  const byId = new Map(round.map(f => [f.exchangeId, f]))
  const personas = new Map<string, KisPersona>()
  for (const { actorPersona: handle, actorTenant, actorRole } of [...prior, ...round])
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
    facts: [...round, ...prior],
    personas: [...personas.values()],
    claims: {
      ...claimsOf(authzCore),
      priorRunGrants: prior.map(f => f.exchangeId),
    },
    canaries,
    policyPremise: null,
    verdict,
    authzCore,
    ...capturedCustodyOf(meta),
  }
  if (!authzCoreParses({ ...snapshot }))
    throw refused('the ledger is not exactly the recorded exchanges')
  return withUnfetchedListing(withZeroMutationPosts(withJarTakeovers(snapshot, meta), meta), meta)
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
  // The core judged the round alone: the run's earlier exchanges beside it never enter its view.
  const judged = new Set(core.ledger.map(x => x.exchangeId))
  // The facts are in send order and `seq` is completion order, so overlapping hops are out of `seq` order here. The live
  // view was sealed in `seq` order; `sealLedger` still refuses a repeated or malformed `seq`.
  const exchanges = s.facts
    .flatMap(f => (f.seq === null || !judged.has(f.exchangeId) ? [] : [rawOf(f, f.seq)]))
    .toSorted((a, b) => a.seq - b.seq)
  const sealed = sealLedger(exchanges)
  if (sealed === null) return null
  const { p, arms } = sealed
  // The gate proved every cited id is a recorded fact, and `sealLedger` seals every round fact or none.
  const ref = (id: string): Ref => arms.get(id)!.ref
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

/** A recorded wire RBAC round: the core's input, or a well-formed claim whose kernel arm is deleted. */
export type HydratedWireRbac =
  | { readonly kind: 'input'; readonly input: WireRbacInput }
  | { readonly kind: 'retired_claim' }

/** The captured `settleWireRbac` input over a view re-sealed from the facts (`null`: the capsule is refused). */
export function hydrateWireRbacInput(s: KernelInputSnapshotV1): HydratedWireRbac | null {
  const r = resealed(s)
  if (r === null || r.core.family !== 'wire_rbac') return null
  const { universe, probe, anon, claim } = mapRbacCore(r.core, r.ref)
  if (claim.kind === 'role_defining_mutation') return { kind: 'retired_claim' }
  const input = { view: r.p.view, universe, ledger: r.ledger, probe, anon, claim }
  return { kind: 'input', input }
}
