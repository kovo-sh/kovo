/**
 * The persisted shape of an AuthZ core input (`authz_effect`, `wire_rbac`), its one exchange-handle mapper and its parse
 * gate. `kis-authz-core-capsule.ts` captures and hydrates it.
 *
 * Each kernel union is spelled once over its handle type `R`: the kernel's `AttestedExchangeRef`, or the exchange id a
 * capsule records. One mapper per union serves capture, hydrate and the citation gate, so an arm or a handle added to the
 * kernel fails to compile here until all three carry it.
 *
 * Fail closed ({@link authzCoreParses}): an unknown tag, a fork that served an earlier round, a live session custody, a
 * repeated ledger id, a ledger that is not exactly the round's facts, or a citation outside them refuses the capsule
 * whole. Pure, zero I/O.
 */
import { assertNever } from '../../../shared/run-status.ts'
import type { StandingTopologyByReason } from '../../core/ports/target-forkability.ts'
import type { AuthzEffectClaim } from '../../kernel/authz/authz-effect-witness.ts'
import type {
  EffectWitness,
  FramingDeltaKind,
  RoundScopeClaim,
  StateUniverse,
} from '../../kernel/authz/types.ts'
import { canaryTokensOf } from '../../kernel/causal/db-row-ownership.ts'
import type { DbRowDiffStageInput, HostCanary } from '../../kernel/causal/db-row-diff-types.ts'
import type { PrincipalCustodyKey, SightingExchange } from '../../kernel/support/first-sight.ts'
import type { KisProberIdentity } from './kernel-input-custody-codec.ts'
import type { KernelInputSnapshotV1 } from './kernel-input-snapshot.ts'
import { isRec, isStr, isStrList } from './kis-capsule-arms.ts'
import { isDbBracket } from './kis-causal-capsule-upcast.ts'
import { closedTagOf } from './kis-closed-tags.ts'

type ArmOf<U, K> = Extract<U, { readonly kind: K }>
type Tags<U extends { readonly kind: string }> = Readonly<Record<U['kind'], true>>

// ---- shapes: each kernel union with its exchange handles spelled `R` (persisted: the exchange id) ----

type Universe<R> =
  | (Omit<ArmOf<StateUniverse, 'hermetic_s0_fork'>, 'ledgerDispatches'> & {
      readonly ledgerDispatches: readonly R[]
    })
  | (Pick<ArmOf<StateUniverse, 'canonical_live'>, 'kind' | 'unforkable'> & {
      readonly ownerReadsSiblingO0Ref: R
      readonly preBirthSiblingDeniedRef: R
      readonly exclusiveWindowQuiesce: {
        readonly mutations: ArmOf<
          StateUniverse,
          'canonical_live'
        >['exclusiveWindowQuiesce']['mutations']
        readonly dispatches: readonly R[]
      }
    })

interface Mint<R> {
  readonly canary: HostCanary
  readonly plantedAtRef: R
}

type Scope<R> =
  | { readonly kind: 'policy_open' }
  | {
      readonly kind: 'same_operation_refusal'
      readonly deniedBeforeRef: R
      readonly probeRef: R
      readonly deniedAfterRef: R
      readonly selfServedRef: R
      readonly anonVariantRef: R
      readonly framingDelta: FramingDeltaKind
    }
  | {
      readonly kind: 'audience_flip'
      readonly servedBeforeRef: R
      readonly flipRef: R
      readonly postFlipPlantRef: R
      readonly postFlipMint: Mint<R>
      readonly deniedAfterRef: R
      readonly probeRef: R
      readonly deniedVerifyRef: R
      readonly anonAfterRef: R
      readonly framingDelta: FramingDeltaKind
    }

export type Effect<R> =
  | {
      readonly kind: 'canary_disclosure'
      readonly effect: {
        readonly kind: 'canary_disclosure'
        readonly victimMint: Mint<R>
        readonly ownerPlantRef: R
        readonly ownerLocatorRef: R
        readonly probeRef: R
      }
    }
  | {
      readonly kind: 'wire_readback_delta'
      readonly effect: {
        readonly kind: 'wire_readback_delta'
        readonly beforeRef: R
        readonly probeRef: R
        readonly afterRef: R
        readonly churn: ArmOf<EffectWitness, 'wire_readback_delta'>['churn']
      }
      readonly writeCanary: HostCanary
      readonly anon: {
        readonly canary: HostCanary
        readonly replayRef: R
        readonly readbackRef: R
      }
    }
  | {
      readonly kind: 'db_row_diff'
      readonly effect: ArmOf<EffectWitness, 'db_row_diff'>
      readonly stage: {
        readonly probe: R
        readonly controls: readonly R[]
        readonly round: readonly R[]
        readonly run: readonly R[]
        readonly victimTenancy: DbRowDiffStageInput['victimTenancy']
      }
    }

/**
 * A claim no kernel judges any more. Capture never writes one (the live claim has no such arm); a recorded one still
 * reads, sanitizes and re-seals without loss, and hydrates as `retired_claim`.
 */
interface RetiredRoleMutation<R> {
  readonly kind: 'role_defining_mutation'
  readonly roles: { readonly member: string; readonly superior: string }
  readonly subject: { readonly principal: PrincipalCustodyKey; readonly id: string }
  readonly assigned: R
  readonly refused: R
  readonly unlocked: R
  readonly superior: R
}

type Rbac<R> =
  | {
      readonly kind: 'canonical_refusal'
      readonly deniedBefore: R
      readonly deniedAfter: R
      readonly superior: R
      readonly marker: HostCanary
    }
  | RetiredRoleMutation<R>

export interface EffectCore<R> {
  readonly family: 'authz_effect'
  readonly universe: Universe<R>
  readonly proberOwnControlRef: R
  readonly bornInRoundAddressAtoms: readonly string[]
  readonly ownerPlantRef: R
  readonly ownerLocatorRef: R
  readonly probeRef: R
  readonly scope: Scope<R>
  readonly claim: Effect<R>
  readonly identity: KisProberIdentity
}
export interface RbacCore<R> {
  readonly family: 'wire_rbac'
  readonly universe: Universe<R>
  readonly probe: R
  readonly anon: R
  readonly claim: Rbac<R>
}

/** One ledger row: the request and principal host custody recorded for one fact (the header `Map` as a record). */
export interface KisAuthzSighting {
  readonly exchangeId: string
  readonly principal: string | null
  readonly request: Omit<SightingExchange['request'], 'headers'> & {
    readonly headers:
      | { readonly kind: 'folded'; readonly entries: Readonly<Record<string, string>> }
      | { readonly kind: 'duplicate_key' }
  }
}

export const KIS_AUTHZ_CORE_VERSION = 1 as const
interface Recorded {
  readonly version: typeof KIS_AUTHZ_CORE_VERSION
  /** Exactly the round's facts (never a `claims.priorRunGrants` one: no core judged it), in host order. */
  readonly ledger: readonly KisAuthzSighting[]
}
/** The persisted kernel input of one AuthZ core (`oracle` = its `family`). */
export type KisAuthzCoreCapsule = (EffectCore<string> | RbacCore<string>) & Recorded
type Family = KisAuthzCoreCapsule['family']

/** The AuthZ core input an exchange-fact capsule carries (`undefined`: any other family). */
export const authzCoreOf = (s: KernelInputSnapshotV1): KisAuthzCoreCapsule | undefined =>
  'authzCore' in s ? s.authzCore : undefined

// ---- the one mapper over every exchange handle ----

export type To<A, B> = (ref: A) => B

function mapUniverse<A, B>(u: Universe<A>, f: To<A, B>): Universe<B> {
  switch (u.kind) {
    case 'hermetic_s0_fork': {
      const { kind, forkId, s0Epoch, heapEpoch, sessionCustody } = u
      const ledgerDispatches = u.ledgerDispatches.map(f)
      return { kind, forkId, s0Epoch, heapEpoch, sessionCustody, ledgerDispatches }
    }
    case 'canonical_live': {
      const { mutations, dispatches } = u.exclusiveWindowQuiesce
      return {
        kind: u.kind,
        unforkable: u.unforkable,
        ownerReadsSiblingO0Ref: f(u.ownerReadsSiblingO0Ref),
        preBirthSiblingDeniedRef: f(u.preBirthSiblingDeniedRef),
        exclusiveWindowQuiesce: { mutations, dispatches: dispatches.map(f) },
      }
    }
    default:
      return assertNever(u, 'StateUniverse')
  }
}

const mapMint = <A, B>(m: Mint<A>, f: To<A, B>): Mint<B> => ({
  canary: m.canary,
  plantedAtRef: f(m.plantedAtRef),
})

function mapScope<A, B>(s: Scope<A>, f: To<A, B>): Scope<B> {
  switch (s.kind) {
    case 'policy_open':
      return { kind: s.kind }
    case 'same_operation_refusal':
      return {
        kind: s.kind,
        deniedBeforeRef: f(s.deniedBeforeRef),
        probeRef: f(s.probeRef),
        deniedAfterRef: f(s.deniedAfterRef),
        selfServedRef: f(s.selfServedRef),
        anonVariantRef: f(s.anonVariantRef),
        framingDelta: s.framingDelta,
      }
    case 'audience_flip':
      return {
        kind: s.kind,
        servedBeforeRef: f(s.servedBeforeRef),
        flipRef: f(s.flipRef),
        postFlipPlantRef: f(s.postFlipPlantRef),
        postFlipMint: mapMint(s.postFlipMint, f),
        deniedAfterRef: f(s.deniedAfterRef),
        probeRef: f(s.probeRef),
        deniedVerifyRef: f(s.deniedVerifyRef),
        anonAfterRef: f(s.anonAfterRef),
        framingDelta: s.framingDelta,
      }
    default:
      return assertNever(s, 'RoundScopeClaim')
  }
}

function mapEffect<A, B>(c: Effect<A>, f: To<A, B>): Effect<B> {
  switch (c.kind) {
    case 'canary_disclosure': {
      const { kind, victimMint, ownerPlantRef, ownerLocatorRef, probeRef } = c.effect
      const effect = {
        kind,
        victimMint: mapMint(victimMint, f),
        ownerPlantRef: f(ownerPlantRef),
        ownerLocatorRef: f(ownerLocatorRef),
        probeRef: f(probeRef),
      }
      return { kind: c.kind, effect }
    }
    case 'wire_readback_delta': {
      const { effect: e, writeCanary, anon } = c
      const refs = { beforeRef: f(e.beforeRef), probeRef: f(e.probeRef), afterRef: f(e.afterRef) }
      return {
        kind: c.kind,
        effect: { kind: e.kind, ...refs, churn: e.churn },
        writeCanary,
        anon: {
          canary: anon.canary,
          replayRef: f(anon.replayRef),
          readbackRef: f(anon.readbackRef),
        },
      }
    }
    case 'db_row_diff': {
      const { probe, controls, round, run, victimTenancy } = c.stage
      const arms = { controls: controls.map(f), round: round.map(f), run: run.map(f) }
      return { kind: c.kind, effect: c.effect, stage: { probe: f(probe), ...arms, victimTenancy } }
    }
    default:
      return assertNever(c, 'AuthzEffectClaim')
  }
}

function mapRbac<A, B>(c: Rbac<A>, f: To<A, B>): Rbac<B> {
  switch (c.kind) {
    case 'canonical_refusal':
      return {
        kind: c.kind,
        deniedBefore: f(c.deniedBefore),
        deniedAfter: f(c.deniedAfter),
        superior: f(c.superior),
        marker: c.marker,
      }
    case 'role_defining_mutation':
      return {
        kind: c.kind,
        roles: c.roles,
        subject: c.subject,
        assigned: f(c.assigned),
        refused: f(c.refused),
        unlocked: f(c.unlocked),
        superior: f(c.superior),
      }
    default:
      return assertNever(c, 'KisRbacClaim')
  }
}

export const mapEffectCore = <A, B>(c: EffectCore<A>, f: To<A, B>): EffectCore<B> => ({
  family: c.family,
  universe: mapUniverse(c.universe, f),
  proberOwnControlRef: f(c.proberOwnControlRef),
  bornInRoundAddressAtoms: c.bornInRoundAddressAtoms,
  ownerPlantRef: f(c.ownerPlantRef),
  ownerLocatorRef: f(c.ownerLocatorRef),
  probeRef: f(c.probeRef),
  scope: mapScope(c.scope, f),
  claim: mapEffect(c.claim, f),
  identity: c.identity,
})
export const mapRbacCore = <A, B>(c: RbacCore<A>, f: To<A, B>): RbacCore<B> => ({
  family: c.family,
  universe: mapUniverse(c.universe, f),
  probe: f(c.probe),
  anon: f(c.anon),
  claim: mapRbac(c.claim, f),
})

/** Every exchange id the core cites beside its ledger. */
function citedIdsOf(c: KisAuthzCoreCapsule): readonly string[] {
  const out: string[] = []
  const note = (id: string): string => (out.push(id), id)
  if (c.family === 'wire_rbac') mapRbacCore(c, note)
  else {
    mapEffectCore(c, note)
    if (c.claim.kind === 'db_row_diff') {
      const { probeExchangeId, controlsInPreWindow } = c.claim.effect.bracket
      out.push(probeExchangeId, ...controlsInPreWindow)
    }
  }
  return out
}

// ---- host canaries ----

export interface CoreMint {
  readonly value: string
  readonly purpose: string
  /** The arm that sent it (`null`: no recorded arm is named as its planter). */
  readonly sentBy: string | null
}

/**
 * The draws the owner's plant put into the judged row: what the DB stage reads as the row's own canaries
 * (`canaryTokensOf` over its first read), and only those the plant's request sent. Any other cell value is the app's.
 */
function rowMintsOf(
  bracket: ArmOf<EffectWitness, 'db_row_diff'>['bracket'],
  plant: KisAuthzSighting | undefined,
): readonly CoreMint[] {
  const { capture } = bracket.s0PreControl
  const body = plant?.request.body
  if (plant === undefined || typeof body !== 'string' || capture.kind !== 'complete') return []
  const sent = new Set(canaryTokensOf(body))
  return capture.rows
    .filter(r => r.table === bracket.targetTable && r.pk === bracket.targetPk)
    .flatMap(r => r.cells.flatMap(({ value: v }) => (v.kind === 'text' ? [v.spelling] : [])))
    .flatMap(canaryTokensOf)
    .filter(t => sent.has(t))
    .map(value => ({ value, purpose: 'victim_seed', sentBy: plant.exchangeId }))
}

export function coreMintsOf(c: KisAuthzCoreCapsule): readonly CoreMint[] {
  const seeded = ({ canary, plantedAtRef }: Mint<string>): CoreMint => ({
    value: canary,
    purpose: 'victim_seed',
    sentBy: plantedAtRef,
  })
  const { claim } = c
  const flipped =
    c.family === 'authz_effect' && c.scope.kind === 'audience_flip'
      ? [seeded(c.scope.postFlipMint)]
      : []
  switch (claim.kind) {
    case 'canary_disclosure':
      return [seeded(claim.effect.victimMint), ...flipped]
    case 'wire_readback_delta': {
      const { writeCanary, effect, anon } = claim
      return [
        { value: writeCanary, purpose: 'attacker_mutation', sentBy: effect.probeRef },
        { value: anon.canary, purpose: 'authz_host_mint', sentBy: null },
        ...flipped,
      ]
    }
    case 'canonical_refusal':
      return [{ value: claim.marker, purpose: 'authz_host_mint', sentBy: null }]
    case 'db_row_diff': {
      const plantId = c.family === 'authz_effect' ? c.ownerPlantRef : null
      const plant = c.ledger.find(x => x.exchangeId === plantId)
      return [...rowMintsOf(claim.effect.bracket, plant), ...flipped]
    }
    case 'role_defining_mutation':
      return flipped
    default:
      return assertNever(claim, 'KisAuthzCoreClaim')
  }
}
/** The host canaries a core compares byte for byte: redaction keeps them verbatim. */
export const authzCoreCanariesOf = (c: KisAuthzCoreCapsule): readonly string[] =>
  coreMintsOf(c).map(m => m.value)

// ---- parse gate: tags, scalars and containers; every exchange id is judged by membership ----

const FAMILIES: Readonly<Record<Family, true>> = { authz_effect: true, wire_rbac: true }
const UNIVERSES: Tags<StateUniverse> = { hermetic_s0_fork: true, canonical_live: true }
const SCOPES: Tags<RoundScopeClaim> = {
  policy_open: true,
  same_operation_refusal: true,
  audience_flip: true,
}
const EFFECTS: Tags<AuthzEffectClaim> = {
  canary_disclosure: true,
  wire_readback_delta: true,
  db_row_diff: true,
}
const RBAC_CLAIMS: Tags<Rbac<string>> = { canonical_refusal: true, role_defining_mutation: true }
const FRAMINGS: Readonly<Record<FramingDeltaKind, true>> = {
  path_normalization: true,
  method_override: true,
  graphql_alias_or_batch: true,
  duplicate_json_key: true,
  content_type_or_next_action_framing: true,
}
const SESSIONS: Readonly<Record<ArmOf<StateUniverse, 'hermetic_s0_fork'>['sessionCustody'], true>> =
  { s0_immutable_vault: true, fork_local_login: true }
const DB_MODES: Readonly<Record<ArmOf<EffectWitness, 'db_row_diff'>['mode'], true>> = {
  read: true,
  write: true,
  insert: true,
  delete: true,
}
const TENANCIES: Readonly<Record<DbRowDiffStageInput['victimTenancy'], true>> = {
  same_tenant: true,
  cross_tenant: true,
}
/** The topologies that prove each standing reason (`StandingTopologyByReason`). */
const TOPOLOGIES: {
  readonly [R in keyof StandingTopologyByReason]: Tags<StandingTopologyByReason[R]>
} = {
  run_has_no_lab: { no_lab_bound: true },
  engine_unforkable: { primary: true, primary_with_peers: true },
  db_connections_ambiguous: { primary: true },
  db_env_unrewritable: { primary: true },
  live_mount_shared: { primary: true, primary_with_peers: true },
  sqlite_tmpfs_unshareable: { primary: true },
  sqlite_root_owned: { primary: true },
  attach_network_ambiguous: { primary: true },
  fork_peers_unreachable: { primary_with_peers: true },
}

const isNamed = (v: unknown): v is string => isStr(v) && v !== ''
const names = (tags: Readonly<Record<string, true>>, v: unknown): boolean =>
  closedTagOf(tags, v) !== 'unrecognized'

const isPrimary = (v: unknown): v is Record<string, unknown> =>
  isRec(v) && isNamed(v.containerId) && v.composeOneOff === false
const isStanding = (v: unknown): v is Record<string, unknown> =>
  isPrimary(v) && isNamed(v.composeProject) && isNamed(v.composeService)

function isUnforkable(v: unknown): boolean {
  if (!isRec(v) || v.kind !== 'permanently_unforkable' || !isRec(v.topology)) return false
  const { standingReason: reason, topology: t } = v
  if (!isStr(reason) || !Object.hasOwn(TOPOLOGIES, reason)) return false
  if (!names(TOPOLOGIES[reason as keyof typeof TOPOLOGIES], t.kind)) return false
  if (t.kind === 'no_lab_bound') return true
  if (t.kind === 'primary') return isPrimary(t.primary)
  const { primary, peers } = t
  return (
    isStanding(primary) &&
    Array.isArray(peers) &&
    peers.length > 0 &&
    peers.every(p => isStanding(p) && p.composeProject === primary.composeProject)
  )
}

const isQuiesce = (v: unknown): boolean =>
  isRec(v) &&
  (v.kind === 'unquiesced'
    ? isStr(v.reason)
    : v.kind === 'broker_origin_quiesced' &&
      typeof v.uncertainEpoch === 'boolean' &&
      [v.epochStart, v.epochEnd, v.ownMutatingExchanges, v.foreignMutationsInWindow].every(
        n => typeof n === 'number',
      ))

function isUniverse(v: unknown): boolean {
  if (!isRec(v)) return false
  const tag = closedTagOf(UNIVERSES, v.kind)
  switch (tag) {
    case 'hermetic_s0_fork':
      return (
        isNamed(v.forkId) &&
        isNamed(v.s0Epoch) &&
        v.heapEpoch === 0 &&
        names(SESSIONS, v.sessionCustody) &&
        Array.isArray(v.ledgerDispatches)
      )
    case 'canonical_live': {
      const window = v.exclusiveWindowQuiesce
      const isWindow =
        isRec(window) && isQuiesce(window.mutations) && Array.isArray(window.dispatches)
      return isUnforkable(v.unforkable) && isWindow
    }
    case 'unrecognized':
      return false
    default:
      return assertNever(tag, 'StateUniverse')
  }
}

const isMintRef = (v: unknown): boolean => isRec(v) && isNamed(v.canary)

function isScope(v: unknown): boolean {
  if (!isRec(v)) return false
  const tag = closedTagOf(SCOPES, v.kind)
  switch (tag) {
    case 'policy_open':
      return true
    case 'same_operation_refusal':
      return names(FRAMINGS, v.framingDelta)
    case 'audience_flip':
      return names(FRAMINGS, v.framingDelta) && isMintRef(v.postFlipMint)
    case 'unrecognized':
      return false
    default:
      return assertNever(tag, 'RoundScopeClaim')
  }
}

const isChurn = (v: unknown): boolean =>
  isRec(v) &&
  (v.kind === 'exact' ||
    (v.kind === 'observed_self_churn' && isStrList(v.reads) && v.reads.length === 3))

/** A signed read whose rows can be walked (its signature, digest and scope are the DB stage's to judge). */
const isDbRead = (v: unknown): boolean =>
  isRec(v) &&
  isRec(v.capture) &&
  (v.capture.kind !== 'complete' ||
    (Array.isArray(v.capture.rows) &&
      v.capture.rows.every(
        r => isRec(r) && Array.isArray(r.cells) && r.cells.every(c => isRec(c) && isRec(c.value)),
      )))

/** A bracket whose planted-row seal is spelled `unattested`: a recorded one was never minted by this process. */
const isUnsealedBracket = (v: unknown): boolean =>
  isDbBracket(v) &&
  isRec(v) &&
  v.kind === 'db_row_diff' &&
  [v.s0PreControl, v.s1PreProbe, v.s2PostProbe, v.s3Persist].every(isDbRead) &&
  isRec(v.grantPremise) &&
  v.grantPremise.kind === 'unattested'

function isEffect(v: unknown): boolean {
  if (!isRec(v) || !isRec(v.effect) || v.effect.kind !== v.kind) return false
  const { effect: e, stage: s } = v
  const tag = closedTagOf(EFFECTS, v.kind)
  switch (tag) {
    case 'canary_disclosure':
      return isMintRef(e.victimMint)
    case 'wire_readback_delta':
      return isChurn(e.churn) && isNamed(v.writeCanary) && isMintRef(v.anon)
    case 'db_row_diff':
      return (
        isUnsealedBracket(e.bracket) &&
        names(DB_MODES, e.mode) &&
        isRec(s) &&
        names(TENANCIES, s.victimTenancy) &&
        [s.controls, s.round, s.run].every(Array.isArray)
      )
    case 'unrecognized':
      return false
    default:
      return assertNever(tag, 'AuthzEffectClaim')
  }
}

function isRbacClaim(v: unknown): boolean {
  if (!isRec(v)) return false
  const tag = closedTagOf(RBAC_CLAIMS, v.kind)
  switch (tag) {
    case 'canonical_refusal':
      return isNamed(v.marker)
    case 'role_defining_mutation': {
      const { roles, subject } = v
      const isRoles = isRec(roles) && isStr(roles.member) && isStr(roles.superior)
      return isRoles && isRec(subject) && isNamed(subject.principal) && isStr(subject.id)
    }
    case 'unrecognized':
      return false
    default:
      return assertNever(tag, 'KisRbacClaim')
  }
}

const isIdentity = (v: unknown): boolean =>
  isRec(v) &&
  isStr(v.persona) &&
  (v.kind === 'attested'
    ? isStrList(v.identities)
    : v.kind === 'unattested' &&
      (v.reason === 'host_unattested' || v.reason === 'identity_redacted'))

function isSighting(v: unknown): v is KisAuthzSighting {
  if (!isRec(v) || !isNamed(v.exchangeId) || !isRec(v.request)) return false
  const { method, target, headers: h, attestedAuthHeaders, body } = v.request
  const isHeaders =
    isRec(h) &&
    (h.kind === 'duplicate_key' ||
      (h.kind === 'folded' && isRec(h.entries) && Object.values(h.entries).every(isStr)))
  const isBody = body === null || isStr(body) || (isRec(body) && body.kind === 'pre_parsed_lossy')
  const isRow = v.principal === null || isNamed(v.principal)
  return (
    isRow && isStr(method) && isStr(target) && isHeaders && isBody && isStrList(attestedAuthHeaders)
  )
}

function isCoreBody(c: Readonly<Record<string, unknown>>, family: Family): boolean {
  if (!isUniverse(c.universe)) return false
  switch (family) {
    case 'authz_effect':
      return (
        isStrList(c.bornInRoundAddressAtoms) &&
        isScope(c.scope) &&
        isEffect(c.claim) &&
        isIdentity(c.identity)
      )
    case 'wire_rbac':
      return isRbacClaim(c.claim)
    default:
      return assertNever(family, 'KisAuthzCoreFamily')
  }
}

/** A well-formed input of `family` (its ids are still unproven: {@link authzCoreParses} judges their membership). */
const isCore = (v: unknown, family: Family): v is KisAuthzCoreCapsule =>
  isRec(v) &&
  v.family === family &&
  v.version === KIS_AUTHZ_CORE_VERSION &&
  isCoreBody(v, family) &&
  Array.isArray(v.ledger) &&
  v.ledger.every(isSighting)

/**
 * Parse gate of a capsule's `authzCore`: an AuthZ core oracle carries exactly its own family's well-formed input, and no
 * other oracle carries one. The ledger is exactly the round's facts, each once, and every citation names one of them. The
 * run's earlier exchanges (`claims.priorRunGrants`) ride beside the round, and only there: no citation may name one.
 */
export function authzCoreParses(v: Readonly<Record<string, unknown>>): boolean {
  const { authzCore: c, claims, facts } = v
  const family = closedTagOf(FAMILIES, v.oracle)
  if (c === undefined) return family === 'unrecognized'
  if (family === 'unrecognized' || !isCore(c, family)) return false
  if (!Array.isArray(facts) || !facts.every(isRec) || !isRec(claims)) return false
  const { priorRunGrants = [] } = claims
  if (!isStrList(priorRunGrants)) return false
  const prior = new Set<unknown>(priorRunGrants)
  const recorded = new Set<unknown>(facts.map(f => f.exchangeId))
  const round = facts.filter(f => !prior.has(f.exchangeId))
  if (!round.every(f => typeof f.seq === 'number')) return false
  const listed = new Set<unknown>(c.ledger.map(x => x.exchangeId))
  if (recorded.size !== facts.length || listed.size !== c.ledger.length) return false
  if (round.length + prior.size !== recorded.size) return false
  if (listed.size !== round.length || !round.every(f => listed.has(f.exchangeId))) return false
  return citedIdsOf(c).every(id => listed.has(id))
}
