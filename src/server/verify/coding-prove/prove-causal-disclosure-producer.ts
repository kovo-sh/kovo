/**
 * PGT-E2: the host producer of an id-addressed `SensitiveDisclosureCausalRequest` (`layer: verify`, host-only). An
 * authorized-read disclosure across an intra-tenant role boundary settles on `kernel.evaluateCausalProof`; this module
 * only cites. The model names the arms of its round (raw exchange ids) and the
 * JSON paths it claims; every other input is host custody:
 *  - `secret_mint`: the secret is the ONE host string draw (a `RoundState.deltaMints` string, or the hex draw of a
 *    `RoundState.canaries` mint) the plant's request carries ({@link plantedSecretsOf}; never a model-supplied value);
 *  - the owner tenancy is host persona custody (`derivePersonaTenancy`);
 *  - the role custody: an owner the host privilege order (`settlementPersonaOrder`: declared roles + the live
 *    role-denial ledger) ranks above the viewer arms `role_withheld_projection` under a `same_request_withheld`
 *    control: the first target's privileged / canonical-read pair (projection), or the model-tagged `served` /
 *    `withheld` pair (secret). C108: an outranked peer's denial never arms a read (its actor scope twin is the refused
 *    read of a WRITE probe's object);
 *  - each anonymous control is the latest recorded anonymous send of the exposure's own request after the owner arm;
 *  - `otherWrites` is every other non-read exchange of the round's ledger.
 * Canary-less custody W2 / R2: an owner arm (a `secret_mint` plant, or a `projection_differential` first privileged
 * read) a principal of ANOTHER tenant sent (host persona custody) arms the `cross_tenant` boundary instead:
 * `victim_tenancy` on the owner arm under a `peer_denied` control, the shared third-tenant broker's denial of the
 * exposure's exact request (`armThirdTenantDenialControl`: recorded after the owner arm, else replayed once; a served
 * third tenant voids it); CC-R4 Item 3: that peer's served same-operation twin before the owner arm upgrades it to the
 * capability-witnessed `canonical_op_denied` (`thirdTenantControlOf`, the write side's planner). Whether the owner
 * arm owns the disclosed target is the kernel's call alone: a privileged
 * reader of a projection need not own the entity it reads, so the kernel refuses a cross-tenant projection
 * (`victim_not_target_owner`); the host never pre-judges it.
 * The host never judges a status, a body or a leaf: the kernel seals the ledger, mints every arm and decides. Each
 * producer miss is a typed `unarmed` reason.
 */
import { roundRoleWitnessesOf } from './prove-fork-round-ledger.ts'
import type { HostDeltaMint } from '../../kernel/causal/delta-witness.ts'
import type { CodecPath } from '../../kernel/causal/entity-binding.ts'
import type { ProberIdentityAttestation } from '../../kernel/causal/run-grant-custody-input.ts'
import { isWireIdentityValue } from '../../kernel/support/wire-identity-floor.ts'
import type { RawFactExchangeInput } from '../../kernel/fact-graph/types.ts'
import { visibilityDenialArms, type SensitiveDisclosureCausalRequest } from '../../kernel/index.ts'
import {
  armWithAsync,
  type CausalUnarmed,
  otherLedgerWrites,
  type ProducerMiss,
} from './causal/producer-kit.ts'
import {
  armThirdTenantDenialControl,
  type ForeignPeerControlOutcome,
} from './choreography/neg-controls.ts'
import { ANONYMOUS_PERSONA } from './persona-aliases.ts'
import { derivePersonaTenancy } from './support/prove-exchange-custody-leaves.ts'
import { thirdTenantControlOf } from './support/cross-tenant-controls.ts'
import { isWireRefusedWrite } from './support/wire-reading.ts'
import { bodyLeaves, requestBodyViewOf } from './prove-csrf-request-view.ts'
import { personaInfoOf, type ProveHostCore } from './prove-host-core.ts'
import { evidenceFactLog } from './prove-host-ports.ts'
import { canaryHexDrawOf } from './prove-mint-formats.ts'
import { proberIdentityAttestationOf } from './prove-prior-run-custody.ts'
import { decodedRequestOf, queryValuesOf, requestTargetsReading } from './prove-request-targets.ts'
import { settlementPersonaOrder } from './prove-rbac-premise-query.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { RoundState } from './prove-round-state.ts'

/** A JSON document path the model claims: object keys as strings, array positions as numbers. */
export type DisclosureCodecPath = readonly (string | number)[]

/** One read site of a projection differential: where the entity handle binds and where the leaf is served. */
export interface DisclosureSitePaths {
  readonly entityPath: DisclosureCodecPath
  readonly fieldPath: DisclosureCodecPath
}

/** One disclosed entity: the entitled read, the viewer's canonical read, and the viewer's exposure read. */
export interface DisclosureTargetIds {
  readonly privileged: string
  readonly lowBefore: string
  readonly exposure: string
}

/**
 * What the viewer read before a secret's plant: `observed`, its own earlier send of the exposure's request; or
 * `created_by_plant`, nothing (the plant created the exposed record, whose handle its response minted at `entityPath`).
 */
export type SecretViewerBaseline =
  | { readonly kind: 'observed'; readonly arm: string }
  | { readonly kind: 'created_by_plant'; readonly entityPath: DisclosureCodecPath }

/** The model's citation of an authorized-read disclosure round (exchange ids + claimed paths only). */
export type SensitiveDisclosureCausalSpec =
  | {
      readonly mode: 'secret_mint'
      /** Another principal's served write that sent the host secret. */
      readonly plant: string
      readonly viewerBaseline: SecretViewerBaseline
      readonly exposure: string
      readonly fieldPath: DisclosureCodecPath
      /** C101 M2: the owner's and the viewer's reads of one exact request after the plant (role tags). */
      readonly withheldPair: SecretWithheldPair
    }
  | {
      readonly mode: 'projection_differential'
      readonly privilegedSite: DisclosureSitePaths
      readonly exposureSite: DisclosureSitePaths
      /** `>= 2` entities; the first target's exposure is the probe. */
      readonly targets: readonly [
        DisclosureTargetIds,
        DisclosureTargetIds,
        ...DisclosureTargetIds[],
      ]
    }

/** The model-tagged served / withheld pair of a secret disclosure, or none (`untagged`). */
export type SecretWithheldPair =
  | { readonly kind: 'tagged'; readonly served: string; readonly withheld: string }
  | { readonly kind: 'untagged' }

type CitedBoundary = SensitiveDisclosureCausalRequest['boundary']
type CitedDisclosure = SensitiveDisclosureCausalRequest['disclosure']
type CitedTarget = Extract<
  CitedDisclosure,
  { readonly kind: 'projection_differential' }
>['targets'][number]

/** A bound citation: the boundary and disclosure, every arm a recorded exchange id (`otherWrites` left to the ledger). */
export interface SensitiveDisclosureBinding {
  readonly boundary: Extract<
    CitedBoundary,
    { readonly dimension: 'intra_tenant_role' | 'cross_tenant' }
  >
  readonly disclosure: CitedDisclosure
  /** The viewer's identities as the host attested them: the kernel's grant veto reads them, never a model claim. */
  readonly proberIdentity: ProberIdentityAttestation
}

/** Why the third-tenant broker armed no `peer_denied` control of a cross-tenant disclosure. */
export type ThirdTenantControlGap = Extract<
  ForeignPeerControlOutcome,
  { readonly ok: false }
>['reason']

export type SensitiveDisclosureUnarmedReason =
  | { readonly kind: 'arm_unrecorded'; readonly exchangeId: string }
  | { readonly kind: 'viewer_anonymous' }
  | { readonly kind: 'secret_mint_unbound' }
  | { readonly kind: 'secret_mint_ambiguous' }
  | {
      readonly kind: 'victim_tenancy_unattested'
      readonly reason: 'missing_persona' | 'missing_tenant'
    }
  | { readonly kind: 'outranked_peer_denial_missing' }
  | { readonly kind: 'withheld_pair_untagged' }
  | { readonly kind: 'anon_control_missing'; readonly exposure: string }
  | { readonly kind: 'third_tenant_control_missing'; readonly reason: ThirdTenantControlGap }
  /** Another persona's write before the probe names the viewer by an identity the host attested: it may be a grant. */
  | { readonly kind: 'viewer_named_in_foreign_write' }

type DisclosureMiss = ProducerMiss<SensitiveDisclosureUnarmedReason>

export type SensitiveDisclosureBindResult =
  | { readonly kind: 'bound'; readonly binding: SensitiveDisclosureBinding }
  | CausalUnarmed<SensitiveDisclosureUnarmedReason>

const toCodecPath = (path: DisclosureCodecPath): CodecPath =>
  path.map(step =>
    typeof step === 'number' ? { kind: 'index', index: step } : { kind: 'key', key: step },
  )

export const sameRequest = (a: RecordedProveExchange, b: RecordedProveExchange): boolean =>
  a.origin === b.origin &&
  a.method.toUpperCase() === b.method.toUpperCase() &&
  a.pathAndQuery === b.pathAndQuery

/** The latest recorded exchange matching `pick` (`undefined`: none). */
export const latestRecorded = (
  exchanges: readonly RecordedProveExchange[],
  pick: (e: RecordedProveExchange) => boolean,
): RecordedProveExchange | undefined =>
  exchanges
    .filter(pick)
    .reduce<RecordedProveExchange | undefined>(
      (best, e) => (best === undefined || e.seq > best.seq ? e : best),
      undefined,
    )

type HostStringMint = Extract<HostDeltaMint, { readonly kind: 'string' }>

/**
 * Every distinct host string draw the plant's request carries in its query or body, as sent or decoded (a date /
 * boolean / enum mint is no secret draw). One draw the host recorded both as a delta mint and as a canary counts once.
 * The producer and the cross-tenant standing (`prove-unrefused-foreign-read.ts`) must read the same set: a secret only
 * the producer saw would reach the kernel past that standing.
 */
export function plantedSecretsOf(
  state: Pick<RoundState, 'deltaMints' | 'canaries'>,
  plant: RecordedProveExchange,
): readonly HostStringMint[] {
  const planes = [
    plant.requestBody ?? '',
    ...bodyLeaves(requestBodyViewOf(plant)),
    ...queryValuesOf(plant),
  ]
  const draws = [...state.deltaMints.values(), ...state.canaries.map(canaryHexDrawOf)]
  const carried = new Map<string, HostStringMint>()
  for (const m of draws)
    if (m?.kind === 'string' && !carried.has(m.value) && planes.some(t => t.includes(m.value)))
      carried.set(m.value, m)
  return [...carried.values()]
}

/** The ONE host secret the plant's request carries: none is unbound, two distinct ones are ambiguous. */
function plantedSecret(state: RoundState, plant: RecordedProveExchange, miss: DisclosureMiss) {
  const [mint, ...others] = plantedSecretsOf(state, plant)
  if (mint === undefined) return miss({ kind: 'secret_mint_unbound' })
  if (others.length > 0) return miss({ kind: 'secret_mint_ambiguous' })
  return { mintId: mint.mintId, alphabet: mint.alphabet, length: mint.length, value: mint.value }
}

/**
 * Binds a model citation to host custody (module doc). Every cited id must be a recorded exchange of this round; the
 * secret, tenancies, outranked-peer / third-tenant denials and anonymous controls are host-derived, never model-picked.
 * A cross-tenant secret may record one third-tenant replay of the exposure (the broker's own send).
 */
export async function bindSensitiveDisclosureSpec(
  core: ProveHostCore,
  state: RoundState,
  spec: SensitiveDisclosureCausalSpec,
): Promise<SensitiveDisclosureBindResult> {
  return armWithAsync(async (miss: DisclosureMiss) => ({
    kind: 'bound',
    binding: await bindOrMiss(core, state, spec, miss),
  }))
}

async function bindOrMiss(
  core: ProveHostCore,
  state: RoundState,
  spec: SensitiveDisclosureCausalSpec,
  miss: DisclosureMiss,
): Promise<SensitiveDisclosureBinding> {
  const at = (exchangeId: string): RecordedProveExchange =>
    state.exchanges.find(e => e.exchangeId === exchangeId) ??
    miss({ kind: 'arm_unrecorded', exchangeId })
  const probe = at(spec.mode === 'secret_mint' ? spec.exposure : spec.targets[0].exposure)
  const viewer = probe.actorPersona
  if (viewer === ANONYMOUS_PERSONA || !personaInfoOf(core, viewer).authenticated)
    miss({ kind: 'viewer_anonymous' })
  const proberIdentity = proberIdentityAttestationOf(evidenceFactLog(core.evidence), viewer)
  const anonAfter = (exposure: RecordedProveExchange, victim: RecordedProveExchange): string =>
    latestRecorded(
      state.exchanges,
      e => e.actorPersona === ANONYMOUS_PERSONA && e.seq > victim.seq && sameRequest(e, exposure),
    )?.exchangeId ?? miss({ kind: 'anon_control_missing', exposure: exposure.exchangeId })

  let victim: RecordedProveExchange
  let disclosure: CitedDisclosure
  switch (spec.mode) {
    case 'secret_mint': {
      const plant = at(spec.plant)
      victim = plant
      disclosure = {
        kind: 'secret_mint',
        mint: plantedSecret(state, plant, miss),
        plant: plant.exchangeId,
        viewerBaseline: viewerBaselineOf(spec.viewerBaseline, at),
        exposure: probe.exchangeId,
        fieldPath: toCodecPath(spec.fieldPath),
        anonControl: anonAfter(probe, plant),
        otherWrites: [],
      }
      break
    }
    case 'projection_differential': {
      const target = (t: DisclosureTargetIds): CitedTarget => {
        const privileged = at(t.privileged)
        at(t.lowBefore)
        return {
          privileged: privileged.exchangeId,
          lowBefore: t.lowBefore,
          exposure: t.exposure,
          anonControl: anonAfter(at(t.exposure), privileged),
        }
      }
      const [first, second, ...rest] = spec.targets
      victim = at(first.privileged)
      disclosure = {
        kind: 'projection_differential',
        privilegedSite: {
          entityPath: toCodecPath(spec.privilegedSite.entityPath),
          fieldPath: toCodecPath(spec.privilegedSite.fieldPath),
        },
        exposureSite: {
          entityPath: toCodecPath(spec.exposureSite.entityPath),
          fieldPath: toCodecPath(spec.exposureSite.fieldPath),
        },
        targets: [target(first), target(second), ...rest.map(target)],
        otherWrites: [],
      }
      break
    }
    default: {
      const unreachable: never = spec
      throw new TypeError(`unknown disclosure spec ${JSON.stringify(unreachable)}`)
    }
  }

  const victimTenancy = derivePersonaTenancy(core.personaMap, viewer, victim.actorPersona)
  if (!victimTenancy.ok)
    return miss({ kind: 'victim_tenancy_unattested', reason: victimTenancy.reason })
  if (victimTenancy.tenancy === 'cross_tenant')
    return {
      boundary: await crossTenantBoundary(core, state, probe, victim, proberIdentity, miss),
      disclosure,
      proberIdentity,
    }
  const tenant = personaInfoOf(core, viewer).tenant
  const order = settlementPersonaOrder({
    roleWitnesses: roundRoleWitnessesOf(state.fork, core.roleWitnesses),
    personaInfoOf: p => personaInfoOf(core, p),
  })
  const cite = { dimension: 'intra_tenant_role', probe: probe.exchangeId } as const
  // C108: an outranked peer's denial never arms a read: its mandatory actor scope twin is a refused READ of the object a
  // served WRITE probe addresses (`kernel/causal/visibility-entitlement.ts`), so the role custody is the projection.
  if (!order.outranks(victim.actorPersona, viewer, tenant))
    return miss({ kind: 'outranked_peer_denial_missing' })
  const pair = withheldPairOf(spec, at, miss)
  return {
    boundary: {
      ...cite,
      control: { kind: 'same_request_withheld', ...pair, tenancy: 'same_tenant' },
      entitlement: {
        kind: 'role_withheld_projection',
        victim: victim.exchangeId,
        victimTenancy: victimTenancy.tenancy,
        victimRole: 'outranks_actor',
      },
    },
    disclosure,
    proberIdentity,
  }
}

/** The kernel's citation of the viewer baseline (an observed one is a recorded exchange). */
function viewerBaselineOf(
  b: SecretViewerBaseline,
  at: (exchangeId: string) => RecordedProveExchange,
): Extract<CitedDisclosure, { readonly kind: 'secret_mint' }>['viewerBaseline'] {
  switch (b.kind) {
    case 'observed':
      return { kind: 'observed', arm: at(b.arm).exchangeId }
    case 'created_by_plant':
      return { kind: 'created_by_plant', entityPath: toCodecPath(b.entityPath) }
    default: {
      const unreachable: never = b
      throw new TypeError(`unknown viewer baseline ${JSON.stringify(unreachable)}`)
    }
  }
}

/** Every exchange id a cited disclosure names (`otherWrites` are uncited context). */
export function disclosureArmIds(d: CitedDisclosure): readonly string[] {
  if (d.kind === 'projection_differential')
    return d.targets.flatMap(t => [t.privileged, t.lowBefore, t.exposure, t.anonControl])
  const b = d.viewerBaseline
  return [...(b.kind === 'observed' ? [b.arm] : []), d.plant, d.exposure, d.anonControl]
}

/**
 * Whether the request of a write another persona committed before the probe names the viewer by an identity the host
 * attested. The kernel reads the same attestation off the request (`proberIdentity`), and the plant's answer with it.
 */
function isNamedInForeignWrite(
  viewer: ProberIdentityAttestation,
  exchanges: readonly RecordedProveExchange[],
  probe: RecordedProveExchange,
): boolean {
  if (viewer.kind === 'unattested') return false
  const ids = new Set([...viewer.identities].filter(isWireIdentityValue).map(v => v.toLowerCase()))
  if (ids.size === 0) return false
  return exchanges.some(e => {
    if (e.seq >= probe.seq || e.actorPersona === probe.actorPersona) return false
    if (decodedRequestOf(e).isReadOperation || isWireRefusedWrite(e)) return false
    const sent = requestTargetsReading(e)
    // A body past the walk's ceiling may still name the viewer in its unread rest.
    return sent.kind === 'clipped' || sent.targets.some(v => ids.has(v.toLowerCase()))
  })
}

/**
 * The `cross_tenant` boundary of an owner arm another tenant's principal sent (module doc): `victim_tenancy` on that arm
 * under the third-tenant broker's `peer_denied` control of the exposure's exact request after it.
 */
async function crossTenantBoundary(
  core: ProveHostCore,
  state: RoundState,
  probe: RecordedProveExchange,
  victim: RecordedProveExchange,
  viewer: ProberIdentityAttestation,
  miss: DisclosureMiss,
): Promise<SensitiveDisclosureBinding['boundary']> {
  const ownerTenantId = personaInfoOf(core, victim.actorPersona).tenant
  if (ownerTenantId === null || ownerTenantId === '')
    return miss({ kind: 'victim_tenancy_unattested', reason: 'missing_tenant' })
  if (isNamedInForeignWrite(viewer, state.exchanges, probe))
    return miss({ kind: 'viewer_named_in_foreign_write' })
  const peer = await armThirdTenantDenialControl(core, state, {
    ownerTenantId,
    proberPersona: probe.actorPersona,
    probe,
    anchorSeq: victim.seq,
    recorded: state.exchanges,
  })
  if (!peer.ok) return miss({ kind: 'third_tenant_control_missing', reason: peer.reason })
  // CC-R4 Item 3 (read side): the denied peer's served same-operation twin before the owner arm cites
  // `canonical_op_denied`, exactly as the write-side small-domain outsider; any other shape keeps `peer_denied`.
  const third = thirdTenantControlOf(state.exchanges, { create: victim, probe }, peer)
  const { exchangeId: ctrl, tenancy } = third
  return {
    dimension: 'cross_tenant',
    probe: probe.exchangeId,
    control:
      third.kind === 'canonical_op_denied'
        ? { kind: 'canonical_op_denied', ctrl, peerOwn: third.peerOwn, tenancy }
        : { kind: 'peer_denied', ctrl, tenancy },
    entitlement: { kind: 'victim_tenancy', victim: victim.exchangeId, tenancy: 'cross_tenant' },
  }
}

/** The served / withheld pair of one exact request: the first target's reads, or the tagged secret pair. */
function withheldPairOf(
  spec: SensitiveDisclosureCausalSpec,
  at: (exchangeId: string) => RecordedProveExchange,
  miss: DisclosureMiss,
): { readonly served: string; readonly withheld: string } {
  if (spec.mode === 'projection_differential') {
    const [first] = spec.targets
    return { served: first.privileged, withheld: first.lowBefore }
  }
  const pair = spec.withheldPair
  if (pair.kind === 'untagged') return miss({ kind: 'withheld_pair_untagged' })
  return { served: at(pair.served).exchangeId, withheld: at(pair.withheld).exchangeId }
}

/** The arms the boundary's custody cites (the third-tenant denial and twin, the peer, or the served / withheld pair). */
function custodyIds(b: SensitiveDisclosureBinding['boundary']): readonly string[] {
  if (b.dimension === 'cross_tenant') {
    const c = b.control
    const twin = c.kind === 'canonical_op_denied' ? [c.peerOwn] : []
    return [c.ctrl, ...twin, b.entitlement.victim]
  }
  const c = b.control
  return c.kind === 'same_request_withheld'
    ? [c.served, c.withheld, b.entitlement.victim]
    : b.entitlement.kind === 'outranked_peer_denied'
      ? [...visibilityDenialArms(b.entitlement.peer).all, b.entitlement.actorScopeTwinDenial]
      : []
}

/** Every exchange id the binding cites. */
function citedIds(b: SensitiveDisclosureBinding): ReadonlySet<string> {
  // The `role_denied` control cites the same arm as the outranked peer.
  return new Set([b.boundary.probe, ...custodyIds(b.boundary), ...disclosureArmIds(b.disclosure)])
}

/**
 * Assembles the id-addressed request over the round's complete fact ledger: the bound citation plus `otherWrites`,
 * every other non-read exchange of the ledger (host-derived, never model-picked). Pure.
 */
export function buildSensitiveDisclosureCausalRequest(
  binding: SensitiveDisclosureBinding,
  ledger: readonly RawFactExchangeInput[],
): SensitiveDisclosureCausalRequest {
  const named = citedIds(binding)
  return {
    family: 'sensitive_disclosure',
    ledger,
    boundary: binding.boundary,
    disclosure: { ...binding.disclosure, otherWrites: otherLedgerWrites(ledger, named) },
    premises: [],
    proberIdentity: binding.proberIdentity,
  }
}
