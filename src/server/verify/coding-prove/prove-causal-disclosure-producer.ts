/**
 * PGT-E2: the host producer of an id-addressed `SensitiveDisclosureCausalRequest` (`layer: verify`, host-only). An
 * authorized-read disclosure across an intra-tenant role boundary settles on `kernel.evaluateCausalProof`; this module
 * only cites. The model names the arms of its round (raw exchange ids) and the
 * JSON paths it claims; every other input is host custody:
 *  - `secret_mint`: the secret is the ONE host-drawn string delta mint (`RoundState.deltaMints`) the plant's request
 *    carries (never a model-supplied value);
 *  - the victim tenancy is host persona custody (`derivePersonaTenancy`);
 *  - the role custody: a victim the host privilege order (`settlementPersonaOrder`: declared roles + the live
 *    role-denial ledger) ranks above the viewer arms `role_withheld_projection` under a `same_request_withheld`
 *    control: the first target's privileged / canonical-read pair (projection), or the model-tagged `served` /
 *    `withheld` pair (secret). C108: an outranked peer's denial never arms a read (its actor scope twin is the refused
 *    read of a WRITE probe's object);
 *  - each anonymous control is the latest recorded anonymous send of the exposure's own request after the victim arm;
 *  - `otherWrites` is every other non-read exchange of the round's ledger.
 * Canary-less custody W2: a `secret_mint` whose plant a principal of ANOTHER tenant sent (host persona custody) arms
 * the `cross_tenant` boundary instead: `victim_tenancy` on the plant (the planting principal owns the value) under a
 * `peer_denied` control, the shared third-tenant broker's denial of the exposure's exact request
 * (`armThirdTenantDenialControl`: recorded after the plant, else replayed once; a served third tenant voids it). A
 * cross-tenant `projection_differential` is unarmed (`cross_tenant_projection_unowned`): a privileged reader of a
 * projection need not own the entity it reads, so no victim tenancy is attributable (the kernel refuses it alike).
 * The host never judges a status, a body or a leaf: the kernel seals the ledger, mints every arm and decides. Each
 * producer miss is a typed `unarmed` reason.
 */
import { isBodilessReadMethod } from '../../core/http/method-semantics.ts'
import type { HostDeltaMint } from '../../kernel/causal/delta-witness.ts'
import type { CodecPath } from '../../kernel/causal/entity-binding.ts'
import type { RawFactExchangeInput } from '../../kernel/fact-graph/types.ts'
import { visibilityDenialArms, type SensitiveDisclosureCausalRequest } from '../../kernel/index.ts'
import { armThirdTenantDenialControl } from './auto-armer/families/auth-and-controls.ts'
import { ANONYMOUS_PERSONA } from './persona-aliases.ts'
import { derivePersonaTenancy, type ForeignPeerControlOutcome } from './prove-causal-arm-broker.ts'
import { personaInfoOf, type ProveHostCore } from './prove-host-core.ts'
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

/** The model's citation of an authorized-read disclosure round (exchange ids + claimed paths only). */
export type SensitiveDisclosureCausalSpec =
  | {
      readonly mode: 'secret_mint'
      /** Another principal's served write that sent the host secret. */
      readonly plant: string
      /** The viewer's read before the plant; `exposure` (the probe) repeats it after the plant. */
      readonly lowBefore: string
      readonly exposure: string
      readonly fieldPath: DisclosureCodecPath
      /** C101 M2: the victim's and the viewer's reads of one exact request after the plant (role tags). */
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
  | { readonly kind: 'cross_tenant_projection_unowned' }
  | { readonly kind: 'third_tenant_control_missing'; readonly reason: ThirdTenantControlGap }

export type SensitiveDisclosureBindResult =
  | { readonly kind: 'bound'; readonly binding: SensitiveDisclosureBinding }
  | { readonly kind: 'unarmed'; readonly reason: SensitiveDisclosureUnarmedReason }

class Unarmed extends Error {
  readonly reason: SensitiveDisclosureUnarmedReason
  constructor(reason: SensitiveDisclosureUnarmedReason) {
    super(reason.kind)
    this.reason = reason
  }
}
const unarmed = (reason: SensitiveDisclosureUnarmedReason): never => {
  throw new Unarmed(reason)
}

const toCodecPath = (path: DisclosureCodecPath): CodecPath =>
  path.map(step =>
    typeof step === 'number' ? { kind: 'index', index: step } : { kind: 'key', key: step },
  )

const sameRequest = (a: RecordedProveExchange, b: RecordedProveExchange): boolean =>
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

/** The ONE host string mint the plant's request carries (a date / boolean / enum mint is no secret draw). */
function plantedSecret(state: RoundState, plant: RecordedProveExchange) {
  const body = plant.requestBody ?? ''
  const carried = [...state.deltaMints.values()].filter(
    (m): m is Extract<HostDeltaMint, { readonly kind: 'string' }> =>
      m.kind === 'string' && body.includes(m.value),
  )
  const [mint] = carried
  if (mint === undefined) return unarmed({ kind: 'secret_mint_unbound' })
  if (carried.length > 1) return unarmed({ kind: 'secret_mint_ambiguous' })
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
  try {
    return { kind: 'bound', binding: await bindOrThrow(core, state, spec) }
  } catch (err) {
    if (!(err instanceof Unarmed)) throw err
    return { kind: 'unarmed', reason: err.reason }
  }
}

async function bindOrThrow(
  core: ProveHostCore,
  state: RoundState,
  spec: SensitiveDisclosureCausalSpec,
): Promise<SensitiveDisclosureBinding> {
  const at = (exchangeId: string): RecordedProveExchange =>
    state.exchanges.find(e => e.exchangeId === exchangeId) ??
    unarmed({ kind: 'arm_unrecorded', exchangeId })
  const probe = at(spec.mode === 'secret_mint' ? spec.exposure : spec.targets[0].exposure)
  const viewer = probe.actorPersona
  if (viewer === ANONYMOUS_PERSONA || !personaInfoOf(core, viewer).authenticated)
    unarmed({ kind: 'viewer_anonymous' })
  const anonAfter = (exposure: RecordedProveExchange, victim: RecordedProveExchange): string =>
    latestRecorded(
      state.exchanges,
      e => e.actorPersona === ANONYMOUS_PERSONA && e.seq > victim.seq && sameRequest(e, exposure),
    )?.exchangeId ?? unarmed({ kind: 'anon_control_missing', exposure: exposure.exchangeId })

  let victim: RecordedProveExchange
  let disclosure: CitedDisclosure
  switch (spec.mode) {
    case 'secret_mint': {
      const plant = at(spec.plant)
      at(spec.lowBefore)
      victim = plant
      disclosure = {
        kind: 'secret_mint',
        mint: plantedSecret(state, plant),
        plant: plant.exchangeId,
        lowBefore: spec.lowBefore,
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
    return unarmed({ kind: 'victim_tenancy_unattested', reason: victimTenancy.reason })
  if (victimTenancy.tenancy === 'cross_tenant') {
    if (spec.mode !== 'secret_mint') return unarmed({ kind: 'cross_tenant_projection_unowned' })
    return { boundary: await crossTenantBoundary(core, state, probe, victim), disclosure }
  }
  const tenant = personaInfoOf(core, viewer).tenant
  const order = settlementPersonaOrder({
    roleWitnesses: core.roleWitnesses,
    personaInfoOf: p => personaInfoOf(core, p),
  })
  const cite = { dimension: 'intra_tenant_role', probe: probe.exchangeId } as const
  // C108: an outranked peer's denial never arms a read: its mandatory actor scope twin is a refused READ of the object a
  // served WRITE probe addresses (`kernel/causal/visibility-entitlement.ts`), so the role custody is the projection.
  if (!order.outranks(victim.actorPersona, viewer, tenant))
    return unarmed({ kind: 'outranked_peer_denial_missing' })
  const pair = withheldPairOf(spec, at)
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
  }
}

/**
 * The `cross_tenant` boundary of a secret another tenant's principal planted (module doc): `victim_tenancy` on the plant
 * under the third-tenant broker's `peer_denied` control of the exposure's exact request after the plant.
 */
async function crossTenantBoundary(
  core: ProveHostCore,
  state: RoundState,
  probe: RecordedProveExchange,
  plant: RecordedProveExchange,
): Promise<SensitiveDisclosureBinding['boundary']> {
  const ownerTenantId = personaInfoOf(core, plant.actorPersona).tenant
  if (ownerTenantId === null || ownerTenantId === '')
    return unarmed({ kind: 'victim_tenancy_unattested', reason: 'missing_tenant' })
  const peer = await armThirdTenantDenialControl(core, state, {
    ownerTenantId,
    proberPersona: probe.actorPersona,
    probe,
    anchorSeq: plant.seq,
    recorded: state.exchanges,
  })
  if (!peer.ok) return unarmed({ kind: 'third_tenant_control_missing', reason: peer.reason })
  return {
    dimension: 'cross_tenant',
    probe: probe.exchangeId,
    control: { kind: 'peer_denied', ctrl: peer.exchangeId, tenancy: peer.tenancy },
    entitlement: { kind: 'victim_tenancy', victim: plant.exchangeId, tenancy: 'cross_tenant' },
  }
}

/** The served / withheld pair of one exact request: the first target's reads, or the tagged secret pair. */
function withheldPairOf(
  spec: SensitiveDisclosureCausalSpec,
  at: (exchangeId: string) => RecordedProveExchange,
): { readonly served: string; readonly withheld: string } {
  if (spec.mode === 'projection_differential') {
    const [first] = spec.targets
    return { served: first.privileged, withheld: first.lowBefore }
  }
  const pair = spec.withheldPair
  if (pair.kind === 'untagged') return unarmed({ kind: 'withheld_pair_untagged' })
  return { served: at(pair.served).exchangeId, withheld: at(pair.withheld).exchangeId }
}

/** The arms the boundary's custody cites (the third-tenant denial, the peer, or the served / withheld pair). */
function custodyIds(b: SensitiveDisclosureBinding['boundary']): readonly string[] {
  if (b.dimension === 'cross_tenant') return [b.control.ctrl, b.entitlement.victim]
  const c = b.control
  return c.kind === 'same_request_withheld'
    ? [c.served, c.withheld, b.entitlement.victim]
    : b.entitlement.kind === 'outranked_peer_denied'
      ? [...visibilityDenialArms(b.entitlement.peer).all, b.entitlement.actorScopeTwinDenial]
      : []
}

/** Every exchange id the binding cites. */
function citedIds(b: SensitiveDisclosureBinding): ReadonlySet<string> {
  const d = b.disclosure
  const effect =
    d.kind === 'secret_mint'
      ? [d.plant, d.lowBefore, d.exposure, d.anonControl]
      : d.targets.flatMap(t => [t.privileged, t.lowBefore, t.exposure, t.anonControl])
  // The `role_denied` control cites the same arm as the outranked peer.
  return new Set([b.boundary.probe, ...custodyIds(b.boundary), ...effect])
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
  const otherWrites = ledger
    .filter(x => !named.has(x.exchangeId) && !isBodilessReadMethod(x.method.toUpperCase()))
    .map(x => x.exchangeId)
  return {
    family: 'sensitive_disclosure',
    ledger,
    boundary: binding.boundary,
    disclosure: { ...binding.disclosure, otherWrites },
    premises: [],
  }
}
