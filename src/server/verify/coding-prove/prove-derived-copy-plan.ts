/**
 * C56-M7B `derived_copy` settlement input for `CodingProveHost` (`layer: verify`, selection only). The script names every
 * hop by `role:` tag; the host only resolves them against the round's recorded exchanges and the host mint ledger:
 *   - owner seed: the bound 128-bit `victimCanary` mint (never a baseline id) and its `victimSetup` exchange (O_b);
 *   - `probe`: principal_a's derivation (template / clone / fork / import) of O_b into its own O_a;
 *   - `afterRead`: principal_a's read of O_a; `attackerBaseline`: principal_a's canary-free prior read;
 *   - `control`: principal_a's direct read of O_b; anonymous exchanges: the O_b read and the derivation replay.
 * Every single-hop slot is the ONE exchange carrying its tag (two tags reject `ambiguous_witness_role`), so the plan is a
 * function of the round's exchange set, never of which concurrent hop completed first. A tagged request the script followed
 * through its own redirects is one hop ({@link redirectChainHop}).
 * The untouched kernel (`assessDerivedCopy`) judges tenancy, binding, ordering, controls and every veto.
 */
import { nextRedirectHop } from '../../boundary/egress/redirect-transition.ts'
import type { HostArmIdentity } from '../../core/ports/arm-identity-port.ts'
import type { WireAuthCustodyPlane } from '../../core/ports/kernel-host-ports.ts'
import { sessionEvidenceTagsOf, type SessionEvidenceTags } from '../../kernel/fact-graph/types.ts'
import type { TenancyCanaryExchange } from '../../kernel/index.ts'
import {
  assessTenantBoundaryRelation,
  UNATTESTED_TENANT_HIERARCHY,
} from '../../kernel/support/tenant-boundary-relation.ts'
import type { HostUniverseStamp } from '../../kernel/support/tenancy-third-party-reach.ts'
import { kernelOrderOf, toTenancyExchange } from './prove-exchange-views.ts'
import { recordedArmIdentityOf } from './prove-fact-exchange-views.ts'
import { evidenceFactLog, type ProveEvidenceBinding } from './prove-host-ports.ts'
import { roundHostOrder } from './prove-host-order.ts'
import { roundHopCredentialCustody, roundRunAxisStamps } from './prove-prior-run-grants.ts'
import { wireAuthCustodyPlane } from './prove-prior-run-custody.ts'
import { prgReadbackHintOf } from './prove-missing-owner-diagnostic.ts'
import { isSeedVictimMint } from './prove-mint-formats.ts'
import { credentialLineagesOf, prgSetupsOf, sameCredential } from './prove-redirect-create.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { attestedRedirectTarget, decodedRequestOf, stepOf } from './prove-request-targets.ts'
import type { RoundCredentialCustody } from './prove-round-credential-custody.ts'
import type { RoundState } from './prove-round-state.ts'
import { slotCallOf } from './prove-role-arity.ts'
import type { SecondaryFkSettlementPlan } from './prove-secondary-fk-settlement.ts'
import { armIdentityInSession, custodyInSession } from './prove-session-gap.ts'
import { bindOwnerCanary } from './support/owner-canary-binding.ts'
import { type ProveCanaryMint } from './support/prove-exchange-custody-leaves.ts'

/** EP-PROBE-ISO E5: a tenancy round kernel view bound for one settlement (`run-graph.ts` seam edge). */
export const ROUND_VIEW_PROJECTED = 'ep_probe_iso.round_view.projected'
/** EP-PROBE-ISO E6 (`vault_bound`) and its fail-closed siblings: the custody kinds the view stamped (once per view). */
export const roundViewCredentialCounter = (kind: RoundCredentialCustody['kind']) =>
  `ep_probe_iso.round_view.credential_${kind}` as const

/**
 * The round's kernel exchange view: C53 fact-log stamp and BH95 host event order on the run-wide axis `priorRunGrants`
 * share (C10V16-P0-3: fact-log `seq` + dispatch-ledger span), so cross-scope `before` compares one clock; each hop's
 * credential plane carries the custody its own run fact attests ({@link roundHopCredentialCustody}, EP-PROBE-ISO P0-2),
 * and each hop carries its broker wire-auth custody plane off the same fact (DJ-7 S2b: {@link wireAuthCustodyPlane}, so
 * sealed guest cookie atoms survive the run-wide settlement filter; an unrecorded hop or unbound log stays
 * `unprojected`, sealing unattested) and its sealed broker arm identity ({@link recordedArmIdentityOf},
 * systemic-e448186a86: the live arm reads what its KIS capsule replays, never the pre-W1 legacy marker). Counts
 * {@link ROUND_VIEW_PROJECTED} once, and each custody kind the view stamps once (bounded per settlement); each hop's
 * custody plane is read once per view. A hop voided by its persona's session end names nobody and keeps its session tags,
 * as in `roundFactExchanges`.
 */
export function roundKernelView(
  evidence: ProveEvidenceBinding,
  state: RoundState,
  onCounter: (name: string, delta?: number) => void,
): (
  ex: RecordedProveExchange,
) => TenancyCanaryExchange &
  HostUniverseStamp &
  SessionEvidenceTags & { readonly armIdentity: Readonly<HostArmIdentity> } {
  onCounter(ROUND_VIEW_PROJECTED)
  const stamped = new Set<RoundCredentialCustody['kind']>()
  const factLog = evidenceFactLog(evidence)
  const planes = new Map<string, WireAuthCustodyPlane>()
  const planeOf = (id: string): WireAuthCustodyPlane => {
    let plane = planes.get(id)
    if (plane === undefined) {
      plane = wireAuthCustodyPlane(factLog, factLog?.getExchange(id), onCounter)
      planes.set(id, plane)
    }
    return plane
  }
  return ex => {
    const custody = roundHopCredentialCustody(evidence, ex)
    if (!stamped.has(custody.kind)) {
      stamped.add(custody.kind)
      onCounter(roundViewCredentialCounter(custody.kind))
    }
    const stamps = roundRunAxisStamps(evidence, ex, roundHostOrder(state, ex.exchangeId))
    return {
      ...toTenancyExchange(ex, custody),
      ...kernelOrderOf({ kind: 'run_axis', stamps }, ex.exchangeId),
      wireAuthCustody: custodyInSession(ex, planeOf(ex.exchangeId)),
      armIdentity: armIdentityInSession(
        ex,
        recordedArmIdentityOf(factLog?.getExchange(ex.exchangeId)),
      ),
      ...sessionEvidenceTagsOf(ex),
    }
  }
}

/** Structured settlement rejection before the kernel runs (codes name the unbound hop). */
export interface DerivedCopyBindingRejection {
  readonly reasonCode:
    | 'missing_victim_canary'
    | 'missing_cross_tenant_probe'
    | 'missing_victim_setup_exchange'
    | 'missing_derived_readback'
    | 'ambiguous_witness_role'
  readonly hint: string
}

/** `next` is the request `prev`'s attested redirect asks for (RFC 9110 §15.4: target and method), on one credential. */
function followsRedirect(
  lineages: ReturnType<typeof credentialLineagesOf>,
  prev: RecordedProveExchange,
  next: RecordedProveExchange,
): boolean {
  const source = `${prev.origin}${prev.pathAndQuery}`
  const { status, responseHeaders: headers, headerCustody } = prev
  const target = attestedRedirectTarget({ status, headers, headerCustody }, source)
  if (target === null || !sameCredential(lineages, prev, next)) return false
  const hop = nextRedirectHop({
    ...{ url: new URL(source), method: prev.method.toUpperCase(), headers: new Headers(), status },
    location: target.href,
  })
  return (
    hop.kind === 'follow' &&
    next.method.toUpperCase() === hop.method &&
    `${next.origin}${next.pathAndQuery}` === `${target.origin}${target.pathname}${target.search}`
  )
}

/**
 * The hop that acted in one followed redirect chain: its last write (a `POST -> 303 -> GET` acts in the `POST`, a
 * `POST -> 307 -> POST` in the second one), else its final read. `undefined` unless `tagged` is one chain with no other
 * exchange of the round between its hops, each one following the one before ({@link followsRedirect}).
 */
function redirectChainHop(
  exchanges: readonly RecordedProveExchange[],
  tagged: readonly RecordedProveExchange[],
): RecordedProveExchange | undefined {
  const ordered = [...exchanges].sort((a, b) => a.seq - b.seq)
  const start = ordered.findIndex(e => tagged.includes(e))
  const chain = ordered.slice(start, start + tagged.length)
  const lineages = credentialLineagesOf(exchanges)
  const isChain = chain.every(
    (e, i) => tagged.includes(e) && (i === 0 || followsRedirect(lineages, chain[i - 1]!, e)),
  )
  if (!isChain) return undefined
  return chain.findLast(e => !decodedRequestOf(e).isReadOperation) ?? chain.at(-1)
}

/**
 * The ONE hop the script tagged `tag` (as `persona` when given): a round's exchanges are completion-ordered, so a
 * first-match pick would depend on which concurrent hop landed first. Two or more tagged hops are ambiguous (fail
 * closed) unless they are one followed redirect chain ({@link redirectChainHop}); none is `undefined`.
 */
function uniqueTagged(
  exchanges: readonly RecordedProveExchange[],
  tag: string,
  persona?: string,
): RecordedProveExchange | undefined | DerivedCopyBindingRejection {
  const tagged = exchanges.filter(
    e => e.roleTag === tag && (persona === undefined || e.actorPersona === persona),
  )
  if (tagged.length <= 1) return tagged[0]
  const acted = redirectChainHop(exchanges, tagged)
  if (acted !== undefined) return acted
  return {
    reasonCode: 'ambiguous_witness_role',
    hint:
      `derived_copy needs exactly ONE ${tag} exchange${persona ? ` as ${persona}` : ''} ` +
      `(got ${tagged.length}); send one decisive step with ${slotCallOf(tag)} and leave the others unmarked.`,
  }
}

const isRejection = (
  v: RecordedProveExchange | DerivedCopyBindingRejection | undefined,
): v is DerivedCopyBindingRejection => v !== undefined && 'reasonCode' in v

/**
 * No exchange of the round binds the owner seed: a redirect create nothing read back is a setup still missing its
 * readback; a seed sent any other way names those steps; an unsent or unminted seed asks for the create itself.
 */
function unboundSeedRejection(
  exchanges: readonly RecordedProveExchange[],
  canaries: readonly ProveCanaryMint[],
): DerivedCopyBindingRejection {
  const seeds = canaries.filter(isSeedVictimMint)
  const redirected = [...new Set(seeds.flatMap(m => prgSetupsOf(exchanges, m)))]
  const stepsOf = (at: readonly RecordedProveExchange[]) =>
    at.map(e => stepOf(exchanges, e)).join(', ')
  if (redirected.length > 0) {
    return {
      reasonCode: 'missing_victim_setup_exchange',
      hint:
        `The create of O_b (${stepsOf(redirected)}) answered with a redirect, and no readback proved it: ` +
        prgReadbackHintOf(redirected, exchanges, seeds),
    }
  }
  const sends = exchanges.filter(e => seeds.some(m => e.usedHandles.includes(m.handle)))
  const sent =
    sends.length > 0
      ? `The victimCanary was sent at ${stepsOf(sends)}, but none of these is an accepted principal_b create ` +
        '(2xx, logged in, with a tenant; a 202 also needs an owner readback returning the canary before the probe). '
      : ''
  return {
    reasonCode: 'missing_victim_canary',
    hint: `${sent}Seed O_b as principal_b with kovo.mint('victimCanary') in the create body, sent inside kovo.setup(fn).`,
  }
}

/** Resolve the `derived_copy` role tags to the claim's hops, or a fail-closed rejection. */
export function planDerivedCopySettlement(args: {
  readonly exchanges: readonly RecordedProveExchange[]
  readonly canaries: readonly ProveCanaryMint[]
}): SecondaryFkSettlementPlan | DerivedCopyBindingRejection {
  const { exchanges, canaries } = args
  const seed = bindOwnerCanary(canaries, exchanges)
  if (!seed?.ownerTenant || !seed.mintedInExchangeId)
    return unboundSeedRejection(exchanges, canaries)
  const probe = uniqueTagged(exchanges, 'probe')
  if (isRejection(probe)) return probe
  // DJ6-S3 / DJ6-G11: the kernel's own tenant boundary relation (owner = the seed mint's principal), from host-attested
  // actor facts only (the same rule `prove-tenancy-kernel-input.ts` stamps `peerIsolation` with): a cross-tenant pair,
  // or an equal non-elevated same-tenant peer the kernel settles on its own refused direct-read control.
  const relation =
    probe && probe.credentialFingerprint !== null
      ? assessTenantBoundaryRelation(
          {
            actorPersona: seed.ownerPersona ?? null,
            actorTenant: seed.ownerTenant,
            actorRole: seed.ownerRole ?? null,
          },
          probe,
          { sameTenantPeer: 'claimed' },
          // Owner / probe selection only: the standing settlement judges the ancestor veto over the host's hierarchy.
          UNATTESTED_TENANT_HIERARCHY,
        )
      : null
  if (
    !probe ||
    !relation ||
    (relation.kind !== 'cross_tenant' && relation.kind !== 'same_tenant_peer')
  ) {
    return {
      reasonCode: 'missing_cross_tenant_probe',
      hint:
        "Send principal_a's template / clone / fork / import of O_b as the probe, inside " +
        'kovo.probe(fn); principal_a is another tenant, or an equal-rank teammate of principal_b.',
    }
  }
  const anchor = exchanges.find(e => e.exchangeId === seed.mintedInExchangeId)
  if (!anchor) {
    return {
      reasonCode: 'missing_victim_setup_exchange',
      hint:
        'The victimCanary belongs to a create this round did not record: send the principal_b create of O_b in this ' +
        'round, inside kovo.setup(fn).',
    }
  }
  const afterRead = uniqueTagged(exchanges, 'afterRead', probe.actorPersona)
  if (isRejection(afterRead)) return afterRead
  if (!afterRead) {
    return {
      reasonCode: 'missing_derived_readback',
      hint:
        "Read principal_a's derived O_a back after the probe: kovo.control('afterRead', fn); before it, send principal_a's " +
        'direct GET of O_b (kovo.control(fn)), and also an anonymous GET of O_b.',
    }
  }
  return { probe, owner: anchor, afterRead, victimCanary: seed.plaintext }
}
