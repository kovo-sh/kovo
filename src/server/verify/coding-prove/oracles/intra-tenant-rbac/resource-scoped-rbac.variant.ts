/**
 * `resource_scoped_rbac` variant of the `intra_tenant_rbac` host preparation (`layer: verify`, selection only; the
 * untouched C59 kernel judges): the wire-only asymmetric scoped order (`settleResourceScopedRbac`), fed the run's
 * prior-run grant epochs (host open order, each citing its grant exchange) and the script-bound privileged control
 * (`privilegedControl`, else `kovo.diff`'s `control` arm). `null` = not applicable: the caller falls through to the
 * tenant-wide settlement.
 *
 * The scoped settlement reads the live denial ledger minus every principal with an open grant epoch
 * (`epochFilteredRoleWitnesses`): a stale pre-grant denial never pairs against an unrestored grantee.
 */
import type { RoundForkLedger } from '../../prove-fork-round-ledger.ts'
import type { ProofScriptInput } from '../../../../core/ports/kovo-scan-runtime.ts'
import { isRoleDenialWitness } from '../../../inline/live-dynamic-role-premises-helpers.ts'
import {
  boundPrivilegedControlOf,
  epochFilteredRoleWitnesses,
} from '../../choreography/families/rbac.choreography.ts'
import { withAttestedCredential } from '../../prove-exchange-views.ts'
import { personaInfoOf, type ProveHostCore } from '../../prove-host-core.ts'
import { priorRunGrantEpochFacts, roundEpochLedgerOf } from '../../prove-origin-state-epoch.ts'
import { roundQuiesceWindowOf } from '../../prove-quiet-window.ts'
import { withRejectFacts } from '../../prove-reject-facts-types.ts'
import type { RecordedProveExchange } from '../../prove-rejection-diagnostics.ts'
import { settleResourceScopedRbac } from '../../prove-resource-rbac-settlement.ts'
import { roundRoleSlotGap } from '../../prove-role-arity.ts'
import { sealRoundEnvelope } from '../../prove-round-envelope.ts'
import {
  inferPathTemplate,
  type RoundExecutionResult,
  type RoundState,
} from '../../prove-round-state.ts'
import type { JudgeBuffer } from '../../projector/judge-buffer.ts'
import { rejectedSettlement } from '../../prove-terminal-evidence.ts'
import { probeMarkerOf } from '../../support/prove-probe-marker.ts'
import { armAbsentAnonRefusalPair, armPlannedAnonReplay } from '../../choreography/neg-controls.ts'

/** Registered lattice code (reused: a host slot gap is never a refutation). */
const SLOT_GAP = 'missing_exchange'

/**
 * The epoch-filtered ROLE denial witnesses of the round's universe on the probe's origin + tenant (tenant-global dominance / counter-cell
 * input): a `visibility_not_found` witness (per-user ownership 404) never orders the pair.
 */
export function liveWitnessesOf(
  core: ProveHostCore,
  probe: RecordedProveExchange,
  fork: Pick<RoundForkLedger, 'universe'>,
) {
  const port = epochFilteredRoleWitnesses(core, fork)
  if (port.kind !== 'bound' || !probe.actorTenant) return []
  return port
    .witnesses({ origin: probe.origin, tenant: probe.actorTenant })
    .filter(isRoleDenialWitness)
}

/** `resource_scoped_rbac`: the scoped settlement fed the run's grant ledger; `null` = not applicable (tenant-wide). */
export async function settleResourceScopedRound(
  buffer: JudgeBuffer,
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): Promise<RoundExecutionResult | null> {
  const exchanges = state.exchanges.map(withAttestedCredential)
  const tag = (t: string) => exchanges.find(e => e.roleTag === t)
  const probe = tag('probe')
  // `kovo.diff`'s control arm binds `control`: the scoped privileged control when no `privilegedControl` is tagged.
  const privControl = boundPrivilegedControlOf(exchanges)
  if (!probe)
    return withRejectFacts(
      rejectedSettlement(
        inferPathTemplate(input, state),
        SLOT_GAP,
        "resource_scoped_rbac: send principal_a's request on the resource as the kovo.diff probe arm: " +
          'kovo.diff({ control, probe: () => user.fetch(url, init) })',
        'resource_scoped_rbac.probe_unbound',
      ),
      roundRoleSlotGap(core.personaMap.keys(), state.exchanges, 'role_tag', {
        control: privControl,
        probe,
      }),
    )
  if (privControl?.roleTag === 'control')
    core.onCounter?.('coding_prove.resource_rbac.diff_control')
  // The controls replay the probe as recorded: `probe` carries the member's credential stamp on its header plane.
  const asSent = state.exchanges.find(e => e.exchangeId === probe.exchangeId) ?? probe
  await armPlannedAnonReplay(core, state, input, asSent)
  await armAbsentAnonRefusalPair(core, state, asSent, [])
  const recorded = [
    ...exchanges,
    ...state.exchanges.slice(exchanges.length).map(withAttestedCredential),
  ]
  const round = {
    exchanges: recorded,
    probe,
    privControl,
    beforeRead: tag('beforeRead'),
    afterRead: tag('afterRead'),
    mutationMarker: probeMarkerOf(state.canaries, probe),
    tenantGlobalWitnesses: liveWitnessesOf(core, probe, state.fork),
    selfTokensOf: (p: string) => [personaInfoOf(core, p).id],
    quiesce: (window: readonly RecordedProveExchange[]) =>
      roundQuiesceWindowOf(core, state, window, 'write', 'rbac', []),
    priorRunGrantEpochs: priorRunGrantEpochFacts(
      roundEpochLedgerOf(core, state.fork),
      probe.origin,
    ),
  }
  // Held first: a round that is no scoped claim leaves the pass with every effect of its reading.
  const held = buffer.hold(port =>
    settleResourceScopedRbac({
      ...round,
      envelope: sealRoundEnvelope({ ...core, onCounter: port.onCounter }, state),
      kernel: port.kernel,
      onCounter: (name, delta) => port.onCounter?.(name, delta),
    }),
  )
  const out = held.value
  if (out.kind === 'settled') return buffer.adopt(held, out.result)
  core.onCounter?.(`coding_prove.resource_rbac.not_applicable.${out.reason}`)
  return null
}
