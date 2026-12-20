/**
 * `resource_scoped_rbac` variant of the `intra_tenant_rbac` route settlement (`layer: verify`, selection only; the
 * untouched C59 kernel judges): the wire-only asymmetric scoped order (`settleResourceScopedRbac`), fed the run's
 * prior-run grant epochs (host open order, each citing its grant exchange) and the script-bound privileged control
 * (`privilegedControl`, else `kovo.diff`'s `control` arm). `null` = not applicable: the caller falls through to the
 * tenant-wide settlement.
 *
 * The scoped settlement reads the live denial ledger minus every principal with an open grant epoch
 * (`epochFilteredRoleWitnesses`): a stale pre-grant denial never pairs against an unrestored grantee.
 */
import type { ProofScriptInput } from '../../../../core/ports/kovo-scan-runtime.ts'
import { isRoleDenialWitness } from '../../../inline/live-dynamic-role-premises-helpers.ts'
import { epochFilteredRoleWitnesses } from '../../prove-authz-peer-retarget.ts'
import { withAttestedCredential } from '../../prove-exchange-views.ts'
import { personaInfoOf, type ProveHostCore } from '../../prove-host-core.ts'
import { roundHostOrder } from '../../prove-host-order.ts'
import { priorRunGrantEpochFacts } from '../../prove-origin-state-epoch.ts'
import { roundQuiesceWindowOf } from '../../prove-quiet-window.ts'
import { boundPrivilegedControlOf } from '../../prove-rbac-settlement.ts'
import { withRejectFacts } from '../../prove-reject-facts-types.ts'
import type { RecordedProveExchange } from '../../prove-rejection-diagnostics.ts'
import { settleResourceScopedRbac } from '../../prove-resource-rbac-settlement.ts'
import { roundRoleSlotGap } from '../../prove-role-arity.ts'
import {
  inferPathTemplate,
  type RoundExecutionResult,
  type RoundState,
} from '../../prove-round-state.ts'
import { rejectedSettlement } from '../../prove-terminal-evidence.ts'
import { armPlannedAnonReplay } from '../../prove-neg-control-planner.ts'

/** Registered lattice code (reused: a host slot gap is never a refutation). */
const SLOT_GAP = 'missing_exchange'

/**
 * The epoch-filtered live ROLE denial witnesses on the probe's origin + tenant (tenant-global dominance / counter-cell
 * input): a `visibility_not_found` witness (per-user ownership 404) never orders the pair.
 */
export function liveWitnessesOf(core: ProveHostCore, probe: RecordedProveExchange) {
  const port = epochFilteredRoleWitnesses(core)
  if (port.kind !== 'bound' || !probe.actorTenant) return []
  return port
    .witnesses({ origin: probe.origin, tenant: probe.actorTenant })
    .filter(isRoleDenialWitness)
}

/** `resource_scoped_rbac`: the scoped settlement fed the run's grant ledger; `null` = not applicable (tenant-wide). */
export async function settleResourceScopedRound(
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
        inferPathTemplate(input, state.exchanges),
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
  await armPlannedAnonReplay(core, state, input, probe)
  const out = settleResourceScopedRbac({
    kernel: core.kernel,
    exchanges: [
      ...exchanges,
      ...state.exchanges.slice(exchanges.length).map(withAttestedCredential),
    ],
    probe,
    privControl,
    beforeRead: tag('beforeRead'),
    afterRead: tag('afterRead'),
    mutationMarker: state.canaries.find(c => c.kind === 'mutationCanary')?.plaintext,
    tenantGlobalWitnesses: liveWitnessesOf(core, probe),
    selfTokensOf: p => [personaInfoOf(core, p).id],
    quiesce: window => roundQuiesceWindowOf(core, state, window, 'write', 'rbac', []),
    priorRunGrantEpochs: priorRunGrantEpochFacts(core, probe.origin),
    hostOrder: id => roundHostOrder(state, id),
    onCounter: (name, delta) => core.onCounter?.(name, delta),
  })
  if (out.kind === 'settled') return out.result
  core.onCounter?.(`coding_prove.resource_rbac.not_applicable.${out.reason}`)
  return null
}
