/**
 * Auto-matrix adoption (`layer: verify`, shared by the `tenancy` and `intra_tenant_rbac` route settlements): every
 * unconfirmed access-control round, after its own settlement, runs the host's read-only planted-row auto-matrix
 * (`prove-auto-matrix.ts`). A confirmed round stays exactly as settled; a rejected one is replaced only by a
 * same-endpoint representative the untouched kernel confirmed (or, for a host-authored owner readback, by the sweep's
 * real rejection / clean `auto_matrix_no_wire_leak`). Never a confirmation of its own.
 */
import { assertNever } from '../../../run-status.ts'
import type { AnonControlCall } from '../auto-armer/plan.ts'
import {
  type AutoMatrixReadSettle,
  type AutoMatrixSweep,
  runAutoMatrixSweep,
} from '../prove-auto-matrix.ts'
import { AUTO_MATRIX_NO_WIRE_LEAK } from '../prove-explore-auto-matrix.ts'
import type { ProveHostCore } from '../prove-host-core.ts'
import type { RoundExecutionResult, RoundState } from '../prove-round-state.ts'
import type { MissingVictimCanaryCode } from '../prove-tenant-choreography.ts'
import { rejectedSettlement } from '../prove-terminal-evidence.ts'

/**
 * Whether a sweep's kernel-confirmed read representative may stand for its round: a READ round (tenancy read, an
 * intra-tenant RBAC round whose ONE tagged probe is a safe read) adopts one, and only on the endpoint template the
 * round itself was proving (`pathTemplate`: never a finding re-labelled onto another route); any other round keeps
 * its own verdict and gets the grouped `auto_matrix` summary.
 */
export type AutoMatrixAdoption = 'adopt_same_endpoint_read' | 'summary_only'

/** The tenancy reject of a round no victim anchor bound (`missingVictimCanaryDiagnostic`). */
const NO_VICTIM_ANCHOR = 'missing_host_victim_canary' satisfies MissingVictimCanaryCode

/** A round's own settlement, then the auto-matrix sweep under `adoption` (see the module doc). */
export async function settleWithAutoMatrix(
  core: ProveHostCore,
  state: RoundState,
  call: AnonControlCall,
  settled: RoundExecutionResult,
  adoption: AutoMatrixAdoption,
  settleRead: AutoMatrixReadSettle,
): Promise<RoundExecutionResult> {
  // Read before the sweep appends its own cells: only a host-authored owner readback has no probe of its own.
  const ownerReadbackOnly = isOwnerReadbackOnly(state)
  const sweep = await runAutoMatrixSweep(core, state, call, settled, settleRead)
  switch (sweep.kind) {
    case 'skipped':
      return settled
    case 'swept':
      // The round's verdict carries the sweep's typed reading, whichever representative it is.
      return {
        ...sweptVerdictOf(core, settled, sweep, adoption, ownerReadbackOnly),
        autoMatrixSweep: sweep.reading,
      }
    default:
      return assertNever(sweep, 'AutoMatrixSweep')
  }
}

/** The verdict a swept round settles on: an adopted same-endpoint confirmation, else its own (or unanchored) verdict. */
function sweptVerdictOf(
  core: ProveHostCore,
  settled: RoundExecutionResult,
  sweep: Extract<AutoMatrixSweep, { kind: 'swept' }>,
  adoption: AutoMatrixAdoption,
  ownerReadbackOnly: boolean,
): RoundExecutionResult {
  switch (adoption) {
    case 'adopt_same_endpoint_read': {
      const sameEndpoint = (r: RoundExecutionResult) =>
        settled.pathTemplate !== undefined && r.pathTemplate === settled.pathTemplate
      const same = sweep.confirmed.find(sameEndpoint)
      if (same !== undefined) {
        core.onCounter?.('coding_prove.auto_matrix.adopted')
        return same
      }
      if (!ownerReadbackOnly) return settled
      const rejection = sweep.rejected.find(sameEndpoint)
      return unanchoredSweepVerdict(core, settled, rejection, sweep.reading.wire)
    }
    case 'summary_only':
      return settled
    default:
      return assertNever(adoption, 'AutoMatrixAdoption')
  }
}

/**
 * Whether the round is a host-authored owner readback (`prove-explore-auto-matrix.ts` `proofInputOf`): every exchange is
 * a `victimSetup` read, so it has no probe of its own. A round with any probe (tagged or untagged) keeps its own verdict:
 * its `missing_host_victim_canary` is a real anchor failure (e.g. a prober-written marker), never a sweep artefact.
 */
function isOwnerReadbackOnly(state: RoundState): boolean {
  return state.exchanges.length > 0 && state.exchanges.every(e => e.roleTag === 'victimSetup')
}

/**
 * A host-authored owner-readback round its own settlement rejected only for a missing victim anchor (no probe of
 * its own) carries the sweep's real verdict instead: the same-endpoint representative's kernel rejection, else, when
 * the complete sweep saw no wire leak, the clean pre-kernel `auto_matrix_no_wire_leak`. Any other round (or an
 * inconclusive / unsettled-leak sweep) keeps its own verdict. Never a confirmation: only the caller adopts one.
 */
function unanchoredSweepVerdict(
  core: ProveHostCore,
  settled: RoundExecutionResult,
  rejection: RoundExecutionResult | undefined,
  wire: Extract<AutoMatrixSweep, { kind: 'swept' }>['reading']['wire'],
): RoundExecutionResult {
  if (settled.reasonCode !== NO_VICTIM_ANCHOR) return settled
  if (rejection !== undefined) {
    core.onCounter?.(`coding_prove.auto_matrix.rejection_surfaced.${rejection.reasonCode}`)
    return rejection
  }
  if (wire !== 'no_wire_leak') return settled
  core.onCounter?.('coding_prove.auto_matrix.no_wire_leak')
  return rejectedSettlement(
    settled.pathTemplate,
    AUTO_MATRIX_NO_WIRE_LEAK,
    'auto-matrix: the complete planted-row sweep found no wire leak (every other persona was denied the owner ' +
      'readback, or the anonymous control was served it too); nothing reached the kernel.',
    'auto_matrix',
  )
}
