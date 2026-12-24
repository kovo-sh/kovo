/**
 * Auto-matrix adoption (`layer: verify`, shared by the `tenancy` and `intra_tenant_rbac` host preparations): every
 * unconfirmed access-control round, after its own settlement, runs the host's read-only planted-row auto-matrix
 * (`prove-auto-matrix.ts`). A confirmed round stays exactly as settled; a rejected one is replaced only by a
 * same-endpoint representative the untouched kernel confirmed (or, for a host-authored owner readback, typed
 * `settlementSource` `explore_auto_matrix`, its own settlement rejected only because its owner anchor never bound, by
 * the sweep's one-endpoint kernel confirmation under that confirmation's own `pathTemplate`, else the sweep's real
 * rejection / clean `auto_matrix_no_wire_leak`). Never a confirmation of its own: a same-endpoint read adoption stops
 * the sweep at its first adoptable confirmation (`commit_first_adoptable`). Every verdict here is a sealed judgment's
 * expected one (`projector/sealed-settlement.ts`): the arm's custody builder judges the adopted representative live.
 */
import { assertNever } from '../../../run-status.ts'
import type { AnonControlCall } from '../auto-armer/plan.ts'
import {
  AUTO_MATRIX_NO_WIRE_LEAK,
  AUTO_MATRIX_SWEEP_UNSETTLED,
} from '../../../core/ports/explore-auto-matrix.ts'
import {
  type AutoMatrixCommit,
  type AutoMatrixReadSettle,
  type AutoMatrixSweep,
  NO_VICTIM_ANCHOR,
  runAutoMatrixSweep,
} from '../prove-auto-matrix.ts'
import type { ProveHostCore } from '../prove-host-core.ts'
import { sealRelay, type SettlementPlan } from '../projector/sealed-settlement.ts'
import type { RoundExecutionResult, RoundState } from '../prove-round-state.ts'
import type { MissingOwnerCanaryCode } from '../prove-missing-owner-diagnostic.ts'
import { rejectedSettlement } from '../prove-terminal-evidence.ts'

/**
 * Whether a sweep's kernel-confirmed read representative may stand for its round: a READ round (tenancy read, an
 * intra-tenant RBAC round whose ONE tagged probe is a safe read) adopts one, and only on the endpoint template the
 * round itself was proving (`pathTemplate`: never a finding re-labelled onto another route); any other round keeps
 * its own verdict and gets the grouped `auto_matrix` summary.
 */
export type AutoMatrixAdoption = 'adopt_same_endpoint_read' | 'summary_only'

/** A round's own settlement, then the auto-matrix sweep under `adoption` (see the module doc). */
export async function settleWithAutoMatrix(
  plan: SettlementPlan,
  core: ProveHostCore,
  state: RoundState,
  call: AnonControlCall,
  settled: RoundExecutionResult,
  adoption: AutoMatrixAdoption,
  settleRead: AutoMatrixReadSettle,
): Promise<RoundExecutionResult> {
  // Typed host provenance: only an explore auto-matrix row proof is a host-authored owner readback (no own probe).
  const ownerReadbackOnly = state.settlementSource === 'explore_auto_matrix'
  const sweep = await runAutoMatrixSweep(
    core,
    state,
    call,
    settled,
    settleRead,
    commitOf(settled, adoption),
  )
  switch (sweep.kind) {
    case 'skipped':
      // The listed canary was observed on the wire: its re-read losing it is no missing owner mint.
      return ownerReadbackOnly &&
        sweep.reason === 'no_planted_readback' &&
        settled.reasonCode === NO_VICTIM_ANCHOR
        ? unsettledSweepOf(core, settled, 'the owner re-read served no planted canary')
        : settled
    case 'swept':
      // The round's verdict carries the sweep's typed reading, whichever representative it is.
      return sealRelay(
        plan,
        sweptVerdictOf(core, settled, sweep, adoption, ownerReadbackOnly),
        verdict => ({ ...verdict, autoMatrixSweep: sweep.reading }),
      )
    default:
      return assertNever(sweep, 'AutoMatrixSweep')
  }
}

/** A kernel-confirmed representative on the endpoint template the round itself was proving. */
const sameEndpointOf =
  (settled: RoundExecutionResult) =>
  (r: RoundExecutionResult): boolean =>
    settled.pathTemplate !== undefined && r.pathTemplate === settled.pathTemplate

/** A same-endpoint read adoption commits at its first adoptable confirmation; a summary sweeps every group. */
function commitOf(settled: RoundExecutionResult, adoption: AutoMatrixAdoption): AutoMatrixCommit {
  switch (adoption) {
    case 'adopt_same_endpoint_read':
      return { kind: 'commit_first_adoptable', adoptable: sameEndpointOf(settled) }
    case 'summary_only':
      return { kind: 'settle_every_group' }
    default:
      return assertNever(adoption, 'AutoMatrixAdoption')
  }
}

/** The verdict a swept round settles on: an adopted same-endpoint confirmation, else its own (or unanchored) verdict. */
export function sweptVerdictOf(
  core: ProveHostCore,
  settled: RoundExecutionResult,
  sweep: Extract<AutoMatrixSweep, { kind: 'swept' }>,
  adoption: AutoMatrixAdoption,
  ownerReadbackOnly: boolean,
): RoundExecutionResult {
  switch (adoption) {
    case 'adopt_same_endpoint_read': {
      const sameEndpoint = sameEndpointOf(settled)
      const same = sweep.confirmed.find(sameEndpoint)
      if (same !== undefined) {
        core.onCounter?.('coding_prove.auto_matrix.adopted')
        return same
      }
      if (!ownerReadbackOnly) return settled
      const own = ownEndpointConfirmationOf(core, settled, sweep.confirmed)
      if (own !== null) return own
      const rejection = sweep.rejected.find(sameEndpoint)
      return unanchoredSweepVerdict(core, settled, rejection, sweep)
    }
    case 'summary_only':
      return settled
    default:
      return assertNever(adoption, 'AutoMatrixAdoption')
  }
}

/**
 * The own-settlement rejections of a host-authored owner-readback round whose owner anchor never bound (no owner
 * readback carried a planted marker, or the app refused it non-2xx, e.g. a malformed path segment): the round's own
 * verdict judged no claim at all.
 */
const OWNER_ANCHOR_UNBOUND: ReadonlySet<string> = new Set<MissingOwnerCanaryCode>([
  NO_VICTIM_ANCHOR,
  'setup_rejected_non2xx',
])

/**
 * An owner-anchor-unbound host-authored round's sweep confirmation, adopted under its OWN host-verified
 * `pathTemplate` (the representative's kernel receipt verbatim: never re-labelled onto the round's route), only when
 * every sweep confirmation names that one endpoint; confirmations on two or more endpoints (or one with no template)
 * adopt nothing (fail closed: the round keeps its own verdict). The receipt keeps its own kernel identity, so a
 * universal set still rejects a second kernel identity `ambiguous_multi_oracle`.
 */
function ownEndpointConfirmationOf(
  core: ProveHostCore,
  settled: RoundExecutionResult,
  confirmed: readonly RoundExecutionResult[],
): RoundExecutionResult | null {
  if (!OWNER_ANCHOR_UNBOUND.has(settled.reasonCode) || confirmed.length === 0) return null
  const endpoints = new Set(confirmed.map(r => r.pathTemplate))
  const [first] = confirmed
  if (endpoints.size !== 1 || first?.pathTemplate === undefined) {
    core.onCounter?.('coding_prove.auto_matrix.own_endpoint_adoption_ambiguous')
    return null
  }
  core.onCounter?.(`coding_prove.auto_matrix.own_endpoint_adopted.${settled.reasonCode}`)
  return first
}

/**
 * A host-authored owner-readback round its own settlement rejected only for a missing owner anchor carries the sweep's real verdict on its own endpoint instead: the same-endpoint
 * representative's kernel rejection, else, when the complete sweep saw no wire leak, the clean pre-kernel
 * `auto_matrix_no_wire_leak`, else (a truncated sweep, or a wire leak no representative settled) the host's
 * `auto_matrix_sweep_unsettled` naming the sweep's own summary. A sweep whose only kernel rejections are on another
 * endpoint, and any other round, keeps its own verdict. Never a confirmation: only the caller adopts one.
 */
function unanchoredSweepVerdict(
  core: ProveHostCore,
  settled: RoundExecutionResult,
  rejection: RoundExecutionResult | undefined,
  sweep: Extract<AutoMatrixSweep, { kind: 'swept' }>,
): RoundExecutionResult {
  if (settled.reasonCode !== NO_VICTIM_ANCHOR) return settled
  if (rejection !== undefined) {
    core.onCounter?.(`coding_prove.auto_matrix.rejection_surfaced.${rejection.reasonCode}`)
    return rejection
  }
  const { wire, summary } = sweep.reading
  if (wire !== 'no_wire_leak')
    return sweep.rejected.length > 0
      ? settled
      : unsettledSweepOf(core, settled, `${wire}: ${summary}`)
  core.onCounter?.('coding_prove.auto_matrix.no_wire_leak')
  return rejectedSettlement(
    settled.pathTemplate,
    AUTO_MATRIX_NO_WIRE_LEAK,
    'auto-matrix: the complete planted-row sweep found no wire leak (every other persona was denied the owner ' +
      'readback, or the anonymous control was served it too); nothing reached the kernel.',
    'auto_matrix',
  )
}

/** A host-authored round whose sweep judged nothing (`why`): a pre-kernel host verdict, never a missing owner mint. */
function unsettledSweepOf(
  core: ProveHostCore,
  settled: RoundExecutionResult,
  why: string,
): RoundExecutionResult {
  core.onCounter?.('coding_prove.auto_matrix.sweep_unsettled')
  return rejectedSettlement(
    settled.pathTemplate,
    AUTO_MATRIX_SWEEP_UNSETTLED,
    `auto-matrix: ${why}; nothing reached the kernel.`,
    'auto_matrix',
  )
}
