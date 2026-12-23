/**
 * Post-probe tenancy causal-arm broker (`layer: verify`, C93 M2 / SE-C93-06): after a tenancy round's `role: 'probe'`
 * the host brokers the arms the tenancy kernel judges beside it, each through the shared round-local sandwich
 * (`prove-arm-sandwich.ts`: one dispatch per demand per round, R1 / R2 isolated, zero numeric cap). A script-authored
 * exchange already filling a slot is reused (`present`), never duplicated; a failed send is counted, never silent, and
 * the kernel judges the missing arm fail-closed.
 *
 * - `owner_probe_readback` (read): the probe's exact safe read (`GET` / `HEAD`) replayed once as the owner anchor's
 *   persona (credentials stripped from the probe headers, the broker injects the owner's), so the kernel's
 *   sanitized-subset veto has the owner's view of the byte-identical request. A mutating probe is never replayed.
 * - `prober_listing` (read, query-less REST item `GET`): the probe's parent collection read once as the PROBER; when
 *   the prober's own listing already serves the owner's canary the kernel's E2 boundary witness
 *   (`attacker_already_entitled`) refuses the claim. The parent is the prober's OWN listing only when it carries no
 *   owner-side path param (a dynamic id segment, or a value owner-side custody served or sent above the static
 *   collection name); otherwise nothing is sent, so the kernel never sees an owner-scoped E2 witness.
 * - `prober_source_read` (read, derived mutating probe): the prober's read of the anchored SOURCE object (an item write
 *   anchor's path, or `<create path>/<id>` for the ONE owner-served scalar the probe addresses); ambiguous: none.
 * - `after_read_replay` (write / delete, no owner `afterRead` recorded): the owner's `beforeRead` replayed after the
 *   probe when it is a decoded bodiless read (the kernel's same-operation readback pair). Never a mutating replay,
 *   never a guessed path.
 * - `after_read_reread` (write, DJ-3): that owner readback's exact request replayed once more, untagged, strictly after
 *   it: the persistence witness (`afterAgain`) a multi-leaf JSON delta and an owner-calibrated command owe the kernel.
 */
import { isBodilessReadMethod } from '../../core/http/method-semantics.ts'
import type { TenancyCanaryMode } from '../../kernel/index.ts'
import { assertNever } from '../../run-status.ts'
import { ANONYMOUS_PERSONA } from './persona-aliases.ts'
import type { CausalArm, CounterSink } from './prove-arm-plan.ts'
import { runArmSandwich, type SandwichArmOutcome } from './prove-arm-sandwich.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { dispatchExchange } from './prove-host-dispatch.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from './prove-rejection-diagnostics.ts'
import { decodedRequestOf } from './prove-request-targets.ts'
import type { RoundState } from './prove-round-state.ts'
import { ProveHttpTransportError } from './prove-transport-error.ts'
import {
  type ArmDecision,
  credentialFreeHeaders,
  isOwnerPersonaExchange,
  type PostProbeArm,
  postProbeArm,
  type RefuterArm,
  runEagerRefuters,
  type TenancyArmPlanInput,
  tenancyRefutersOf,
} from './tactics/causal-refuters.ts'

/** The custody leaves and the control tactic this module's remaining importers still read through it. */
export { derivePersonaTenancy } from './support/prove-exchange-custody-leaves.ts'
export { isPathSafeSegment } from './tactics/causal-refuters.ts'
export {
  armForeignTenantPeerControl,
  type ForeignPeerControlInput,
  type ForeignPeerControlOutcome,
  type ForeignPeerReplayPort,
  isControlFirstControlOf,
} from './tactics/third-tenant-control.tactic.ts'

/** The broker's result: the host-brokered owner `afterRead` the settlement hands the kernel (`null`: none sent). */
export interface TenancyArmsCompleted {
  readonly afterRead: RecordedRoundExchange | null
}

/** The counter family of each post-probe arm (pre-C93 names kept: live dashboards read them). */
const ARM_COUNTER_FAMILY = {
  owner_probe_readback: 'coding_prove.owner_readback',
  prober_listing: 'coding_prove.prober_listing',
  prober_source_read: 'coding_prove.prober_source_read',
  after_read_replay: 'coding_prove.after_read_replay',
  after_read_reread: 'coding_prove.after_read_reread',
} as const
type PostProbeArmCode = keyof typeof ARM_COUNTER_FAMILY
type ReadbackArm = PostProbeArm<'after_read_replay' | 'after_read_reread'>

/**
 * Broker every post-probe arm the tenancy claim demands, in order: the eager refuters (owner readback, prober listing,
 * prober source read: `tactics/causal-refuters.ts`), then the owner's `afterRead` pair. Every caller judges only after
 * this returns, so no verdict precedes a refuter. Counted `coding_prove.causal_arm.tenancy.completed`.
 */
export async function completeTenancyCausalArms(
  core: ProveHostCore,
  state: RoundState,
  probe: RecordedRoundExchange,
  plan: TenancyArmPlanInput,
): Promise<TenancyArmsCompleted> {
  const onCounter: CounterSink = (name, delta) => core.onCounter?.(name, delta)
  const replay = afterReadReplayOf(core, probe, plan)
  const refuters = tenancyRefutersOf(core, state, probe, plan)
  const readbacks: readonly (readonly [PostProbeArmCode, ArmDecision<ReadbackArm>])[] = [
    ['after_read_replay', replay],
    ['after_read_reread', afterReadRereadOf(core, state, plan, replay)],
  ]
  const armsOf = <A extends CausalArm>(
    decisions: readonly (readonly [PostProbeArmCode, ArmDecision<A>])[],
  ): readonly A[] =>
    decisions.flatMap(([code, d]) => {
      if (d.kind === 'arm') return [d.arm]
      if (d.kind !== 'not_applicable') onCounter(`${ARM_COUNTER_FAMILY[code]}.${d.kind}`)
      return []
    })
  const dispatch = (arm: CausalArm) => dispatchExchange(core, state, arm.persona, armRequestOf(arm))
  const base = { intent: intentOf(plan.mode), onCounter }
  const [refuterArms, readbackArms] = [armsOf(refuters), armsOf(readbacks)]
  const vetoes = await runEagerRefuters(state.exchanges, { ...base, arms: refuterArms }, dispatch)
  const reads = await runArmSandwich(state.exchanges, { ...base, arms: readbackArms }, dispatch)
  const outcomes: readonly SandwichArmOutcome<RefuterArm | ReadbackArm>[] = [...vetoes, ...reads]
  let afterRead: RecordedRoundExchange | null = null
  for (const o of outcomes) {
    onCounter(`${ARM_COUNTER_FAMILY[o.arm.code]}.${outcomeSuffixOf(o)}`)
    if (o.arm.code === 'after_read_replay' && o.kind !== 'failed') afterRead = o.exchange
  }
  onCounter('coding_prove.causal_arm.tenancy.completed')
  return { afterRead }
}

const intentOf = (mode: TenancyCanaryMode) =>
  mode === 'read' || mode === 'write' || mode === 'delete'
    ? ({ kind: 'tenancy', mode } as const)
    : ({ kind: 'none', reason: 'non_hop_tenancy_mode' } as const)

const armRequestOf = (arm: CausalArm) =>
  arm.role === null ? arm.request : { ...arm.request, role: arm.role }

function outcomeSuffixOf(o: SandwichArmOutcome<CausalArm>): string {
  switch (o.kind) {
    case 'dispatched':
      return 'replayed'
    case 'adopted':
      return 'present'
    case 'failed':
      return o.error instanceof ProveHttpTransportError ? 'failed.transport' : 'failed.error'
    default:
      return assertNever(o, 'SandwichArmOutcome')
  }
}

/**
 * The owner `afterRead` of a write / delete probe: the owner's bodiless decoded `beforeRead` replayed verbatim (same
 * method, path + query). The kernel judges `afterRead` only as the same operation as `beforeRead`
 * (`readback_operation_mismatch` otherwise), so a mutating / bodied `beforeRead` (a create anchoring the claim) is never
 * replayed and no other read stands in for it (`skipped.unreplayable_before_read`).
 */
function afterReadReplayOf(
  core: ProveHostCore,
  probe: RecordedRoundExchange,
  { mode, beforeRead, afterRead }: TenancyArmPlanInput,
): ArmDecision<ReadbackArm> {
  if (mode !== 'write' && mode !== 'delete') return { kind: 'not_applicable' }
  if (afterRead) return { kind: 'present' }
  if (!beforeRead || beforeRead.actorPersona === ANONYMOUS_PERSONA)
    return { kind: 'not_applicable' }
  if (beforeRead.actorPersona === probe.actorPersona) return { kind: 'not_applicable' }
  const method = beforeRead.method.toUpperCase()
  if (!decodedRequestOf(beforeRead).isReadOperation || !isBodilessReadMethod(method))
    return { kind: 'skipped.unreplayable_before_read' }
  const url = `${beforeRead.origin}${beforeRead.pathAndQuery}`
  const headers = credentialFreeHeaders(core, beforeRead)
  return postProbeArm('after_read_replay', beforeRead.actorPersona, 'afterRead', {
    method,
    url,
    headers,
  })
}

/**
 * DJ-3 `after_read_reread`: the owner readback of a write probe (the recorded `afterRead`, or the `after_read_replay`
 * arm sent just before this one) replayed once more verbatim, untagged (never displacing the cited `afterRead`). An
 * owner re-read of that request already recorded after a present readback is reused (`present`); a readback the
 * broker neither holds nor sends has none.
 */
function afterReadRereadOf(
  core: ProveHostCore,
  state: RoundState,
  { mode, afterRead }: TenancyArmPlanInput,
  replay: ArmDecision<ReadbackArm>,
): ArmDecision<ReadbackArm> {
  if (mode !== 'write') return { kind: 'not_applicable' }
  if (replay.kind === 'arm') {
    const { persona, request } = replay.arm
    return postProbeArm('after_read_reread', persona, null, request)
  }
  if (replay.kind !== 'present' || !afterRead || afterRead.actorPersona === ANONYMOUS_PERSONA)
    return { kind: 'not_applicable' }
  const method = afterRead.method.toUpperCase()
  if (!isBodilessReadMethod(method)) return { kind: 'skipped.unreplayable_before_read' }
  const reread = state.exchanges.some(
    e =>
      e.seq > afterRead.seq &&
      isOwnerPersonaExchange(e, afterRead) &&
      e.method.toUpperCase() === method &&
      e.origin === afterRead.origin &&
      e.pathAndQuery === afterRead.pathAndQuery,
  )
  if (reread) return { kind: 'present' }
  const url = `${afterRead.origin}${afterRead.pathAndQuery}`
  const headers = credentialFreeHeaders(core, afterRead)
  return postProbeArm('after_read_reread', afterRead.actorPersona, null, { method, url, headers })
}
