/**
 * PGT2-K4: the `tenancy_aggregate_count` prove route (`layer: verify`, host-only). A reader panel (the prober, a
 * persona of the owner tenant and a persona of a third, control tenant) repeats ONE read (role `countRead`: each
 * reader's baseline, at least one null re-read, and a re-read after every owner write) while a disjoint-tenant
 * owner plants `>= 2` entities (role `plant`, each carrying its own `kovo.mint('victimCanary')`) and then deletes `>= 1`
 * (role `unplant`, followed by a re-read). The host binds only custody, then relays the untouched kernel
 * `evaluateAggregateCountWitness` verdict verbatim. The kernel never confirms (no round proves its plants private to the
 * owner tenant: R3-05 `r305-aggregate-count-public-visibility-plant-fp`), so a round passing every wire check settles
 * `aggregate_count_plant_privacy_unproven`:
 *  - the timeline is the round's `countRead` / `plant` / `unplant` arms in recorded order (the kernel proves host order
 *    by spans);
 *  - every arm's span is the round's host send / completion stamps; tenancy is host persona custody; its wire is the
 *    raw recorded row (`roundFactOf`), which the kernel reads only through its sealed custody view;
 *  - each plant's canary is the ONE host owner mint its wire request used (never a model-supplied value);
 *  - the anonymous control is the host-recorded anonymous replay of the last read (dispatched here when absent);
 *  - `otherWrites` is every other mutating exchange of the round (`isNonMutatingHop`: a GraphQL `query` POST reads);
 *    the origin window is the broker's quiesce proof.
 * The host never judges a status, a body or a leaf. Every producer miss is a typed host reject.
 */
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import {
  evaluateAggregateCountWitness,
  type AggregateCountExchange,
  type AggregateCountPrincipal,
  type AggregateCountStep,
} from '../../kernel/oracles/tenancy-count-delta-witness.ts'
import { hostSpanOf } from '../../kernel/support/host-order.ts'
import { stampOperation } from '../../protocol/operation-stamp.ts'
import { ANONYMOUS_PERSONA } from './persona-aliases.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { roundFactOf } from './prove-exchange-views.ts'
import { roundHostOrder } from './prove-host-order.ts'
import { isNonMutatingHop } from './prove-prior-run-grants.ts'
import { roundQuiesceWindowOf } from './prove-quiet-window.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import {
  inferPathTemplate,
  type RoundExecutionResult,
  type RoundState,
} from './prove-round-state.ts'
import { rejectedSettlement } from './prove-terminal-evidence.ts'
import { armPlannedAnonReplay } from './prove-neg-control-planner.ts'

const READ_ROLE = 'countRead'
const PLANT_ROLE = 'plant'
const UNPLANT_ROLE = 'unplant'
const WITNESS_ROLES: ReadonlySet<string | null | undefined> = new Set([
  READ_ROLE,
  PLANT_ROLE,
  UNPLANT_ROLE,
])

type Bound<T> =
  | { readonly ok: true; readonly value: T }
  | { readonly ok: false; readonly code: string; readonly hint: string }
const gap = (code: string, hint: string): Bound<never> => ({
  ok: false,
  code,
  hint,
})

function principalOf(ex: RecordedProveExchange): Bound<AggregateCountPrincipal> {
  if (ex.actorPersona === ANONYMOUS_PERSONA) return { ok: true, value: { kind: 'anonymous' } }
  if (ex.actorTenant === null)
    return gap(
      'aggregate_count_persona_untenanted',
      `persona ${ex.actorPersona} has no host tenant; use tenant-scoped personas`,
    )
  return {
    ok: true,
    value: { kind: 'persona', personaId: ex.actorPersona, tenantId: ex.actorTenant },
  }
}

function kernelExchange(
  state: RoundState,
  ex: RecordedProveExchange,
): Bound<AggregateCountExchange> {
  const principal = principalOf(ex)
  if (!principal.ok) return principal
  const order = roundHostOrder(state, ex.exchangeId)
  return {
    ok: true,
    value: {
      span: hostSpanOf(order.sentOrder, order.doneOrder),
      principal: principal.value,
      wire: roundFactOf(ex, order),
    },
  }
}

/** The ONE host owner mint (default seed or formatted secret) a plant's wire request used (none or several: unbound). */
function plantCanaryOf(state: RoundState, plant: RecordedProveExchange): Bound<string> {
  const used = state.canaries.filter(
    c => c.kind === 'victimCanary' && plant.usedHandles.includes(c.handle),
  )
  if (used.length !== 1)
    return gap(
      'aggregate_count_plant_canary_missing',
      `each plant carries exactly one kovo.mint('victimCanary') (got ${used.length})`,
    )
  return { ok: true, value: used[0]!.plaintext }
}

function timelineOf(
  state: RoundState,
  arms: readonly RecordedProveExchange[],
): Bound<AggregateCountStep[]> {
  const steps: AggregateCountStep[] = []
  for (const ex of arms) {
    const exchange = kernelExchange(state, ex)
    if (!exchange.ok) return exchange
    if (ex.roleTag === READ_ROLE) {
      steps.push({ kind: 'read', exchange: exchange.value })
      continue
    }
    if (ex.roleTag === UNPLANT_ROLE) {
      steps.push({ kind: 'unplant', exchange: exchange.value })
      continue
    }
    const canary = plantCanaryOf(state, ex)
    if (!canary.ok) return canary
    steps.push({ kind: 'plant', exchange: exchange.value, canary: canary.value })
  }
  return { ok: true, value: steps }
}

/** Host Operation IR stamp of an exchange's resolved wire request (a GraphQL `query` POST is a read, fail closed). */
const wireOperationOf = (e: RecordedProveExchange) =>
  stampOperation({
    origin: e.origin,
    method: e.method,
    pathAndQuery: e.pathAndQuery,
    requestHeaders: e.requestHeaders,
    rawRequestBody: e.requestBody ?? null,
  })

/** `tenancy_aggregate_count` -> `evaluateAggregateCountWitness`, relayed verbatim. */
export async function settleAggregateCountRound(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): Promise<RoundExecutionResult> {
  const pathTemplate = inferPathTemplate(input, state.exchanges)
  const arms = state.exchanges.filter(e => WITNESS_ROLES.has(e.roleTag))
  const lastRead = arms.findLast(e => e.roleTag === READ_ROLE)
  if (
    lastRead === undefined ||
    !arms.some(e => e.roleTag === PLANT_ROLE) ||
    !arms.some(e => e.roleTag === UNPLANT_ROLE)
  ) {
    const code = 'aggregate_count_missing_witness_role'
    return rejectedSettlement(
      pathTemplate,
      code,
      `Bind every prober read kovo.bind({ ${READ_ROLE}: res }), the owner create kovo.bind({ ${PLANT_ROLE}: res }) ` +
        `and the owner delete kovo.bind({ ${UNPLANT_ROLE}: res }).`,
    )
  }
  // The kernel cites the latest anonymous replay of the read's own request (the host records it here when absent).
  await armPlannedAnonReplay(core, state, input, lastRead, {
    placement: 'after_probe',
    keepSecrets: [],
  })
  const anon = state.exchanges.findLast(
    e =>
      e.actorPersona === ANONYMOUS_PERSONA &&
      e.method.toUpperCase() === lastRead.method.toUpperCase() &&
      e.pathAndQuery === lastRead.pathAndQuery,
  )
  if (anon === undefined) {
    const code = 'aggregate_count_anon_control_missing'
    return rejectedSettlement(
      pathTemplate,
      code,
      'The host could not record the anonymous control of the read.',
    )
  }
  const quiesce = roundQuiesceWindowOf(core, state, arms, 'read', 'tenancy', [])
  if (quiesce.kind === 'single_worker_transcript') {
    const code = 'aggregate_count_fact_log_unbound'
    return rejectedSettlement(
      pathTemplate,
      code,
      `The count window needs the run fact log (${quiesce.reason}).`,
    )
  }
  const timeline = timelineOf(state, arms)
  if (!timeline.ok) return rejectedSettlement(pathTemplate, timeline.code, timeline.hint)
  const anonControl = kernelExchange(state, anon)
  if (!anonControl.ok) return rejectedSettlement(pathTemplate, anonControl.code, anonControl.hint)
  const cited = new Set([...arms, anon])
  const otherWrites = state.exchanges
    .filter(e => !cited.has(e) && !isNonMutatingHop(e.method, wireOperationOf(e)))
    .map(e => {
      const order = roundHostOrder(state, e.exchangeId)
      return { exchangeId: e.exchangeId, span: hostSpanOf(order.sentOrder, order.doneOrder) }
    })
  const verdict = evaluateAggregateCountWitness({
    timeline: timeline.value,
    anonControl: anonControl.value,
    otherWrites,
    originQuiesce: quiesce.proof,
  })
  core.onCounter?.(`coding_prove.aggregate_count.${verdict.rejectedBy}`)
  return rejectedSettlement(
    normalizePathTemplate(lastRead.path),
    verdict.rejectedBy,
    verdict.reason,
  )
}
