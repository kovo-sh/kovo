/**
 * PROVE-DX W1 + PROVEDX-W2: the `/kovo-sdk/errors/` card tables (`layer: verify`, pure). One sibling module per witness
 * family or reject-code card (`<kind>.ts` with `-` for `_`); the mapped types below make a missing or extra card a
 * compile error, and `errors/index.md` is generated from the same tables, so no list is kept by hand.
 */
import { BASELINE_READBACK_UNBOUND_CARD } from './baseline-readback-unbound.ts'
import { CALLER_RENDERING_CALIBRATION_CARD } from './caller-rendering-calibration.ts'
import { CAUSAL_TRANSITION_GAP_CARD } from './causal-transition-gap.ts'
import { type KovoSdkErrorCard, renderErrorCard, type WitnessCardKind } from './card.ts'
import { CONTROL_OR_BUDGET_GAP_CARD } from './control-or-budget-gap.ts'
import { FIELD_SCOPE_CLAIM_GAP_CARD } from './field-scope-claim-gap.ts'
import { GRANT_VETO_CARD } from './grant-veto.ts'
import { INVALID_PRIVILEGED_CONTROL_CARD } from './invalid-privileged-control.ts'
import { OBJECT_BINDING_GAP_CARD } from './object-binding-gap.ts'
import { PRIVATE_READ_CUSTODY_GAP_CARD } from './private-read-custody-gap.ts'
import { PROTOCOL_CUSTODY_GAP_CARD } from './protocol-custody-gap.ts'
import { PUBLIC_VETO_CARD } from './public-veto.ts'
import { READBACK_SHAPE_DIFF_CARD } from './readback-shape-diff.ts'
import {
  type KovoSdkRejectCodeCard,
  type RejectCodeCardKind,
  renderRejectCodeCard,
} from './reject-code-card.ts'
import { ROLE_PREMISE_GAP_CARD } from './role-premise-gap.ts'
import { ROLE_SLOT_GAP_CARD } from './role-slot-gap.ts'
import { SEED_CUSTODY_FACT_CARD } from './seed-custody-fact.ts'
import { SIGNED_SCOPE_REPLAY_GAP_CARD } from './signed-scope-replay-gap.ts'
import { SLOT_DELTA_READBACK_CARD } from './slot-delta-readback.ts'
import { SMALL_INT_FK_UNPROVEN_CARD } from './small-int-fk-unproven.ts'
import { TENANCY_TOPOLOGY_GAP_CARD } from './tenancy-topology-gap.ts'
import { UNCALIBRATED_OPAQUE_CAPABILITY_CARD } from './uncalibrated-opaque-capability.ts'

const CARDS: { readonly [K in WitnessCardKind]: KovoSdkErrorCard<K> } = {
  role_premise_gap: ROLE_PREMISE_GAP_CARD,
  grant_veto: GRANT_VETO_CARD,
  object_binding_gap: OBJECT_BINDING_GAP_CARD,
  role_slot_gap: ROLE_SLOT_GAP_CARD,
  protocol_custody_gap: PROTOCOL_CUSTODY_GAP_CARD,
  baseline_readback_unbound: BASELINE_READBACK_UNBOUND_CARD,
  readback_shape_diff: READBACK_SHAPE_DIFF_CARD,
  control_or_budget_gap: CONTROL_OR_BUDGET_GAP_CARD,
  tenancy_topology_gap: TENANCY_TOPOLOGY_GAP_CARD,
  field_scope_claim_gap: FIELD_SCOPE_CLAIM_GAP_CARD,
  causal_transition_gap: CAUSAL_TRANSITION_GAP_CARD,
  private_read_custody_gap: PRIVATE_READ_CUSTODY_GAP_CARD,
  public_veto: PUBLIC_VETO_CARD,
  seed_custody_fact: SEED_CUSTODY_FACT_CARD,
}

const REJECT_CODE_CARDS: { readonly [K in RejectCodeCardKind]: KovoSdkRejectCodeCard<K> } = {
  invalid_privileged_control: INVALID_PRIVILEGED_CONTROL_CARD,
  small_int_fk_unproven: SMALL_INT_FK_UNPROVEN_CARD,
  slot_delta_readback: SLOT_DELTA_READBACK_CARD,
  caller_rendering_calibration: CALLER_RENDERING_CALIBRATION_CARD,
  uncalibrated_opaque_capability: UNCALIBRATED_OPAQUE_CAPABILITY_CARD,
  signed_scope_replay_gap: SIGNED_SCOPE_REPLAY_GAP_CARD,
}

const CARD_LIST: readonly KovoSdkErrorCard<WitnessCardKind>[] = Object.values(CARDS)
const REJECT_CODE_CARD_LIST: readonly KovoSdkRejectCodeCard<RejectCodeCardKind>[] =
  Object.values(REJECT_CODE_CARDS)

/** Exact `reasonCode` -> its reject-code card; a code two cards claim fails closed at module load. */
const CARD_OF_CODE: ReadonlyMap<string, RejectCodeCardKind> = (() => {
  const out = new Map<string, RejectCodeCardKind>()
  for (const c of REJECT_CODE_CARD_LIST)
    for (const code of c.codes) {
      const prior = out.get(code)
      if (prior !== undefined) throw new Error(`card_code_claimed_twice:${code}:${prior}:${c.kind}`)
      out.set(code, c.kind)
    }
  return out
})()

/** The PROVEDX-W2 card a rejection's exact `reasonCode` routes to (`null`: none answers it). */
export const rejectCodeCardOf = (reasonCode: string | undefined): RejectCodeCardKind | null =>
  (reasonCode !== undefined && CARD_OF_CODE.get(reasonCode)) || null

/** `/kovo-sdk/errors/index.md`: one row per card, its example's contract. */
const renderIndex = (): string =>
  [
    '# Rejection cards',
    '',
    '| card | example contract |',
    '| --- | --- |',
    ...[...CARD_LIST, ...REJECT_CODE_CARD_LIST].map(
      c => `| [\`${c.kind}\`](${c.kind}.md) | \`--prove ${c.oracle} --mode ${c.mode}\` |`,
    ),
    '',
  ].join('\n')

/** `/kovo-sdk/errors/*` docs keyed like `KOVO_SDK_DOCS` (`errors/index.md` + `errors/<kind>.md`). */
export const KOVO_SDK_ERROR_DOCS: Readonly<Record<string, () => string>> = Object.freeze({
  'errors/index.md': renderIndex,
  ...Object.fromEntries(CARD_LIST.map(c => [`errors/${c.kind}.md`, () => renderErrorCard(c)])),
  ...Object.fromEntries(
    REJECT_CODE_CARD_LIST.map(c => [`errors/${c.kind}.md`, () => renderRejectCodeCard(c)]),
  ),
})
