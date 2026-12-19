/**
 * PROVE-DX W1: the `/kovo-sdk/errors/` card table (`layer: verify`, pure). One sibling module per witness family
 * (`<kind>.ts` with `-` for `_`); the mapped type below makes a missing or extra card a compile error, and
 * `errors/index.md` is generated from the same table, so no list is kept by hand.
 */
import { BASELINE_READBACK_UNBOUND_CARD } from './baseline-readback-unbound.ts'
import { CAUSAL_TRANSITION_GAP_CARD } from './causal-transition-gap.ts'
import { type ErrorCardKind, type KovoSdkErrorCard, renderErrorCard } from './card.ts'
import { CONTROL_OR_BUDGET_GAP_CARD } from './control-or-budget-gap.ts'
import { FIELD_SCOPE_CLAIM_GAP_CARD } from './field-scope-claim-gap.ts'
import { GRANT_VETO_CARD } from './grant-veto.ts'
import { OBJECT_BINDING_GAP_CARD } from './object-binding-gap.ts'
import { PRIVATE_READ_CUSTODY_GAP_CARD } from './private-read-custody-gap.ts'
import { PROTOCOL_CUSTODY_GAP_CARD } from './protocol-custody-gap.ts'
import { READBACK_SHAPE_DIFF_CARD } from './readback-shape-diff.ts'
import { ROLE_PREMISE_GAP_CARD } from './role-premise-gap.ts'
import { ROLE_SLOT_GAP_CARD } from './role-slot-gap.ts'
import { TENANCY_TOPOLOGY_GAP_CARD } from './tenancy-topology-gap.ts'

const CARDS: { readonly [K in ErrorCardKind]: KovoSdkErrorCard<K> } = {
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
}

const CARD_LIST: readonly KovoSdkErrorCard<ErrorCardKind>[] = Object.values(CARDS)

/** `/kovo-sdk/errors/index.md`: one row per card, its example's contract. */
const renderIndex = (): string =>
  [
    '# Rejection cards',
    '',
    '| `witness.fact.kind` | example contract |',
    '| --- | --- |',
    ...CARD_LIST.map(
      c => `| [\`${c.kind}\`](${c.kind}.md) | \`--prove ${c.oracle} --mode ${c.mode}\` |`,
    ),
    '',
  ].join('\n')

/** `/kovo-sdk/errors/*` docs keyed like `KOVO_SDK_DOCS` (`errors/index.md` + `errors/<kind>.md`). */
export const KOVO_SDK_ERROR_DOCS: Readonly<Record<string, () => string>> = Object.freeze({
  'errors/index.md': renderIndex,
  ...Object.fromEntries(CARD_LIST.map(c => [`errors/${c.kind}.md`, () => renderErrorCard(c)])),
})
