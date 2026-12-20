/**
 * DJ6-S1 W1-W5 (G1): the form / HTML write leg of the W10 created-object binding (`tenancy-created-id.ts`), split out so
 * the binding stays under its size budget. The leg proves the probe selects the created object K and brackets it with
 * the owner's reads; the settlement (`tenancy-canary-settlement.ts`) judges the after-read record itself (W3).
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */
import type { AttestedObjectId } from '../../../shared/brands.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import { oracleFactId } from '../fact-graph/oracle-fact-adapter.ts'
import { objectBindingKey, victimPrivateObjectHandle } from '../support/entity-handle.ts'
import { sameOwnerReadPlane } from '../support/object-binding-controls.ts'
import { ownerRecordHolds } from '../support/object-binding-id-plane.ts'
import { wireSelectorCustody } from '../support/object-binding-selector-custody.ts'
import { responseCarries, surelyBefore } from '../support/object-binding-types.ts'
import type { BindingExchange, BindingView } from '../support/object-binding-types.ts'
import type { PrgRunInput } from '../support/tenancy-prg-node-binding.ts'
import type { SealedRun } from '../support/tenancy-sealed-run.ts'
import type { CreatedObjectBinding, PrgBindingInput } from './tenancy-created-id-html-read.ts'

/**
 * The proven form / HTML write leg's sealed rows: the settlement judges W3 itself (`ownerRecordHolds`: A holds ONE
 * record of K and the mutation canary M), so a form-body write (`Id=<pk>`) never rides the path-only binding.
 */
export interface FormWriteLeg {
  readonly view: BindingView
  readonly key: AttestedObjectId
  readonly before: BindingExchange
  readonly after: BindingExchange
  readonly afterFact: FactExchange
}
/** A created-object binding plus its W1-W5 form write leg (`null`: not a form write the leg proved). */
export type CreatedBinding = CreatedObjectBinding & { readonly formWrite: FormWriteLeg | null }
/**
 * The {@link FormWriteLeg} of a `write` of M onto the created object `id` over the binding's ONE sealed run, else null:
 * W1 the probe selects K (`wireSelectorCustody`, owner-record-readback provenance on the owner's before-read B: any
 * plane, any spelling, its identity proofs included); W2 B and the after-read A are one owner read plane
 * (`sameOwnerReadPlane`) with B < probe < A in host order; W4 B holds ONE record of K and the victim canary
 * (`ownerRecordHolds`); W5 B never carried M. The settlement's W3 and its window / intruder vetoes still run after it.
 */
export function formWriteLeg(
  graph: EvidenceFactGraph,
  w: PrgBindingInput & PrgRunInput,
  id: string,
  run: SealedRun | null,
): FormWriteLeg | null {
  const { beforeReadExchange: b, afterReadExchange: a, mutationCanary: m } = w
  const key = objectBindingKey(victimPrivateObjectHandle(id))
  const [before, after] = run === null ? [null, null] : [run.row(b), run.row(a)]
  const afterFact = a && graph.exchangesById.get(oracleFactId(a))
  if (w.mode !== 'write' || run === null || !before || !after || !afterFact || !m || !key)
    return null
  const { view, ledger, probeRow: probe } = run
  const selected = wireSelectorCustody({
    view,
    ledger,
    probe,
    owner: run.owner,
    node: key,
    provenance: { kind: 'owner_record_readback', readback: before.ref },
    canary: w.victimCanary,
    effect: { kind: 'write', mutationCanary: m, ownerAfter: after.ref },
  })
  return selected.kind === 'bound' &&
    before.principal === run.owner &&
    sameOwnerReadPlane(view, ledger, before, after) &&
    surelyBefore(view, before, probe) &&
    surelyBefore(view, probe, after) &&
    ownerRecordHolds(view, before, key, w.victimCanary, null) === 'held' &&
    responseCarries(view, before, m) === 'absent'
    ? { view, key, before, after, afterFact }
    : null
}
