/**
 * DJ6-S1 W1-W5 (G1): the form / HTML write leg of the W10 created-object binding (`oracles/tenancy-created-id.ts`, pure
 * k2 support so the binding stays under its size budget). The leg proves the probe selects the created object K and brackets it with
 * the owner's reads; the settlement (`tenancy-canary-settlement.ts`) judges the after-read record itself (W3).
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */
import type { AttestedObjectId } from '../../../shared/brands.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import { oracleFactId } from '../fact-graph/oracle-fact-adapter.ts'
import { objectBindingKey, victimPrivateObjectHandle } from './entity-handle.ts'
import { sameOwnerReadPlane } from './object-binding-controls.ts'
import { ownerRecordHolds } from './object-binding-id-plane.ts'
import { wireSelectorCustody } from './object-binding-selector-custody.ts'
import { responseCarries, surelyBefore } from './object-binding-types.ts'
import type { BindingExchange, BindingView } from './object-binding-types.ts'
import type { PrgRunInput, SealedRun } from './tenancy-sealed-run.ts'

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
/**
 * The {@link FormWriteLeg} of a `write` of M onto the created object `id` over the binding's ONE sealed run, else null:
 * W1 the probe selects K (`wireSelectorCustody`, owner-record-readback provenance on the owner's before-read B: any
 * plane, any spelling, its identity proofs included); W2 B and the after-read A are one owner read plane
 * (`sameOwnerReadPlane`) with B < probe < A in host order; W4 B holds ONE record of K and the victim canary
 * (`ownerRecordHolds`); W5 B never carried M. The settlement's W3 and its window / intruder vetoes still run after it.
 */
export function formWriteLeg(
  graph: EvidenceFactGraph,
  w: PrgRunInput,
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
