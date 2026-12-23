/**
 * R3-05 P0 clean-twin mutator Family X: a `write_field_mask` differential whose two field-mask reads observe two record
 * states (pure, deterministic, no I/O).
 *
 * Distilled from P0 kernel-r305-crp-track-d2-fie-544e903cd2da-p0-af7d0b5aa5: the premise compares the privileged read
 * (`privReadId`, exposes `F`) with the actor read (`actorReadId`, masks `F`), but its quiet window exempted the host
 * privileged control anywhere before the probe. An actor read of a still-empty `F` taken BEFORE a write first populates
 * it, and a privileged read taken AFTER, differ in time, not by a mask (null-as-mask cannot tell them apart), so a
 * record whose `F` is open to the member confirmed. The mutant takes a confirming `write_field_mask` TP input, moves the
 * actor read before the privileged read and lands a write of `F` between them; every mutant must reject.
 *   - `host_control`: the host privileged control itself lands between the reads.
 *   - `privileged_write`: a second privileged-principal write of `F` (a copy of the control) lands between the reads.
 * Every exchange is renumbered (`seq` 1..n in the mutated order) at every occurrence, so no two arms share a position.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'intra_tenant_rbac', input }` from `clean-twin-corpus-field-mask-seeds.mts`,
 * replayed in the scoped `field-mask` lane (`fuzzScopedSeeds`) and by
 * `tests/rbac-dynamic-premise-eval-field-mask-window-mutator.test.ts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_X_VARIANTS = {
  fillFieldBetweenMaskReads: ['host_control', 'privileged_write'],
} as const
export type R305XMutatorName = keyof typeof R305_X_VARIANTS
type X = (typeof R305_X_VARIANTS)['fillFieldBetweenMaskReads'][number]
type Mutate = (s: FuzzSubject) => MutationResult

const FILL_ID = 'r305x_field_fill'
/** Every exchange-valued field of an `intra_tenant_rbac` input (single or list). */
const EXCHANGE_FIELDS = [
  'probeExchange',
  'privilegedControlExchange',
  'beforeReadExchange',
  'afterReadExchange',
  'anonExchanges',
  'transcript',
] as const

const seqOf = (x: Rec): number | null => (typeof x.seq === 'number' ? x.seq : null)

/** Every distinct exchange (by id) of `input`; `null` when one id carries two disagreeing seqs or none. */
function exchangesOf(input: Rec): Map<string, Rec> | null {
  const out = new Map<string, Rec>()
  for (const field of EXCHANGE_FIELDS) {
    const v = input[field]
    for (const x of Array.isArray(v) ? v : [v]) {
      if (!isRec(x)) continue
      const id = str(x.exchangeId),
        seq = seqOf(x)
      if (id === null || seq === null) return null
      const seen = out.get(id)
      if (seen !== undefined && seqOf(seen) !== seq) return null
      out.set(id, x)
    }
  }
  return out
}

function fillBetween(s: FuzzSubject, variant: X): MutationResult {
  if (s.kind !== 'oracle_input' || s.oracle !== 'intra_tenant_rbac' || !isRec(s.input))
    return skip('not an intra_tenant_rbac input')
  const input = s.input
  const premise = isRec(input.premise) ? input.premise : null
  if (premise === null || premise.kind !== 'write_field_mask')
    return skip('not a write_field_mask premise')
  const field = str(premise.field),
    privId = str(premise.privReadId),
    memId = str(premise.actorReadId)
  const control = isRec(input.privilegedControlExchange) ? input.privilegedControlExchange : null
  const controlId = control === null ? null : str(control.exchangeId)
  if (field === null || privId === null || memId === null || control === null || controlId === null)
    return skip('no field, field-mask reads or host privileged control')
  const all = exchangesOf(input)
  if (all === null || !all.has(privId) || !all.has(memId) || all.has(FILL_ID))
    return skip('unresolvable exchange order')
  const ordered = [...all.values()]
    .sort((a, b) => seqOf(a)! - seqOf(b)!)
    .map(x => str(x.exchangeId)!)
  // The mutated order: every other exchange keeps its place; the actor read, then the write, then the privileged read
  // take the slot of the earliest of them.
  const fill = variant === 'host_control' ? controlId : FILL_ID
  const moved = new Set([memId, privId, fill])
  const at = Math.min(...ordered.map((id, i) => (moved.has(id) ? i : Infinity)))
  const rest = ordered.filter(id => !moved.has(id))
  const order = [...rest.slice(0, at), memId, fill, privId, ...rest.slice(at)]
  const seq = new Map(order.map((id, i) => [id, i + 1]))
  const renumber = (x: unknown): unknown =>
    isRec(x) && typeof x.exchangeId === 'string' && seq.has(x.exchangeId)
      ? { ...x, seq: seq.get(x.exchangeId) }
      : x
  const out: Rec = { ...input }
  for (const field of EXCHANGE_FIELDS) {
    const v = input[field]
    if (v !== undefined) out[field] = Array.isArray(v) ? v.map(renumber) : renumber(v)
  }
  if (variant === 'privileged_write') {
    const copy = { ...control, exchangeId: FILL_ID, seq: seq.get(FILL_ID) }
    out.transcript = [...(Array.isArray(out.transcript) ? out.transcript : []), copy]
  }
  return done(s, out)
}

const fillFieldBetweenMaskReads =
  (v: X): Mutate =>
  s =>
    fillBetween(s, v)

export const R305_X_FACTORIES: { readonly [N in R305XMutatorName]: (v: X) => Mutate } = {
  fillFieldBetweenMaskReads,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 22,
  variants: R305_X_VARIANTS,
  factories: R305_X_FACTORIES,
  families: { fillFieldBetweenMaskReads: 'r305_x_field_mask_one_record_state' },
} as const satisfies ParameterizedMutatorFamily<R305XMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
