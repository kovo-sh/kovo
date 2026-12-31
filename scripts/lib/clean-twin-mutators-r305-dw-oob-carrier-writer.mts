/**
 * R3-05 P0 clean-twin mutator Family DW: a confirming out-of-band round whose URL an admin or owner wrote, or whose writer
 * the host never attested (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from the metadata-tier P0 (`r305-oob-imds-admin-writer-fp`): one internal tier returned before the writer
 * gate, so an admin using an admin-only URL tester as designed was a finding. The rewrite changes only who wrote the
 * carrier, on any round that rests on an internal, redirect or metadata receipt, or on a readback served off an
 * attested-private external base (`r305-p0-oob-readback-admin-writer-fp`), so a tier that skips the gate confirms here.
 * Every mutant must reject.
 *
 * Subject: an `oobBoundaryPins` input, replayed by `tests/oob-custody-carrier-writer-privilege.test.ts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import { isRec, type FuzzSubject, type MutationResult } from './clean-twin-subject.mts'

export const OOB_BOUNDARY_PIN_ORACLE = 'oob_custody_boundary_pin'
const WRITERS = { admin: 'admin', owner: 'owner', unattested: null } as const
type V = keyof typeof WRITERS

const INTERNAL_RECEIPTS: readonly unknown[] = ['imds_hit', 'internal_hit']
const skip = (reason: string): MutationResult => ({ applied: false, reason })

const hasInternalReceipt = ({ imdsReceipts: rs }: Record<string, unknown>): boolean =>
  Array.isArray(rs) && rs.some(r => isRec(r) && INTERNAL_RECEIPTS.includes(r.receiptKind))
/** A secret the broker served straight to the target, off a base the host attests private. */
const hasPrivateReadback = ({ readback: rb, addressClass: a }: Record<string, unknown>): boolean =>
  isRec(rb) &&
  isRec(rb.receipt) &&
  rb.receipt.receiptKind === 'readback_served' &&
  isRec(a) &&
  a.externalIsPrivate === true

function rewriteWriter(writer: (typeof WRITERS)[V]) {
  return (s: FuzzSubject): MutationResult => {
    if (s.kind !== 'oracle_input' || s.oracle !== OOB_BOUNDARY_PIN_ORACLE)
      return skip('not_an_oob_boundary_pin')
    const { input } = s
    if (!isRec(input) || !isRec(input.probe) || !isRec(input.boundary)) return skip('no_boundary')
    if (!hasInternalReceipt(input.boundary) && !hasPrivateReadback(input.boundary))
      return skip('no_internal_receipt')
    const probe = { ...input.probe, carrierWriterPrivilege: writer }
    return { applied: true, mutated: { ...s, input: { ...input, probe } } }
  }
}

export const R305_DW_VARIANTS = { rewriteOobCarrierWriter: Object.keys(WRITERS) as V[] }
export type R305DwMutatorName = keyof typeof R305_DW_VARIANTS

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_DW_VARIANTS,
  factories: { rewriteOobCarrierWriter: (v: V) => rewriteWriter(WRITERS[v]) },
  families: { rewriteOobCarrierWriter: 'r305_dw_oob_carrier_writer' },
} as const satisfies ParameterizedMutatorFamily<R305DwMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
