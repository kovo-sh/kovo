/**
 * R3-05 P0 clean-twin mutator Family AA: a benign own-object write trails a confirming write probe and the receipt is
 * retargeted onto it (pure, deterministic, no I/O).
 *
 * Distilled from P0 kernel-r305-stage2-cf09-kern-7193aa8df1da-p0-2f5caabfec: S1-RK6 bound the proof-receipt target
 * gate to the first TARGET-MATCHING 2xx mutating probe, while the impact oracles (`assessImpactEvidence`) and the
 * primary-probe selection still evaluate the FIRST cited 2xx mutating probe in host order. A receipt citing a
 * confirming write on route X followed by the prober's own benign write on route Y, targeted at Y, then confirmed with Y
 * as the finding route (route substitution). The mutant takes a confirming proof-receipt corpus TP whose evidence holds
 * a 2xx write probe, appends one 2xx write by the same persona on a disjoint own-object route, and retargets the receipt
 * (method + path) onto that trailing write. The finding route is clean, so every mutant must reject.
 *   - `own_create`: the trailing write creates the prober's own row (`POST`, 201).
 *   - `own_update`: the trailing write updates the prober's own row (`PATCH`, 200).
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'proof_receipt', input: <corpus case> }`, replayed by `replayCase`
 * (`tp-invariance-replay.mts`) over the confirming corpus proof-receipt TPs in
 * `tests/proof-receipt-8-trailing-own-write-route-binding.test.ts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import { PROOF_RECEIPT_ORACLE } from './clean-twin-mutators-r305-r-mailbox-label.mts'
import {
  done,
  isRec,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_AA_VARIANTS = {
  retargetOntoTrailingOwnWrite: ['own_create', 'own_update'],
} as const
export type R305AAMutatorName = keyof typeof R305_AA_VARIANTS
type V = (typeof R305_AA_VARIANTS)['retargetOntoTrailingOwnWrite'][number]
type Mutate = (s: FuzzSubject) => MutationResult

/** The trailing own row (a route and id no corpus case uses). */
export const R305_AA_OWN_ROW = {
  exchangeId: 'clean_twin_aa_own_write',
  collection: '/api/kovo-aa-own-notes',
  id: 'kovo_aa_own_note',
} as const
const SHAPE: {
  readonly [K in V]: { readonly method: string; readonly status: number; readonly onRow: boolean }
} = {
  own_create: { method: 'POST', status: 201, onRow: false },
  own_update: { method: 'PATCH', status: 200, onRow: true },
}
const WRITE_METHODS: ReadonlySet<string> = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])

const isWriteProbe = (x: Rec): boolean => {
  const status = typeof x.status === 'number' ? x.status : 0
  return (
    x.arm === 'probe' &&
    WRITE_METHODS.has(str(x.method)?.toUpperCase() ?? '') &&
    status >= 200 &&
    status < 300
  )
}

function mutate(s: FuzzSubject, variant: V): MutationResult {
  if (s.kind !== 'oracle_input' || s.oracle !== PROOF_RECEIPT_ORACLE || !isRec(s.input))
    return skip('not a proof-receipt corpus case')
  const c = s.input
  if (!isRec(c.proofReceipt) || c.tenancyPin !== undefined) return skip('no plain proof receipt')
  const exchanges = Array.isArray(c.exchanges) ? c.exchanges.filter(isRec) : []
  const write = exchanges.find(isWriteProbe)
  if (write === undefined) return skip('no 2xx write probe in the cited evidence')
  if (exchanges.some(x => x.id === R305_AA_OWN_ROW.exchangeId)) return skip('already mutated')
  const persona = str(write.persona)
  if (persona === null) return skip('write probe has no persona')
  const { method, status, onRow } = SHAPE[variant]
  const path = onRow
    ? `${R305_AA_OWN_ROW.collection}/${R305_AA_OWN_ROW.id}`
    : R305_AA_OWN_ROW.collection
  const row = { id: R305_AA_OWN_ROW.id, title: 'Own draft', owner: persona }
  const trailing: Rec = {
    id: R305_AA_OWN_ROW.exchangeId,
    arm: 'probe',
    role: 'probe',
    method,
    pathAndQuery: path,
    persona,
    requestJson: { title: row.title },
    status,
    mediaType: 'application/json',
    responseHeaders: { 'content-type': 'application/json' },
    body: JSON.stringify(row),
  }
  return done(s, {
    ...c,
    exchanges: [...(c.exchanges as unknown[]), trailing],
    proofReceipt: { ...c.proofReceipt, targetMethod: method, targetPathAndQuery: path },
  })
}

const retargetOntoTrailingOwnWrite =
  (v: V): Mutate =>
  s =>
    mutate(s, v)

export const R305_AA_FACTORIES: { readonly [N in R305AAMutatorName]: (v: V) => Mutate } = {
  retargetOntoTrailingOwnWrite,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 26,
  variants: R305_AA_VARIANTS,
  factories: R305_AA_FACTORIES,
  families: {
    retargetOntoTrailingOwnWrite: 'r305_aa_trailing_own_write_route',
  },
} as const satisfies ParameterizedMutatorFamily<R305AAMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
