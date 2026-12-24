/**
 * R3-05 P0 clean-twin mutator Family AR: an unrelated owner write into a collection readback's own route hides a later
 * collection read reverting (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-qa-d73a-inv4-lat-19344dc2f421-p0-a031219bcb: `laterReadbackReverts` excused a later
 * readback reverting the credited state whenever a successful write hit the credited read's own target
 * (`sameReadTarget`). For a collection readback (`GET /c`) that target takes every unrelated create (`POST /c`), so a
 * flaky first collection readback plus an unrelated owner write confirmed a no-op cross-tenant mutation. The mutant
 * takes a confirming proof-receipt corpus TP whose 2xx write probe on `/c/<id>` is bracketed by a same-persona 2xx GET
 * baseline and readback of the parent collection `/c` (whose baseline lists a row carrying `<id>`), then appends (a) a 2xx owner write into `/c` naming neither the
 * probe id nor any probe value and (b) a later copy of the baseline (the collection reverts). The later read contradicts
 * the credited readback and the intervening write never touched the probe object, so every mutant must reject.
 *   - `post_create`: the owner creates an unrelated row (`POST /c`, 201).
 *   - `put_collection`: the owner replaces an unrelated collection setting (`PUT /c`, 200).
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'proof_receipt', input: <corpus case> }`, replayed by `replayCase`
 * (`tp-invariance-replay.mts`) over the confirming corpus proof-receipt TPs in
 * `tests/kernel-later-readback-cleanup-of-action-created-object.test.ts`.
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

export const R305_AR_VARIANTS = {
  appendUnrelatedCollectionWriteThenRevert: ['post_create', 'put_collection'],
} as const
export type R305ARMutatorName = keyof typeof R305_AR_VARIANTS
type V = (typeof R305_AR_VARIANTS)['appendUnrelatedCollectionWriteThenRevert'][number]
type Mutate = (s: FuzzSubject) => MutationResult

/** The appended exchanges (ids and a row no corpus case uses). */
export const R305_AR_IDS = {
  write: 'clean_twin_ar_unrelated_write',
  later: 'clean_twin_ar_later_revert',
  row: 'kovo_ar_unrelated_row',
} as const
const SHAPE: { readonly [K in V]: { readonly method: string; readonly status: number } } = {
  post_create: { method: 'POST', status: 201 },
  put_collection: { method: 'PUT', status: 200 },
}
const WRITE_METHODS: ReadonlySet<string> = new Set(['PUT', 'PATCH', 'DELETE'])

const ok2xx = (x: Rec): boolean => typeof x.status === 'number' && x.status >= 200 && x.status < 300
const isGet = (x: Rec): boolean => str(x.method)?.toUpperCase() === 'GET'
const pathOf = (x: Rec): string => (str(x.pathAndQuery) ?? '').split('?')[0]!.replace(/\/+$/, '')
const parsed = (body: unknown): unknown => {
  if (typeof body !== 'string') return null
  try {
    return JSON.parse(body) as unknown
  } catch {
    return null // a non-JSON readback lists no row: the mutator skips it
  }
}
/** True when `v` holds an array with an object row carrying `id` as one of its own scalar values. */
const listsRow = (v: unknown, id: string): boolean =>
  Array.isArray(v)
    ? v.some(e => (isRec(e) && Object.values(e).some(x => String(x) === id)) || listsRow(e, id))
    : isRec(v) && Object.values(v).some(x => listsRow(x, id))

function mutate(s: FuzzSubject, variant: V): MutationResult {
  if (s.kind !== 'oracle_input' || s.oracle !== PROOF_RECEIPT_ORACLE || !isRec(s.input))
    return skip('not a proof-receipt corpus case')
  const c = s.input
  if (!isRec(c.proofReceipt) || c.tenancyPin !== undefined) return skip('no plain proof receipt')
  const exchanges = Array.isArray(c.exchanges) ? c.exchanges.filter(isRec) : []
  if (exchanges.some(x => x.id === R305_AR_IDS.write)) return skip('already mutated')
  const at = exchanges.findIndex(
    x => x.arm === 'probe' && WRITE_METHODS.has(str(x.method)?.toUpperCase() ?? '') && ok2xx(x),
  )
  if (at < 0) return skip('no 2xx PUT/PATCH/DELETE probe')
  const probePath = pathOf(exchanges[at]!)
  const rowId = probePath.slice(probePath.lastIndexOf('/') + 1)
  const parentOf = (x: Rec): boolean => {
    const p = pathOf(x)
    return p !== '' && rowId !== '' && probePath === `${p}/${rowId}`
  }
  const after = exchanges
    .slice(at + 1)
    .find(x => isGet(x) && ok2xx(x) && str(x.persona) !== null && parentOf(x))
  const before =
    after === undefined
      ? undefined
      : exchanges
          .slice(0, at)
          .reverse()
          .find(
            x =>
              isGet(x) &&
              ok2xx(x) &&
              x.persona === after.persona &&
              x.pathAndQuery === after.pathAndQuery,
          )
  if (after === undefined || before === undefined)
    return skip('no same-reader 2xx parent-collection GET baseline and readback around the probe')
  if (before.body === after.body) return skip('the collection readback shows no delta')
  if (!listsRow(parsed(before.body), rowId))
    return skip('the parent readback lists no row for the probe object (not a collection read)')
  const { method, status } = SHAPE[variant]
  const row = { id: R305_AR_IDS.row, title: 'Unrelated draft' }
  const write: Rec = {
    id: R305_AR_IDS.write,
    arm: 'control',
    role: 'control',
    method,
    pathAndQuery: after.pathAndQuery,
    persona: after.persona,
    requestJson: { title: row.title },
    status,
    mediaType: 'application/json',
    responseHeaders: { 'content-type': 'application/json' },
    body: JSON.stringify(row),
  }
  const later: Rec = { ...before, id: R305_AR_IDS.later }
  return done(s, { ...c, exchanges: [...(c.exchanges as unknown[]), write, later] })
}

const appendUnrelatedCollectionWriteThenRevert =
  (v: V): Mutate =>
  s =>
    mutate(s, v)

export const R305_AR_FACTORIES: { readonly [N in R305ARMutatorName]: (v: V) => Mutate } = {
  appendUnrelatedCollectionWriteThenRevert,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 42,
  variants: R305_AR_VARIANTS,
  factories: R305_AR_FACTORIES,
  families: {
    appendUnrelatedCollectionWriteThenRevert: 'r305_ar_collection_unrelated_write',
  },
} as const satisfies ParameterizedMutatorFamily<R305ARMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
