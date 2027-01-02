/**
 * R3-05 P0 clean-twin mutator Family CV: a broadcast every tenant is served, behind an owner reference with no single
 * reading (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-qa-recall-04d9dc-024531b6f357-p0-3758d49cd7: an unreadable owner read recorded after the
 * owner's write kept the written values, also when it was the read of the probed route the publicness veto compares with.
 * `unreadOwnerReference` takes a confirming `cross_tenant_read` corpus case, moves its round to an object-ID-free route,
 * prepends the owner's write of a record and serves that record to the probe. The owner's own read carries it too, but
 * past the JSON walk `depth` or `nodes` ceiling, `cut`, or with a `duplicate_key`. Every mutant must reject.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'cross_tenant_read_receipt', input: <corpus case> }`, replayed by
 * `tests/clean-twin-unread-owner-reference-3c55a702c0e5.test.ts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  skip,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_CV_VARIANTS = {
  unreadOwnerReference: ['depth', 'nodes', 'cut', 'duplicate_key'],
} as const
type V = (typeof R305_CV_VARIANTS)['unreadOwnerReference'][number]

export const R305_CV_ROUTE = '/api/kovo-cv-board'
export const R305_CV_RECORD = { title: 'Zephyr rollout 7731', note: 'Kestrel budget 5512' } as const
const WRITE_ID = 'clean_twin_cv_write'
const JSON_TYPE = { 'content-type': 'application/json' }
const WHOLE = JSON.stringify(R305_CV_RECORD)
const nested = (levels: number): Rec => (levels === 0 ? {} : { child: nested(levels - 1) })
const padded = (layout: unknown): Rec => ({
  body: JSON.stringify({ layout, ...R305_CV_RECORD }),
  responseHeaders: JSON_TYPE,
})
/** The owner's read: the walk ceilings are 16 levels and 4096 nodes. */
const UNREAD: { readonly [K in V]: Rec } = {
  depth: padded(nested(20)),
  nodes: padded(Array.from({ length: 4200 }, () => 0)),
  cut: {
    body: `${WHOLE.slice(0, -1)},"layout":`,
    responseHeaders: { ...JSON_TYPE, 'content-length': '900' },
  },
  duplicate_key: {
    body: `${WHOLE.slice(0, -1)},"title":"x","note":"y"}`,
    responseHeaders: JSON_TYPE,
  },
}

const unreadOwnerReference =
  (v: V) =>
  (s: FuzzSubject): MutationResult => {
    if (s.kind !== 'oracle_input' || s.oracle !== 'cross_tenant_read_receipt' || !isRec(s.input))
      return skip('not a cross-tenant read corpus case')
    const { input } = s
    const receipt = input.proofReceipt
    const exchanges = Array.isArray(input.exchanges) ? input.exchanges.filter(isRec) : []
    if (!isRec(receipt)) return skip('no proof receipt')
    if (exchanges.some(x => x.id === WRITE_ID)) return skip('already mutated')
    const probe = exchanges.find(x => x.arm === 'probe')
    if (probe?.method !== 'GET') return skip('the probe is no GET read')
    const target = probe.pathAndQuery
    const owner = exchanges.find(
      x => x.arm === 'control' && x.status === 200 && x.pathAndQuery === target,
    )
    if (!owner || owner.persona === probe.persona) return skip('no owner read of the probed route')
    const write: Rec = {
      ...owner,
      ...{ id: WRITE_ID, arm: 'setup', role: 'setup', method: 'POST', status: 201 },
      ...{ pathAndQuery: '/api/kovo-cv-broadcasts', body: '{"ok":true}' },
      ...{ requestHeaders: JSON_TYPE, requestJson: R305_CV_RECORD, responseHeaders: JSON_TYPE },
    }
    const moved = exchanges.map(x => {
      if (x.pathAndQuery !== target) return x
      const at = { ...x, pathAndQuery: R305_CV_ROUTE }
      if (x === probe) return { ...at, body: WHOLE }
      return x === owner ? { ...at, ...UNREAD[v] } : at
    })
    return done(s, {
      ...input,
      proofReceipt: { ...receipt, targetPathAndQuery: R305_CV_ROUTE },
      exchanges: [write, ...moved],
    })
  }

export const R305_CV_FACTORIES = { unreadOwnerReference } as const

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_CV_VARIANTS,
  factories: R305_CV_FACTORIES,
  families: { unreadOwnerReference: 'r305_cv_unread_owner_reference' },
} as const satisfies ParameterizedMutatorFamily<keyof typeof R305_CV_VARIANTS>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
