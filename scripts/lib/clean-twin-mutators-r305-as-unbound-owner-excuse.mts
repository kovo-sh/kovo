/**
 * R3-05 P0 clean-twin mutator Family AS: a removal / readback proof keeps confirming through an excuse that never
 * binds the probe object or its owner (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from two P0s of one review round (stream fix-p0-kernel-r305-recall-14804836f-fd51464e1de4-p0-ea97b39df2):
 *   - `unrelatedCreateOnReadTarget` (p0-a031219bcb, `laterReadbackReverts`): the intervening-write excuse accepted any
 *     successful write on the credited read's target. A collection read's target is also its create route, so an
 *     unrelated create there excused a later read serving the removed `before` value again. The mutant takes a
 *     confirming proof receipt whose credited readback is a 2xx GET on a route other than the (non-create) probe's,
 *     appends one successful POST of a fresh unrelated record to that route, then a later same-reader read replaying
 *     the pre-probe body; every mutant must reject.
 *       - `reader_create`: the readback's own reader creates the unrelated record.
 *       - `prober_create`: the probing principal creates it.
 *   - `opaqueTenancyLeafBesideShare` (p0-ea97b39df2, `removedRecordOwnedByPeer`): an opaque protected tenancy leaf (no
 *     owner-identity name match) may hold the probe's own organisation, so a peer handle in a protected share leaf
 *     never binds the removed record to that peer. The mutant takes a confirming cross-tenant removal receipt (2xx
 *     DELETE probe, the reader's pre-probe 2xx read and post-probe non-2xx read of the probe path), strips in-run
 *     creations, drops every top-level persona handle / tenant leaf of the removed record and adds the opaque tenancy
 *     leaf plus a protected `shared` leaf naming the reader; every mutant must reject.
 *       - `org_id` / `acting_as`: the opaque tenancy leaf the mutant adds.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'proof_receipt', input: <corpus case> }`, replayed by `replayCase`
 * (`tp-invariance-replay.mts`); seeds and pins live in `tests/oracle-invariants-4-read-target-excuse-created-object.test.ts`
 * and `tests/oracle-invariants-8-removal-opaque-tenancy-leaf.test.ts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import { PROOF_RECEIPT_ORACLE } from './clean-twin-mutators-r305-r-mailbox-label.mts'
import {
  done,
  isRec,
  parseObject,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_AS_VARIANTS = {
  unrelatedCreateOnReadTarget: ['reader_create', 'prober_create'],
  opaqueTenancyLeafBesideShare: ['org_id', 'acting_as'],
} as const
export type R305ASMutatorName = keyof typeof R305_AS_VARIANTS
type CreateV = (typeof R305_AS_VARIANTS)['unrelatedCreateOnReadTarget'][number]
type LeafV = (typeof R305_AS_VARIANTS)['opaqueTenancyLeafBesideShare'][number]
type Mutate = (s: FuzzSubject) => MutationResult

/** Fresh ids / values / exchange id no transcript uses. */
export const R305_AS_CREATED_ID = 'kovo_as_rec_5d81e0'
const OPAQUE = 'kovo_as_org_3b9f27'
const MARK = 'kovo_as_mutated'

const status = (x: Rec): number => (typeof x.status === 'number' ? x.status : 0)
const ok = (x: Rec): boolean => status(x) >= 200 && status(x) < 300
const method = (x: Rec): string => str(x.method)?.toUpperCase() ?? ''

/** The plain proof-receipt case, its exchanges and the 2xx probe (or a skip reason). */
function receiptCase(
  s: FuzzSubject,
): { c: Rec; xs: Rec[]; probe: Rec; path: string } | MutationResult {
  if (s.kind !== 'oracle_input' || s.oracle !== PROOF_RECEIPT_ORACLE || !isRec(s.input))
    return skip('not a proof-receipt corpus case')
  const c = s.input
  if (!isRec(c.proofReceipt) || c.tenancyPin !== undefined) return skip('no plain proof receipt')
  const xs = Array.isArray(c.exchanges) ? c.exchanges.filter(isRec) : []
  const probe = xs.find(x => x.arm === 'probe' && ok(x))
  const path = probe ? str(probe.pathAndQuery) : null
  if (!probe || path === null) return skip('no 2xx probe')
  return { c, xs, probe, path }
}

function unrelatedCreate(s: FuzzSubject, v: CreateV): MutationResult {
  const r = receiptCase(s)
  if ('applied' in r) return r
  const { c, xs, probe, path } = r
  if (!['DELETE', 'PATCH', 'PUT'].includes(method(probe))) return skip('create-shaped probe')
  const at = xs.indexOf(probe)
  const after = xs
    .slice(at + 1)
    .find(x => x.arm !== 'probe' && method(x) === 'GET' && ok(x) && str(x.pathAndQuery) !== path)
  const target = after ? str(after.pathAndQuery) : null
  const before = xs
    .slice(0, at)
    .findLast(
      x =>
        method(x) === 'GET' &&
        ok(x) &&
        str(x.pathAndQuery) === target &&
        x.persona === after?.persona,
    )
  if (!after || target === null || !before || before.body === after.body)
    return skip('no off-probe-path readback differential')
  if (xs.some(x => x.id === MARK)) return skip('already mutated')
  const writer = v === 'reader_create' ? after.persona : probe.persona
  const record = JSON.stringify({ id: R305_AS_CREATED_ID, title: 'unrelated' })
  const create: Rec = {
    ...after,
    id: MARK,
    method: 'POST',
    persona: writer,
    status: 201,
    requestHeaders: { 'content-type': 'application/json' },
    requestBody: JSON.stringify({ title: 'unrelated' }),
    body: record,
  }
  const later: Rec = { ...before, id: `${MARK}_later` }
  return done(s, { ...c, exchanges: [...xs, create, later] })
}

function opaqueTenancyLeaf(s: FuzzSubject, v: LeafV): MutationResult {
  const r = receiptCase(s)
  if ('applied' in r) return r
  const { c, xs, probe, path } = r
  if (method(probe) !== 'DELETE') return skip('no 2xx DELETE probe')
  const personas = Array.isArray(c.personas) ? c.personas.filter(isRec) : []
  const tenantOf = (h: unknown) => str(personas.find(p => p.handle === h)?.tenant)
  const at = xs.indexOf(probe)
  const onPath = (x: Rec) => x.arm !== 'probe' && str(x.pathAndQuery) === path
  const before = xs.slice(0, at).findLast(x => onPath(x) && method(x) === 'GET' && ok(x))
  const reader = before ? str(before.persona) : null
  const after = xs
    .slice(at + 1)
    .find(x => onPath(x) && method(x) === 'GET' && !ok(x) && x.persona === reader)
  const record = before ? parseObject(before.body) : null
  if (!before || !after || reader === null || record === null)
    return skip('no removal readback pair')
  if (Object.values(record).includes(OPAQUE)) return skip('already mutated')
  const [rt, pt] = [tenantOf(reader), tenantOf(probe.persona)]
  if (rt === null || pt === null || rt === pt) return skip('not a cross-tenant removal readback')
  const known = new Set(personas.flatMap(p => [str(p.handle), str(p.tenant)]))
  const unnamed = Object.entries(record).filter(
    ([, val]) => typeof val !== 'string' || !known.has(val),
  )
  const body = JSON.stringify({ ...Object.fromEntries(unnamed), [v]: OPAQUE, shared: reader })
  const exchanges = xs
    .filter(x => x === probe || method(x) !== 'POST' || !ok(x))
    .map(x => (x === before ? { ...x, body } : x))
  return done(s, { ...c, exchanges })
}

export const R305_AS_FACTORIES: {
  readonly unrelatedCreateOnReadTarget: (v: CreateV) => Mutate
  readonly opaqueTenancyLeafBesideShare: (v: LeafV) => Mutate
} = {
  unrelatedCreateOnReadTarget: v => s => unrelatedCreate(s, v),
  opaqueTenancyLeafBesideShare: v => s => opaqueTenancyLeaf(s, v),
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 40,
  variants: R305_AS_VARIANTS,
  factories: R305_AS_FACTORIES,
  families: {
    unrelatedCreateOnReadTarget: 'r305_as_unbound_owner_excuse',
    opaqueTenancyLeafBesideShare: 'r305_as_unbound_owner_excuse',
  },
} as const satisfies ParameterizedMutatorFamily<R305ASMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
