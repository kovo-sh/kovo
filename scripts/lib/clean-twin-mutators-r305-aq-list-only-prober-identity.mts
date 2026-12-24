/**
 * R3-05 P0 clean-twin mutator Family AQ: a cross-tenant write's baseline record keeps no keyed identity, only one list
 * naming the prober (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-qa-oracle-inv8-o-aff333560139-p0-2807e73a30: recall-62d47746f7 dropped the share-list
 * fallback of `ownTenantBaseline`, so a record whose ONLY persona identity is an `owners` / `members`-shaped list naming
 * the prober stopped reading as the prober's own record, and the prober editing it, read before/after by another
 * tenant's reader, confirmed as a cross-tenant write. The mutant takes a same-role, multi-tenant proof-receipt write
 * whose same-route baseline a reader of another tenant served, and rewrites the baseline, the probe response and the
 * readback to the same synthetic record: the original `id`, one changed note leaf, and one list naming only the probe
 * (no keyed persona, no owner field). Every mutant must reject (the record is the probe's own).
 *   - `flat_list`: a top-level list (`kovo_aq_members: [<probe handle>]`).
 *   - `nested_list`: the same list one object down (`kovo_aq_acl: { kovo_aq_members: [<probe handle>] }`).
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'proof_receipt', input: <corpus case> }`, replayed by `replayCase`
 * (`tp-invariance-replay.mts`) over corpus TPs in `tests/oracle-invariants-8-share-list-own-baseline.test.ts`.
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

export const R305_AQ_VARIANTS = {
  listOnlyProberIdentity: ['flat_list', 'nested_list'],
} as const
export type R305AQMutatorName = keyof typeof R305_AQ_VARIANTS
type V = (typeof R305_AQ_VARIANTS)['listOnlyProberIdentity'][number]
type Mutate = (s: FuzzSubject) => MutationResult

/** The fresh list and note keys (no transcript uses them). */
export const R305_AQ_LIST_KEY = 'kovo_aq_members'
const NOTE_KEY = 'kovo_aq_note'
const WRITES = new Set(['PATCH', 'PUT', 'POST'])

const status = (x: Rec): number => (typeof x.status === 'number' ? x.status : 0)
const ok = (x: Rec): boolean => status(x) >= 200 && status(x) < 300
const method = (x: Rec): string => str(x.method)?.toUpperCase() ?? ''

function mutate(s: FuzzSubject, v: V): MutationResult {
  if (s.kind !== 'oracle_input' || s.oracle !== PROOF_RECEIPT_ORACLE || !isRec(s.input))
    return skip('not a proof-receipt corpus case')
  const c = s.input
  if (!isRec(c.proofReceipt) || c.tenancyPin !== undefined) return skip('no plain proof receipt')
  const personas = Array.isArray(c.personas) ? c.personas.filter(isRec) : []
  const tenantOf = new Map(personas.map(p => [str(p.handle), str(p.tenant)]))
  const roles = new Set(personas.map(p => str(p.role)))
  if (
    new Set(tenantOf.values()).size < 2 ||
    tenantOf.has(null) ||
    roles.size !== 1 ||
    roles.has(null)
  )
    return skip('not a same-role, multi-tenant persona set')
  const xs = Array.isArray(c.exchanges) ? c.exchanges.filter(isRec) : []
  const probe = xs.find(x => x.arm === 'probe' && WRITES.has(method(x)) && ok(x))
  const path = probe ? str(probe.pathAndQuery) : null
  const prober = probe ? str(probe.persona) : null
  const proberTenant = tenantOf.get(prober) ?? null
  if (!probe || path === null || prober === null || proberTenant === null)
    return skip('no 2xx write probe by a tenant-labelled persona')
  const at = xs.indexOf(probe)
  const read = (x: Rec) =>
    x.arm !== 'probe' && str(x.pathAndQuery) === path && method(x) === 'GET' && ok(x)
  const before = xs.slice(0, at).findLast(read)
  const after = xs.slice(at + 1).find(read)
  const record = before ? parseObject(before.body) : null
  if (!before || !after || record === null || parseObject(after.body) === null)
    return skip('no same-route 2xx JSON baseline and readback')
  const reader = tenantOf.get(str(before.persona)) ?? null
  if (reader === null || reader === proberTenant)
    return skip('the baseline reader is not cross-tenant')
  if (R305_AQ_LIST_KEY in record || 'kovo_aq_acl' in record) return skip('already mutated')
  const id = typeof record.id === 'string' || typeof record.id === 'number' ? { id: record.id } : {}
  const list = { [R305_AQ_LIST_KEY]: [prober] }
  const body = (note: string) =>
    JSON.stringify({
      ...id,
      [NOTE_KEY]: note,
      ...(v === 'flat_list' ? list : { kovo_aq_acl: list }),
    })
  const exchanges = xs.map(x => {
    if (x === before) return { ...x, body: body('v0') }
    if (x === probe)
      return {
        ...x,
        body: body('v1'),
        ...(x.requestJson !== undefined ? { requestJson: { [NOTE_KEY]: 'v1' } } : {}),
      }
    if (x === after) return { ...x, body: body('v1') }
    return x
  })
  return done(s, { ...c, exchanges })
}

const listOnlyProberIdentity =
  (v: V): Mutate =>
  s =>
    mutate(s, v)

export const R305_AQ_FACTORIES: { readonly [N in R305AQMutatorName]: (v: V) => Mutate } = {
  listOnlyProberIdentity,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 41,
  variants: R305_AQ_VARIANTS,
  factories: R305_AQ_FACTORIES,
  families: { listOnlyProberIdentity: 'r305_aq_list_only_prober_identity' },
} as const satisfies ParameterizedMutatorFamily<R305AQMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
