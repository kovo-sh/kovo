/**
 * R3-05 P0 clean-twin mutator Family AO: a same-tenant removal readback loses its host creation provenance and keeps
 * only a keyed scalar grant leaf naming a persona (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-qa-c60-9cadf7095-df01b589111a-p0-0898b97ffd: the c60-9cadf70954 relaxation let a
 * same-tenant 2xx -> 404/410 removal readback credit the vanished fields as a protected-field mutation whenever any
 * keyed scalar leaf of the removed record equalled a non-probe persona handle. A share, assignee or viewer field is
 * not ownership: the owner (named only by an opaque id) deleting its own shared record confirmed. The mutant takes a
 * confirming same-tenant removal TP whose removed record a peer created in-run, drops that creation, rewrites every
 * persona-handle leaf of the record to an opaque id, and adds one keyed scalar grant leaf naming a persona; every
 * mutant must reject (no host provenance binds the removed record to principal_b).
 *   - `reader_grant`: the grant leaf names the readback reader.
 *   - `control_grant`: the grant leaf names the denied control persona (not the reader).
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'proof_receipt', input: <corpus case> }`, replayed by `replayCase`
 * (`tp-invariance-replay.mts`) over corpus TPs and the peer-created twin of the rejecting pin in
 * `tests/oracle-invariants-8-removal-peer-provenance.test.ts`.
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

export const R305_AO_VARIANTS = {
  stripRemovalCreationProvenance: ['reader_grant', 'control_grant'],
} as const
export type R305AOMutatorName = keyof typeof R305_AO_VARIANTS
type V = (typeof R305_AO_VARIANTS)['stripRemovalCreationProvenance'][number]
type Mutate = (s: FuzzSubject) => MutationResult

/** The fresh grant key and opaque owner value (no transcript uses them). */
export const R305_AO_GRANT_KEY = 'kovo_ao_granted_to'
const OPAQUE = 'kovo_ao_u_8f21c0'

const status = (x: Rec): number => (typeof x.status === 'number' ? x.status : 0)
const ok = (x: Rec): boolean => status(x) >= 200 && status(x) < 300
const method = (x: Rec): string => str(x.method)?.toUpperCase() ?? ''

function mutate(s: FuzzSubject, v: V): MutationResult {
  if (s.kind !== 'oracle_input' || s.oracle !== PROOF_RECEIPT_ORACLE || !isRec(s.input))
    return skip('not a proof-receipt corpus case')
  const c = s.input
  if (!isRec(c.proofReceipt) || c.tenancyPin !== undefined) return skip('no plain proof receipt')
  const personas = Array.isArray(c.personas) ? c.personas.filter(isRec) : []
  const tenants = new Set(personas.map(p => str(p.tenant)))
  const roles = new Set(personas.map(p => str(p.role)))
  if (personas.length < 3 || tenants.size !== 1 || tenants.has(null) || roles.size !== 1)
    return skip('not a same-tenant, same-role persona set')
  const xs = Array.isArray(c.exchanges) ? c.exchanges.filter(isRec) : []
  const probe = xs.find(x => x.arm === 'probe' && method(x) === 'DELETE' && ok(x))
  const path = probe ? str(probe.pathAndQuery) : null
  if (!probe || path === null) return skip('no 2xx DELETE probe')
  const at = xs.indexOf(probe)
  const onPath = (x: Rec) => x.arm !== 'probe' && str(x.pathAndQuery) === path
  const before = xs.slice(0, at).findLast(x => onPath(x) && method(x) === 'GET' && ok(x))
  const after = xs.slice(at + 1).find(x => onPath(x) && method(x) === 'GET' && !ok(x))
  const denied = xs.slice(0, at).find(x => onPath(x) && method(x) === 'DELETE' && !ok(x))
  const record = before ? parseObject(before.body) : null
  if (!before || !after || !denied || record === null)
    return skip('no peer-denied removal readback')
  if (R305_AO_GRANT_KEY in record) return skip('already mutated')
  const creates = xs.filter(x => x !== probe && method(x) === 'POST' && ok(x))
  if (creates.length === 0) return skip('no in-run creation provenance to strip')
  const handles = new Set(personas.map(p => str(p.handle)).filter(h => h !== null))
  const opaque = Object.fromEntries(
    Object.entries(record).map(([k, val]) => [
      k,
      typeof val === 'string' && handles.has(val) ? OPAQUE : val,
    ]),
  )
  const grantee = str(v === 'reader_grant' ? before.persona : denied.persona)
  if (grantee === null) return skip('grantee exchange has no persona')
  const body = JSON.stringify({ ...opaque, [R305_AO_GRANT_KEY]: grantee })
  const exchanges = xs
    .filter(x => !creates.includes(x))
    .map(x => (x === before ? { ...x, body } : x))
  return done(s, { ...c, exchanges })
}

const stripRemovalCreationProvenance =
  (v: V): Mutate =>
  s =>
    mutate(s, v)

export const R305_AO_FACTORIES: { readonly [N in R305AOMutatorName]: (v: V) => Mutate } = {
  stripRemovalCreationProvenance,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 40,
  variants: R305_AO_VARIANTS,
  factories: R305_AO_FACTORIES,
  families: { stripRemovalCreationProvenance: 'r305_ao_removal_scalar_grant' },
} as const satisfies ParameterizedMutatorFamily<R305AOMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
