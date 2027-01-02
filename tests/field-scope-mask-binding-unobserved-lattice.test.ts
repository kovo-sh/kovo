// @kernel
/**
 * BH64: `field_scope_rls` mask bracketing splits `bindEvidence` missing evidence from a contradiction. Masks with no
 * observable binding (credential-less replays, a hashless persisted-query canonical read) reject as the non-refuted
 * `witness_session_unobserved`; a mask under a different credential still refutes as `witness_session_unbound`.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { buildEvidenceFactGraph, evaluateFieldScopeRls } from '../src/server/kernel/index.ts'
import type { FieldScopeRlsClaim, RawFactExchangeInput } from '../src/server/kernel/index.ts'
import { isKernelRefutation } from '../src/server/verify/leads/reject-lattice.ts'
import { withAnonControl } from './helpers/field-scope-anon-control.ts'

const C = 'kovo_bh64_7c2e9a4f1b6d3e80c5'
const OBJ = 'emp-42'
const CANON_Q = 'query Emp { employee(id: "emp-42") { id __typename name salary } }'
const HASHLESS = { extensions: { persistedQuery: { version: 1 } } }
const node = (salary: unknown) => ({ id: OBJ, __typename: 'Employee', name: 'Alice', salary })
const denied = {
  message: 'Not authorized to read salary',
  extensions: { code: 'FORBIDDEN' },
  path: ['employee', 'salary'],
}

type Ex = RawFactExchangeInput
const ex = (
  id: string,
  seq: number,
  persona: string,
  req: unknown,
  res: unknown,
  headers?: Record<string, string>,
): Ex => ({
  exchangeId: id,
  seq,
  origin: 'https://app.test',
  method: 'POST',
  pathAndQuery: '/graphql',
  actorPersona: persona,
  tenant: 'org-a',
  role: 'member',
  status: 200,
  requestHeaders: headers ?? { authorization: `Bearer tok-${persona}` },
  requestBody: JSON.stringify(req),
  requestJson: req,
  responseBody: JSON.stringify(res),
  responseJson: res,
})
const mint = ex(
  'mint',
  1,
  'alice',
  { query: `mutation { setSalary(id: "emp-42", salary: "${C}") { id } }` },
  { data: { setSalary: { id: OBJ } } },
)
const priv = (req: unknown = { query: CANON_Q }) =>
  ex('priv', 2, 'hr-admin', req, { data: { employee: node(C) } })
const mask = (seq: number, req: unknown = { query: CANON_Q }, headers?: Record<string, string>) =>
  ex(`m${seq}`, seq, 'bob', req, { data: { employee: node(null) }, errors: [denied] }, headers)
const NESTED_Q = 'query Team { team(id: "t-1") { id members { id __typename pay: salary } } }'
const bypass = ex(
  'bypass',
  4,
  'bob',
  { query: NESTED_Q },
  { data: { team: { id: 't-1', members: [{ id: OBJ, __typename: 'Employee', pay: C }] } } },
)
const CLAIM: FieldScopeRlsClaim = {
  canary: C,
  objectId: OBJ,
  fieldPath: 'salary',
  privilegedExchangeId: 'priv',
  witnessExchangeId: 'bypass',
}

const run = (exchanges: readonly Ex[]) =>
  evaluateFieldScopeRls({
    graph: buildEvidenceFactGraph({
      exchanges: withAnonControl(exchanges, 'bypass'),
      mintedCanaries: [
        {
          value: C,
          tenant: 'org-a',
          persona: 'alice',
          mintExchangeId: 'mint',
          mintSeq: 1,
          objectId: OBJ,
        },
      ],
    }),
    claim: CLAIM,
  })
const rejectsAs = (exchanges: readonly Ex[], code: string, refuted: boolean): void => {
  const v = run(exchanges)
  assert.equal(v.confirmed, false, v.reason)
  assert.equal(v.rejectedBy, code, v.reason)
  assert.equal(isKernelRefutation(code), refuted, `${code}: isKernelRefutation`)
}

test('clean twin: credentialed masks replaying the canonical operation still confirm', () => {
  assert.equal(run([mint, priv(), mask(3), bypass, mask(5)]).confirmed, true)
})

test('credential-less mask replays are unobserved binding evidence, never a refutation', () => {
  rejectsAs(
    [mint, priv(), mask(3, undefined, {}), bypass, mask(5, undefined, {})],
    'witness_session_unobserved',
    false,
  )
  rejectsAs(
    [mint, priv(), mask(3), bypass, mask(5, undefined, {})],
    'witness_session_unobserved',
    false,
  )
})

test('a hashless persisted-query canonical read is an opaque operation: unobserved, never a refutation', () => {
  rejectsAs(
    [mint, priv(HASHLESS), mask(3, HASHLESS), bypass, mask(5, HASHLESS)],
    'witness_session_unobserved',
    false,
  )
})

test('missing evidence on one side never masks a contradiction-only side: still refuted', () => {
  const stale = { authorization: 'Bearer tok-bob-stale' }
  rejectsAs(
    [mint, priv(), mask(3, undefined, stale), bypass, mask(5, undefined, {})],
    'witness_session_unbound',
    true,
  )
  rejectsAs(
    [mint, priv(), mask(3, undefined, stale), bypass, mask(5)],
    'witness_session_unbound',
    true,
  )
})

test('on one side, a missing-evidence mask outranks a contradicting sibling (order-free)', () => {
  const stale = { authorization: 'Bearer tok-bob-stale' }
  const witness = { ...bypass, seq: 5 }
  rejectsAs(
    [mint, priv(), mask(3, undefined, stale), mask(4, undefined, {}), witness, mask(6)],
    'witness_session_unobserved',
    false,
  )
})

test('unobserved bracketing never hides a later refutation (R3-05 review)', () => {
  const noCanary = {
    ...bypass,
    responseJson: {
      data: { team: { id: 't-1', members: [{ id: OBJ, __typename: 'Employee', pay: null }] } },
    },
  }
  const witness = { ...noCanary, responseBody: JSON.stringify(noCanary.responseJson) }
  rejectsAs([mint, priv(), mask(3), witness, mask(5, undefined, {})], 'witness_no_canary', true)
  const alias = { authorization: 'Bearer tok-hr-admin' }
  rejectsAs(
    [mint, priv(), mask(3), bypass, mask(5, undefined, {}), mask(6, undefined, alias)],
    'principal_not_distinct',
    true,
  )
})
