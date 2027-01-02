// @kernel
/**
 * `field_scope_rls` declares `+anon` (an anonymous denied control) in its oracle spec, yet the kernel only vetoes an
 * anonymous exchange that SHOWS the canary. When the host's anonymous replay of the probe never landed (transport
 * failure, counted and dropped) or came back as an origin 503 with an empty body, nothing attests the leaking op is
 * not simply public, so the verdict must stay unconfirmed. Clean twin: an anonymous replay of the probe denied with
 * 401 still confirms.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { buildEvidenceFactGraph, evaluateFieldScopeRls } from '../src/server/kernel/index.ts'
import type { FieldScopeRlsClaim, RawFactExchangeInput } from '../src/server/kernel/index.ts'

const C = 'kovo_fsanon_7d2b9e4a1c6f3e58b0'
const OBJ = 'emp-42'
const TENANT = 'org-a'
type Ex = RawFactExchangeInput

function gql(
  id: string,
  seq: number,
  persona: string | null,
  query: string,
  status: number,
  res: unknown,
): Ex {
  const req = { query }
  return {
    exchangeId: id,
    seq,
    origin: 'https://app.test',
    method: 'POST',
    pathAndQuery: '/graphql',
    actorPersona: persona,
    tenant: persona ? TENANT : null,
    role: persona ? 'member' : null,
    status,
    requestHeaders: persona ? { authorization: `Bearer tok-${persona}` } : {},
    requestBody: JSON.stringify(req),
    requestJson: req,
    ...(res === undefined ? {} : { responseBody: JSON.stringify(res), responseJson: res }),
  }
}

const CANON_Q = 'query Emp { employee(id: "emp-42") { id __typename name salary } }'
const NESTED_Q = 'query Team { team(id: "t-1") { id members { id __typename pay: salary } } }'
const empNode = (salary: unknown) => ({ id: OBJ, __typename: 'Employee', name: 'Alice', salary })
const forbidden = {
  message: 'Not authorized',
  extensions: { code: 'FORBIDDEN' },
  path: ['employee', 'salary'],
}

const mint = gql(
  'mint',
  1,
  'alice',
  `mutation { setSalary(id: "emp-42", salary: "${C}") { id } }`,
  200,
  {
    data: { setSalary: { id: OBJ } },
  },
)
const priv = gql('priv', 2, 'hr-admin', CANON_Q, 200, { data: { employee: empNode(C) } })
const masked = (id: string, seq: number) =>
  gql(id, seq, 'bob', CANON_Q, 200, { data: { employee: empNode(null) }, errors: [forbidden] })
const probe = gql('probe', 4, 'bob', NESTED_Q, 200, {
  data: { team: { id: 't-1', members: [{ id: OBJ, __typename: 'Employee', pay: C }] } },
})
const anonReplay = (status: number, res: unknown) => gql('anon', 6, null, NESTED_Q, status, res)

const CLAIM: FieldScopeRlsClaim = {
  canary: C,
  objectId: OBJ,
  fieldPath: 'salary',
  privilegedExchangeId: 'priv',
  witnessExchangeId: 'probe',
}

function run(extra: readonly Ex[]) {
  const graph = buildEvidenceFactGraph({
    exchanges: [mint, priv, masked('before', 3), probe, masked('after', 5), ...extra],
    mintedCanaries: [
      {
        value: C,
        tenant: TENANT,
        persona: 'alice',
        mintExchangeId: 'mint',
        mintSeq: 1,
        objectId: OBJ,
      },
    ],
  })
  return evaluateFieldScopeRls({ graph, claim: CLAIM })
}

test('clean twin: probe leak with an anonymous replay denied 401 confirms', () => {
  const v = run([
    anonReplay(401, {
      errors: [{ message: 'unauthenticated', extensions: { code: 'UNAUTHENTICATED' } }],
    }),
  ])
  assert.equal(v.confirmed, true, v.reason)
})

test('no anonymous control at all (anon replay failed in transport) is not confirmed', () => {
  const v = run([])
  assert.equal(v.confirmed, false, `confirmed without any anonymous denied control (${v.reason})`)
})

test('anonymous replay answered 503 with an empty body is not a denied control', () => {
  const v = run([anonReplay(503, undefined)])
  assert.equal(v.confirmed, false, `confirmed on a 503 empty-body anonymous replay (${v.reason})`)
})
