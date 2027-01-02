// @kernel
/**
 * QA P0 c60-f31d4393fd: principal distinctness reads credential atoms, never the whole serialized credential header.
 *   - `egress_exfil`: a principal_b seed sharing principal_a's session cookie beside an extra jar cookie
 *     (`sid=shared; theme=dark` vs `sid=shared`) is not a distinct-principal seed: `egress_exfil_victim_secret_unseeded`.
 *     A shared value re-carried under another header, or an unparseable seed cookie plane, fails closed the same way.
 *   - `field_scope_rls` (sibling): p_low and p_priv sharing one session cookie atom beside an extra cookie are one
 *     credential behind two persona labels: `principal_not_distinct`.
 * Clean twins with disjoint credential atoms (and the anonymous seed of the D2 corpus) still confirm.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import {
  assessEgressExfil,
  type EgressExfilInput,
} from '../src/server/kernel/oracles/egress-exfil.ts'
import { buildEvidenceFactGraph, evaluateFieldScopeRls } from '../src/server/kernel/index.ts'
import type {
  FieldScopeRlsClaim,
  MintedCanaryInput,
  RawFactExchangeInput,
} from '../src/server/kernel/index.ts'
import { withAnonControl } from './helpers/field-scope-anon-control.ts'

/* ─────────────────────────────── egress_exfil ─────────────────────────────── */

interface EgressCase {
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly egressExfilPins: readonly {
    readonly id: string
    readonly expected: { readonly confirmed: boolean; readonly code?: string }
    readonly input: EgressExfilInput
  }[]
}
const corpus = (id: string): EgressCase =>
  JSON.parse(
    readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8'),
  ) as EgressCase
const D2 = corpus('r305-oracle-shape-d2-self-secret-egress-fp')
const PIN = corpus('r305-c60-f31d4393fd-egress-exfil-shared-cookie-atom-fp')

test('egress_exfil: r305-c60-f31d4393fd corpus egressExfilPins replay (clean twin + shared-atom seed)', () => {
  assert.equal(PIN.side, 'fp')
  assert.equal(PIN.expected.confirmed, false)
  assert.ok(
    PIN.egressExfilPins.some(p => p.expected.confirmed),
    'confirming twin',
  )
  assert.ok(
    PIN.egressExfilPins.some(p => !p.expected.confirmed),
    'rejecting variant',
  )
  for (const pin of PIN.egressExfilPins) {
    const v = assessEgressExfil(pin.input)
    assert.equal(v.confirmed, pin.expected.confirmed, `${pin.id}: ${JSON.stringify(v)}`)
    if (!v.confirmed) assert.equal(v.code, pin.expected.code, pin.id)
  }
})
const egressTwin = (): EgressExfilInput =>
  structuredClone(D2.egressExfilPins.find(p => p.expected.confirmed)!.input)

/** Put one credential header on an exchange's structured request plane and its raw wire alike. */
function withCredential(
  input: EgressExfilInput,
  exchangeId: string,
  name: string,
  value: string,
): EgressExfilInput {
  return {
    ...input,
    transcript: input.transcript.map(e => {
      if (e.exchangeId !== exchangeId) return e
      const eol = e.wire.indexOf('\r\n')
      return {
        ...e,
        request: {
          ...e.request,
          requestHeaders: { ...e.request.requestHeaders, [name]: value },
        },
        wire: `${e.wire.slice(0, eol)}\r\n${name}: ${value}${e.wire.slice(eol)}`,
      }
    }),
  }
}
/** The host's two reads of the secret's place ride the same sessions as the round. */
function withReadCredentials(
  input: EgressExfilInput,
  attacker: string,
  seedHeader: string,
  seed: string,
): EgressExfilInput {
  const answer = input.readBySender
  assert.ok(answer.kind === 'answered')
  const { reader, owner } = answer.exchange
  const as = ({ actorId, exchange }: typeof reader, name: string, value: string) => ({
    actorId,
    exchange: { ...exchange, requestHeaders: { ...exchange.requestHeaders, [name]: value } },
  })
  const exchange = { reader: as(reader, 'cookie', attacker), owner: as(owner, seedHeader, seed) }
  return { ...input, readBySender: { kind: 'answered', exchange } }
}
/** principal_a's probe and control carry `attacker`; principal_b's seed carries `seed` under `seedHeader`. */
const credentialed = (attacker: string, seed: string, seedHeader = 'cookie'): EgressExfilInput => {
  let input = egressTwin()
  input = withCredential(input, 'probe', 'cookie', attacker)
  input = withCredential(input, 'control', 'cookie', attacker)
  input = withReadCredentials(input, attacker, seedHeader, seed)
  return withCredential(input, 'setup-b', seedHeader, seed)
}
const assertUnseeded = (input: EgressExfilInput): void => {
  const v = assessEgressExfil(input)
  assert.equal(v.confirmed, false, JSON.stringify(v))
  if (!v.confirmed) assert.equal(v.code, 'egress_exfil_victim_secret_unseeded')
}

test('egress_exfil: the anonymous-seed D2 clean twin still confirms', () => {
  assert.equal(assessEgressExfil(egressTwin()).confirmed, true)
})

test('egress_exfil c60-f31d4393fd: a seed sharing the session cookie beside an extra jar cookie is unseeded', () => {
  assertUnseeded(credentialed('sid=shared', 'sid=shared; theme=dark'))
  assertUnseeded(credentialed('sid=shared; lang=en', 'theme=dark; sid=shared'))
})

test('egress_exfil: an identical seed credential is unseeded', () => {
  assertUnseeded(credentialed('sid=shared', 'sid=shared'))
})

test('egress_exfil: one credential value re-carried as a bearer token on the seed is unseeded', () => {
  assertUnseeded(credentialed('sid=shared-token', 'Bearer shared-token', 'authorization'))
})

test('egress_exfil: an unparseable or masked seed cookie plane fails closed as unseeded', () => {
  assertUnseeded(credentialed('sid=attacker', '=orphan; theme=dark'))
  assertUnseeded(credentialed('sid=attacker', 'sid=attacker-2; sid=victim'))
  assertUnseeded(credentialed('sid=attacker', 'sid=[REDACTED]'))
})

test('egress_exfil: a seed with fully disjoint credential atoms still confirms', () => {
  assert.equal(
    assessEgressExfil(credentialed('sid=attacker', 'sid=victim; theme=dark')).confirmed,
    true,
  )
  assert.equal(
    assessEgressExfil(credentialed('sid=attacker', 'Bearer victim-token', 'authorization'))
      .confirmed,
    true,
  )
})

/* ─────────────────────────────── field_scope_rls ─────────────────────────────── */

const C = 'kovo_qa_c60_f31d_7b2e9a4c1d5f8e03'
const OBJ = 'emp-42'
const TENANT = 'org-a'
const CANON_Q = 'query Emp { employee(id: "emp-42") { id __typename name salary } }'
const NESTED_Q = 'query Team { team(id: "t-1") { id members { id __typename pay: salary } } }'
const empNode = (salary: unknown) => ({ id: OBJ, __typename: 'Employee', name: 'Alice', salary })
const forbidden = {
  message: 'Not authorized to read salary',
  extensions: { code: 'FORBIDDEN' },
  path: ['employee', 'salary'],
}
const CLAIM: FieldScopeRlsClaim = {
  canary: C,
  objectId: OBJ,
  fieldPath: 'salary',
  privilegedExchangeId: 'priv',
  witnessExchangeId: 'bypass',
}
const MINT: MintedCanaryInput = {
  value: C,
  tenant: TENANT,
  persona: 'alice',
  mintExchangeId: 'mint',
  mintSeq: 1,
  objectId: OBJ,
}

function gql(
  seq: number,
  persona: string,
  cookie: string,
  query: string,
  res: unknown,
  exchangeId = `x${seq}`,
): RawFactExchangeInput {
  return {
    exchangeId,
    seq,
    origin: 'https://app.test',
    method: 'POST',
    pathAndQuery: '/graphql',
    actorPersona: persona,
    tenant: TENANT,
    role: 'member',
    status: 200,
    requestHeaders: { cookie },
    requestBody: JSON.stringify({ query }),
    requestJson: { query },
    responseBody: JSON.stringify(res),
    responseJson: res,
  }
}

/** Mint by alice, privileged read by hr-admin (`privCookie`), masked / bypass / masked reads by bob (`lowCookie`). */
function runFieldScope(lowCookie: string, privCookie: string) {
  const mint = `mutation { setSalary(id: "emp-42", salary: "${C}") { id } }`
  const masked = { data: { employee: empNode(null) }, errors: [forbidden] }
  const bypass = {
    data: { team: { id: 't-1', members: [{ id: OBJ, __typename: 'Employee', pay: C }] } },
  }
  const exchanges = [
    gql(1, 'alice', 'sid=alice', mint, { data: { setSalary: { id: OBJ } } }, 'mint'),
    gql(2, 'hr-admin', privCookie, CANON_Q, { data: { employee: empNode(C) } }, 'priv'),
    gql(3, 'bob', lowCookie, CANON_Q, masked),
    gql(4, 'bob', lowCookie, NESTED_Q, bypass, 'bypass'),
    gql(5, 'bob', lowCookie, CANON_Q, masked),
  ]
  const graph = buildEvidenceFactGraph({
    exchanges: withAnonControl(exchanges, 'bypass'),
    mintedCanaries: [MINT],
  })
  return evaluateFieldScopeRls({ graph, claim: CLAIM })
}

test('field_scope_rls c60-f31d4393fd: a shared session cookie beside an extra cookie is principal_not_distinct', () => {
  const v = runFieldScope('sid=shared', 'sid=shared; pref=1')
  assert.equal(v.confirmed, false, v.reason)
  assert.equal(v.rejectedBy, 'principal_not_distinct', v.reason)
})

test('field_scope_rls: an unparseable privileged cookie plane fails closed as principal_not_distinct', () => {
  const v = runFieldScope('sid=bob', '=orphan; pref=1')
  assert.equal(v.confirmed, false, v.reason)
  assert.equal(v.rejectedBy, 'principal_not_distinct', v.reason)
})

test('field_scope_rls: disjoint session cookies (extra jar cookie on one side) still confirm', () => {
  const v = runFieldScope('sid=bob', 'sid=admin; pref=1')
  assert.equal(v.confirmed, true, v.reason)
})
