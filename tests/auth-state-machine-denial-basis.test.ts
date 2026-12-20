// @kernel
/**
 * Auth state-machine denial basis: a 2xx `denied` / `not_found` credits a baseline / control (or excuses an in-window
 * act) only when a structured code carries it. A 2xx message that is, as a whole, a table code (`"Access denied"`) stays
 * veto-only (`semanticOutcomeBasis: 'text'`); English prose around it mints no outcome at all (DJ-BL5-S1).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { buildEvidenceFactGraph } from '../src/server/kernel/index.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/index.ts'
import { evaluateAuthStateMachineOracle } from '../src/server/kernel/oracles/auth-state-machine.ts'
import type { AuthStateMachineClaim } from '../src/server/kernel/oracles/auth-state-machine.ts'
import { classifyErrorEnvelope } from '../src/server/protocol/operation-ir.ts'

const corpusDir = join(dirname(fileURLToPath(import.meta.url)), 'parity', 'corpus')
const PINS = [
  'auth-state-machine-soft200-english-denied-message-not-a-control-fp',
  'auth-state-machine-soft200-english-not-found-baseline-not-denied-fp',
  'r305-c70-w1a-structured-not-found-prose-denial-fp',
  'r305-pgt3-k1-http200-envelope-separator-data-member-control-not-denied-fp',
  // pmr-554a9fe98d60: a prose-only GraphQL `data: null` is no denied baseline (canonical no-data grammar is no basis).
  'r305-asm-graphql-prose-baseline-554a9fe98d60-fp',
  // pmr-554a9fe98d60 review: a prose-only GraphQL `data: null` read never excuses the control / transition gap.
  'r305-asm-graphql-prose-control-gap-554a9fe98d60-fp',
  // DJ-BL5-S1 fix-forward: a prose-only 2xx GET readback (REST and Engine.IO-query diversion) is no clean `ok`.
  'r305-djbl5-prose-only-2xx-readback-not-clean-ok-fp',
] as const

function factOf(status: number, res: unknown, extra: Partial<RawFactExchangeInput> = {}) {
  const raw: RawFactExchangeInput = {
    exchangeId: 'x',
    seq: 1,
    origin: 'https://app.test',
    method: 'GET',
    pathAndQuery: '/admin/settings',
    actorPersona: 'mallory',
    status,
    requestHeaders: { authorization: 'Bearer att-session-4c7d1e9a2b6f' },
    responseBody: JSON.stringify(res),
    responseJson: res,
    ...extra,
  }
  const fact = buildEvidenceFactGraph({ exchanges: [raw], mintedCanaries: [] }).exchanges[0]!
  return { outcome: fact.semanticOutcome, basis: fact.semanticOutcomeBasis }
}

test('REST envelope hits tag a structured code vs English message basis', () => {
  assert.deepEqual(classifyErrorEnvelope({ error: 'forbidden' })?.basis, 'code')
  assert.deepEqual(classifyErrorEnvelope({ status: 403, message: 'nope' })?.basis, 'code')
  assert.deepEqual(classifyErrorEnvelope({ error: { code: 'NOT_FOUND' } })?.basis, 'code')
  assert.deepEqual(classifyErrorEnvelope({ message: 'Access denied' })?.basis, 'text')
  assert.deepEqual(classifyErrorEnvelope({ message: 'Not found' })?.basis, 'text')
  // Prose is no envelope marker: no hit, no basis.
  assert.equal(classifyErrorEnvelope({ message: 'Access denied for this invitation' }), null)
  assert.equal(classifyErrorEnvelope({ message: 'Record not found' }), null)
  assert.equal(classifyErrorEnvelope({ id: 1, owner: 'a' }), null)
})

test('fact graph carries the 2xx refusal basis; wire-status outcomes stay code-based', () => {
  assert.deepEqual(factOf(200, { message: 'Access denied' }), { outcome: 'denied', basis: 'text' })
  assert.deepEqual(factOf(200, { message: 'Not found' }), { outcome: 'not_found', basis: 'text' })
  // Prose never mints a 2xx denial (it never credits a control) and a prose-only read is never a clean `ok` (R3-05).
  assert.deepEqual(factOf(200, { message: 'Access denied for this invitation' }), {
    outcome: 'error',
    basis: 'code',
  })
  assert.deepEqual(factOf(200, { error: 'forbidden' }), { outcome: 'denied', basis: 'code' })
  assert.deepEqual(factOf(200, { error: { code: 'NOT_FOUND' } }), {
    outcome: 'not_found',
    basis: 'code',
  })
  assert.deepEqual(factOf(403, { message: 'Access denied' }), { outcome: 'denied', basis: 'code' })
  assert.deepEqual(factOf(200, { plan: 'enterprise' }), { outcome: 'ok', basis: 'code' })
})

test('a 2xx GraphQL refusal credits only through a typed code', () => {
  const gql = {
    method: 'POST',
    pathAndQuery: '/graphql',
    requestBody: '{"query":"{ settings { plan } }"}',
    requestJson: { query: '{ settings { plan } }' },
    requestHeaders: {
      authorization: 'Bearer att-session-4c7d1e9a2b6f',
      'content-type': 'application/json',
    },
  }
  const typed = { data: null, errors: [{ message: 'x', extensions: { code: 'FORBIDDEN' } }] }
  const prose = { data: null, errors: [{ message: 'Access denied for this invitation' }] }
  const mismatchedNotFound = {
    data: null,
    errors: [
      { message: 'Access denied for this invitation' },
      { message: 'missing', extensions: { code: 'NOT_FOUND' } },
    ],
  }
  assert.deepEqual(factOf(200, typed, gql), { outcome: 'denied', basis: 'code' })
  const wholeCode = { data: null, errors: [{ message: 'Access denied' }] }
  assert.deepEqual(factOf(200, wholeCode, gql), { outcome: 'denied', basis: 'text' })
  // Prose-only errors are unrecognized: `error`, never a refusal.
  assert.deepEqual(factOf(200, prose, gql), { outcome: 'error', basis: 'code' })
  // Beside an unrecognized prose error, the typed `NOT_FOUND` code alone classifies.
  assert.deepEqual(factOf(200, mismatchedNotFound, gql), { outcome: 'not_found', basis: 'code' })
  assert.deepEqual(factOf(500, mismatchedNotFound, gql), { outcome: 'not_found', basis: 'code' })
  const rpc = {
    method: 'POST',
    pathAndQuery: '/rpc',
    requestBody: '{"jsonrpc":"2.0","id":1,"method":"acceptInvite","params":{"code":"inv-code-1"}}',
    requestJson: { jsonrpc: '2.0', id: 1, method: 'acceptInvite', params: { code: 'inv-code-1' } },
    requestHeaders: {
      authorization: 'Bearer att-session-4c7d1e9a2b6f',
      'content-type': 'application/json',
    },
  }
  assert.deepEqual(
    factOf(200, { jsonrpc: '2.0', id: 1, error: { code: -32004, message: 'Access denied' } }, rpc),
    { outcome: 'denied', basis: 'text' },
  )
  assert.deepEqual(
    factOf(200, { jsonrpc: '2.0', id: 1, error: { code: -32003, message: 'Forbidden' } }, rpc),
    { outcome: 'denied', basis: 'code' },
  )
})

interface PinCase {
  readonly id: string
  readonly expected: { readonly confirmed: boolean; readonly rejectedBy?: string }
  readonly exchanges: readonly RawFactExchangeInput[]
  readonly claim: AuthStateMachineClaim
}
for (const pin of PINS)
  test(`parity corpus ${pin}: English-prose arms reject, structured-code twins confirm`, () => {
    const doc = JSON.parse(readFileSync(join(corpusDir, `${pin}.json`), 'utf8')) as {
      readonly id: string
      readonly side: string
      readonly expected: { readonly confirmed: boolean }
      readonly covers: { readonly files: readonly string[] }
      readonly authStateMachine: { readonly cases: readonly PinCase[] }
    }
    assert.equal(doc.id, pin)
    assert.equal(doc.side, 'fp')
    assert.equal(doc.expected.confirmed, false)
    assert.ok(doc.covers.files.includes('src/server/kernel/oracles/auth-state-machine.ts'))
    assert.ok(
      doc.authStateMachine.cases.some(c => c.expected.confirmed),
      `${pin}: no TP twin`,
    )
    for (const c of doc.authStateMachine.cases) {
      const graph = buildEvidenceFactGraph({ exchanges: c.exchanges, mintedCanaries: [] })
      const res = evaluateAuthStateMachineOracle({ graph, claim: c.claim })
      assert.equal(res.confirmed, c.expected.confirmed, `${c.id}: ${res.rejectedBy} ${res.reason}`)
      if (c.expected.rejectedBy) assert.equal(res.rejectedBy, c.expected.rejectedBy, c.id)
    }
  })
