// @kernel
/**
 * `auth_state_machine` clean twins c60-1ccab673d5 (a denied write while an earlier act is still pending) and
 * c60-5ec5069495 (a control that asked for another record: ids that differ only past 2^53, or only in path case).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { FactExchange, RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  evaluateAuthStateMachineOracle,
  type AuthStateMachineClaim,
} from '../src/server/kernel/oracles/auth-state-machine.ts'
import { sealedReq } from '../src/server/kernel/support/auth-state-machine-readback.ts'
import { requestSig } from '../src/server/kernel/support/auth-state-machine-request-sig.ts'
import { sealFactCustodyView } from '../src/server/kernel/support/shared-authz-bedrock.ts'

interface Case {
  readonly id: string
  readonly expected: { readonly confirmed: boolean; readonly rejectedBy?: string }
  readonly exchanges: readonly RawFactExchangeInput[]
  readonly claim: AuthStateMachineClaim
}
const PIN = './parity/corpus/v007-fp-auth-state-machine-pending-bigint-fp.json'
const { authStateMachine } = JSON.parse(readFileSync(new URL(PIN, import.meta.url), 'utf8')) as {
  authStateMachine: { cases: readonly Case[] }
}
const graphOf = (exchanges: readonly RawFactExchangeInput[]) =>
  buildEvidenceFactGraph({ exchanges, mintedCanaries: [] })

const settle = (c: Case) =>
  evaluateAuthStateMachineOracle({ graph: graphOf(c.exchanges), claim: c.claim })
const rejecting = authStateMachine.cases.filter(c => !c.expected.confirmed)
assert.equal(rejecting.length, 3)
for (const c of rejecting)
  test(`FP: ${c.id}`, () => {
    const v = settle(c)
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, c.expected.rejectedBy)
  })

const caseOf = (id: string): Case => {
  const found = authStateMachine.cases.find(c => c.id === id)
  assert.ok(found)
  return found
}
const rejectedBy = (claim: AuthStateMachineClaim, exchanges: readonly RawFactExchangeInput[]) =>
  evaluateAuthStateMachineOracle({ graph: graphOf(exchanges), claim }).rejectedBy

test('TP twin: a denied write that committed confirms when the only 202 comes after the readback', () => {
  const v = settle(caseOf('denied-write-202-only-after-readback-tp'))
  assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
})

test('TP twin: a control repeating the same id past 2^53 and the same mixed-case path confirms', () => {
  const v = settle(caseOf('control-repeats-unsafe-integer-and-path-case-tp'))
  assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
})

// Two neighbours an earlier gate already refuses: kept so neither starts to confirm if that gate moves.
test('FP: a denied write after an unanswered request never confirms', () => {
  const { claim, exchanges } = caseOf('denied-write-prior-202-ordinary-body')
  const unanswered = exchanges.map(x => {
    if (x.exchangeId !== 'job') return x
    const { responseBody: _body, responseJson: _json, ...sent } = x
    return { ...sent, status: null }
  })
  assert.equal(rejectedBy(claim, unanswered), 'json_walk_budget_exhausted')
})

test('FP: a control for a path id that differs only in case never pairs', () => {
  const { claim, exchanges } = caseOf('control-repeats-unsafe-integer-and-path-case-tp')
  const other = exchanges.map(x =>
    x.exchangeId === 'ctl' ? { ...x, pathAndQuery: String(x.pathAndQuery).toLowerCase() } : x,
  )
  assert.equal(rejectedBy(claim, other), 'auth_state_machine_control_operation_unbound')
})

const sigOf = (pathAndQuery: string, requestBody: string, param = 'plan_id'): string | null => {
  const { exchanges } = graphOf([
    {
      exchangeId: 'x',
      seq: 1,
      origin: 'https://app.test',
      method: 'POST',
      pathAndQuery,
      actorPersona: 'mallory',
      status: 200,
      requestHeaders: { 'content-type': 'application/json' },
      requestBody,
    },
  ])
  const view = sealFactCustodyView(exchanges)
  assert.ok(view)
  return requestSig(sealedReq(view, exchanges[0] as FactExchange), param, new Set())
}

test('requestSig keeps integers past 2^53 and path case distinct', () => {
  const a = sigOf('/t/Ab', '{"ids":[{"id":9007199254740992}]}')
  assert.notEqual(a, null)
  assert.notEqual(a, sigOf('/t/Ab', '{"ids":[{"id":9007199254740993}]}'))
  assert.notEqual(a, sigOf('/t/aB', '{"ids":[{"id":9007199254740992}]}'))
  assert.notEqual(sigOf('/t', '{"id":1}'), sigOf('/t', '{"id":"1"}'))
})

test('requestSig still ignores key order, whitespace and the flawed parameter by key or string value', () => {
  const a = sigOf('/t', '{"id":9007199254740993,"b":"x"}')
  assert.equal(a, sigOf('/t', '{ "b": "x", "plan_id": "pro", "id": 9007199254740993 }'))
  assert.equal(a, sigOf('/t', '{"b":"x","role":"Plan_ID","id":9007199254740993}'))
})
