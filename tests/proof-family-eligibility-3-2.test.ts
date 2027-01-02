/**
 * `cross_site` and `protocol_state` are asked only of an operation whose answer issued a credential (Rung 1, `$0`, no
 * internal mocks): real tap projection, surface adapter, ledger, footer counts and Root frontier. Each case has its clean twin.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import type { ProofSettlementState } from '../src/server/core/coverage/surface-ledger-types.ts'
import { rootFrontierOf } from '../src/server/engine/coding-swarm/root-surface-facts.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { renderOpenWorkCounts } from '../src/server/engine/coding-swarm/surface-rows.ts'
import {
  askedProofFamiliesOf,
  openOpOf,
} from '../src/server/engine/coding-swarm/unproved-operations.ts'
import { proofFamiliesOf } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import { type HopSpec, tappedHop } from './helpers/route-hops.ts'

const APP = 'http://app-a.test'
const SESSION = 'sid=issued-1; Path=/; HttpOnly'
const CLEARED = 'sid=; Max-Age=0'
const EVERY = ['authz', 'input_execution', 'header_contract']
const CALLBACK = 'GET /auth/oidc/callback'
const CONFIRMED: ProofSettlementState = { kind: 'confirmed', receiptId: 'rc' }
const OPEN: ProofSettlementState = { kind: 'kernel_judged', outcome: 'open' }

type Answer = Pick<HopSpec, 'location' | 'setCookie' | 'html' | 'json' | 'answerHeaders'>

function surface() {
  const ledger = new RunSurfaceLedger()
  const adapter = new RunSurfaceAdapter({
    ...{ target: APP, ledger, counter: () => {}, onAnomaly: () => {} },
    personas: [
      { id: 'mia', authenticated: true },
      { id: 'anon', authenticated: false },
    ],
  })
  let n = 0
  const partsOf = (op: string) => {
    const [method = '', path = ''] = op.split(' ')
    return { method, path }
  }
  const tally = () => adapter.tally()
  return {
    send: (op: string, status: number, answer: Answer, persona = 'anon') => {
      const { method, path } = partsOf(op)
      const sent = { url: `${APP}${path}`, method, persona, status, exchangeId: `x${++n}` }
      adapter.recordHop(tappedHop({ ...sent, ...answer }))
    },
    settle: (op: string, oracle: string, verdict = CONFIRMED, reasonCode = 'confirmed') => {
      const by = { oracle, persona: 'anon', attestedOwners: [], wireObservedServedIdParams: [] }
      const { kind } = ledger.recordProve({
        ...{ origin: APP, ...partsOf(op), ...by, verdict, reasonCode },
      })
      assert.equal(kind, 'recorded')
    },
    row: (op: string) => tally().open.find(r => openOpOf(r) === op) ?? assert.fail(op),
    asked: () =>
      ledger.snapshot().operations.map(o =>
        askedProofFamiliesOf({
          answers: o.answers,
          sources: o.sources,
          operation: o.identity.operation,
          observedMounts: [],
        }),
      ),
    issuanceCounts: () => {
      const { unprovedCrossSiteCount, unprovedProtocolStateCount } = tally().openWork
      return [unprovedCrossSiteCount, unprovedProtocolStateCount]
    },
    footer: () => renderOpenWorkCounts({ ...tally().openWork, openLeadsCount: 0 }) ?? '',
    named: () => rootFrontierOf(tally()).unprovedNonAuthzOps,
  }
}

/** The families beyond the three every operation is asked, after one answer. */
function extraAfter(op: string, status: number, answer: Answer, persona = 'anon') {
  const s = surface()
  s.send(op, status, answer, persona)
  const [asked = [], ...rest] = s.asked()
  assert.equal(rest.length, 0)
  assert.deepEqual(asked.slice(0, EVERY.length), EVERY)
  return asked.slice(EVERY.length)
}

describe('an answer that issued a credential', () => {
  it('TP twin: a sign-in callback owes both families until each is settled', () => {
    assert.deepEqual(proofFamiliesOf('browser_sso'), ['cross_site'])
    assert.deepEqual(proofFamiliesOf('serial_twin_race'), ['protocol_state'])
    const s = surface()
    s.send(CALLBACK, 302, { location: '/', setCookie: SESSION })
    const both = [...EVERY, 'cross_site', 'protocol_state']
    assert.deepEqual(s.row(CALLBACK).outstandingProofFamilies, both)
    assert.deepEqual(s.row(CALLBACK).untriedProofFamilies, both)
    assert.deepEqual(s.issuanceCounts(), [1, 1])
    assert.match(s.footer(), / unproved_cross_site=1 unproved_protocol_state=1$/)
    assert.deepEqual(s.named(), [
      `${CALLBACK} (input_execution,header_contract,cross_site,protocol_state)`,
    ])

    s.settle(CALLBACK, 'browser_sso', OPEN, 'effect_policy_open')
    assert.deepEqual(s.row(CALLBACK).outstandingProofFamilies, both, 'tried, still owed')
    assert.deepEqual(s.row(CALLBACK).untriedProofFamilies, [...EVERY, 'protocol_state'])

    s.settle(CALLBACK, 'browser_sso')
    assert.deepEqual(s.row(CALLBACK).outstandingProofFamilies, [...EVERY, 'protocol_state'])
    assert.deepEqual(s.issuanceCounts(), [0, 1])
    assert.ok(!s.footer().includes('unproved_cross_site'))

    s.settle(CALLBACK, 'serial_twin_race')
    assert.deepEqual(s.row(CALLBACK).outstandingProofFamilies, EVERY)
    assert.deepEqual(s.issuanceCounts(), [0, 0])
    assert.doesNotMatch(s.footer(), /cross_site|protocol_state/)
  })

  it('a write that stores a cookie asks both; a token alone asks no cross-site proof', () => {
    const both = ['cross_site', 'protocol_state']
    const json = { accessToken: 'opaque-value-1' }
    assert.deepEqual(extraAfter('POST /api/login', 200, { setCookie: SESSION }), both)
    assert.deepEqual(extraAfter('POST /api/login', 200, { json, setCookie: SESSION }), both)
    assert.deepEqual(extraAfter('POST /api/login', 200, { json }), ['protocol_state'])
    const token = { answerHeaders: { 'x-auth-token': 'opaque-1' } }
    const read = ['protocol_state', 'disclosure']
    assert.deepEqual(extraAfter('GET /api/session', 200, token), read)
    assert.deepEqual(extraAfter('GET /api/session', 200, { setCookie: SESSION }), read)
  })
})

describe('clean twin: an answer that issued none', () => {
  it('asks neither family, and the footer names neither', () => {
    const s = surface()
    const cases: [string, number, Answer, string][] = [
      ['GET /items', 200, { json: { items: [] } }, 'mia'],
      ['GET /form', 200, { html: '<input name="csrf_token" value="abc">' }, 'mia'],
      ['GET /logout', 302, { location: '/login', setCookie: CLEARED }, 'mia'],
      ['GET /start', 302, { location: '/welcome' }, 'mia'],
      ['POST /items', 201, { json: { id: 7, title: 'note' } }, 'mia'],
      // A visitor cookie on a bounce to the sign-in page, and one on a refusal.
      ['GET /account', 302, { location: '/login', setCookie: SESSION }, 'anon'],
      ['POST /api/login', 401, { setCookie: SESSION }, 'anon'],
    ]
    for (const [op, status, answer, persona] of cases) {
      const extra = op.startsWith('GET ') && status === 200 ? ['disclosure'] : []
      assert.deepEqual(extraAfter(op, status, answer, persona), extra, op)
      s.send(op, status, answer, persona)
    }
    assert.deepEqual(s.issuanceCounts(), [0, 0])
    assert.match(s.footer(), /unproved_header_contract=/)
    assert.doesNotMatch(s.footer(), /cross_site|protocol_state/)
    assert.ok(s.named().every(name => !/cross_site|protocol_state/.test(name)))
  })

  it('an operation nothing reached is asked the three alone', () => {
    assert.deepEqual(
      askedProofFamiliesOf({ answers: [], sources: [], operation: null, observedMounts: [] }),
      EVERY,
    )
  })
})
