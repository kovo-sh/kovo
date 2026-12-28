/**
 * @kernel
 * c60-4a5f456bee: `step_up_bypass` credited a `resource_deletion` from one gone readback (a `404` / `410`, a nulled `2xx`,
 * or a `401` of the deleted session) and ignored a later read that served the object again with no re-creation between. A
 * clean app with one flaky read confirmed. The deletion now credits only while it holds (`protocolStateDeleteHeld`).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { evaluateStepUpFactorBypass } from '../src/server/kernel/oracles/protocol-state.ts'
import {
  arm,
  NOT_LASTING,
  stepUpInput,
  type Arm,
  type StepUpRound,
} from './helpers/step-up-held-round.ts'

const judge = (r: StepUpRound, later: readonly Arm[] = []): string | null => {
  const v = evaluateStepUpFactorBypass(stepUpInput(r, later))
  return v.confirmed ? 'confirmed' : v.rejectedBy
}

const READ = '/api/v1/vault/7'
const ALIVE = { token: 'tok-1' }
type Gone = (seq: number, extra?: object) => Arm
const notFound: Gone = (seq, extra) =>
  arm(seq, 'GET', READ, { error: 'not_found' }, { status: 404, ...extra })
const gone410: Gone = (seq, extra) =>
  arm(seq, 'GET', READ, { error: 'gone' }, { status: 410, ...extra })
const nulled: Gone = (seq, extra) => arm(seq, 'GET', READ, { token: null }, { ...extra })
const signedOut: Gone = (seq, extra) =>
  arm(seq, 'GET', READ, { error: 'unauthenticated' }, { status: 401, ...extra })
const alive = (seq: number, extra: object = {}): Arm => arm(seq, 'GET', READ, ALIVE, { ...extra })

const round = (after: Arm): StepUpRound => ({
  effect: 'resource_deletion',
  statePath: ['token'],
  readPath: READ,
  before: ALIVE,
  after,
  probe: { method: 'DELETE', path: READ, body: {} },
  answer: { ok: true },
})
const PEER = {
  principalId: 'peer',
  credentialFingerprint: 'fp-peer',
  requestHeaders: { cookie: 'sid=peer' },
}

for (const [name, gone] of Object.entries({ notFound, gone410, nulled, signedOut })) {
  const r = round(gone(5))
  describe(`a ${name} deletion credits only while it holds (@kernel)`, () => {
    it('TP: no later read, or later reads that are gone the same way, confirm', () => {
      assert.equal(judge(r), 'confirmed')
      assert.equal(judge(r, [gone(6), gone(7)]), 'confirmed')
    })
    it('TP: another object or another reader says nothing of the deletion', () => {
      assert.equal(judge(r, [alive(6, { pathAndQuery: '/api/v1/vault/8' })]), 'confirmed')
      assert.equal(judge(r, [alive(6, PEER)]), 'confirmed')
    })
    it('FP: a later read that serves the object again rejects', () => {
      assert.equal(judge(r, [alive(6)]), NOT_LASTING)
      assert.equal(judge(r, [gone(6), alive(7)]), NOT_LASTING)
    })
    it('FP: a refused, uncommitted, partial, later or sibling write re-creates nothing', () => {
      const put = (extra: object, method = 'PUT') => arm(6, method, READ, ALIVE, { ...extra })
      assert.equal(judge(r, [put({ status: 403 }), alive(7)]), NOT_LASTING)
      const rolledBack = { cookie: 'sid=alice', prefer: 'tx=rollback' }
      assert.equal(judge(r, [put({ requestHeaders: rolledBack }), alive(7)]), NOT_LASTING)
      assert.equal(judge(r, [put({}, 'PATCH'), alive(7)]), NOT_LASTING)
      assert.equal(judge(r, [put({ pathAndQuery: '/api/v1/vault/8' }), alive(7)]), NOT_LASTING)
      assert.equal(judge(r, [alive(6), arm(7, 'PUT', READ, ALIVE)]), NOT_LASTING)
    })
    it('a later read that is cut, forbidden or failing fails closed', () => {
      const cut = { 'content-type': 'application/json', 'content-length': '900' }
      assert.equal(judge(r, [gone(6, { responseHeaders: cut })]), NOT_LASTING)
      for (const status of [403, 500]) assert.equal(judge(r, [alive(6, { status })]), NOT_LASTING)
    })
  })
}

describe('what re-creates a deleted object (@kernel)', () => {
  it('TP: a later committed PUT or POST to the object explains why it is served again', () => {
    for (const gone of [notFound, gone410, nulled])
      for (const method of ['PUT', 'POST'])
        assert.equal(
          judge(round(gone(5)), [arm(6, method, READ, ALIVE), alive(7)]),
          'confirmed',
          method,
        )
  })
  it('TP: a sign-in at the session address that is not the dead session’s own write explains it', () => {
    const anonymous = { principalId: null, credentialFingerprint: null, requestHeaders: {} }
    const signIn = arm(6, 'POST', READ, ALIVE, anonymous)
    assert.equal(judge(round(signedOut(5)), [signIn, alive(7)]), 'confirmed')
  })
  it('FP: a write the deleted session itself got accepted shows that session alive', () => {
    for (const method of ['PUT', 'POST'])
      assert.equal(
        judge(round(signedOut(5)), [arm(6, method, READ, ALIVE), alive(7)]),
        NOT_LASTING,
        method,
      )
  })
  it('FP: a replay of a deleting POST at the object’s own address re-creates nothing', () => {
    const r = { ...round(notFound(5)), probe: { method: 'POST', path: READ, body: { op: 'drop' } } }
    assert.equal(judge(r), 'confirmed')
    assert.equal(judge(r, [arm(6, 'POST', READ, { op: 'drop' }), alive(7)]), NOT_LASTING)
  })
})

describe('each gone reading holds only on its own terms (@kernel)', () => {
  it('a nulled object may later be a 404; a 404 never holds on a served null or a sign-out', () => {
    assert.equal(judge(round(nulled(5)), [notFound(6)]), 'confirmed')
    assert.equal(judge(round(notFound(5)), [nulled(6)]), NOT_LASTING)
    assert.equal(judge(round(notFound(5)), [signedOut(6)]), NOT_LASTING)
  })
  it('a signed-out session holds only on a 401 of that very session', () => {
    assert.equal(judge(round(signedOut(5)), [notFound(6)]), NOT_LASTING)
    assert.equal(
      judge(round(signedOut(5)), [signedOut(6, { credentialFingerprint: 'fp-next' })]),
      NOT_LASTING,
    )
  })
})
