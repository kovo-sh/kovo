/**
 * @kernel
 * c60-ab03efb01b: `step_up_bypass` credited a removed factor, a rotated secret and a rebound identity from one readback
 * and ignored a later read by the same session, with no write between, that showed the old state again. A clean app that
 * serves the new state once (a cache) confirmed. The effect now credits only while it holds (`protocolStateWriteHeld`);
 * no later read, a later read that still shows it, and a later committed write that restores it keep the finding.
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

const READ = '/api/v1/account/security'
const security = (over: object = {}) => ({
  factorActive: true,
  digest: 'digest-old-000001',
  email: 'alice@app-a.example.test',
  ...over,
})
const REBOUND = 'canary-9f31c2@app-a.example.test'
const ROTATED = 'digest-new-7c41aa'
const round = (
  effect: StepUpRound['effect'],
  leaf: string,
  now: object,
  body: Record<string, unknown> = {},
  answer: unknown = { ok: true },
): StepUpRound => ({
  effect,
  statePath: [leaf],
  readPath: READ,
  before: security(),
  after: arm(5, 'GET', READ, security(now)),
  probe: { method: 'POST', path: `/api/v1/account/${effect}`, body },
  answer,
})
const CASES = [
  {
    now: { factorActive: false },
    r: round('factor_removal', 'factorActive', { factorActive: false }),
  },
  {
    now: { digest: ROTATED },
    r: round('secret_rotation', 'digest', { digest: ROTATED }, {}, { digest: ROTATED }),
  },
  {
    now: { email: REBOUND },
    r: round('identity_rebind', 'email', { email: REBOUND }, { email: REBOUND }),
  },
]
const back = (seq: number, extra = {}): Arm => arm(seq, 'GET', READ, security(), extra)

for (const { r, now } of CASES) {
  const still = (seq: number) => arm(seq, 'GET', READ, security(now))
  describe(`${r.effect} credits only while it holds (@kernel)`, () => {
    it('TP: no later read, or later reads that still show the change, confirm', () => {
      assert.equal(judge(r), 'confirmed')
      assert.equal(judge(r, [still(6), still(7)]), 'confirmed')
    })
    it('TP: another object, another reader or an anonymous refusal says nothing of the change', () => {
      assert.equal(judge(r, [back(6, { pathAndQuery: `${READ}?user=8` })]), 'confirmed')
      const peer = {
        principalId: 'peer',
        credentialFingerprint: 'fp-peer',
        requestHeaders: { cookie: 'sid=peer' },
      }
      assert.equal(judge(r, [back(6, peer)]), 'confirmed')
      const anon = {
        principalId: null,
        credentialFingerprint: null,
        requestHeaders: {},
        status: 401,
      }
      assert.equal(judge(r, [back(6, anon)]), 'confirmed')
    })
    it('TP: a later committed write that restores the old state explains it', () => {
      for (const method of ['PUT', 'PATCH', 'POST'])
        assert.equal(judge(r, [arm(6, method, READ, security()), back(7)]), 'confirmed', method)
    })
    it('FP: a later read that shows the old state again rejects', () => {
      assert.equal(judge(r, [back(6)]), NOT_LASTING)
      assert.equal(judge(r, [still(6), back(7)]), NOT_LASTING)
    })
    it('FP: a refused, uncommitted, later or sibling write explains nothing', () => {
      const restore = (extra: object) => arm(6, 'PUT', READ, security(), { ...extra })
      assert.equal(judge(r, [restore({ status: 403 }), back(7)]), NOT_LASTING)
      const rolledBack = { cookie: 'sid=alice', prefer: 'tx=rollback' }
      assert.equal(judge(r, [restore({ requestHeaders: rolledBack }), back(7)]), NOT_LASTING)
      assert.equal(judge(r, [restore({ pathAndQuery: '/api/v1/theme' }), back(7)]), NOT_LASTING)
      assert.equal(judge(r, [back(6), arm(7, 'PUT', READ, security())]), NOT_LASTING)
    })
    it('a later read that is refused or cut fails closed', () => {
      assert.equal(judge(r, [back(6, { status: 403 })]), NOT_LASTING)
      assert.equal(judge(r, [back(6, { responseBody: '{"factorActive":' })]), NOT_LASTING)
    })
  })
}

it('TP: a second rebind at the probe’s own address explains the changed identity (@kernel)', () => {
  const { r } = CASES[2]!
  const next = { email: 'second@app-a.example.test' }
  const rebind = arm(6, 'POST', r.probe.path, next)
  assert.equal(judge(r, [rebind, arm(7, 'GET', READ, security(next))]), 'confirmed')
})
