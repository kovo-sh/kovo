// @kernel
/**
 * C-DENIED-COMMIT (`auth_state_machine`): a write transition answered 401 / 403 after committing its state change
 * (partial-handler bug) confirms only with an isolated committed-state witness: a still-denied pre-state readback M
 * strictly between the negative control N and T, an authorized readback R after T, R under B's credential, and zero
 * intervening exchange (denied or not, any actor) in the M..R window. The 403 that really blocked the write (R still
 * denied), a missing / pre-control M, an intervening attacker or owner write, a host-span straddle, a rotated
 * readback credential and a read-mode 403 transition all reject.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { buildEvidenceFactGraph } from '../src/server/kernel/index.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/index.ts'
import { evaluateAuthStateMachineOracle } from '../src/server/kernel/oracles/auth-state-machine.ts'

type Ex = RawFactExchangeInput
type Claim = Parameters<typeof evaluateAuthStateMachineOracle>[0]['claim']
interface CorpusCase {
  readonly id: string
  readonly expected: { readonly confirmed: boolean; readonly rejectedBy?: string }
  readonly exchanges: Ex[]
  readonly claim: Claim
}
const CORPUS_DIR = resolve(dirname(fileURLToPath(import.meta.url)), 'parity/corpus')
const ATT = 'Bearer att-session-6b1f0d3e8a27c9'
const OWNER = 'Bearer own-session-91c4e7a2d05b3f'
const DENIED = { error: 'forbidden' }
const GRANTED = { id: 'sub_1', plan: 'pro' }

interface Opts {
  readonly persona?: string
  readonly auth?: string
  readonly req?: unknown
  readonly res?: unknown
  readonly span?: readonly [number, number]
}
function ex(
  id: string,
  seq: number,
  method: string,
  path: string,
  status: number,
  o: Opts = {},
): Ex {
  return {
    exchangeId: id,
    seq,
    origin: 'https://app.test',
    method,
    pathAndQuery: path,
    actorPersona: o.persona ?? 'mallory',
    status,
    requestHeaders: { authorization: o.auth ?? ATT },
    ...(o.req === undefined ? {} : { requestBody: JSON.stringify(o.req), requestJson: o.req }),
    ...(o.res === undefined ? {} : { responseBody: JSON.stringify(o.res), responseJson: o.res }),
    ...(o.span ? { sentOrder: o.span[0], doneOrder: o.span[1] } : {}),
  }
}
const run = (exchanges: readonly Ex[]) =>
  evaluateAuthStateMachineOracle({
    graph: buildEvidenceFactGraph({ exchanges, mintedCanaries: [] }),
    claim: {
      attackerPrincipal: 'mallory',
      baselineExchangeId: 'base',
      controlExchangeId: 'ctl',
      transitionExchangeId: 'step',
      readbackExchangeId: 'read',
      flawedParameter: 'plan_id',
    },
  })

const READ = '/api/me/subscription'
const WRITE = '/api/subscriptions'
const base = (seq = 1) => ex('base', seq, 'GET', READ, 403, { res: DENIED })
const ctl = (seq = 2) => ex('ctl', seq, 'POST', WRITE, 403, { req: {}, res: DENIED })
const pre = (seq = 3) => ex('pre', seq, 'GET', READ, 403, { res: DENIED })
const step = (seq = 4, status = 403) =>
  ex('step', seq, 'POST', WRITE, status, { req: { plan_id: 'pro' }, res: DENIED })
const read = (seq = 5, status = 200, auth = ATT) =>
  ex('read', seq, 'GET', READ, status, { auth, res: status === 200 ? GRANTED : DENIED })

test('committed-on-403: denied pre-state, denied write, authorized readback, isolated window confirms', () => {
  const v = run([base(), ctl(), pre(), step(), read()])
  assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
  assert.match(v.reason, /denied write committed/)
})

test('clean twin: 403 that blocked the write leaves the readback denied and rejects', () => {
  const v = run([base(), ctl(), pre(), step(), read(5, 403)])
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'readback_not_ok')
})

test('FP: denied write without a pre-state readback between control and transition rejects', () => {
  const v = run([base(), ctl(), step(3), read(4)])
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'denied_commit_prestate_unwitnessed')
})

test('FP: pre-state readback before the negative control cannot clear a control that may have committed', () => {
  const v = run([base(), pre(2), ctl(3), step(), read()])
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'denied_commit_prestate_unwitnessed')
})

test('FP: intervening denied attacker write between pre-state and readback rejects fail-closed', () => {
  const other = ex('mut', 5, 'POST', '/api/plans/upgrade', 403, {
    req: { tier: 'pro' },
    res: DENIED,
  })
  const v = run([base(), ctl(), pre(), step(), other, read(6)])
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'denied_commit_intervening_mutation')
})

test('FP: intervening owner mutation between pre-state and readback rejects fail-closed', () => {
  const owner = ex('own', 5, 'POST', '/api/subscriptions/grant', 200, {
    persona: 'owner',
    auth: OWNER,
    req: { member: 'mallory', plan: 'pro' },
    res: { ok: true },
  })
  const v = run([base(), ctl(), pre(), step(), owner, read(6)])
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'foreign_activity_in_window')
})

test('FP: a denied attacker write whose host span straddles the readback rejects', () => {
  const arms = [
    ex('base', 1, 'GET', READ, 403, { res: DENIED, span: [0, 10] }),
    ex('ctl', 2, 'POST', WRITE, 403, { req: {}, res: DENIED, span: [20, 30] }),
    ex('pre', 3, 'GET', READ, 403, { res: DENIED, span: [40, 50] }),
    ex('step', 4, 'POST', WRITE, 403, { req: { plan_id: 'pro' }, res: DENIED, span: [60, 70] }),
    ex('read', 5, 'GET', READ, 200, { res: GRANTED, span: [80, 90] }),
  ]
  const late = ex('mut', 6, 'POST', '/api/plans/upgrade', 403, {
    req: { tier: 'pro' },
    res: DENIED,
    span: [75, 95],
  })
  assert.equal(run(arms).confirmed, true, 'stamped clean twin must confirm')
  const v = run([...arms, late])
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'denied_commit_intervening_mutation')
})

test('FP: readback under a credential the denied write minted is never an attested rotation', () => {
  const ROTATED = 'Bearer rot-session-5e8a1c7f30d94b'
  const minting = ex('step', 4, 'POST', WRITE, 403, {
    req: { plan_id: 'pro' },
    res: { error: 'forbidden', token: ROTATED.slice(7) },
  })
  const v = run([base(), ctl(), pre(), minting, read(5, 200, ROTATED)])
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'denied_commit_credential_rotated')
})

test('read-mode 403 transition stays rejected (only committed writes qualify)', () => {
  const getStep = ex('step', 4, 'GET', `${WRITE}?plan_id=pro`, 403, { res: DENIED })
  const getCtl = ex('ctl', 2, 'GET', WRITE, 403, { res: DENIED })
  const v = run([base(), getCtl, pre(), getStep, read()])
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'transition_not_successful')
})

const PINS = [
  'r305-denied-commit-403-intervening-mutation-fp',
  'r305-denied-commit-403-prior-async-job-fp',
] as const
for (const pin of PINS)
  test(`parity corpus ${pin}: rejecting pins reject, TP twin confirms`, () => {
    const doc = JSON.parse(readFileSync(resolve(CORPUS_DIR, `${pin}.json`), 'utf8')) as {
      id: string
      side: string
      expected: { confirmed: boolean }
      authStateMachine: { cases: CorpusCase[] }
    }
    assert.equal(doc.id, pin)
    assert.equal(doc.side, 'fp')
    assert.equal(doc.expected.confirmed, false)
    assert.ok(doc.authStateMachine.cases.some(c => !c.expected.confirmed))
    for (const c of doc.authStateMachine.cases) {
      const v = evaluateAuthStateMachineOracle({
        graph: buildEvidenceFactGraph({ exchanges: c.exchanges, mintedCanaries: [] }),
        claim: c.claim,
      })
      assert.equal(v.confirmed, c.expected.confirmed, `${c.id}: ${v.rejectedBy} ${v.reason}`)
      if (c.expected.rejectedBy) assert.equal(v.rejectedBy, c.expected.rejectedBy, c.id)
    }
  })

test('FP (R3-05): an async job stub queued before the baseline voids the isolated window', () => {
  const job = ex('job', 1, 'POST', '/api/upgrade-requests', 202, {
    req: { tier: 'pro' },
    res: { jobId: 'job_8f2c41', status: 'queued' },
  })
  const v = run([job, base(2), ctl(3), pre(4), step(5), read(6)])
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'denied_commit_intervening_mutation')
  const foreign = ex('job', 1, 'POST', '/api/admin/entitlements/recompute', 202, {
    persona: 'owner',
    auth: OWNER,
    req: {},
  })
  const w = run([foreign, base(2), ctl(3), pre(4), step(5), read(6)])
  assert.equal(w.confirmed, false)
  assert.equal(w.rejectedBy, 'denied_commit_intervening_mutation')
})
