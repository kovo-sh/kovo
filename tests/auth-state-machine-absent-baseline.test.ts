// @kernel
/**
 * `auth_state_machine` delta custody: the baseline B and the negative control N must be authorization denials of an
 * existing object. A not-found baseline only proves the object did not exist yet, so an attacker-only
 * create-then-read (B 404 -> T creates -> R 200) is self-service, not a denied -> authorized transition.
 * The clean twin (403 baseline / 403 control) must keep confirming.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { buildEvidenceFactGraph } from '../src/server/kernel/index.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/index.ts'
import { evaluateAuthStateMachineOracle } from '../src/server/kernel/oracles/auth-state-machine.ts'

type Ex = RawFactExchangeInput
const ATT = 'Bearer att-session-6b1f0d3e8a27c9'
function ex(
  id: string,
  seq: number,
  method: string,
  path: string,
  status: number,
  req?: unknown,
  res?: unknown,
): Ex {
  return {
    exchangeId: id,
    seq,
    origin: 'https://app.test',
    method,
    pathAndQuery: path,
    actorPersona: 'mallory',
    status,
    requestHeaders: { authorization: ATT },
    ...(req === undefined ? {} : { requestBody: JSON.stringify(req), requestJson: req }),
    ...(res === undefined ? {} : { responseBody: JSON.stringify(res), responseJson: res }),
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
const chain = (baseStatus: number, ctlStatus: number): Ex[] => [
  ex('base', 1, 'GET', '/api/me/subscription', baseStatus, undefined, { error: 'unavailable' }),
  ex('ctl', 2, 'POST', '/api/subscriptions', ctlStatus, {}, { error: 'unavailable' }),
  ex(
    'step',
    3,
    'POST',
    '/api/subscriptions',
    201,
    { plan_id: 'free' },
    { id: 'sub_1', plan: 'free' },
  ),
  ex('read', 4, 'GET', '/api/me/subscription', 200, undefined, { id: 'sub_1', plan: 'free' }),
]

test('clean twin: authorization-denied baseline and control confirm', () => {
  const v = run(chain(403, 403))
  assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
})
test('FP: absent (404) baseline is not a denied state: self-service create-then-read rejects', () => {
  const v = run(chain(404, 404))
  assert.equal(v.confirmed, false, 'not-found baseline treated as a denial delta')
  assert.equal(v.rejectedBy, 'baseline_already_authorized')
})
test('FP: not-found negative control is not an authorization denial', () => {
  const v = run(chain(403, 404))
  assert.equal(v.confirmed, false, 'not-found control treated as a denial')
  assert.equal(v.rejectedBy, 'control_not_denied')
})
