/**
 * Rung-1 (<5s) pin: a `404` / `410` probe is the target hiding an object only when the round saw the same operation
 * served (`2xx`) to somebody. On an operation nobody was served, the object or the route may simply not exist, so the
 * obligation stays `open`. Real loopback rounds through the untouched kernel.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import { classifyProveOutcome } from '../src/server/core/coverage/prove-outcome-classifier.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { accessDecisionOf } from '../src/server/verify/coding-prove/prove-rbac-refusal-class.ts'
import { proveDispositionOf } from '../src/server/engine/coding-swarm/prove-rejection-disposition.ts'
import {
  loopbackProveHost,
  startJsonFixture,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORACLE = 'cross_tenant_read'
const PERSONAS: readonly LoopbackPersona[] = [
  { handle: 'owner', tenant: 'tenant-a', role: 'member', token: 'owner-session-7d10b2e94c' },
  { handle: 'peer', tenant: 'tenant-b', role: 'member', token: 'peer-session-a93f5c0e17' },
]

/** The create and the prober's own listing are served in every round: neither is the probed operation. */
const SCRIPT = `
  const canary = kovo.mint('victimCanary')
  const rec = await kovo.setup(async () =>
    (await kovo.user('owner').fetch('/api/records', { method: 'POST', json: { note: canary } })).json())
  await kovo.user('peer').fetch('/api/records')
  const read = who => kovo.user(who).fetch('/api/records/' + rec.id)
  await kovo.control(() => read('owner'))
  await kovo.probe(() => read('peer'))
`

/** The peer's record read answers `hidden`; the owner's answers `200`, or `hidden` too when nobody is served. */
async function settle(t: Pick<TestContext, 'after'>, hidden: number, served: 'owner' | 'nobody') {
  let note = ''
  const origin = await startJsonFixture(t, PERSONAS, ({ actor, method, url, json }) => {
    if (method === 'POST') {
      note = String(json['note'])
      return [201, { id: '501', note }]
    }
    if (url.pathname === '/api/records') return [200, { records: [] }]
    return actor === served ? [200, { id: '501', note }] : [hidden, { error: 'not_found' }]
  })
  const { host } = loopbackProveHost(t, origin, PERSONAS)
  const out = await host.runProofScript({ oracle: ORACLE, script: SCRIPT })
  const dump = JSON.stringify(out)
  assert.equal(out.confirmed, false, dump)
  assert.equal(out.reasonCode, 'probe_not_ok_or_empty_data', dump)
  return { out, dump, disposition: proveDispositionOf({ oracle: ORACLE }, out).kind }
}

describe('a 404 / 410 is an access decision only on an operation the round saw served', () => {
  for (const status of [404, 410]) {
    test(`a ${status} on an operation nobody was served stays open`, async t => {
      const { out, dump, disposition } = await settle(t, status, 'nobody')
      assert.equal(out.decisive?.probe?.accessDecision, 'unobserved', dump)
      assert.equal(classifyProveOutcome(out), 'open', dump)
      assert.equal(disposition, 'kernel_open', dump)
    })

    test(`a ${status} on an operation the owner was served settles enforced_control`, async t => {
      const { out, dump, disposition } = await settle(t, status, 'owner')
      assert.equal(out.decisive?.probe?.accessDecision, 'observed', dump)
      assert.equal(classifyProveOutcome(out), 'enforced_control', dump)
      assert.equal(disposition, 'not_applicable', dump)
    })
  }
})

describe('a 404 whose operation was served on another path', () => {
  const ID_A = 'rep_0f3a9c5e7b1d2468ace01357'
  const ID_B = 'rep_9b8d7f6e5c4a3b2c1d0e4f5a'
  const exchange = (seq: number, method: string, path: string, status: number) =>
    ({
      ...{ exchangeId: `ex-${seq}`, seq, origin: 'http://127.0.0.1', method, path, status },
      ...{ pathAndQuery: path, query: {}, requestHeaders: {}, responseHeaders: {} },
      ...{ responseBody: '{}', actorPersona: 'peer', credentialFingerprint: 'fp-peer' },
    }) as unknown as RecordedProveExchange
  const decision = (served: readonly [string, string], refused: readonly [string, string]) => {
    const probe = exchange(2, ...refused, 404)
    return accessDecisionOf(probe, [exchange(1, ...served, 200), probe])
  }

  for (const [served, refused] of [
    [`/reports/${ID_A}`, `/reports/${ID_B}`],
    [`/reports/${ID_A}/notes`, `/reports/${ID_B}/notes`],
    ['/reports/inv_41', '/reports/inv_42'],
    ['/reports/7f1c2f0e-6a55-4a8e-9a43-0d6a3c0b9e11', `/reports/${ID_B}`],
  ] as const)
    test(`TP twin: ${served} serves the operation of ${refused}`, () =>
      assert.equal(decision(['GET', served], ['GET', refused]), 'observed'))

  for (const [why, served, refused] of [
    ['two static routes', ['GET', '/reports/summary'], ['GET', '/reports/export']],
    [
      'two static snake_case routes',
      ['GET', '/rpc/get_userReport'],
      ['GET', '/rpc/get_userExport'],
    ],
    ['two numbered static routes', ['GET', '/auth/enable-2fa'], ['GET', '/auth/disable-2fa']],
    ['two API versions', ['GET', '/v1/reports'], ['GET', '/v2/reports']],
    ['an object and a static route', ['GET', `/reports/${ID_A}`], ['GET', '/reports/export']],
    ['a static route and an object', ['GET', '/reports/summary'], ['GET', `/reports/${ID_B}`]],
    ['another method', ['GET', `/reports/${ID_A}`], ['PATCH', `/reports/${ID_B}`]],
    ['another collection', ['GET', `/invoices/${ID_A}`], ['GET', `/reports/${ID_B}`]],
    ['another depth', ['GET', `/reports/${ID_A}`], ['GET', `/reports/${ID_B}/notes`]],
  ] as const)
    test(`clean twin: ${why} are not one operation`, () =>
      assert.equal(decision(served, refused), 'unobserved'))
})
