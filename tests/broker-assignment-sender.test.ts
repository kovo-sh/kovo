/**
 * Who sent a stored request: what the two makers join, `senderOf` parts again, and a real request of an agent is named
 * after that agent. The request goes through the run's own transport to a loopback server and into a real store.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  agentAssignment,
  runSessionAssignment,
  senderOf,
} from '../src/server/core/ids/broker-assignment.ts'
import type { RuntimeRoundCaller } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { createV9BrokerTransport } from '../src/server/engine/live-egress.ts'
import { reviewLeadOriginsOf } from '../src/server/orchestration/review-lead-origins.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { answering } from './helpers/result-arms.ts'
import { watchedRun } from './helpers/watched-run.ts'

const SESSION = '7d0f2c0e-0000-4000-8000-000000000001'
const NOT_RECORDED = { kind: 'not_recorded' }

test('the sender of a row is read against the assignment of that row', () => {
  const read = (workerId: string | null, assignmentId: string | null = SESSION) =>
    senderOf({ workerId, assignmentId })
  assert.deepEqual(read(runSessionAssignment(SESSION)), { kind: 'run_session' })
  for (const agentId of ['w3', 'w3::w:w4', '::w:'])
    assert.deepEqual(read(agentAssignment(SESSION, agentId)), { kind: 'agent', agentId })
  for (const old of [null, 'w3', `${SESSION}-w3`, agentAssignment('another-session', 'w3')])
    assert.deepEqual(read(old), NOT_RECORDED, String(old))
  assert.deepEqual(read(SESSION, null), NOT_RECORDED)
})

test('a request an agent sent is named after that agent, and one of the run session after the Root', async t => {
  const { origin } = await listenDisposable(t, (_req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' }).end('{"ok":true}')
  })
  const { run, egress } = watchedRun(t, { origins: [origin] })
  const { store } = run.stored
  const runId = egress.run.id
  const send = answering(createV9BrokerTransport(egress))
  const { signal } = new AbortController()
  const agent: RuntimeRoundCaller = {
    ...{ kind: 'swarm_worker', workerId: 'w3', signal, sessionEnd: signal },
    refusedWrites: { refusedWrite: () => {} },
  }
  const leadBehind = async (path: string, caller: RuntimeRoundCaller) => {
    const { exchangeId } = await send({
      ...{ origin, method: 'GET', path, headers: {}, caller, hopCustody: 'isolated_prove' },
      round: { kind: 'no_round', reason: 'test' },
    })
    assert.ok(exchangeId)
    return store.upsertVerificationLead({
      ...{ runId, origin, method: 'GET', pathTemplate: path, operationKey: `GET ${path}` },
      ...{ vulnClass: 'bola', oracle: 'cross_tenant_read', exchangeIds: [exchangeId] },
    })
  }
  const leads = [
    await leadBehind('/items/1', agent),
    await leadBehind('/items/2', { kind: 'run_session' }),
  ]
  assert.deepEqual(
    reviewLeadOriginsOf(store, runId, leads, []).map(origin => origin.agent),
    ['w3', 'Root'],
  )
})
