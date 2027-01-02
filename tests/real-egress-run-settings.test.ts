/**
 * The stored settings of a run decide each request of its egress context (<5s, `$0`, 127.0.0.1 only): a mode the operator
 * changes while the run is under way holds from the next request on, though the grant was made before.
 */
import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'
import { createV9BrokerTransport } from '../src/server/engine/live-egress.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { realEgressContext } from './helpers/real-egress-context.ts'
import { realGrant } from './helpers/real-grant.ts'
import { answering } from './helpers/result-arms.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

async function runOfOneAccount(t: TestContext) {
  const arrived: string[] = []
  const { origin } = await listenDisposable(t, (req, res) => {
    arrived.push(`${req.method} ${req.url}`)
    res.writeHead(200, { 'content-type': 'application/json' }).end('{"ok":true}')
  })
  const run = realGrant(t, {
    origins: [origin],
    personas: [{ handle: 'member', authKind: 'bearer', secret: 'memberToken0815' }],
  })
  const transport = answering(createV9BrokerTransport(realEgressContext(run)))
  const send = (method: string, path: string) =>
    transport({
      ...{ round: { kind: 'no_round', reason: 'test' }, hopCustody: 'isolated_prove' },
      followRedirects: false,
      ...{ origin, method, path, principalId: 'member' },
      headers: { 'content-type': 'application/json' },
      ...(method === 'GET' ? {} : { body: '{"title":"report"}' }),
    })
  return { arrived, send, store: run.stored.store, stored: () => run.stored.store.run(run.run.id) }
}

test('a run lowered to Tier 2 refuses the write it allowed before, and still reads', async t => {
  const { arrived, send, store, stored } = await runOfOneAccount(t)
  await send('POST', '/api/reports')
  store.updateRun(stored().id, { capabilityTier: 2 })
  await assert.rejects(send('POST', '/api/reports'), /approval required/i)
  await send('GET', '/api/reports')
  assert.deepEqual(arrived, ['POST /api/reports', 'GET /api/reports'])
})

test('a path two servers would read differently is sent as written when the run denies no route', async t => {
  const { arrived, send } = await runOfOneAccount(t)
  await send('GET', '/api/reports%2f7')
  assert.deepEqual(arrived, ['GET /api/reports%2f7'])
})
