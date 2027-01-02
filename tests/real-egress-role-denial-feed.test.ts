/**
 * The run's role-denial ledger is fed by the egress context of a real run (<5s, `$0`, 127.0.0.1 only): two accounts of one
 * tenant ask for the same page, and the ledger holds the refusal with the order the host sent the two requests in.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { createV9BrokerTransport } from '../src/server/engine/live-egress.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { realEgressContext } from './helpers/real-egress-context.ts'
import { realGrant } from './helpers/real-grant.ts'
import { answering } from './helpers/result-arms.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

test('an account refused what another of its tenant may read is a denial pair, in the order they were sent', async t => {
  const { origin } = await listenDisposable(t, (req, res) => {
    const isOwner = req.headers.authorization === 'Bearer ownerToken4711'
    res.writeHead(isOwner ? 200 : 403, { 'content-type': 'application/json' })
    res.end(isOwner ? '{"id":7,"title":"report"}' : '{"error":"forbidden"}')
  })
  const account = { tenantRef: 'org-a', authKind: 'bearer' } as const
  const egress = realEgressContext(
    realGrant(t, {
      origins: [origin],
      personas: [
        { ...account, handle: 'owner', secret: 'ownerToken4711' },
        { ...account, handle: 'member', secret: 'memberToken0815' },
      ],
    }),
  )
  const send = answering(createV9BrokerTransport(egress))
  for (const principalId of ['owner', 'member'])
    await send({
      ...{ round: { kind: 'no_round', reason: 'test' }, hopCustody: 'isolated_prove' },
      ...{ origin, method: 'GET', path: '/api/reports/7', headers: {}, principalId },
    })
  const { ledger } = egress.liveRoleDenial
  const [witness, ...more] = ledger.witnesses()
  assert.ok(witness && more.length === 0)
  assert.deepEqual(
    [ledger.pairs()[0]?.ownerCredKey, ledger.pairs()[0]?.memberCredKey],
    ['owner', 'member'],
  )
  assert.deepEqual(ledger.dispatchOrderOf(witness.memberExchange), { seq: 2, sentAfter: 1 })
})
