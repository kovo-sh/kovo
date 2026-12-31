/**
 * What the shared helpers promise a test (<5s, `$0`, 127.0.0.1 only): a grant that follows the stored run, an egress context whose
 * requests are recorded by the product, and a stand-in browser that never answers for a member nobody scripted.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import { createV9BrokerTransport } from '../src/server/engine/live-egress.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { realEgressContext } from './helpers/real-egress-context.ts'
import { realGrant, type RealGrant } from './helpers/real-grant.ts'
import {
  cdpSessionStandIn,
  contextStandIn,
  locatorStandIn,
  pageStandIn,
} from './helpers/sign-in-browser-stand-in.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
const [APP, OTHER] = ['https://app-a.example', 'https://app-b.example']

/** Whether the run may send a write to `path` of `origin` in a hop of `hopCustody`. */
const mayWrite = (
  { grant }: RealGrant,
  origin: string,
  method: string,
  hopCustody: 'shared_explore' | 'isolated_prove' = 'isolated_prove',
) =>
  grant.isStateChangeApproved?.(requireCanonicalOrigin(origin), method, '/api/notes/1', {
    ...{ hopCustody, body: null, headers: {} },
  }).kind === 'approved'

test('what the run may read follows its stored origins and status', t => {
  const run = realGrant(t, { environment: 'public', origins: [APP, OTHER] })
  const reads = () => [APP, OTHER, 'https://app-c.example'].map(origin => run.grant.canRead(origin))
  assert.deepEqual(reads(), [true, true, false])
  run.withdraw(OTHER)
  assert.deepEqual(reads(), [true, false, false])
  run.stored.store.updateRun(run.run.id, { status: 'paused' })
  assert.deepEqual(reads(), [false, false, false])
})

test('what it may write follows its environment, tier, approval policy and leases', t => {
  const lab = realGrant(t, { origins: ['http://127.0.0.1:9'] })
  assert.equal(mayWrite(lab, 'http://127.0.0.1:9', 'DELETE'), true)
  assert.equal(mayWrite(lab, 'http://127.0.0.1:9', 'DELETE', 'shared_explore'), false)
  for (const less of [{ capabilityTier: 2 }, { approvalPolicy: 'strict' }] as const)
    assert.equal(
      mayWrite(
        realGrant(t, { origins: ['http://127.0.0.1:9'], ...less }),
        'http://127.0.0.1:9',
        'DELETE',
      ),
      false,
    )
  const site = realGrant(t, { environment: 'public', origins: [APP] })
  assert.equal(mayWrite(site, APP, 'POST'), false)
  const { store } = site.stored
  store.grantApprovalLease(store.run(site.run.id), {
    ...{ origin: APP, method: 'POST', pathAndQuery: '/api/notes/1' },
  })
  assert.equal(mayWrite(site, APP, 'POST'), true)
})

test('a request through the egress context is sent as the account and recorded by the product', async t => {
  const arrived: (string | undefined)[] = []
  const { origin } = await listenDisposable(t, (req, res) => {
    arrived.push(req.headers.cookie)
    res.end('ok')
  })
  const cookies = [{ name: 'sid', value: 'helperSession42', domain: '127.0.0.1', path: '/' }]
  const run = realGrant(t, {
    origins: [origin],
    personas: [{ handle: 'viewer', authKind: 'login', signedIn: { cookies } }],
  })
  const egress = realEgressContext(run)
  const { exchangeId, status } = await createV9BrokerTransport(egress)({
    ...{ round: { kind: 'no_round', reason: 'test' }, hopCustody: 'isolated_prove' },
    ...{ origin, method: 'GET', path: '/items', headers: {}, principalId: 'viewer' },
  })
  assert.deepEqual([status, arrived], [200, ['sid=helperSession42']])
  assert.equal(run.stored.store.getExchange(run.run.id, exchangeId).pathAndQuery, '/items')
  assert.equal(egress.factLog.getExchange(exchangeId)?.actor, 'viewer')
})

test('a member of the stand-in browser without a script throws and names itself', async () => {
  const page = pageStandIn({ url: () => APP })
  assert.equal(page.url(), APP)
  assert.throws(() => page.title(), /no script for page\.title/)
  assert.throws(() => page.keyboard.press('Escape'), /no script for page\.keyboard\.press/)
  assert.throws(() => contextStandIn().cookies(), /no script for context\.cookies/)
  assert.throws(() => locatorStandIn().isVisible(), /no script for locator\.isVisible/)
  await assert.rejects(cdpSessionStandIn({}).send('Page.enable'), /no script for session\.send/)
})
