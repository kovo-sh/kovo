/**
 * What the shared helpers promise a test (<5s, `$0`, 127.0.0.1 only): a grant that follows the stored run, an egress context whose
 * requests are recorded by the product, and a stand-in browser that never answers for a member nobody scripted.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import { createV9BrokerTransport } from '../src/server/engine/live-egress.ts'
import { LIVE_EGRESS_STAMP_EVENT } from '../src/server/engine/live-egress-witness-fields.ts'
import { originDispatchLedgerOf } from '../src/server/verify/coding-prove/prove-origin-dispatch-ledger.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { realEgressContext } from './helpers/real-egress-context.ts'
import { realGrant, type RealGrant } from './helpers/real-grant.ts'
import {
  cdpSessionStandIn,
  contextStandIn,
  locatorStandIn,
  pageStandIn,
} from './helpers/sign-in-browser-stand-in.ts'
import { placeRun } from './helpers/place-run.ts'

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
  placeRun(run.stored.store, run.run.id, { status: 'paused' })
  assert.deepEqual(reads(), [false, false, false])
})

test('what it may write follows its environment, tier and approval policy', t => {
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
  assert.equal(mayWrite(site, APP, 'POST'), false, 'a stored lease authorizes nothing')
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

test('the run stamps each request, and keeps what one account is served and another refused, in their order', async t => {
  const { origin } = await listenDisposable(t, (req, res) => {
    if (req.url === '/dropped') return void res.destroy()
    const served = req.headers.authorization === 'Bearer tokenOfAdmin42'
    res.writeHead(served ? 200 : 403, { 'content-type': 'application/json' })
    res.end(served ? '{"total":1200}' : '{"error":"forbidden"}')
  })
  const run = realGrant(t, {
    origins: [origin],
    personas: [
      { handle: 'admin', tenantRef: 'org-a', authKind: 'bearer', secret: 'tokenOfAdmin42' },
      { handle: 'viewer', tenantRef: 'org-a', authKind: 'bearer', secret: 'tokenOfViewer42' },
    ],
  })
  const egress = realEgressContext(run)
  const send = createV9BrokerTransport(egress)
  const ask = async (principalId?: string, method = 'GET', path = '/invoices/7') => {
    const { exchangeId } = await send({
      ...{ round: { kind: 'no_round', reason: 'test' }, hopCustody: 'isolated_prove' },
      ...{ origin, method, path, headers: {}, ...(principalId ? { principalId } : {}) },
    })
    return exchangeId
  }
  const ids = [await ask('admin'), await ask('viewer'), await ask()]
  const stamps = run.stored.events(LIVE_EGRESS_STAMP_EVENT)
  assert.deepEqual(
    stamps.map(({ detail }) => detail.exchangeId),
    ids,
  )
  const { ledger } = egress.liveRoleDenial
  const [denial, ...others] = ledger.witnesses()
  assert.ok(denial)
  const { ownerExchange, memberExchange } = denial
  assert.deepEqual(
    [ownerExchange.exchangeId, memberExchange.exchangeId, others],
    [...ids.slice(0, 2), []],
  )
  const [served, refused] = [ownerExchange, memberExchange].map(one => ledger.dispatchOrderOf(one))
  assert.ok(
    served && refused && refused.sentAfter >= served.seq,
    'refused after the other was served',
  )
  for (const gap of ['broker.ephemeral_tokens.truncated', 'broker.jar_lineage.unattested'])
    assert.deepEqual(run.stored.events(gap), [], 'nothing was cut or left without an account')
  // A write that nobody answered may have changed the app: the run knows of it without a record.
  const dispatches = originDispatchLedgerOf(egress.factLog)
  assert.deepEqual(dispatches.unrecorded(), [])
  await assert.rejects(ask('admin', 'POST', '/dropped'))
  assert.deepEqual(
    dispatches.unrecorded().map(one => [one.origin, one.method]),
    [[origin, 'POST']],
  )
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
