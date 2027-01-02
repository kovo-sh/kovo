/**
 * The catalog of captured traffic holds the live target only. A request to a disposable copy of the app (`forkDial`) records
 * the live origin, yet the ids in its answer exist only in that copy: it is stored and fact-logged, never cataloged.
 *
 * Unmocked: the scan's own seam (`buildV9LiveSeam`) sends through the real broker to two loopback apps.
 */
import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'
import {
  createV9BrokerTransport,
  type V9EngineHttpRequest,
} from '../src/server/engine/live-egress.ts'
import { WireTemplateCatalog } from '../src/server/engine/wire-template-catalog.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { realEgressContext } from './helpers/real-egress-context.ts'
import { realGrant } from './helpers/real-grant.ts'
import { realScanSeam } from './helpers/real-scan-seam.ts'
import { answering } from './helpers/result-arms.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const CANONICAL_ID = '3f2a9c1e-7b4d-4e8a-9c21-5d6e7f8a9b01'
const FORK_ID = 'b81d4c70-52ef-4a36-8f0b-c94e17d2a6f5'

/** An app whose only item has the id `id`. */
async function app(t: TestContext, id: string) {
  const hits: string[] = []
  const { origin } = await listenDisposable(t, (req, res) => {
    hits.push(`${req.method} ${req.url}`)
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(JSON.stringify({ items: [{ id }] }))
  })
  return { origin, hits }
}

test('a 200 from a fork never enters the catalog; the same request to the live target does', async t => {
  const live = await app(t, CANONICAL_ID)
  const fork = await app(t, FORK_ID)
  const run = realGrant(t, {
    origins: [live.origin],
    personas: [{ handle: 'ada', tenantRef: 'acme', authKind: 'bearer', secret: 'ada-0123456789' }],
  })
  const wireCatalog = new WireTemplateCatalog()
  t.after(() => wireCatalog.dispose())
  const egress = { ...realEgressContext(run), wireCatalog }
  const transport = answering(createV9BrokerTransport(egress))
  const get: V9EngineHttpRequest = {
    ...{ origin: live.origin, method: 'GET', path: '/api/items', headers: {}, principalId: 'ada' },
    hopCustody: 'isolated_prove',
    round: { kind: 'no_round', reason: 'test' },
  }
  const forkDial = {
    ...{ forkId: 'fork-9f2c', loopbackOrigin: fork.origin, canonicalOrigin: live.origin },
    ...{ s0Epoch: null, templateId: null },
  }

  const fromFork = await transport({ ...get, forkDial })
  assert.equal(fromFork.status, 200)
  assert.deepEqual(wireCatalog.list(), [])
  assert.deepEqual(wireCatalog.vault.listReplayable(), [])
  const fromLive = await transport(get)
  assert.equal(fromLive.status, 200)

  assert.deepEqual([live.hits, fork.hits], [['GET /api/items'], ['GET /api/items']])
  assert.deepEqual(
    egress.factLog.orderedExchanges().map(fact => fact.exchangeId),
    [fromFork.exchangeId, fromLive.exchangeId],
    'both are fact-logged',
  )
  assert.deepEqual(
    wireCatalog.list().map(ex => [ex.hostExchangeId, ex.personaLabel, ex.extractedEntityIds]),
    [[fromLive.exchangeId, 'ada', [CANONICAL_ID]]],
  )
  assert.ok(!JSON.stringify(wireCatalog.vault.listReplayable()).includes(FORK_ID))
})

test('the scan still reports a planted marker it cannot use, and catalogs its live traffic', async t => {
  const live = await app(t, CANONICAL_ID)
  const { seam, session, stored } = realScanSeam(t, {
    origins: [live.origin],
    personas: [
      {
        ...{ handle: 'ada', tenantRef: 'acme', authKind: 'bearer', secret: 'ada-0123456789' },
        canaryMarkers: ['weak'],
      },
      { handle: 'bo', roleLabel: 'Member of globex', authKind: 'bearer', secret: 'bo-0123456789' },
    ],
  })
  const reported = (wanted: string) =>
    stored
      .events()
      .filter(({ kind }) => kind === wanted)
      .map(({ detail }) => detail)
  const [dropped, ...more] = reported('v9.seed_marker.dropped')
  assert.deepEqual(more, [])
  assert.deepEqual(dropped?.droppedSeedMarkers, [
    { persona: 'ada', reason: 'seed_marker_not_host_minted' },
  ])
  assert.deepEqual(
    reported('v9.persona_tenancy.label_fallback'),
    [],
    'no tenant is read out of a role label',
  )

  assert.ok(seam.v9Transport)
  const answer = await answering(seam.v9Transport)({
    ...{ origin: live.origin, method: 'GET', path: '/api/items', headers: {}, principalId: 'ada' },
    hopCustody: 'isolated_prove',
    round: { kind: 'no_round', reason: 'test' },
  })
  assert.equal(answer.status, 200)
  assert.deepEqual(
    session.wireCatalog.list().map(ex => ex.hostExchangeId),
    [answer.exchangeId],
  )
})
