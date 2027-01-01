/**
 * A JSON body may hold half an emoji (`'🚀'.slice(0, 1)`): `JSON.stringify` spells it `\ud83d`, so it crosses the wire intact
 * and decodes back to a lone surrogate. Such a text names no action, and must cost neither the verdict of the proof that sent
 * it nor the ledger's sighting of the request. The same request with the whole emoji is the control.
 *
 * Loopback over the production spine (real broker, fact log, settlement, kernel and surface ledger), then the real hop tap.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { describe, it, type TestContext } from 'node:test'
import { listenDisposable } from './helpers/disposable.ts'
import { rootCaller, tapHop } from './helpers/route-hops.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const SESSIONS = { owner: 'sess-owner-2c7e9a0b41d3f8', peer: 'sess-peer-8f1d3b5a7c9e02' } as const
const WHOLE = `'🚀'`
const CUT = `'🚀'.slice(0, 1)`

/** A peer renames the owner's document; `label` is the script expression of a member the app ignores. */
const peerWrite = (label: string): string => `
  const vc = kovo.mint('victimCanary');
  const mc = kovo.mint('mutationCanary');
  const created = await kovo.setup(() => kovo.user('owner').fetch('/api/docs', { method: 'POST', json: { title: vc } }));
  const url = '/api/docs/' + (await created.json()).id;
  await kovo.user('peer').fetch(url);
  await kovo.probe(() => kovo.user('peer').fetch(url, { method: 'POST', json: { title: mc, label: ${label} } }), {
    observe: () => kovo.user('owner').fetch(url),
  });
`

async function provePeerWrite(t: TestContext, label: string, ownerChecked: boolean) {
  const docs = new Map<string, { id: string; owner: string; title: string }>()
  const peerBodies: string[] = []
  const { origin } = await listenDisposable(t, async (req, res) => {
    let raw = ''
    for await (const chunk of req) raw += String(chunk)
    const send = (status: number, value: unknown): void =>
      void res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(value))
    const cookie = String(req.headers.cookie ?? '')
    const user = Object.entries(SESSIONS).find(([, sid]) => cookie.includes(sid))?.[0]
    if (user === undefined) return send(401, { error: 'unauthorized' })
    const path = req.url ?? '/'
    if (path === '/api/docs' && req.method === 'POST') {
      const doc = { id: randomUUID(), owner: user, title: String(JSON.parse(raw).title) }
      docs.set(doc.id, doc)
      return send(201, doc)
    }
    const doc = docs.get(path.slice('/api/docs/'.length))
    if (doc === undefined) return send(404, { error: 'not_found' })
    if (user === 'peer' && req.method === 'POST') peerBodies.push(raw)
    if (doc.owner !== user && (req.method === 'GET' || ownerChecked))
      return send(403, { error: 'forbidden' })
    if (req.method === 'POST') doc.title = String(JSON.parse(raw).title)
    return send(200, doc)
  })
  const persona = (sid: string) => ({
    ...{ cookies: { app_session: sid }, tenant: 'tenant-a', role: 'member' },
  })
  const rt = await createSeamScanRuntime({
    target: origin,
    personas: { owner: persona(SESSIONS.owner), peer: persona(SESSIONS.peer) },
  })
  t.after(() => rt.dispose())
  const settled = await rt.kernel
    .runProofScript({
      ...{ oracle: 'tenancy_canary', mode: 'write', targetPath: '/api/docs/:id' },
      ...{ script: peerWrite(label), caller: rootCaller() },
    })
    .then(
      out => ({ reasonCode: out.reasonCode }),
      (err: unknown) => ({ threw: String(err) }),
    )
  const counters = rt.counters()
  const recorded = Object.entries(counters)
    .filter(([name]) => name.startsWith('surface.prove_outcome.'))
    .reduce((n, [, count]) => n + count, 0)
  return {
    peerBodies,
    seen: { settled, recorded, lostHops: counters['route_ledger.hop_tap_failed'] ?? 0 },
  }
}

describe('a proof whose decisive JSON body holds half an emoji', () => {
  const apps = [
    { name: 'an unchecked write', ownerChecked: false, reasonCode: 'effect_policy_open' },
    {
      name: 'clean twin: an owner-checked write',
      ...{ ownerChecked: true, reasonCode: 'probe_not_ok_or_empty_data' },
    },
  ]
  const labels = [
    { spelled: 'whole', label: WHOLE, wire: '"label":"🚀"' },
    { spelled: 'cut', label: CUT, wire: String.raw`"label":"\ud83d"` },
  ]
  for (const { name, ownerChecked, reasonCode } of apps)
    for (const { spelled, label, wire } of labels)
      it(`${name}, ${spelled} emoji: settles, and its verdict and hops are recorded`, async t => {
        const { peerBodies, seen } = await provePeerWrite(t, label, ownerChecked)
        assert.ok(peerBodies.length > 0, 'the peer write reached the app')
        assert.ok(
          peerBodies.every(body => body.includes(wire)),
          peerBodies.join('\n'),
        )
        assert.deepEqual(seen, { settled: { reasonCode }, recorded: 1, lostHops: 0 })
      })
})

describe('the route ledger sighting of a JSON request', () => {
  const pairsOf = (body: string) => {
    const bumps: string[] = []
    const hop = tapHop(
      {
        ...{ url: 'http://app-a.test/app.php', method: 'POST', persona: 'mia', status: 200 },
        ...{ exchangeId: 'x1', req: { headers: { 'content-type': 'application/json' }, body } },
      },
      name => bumps.push(name),
    )
    return { pairs: hop?.formPairs ?? null, bumps }
  }

  it('keeps the action beside a whole emoji', () => {
    assert.deepEqual(pairsOf('{"type":"noop","label":"🚀"}'), { pairs: ['type=noop'], bumps: [] })
  })

  for (const [where, member] of [
    ['value', String.raw`"label":"\ud83d"`],
    ['name', String.raw`"\ud83d":"label"`],
  ])
    it(`keeps the action beside a member whose ${where} is half an emoji`, () => {
      assert.deepEqual(pairsOf(`{"type":"noop",${member}}`), { pairs: ['type=noop'], bumps: [] })
    })
})
