/**
 * Rung 1 (real entrypoint, unmocked loopback, <5s): a cross-tenant read of an adopted object id, whose owner value is the
 * id in the URL itself. The host's anonymous control gets a `200` login page that links back to the requested path: that
 * echo serves no object, so the foreign read stays an open lead. An anonymous `200` that serves the record is public.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { describe, it, type TestContext } from 'node:test'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const TOKENS = { alice: 'tok-alice-c7120fe94b', bob: 'tok-bob-29ad5be061' } as const
const PERSONAS = {
  alice: { headers: { 'x-session': TOKENS.alice }, tenant: 'tenant_a', role: 'member' },
  bob: { headers: { 'x-session': TOKENS.bob }, tenant: 'tenant_b', role: 'member' },
}
/** What an anonymous request for an order gets with its `200`. */
type AnonAnswer = 'raw_link' | 'encoded_link' | 'json_link' | 'record' | 'record_with_self_link'

async function startApp(t: TestContext, anon: AnonAnswer) {
  const order = { id: randomUUID(), total: 4200 }
  const { origin } = await listenDisposable(t, (req, res) => {
    const send = (type: string, body: string, status = 200): void => {
      res.writeHead(status, { 'content-type': type })
      res.end(body)
    }
    const json = (v: unknown, status = 200) => send('application/json', JSON.stringify(v), status)
    const url = req.url ?? '/'
    const who = Object.entries(TOKENS).find(([, tok]) => tok === req.headers['x-session'])?.[0]
    if (url === '/api/orders')
      return who ? json({ orders: who === 'bob' ? [order] : [] }) : json({}, 401)
    if (url !== `/api/orders/${order.id}`) return json({ error: 'none' }, 404)
    if (who) return json({ ...order, viewer: who })
    switch (anon) {
      case 'raw_link':
        return send('text/html', `<form action="/login?next=${url}">Sign in</form>`)
      case 'encoded_link':
        return send('text/html', `<a href="/login?next=${encodeURIComponent(url)}">Sign in</a>`)
      case 'json_link':
        return send('text/html', `<script>go("${url.replaceAll('/', '\\/')}")</script>`)
      case 'record':
        return json(order)
      case 'record_with_self_link':
        return json({ ...order, self: url })
    }
  })
  return origin
}

const SCRIPT = `
  const [alice, bob] = [kovo.user('alice'), kovo.user('bob')];
  const list = await bob.fetch('/api/orders');
  kovo.bind({ victimSetup: list });
  const id = (await list.clone().json()).orders[0].id;
  await kovo.prove({ probe: () => alice.fetch('/api/orders/' + id) });
`

async function settle(t: TestContext, anon: AnonAnswer): Promise<string> {
  const rt = await createSeamScanRuntime({ target: await startApp(t, anon), personas: PERSONAS })
  t.after(() => rt.dispose())
  const out = await rt.kernel.runProofScript({
    oracle: 'tenancy_canary',
    mode: 'read',
    script: SCRIPT,
  })
  assert.equal(out.confirmed, false)
  return `${out.reasonCode}: ${out.hint ?? ''}`
}

describe('an adopted id the anonymous control got back', () => {
  for (const anon of ['raw_link', 'encoded_link', 'json_link'] as const)
    it(`${anon}: a login page echoing the requested path serves no object`, async t => {
      assert.match(await settle(t, anon), /^effect_policy_open/)
    })
  for (const anon of ['record', 'record_with_self_link'] as const)
    it(`${anon}: the record itself is public`, async t => {
      assert.match(await settle(t, anon), /public_route_or_anon_canary_leak/)
    })
})
