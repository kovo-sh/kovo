/**
 * Rung 1 (real entrypoint, unmocked loopback, <5s): a tenancy round whose target spells a URL mint JSON-escaped
 * (`https:\/\/...`, or `/`), as several serializers do by default. The value is on the wire, so a foreign read and a
 * landed write stay open leads, a public object still answers the claim, and a scoped target still shows no effect.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const TOKENS = { alice: 'tok-alice-51c0d7e2fa', bob: 'tok-bob-8e24b19c03' } as const
const PERSONAS = {
  alice: { headers: { 'x-session': TOKENS.alice }, tenant: 'tenant_a', role: 'member' },
  bob: { headers: { 'x-session': TOKENS.bob }, tenant: 'tenant_b', role: 'member' },
}
/** `noop`: a foreign write is acknowledged but never stored; `public`: anyone reads any item. */
type Twin = 'vulnerable' | 'clean' | 'noop' | 'public'
const ESCAPES = { slash: '\\/', unicode: '\\u002F' } as const

async function startApp(t: TestContext, twin: Twin, escape: string): Promise<string> {
  const items = new Map<string, { id: string; owner: string; link: string }>()
  const app = (req: IncomingMessage, res: ServerResponse): void => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const send = (status: number, value: unknown): void => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(value).replaceAll('/', escape))
      }
      const who = Object.entries(TOKENS).find(([, tok]) => tok === req.headers['x-session'])?.[0]
      if (!who && !(twin === 'public' && req.method === 'GET')) return send(401, { error: 'auth' })
      if (req.method === 'POST' && req.url === '/api/items') {
        const made = { id: randomBytes(8).toString('hex'), owner: who!, link: JSON.parse(raw).link }
        items.set(made.id, made)
        return send(201, made)
      }
      const item = items.get(/^\/api\/items\/(\w+)$/.exec(req.url ?? '')?.[1] ?? '')
      if (!item || (twin === 'clean' && item.owner !== who)) return send(404, { error: 'none' })
      if (req.method === 'PATCH') {
        if (twin !== 'noop' || item.owner === who) item.link = JSON.parse(raw).link
        return send(200, { ok: true })
      }
      return send(200, item)
    })
  }
  return (await listenDisposable(t, app)).origin
}

const setup = (format: string) => `
  const [alice, bob] = [kovo.user('alice'), kovo.user('bob')];
  const body = link => ({ headers: { 'content-type': 'application/json' }, body: JSON.stringify({ link }) });
  const created = await bob.fetch('/api/items', { method: 'POST', ...body(kovo.mint('victimCanary', { format: '${format}' })) });
  kovo.bind({ victimSetup: created });
  const path = '/api/items/' + (await created.clone().json()).id;
`
const READ = (format: string) => `${setup(format)}
  await kovo.prove({ probe: () => alice.fetch(path) });
`
const WRITE = `${setup('httpsUrl')}
  const before = await bob.fetch(path);
  const probe = await alice.fetch(path, { method: 'PATCH', ...body(kovo.mint('mutationCanary', { format: 'httpsUrl' })) });
  const after = await bob.fetch(path);
  kovo.bind({ beforeRead: before, probe, afterRead: after });
`

async function run(t: TestContext, twin: Twin, mode: 'read' | 'write', script: string, esc: string) {
  const target = await startApp(t, twin, esc)
  const rt = await createSeamScanRuntime({ target, personas: PERSONAS })
  t.after(() => rt.dispose())
  const out = await rt.kernel.runProofScript({ oracle: 'tenancy_canary', mode, script })
  assert.equal(out.confirmed, false)
  return `${out.reasonCode}: ${out.hint ?? ''}`
}

describe('a JSON-escaped URL mint is on the wire', () => {
  for (const [name, esc] of Object.entries(ESCAPES))
    for (const format of ['httpsUrl', 'url'])
      it(`read: a foreign ${format} spelled with ${name} escapes stays open`, async t => {
        assert.match(await run(t, 'vulnerable', 'read', READ(format), esc), /^effect_policy_open/)
      })
  it('read: a scoped target shows nothing; an object anyone reads answers the claim', async t => {
    const read = READ('httpsUrl')
    assert.doesNotMatch(await run(t, 'clean', 'read', read, ESCAPES.slash), /^effect_policy_open/)
    assert.match(
      await run(t, 'public', 'read', read, ESCAPES.slash),
      /public_route_or_anon_canary_leak/,
    )
  })
  it('write: the owner readback shows the escaped mutation mint; a no-op write never does', async t => {
    assert.match(
      await run(t, 'vulnerable', 'write', WRITE, ESCAPES.slash),
      /^effect_policy_open/,
    )
    assert.match(
      await run(t, 'noop', 'write', WRITE, ESCAPES.slash),
      /mutation_canary_not_in_bound_object/,
    )
  })
})
