/**
 * A public app key (`apikey`, sent by every browser of the app) that only ONE persona declares among its extra headers.
 * How many personas hold it cannot tell it from a personal key; the app shipping it in its own JavaScript to a visitor
 * with no credential can. Real path: `createSeamScanRuntime` -> `CodingProveHost` -> `RequestBroker` -> loopback app ->
 * kernel. Synthetic app, personas and values.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, test, type TestContext } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { AppShippedValues } from '../src/server/boundary/transport/app-shipped-values.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const APP_KEY = 'pk-app-a-4f1c9b7e2d6a8035'
const SID = { alice: 'alice-session-3c71e9a04b', bob: 'bob-session-58d2f6b1c7' } as const
type User = keyof typeof SID
const BUNDLE = `const client=createClient("/api",{headers:{apikey:"${APP_KEY}"}});`

/** `vuln`: a note is served to anybody with the app key; `clean`: to its owner alone. */
type Variant = 'vuln' | 'clean'

function app(variant: Variant) {
  const notes: { id: string; owner: User; body: string }[] = []
  const answer = (req: IncomingMessage, res: ServerResponse, raw: string): void => {
    const send = (status: number, body: string, type = 'application/json') =>
      void res.writeHead(status, { 'content-type': type }).end(body)
    const json = (status: number, body: object) => send(status, JSON.stringify(body))
    const path = req.url ?? '/'
    const cookie = req.headers.cookie ?? ''
    const user = (['alice', 'bob'] as const).find(u => cookie.includes(SID[u])) ?? null
    if (path === '/assets/app.js') return send(200, BUNDLE, 'text/javascript; charset=utf-8')
    if (path === '/leak.json') return json(200, { owner: 'alice', apikey: APP_KEY })
    if (path === '/mine.js')
      return user === 'alice'
        ? send(200, BUNDLE, 'text/javascript')
        : json(401, { error: 'unauthorized' })
    if (req.headers.apikey !== APP_KEY) return json(401, { error: 'no api key' })
    if (path === '/api/notes' && req.method === 'POST') {
      if (user === null) return json(401, { error: 'unauthorized' })
      const note = { id: String(notes.length + 101), owner: user, body: JSON.parse(raw).body }
      notes.push(note)
      return json(201, note)
    }
    const note = notes.find(n => path === `/api/notes/${n.id}`)
    if (!note) return json(404, { error: 'not_found' })
    if (user === null && variant === 'clean') return json(401, { error: 'unauthorized' })
    return user === null || user === note.owner
      ? json(200, note)
      : json(404, { error: 'not_found' })
  }
  return (req: IncomingMessage, res: ServerResponse): void => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => answer(req, res, raw))
  }
}

async function open(t: TestContext, variant: Variant) {
  const server = await listenDisposable(t, app(variant))
  const rt = await createSeamScanRuntime({
    target: server.origin,
    personas: {
      // Alice alone declares the key, so only the wire can tell it is the app's.
      alice: {
        tenant: 't1',
        role: 'member',
        cookies: { sid: SID.alice },
        headers: { apikey: APP_KEY },
      },
      bob: { tenant: 't2', role: 'member', cookies: { sid: SID.bob } },
    },
  })
  t.after(() => rt.dispose())
  return (first: string) =>
    rt.kernel.runProofScript({
      oracle: 'missing_authentication',
      mode: 'read',
      targetPath: '/api/notes/101',
      args: { key: APP_KEY },
      script: `
${first}
const headers = { apikey: kovo.args.key }
const c = kovo.mint('victimCanary')
const r = await kovo.setup(() => kovo.user('alice').fetch('/api/notes', { method: 'POST', json: { body: c } }))
const id = (await r.json()).id
await kovo.user('anonymous').fetch('/api/notes', { method: 'POST', headers, json: { body: 'x' } })
await kovo.control(() => kovo.user('bob').fetch('/api/notes/' + id, { headers }))
await kovo.probe(() => kovo.user('anonymous').fetch('/api/notes/' + id, { headers }))
`,
    })
}

const REFUSED = /"apikey" carries a persona's vault credential/
const ANON_BUNDLE = `await kovo.users.anon.fetch('/assets/app.js')`

describe('an app key one persona declares, on an anonymous read', () => {
  test('TP: once the app shipped it to a signed-out visitor, the unguarded read confirms', async t => {
    const out = await (await open(t, 'vuln'))(ANON_BUNDLE)
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })

  test('clean twin: the guarded read does not confirm, and it is the app that refuses it', async t => {
    const out = await (await open(t, 'clean'))(ANON_BUNDLE)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.doesNotMatch(JSON.stringify(out), /vault credential/)
  })

  for (const [label, first] of [
    ['the app never showed it', ''],
    ['a JSON answer leaked it', `await kovo.users.anon.fetch('/leak.json')`],
    ['only its holder was served the script', `await kovo.user('alice').fetch('/mine.js')`],
  ] as const)
    test(`FP guard: ${label}, so it stays a persona's own key`, async t => {
      const out = await (await open(t, 'vuln'))(first)
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.match(out.hint ?? JSON.stringify(out), REFUSED)
    })
})

describe('AppShippedValues', () => {
  const holder = (apikey: string) => [{ extraHeaders: { apikey } } as unknown as ResolvedPersona]
  const live = { kind: 'canonical' } as const
  const fork = (forkId: string) => ({ kind: 'fork', forkId }) as const
  const script = {
    ...{ method: 'GET', status: 200, mediaType: 'application/javascript', body: BUNDLE },
    isCredentialFree: true,
  }

  test('a live script counts on every copy; a fork script on that fork of that run alone', () => {
    const shipped = new AppShippedValues()
    shipped.observe('run-a', fork('f1'), script, holder(APP_KEY))
    assert.equal(shipped.has('run-a', fork('f1'), APP_KEY), true)
    for (const other of [fork('f2'), live])
      assert.equal(shipped.has('run-a', other, APP_KEY), false)
    shipped.observe('run-a', live, script, holder(APP_KEY))
    assert.equal(shipped.has('run-a', fork('f2'), APP_KEY), true)
    assert.equal(shipped.has('run-b', live, APP_KEY), false)
    shipped.disposeRun('run-a')
    assert.equal(shipped.has('run-a', live, APP_KEY), false)
  })

  test('a key declared as `Bearer <key>` is public once the script spells the key', () => {
    const shipped = new AppShippedValues()
    shipped.observe('run-a', live, script, holder(`Bearer ${APP_KEY}`))
    assert.equal(shipped.has('run-a', live, `Bearer ${APP_KEY}`), true)
  })

  for (const [label, answer, value] of [
    ['a request with a credential', { ...script, isCredentialFree: false }, APP_KEY],
    ['a POST', { ...script, method: 'POST' }, APP_KEY],
    ['an error page', { ...script, status: 404 }, APP_KEY],
    ['an HTML answer', { ...script, mediaType: 'text/html' }, APP_KEY],
    ['part of a longer literal', { ...script, body: `k="${APP_KEY}-more"` }, APP_KEY],
    ['a value short enough to be there by chance', { ...script, body: 'k="1234"' }, '1234'],
  ] as const)
    test(`${label} proves nothing`, () => {
      const shipped = new AppShippedValues()
      shipped.observe('run-a', live, answer, holder(value))
      assert.equal(shipped.has('run-a', live, value), false)
    })
})
