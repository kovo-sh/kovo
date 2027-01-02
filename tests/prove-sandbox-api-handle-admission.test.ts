/**
 * `user.fetch` handle admission (the membrane's `resolves` policy + `hostSearchParamsOf`): deciding whether a value
 * crosses by reference must never run script code on the host queue. The decision is key-first, then a registry
 * lookup, then a Proxy-free prototype chain; never `instanceof` (its prototype walk runs a script
 * `getPrototypeOf` trap) and never a live shim no host registry resolves (its patchable `toJSON` would run).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { normalizeProveHttpCall } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import { urlArgumentOf } from '../src/server/verify/coding-prove/prove-realm-shim-bridge.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { consoleNotesOf } from './helpers/console-notes.ts'

const PERSONAS = [
  { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
  { id: 'bob', tenant: 't-b', role: 'member', authenticated: true, routingHeaders: {} },
] as const

interface Sent {
  readonly url: string
  readonly body: string | undefined
}

const notesOf = consoleNotesOf

async function runScript(script: string) {
  const sent: Sent[] = []
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'prove-sandbox-api-handle-admission',
    targetOrigin: 'http://127.0.0.1:9',
    personas: attestedPersonas([...PERSONAS]),
    send: async (_persona, req) => {
      sent.push({ url: req.url, body: req.body })
      return { status: 200, headers: { 'content-type': 'application/json' }, body: '{}' }
    },
  })
  const out = await host.runProofScript({ oracle: 'tenancy_canary', timeoutMs: 2_000, script })
  return { notes: notesOf(out), sent }
}

/** A realm Proxy whose `getPrototypeOf` trap counts every host-side prototype walk through it. */
const COUNTING_PROXY = `
  let ran = 0
  const counting = target => new Proxy(target, {
    getPrototypeOf(t) { ran++; return Reflect.getPrototypeOf(t) },
  })
`

describe('user.fetch handle admission never runs script code on the host', () => {
  it('a shim at a non-carrier key (json) is copied without walking its hijacked prototype chain', async () => {
    // A realm shim with its exact prototype crosses the realm boundary by identity; its prototype's prototype is
    // script-settable, so a host `instanceof` on it would run the trap outside the watchdog.
    const { notes } = await runScript(`${COUNTING_PROXY}
      Object.setPrototypeOf(Blob.prototype, counting(Object.prototype))
      try {
        await kovo.user('alice').fetch('/api/items', { method: 'POST', json: new Blob(['x']) })
      } catch (e) {
        console.log('err', 'thrown')
      }
      console.log('ran', String(ran))
    `)
    assert.equal(notes['ran'], '0', 'a getPrototypeOf trap ran on the host queue')
  })

  it('a registered URLSearchParams shim with a Proxy in its chain is copied, never walked', async () => {
    const { notes, sent } = await runScript(`${COUNTING_PROXY}
      const params = new URLSearchParams({ q: '1' })
      Object.setPrototypeOf(URLSearchParams.prototype, counting(Object.prototype))
      try {
        await kovo.user('alice').fetch('/api/items', { query: params })
      } catch (e) {
        console.log('err', 'thrown')
      }
      console.log('ran', String(ran))
    `)
    assert.equal(notes['ran'], '0', 'a getPrototypeOf trap ran on the host queue')
    for (const s of sent)
      assert.doesNotMatch(s.url, /[?&]q=1/, 'a hijacked shim crossed by reference')
  })

  it('a realm URL body (no host registry) is copied: its patched toJSON never runs on the host', async () => {
    const { notes, sent } = await runScript(`
      let ran = 0
      URL.prototype.toJSON = function () { ran++; return 'patched' }
      try {
        await kovo.user('alice').fetch('/api/items', { method: 'POST', body: new URL('http://x.test/a') })
      } catch (e) {
        console.log('err', 'thrown')
      }
      console.log('ran', String(ran))
    `)
    assert.equal(notes['ran'], '0', 'a script toJSON ran on the host queue')
    for (const s of sent) assert.notEqual(s.body, JSON.stringify('patched'))
  })

  it('a host value with a throwing-trap Proxy prototype at json never raises a raw host exception', () => {
    const trap = new Proxy(
      {},
      {
        getPrototypeOf() {
          throw new Error('trap fault')
        },
      },
    )
    const doc = Object.assign(Object.create(trap) as Record<string, unknown>, { a: 1 })
    const out = normalizeProveHttpCall('alice', { method: 'POST', url: '/x', json: doc })
    assert.deepEqual(out.req.json, { a: 1 })
  })

  it('positive control: realm and host URLSearchParams carriers still cross by their registry', async () => {
    const { sent } = await runScript(`
      await kovo.user('alice').fetch('/api/items', {
        method: 'POST',
        query: new URLSearchParams({ q: '1' }),
        body: new URLSearchParams({ a: 'b' }),
      })
    `)
    assert.equal(sent.length, 1)
    assert.equal(sent[0]!.body, 'a=b')
    assert.match(sent[0]!.url, /[?&]q=1(?:&|$)/)
    const host = normalizeProveHttpCall('alice', '/x', { query: new URLSearchParams({ w: '9' }) })
    assert.match(host.req.url, /[?&]w=9(?:&|$)/)
  })
})

const ORIGIN = 'http://127.0.0.1:9'

describe('fetch takes a standard URL and the benign RequestInit fields', () => {
  it('user.fetch / jar.fetch send the href of a realm URL', async () => {
    const { notes, sent } = await runScript(`
      const { outsider } = kovo.users
      const res = await outsider.fetch(new URL('/api/x', kovo.origin), { credentials: 'include', cache: 'no-store' })
      console.log('status', String(res.status))
      const u = new URL('/api/y?a=1', kovo.origin)
      u.searchParams.set('b', '2')
      await kovo.user('alice').fetch(u, { mode: 'cors', keepalive: true, priority: 'high', credentials: 'same-origin' })
      await kovo.jar().fetch(new URL('/api/z', kovo.origin), { credentials: 'include' })
    `)
    assert.equal(notes['status'], '200')
    assert.deepEqual(
      sent.map(s => s.url),
      [`${ORIGIN}/api/x`, `${ORIGIN}/api/y?a=1&b=2`, `${ORIGIN}/api/z`],
    )
  })

  it('the url is read at the call: a URL changed before the send is awaited keeps each request its own', async () => {
    const { sent } = await runScript(`
      const { owner } = kovo.users
      const jar = kovo.jar()
      const u = new URL('/api/1', kovo.origin)
      const sends = [owner.fetch(u)]
      u.pathname = '/api/2'
      sends.push(jar.fetch(u))
      u.pathname = '/api/3'
      await Promise.all(sends)
    `)
    assert.deepEqual(sent.map(s => s.url).sort(), [`${ORIGIN}/api/1`, `${ORIGIN}/api/2`])
  })

  it('script accessors on a URL never run; a forged or Proxy URL is refused unsent', async () => {
    const { notes, sent } = await runScript(`
      const { owner } = kovo.users
      let ran = 0
      const spy = () => { ran++; return kovo.origin + '/patched' }
      const u = new URL('/api/real', kovo.origin)
      Object.defineProperty(u, 'href', { get: spy })
      Object.defineProperty(URL.prototype, 'href', { get: spy })
      URL.prototype.toString = spy
      URL.prototype.toJSON = spy
      await owner.fetch(u)
      const refused = []
      for (const forged of [Object.create(URL.prototype), new Proxy(u, {})]) {
        try { await owner.fetch(forged); refused.push('sent') } catch (e) { refused.push(e.reasonCode) }
      }
      console.log('ran', String(ran))
      console.log('refused', refused.join())
    `)
    assert.deepEqual(
      sent.map(s => s.url),
      [`${ORIGIN}/api/real`],
    )
    assert.equal(notes['ran'], '0')
    assert.equal(notes['refused'], 'sandbox_api_misuse,sandbox_api_misuse')
  })

  it('control: options a brokered send cannot honor and forged mints stay refused, 0 requests sent', async () => {
    const { notes, sent } = await runScript(`
      const { owner } = kovo.users
      const inits = {
        omit: { credentials: 'omit' }, badCredentials: { credentials: 'bogus' }, signal: { signal: {} },
        role: { role: 'probe' }, unknown: { bogus: 1 }, onlyIfCached: { cache: 'only-if-cached' },
        noCors: { mode: 'no-cors' }, referrer: { referrer: '' }, integrity: { integrity: 'sha256-x' },
      }
      const senders = {
        user: init => owner.fetch('/x', init),
        jar: init => kovo.jar().fetch('/x', init),
      }
      for (const [s, send] of Object.entries(senders))
        for (const [k, init] of Object.entries(inits)) {
          try { await send(init); console.log(s + '.' + k, 'sent') } catch (e) { console.log(s + '.' + k, e.reasonCode) }
        }
      try {
        await owner.fetch(new URL('/x?c=__KOVO_MINT_typed__', kovo.origin))
        console.log('mint', 'sent')
      } catch (e) { console.log('mint', e.reasonCode) }
    `)
    assert.equal(Object.keys(notes).length, 19)
    const NARROWED: Readonly<Record<string, string>> = {
      role: 'misuse_legacy_role_option',
      signal: 'misuse_unknown_fetch_option',
      unknown: 'misuse_unknown_fetch_option',
      referrer: 'misuse_unknown_fetch_option',
      integrity: 'misuse_unknown_fetch_option',
    }
    for (const [k, v] of Object.entries(notes))
      assert.equal(v, NARROWED[k.split('.')[1] ?? ''] ?? 'sandbox_api_misuse', k)
    assert.deepEqual(sent, [])
  })

  it('a host URL resolves to its href; an object that only inherits URL.prototype stays unresolved', () => {
    assert.equal(urlArgumentOf(new URL('/h', ORIGIN)), `${ORIGIN}/h`)
    const forged = Object.create(URL.prototype) as object
    assert.equal(urlArgumentOf(forged), forged)
    assert.throws(() => normalizeProveHttpCall('alice', forged))
  })
})
