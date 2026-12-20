/**
 * `kovo.http` handle admission (the membrane's `resolves` policy + `hostSearchParamsOf`): deciding whether a value
 * crosses by reference must never run script code on the host queue. The decision is key-first, then a registry
 * lookup, then a Proxy-free prototype chain; never `instanceof` (its prototype walk runs a script
 * `getPrototypeOf` trap) and never a live shim no host registry resolves (its patchable `toJSON` would run).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { normalizeProveHttpCall } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { consoleNotesOf } from './helpers/console-notes.ts'

const PERSONAS = [
  { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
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
    send: async (persona, req) => {
      // Skip the host's anonymous CSRF warm-up GET before a settling round's first unsafe hop.
      if (persona !== 'anonymous') sent.push({ url: req.url, body: req.body })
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

describe('kovo.http handle admission never runs script code on the host', () => {
  it('a shim at a non-carrier key (json) is copied without walking its hijacked prototype chain', async () => {
    // A realm shim with its exact prototype crosses the realm boundary by identity; its prototype's prototype is
    // script-settable, so a host `instanceof` on it would run the trap outside the watchdog.
    const { notes } = await runScript(`${COUNTING_PROXY}
      Object.setPrototypeOf(Blob.prototype, counting(Object.prototype))
      try {
        await kovo.http('alice', { method: 'POST', url: '/api/items', json: new Blob(['x']) })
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
        await kovo.http('alice', { url: '/api/items', query: params })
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
        await kovo.http('alice', { method: 'POST', url: '/api/items', body: new URL('http://x.test/a') })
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
      await kovo.http('alice', {
        method: 'POST',
        url: '/api/items',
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
