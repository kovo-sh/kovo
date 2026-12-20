/**
 * Realm membrane snapshot handle policy (`realmShimHandles`): a realm shim instance crosses a `kovo.http` carrier by
 * reference only when a host registry resolves it at that carrier (`URLSearchParams` anywhere, `Blob` / `FormData`
 * at `body`). A registered shim no registry resolves (a realm `URL` at `body`, a `Blob` at `query`) must become a
 * plain copy: the host never reaches its script-patchable prototype (`toJSON`) or its own accessors, which would
 * otherwise run on the host queue outside the round's watchdog.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { realmShimHandles } from '../src/server/verify/coding-prove/prove-realm-snapshot.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { consoleNotesOf } from './helpers/console-notes.ts'

const PERSONAS = [
  { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
] as const

interface Sent {
  readonly url: string
  readonly headers: Readonly<Record<string, string>>
  readonly body: string | undefined
}

const notesOf = consoleNotesOf

async function runScript(script: string) {
  const sent: Sent[] = []
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'realm-snapshot-shim-resolution',
    targetOrigin: 'http://127.0.0.1:9',
    personas: attestedPersonas([...PERSONAS]),
    send: async (persona, req) => {
      // Skip the host's anonymous CSRF warm-up GET before a settling round's first unsafe hop.
      if (persona !== 'anonymous')
        sent.push({ url: req.url, headers: { ...req.headers }, body: req.body })
      return { status: 200, headers: { 'content-type': 'application/json' }, body: '{}' }
    },
  })
  const out = await host.runProofScript({ oracle: 'tenancy_canary', timeoutMs: 2_000, script })
  return { out, sent }
}

describe('prove realm snapshot: only a registry-resolved shim crosses by reference', () => {
  it('a realm URL body is copied: its patched prototype toJSON never runs on the host', async () => {
    const { out, sent } = await runScript(`
      let ran = 0
      URL.prototype.toJSON = function () { ran++; return 'patched' }
      try {
        await kovo.http('alice', { method: 'POST', url: '/api/items', body: new URL('http://x.test/a') })
      } catch (e) {
        console.log('err', 'thrown')
      }
      console.log('ran', String(ran))
    `)
    assert.equal(notesOf(out)['ran'], '0')
    for (const s of sent) assert.notEqual(s.body, JSON.stringify('patched'))
  })

  it('a realm Blob at query is copied: an own accessor fails closed, never runs on the host', async () => {
    const { out, sent } = await runScript(`
      let ran = 0
      const blob = new Blob(['x'])
      Object.defineProperty(blob, 'k', { get() { ran++; return 'v' }, enumerable: true })
      try {
        await kovo.http('alice', { url: '/api/items', query: blob })
      } catch (e) {
        console.log('err', 'thrown')
      }
      console.log('ran', String(ran))
    `)
    const notes = notesOf(out)
    assert.equal(notes['err'], 'thrown')
    assert.equal(sent.length, 0)
    assert.equal(notes['ran'], '0')
  })

  it('positive control: a realm URLSearchParams body / query still crosses by its host registry', async () => {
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
    assert.equal(sent[0]!.headers['content-type'], 'application/x-www-form-urlencoded')
  })

  it('the policy keeps nothing the resolver refuses, even a host URLSearchParams', () => {
    const refuseAll = realmShimHandles(() => false)
    assert.equal(refuseAll.keepsHandle(new URLSearchParams('a=1'), [0, 'body']), false)
    const resolveAll = realmShimHandles(() => true)
    assert.equal(resolveAll.keepsHandle(new URLSearchParams('a=1'), [0, 'body']), true)
    // An unregistered prototype never crosses, whatever the resolver says.
    assert.equal(resolveAll.keepsHandle(new URL('http://x.test/'), [0, 'body']), false)
  })
})
