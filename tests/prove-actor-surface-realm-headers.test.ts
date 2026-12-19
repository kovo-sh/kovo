/**
 * pmr-233151fe87b9: a realm `Headers` reaches the wire through the ONE shared `kovo.http` normalizer
 * (`normalizeHttpArgs`), for `kovo.http` and `user.fetch` alike; it is never silently erased to `{}`. A script
 * subclass of `Headers` (which no host registry resolves by identity) fails loudly at construction.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { RuntimeHttpResponse } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

interface Sent {
  readonly path: string
  readonly headers: Record<string, string>
}

async function explore(script: string): Promise<{ value: unknown; sent: Sent[] }> {
  const sent: Sent[] = []
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'prove-actor-surface-realm-headers',
    targetOrigin: 'http://127.0.0.1:9',
    personas: attestedPersonas([
      { id: 'alice', tenant: 't1', role: 'user', authenticated: true, routingHeaders: {} },
    ]),
    send: async (
      _persona: string | null,
      req: { url: string; headers?: Record<string, string> },
    ): Promise<RuntimeHttpResponse> => {
      sent.push({ path: new URL(req.url).pathname, headers: req.headers ?? {} })
      return { status: 200, headers: { 'content-type': 'text/plain' }, body: 'ok' }
    },
  })
  const out = await host.runExploreScript({
    script: `const alice = kovo.users.all.find(u => u.id === 'alice')\n${script}`,
  })
  assert.equal(out.ok, true, JSON.stringify(out.error))
  return { value: out.returnValue, sent }
}

test('kovo.http and user.fetch send a realm Headers list identically (never an empty copy)', async () => {
  const { sent } = await explore(`
    const h = new Headers({ 'X-Tenant': 't1' })
    h.append('x-tenant', 't2')
    h.set('authorization-hint', 'probe')
    await kovo.http('alice', '/http', { headers: h })
    await kovo.http('alice', { url: '/req', headers: h })
    await alice.fetch('/fetch', { headers: h })
    return null
  `)
  for (const path of ['/http', '/req', '/fetch']) {
    const row = sent.find(s => s.path === path)
    assert.ok(row, `${path} was sent`)
    assert.equal(row.headers['x-tenant'], 't1, t2', path)
    assert.equal(row.headers['authorization-hint'], 'probe', path)
  }
})

test('a Headers subclass fails at construction, so it never crosses as a silent empty copy', async () => {
  const { value, sent } = await explore(`
    class Sub extends Headers {}
    let err = 'constructed'
    try { new Sub({ 'x-a': '1' }) } catch (e) { err = e.name }
    return err
  `)
  assert.equal(value, 'TypeError')
  assert.equal(sent.length, 0)
})
