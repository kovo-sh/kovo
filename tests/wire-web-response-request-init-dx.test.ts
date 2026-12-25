/**
 * Wire Codecs R2 Pack 2 (Rung 1, < 5s, loopback stub only): the script-facing `Response` reaches DOM parity
 * (`statusText`, `type`, `redirected`, `clone()`, `blob()` as a realm `Blob`) and `user.fetch` takes a standard
 * `RequestInit` (`headers` as `[name, value]` pairs, `redirect: 'manual' | 'follow'`; `followRedirects` / any other
 * `redirect` fail closed, and a proof round refuses `'follow'` before any wire write).
 *
 * Defensive QA verification only: benign fixture requests against a stub transport; no real target is reached.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { RuntimeHttpResponse } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const ORIGIN = 'http://127.0.0.1:9'

interface SentRequest {
  readonly path: string
  readonly headers: Readonly<Record<string, string>>
  readonly followRedirects: boolean
}

const ROUTES: Record<string, RuntimeHttpResponse> = {
  '/json': {
    status: 200,
    headers: { 'Content-Type': 'application/json' },
    body: '{"id":7}',
  },
  '/moved': { status: 302, headers: { location: '/json' }, body: '' },
}

function stubHost() {
  const sent: SentRequest[] = []
  const send = async (
    _persona: string | null,
    req: { url: string; headers?: Record<string, string>; followRedirects?: boolean },
  ): Promise<RuntimeHttpResponse> => {
    const path = new URL(req.url).pathname
    sent.push({ path, headers: { ...req.headers }, followRedirects: req.followRedirects === true })
    return ROUTES[path] ?? { status: 404, headers: {}, body: '' }
  }
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'web-request-init',
    targetOrigin: ORIGIN,
    personas: attestedPersonas([
      { id: 'alice', tenant: 't1', role: 'user', authenticated: true, routingHeaders: {} },
    ]),
    send,
  })
  return { host, sent }
}

const ALICE = `const alice = kovo.users.all.find(u => u.id === 'alice')`

describe('KovoResponse DOM parity', () => {
  test('statusText / type / redirected, a fresh readable clone(), and blob() as a realm Blob', async () => {
    const { host } = stubHost()
    const out = await host.runExploreScript({
      script: `
        ${ALICE}
        const r = await alice.fetch('/json')
        const c = r.clone()
        const blob = await c.blob()
        const moved = await alice.fetch('/moved')
        return [r.statusText, r.type, r.redirected, c !== r, c.exchangeId === r.exchangeId,
          (await c.json()).id, await r.text(), blob instanceof Blob, blob.type, blob.size, await blob.text(),
          moved.status, moved.redirected, moved.headers.get('location')]
      `,
    })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    assert.deepEqual(out.returnValue, [
      '',
      'basic',
      false,
      true,
      true,
      7,
      '{"id":7}',
      true,
      'application/json',
      8,
      '{"id":7}',
      302,
      false,
      '/json',
    ])
  })
})

describe('user.fetch takes a standard RequestInit', () => {
  test('headers as [name, value] pairs join repeated names; redirect manual / follow map onto the host send', async () => {
    const { host, sent } = stubHost()
    const out = await host.runExploreScript({
      script: `
        ${ALICE}
        await alice.fetch('/json', { headers: [['X-A', '1'], ['x-a', '2'], ['X-B', 'b']], redirect: 'manual' })
        await alice.fetch('/moved', { redirect: 'follow' })
        return 'sent'
      `,
    })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    const [pairs, followed] = sent
    assert.equal(pairs?.headers['X-A'], '1, 2')
    assert.equal(pairs?.headers['X-B'], 'b')
    assert.equal(pairs?.followRedirects, false)
    assert.equal(followed?.followRedirects, true)
  })

  test('an unknown redirect mode, malformed pairs and followRedirects fail closed before any wire write', async () => {
    const { host, sent } = stubHost()
    for (const [init, why] of [
      [`{ redirect: 'refuse' }`, /redirect must be 'manual', 'error' or 'follow'/],
      [`{ headers: [['x-a']] }`, /headers pairs must each be/],
      [`{ headers: [['x-a', { v: 1 }]] }`, /headers pairs must each be/],
      [`{ followRedirects: true }`, /'followRedirects' does not exist[^]*redirect/],
    ] as const) {
      const out = await host.runExploreScript({
        script: `${ALICE}\nawait alice.fetch('/json', ${init})`,
      })
      assert.equal(out.ok, false, init)
      assert.match(JSON.stringify(out.error), why, init)
    }
    assert.deepEqual(sent, [])
  })

  test("a proof round refuses redirect: 'follow' (one request, its own response)", async () => {
    const { host, sent } = stubHost()
    const out = await host.runProofScript({
      oracle: 'tenancy_canary',
      script: `${ALICE}\nawait alice.fetch('/moved', { redirect: 'follow' })`,
    })
    assert.equal(out.confirmed, false)
    assert.match(`${out.reasonCode} ${out.hint ?? ''}`, /explore-only/)
    assert.deepEqual(sent, [])
  })
})
