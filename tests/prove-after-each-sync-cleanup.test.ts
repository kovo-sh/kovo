/**
 * QA c60-e53a063c36 (Rung-1, loopback only): a `kovo.sync` barrier released inside a global `afterEach` cleanup rides
 * the post-verdict sub-round exactly like a cleanup `user.fetch`: its arms never land in the settled round transcript,
 * and every answered non-2xx arm becomes a `non_2xx` cleanup warning (never swallowed).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

async function loopbackHost(t: TestContext) {
  const seen: string[] = []
  const counters: string[] = []
  const listener = await listenDisposable(
    t,
    (req: IncomingMessage, res: ServerResponse) => {
      req.resume()
      req.on('end', () => {
        // Deletes of a `/gone/*` row answer 404; everything else answers 200.
        const status = req.method === 'DELETE' && req.url?.startsWith('/gone/') ? 404 : 200
        res.writeHead(status, { 'content-type': 'application/json' }).end('{}')
      })
    },
    { host: '127.0.0.1' },
  )
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: `after-each-sync-${randomUUID()}`,
    targetOrigin: listener.origin,
    onCounter: name => void counters.push(name),
    personas: attestedPersonas([
      { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
      { id: 'bob', tenant: 't-b', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    send: async (persona, req, signal) => {
      seen.push(`${persona} ${req.method ?? 'GET'} ${new URL(req.url).pathname}`)
      const res = await fetch(req.url, {
        method: req.method ?? 'GET',
        headers: req.headers ?? {},
        ...(req.body !== undefined ? { body: req.body } : {}),
        redirect: 'manual',
        signal,
      })
      return {
        status: res.status,
        headers: Object.fromEntries(res.headers.entries()),
        body: await res.text(),
      }
    },
  })
  return { host, seen, counters }
}

describe('kovo.sync inside afterEach rides the post-verdict sub-round', () => {
  it('keeps cleanup arms out of the settled transcript and warns on every non-2xx arm', async t => {
    const { host, seen, counters } = await loopbackHost(t)
    const out = await host.runExploreScript({
      timeoutMs: 4_000,
      script: `
        await kovo.user('alice').fetch('/notes/n1')
        afterEach(() => kovo.sync([
          () => kovo.user('alice').fetch('/gone/a', { method: 'DELETE' }),
          () => kovo.user('bob').fetch('/notes/b', { method: 'DELETE' }),
          () => kovo.user('bob').fetch('/gone/b', { method: 'DELETE' }),
        ]))`,
    })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    assert.deepEqual([...seen].sort(), [
      'alice DELETE /gone/a',
      'alice GET /notes/n1',
      'bob DELETE /gone/b',
      'bob DELETE /notes/b',
    ])
    assert.deepEqual(
      out.exchanges.map(e => `${e.method} ${e.path}`),
      ['GET /notes/n1'],
    )
    assert.deepEqual(
      (out.cleanupWarnings ?? []).map(w =>
        w.kind === 'non_2xx' ? `${w.round} ${w.method} ${w.path} ${w.status}` : w.kind,
      ),
      ['0 DELETE /gone/a 404', '0 DELETE /gone/b 404'],
    )
    // One cleanup sub-round, on the settled round's causal clock.
    const shared = counters.filter(n => n === 'coding_prove.host_clock.sub_round_shared')
    assert.equal(shared.length, 1)
  })

  it('a clean cleanup barrier leaves no warning and still never touches the settled transcript', async t => {
    const { host, seen } = await loopbackHost(t)
    const out = await host.runExploreScript({
      timeoutMs: 4_000,
      script: `
        await kovo.user('alice').fetch('/notes/n1')
        afterEach(() => kovo.sync([
          () => kovo.user('alice').fetch('/notes/a', { method: 'DELETE' }),
          () => kovo.user('bob').fetch('/notes/b', { method: 'DELETE' }),
        ]))`,
    })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    assert.equal(seen.length, 3)
    assert.deepEqual(
      out.exchanges.map(e => `${e.method} ${e.path}`),
      ['GET /notes/n1'],
    )
    assert.deepEqual(out.cleanupWarnings ?? [], [])
  })
})
