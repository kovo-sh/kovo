/**
 * Proof-script SDK ergonomics against a 127.0.0.1 single-tenant app (member persona configured BEFORE the admin):
 *   - `kovo.personas` ends with the unauthenticated `anonymous` entry and carries each persona's declared role rank;
 *   - the same-tenant RBAC recipe pairs `a` (privileged) / `b` (probe) by that rank, never by array order, and an
 *     inverted privilegedControl / probe pair is never confirmed (the kernel judges the pair; no declared-rank label);
 *   - `kovo.http` accepts `{ path }` for `{ url }` and names swapped `(url, persona)` arguments;
 *   - the rendered `kovo.d.ts` documents all of it (rank, `path`, the `kovo.ws` signature + recipe).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import { renderKovoSdkDts } from '../src/server/verify/coding-prove/kovo-sdk-dts.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { personaPreamble } from '../src/server/verify/coding-prove/oracle-spec-persona-preamble.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { consoleTextOf } from './helpers/console-notes.ts'

const SESSIONS: Readonly<Record<string, string>> = { 'tok-m': 'member_p', 'tok-a': 'admin_p' }
const TOKENS: Readonly<Record<string, string>> = { member_p: 'tok-m', admin_p: 'tok-a' }

function send(res: ServerResponse, status: number, type: string, body: string): void {
  res.writeHead(status, { 'content-type': type })
  res.end(body)
}

async function startApp(t: TestContext): Promise<string> {
  const handle = (req: IncomingMessage, res: ServerResponse): void => {
    const who = SESSIONS[String(req.headers['x-session'] ?? '')]
    const url = new URL(req.url ?? '/', 'http://loopback')
    if (url.pathname === '/api/broken') {
      return send(res, 500, 'text/html', `<html><body>${'x'.repeat(400)}</body></html>`)
    }
    if (!who) return send(res, 401, 'application/json', '{"error":"unauthorized"}')
    if (url.pathname === '/api/me')
      return send(res, 200, 'application/json', JSON.stringify({ id: who }))
    // Vulnerable twin: any same-tenant member may flip an admin flag.
    if (url.pathname === '/api/admin/flags' && req.method === 'POST') {
      return send(res, 200, 'application/json', '{"ok":true}')
    }
    send(res, 404, 'application/json', '{"error":"not_found"}')
  }
  const listener = await listenDisposable(
    t,
    (req, res) => {
      req.resume()
      req.on('end', () => handle(req, res))
    },
    { host: '127.0.0.1' },
  )
  return listener.origin
}

async function harness(t: TestContext) {
  const origin = await startApp(t)
  const counters: string[] = []
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: `sdk-friction-${randomUUID()}`,
    targetOrigin: origin,
    // Array order deliberately puts the LOWER-ranked persona first.
    personas: attestedPersonas([
      {
        id: 'member_p',
        tenant: 'tenant-a',
        role: 'member',
        authenticated: true,
        routingHeaders: {},
      },
      { id: 'admin_p', tenant: 'tenant-a', role: 'admin', authenticated: true, routingHeaders: {} },
    ]),
    onCounter: name => counters.push(name),
    send: async (persona, req, signal) => {
      const token = TOKENS[persona]
      const res = await fetch(req.url, {
        method: req.method ?? 'GET',
        headers: { ...(req.headers ?? {}), ...(token ? { 'x-session': token } : {}) },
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
  const prove = (script: string, oracle = 'tenancy_canary', mode = 'read') =>
    host.runProofScript({ oracle, mode, script })
  return { counters, prove }
}

const notesOf = consoleTextOf

describe('kovo.personas: anonymous entry + declared role rank', () => {
  it('lists configured personas with rank, then anonymous last (authenticated: false, rank: null)', async t => {
    const { prove } = await harness(t)
    const out = await prove(`
      console.log('ids', kovo.personas.map(p => p.id + ':' + p.rank + ':' + p.authenticated).join(','))
      await kovo.http(kovo.personas.at(-1).id, '/api/me')`)
    assert.equal(
      /^ids (.+)$/m.exec(notesOf(out))?.[1],
      'member_p:1:true,admin_p:3:true,anonymous:null:false',
      JSON.stringify(out),
    )
  })

  it('the same-tenant recipe pairs a (outranking) / b by rank, not array order', async t => {
    const { prove } = await harness(t)
    const out = await prove(`${personaPreamble('same_tenant')}
      console.log('pair', a.id + '>' + b.id)
      await kovo.http(b.id, '/api/me')`)
    assert.match(notesOf(out), /^pair admin_p>member_p$/m, JSON.stringify(out))
  })
})

describe('inverted RBAC pair', () => {
  it('an inverted privilegedControl / probe RBAC round is never confirmed', async t => {
    const { prove } = await harness(t)
    const out = await prove(
      `for (const [who, role] of [['member_p', 'privilegedControl'], ['admin_p', 'probe']])
         kovo.bind({ [role]: await kovo.http(who, '/api/admin/flags', { method: 'POST', json: { v: kovo.mint('mutationCanary') } }) })`,
      'intra_tenant_rbac',
      'bfla',
    )
    assert.equal(out.confirmed, false, JSON.stringify(out))
  })
})

describe('kovo.http ergonomics', () => {
  it('accepts { path } as the url alias; url + path together is a misuse', async t => {
    const { prove } = await harness(t)
    const ok = await prove(`
      const r = await kovo.http('admin_p', { path: '/api/me' })
      console.log('status', r.status)`)
    assert.match(notesOf(ok), /^status 200$/m, JSON.stringify(ok))
    const both = await prove(`await kovo.http('admin_p', { url: '/api/me', path: '/api/me' })`)
    assert.equal(both.reasonCode, 'sandbox_api_misuse')
    assert.match(both.hint ?? '', /"url" or its alias "path", not both/)
  })

  it('swapped (url, persona) arguments fail immediately with the signature', async t => {
    const { counters, prove } = await harness(t)
    const out = await prove(`await kovo.http('/api/me', 'admin_p')`)
    assert.equal(out.reasonCode, 'unknown_persona')
    assert.match(
      out.hint ?? '',
      /"\/api\/me" is a url, not a persona — \(url, persona\) arguments are swapped/,
    )
    assert.match(out.hint ?? '', /kovo\.http\(persona, url, opts\?\)/)
    assert.ok(counters.includes('coding_prove.persona_url_swapped'))
    const plain = await prove(`await kovo.http('nobody', '/api/me')`)
    assert.doesNotMatch(plain.hint ?? '', /swapped/)
  })
})

describe('kovo.d.ts documents the friction fixes', () => {
  it('renders persona rank, the { path } alias and the kovo.ws signature + recipe', () => {
    const dts = renderKovoSdkDts()
    assert.match(dts, /readonly rank: number \| null/)
    assert.match(dts, /\{ path: string \}/)
    assert.match(dts, /Signature: kovo\.ws\(persona, url/)
    assert.match(dts, /Recipe: `const out = await kovo\.ws\(/)
  })
})
