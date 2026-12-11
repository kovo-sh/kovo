/**
 * Proof-script SDK ergonomics against a 127.0.0.1 single-tenant app (member persona configured BEFORE the admin):
 *   - `kovo.personas` ends with the unauthenticated `anonymous` entry and carries each persona's declared role rank;
 *   - the same-tenant RBAC recipe pairs `a` (privileged) / `b` (probe) by that rank, never by array order, and an
 *     inverted privilegedControl / probe pair is named `roles_inverted` on the rejection;
 *   - `kovo.http` accepts `{ path }` for `{ url }` and names swapped `(url, persona)` arguments;
 *   - `kovo.adopt` of a 500 HTML source refuses with structured status / content-type / preview facts;
 *   - the rendered `kovo.d.ts` documents all of it (rank, `path`, the `kovo.ws` signature + recipe).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import { renderKovoSdkDts } from '../src/server/verify/coding-prove/kovo-sdk-dts.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import {
  rolesInvertedDiagnostic,
  SAME_TENANT_RANKED_PREAMBLE,
} from '../src/server/verify/coding-prove/prove-rbac-role-rank.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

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
      { id: 'member_p', tenant: 'tenant-a', role: 'member', authenticated: true },
      { id: 'admin_p', tenant: 'tenant-a', role: 'admin', authenticated: true },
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

const notesOf = (hint: string | undefined): string =>
  /script notes: (.*)$/m.exec(hint ?? '')?.[1] ?? ''

describe('kovo.personas: anonymous entry + declared role rank', () => {
  it('lists configured personas with rank, then anonymous last (authenticated: false, rank: null)', async t => {
    const { prove } = await harness(t)
    const out = await prove(`
      kovo.note('ids', kovo.personas.map(p => p.id + ':' + p.rank + ':' + p.authenticated).join(','))
      await kovo.get(kovo.personas.at(-1).id, '/api/me')`)
    assert.equal(
      /ids=([^;]+)/.exec(notesOf(out.hint))?.[1],
      'member_p:1:true,admin_p:3:true,anonymous:null:false',
      JSON.stringify(out),
    )
  })

  it('the same-tenant recipe pairs a (outranking) / b by rank, not array order', async t => {
    const { prove } = await harness(t)
    const out = await prove(`${SAME_TENANT_RANKED_PREAMBLE}
      kovo.note('pair', a.id + '>' + b.id)
      await kovo.get(b.id, '/api/me')`)
    assert.match(notesOf(out.hint), /pair=admin_p>member_p/, JSON.stringify(out))
  })
})

describe('roles_inverted diagnostic', () => {
  it('names a probe persona that outranks the privilegedControl persona; an ordered pair stays silent', () => {
    const member = { actorPersona: 'member_p', actorRole: 'member' }
    const admin = { actorPersona: 'admin_p', actorRole: 'admin' }
    assert.match(
      rolesInvertedDiagnostic(member, admin) ?? '',
      /^roles_inverted: probe persona "admin_p"/,
    )
    assert.equal(rolesInvertedDiagnostic(admin, member), null)
    assert.equal(rolesInvertedDiagnostic(undefined, admin), null)
    assert.equal(rolesInvertedDiagnostic({ actorPersona: 'x', actorRole: 'opaque' }, admin), null)
  })

  it('an inverted RBAC round is rejected with roles_inverted on its hint (never confirmed)', async t => {
    const { counters, prove } = await harness(t)
    const out = await prove(
      `for (const [who, role] of [['member_p', 'privilegedControl'], ['admin_p', 'probe']])
         await kovo.post(who, '/api/admin/flags', { json: { v: kovo.mint('mutationCanary') }, role })`,
      'intra_tenant_rbac',
      'bfla',
    )
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.match(
      out.hint ?? '',
      /roles_inverted: probe persona "admin_p" \(role admin, rank 3\)/,
      JSON.stringify(out),
    )
    assert.ok(counters.includes('coding_prove.rbac.roles_inverted'))
  })
})

describe('kovo.http / kovo.adopt ergonomics', () => {
  it('accepts { path } as the url alias; url + path together is a misuse', async t => {
    const { prove } = await harness(t)
    const ok = await prove(`
      const r = await kovo.http('admin_p', { path: '/api/me' })
      kovo.note('status', r.status)`)
    assert.match(notesOf(ok.hint), /status=200/, JSON.stringify(ok))
    const both = await prove(`await kovo.http('admin_p', { url: '/api/me', path: '/api/me' })`)
    assert.equal(both.reasonCode, 'sandbox_api_misuse')
    assert.match(both.hint ?? '', /"url" or its alias "path", not both/)
  })

  it('swapped (url, persona) arguments fail immediately with the signature', async t => {
    const { counters, prove } = await harness(t)
    const out = await prove(`await kovo.get('/api/me', 'admin_p')`)
    assert.equal(out.reasonCode, 'unknown_persona')
    assert.match(
      out.hint ?? '',
      /"\/api\/me" is a url, not a persona — \(url, persona\) arguments are swapped/,
    )
    assert.match(out.hint ?? '', /kovo\.get\(persona, url, opts\?\)/)
    assert.ok(counters.includes('coding_prove.persona_url_swapped'))
    const plain = await prove(`await kovo.get('nobody', '/api/me')`)
    assert.doesNotMatch(plain.hint ?? '', /swapped/)
  })

  it('kovo.adopt of a 500 HTML response reports status, content-type and a clipped preview', async t => {
    const { prove } = await harness(t)
    const out = await prove(
      `const r = await kovo.get('admin_p', '/api/broken'); kovo.adopt(r, '/id')`,
    )
    assert.equal(out.reasonCode, 'adopt_unusable_response', JSON.stringify(out))
    assert.match(
      out.hint ?? '',
      /answered HTTP 500, not 2xx \(status=500 content-type=text\/html body=\d+ chars/,
    )
    assert.match(out.hint ?? '', /preview="<html><body>x+" \(first 160 of \d+ chars\)/)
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
