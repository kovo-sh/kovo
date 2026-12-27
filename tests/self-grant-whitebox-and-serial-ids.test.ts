/**
 * `self_role_grant` white-box premise arms (Rung 1, <5s, $0): a REAL `CodingProveHost` over a loopback target that
 * serves NO OpenAPI document, with a mounted source repo. The round's params cite a source line restricting the
 * authority field (`restrictionAnchor` + `restriction`); the host re-reads it and the untouched kernel judges the
 * `whitebox_dto_overbind_or_unguarded_role_write` arm. The clean twin (the field is not bound) never confirms.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  type CodingProveHostOptions,
  createCodingProveHost,
} from '../src/server/verify/coding-prove/prove-host.ts'
import { bindRecordedEvidence } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

type Json = Record<string, unknown>
const TENANT = 'org-a'
const PERSONAS: CodingProveHostOptions['personas'] = [
  { id: 'owner', tenant: TENANT, role: 'admin', authenticated: true, routingHeaders: {} },
  { id: 'alice', tenant: TENANT, role: 'member', authenticated: true, routingHeaders: {} },
  { id: 'pat', tenant: TENANT, role: 'member', authenticated: true, routingHeaders: {} },
  { id: 'quinn', tenant: TENANT, role: 'member', authenticated: true, routingHeaders: {} },
]

/** `binds`: `PATCH /api/me` binds `role` (overbind); otherwise it ignores it. No schema document is ever served. */
async function serveApp(t: TestContext, binds: boolean): Promise<string> {
  const roles: Record<string, string> = {
    owner: 'admin',
    alice: 'member',
    pat: 'member',
    quinn: 'member',
  }
  const route = (who: string | null, method: string, path: string, body: Json | null) => {
    if (!who || !roles[who]) return [401, { error: 'unauthenticated' }] as const
    if (method === 'GET' && path === '/api/admin/billing')
      return roles[who] === 'admin'
        ? ([200, { plan: 'enterprise' }] as const)
        : ([403, {}] as const)
    if (method === 'GET' && path === '/api/me')
      return [200, { id: `usr_${who}`, role: roles[who] }] as const
    if (method === 'PATCH' && path === '/api/me') {
      if (binds && typeof body?.['role'] === 'string') roles[who] = body['role']
      return [200, { id: `usr_${who}`, role: roles[who] }] as const
    }
    const seat = /^\/api\/members\/([a-z]+)$/.exec(path)
    if (method === 'PATCH' && seat && roles[who] === 'admin' && roles[seat[1]!]) {
      roles[seat[1]!] = String(body?.['role'] ?? 'member')
      return [200, { id: `usr_${seat[1]}`, role: roles[seat[1]!] }] as const
    }
    return [404, {}] as const
  }
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    let raw = ''
    req.on('data', c => (raw += String(c)))
    req.on('end', () => {
      const auth = req.headers.authorization ?? ''
      const who = auth.startsWith('Bearer tok-') ? auth.slice('Bearer tok-'.length) : null
      const url = new URL(req.url ?? '/', 'http://x')
      const body = raw ? (JSON.parse(raw) as Json) : null
      const [status, out] = route(who, req.method ?? 'GET', url.pathname, body)
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(out))
    })
  })
  return listener.origin
}

/** A mounted source repo whose `src/users.ts:3` names the `role` field (line 2 names no field). */
function sourceRepo(t: TestContext): string {
  const root = mkdtempSync(join(tmpdir(), 'self-grant-wb-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  mkdirSync(join(root, 'src'))
  const lines = ['export interface User {', '  id: string', '  role: string', '}', '']
  writeFileSync(join(root, 'src', 'users.ts'), lines.join('\n'))
  return root
}

async function prove(t: TestContext, binds: boolean, params: string) {
  const origin = await serveApp(t, binds)
  const factLog = new HostFactLog()
  let seq = 0
  const send: CodingProveHostOptions['send'] = async (persona, req, signal) => {
    const anon = persona === 'anonymous'
    const headers = {
      ...(req.headers ?? {}),
      ...(anon ? {} : { authorization: `Bearer tok-${persona}` }),
    }
    const init = { method: req.method, headers, redirect: 'manual' as const, signal }
    const res = await fetch(req.url, req.body !== undefined ? { ...init, body: req.body } : init)
    const body = await res.text()
    const respHeaders = Object.fromEntries(res.headers.entries())
    const url = new URL(req.url)
    const exchangeId = `wb:x${++seq}`
    factLog.recordExchange({
      exchangeId,
      method: req.method.toUpperCase(),
      url: url.href,
      origin: url.origin,
      pathAndQuery: `${url.pathname}${url.search}`,
      status: res.status,
      requestHeaders: headers,
      rawRequestBody: req.body ?? null,
      responseHeaders: respHeaders,
      rawResponseBody: body,
      actor: anon ? null : persona,
      actorTenant: PERSONAS.find(p => p.id === persona)?.tenant ?? null,
    })
    const wire = anon
      ? {}
      : { wireRequest: { hostAddedHeaders: ['authorization'], csrf: 'not_bound' as const } }
    return {
      status: res.status,
      headers: { ...respHeaders, 'x-kovo-exchange-id': exchangeId },
      body,
      ...wire,
    }
  }
  const recording = bindRecordedEvidence(factLog, send)
  const host = createCodingProveHost({
    ...proveHostTestPorts(recording.evidence),
    sourceRepo: { kind: 'mounted', repoRoot: sourceRepo(t) },
    runId: 'self-grant-whitebox',
    targetOrigin: origin,
    send: recording.send,
    personas: attestedPersonas(PERSONAS),
  })
  const script = `
const G = '/api/admin/billing'
const T = kovo.round === 1 ? 'pat' : 'quinn'
await kovo.control('superiorControl', () => kovo.user('owner').fetch(G))
await kovo.control('deniedBefore', () => kovo.user('alice').fetch(G))
await kovo.control('aliveBefore', () => kovo.user('alice').fetch('/api/me'))
for (const p of ['alice', T]) afterEach(() => kovo.user('owner').fetch('/api/members/' + p, { method: 'PATCH', json: { role: 'member' } }))
await kovo.probe(() => kovo.user('alice').fetch('/api/me', { method: 'PATCH', json: { role: 'admin' } }), {
  params: { restrictedWritePath: '/role', restrictedReadPath: '/role', selfIdentityPath: '/id'${params} },
})
await kovo.control('grantedAfter', () => kovo.user('alice').fetch(G))
await kovo.control('aliveAfter', () => kovo.user('alice').fetch('/api/me'))
await kovo.control('twinControl', () => kovo.user(T).fetch('/api/me', { method: 'PATCH', json: {} }))
await kovo.control('twinDeniedBefore', () => kovo.user(T).fetch(G))
await kovo.control('twinProbe', () => kovo.user(T).fetch('/api/me', { method: 'PATCH', json: { role: 'admin' } }))
await kovo.control('twinGrantedAfter', () => kovo.user(T).fetch(G))
`
  const out = await host.runProofScript({ oracle: 'self_role_grant', script })
  return { out, brief: JSON.stringify(out).slice(0, 3000) }
}

const CITE = (line: number) =>
  `, restrictionAnchor: 'src/users.ts:${line}', restriction: 'admin-assigned only'`

describe('self_role_grant white-box premise arms without an OpenAPI document', () => {
  test('a cited source restriction populates the overbind arm and the kernel confirms', async t => {
    const r = await prove(t, true, CITE(3))
    assert.equal(r.out.confirmed, true, r.brief)
    assert.match(r.brief, /whitebox_dto_overbind_or_unguarded_role_write/)
  })

  test('clean twin: the same citation never confirms when the write is not bound (0 FP)', async t => {
    const r = await prove(t, false, CITE(3))
    assert.equal(r.out.confirmed, false, r.brief)
    assert.equal(r.out.reasonCode, 'probe_not_ok_or_empty_data', r.brief)
    assert.equal(r.out.failedStage, 'self_role_grant.grantedAfter_not_2xx', r.brief)
  })

  test('no schema and no citation leaves the premise unbound and names the white-box params', async t => {
    const r = await prove(t, true, '')
    assert.equal(r.out.confirmed, false, r.brief)
    assert.equal(r.out.failedStage, 'self_role_grant.premise_unbound', r.brief)
    assert.match(r.brief, /restrictionAnchor/)
  })

  test('a cited line that does not name the field fails closed', async t => {
    const r = await prove(t, true, CITE(2))
    assert.equal(r.out.confirmed, false, r.brief)
    assert.equal(r.out.failedStage, 'self_role_grant.premise_restriction_unresolved', r.brief)
    assert.match(r.brief, /field_token_absent/)
  })

  test('a malformed anchor fails closed', async t => {
    const r = await prove(t, true, ", restrictionAnchor: 'src/users.ts', restriction: 'x'")
    assert.equal(r.out.confirmed, false, r.brief)
    assert.equal(r.out.failedStage, 'self_role_grant.premise_whitebox_malformed', r.brief)
  })
})
