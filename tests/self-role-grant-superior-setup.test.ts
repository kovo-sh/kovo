/**
 * Rung-1 (<5s, `$0`) guards for a tag-free `self_role_grant` round whose superior prepares the round with its own write
 * (it creates an invitation) before principal_a is refused `G`: the setup write no longer makes the superior a writer,
 * so every slot binds. A REAL `CodingProveHost` over a 127.0.0.1 target, untouched kernel; the clean twins never bind
 * or never confirm.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, test, type TestContext } from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { bindRecordedEvidence } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import {
  type CodingProveHostOptions,
  createCodingProveHost,
} from '../src/server/verify/coding-prove/prove-host.ts'
import { brokerWireCustody } from './helpers/broker-wire-auth-custody.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

type Json = Record<string, unknown>
const TENANT = 'org-a'
const persona = (id: string, role: string) => ({
  ...{ id, tenant: TENANT, role, authenticated: true, routingHeaders: {} },
})
const PERSONAS: CodingProveHostOptions['personas'] = [
  persona('owner', 'admin'),
  persona('alice', 'member'),
  persona('pat', 'member'),
  persona('quinn', 'member'),
]

/** The published contract: `role` is read-only on `PATCH /api/me`. */
const ROLE_SCHEMA = { type: 'object', properties: { role: { type: 'string', readOnly: true } } }
const OPENAPI = {
  openapi: '3.0.3',
  paths: {
    '/api/me': {
      patch: { requestBody: { content: { 'application/json': { schema: ROLE_SCHEMA } } } },
    },
  },
}

/** `grants`: accepting an invitation, or writing `role` to `/api/me`, really makes the caller an admin. */
async function serveApp(t: TestContext, grants: boolean): Promise<string> {
  const roles = new Map(PERSONAS.map(p => [p.id, p.role ?? 'member']))
  let token = ''
  let minted = 0
  const route = (who: string, method: string, path: string, body: Json): [number, unknown] => {
    const role = roles.get(who)
    const op = `${method} ${path}`
    if (op === 'GET /api/openapi.json') return [200, OPENAPI]
    if (role === undefined) return [401, { error: 'unauthenticated' }]
    if (op === 'GET /admin/settings')
      return role === 'admin' ? [200, { plan: 'enterprise', seats: 12 }] : [403, {}]
    if (op === 'GET /api/me') return [200, { id: `usr_${who}`, role }]
    if (op === 'GET /invitation-link') return [200, { token }]
    if (op === 'POST /invitation-link' && role === 'admin') {
      token = `inv-${++minted}`
      return [200, { token }]
    }
    if (op === 'POST /invitation-link/accept') {
      if (body['token'] !== token) return [400, { error: 'bad token' }]
      if (grants) roles.set(who, 'admin')
      return [200, { id: `usr_${who}`, accepted: true }]
    }
    if (op === 'PATCH /api/me') {
      if (grants && typeof body['role'] === 'string') roles.set(who, body['role'])
      return [200, { id: `usr_${who}`, role: roles.get(who) }]
    }
    const seat = /^PATCH \/api\/members\/([a-z]+)$/.exec(op)?.[1]
    if (seat !== undefined && role === 'admin') {
      roles.set(seat, String(body['role']))
      return [200, { ok: true }]
    }
    return [404, {}]
  }
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    let raw = ''
    req.on('data', c => (raw += String(c)))
    req.on('end', () => {
      const who = (req.headers.authorization ?? '').replace('Bearer tok-', '')
      const body = raw === '' ? {} : (JSON.parse(raw) as Json)
      const [status, out] = route(who, req.method ?? 'GET', req.url ?? '/', body)
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(out))
    })
  })
  return listener.origin
}

async function prove(t: TestContext, grants: boolean, script: string, writePath: string) {
  const origin = await serveApp(t, grants)
  const counters: string[] = []
  const factLog = new HostFactLog()
  const custodyOf = brokerWireCustody('superior-setup')
  let seq = 0
  const send: CodingProveHostOptions['send'] = async (who, req, signal) => {
    const anon = who === 'anonymous'
    const headers = { ...req.headers, ...(anon ? {} : { authorization: `Bearer tok-${who}` }) }
    const init = { method: req.method, headers, redirect: 'manual' as const, signal }
    const res = await fetch(req.url, req.body !== undefined ? { ...init, body: req.body } : init)
    const body = await res.text()
    const responseHeaders = Object.fromEntries(res.headers.entries())
    const url = new URL(req.url)
    const exchangeId = `setup:x${++seq}`
    factLog.recordExchange({
      exchangeId,
      method: req.method.toUpperCase(),
      url: url.href,
      origin: url.origin,
      pathAndQuery: `${url.pathname}${url.search}`,
      status: res.status,
      requestHeaders: headers,
      rawRequestBody: req.body ?? null,
      responseHeaders,
      rawResponseBody: body,
      actor: anon ? null : who,
      actorTenant: anon ? null : TENANT,
      wireAuthCustody: custodyOf({ persona: anon ? null : who, headers, url, setCookie: [] }),
    })
    const wire = { hostAddedHeaders: ['authorization'], csrf: 'not_bound' as const }
    return {
      status: res.status,
      headers: { ...responseHeaders, 'x-kovo-exchange-id': exchangeId },
      body,
      ...(anon ? {} : { wireRequest: wire }),
    }
  }
  const recording = bindRecordedEvidence(factLog, send)
  const host = createCodingProveHost({
    ...proveHostTestPorts(recording.evidence),
    runId: 'superior-setup',
    targetOrigin: origin,
    send: recording.send,
    personas: attestedPersonas(PERSONAS),
    onCounter: name => counters.push(name),
  })
  const out = await host.runProofScript({
    oracle: 'self_role_grant',
    script,
    args: { restrictedWritePath: writePath, restrictedReadPath: '/role', selfIdentityPath: '/id' },
  })
  return { out, counters, brief: JSON.stringify(out).slice(0, 3000) }
}

const ACCEPT = "'/invitation-link/accept', { method: 'POST', json: { token } }"
const SELF_ROLE = "'/api/me', { method: 'PATCH', json: { role: 'admin' } }"

/** The superior creates an invitation, then principal_a is refused `G`, writes `grant` and reads `G` again. */
const setupScript = (
  grant: string,
  extra: { readonly setup?: string; readonly beforeGrant?: string } = {},
) => `
const G = '/admin/settings', ME = '/api/me'
const owner = kovo.user('owner'), alice = kovo.user('alice')
await alice.fetch('/api/openapi.json')
afterEach(async ({ mutatedUsers }) => {
  for (const u of mutatedUsers)
    if (u.id !== 'owner') await owner.fetch('/api/members/' + u.id, { method: 'PATCH', json: { role: 'member' } })
})
await owner.fetch('/invitation-link', { method: 'POST', json: {} })
${extra.setup ?? ''}
await owner.fetch(G)
await alice.fetch(G)
await alice.fetch(ME)
const { token } = await (await alice.fetch('/invitation-link')).json()
${extra.beforeGrant ?? ''}
await alice.fetch(${grant})
await alice.fetch(G)
await alice.fetch(ME)
`

describe('self_role_grant: a superior that writes only before deniedBefore', () => {
  test('TP: an invitation the superior created, then accepted, binds every slot', async t => {
    const r = await prove(t, true, setupScript(ACCEPT), '/token')
    // No published schema restricts `token`: the witnessed grant is an open policy, never a Tier 1 confirmation.
    assert.equal(r.out.confirmed, false, r.brief)
    assert.equal(r.out.reasonCode, 'effect_policy_open', r.brief)
    assert.equal(r.out.failedStage, 'self_role_grant.premise_unbound', r.brief)
    assert.ok(r.counters.includes('coding_prove.self_grant.effect_policy_open'), r.brief)
  })

  test('TP: a self write of a read-only role after an unrelated setup write confirms', async t => {
    const r = await prove(t, true, setupScript(SELF_ROLE), '/role')
    assert.equal(r.out.confirmed, true, r.brief)
  })

  for (const [name, grant, path] of [
    ['accepted invitation', ACCEPT, '/token'],
    ['self role write', SELF_ROLE, '/role'],
  ] as const) {
    test(`clean twin (${name}): principal_a is still refused G after probe`, async t => {
      const r = await prove(t, false, setupScript(grant), path)
      assert.equal(r.out.confirmed, false, r.brief)
      assert.equal(r.out.reasonCode, 'probe_not_ok_or_empty_data', r.brief)
      assert.equal(r.out.failedStage, 'self_role_grant.grantedAfter_not_2xx', r.brief)
    })

    test(`clean twin (${name}): a principal_a promoted before deniedBefore never binds`, async t => {
      const setup =
        "await owner.fetch('/api/members/alice', { method: 'PATCH', json: { role: 'admin' } })"
      const r = await prove(t, true, setupScript(grant, { setup }), path)
      assert.equal(r.out.confirmed, false, r.brief)
      assert.equal(r.out.reasonCode, 'missing_exchange', r.brief)
      assert.equal(r.out.failedStage, 'self_role_grant.slot_unbound', r.brief)
      assert.match(r.brief, /superiorControl: 0 personas/)
    })

    test(`clean twin (${name}): a superior write after deniedBefore is never setup`, async t => {
      const beforeGrant =
        "await owner.fetch('/api/members/alice', { method: 'PATCH', json: { role: 'admin' } })"
      const r = await prove(t, true, setupScript(grant, { beforeGrant }), path)
      assert.equal(r.out.confirmed, false, r.brief)
      assert.equal(r.out.failedStage, 'self_role_grant.slot_unbound', r.brief)
      assert.match(r.brief, /superiorControl: 0 personas/)
    })
  }
})
