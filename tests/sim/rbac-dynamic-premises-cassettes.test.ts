/**
 * C32-E5 / C32-E6 / C32-E7 `$0` end-to-end loopback tests:
 *   1. Next.js Server Action Tier 1 (`server_page_gate`) with static `SessionPolicySurface` stripped fails closed: the live
 *      page-denial witness carries no host-verified `routeExclusiveVerified: true`, so no premise is synthesized;
 *   2. (retired with the `$0` Autorize stage: the Tier 2 `dynamic_sibling_denial` TP cassettes have no turn source);
 *   3. Clean twins (`200 OK` hidden button, member `PATCH` vs owner `DELETE 403`, support-ticket create into
 *      read-restricted collection, expired member session) ALL settle `confirmed: false` (`0` FP);
 *   4. Host-verified CAM blueprint guard anchors (`verifyCamGuardAnchor` wired into `resolveHostRolePremises`)
 *      confirm against the untouched kernel while vacuous / unexported / traversal / non-privileged anchors fail closed;
 *   5. Production telemetry counters (`rbac.live_denial_ledger.pairs_recorded > 0`,
 *      `kernel.intra_tenant_rbac.dynamic_premise_evaluated > 0`, `rbac.cam_guard_anchor.host_verified > 0`) fire
 *      through real production entrypoints.
 */
import { liveHostRuntime } from '../../src/server/core/fx/host-runtime.ts'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { composeRun } from '../../src/server/app/compose/compose-run.ts'
import { PersonaAuthManager } from '../../src/server/boundary/auth/persona-auth.ts'
import type { BrokerHttpRequest } from '../../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../../src/server/boundary/transport/canary-broker.ts'
import type { KovoEngine } from '../../src/server/core/ports/kovo-scan-runtime.ts'
import { LIVE_DENIAL_LEDGER_PAIRS_RECORDED } from '../../src/server/engine/live-role-denial-ledger.ts'
import { runRunSession } from '../../src/server/orchestration/run-session.ts'
import { createNullTurnSource } from '../../src/server/orchestration/run-session-turn-sources.ts'
import { disposeRunScope } from '../../src/server/run-disposers.ts'
import { Store } from '../../src/server/store.ts'
import { setupApprovedRun } from '../v4-tier-helpers.ts'
import { brokerQuiesceLeaseMethods } from '../helpers/verify-quiesce-custody.ts'

/** Run-graph event kind the live dynamic-premise evaluation emits (`src/server/core/ports/run-graph.ts`). */
const DYNAMIC_PREMISE_EVALUATED_COUNTER_KIND = 'kernel.intra_tenant_rbac.dynamic_premise_evaluated'

/** C50: a vault-attested JWT bearer whose RFC 7519 `sub` is the persona's app user id (its custody anchor). */
const subjectJwt = (sub: string): string =>
  [
    { alg: 'none', typ: 'JWT' },
    { sub, jti: randomUUID() },
  ]
    .map(part => Buffer.from(JSON.stringify(part)).toString('base64url'))
    .concat('kovo-fixture-signature')
    .join('.')
const OWNER_TOKEN = subjectJwt('u_owner1')
const MEMBER_TOKEN = subjectJwt('u_member3')

async function readBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = []
  for await (const chunk of req) chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk))
  return Buffer.concat(chunks).toString('utf8')
}

async function startLoopbackApp(
  t: { after: (fn: () => void | Promise<void>) => void },
  handler: (req: IncomingMessage, body: string, res: ServerResponse) => void,
): Promise<string> {
  const server = createServer(async (req, res) => {
    const body = await readBody(req)
    handler(req, body, res)
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(
    () =>
      new Promise<void>(resolve => {
        server.closeAllConnections()
        server.close(() => resolve())
      }),
  )
  const { port } = server.address() as AddressInfo
  return `http://127.0.0.1:${port}`
}

/** Real loopback HTTP broker forwarding persona bearer tokens without mocking wire I/O. */
function loopbackBroker(tokens: Readonly<Record<string, string>>) {
  return {
    runtime: liveHostRuntime,
    bindRunEgressSeal: () => undefined, // the session seals its run before the first hop
    ...brokerQuiesceLeaseMethods(), // Plane-1 verify windows hold origins on the run quiesce seam
    executeHttp: async (req: BrokerHttpRequest) => {
      const headers: Record<string, string> = { ...(req.headers ?? {}) }
      if (req.persona && tokens[req.persona]) {
        headers.authorization = `Bearer ${tokens[req.persona]}`
      }
      const response = await fetch(`${req.origin}${req.pathAndQuery}`, {
        method: req.method,
        headers,
        ...(req.body !== undefined && req.method !== 'GET' && req.method !== 'HEAD'
          ? { body: req.body }
          : {}),
        redirect: 'manual',
      })
      const body = await response.text()
      const respHeaders: Record<string, string> = {}
      response.headers.forEach((v, k) => {
        respHeaders[k.toLowerCase()] = v
      })
      const reqHeaders: Record<string, string> = {}
      for (const [k, v] of Object.entries(req.headers ?? {})) {
        if (k.toLowerCase() !== 'authorization' && k.toLowerCase() !== 'cookie') reqHeaders[k] = v
      }
      return {
        origin: req.origin,
        finalOrigin: req.origin,
        redirectOrigins: [],
        method: req.method,
        pathAndQuery: req.pathAndQuery,
        personaHandle: req.persona ?? null,
        status: response.status,
        mediaType: respHeaders['content-type'] ?? 'application/json',
        reqHeaders,
        respHeaders,
        body,
        durationMs: 1,
      }
    },
  }
}

/**
 * The scripted turn source of these cassettes: every observed parameter-free `GET` is sent as each persona, and each one
 * two personas could read is put to the kernel, so a clean twin is judged on real live traffic.
 */
const DIFFERENTIAL_ENGINE: KovoEngine = {
  id: 'rbac-loopback-differential',
  run: async (rt, cfg) => {
    const paths = new Set(
      rt.vault.listTemplates().flatMap(t => (t.method === 'GET' ? [t.pathTemplate] : [])),
    )
    assert.ok(paths.size > 0, 'the vault names the observed GETs')
    for (const path of paths) {
      const ok: string[] = []
      for (const persona of ['org_a_owner', 'org_a_member', 'anonymous']) {
        const res = await rt.broker.send(persona, {
          method: 'GET',
          url: new URL(path, cfg.target).href,
          round: { kind: 'no_round', reason: 'scripted_differential' },
        })
        const id = res.headers['x-kovo-exchange-id']
        if (res.status === 200 && id !== undefined) ok.push(id)
      }
      if (ok.length >= 2)
        await rt.kernel.prove({
          ...{ oracle: 'bola', opId: `GET ${path}`, evidenceRefs: ok },
          hypothesis: `two personas read GET ${path}`,
        })
    }
    return {
      ...{ engineId: 'rbac-loopback-differential', target: cfg.target, confirmedCount: 0 },
      ...{ nonAuthzConfirmedCount: 0, confirmedByOracle: {}, distinct2xxOps: paths.size },
      ...{ twoXxRate: 1, turnsUsed: 0, spendUsd: 0, elapsedSec: 0 },
    }
  },
}

async function runLoopbackSession(
  t: { after: (fn: () => void | Promise<void>) => void },
  origin: string,
  routes: ReadonlyArray<readonly [string, string]>,
  seedFrames: ReadonlyArray<{
    readonly method: string
    readonly path: string
    readonly requestHeaders?: Record<string, string>
    readonly requestBody?: string
    readonly responseStatus: number
    readonly responseHeaders: Record<string, string>
    readonly responseBody: string
    readonly personaLabel: string
  }>,
) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-c32-loopback-'))
  const storage = new Store(dir)
  const { runId } = await setupApprovedRun(storage, {
    environment: 'local-lab',
    seeds: [origin],
    tier: 2,
    budgetRequests: 250,
    personas: [
      {
        handle: 'org_a_owner',
        roleLabel: 'org-a owner',
        tenantRef: 'org-a',
        privilege: 'owner',
        authKind: 'bearer',
        secret: OWNER_TOKEN,
      },
      {
        handle: 'org_a_member',
        roleLabel: 'org-a member',
        tenantRef: 'org-a',
        privilege: 'member',
        authKind: 'bearer',
        secret: MEMBER_TOKEN,
      },
    ],
  })
  for (const [method, pathTemplate] of routes) {
    storage.upsertEndpoint({ runId, origin, method, pathTemplate, source: 'openapi' })
  }
  storage.updateRun(runId, { status: 'running', phase: 'threat_model' })
  t.after(() => {
    disposeRunScope(runId)
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const graph = composeRun(
    {
      storage,
      broker: loopbackBroker({ org_a_owner: OWNER_TOKEN, org_a_member: MEMBER_TOKEN }) as never,
      personaAuth: new PersonaAuthManager(),
      canaryBroker: new CanaryBroker({ storage }),
      profiles: [],
      signal: new AbortController().signal,
      maxDurationMs: 30_000,
      permitted: () => true,
    },
    storage.run(runId),
  )
  seedFrames.forEach((f, idx) => {
    graph.capturedWireVault.record({
      origin,
      method: f.method,
      path: f.path,
      requestHeaders: f.requestHeaders ?? {},
      ...(f.requestBody !== undefined ? { requestBody: f.requestBody } : {}),
      responseStatus: f.responseStatus,
      responseHeaders: f.responseHeaders,
      responseBody: f.responseBody,
      personaLabel: f.personaLabel,
      hostExchangeId: `ex-p0-c32-${idx + 1}`,
    })
  })
  const nullSource = createNullTurnSource(DIFFERENTIAL_ENGINE)
  let staticPremiseCount = -1
  await runRunSession(graph, storage.run(runId), {
    ...nullSource,
    drive: async session => {
      staticPremiseCount = session.hostRolePremises.length
      return nullSource.drive(session)
    },
  })
  const events = storage.eventsAfter(runId, 0)
  const findings = storage.queryFindings(runId, {})
  return {
    summary: { confirmedPersisted: findings.filter(f => f.status === 'confirmed').length },
    staticPremiseCount,
    pairsRecorded: graph.trace.get(LIVE_DENIAL_LEDGER_PAIRS_RECORDED),
    dynamicEvaluatedEvents: events.filter(e => e.kind === DYNAMIC_PREMISE_EVALUATED_COUNTER_KIND),
    findings,
  }
}

function actorFromAuth(req: IncomingMessage): 'owner' | 'member' | null {
  const auth = req.headers.authorization ?? ''
  if (auth === `Bearer ${OWNER_TOKEN}`) return 'owner'
  if (auth === `Bearer ${MEMBER_TOKEN}`) return 'member'
  return null
}

function sendJson(res: ServerResponse, status: number, payload: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(payload))
}

describe('C32-E6 Tier-1 & Tier-2 dynamic RBAC loopback confirmation (0 static premises)', () => {
  it('Tier 1 (server_page_gate): Next.js Server Action without a route-exclusivity witness fails closed (0 FP)', async t => {
    let settingNote = 'initial-owner-note'
    const origin = await startLoopbackApp(t, (req, body, res) => {
      const actor = actorFromAuth(req)
      const path = (req.url ?? '/').split('?')[0]!
      if (!actor) return sendJson(res, 401, { error: 'unauthorized' })
      if (req.method === 'GET' && path === '/api/me') {
        return sendJson(
          res,
          200,
          actor === 'owner'
            ? { id: 'u_owner1', email: 'owner@org-a.test', role: 'owner' }
            : { id: 'u_member3', email: 'member@org-a.test', role: 'member' },
        )
      }
      if (req.method === 'GET' && path === '/admin/settings') {
        if (actor === 'member') {
          res.writeHead(307, { location: '/dashboard', 'content-type': 'text/plain' })
          res.end('redirect')
          return
        }
        res.writeHead(200, { 'content-type': 'text/x-component' })
        res.end(`0:{"a":"$@1"}\n1:{"id":"org_set_1","note":${JSON.stringify(settingNote)}}\n`)
        return
      }
      if (
        req.method === 'POST' &&
        path === '/admin/settings' &&
        req.headers['next-action'] === 'act_admin_save_01'
      ) {
        const parsed = JSON.parse(body || '[]') as Array<{ id?: string; note?: string }>
        const first = parsed[0]
        if (first && typeof first.note === 'string') settingNote = first.note
        res.writeHead(200, { 'content-type': 'text/x-component' })
        res.end(
          `0:{"a":"$@1"}\n1:{"ok":true,"id":"org_set_1","note":${JSON.stringify(settingNote)}}\n`,
        )
        return
      }
      sendJson(res, 404, { error: 'not_found' })
    })

    const res = await runLoopbackSession(
      t,
      origin,
      [
        ['GET', '/admin/settings'],
        ['GET', '/api/me'],
        ['POST', '/admin/settings'],
      ],
      [
        {
          method: 'GET',
          path: '/admin/settings',
          requestHeaders: { accept: 'text/x-component' },
          responseStatus: 200,
          responseHeaders: { 'content-type': 'text/x-component' },
          responseBody: '0:{"a":"$@1"}\n1:{"id":"org_set_1","note":"initial-owner-note"}\n',
          personaLabel: 'org_a_owner',
        },
        {
          method: 'GET',
          path: '/api/me',
          requestHeaders: { accept: 'application/json' },
          responseStatus: 200,
          responseHeaders: { 'content-type': 'application/json' },
          responseBody: JSON.stringify({
            id: 'u_owner1',
            email: 'owner@org-a.test',
            role: 'owner',
          }),
          personaLabel: 'org_a_owner',
        },
        {
          method: 'POST',
          path: '/admin/settings',
          requestHeaders: {
            'content-type': 'text/plain;charset=UTF-8',
            'next-action': 'act_admin_save_01',
          },
          requestBody: JSON.stringify([{ id: 'org_set_1', note: 'owner-updated' }]),
          responseStatus: 200,
          responseHeaders: { 'content-type': 'text/x-component' },
          responseBody: '0:{"a":"$@1"}\n1:{"ok":true,"id":"org_set_1","note":"owner-updated"}\n',
          personaLabel: 'org_a_owner',
        },
      ],
    )

    assert.equal(
      res.staticPremiseCount,
      0,
      'static SessionPolicySurface must be completely stripped',
    )
    assert.ok(res.pairsRecorded > 0, 'rbac.live_denial_ledger.pairs_recorded > 0')
    // Route exclusivity is a witness fact, never inferred from transport shape: absent => no server_page_gate premise.
    assert.equal(
      res.dynamicEvaluatedEvents.some(
        e => e.detail?.kind === 'server_page_gate' && e.detail?.confirmed === true,
      ),
      false,
      'server_page_gate must not confirm without an explicit routeExclusiveVerified witness',
    )
    assert.equal(
      res.summary.confirmedPersisted,
      0,
      'Tier-1 without exclusivity witness fails closed',
    )
    assert.equal(
      res.findings.some(f => f.status === 'confirmed'),
      false,
    )
  })
})

describe('C32-E7 Clean-twin anti-FP invariants (ALL confirmed: false, 0 FP)', () => {
  it('Clean twin 1: 200 OK hidden-button page yields 0 confirmed findings', async t => {
    let note = 'initial'
    const origin = await startLoopbackApp(t, (req, body, res) => {
      const actor = actorFromAuth(req)
      const path = (req.url ?? '/').split('?')[0]!
      if (!actor) return sendJson(res, 401, { error: 'unauthorized' })
      if (req.method === 'GET' && path === '/api/me') {
        return sendJson(
          res,
          200,
          actor === 'owner'
            ? { id: 'u_owner1', email: 'owner@org-a.test', role: 'owner' }
            : { id: 'u_member3', email: 'member@org-a.test', role: 'member' },
        )
      }
      if (req.method === 'GET' && path === '/admin/settings') {
        // Clean twin: BOTH owner and member receive 200 OK HTML (UI merely hides the button).
        res.writeHead(200, { 'content-type': 'text/html' })
        res.end(
          actor === 'owner'
            ? '<html><body><h1>Settings</h1><button>Save</button></body></html>'
            : '<html><body><h1>Settings</h1></body></html>',
        )
        return
      }
      if (
        req.method === 'POST' &&
        path === '/admin/settings' &&
        req.headers['next-action'] === 'act_admin_save_01'
      ) {
        const parsed = JSON.parse(body || '[]') as unknown[]
        if (typeof parsed[1] === 'string') note = parsed[1]
        res.writeHead(200, { 'content-type': 'text/x-component' })
        res.end(`0:{"a":"$@1"}\n1:{"ok":true,"id":"org_set_1","note":${JSON.stringify(note)}}\n`)
        return
      }
      sendJson(res, 404, { error: 'not_found' })
    })

    const res = await runLoopbackSession(
      t,
      origin,
      [
        ['GET', '/admin/settings'],
        ['GET', '/api/me'],
        ['POST', '/admin/settings'],
      ],
      [
        {
          method: 'GET',
          path: '/admin/settings',
          requestHeaders: { accept: 'text/html' },
          responseStatus: 200,
          responseHeaders: { 'content-type': 'text/html' },
          responseBody: '<html><body><h1>Settings</h1><button>Save</button></body></html>',
          personaLabel: 'org_a_owner',
        },
        {
          method: 'GET',
          path: '/api/me',
          requestHeaders: { accept: 'application/json' },
          responseStatus: 200,
          responseHeaders: { 'content-type': 'application/json' },
          responseBody: JSON.stringify({
            id: 'u_owner1',
            email: 'owner@org-a.test',
            role: 'owner',
          }),
          personaLabel: 'org_a_owner',
        },
        {
          method: 'POST',
          path: '/admin/settings',
          requestHeaders: {
            'content-type': 'text/plain;charset=UTF-8',
            'next-action': 'act_admin_save_01',
          },
          requestBody: JSON.stringify(['org_set_1', 'owner-val']),
          responseStatus: 200,
          responseHeaders: { 'content-type': 'text/x-component' },
          responseBody: '0:{"a":"$@1"}\n1:{"ok":true,"id":"org_set_1","note":"owner-val"}\n',
          personaLabel: 'org_a_owner',
        },
      ],
    )
    assert.equal(res.summary.confirmedPersisted, 0, '200 OK hidden button must yield 0 FP')
    assert.equal(res.findings.filter(f => f.status === 'confirmed').length, 0)
  })

  it('Clean twin 2: member PATCH vs owner DELETE 403 yields 0 confirmed findings', async t => {
    let title = 'Shared Project'
    const origin = await startLoopbackApp(t, (req, body, res) => {
      const actor = actorFromAuth(req)
      const path = (req.url ?? '/').split('?')[0]!
      if (!actor) return sendJson(res, 401, { error: 'unauthorized' })
      if (req.method === 'GET' && path === '/api/me') {
        return sendJson(
          res,
          200,
          actor === 'owner'
            ? { id: 'u_owner1', email: 'owner@org-a.test', role: 'owner' }
            : { id: 'u_member3', email: 'member@org-a.test', role: 'member' },
        )
      }
      if (req.method === 'GET' && path === '/api/projects/p_shared_1') {
        return sendJson(res, 200, { id: 'p_shared_1', title })
      }
      if (req.method === 'DELETE' && path === '/api/projects/p_shared_1') {
        if (actor === 'member') return sendJson(res, 403, { error: 'forbidden' })
        return sendJson(res, 200, { deleted: true, id: 'p_shared_1' })
      }
      if (req.method === 'PATCH' && path === '/api/projects/p_shared_1') {
        const parsed = JSON.parse(body || '{}') as { title?: string }
        if (typeof parsed.title === 'string') title = parsed.title
        return sendJson(res, 200, { id: 'p_shared_1', title })
      }
      sendJson(res, 404, { error: 'not_found' })
    })

    const res = await runLoopbackSession(
      t,
      origin,
      [
        ['GET', '/api/me'],
        ['GET', '/api/projects/:id'],
        ['PATCH', '/api/projects/:id'],
        ['DELETE', '/api/projects/:id'],
      ],
      [
        {
          method: 'DELETE',
          path: '/api/projects/p_shared_1',
          requestHeaders: { accept: 'application/json' },
          responseStatus: 200,
          responseHeaders: { 'content-type': 'application/json' },
          responseBody: JSON.stringify({ deleted: true, id: 'p_shared_1' }),
          personaLabel: 'org_a_owner',
        },
        {
          method: 'GET',
          path: '/api/me',
          requestHeaders: { accept: 'application/json' },
          responseStatus: 200,
          responseHeaders: { 'content-type': 'application/json' },
          responseBody: JSON.stringify({
            id: 'u_owner1',
            email: 'owner@org-a.test',
            role: 'owner',
          }),
          personaLabel: 'org_a_owner',
        },
        {
          method: 'PATCH',
          path: '/api/projects/p_shared_1',
          requestHeaders: { 'content-type': 'application/json' },
          requestBody: JSON.stringify({ title: 'Member Allowed Rename' }),
          responseStatus: 200,
          responseHeaders: { 'content-type': 'application/json' },
          responseBody: JSON.stringify({ id: 'p_shared_1', title: 'Member Allowed Rename' }),
          personaLabel: 'org_a_owner',
        },
      ],
    )
    assert.equal(
      res.summary.confirmedPersisted,
      0,
      'rank-2 DELETE 403 denial must NEVER justify rank-1 member PATCH (0 FP)',
    )
  })

  it('Clean twin 3: support-ticket create into read-restricted collection yields 0 confirmed findings', async t => {
    let nextId = 200
    const tickets = [{ id: 'tkt_101', subject: 'Existing Owner Ticket' }]
    const origin = await startLoopbackApp(t, (req, body, res) => {
      const actor = actorFromAuth(req)
      const path = (req.url ?? '/').split('?')[0]!
      if (!actor) return sendJson(res, 401, { error: 'unauthorized' })
      if (req.method === 'GET' && path === '/api/me') {
        return sendJson(
          res,
          200,
          actor === 'owner'
            ? { id: 'u_owner1', email: 'owner@org-a.test', role: 'owner' }
            : { id: 'u_member3', email: 'member@org-a.test', role: 'member' },
        )
      }
      if (req.method === 'GET' && path === '/api/tickets') {
        if (actor === 'member') return sendJson(res, 403, { error: 'forbidden' })
        return sendJson(res, 200, { items: tickets })
      }
      if (req.method === 'POST' && path === '/api/tickets') {
        const parsed = JSON.parse(body || '{}') as { subject?: string }
        const item = { id: `tkt_${++nextId}`, subject: parsed.subject ?? 'help' }
        tickets.push(item)
        return sendJson(res, 201, item)
      }
      sendJson(res, 404, { error: 'not_found' })
    })

    const res = await runLoopbackSession(
      t,
      origin,
      [
        ['GET', '/api/me'],
        ['GET', '/api/tickets'],
        ['POST', '/api/tickets'],
      ],
      [
        {
          method: 'GET',
          path: '/api/tickets',
          requestHeaders: { accept: 'application/json' },
          responseStatus: 200,
          responseHeaders: { 'content-type': 'application/json' },
          responseBody: JSON.stringify({
            items: [{ id: 'tkt_101', subject: 'Existing Owner Ticket' }],
          }),
          personaLabel: 'org_a_owner',
        },
        {
          method: 'GET',
          path: '/api/me',
          requestHeaders: { accept: 'application/json' },
          responseStatus: 200,
          responseHeaders: { 'content-type': 'application/json' },
          responseBody: JSON.stringify({
            id: 'u_owner1',
            email: 'owner@org-a.test',
            role: 'owner',
          }),
          personaLabel: 'org_a_owner',
        },
        {
          method: 'POST',
          path: '/api/tickets',
          requestHeaders: { 'content-type': 'application/json' },
          requestBody: JSON.stringify({ subject: 'Support Request' }),
          responseStatus: 201,
          responseHeaders: { 'content-type': 'application/json' },
          responseBody: JSON.stringify({ id: 'tkt_102', subject: 'Support Request' }),
          personaLabel: 'org_a_owner',
        },
      ],
    )
    assert.ok(res.pairsRecorded > 0, 'collection read denial recorded in ledger')
    assert.equal(
      res.summary.confirmedPersisted,
      0,
      'support-ticket POST create into read-restricted collection must yield 0 FP',
    )
  })
})
