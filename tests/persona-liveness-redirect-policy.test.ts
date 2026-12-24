/**
 * Rung-1 hermetic guard (in-process broker, fake transport, no network): the persona liveness probe and its anonymous
 * control share ONE redirect policy (first hop only, redirects never followed). A gated liveness template that
 * login-redirects anonymously login-redirects a dead persona session the same way: the probe reads that first hop as
 * death instead of following it to the `2xx` login page and reporting the dead session alive.
 *
 * - dead: `GET /app` answers the persona `200` and everyone else `302 /login`; after the bearer is revoked, a `401` on
 *   a never-`2xx` `GET /api/feed` probes `/app` -> `302 /login` (same as the control) -> `broker.persona_dead`, and
 *   `/login` is never sent;
 * - clean twin: a live session refused on a restricted route probes `/app` -> `200` -> alive, no death;
 * - moved twin: a live session whose template now redirects elsewhere (not the control's target) is never dead.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant, PublicAddress } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest } from '../src/server/boundary/transport/broker-types.ts'
import type { SecondOrderStore } from '../src/server/boundary/transport/canary-broker.ts'

const APP_ORIGIN = 'https://app.liveness-redirect.example'
const PUBLIC_ADDR: PublicAddress = { address: '93.184.216.34', family: 4 }
const TOKEN = 'owner_tok_aaaaaaaaaaaa'

const owner: ResolvedPersona = {
  id: 'persona-owner',
  handle: 'owner',
  roleLabel: 'owner',
  originAllowlist: [APP_ORIGIN],
  authKind: 'bearer',
  headerName: null,
  secret: TOKEN,
  canaryMarkers: [],
}

function harness() {
  const runId = `run-${randomUUID()}`
  const state = { dead: false, appMovedTo: null as string | null }
  const events: Array<{ kind: string; detail: Record<string, unknown> }> = []
  const storage = {
    insertSecondOrderCanary: () => assert.fail('no canary'),
    event: (_run: string | null, kind: string, _msg: string, detail?: Record<string, unknown>) =>
      void events.push({ kind, detail: detail ?? {} }),
  } as unknown as SecondOrderStore
  const grant: Grant = {
    origin: APP_ORIGIN,
    tier: 3,
    allowLocalLab: false,
    maxRpsPerOrigin: 50,
    canRead: o => o === APP_ORIGIN,
    audit: () => {},
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    personas: new Map([['owner', owner]]),
  }
  const wire: string[] = []
  const broker = new RequestBroker({
    storage,
    resolve: async () => [PUBLIC_ADDR],
    reauth: async () => ({ kind: 'skipped', reason: 'no_handler' }),
    transport: async (url, _address, _signal, options) => {
      const token = /^Bearer (\S+)$/.exec(options?.headers?.Authorization ?? '')?.[1] ?? ''
      wire.push(`${options?.method ?? 'GET'} ${url.pathname} ${token}`.trimEnd())
      const live = token === TOKEN && !state.dead
      const html = { 'content-type': 'text/html' }
      const json = { 'content-type': 'application/json' }
      if (url.pathname === '/login')
        return { status: 200, headers: html, body: '<form>login</form>' }
      if (url.pathname === '/app' && live && state.appMovedTo)
        return { status: 302, headers: { ...html, location: state.appMovedTo }, body: '' }
      if (url.pathname === '/app' && live)
        return { status: 200, headers: html, body: '<main>app</main>' }
      if (url.pathname === '/app')
        return { status: 302, headers: { ...html, location: '/login?next=%2Fapp' }, body: '' }
      if (url.pathname === '/api/feed' && live)
        return { status: 200, headers: json, body: '{"items":[]}' }
      return { status: 401, headers: json, body: '{"error":"unauthenticated"}' }
    },
  })
  const send = (req: Omit<BrokerHttpRequest, 'origin' | 'persona' | 'runId' | 'assignmentId'>) =>
    broker.executeHttp(
      { origin: APP_ORIGIN, persona: 'owner', runId, assignmentId: 'a1', ...req },
      grant,
      AbortSignal.timeout(2_000),
    )
  const warm = async () => {
    assert.equal(
      (
        await send({
          hopCustody: 'host_choreography',
          egress: { plane: 'script_http', roundId: null },
          method: 'GET',
          pathAndQuery: '/app',
        })
      ).status,
      200,
    )

    wire.length = 0
  }
  const kinds = () => events.map(e => e.kind)
  return { state, wire, events, kinds, send, warm, dispose: () => broker.disposeRun(runId) }
}

test('dead session on a login-redirecting gated template is detected on the first hop', async t => {
  const h = harness()
  t.after(h.dispose)
  await h.warm()
  h.state.dead = true
  const res = await h.send({
    hopCustody: 'host_choreography',
    egress: { plane: 'script_http', roundId: null },
    method: 'GET',
    pathAndQuery: '/api/feed',
  })
  assert.equal(res.status, 401)
  assert.ok(
    !h.wire.some(w => w.startsWith('GET /login')),
    `no liveness probe follows the login redirect: ${h.wire.join(' | ')}`,
  )
  assert.ok(h.wire.includes('GET /app'), 'the anonymous control ran on the template')
  assert.ok(h.wire.includes(`GET /app ${TOKEN}`), 'the persona probe ran on the template')
  const dead = h.events.filter(e => e.kind === 'broker.persona_dead')
  assert.equal(dead.length, 1, `persona_dead emitted: ${h.kinds().join(', ')}`)
  assert.equal(dead[0]?.detail.livenessTemplate, `${APP_ORIGIN}\0/app\0GET`)
})

test('clean twin: a live session refused on a restricted route probes alive on the same template', async t => {
  const h = harness()
  t.after(h.dispose)
  await h.warm()
  const res = await h.send({
    hopCustody: 'host_choreography',
    egress: { plane: 'script_http', roundId: null },
    method: 'GET',
    pathAndQuery: '/api/admin',
  })
  assert.equal(res.status, 401)
  assert.ok(h.wire.includes(`GET /app ${TOKEN}`), 'the persona probe ran on the template')
  assert.equal(h.kinds().includes('broker.persona_dead'), false)
})

test('moved twin: a live template redirecting away from the control target is never a death', async t => {
  const h = harness()
  t.after(h.dispose)
  await h.warm()
  h.state.appMovedTo = '/app/onboarding'
  await h.send({
    hopCustody: 'host_choreography',
    egress: { plane: 'script_http', roundId: null },
    method: 'GET',
    pathAndQuery: '/api/admin',
  })
  assert.ok(h.wire.includes(`GET /app ${TOKEN}`), 'the persona probe ran on the template')
  assert.ok(
    !h.wire.some(w => w.startsWith('GET /app/onboarding')),
    'the probe never follows a redirect',
  )
  assert.equal(h.kinds().includes('broker.persona_dead'), false)
})
