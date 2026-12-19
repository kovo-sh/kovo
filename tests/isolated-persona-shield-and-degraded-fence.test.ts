/**
 * Rung-1 hermetic guard (in-process broker, fake transport / loopback form twin): account-level persona custody on
 * isolated sessions, the degraded-persona pre-wire fence, and formset scaffolding in form-companion custody.
 *
 * - Shield: an isolated explore session learns its OWN principal id from its own `GET` of a caller-relative route; its
 *   destructive mutation of that id is refused pre-wire (same account as the shared persona), a peer's id stays
 *   admitted, and an explicit `allowSessionDestructive` opt-in reaches the app.
 * - Fence: a previously authenticated persona whose isolated re-login fails emits exactly ONE
 *   `broker.persona_auth.degraded` + ONE board alert; its next sends (any session) are refused pre-wire with the typed
 *   `persona_degraded` reason, another persona stays live, and the fence re-opens on the refresh interval.
 *   The isolated session's next re-login (or authenticated 2xx) heals that degrade with ONE `[auth_healed]` note, and an
 *   expected 401 (`disableAutoReauth`) never re-arms the fence.
 * - Forms: formset `-__prefix__-` / `initial-` scaffolding inputs are never attached as companions, and an accepted
 *   submit surfaces no `broker.form_token_consumed`.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import test from 'node:test'
import { PERSONA_SESSION_KEEPER_LIMITS } from '../src/server/core/budgets/run-safety-budgets-auth.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant, PublicAddress } from '../src/server/boundary/transport/broker.ts'
import {
  BrokerDenied,
  type BrokerHttpRequest,
} from '../src/server/boundary/transport/broker-types.ts'
import type { SecondOrderStore } from '../src/server/boundary/transport/canary-broker.ts'
import { bindPersonaAuthNotes } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import type { MinimalSwarmRuntime } from '../src/server/engine/coding-swarm/worker-loop.ts'
import { brokerSessionHandle } from '../src/server/broker-session-isolation.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const APP_ORIGIN = 'https://app.isolated-shield.example'
const PUBLIC_ADDR: PublicAddress = { address: '93.184.216.34', family: 4 }
const OWNER_SHARED = 'owner_tok_aaaaaaaaaaaa'
const OWNER_ISO = 'owner_iso_bbbbbbbbbbbb'
const OWNER_ISO_RELOGIN = 'owner_iso_dddddddddddd'
/** Bearer token -> the server-minted user id the app assigns that principal. */
const USER_OF: Readonly<Record<string, number>> = {
  [OWNER_SHARED]: 2,
  [OWNER_ISO]: 2,
  [OWNER_ISO_RELOGIN]: 2,
  member_tok_cccccccccccc: 3,
}

const bearer = (handle: string, secret: string): ResolvedPersona => ({
  id: `persona-${handle}`,
  handle,
  roleLabel: handle,
  originAllowlist: [APP_ORIGIN],
  authKind: 'bearer',
  headerName: null,
  secret,
  canaryMarkers: [],
})

function harness() {
  const runId = `run-${randomUUID()}`
  const dead = new Set<string>()
  const events: Array<{ kind: string; detail: Record<string, unknown> }> = []
  let clock = 1_000_000
  let mints = 0
  /** Logins succeed while `mints < loginsLeft` (refused afterwards). */
  let loginsLeft = Number.POSITIVE_INFINITY
  /** Tokens the next logins mint in order (the last one repeats). */
  let mintQueue = [OWNER_ISO]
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
    isStateChangeApproved: () => true,
    personas: new Map([
      ['owner', bearer('owner', OWNER_SHARED)],
      ['member', bearer('member', 'member_tok_cccccccccccc')],
    ]),
  }
  const wire: string[] = []
  const broker = new RequestBroker({
    storage,
    now: () => clock,
    resolve: async () => [PUBLIC_ADDR],
    mintIsolatedSession: async () => {
      mints += 1
      if (mints > loginsLeft) throw new Error('login rejected: account disabled')
      const token = mintQueue.length > 1 ? mintQueue.shift()! : mintQueue[0]!
      return { headers: { Authorization: `Bearer ${token}` } }
    },
    transport: async (url, _address, _signal, options) => {
      const token = /^Bearer (\S+)$/.exec(options?.headers?.Authorization ?? '')?.[1] ?? ''
      wire.push(`${options?.method ?? 'GET'} ${url.pathname} ${token}`)
      const json = { 'content-type': 'application/json' }
      const user = USER_OF[token]
      // A route that answers 401 to every credential (an expected 401, never session evidence).
      if (user === undefined || dead.has(token) || url.pathname === '/api/unmounted')
        return { status: 401, headers: json, body: '{"error":"unauthenticated"}' }
      if (url.pathname === '/api/me')
        return { status: 200, headers: json, body: JSON.stringify({ id: user, active: true }) }
      return { status: 200, headers: json, body: '{"ok":true}' }
    },
  })
  const send = (
    persona: string,
    req: Omit<BrokerHttpRequest, 'origin' | 'persona' | 'runId' | 'assignmentId'>,
  ) =>
    broker.executeHttp(
      { origin: APP_ORIGIN, persona, runId, assignmentId: 'a1', ...req },
      grant,
      AbortSignal.timeout(2_000),
    )
  return {
    ...{ runId, wire, dead, events, send },
    mints: () => mints,
    disableLogin: (after = mints) => void (loginsLeft = after),
    enableLogin: (...tokens: string[]) =>
      void ((loginsLeft = Number.POSITIVE_INFINITY), (mintQueue = tokens)),
    advance: (ms: number) => void (clock += ms),
    dispose: () => broker.disposeRun(runId),
  }
}

const ISOLATED = { session: brokerSessionHandle('explore:r4') }
const rejectsWith = (pattern: RegExp, reasonCode?: string) => (e: unknown) =>
  e instanceof BrokerDenied &&
  pattern.test(e.message) &&
  (reasonCode === undefined || e.reasonCode === reasonCode)

test('isolated explore session: its own learned principal id is shielded pre-wire; a peer id stays admitted', async t => {
  const h = harness()
  t.after(h.dispose)
  // Caller-relative ids are learned from the ISOLATED session's own GET (the shared owner session never reads /me).
  assert.equal(
    (await h.send('owner', { method: 'GET', pathAndQuery: '/api/me', ...ISOLATED })).status,
    200,
  )
  assert.equal((await h.send('member', { method: 'GET', pathAndQuery: '/api/me' })).status, 200)
  h.wire.length = 0
  for (const method of ['DELETE', 'PATCH'] as const)
    await assert.rejects(
      h.send('owner', { method, pathAndQuery: '/api/users/2', ...ISOLATED }),
      rejectsWith(/OWN principal \(principal id 2/),
      method,
    )
  assert.equal(h.wire.length, 0, 'the self-deactivation never reached the app')
  // The shared session of the same account is shielded by the same attestation.
  await assert.rejects(
    h.send('owner', { method: 'DELETE', pathAndQuery: '/api/users/2' }),
    rejectsWith(/OWN principal/),
  )
  // A peer principal (BFLA / IDOR evidence) stays admitted on the isolated session.
  const peer = await h.send('owner', {
    method: 'DELETE',
    pathAndQuery: '/api/users/3',
    ...ISOLATED,
  })
  assert.equal(peer.status, 200)
  // An explicit opt-in reaches the app.
  const optIn = await h.send('owner', {
    ...{ method: 'PATCH', pathAndQuery: '/api/users/2', ...ISOLATED },
    allowSessionDestructive: true,
  })
  assert.equal(optIn.status, 200)
  assert.deepEqual(
    h.wire.filter(w => !w.startsWith('GET ')),
    [`DELETE /api/users/3 ${OWNER_ISO}`, `PATCH /api/users/2 ${OWNER_ISO}`],
  )
})

test('revoked persona whose isolated re-login fails: ONE degraded event + ONE board alert, then a pre-wire fence', async t => {
  const h = harness()
  const board = new SwarmBoard(() => undefined)
  const counters = new Map<string, number>()
  const notes = bindPersonaAuthNotes(
    { runId: h.runId } as MinimalSwarmRuntime,
    board,
    (name, d = 1) => void counters.set(name, (counters.get(name) ?? 0) + d),
  )
  t.after(() => (notes.unbind(), board.dispose(), h.dispose()))
  assert.equal(
    (await h.send('owner', { method: 'GET', pathAndQuery: '/api/me', ...ISOLATED })).status,
    200,
  )
  // The account is revoked mid-run: every credential dies and a fresh login is refused.
  h.dead.add(OWNER_ISO).add(OWNER_SHARED)
  h.disableLogin()
  const mintsBefore = h.mints()
  const dying = await h.send('owner', { method: 'GET', pathAndQuery: '/api/orders', ...ISOLATED })
  assert.equal(dying.status, 401)
  assert.ok(h.mints() > mintsBefore, 'the isolated session attempted its re-login')
  const degraded = h.events.filter(e => e.kind === 'broker.persona_auth.degraded')
  assert.equal(degraded.length, 1)
  assert.equal(degraded[0]!.detail.reason, 'isolated_relogin_failed')
  assert.equal(degraded[0]!.detail.persona, 'owner')
  const alerts = board.readDeltaSince(0).events.filter(e => e.kind === 'note')
  assert.equal(alerts.length, 1)
  assert.match(JSON.stringify(alerts[0]), /\[auth_degraded\] persona=owner generation=0/)
  assert.equal(counters.get('persona_auth.degraded'), 1)
  // Every next send of the account (isolated or shared) is fenced pre-wire with the typed reason.
  const wireBefore = h.wire.length
  for (const extra of [ISOLATED, {}])
    await assert.rejects(
      h.send('owner', { method: 'GET', pathAndQuery: '/api/orders', ...extra }),
      rejectsWith(/^persona_degraded: persona "owner"/, 'persona_degraded'),
    )
  assert.equal(h.wire.length, wireBefore, 'no fenced send reached the app')
  assert.equal(h.events.filter(e => e.kind === 'broker.persona_auth.degraded').length, 1)
  // Another persona stays live.
  assert.equal((await h.send('member', { method: 'GET', pathAndQuery: '/api/orders' })).status, 200)
  // Half-open on the keeper refresh interval: the isolated send spends the slot on ONE re-login; its failure re-arms
  // the fence (no new event) and the send is refused, never sent on the dead shared credential.
  h.advance(PERSONA_SESSION_KEEPER_LIMITS.minSoftRefreshIntervalMs)
  const mintsBeforeRetry = h.mints()
  const wireBeforeRetry = h.wire.length
  await assert.rejects(
    h.send('owner', { method: 'GET', pathAndQuery: '/api/orders', ...ISOLATED }),
    rejectsWith(/^persona_degraded/, 'persona_degraded'),
  )
  assert.equal(
    h.mints(),
    mintsBeforeRetry + 1,
    'the half-open slot re-attempted the isolated login',
  )
  assert.equal(
    h.wire.length,
    wireBeforeRetry,
    'the failed re-login never rode the shared credential',
  )
  await assert.rejects(
    h.send('owner', { method: 'GET', pathAndQuery: '/api/orders', ...ISOLATED }),
    rejectsWith(/^persona_degraded/, 'persona_degraded'),
  )
  assert.equal(h.events.filter(e => e.kind === 'broker.persona_auth.degraded').length, 1)
  assert.equal(board.readDeltaSince(0).events.filter(e => e.kind === 'note').length, 1)
})

/** Authenticate the owner on an isolated session, then revoke it with re-login refused: ONE isolated degrade. */
async function degradeViaIsolatedRelogin(h: ReturnType<typeof harness>): Promise<void> {
  assert.equal(
    (await h.send('owner', { method: 'GET', pathAndQuery: '/api/me', ...ISOLATED })).status,
    200,
  )
  h.dead.add(OWNER_ISO)
  h.disableLogin()
  const dying = await h.send('owner', { method: 'GET', pathAndQuery: '/api/orders', ...ISOLATED })
  assert.equal(dying.status, 401)
  const degraded = h.events.filter(e => e.kind === 'broker.persona_auth.degraded')
  assert.deepEqual(
    degraded.map(e => e.detail.reason),
    ['isolated_relogin_failed'],
  )
}

for (const [label, mints, via, wireTokens] of [
  // The half-open send mints a dead session, then its sentinel re-login succeeds.
  ['re-login', [OWNER_ISO, OWNER_ISO_RELOGIN], 'isolated_relogin', [OWNER_ISO, OWNER_ISO_RELOGIN]],
  // The half-open send mints a fresh live session: its credential-dependent 2xx proves the account authenticated.
  ['fresh-mint 2xx', [OWNER_ISO_RELOGIN], 'liveness_success', [OWNER_ISO_RELOGIN]],
] as const)
  test(`isolated ${label} recovery heals an isolated degrade: ONE [auth_healed] note, no re-fence`, async t => {
    const h = harness()
    const board = new SwarmBoard(() => undefined)
    const notes = bindPersonaAuthNotes({ runId: h.runId } as MinimalSwarmRuntime, board, () => {})
    t.after(() => (notes.unbind(), board.dispose(), h.dispose()))
    await degradeViaIsolatedRelogin(h)
    h.enableLogin(...mints)
    h.advance(PERSONA_SESSION_KEEPER_LIMITS.minSoftRefreshIntervalMs)
    const wireBefore = h.wire.length
    const healedSend = await h.send('owner', {
      ...{ method: 'GET', pathAndQuery: '/api/orders', ...ISOLATED },
    })
    assert.equal(healedSend.status, 200)
    assert.deepEqual(
      h.wire.slice(wireBefore),
      wireTokens.map(tok => `GET /api/orders ${tok}`),
    )
    const healed = h.events.filter(e => e.kind === 'broker.persona_auth.healed')
    assert.deepEqual(
      healed.map(e => e.detail.via),
      [via],
    )
    const boardNotes = board
      .readDeltaSince(0)
      .events.filter(e => e.kind === 'note')
      .map(e => JSON.stringify(e))
    assert.equal(boardNotes.length, 2)
    assert.match(boardNotes[1]!, /\[auth_healed\] persona=owner/)
    // A healed account is never re-fenced by an expected 401: every later send reaches the wire.
    const expected401 = await h.send('owner', {
      ...{ method: 'GET', pathAndQuery: '/api/unmounted', disableAutoReauth: true },
    })
    assert.equal(expected401.status, 401)
    for (const extra of [ISOLATED, {}])
      assert.equal(
        (await h.send('owner', { method: 'GET', pathAndQuery: '/api/orders', ...extra })).status,
        200,
      )
    assert.equal(h.events.filter(e => e.kind === 'broker.persona_auth.degraded').length, 1)
  })

test('isolated degrade -> heal -> degrade advances the generation and posts a second [auth_degraded] note', async t => {
  const h = harness()
  const board = new SwarmBoard(() => undefined)
  const counters = new Map<string, number>()
  const notes = bindPersonaAuthNotes(
    { runId: h.runId } as MinimalSwarmRuntime,
    board,
    (name, d = 1) => void counters.set(name, (counters.get(name) ?? 0) + d),
  )
  t.after(() => (notes.unbind(), board.dispose(), h.dispose()))
  await degradeViaIsolatedRelogin(h)
  h.enableLogin(OWNER_ISO, OWNER_ISO_RELOGIN)
  h.advance(PERSONA_SESSION_KEEPER_LIMITS.minSoftRefreshIntervalMs)
  const isoGet = { method: 'GET', pathAndQuery: '/api/orders', ...ISOLATED } as const
  assert.equal((await h.send('owner', isoGet)).status, 200)
  assert.equal(notes.degradedActive(), 0)
  // The re-logged-in session is revoked too and its re-login refused: a second isolated degrade.
  h.dead.add(OWNER_ISO_RELOGIN)
  h.disableLogin()
  h.advance(PERSONA_SESSION_KEEPER_LIMITS.minSoftRefreshIntervalMs)
  assert.equal((await h.send('owner', isoGet)).status, 401)
  const health = h.events.filter(e => e.kind.startsWith('broker.persona_auth.'))
  assert.deepEqual(
    health.map(e => [e.kind, e.detail.generation]),
    [
      ['broker.persona_auth.degraded', 0],
      ['broker.persona_auth.healed', 1],
      ['broker.persona_auth.degraded', 1],
    ],
    'every heal (isolated included) advances the generation: no stale (persona, generation) republish',
  )
  const posted = board
    .readDeltaSince(0)
    .events.filter(e => e.kind === 'note')
    .map(e => /\[auth_(degraded|healed)\]/.exec(JSON.stringify(e))?.[1])
  assert.deepEqual(posted, ['degraded', 'healed', 'degraded'])
  assert.equal(counters.get('persona_auth.degraded'), 2)
  assert.equal(notes.degradedActive(), 1, 'the re-degraded persona counts as degraded at run end')
})

test('an expected 401 (disableAutoReauth) on a degraded account never re-arms its half-open fence', async t => {
  const h = harness()
  t.after(h.dispose)
  await degradeViaIsolatedRelogin(h)
  h.advance(PERSONA_SESSION_KEEPER_LIMITS.minSoftRefreshIntervalMs)
  // A 401 the caller expected (no auto re-auth) is no session evidence: the half-open slot stays open.
  const expected401 = await h.send('owner', {
    ...{ method: 'GET', pathAndQuery: '/api/unmounted', disableAutoReauth: true },
  })
  assert.equal(expected401.status, 401)
  assert.equal((await h.send('owner', { method: 'GET', pathAndQuery: '/api/orders' })).status, 200)
})

test('isolated session that never authenticated is not degraded by a failed re-login (0-FP clean twin)', async t => {
  const h = harness()
  t.after(h.dispose)
  // The first isolated login mints an already-dead session and its re-login is refused: nothing was ever proven live.
  h.dead.add(OWNER_ISO)
  h.disableLogin(1)
  const res = await h.send('owner', { method: 'GET', pathAndQuery: '/api/orders', ...ISOLATED })
  assert.equal(res.status, 401)
  assert.equal(h.mints(), 2, 'the isolated session attempted its re-login')
  assert.equal(h.events.filter(e => e.kind === 'broker.persona_auth.degraded').length, 0)
  assert.equal((await h.send('owner', { method: 'GET', pathAndQuery: '/api/orders' })).status, 200)
})

const CSRF = 'formset-csrf-7f3e1a'
const ACTION = '/inventory/items/'

/** Formset app: the CSRF field + a management field, plus empty-form `__prefix__` and `initial-` scaffolding. */
async function startFormsetTwin(t: Parameters<typeof listenDisposable>[0]) {
  const submits: URLSearchParams[] = []
  const handler = (req: IncomingMessage, res: ServerResponse): void => {
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c))
    req.on('end', () => {
      if (req.method === 'GET') {
        res.writeHead(200, { 'content-type': 'text/html' })
        res.end(
          [
            `<html><body><form method="post" action="${ACTION}">`,
            `<input type="hidden" name="csrfmiddlewaretoken" value="${CSRF}">`,
            '<input type="hidden" name="form-TOTAL_FORMS" value="1">',
            '<input type="hidden" name="form-0-id" value="41">',
            '<input type="hidden" name="initial-form-0-sku" value="A-1">',
            '<input type="hidden" name="form-__prefix__-id" value="">',
            '<input type="text" name="form-0-sku" value="A-1">',
            '</form></body></html>',
          ].join('\n'),
        )
        return
      }
      const params = new URLSearchParams(Buffer.concat(chunks).toString('utf8'))
      submits.push(params)
      const ok = params.get('csrfmiddlewaretoken') === CSRF
      res.writeHead(ok ? 200 : 403, { 'content-type': 'text/plain' }).end(ok ? 'saved' : 'no')
    })
  }
  const listener = await listenDisposable(t, handler)
  return { origin: listener.origin, submits }
}

test('formset scaffolding fields are never attached and an accepted submit emits no form_token_consumed', async t => {
  const twin = await startFormsetTwin(t)
  const runId = `run-formset-${randomUUID()}`
  const persona = {
    ...{ id: 'p_staff', handle: 'staff', roleLabel: 'staff', originAllowlist: [twin.origin] },
    ...{ canaryMarkers: [], authKind: 'cookie', headerName: 'Cookie', secret: 'appsession=c1' },
  } as unknown as ResolvedPersona
  const grant = makeLabGrant(twin.origin, { tier: 3, personas: new Map([['staff', persona]]) })
  const events: string[] = []
  const storage = {
    event: (_run: string | null, kind: string) => void events.push(kind),
  }
  const broker = new RequestBroker({ rejectUnauthorized: false, storage: storage as never })
  t.after(() => broker.disposeRun(runId))
  const send = (extra: Partial<BrokerHttpRequest>) =>
    broker.executeHttp(
      {
        ...{ origin: twin.origin, method: 'GET', pathAndQuery: ACTION, headers: {} },
        ...{ persona: 'staff', runId, assignmentId: `${runId}-a1`, scopeRevision: 1 },
        csrfBind: true,
        ...extra,
      },
      grant,
      new AbortController().signal,
    )
  assert.equal((await send({})).status, 200)
  const submit = await send({
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: 'form-0-sku=B-2',
  })
  assert.equal(submit.status, 200)
  const [params] = twin.submits
  assert.ok(params)
  assert.equal(params.get('csrfmiddlewaretoken'), CSRF)
  assert.equal(params.get('form-TOTAL_FORMS'), '1', 'a real management field is attached')
  assert.equal(params.get('form-0-id'), '41')
  assert.equal(params.has('form-__prefix__-id'), false, 'empty-form template slot skipped')
  assert.equal(params.has('initial-form-0-sku'), false, 'initial- shadow value skipped')
  assert.equal(events.filter(k => k === 'broker.form_token_consumed').length, 0)
})
