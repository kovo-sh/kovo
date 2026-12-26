/**
 * Rung-1 hermetic guard (in-process broker, fake transport, no network): the shared persona session never mutates its
 * OWN attested principal (whatever the route calls the credential: password, api-key, MFA, non-English), IDOR / BFLA
 * credential mutations of another principal stay admitted (isolated sessions are the same account and refused), and
 * a previously-healthy persona whose credential dies without a replayable refresh emits the raw `broker.persona_dead`
 * host fact (typed `no_refresh_handler`, never the erased `refresh_failed`) and nothing gates the run.
 *
 * - A: shared owner session `PUT /api/user/2/password` (2 = its differentially attested own id) is refused pre-wire,
 *   and so is every own-principal route that names no English credential word (`api-key`, `mfa`, `kennwort`, email);
 * - B: the same shared session `PUT /api/user/3/password` (another principal) reaches the app;
 * - C: an isolated prove round session `PUT /api/user/2/password` is refused pre-wire too (same account);
 * - D: owner 2xx then 401 with a `no_handler` re-auth emits `broker.persona_dead` with the typed recovery.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import test from 'node:test'
import type { ReauthOutcome } from '../src/server/boundary/auth/session-liveness.ts'
import { PERSONA_SESSION_KEEPER_LIMITS } from '../src/server/core/budgets/run-safety-budgets-auth.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { Grant, PublicAddress } from '../src/server/boundary/transport/broker.ts'
import {
  BrokerDenied,
  type BrokerHttpRequest,
} from '../src/server/boundary/transport/broker-types.ts'
import type { SecondOrderStore } from '../src/server/boundary/transport/canary-broker.ts'
import { PersonaSelfPrincipalLedger } from '../src/server/boundary/transport/persona-self-principal.ts'
import { brokerSessionHandle } from '../src/server/broker-session-isolation.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { mintedLogin } from './helpers/isolated-mint.ts'

const APP_ORIGIN = 'https://app.self-credential.example'
const PUBLIC_ADDR: PublicAddress = { address: '93.184.216.34', family: 4 }
/** Bearer token -> the server-minted user id the app assigns that principal. */
const USER_OF: Readonly<Record<string, number>> = {
  owner_tok_aaaaaaaaaaaa: 2,
  owner_iso_bbbbbbbbbbbb: 2,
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

function harness(reauth?: () => Promise<ReauthOutcome>) {
  const runId = `run-${randomUUID()}`
  const dead = new Set<string>()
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
    personas: new Map([
      ['owner', bearer('owner', 'owner_tok_aaaaaaaaaaaa')],
      ['member', bearer('member', 'member_tok_cccccccccccc')],
    ]),
  }
  const wire: string[] = []
  const broker = new SealedRunBroker({
    storage,
    resolve: async () => [PUBLIC_ADDR],
    mintIsolatedSession: async () =>
      mintedLogin({
        headers: { Authorization: 'Bearer owner_iso_bbbbbbbbbbbb' },
      }),
    ...(reauth ? { reauth } : {}),
    transport: async (url, _address, _signal, options) => {
      const token = /^Bearer (\S+)$/.exec(options?.headers?.Authorization ?? '')?.[1] ?? ''
      wire.push(`${options?.method ?? 'GET'} ${url.pathname} ${token}`)
      const json = { 'content-type': 'application/json' }
      const user = USER_OF[token]
      if (user === undefined || dead.has(token))
        return { status: 401, headers: json, body: '{"error":"unauthenticated"}' }
      if (url.pathname === '/api/user/current')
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
  const readIdentities = async () => {
    for (const persona of ['owner', 'member'])
      assert.equal(
        (
          await send(persona, {
            hopCustody: 'host_choreography',
            egress: { plane: 'script_http', roundId: null },
            method: 'GET',
            pathAndQuery: '/api/user/current',
          })
        ).status,
        200,
      )
    wire.length = 0
  }
  return {
    runId,
    wire,
    dead,
    events,
    send,
    readIdentities,
    dispose: () => broker.disposeRun(runId),
  }
}

const PASSWORD_BODY = {
  body: '{"password":"N3w-pass-123"}',
  headers: { 'content-type': 'application/json' },
}

test('A: shared persona session rotating its OWN attested principal credential is refused pre-wire', async t => {
  const h = harness()
  t.after(h.dispose)
  await h.readIdentities()
  await assert.rejects(
    h.send('owner', {
      hopCustody: 'host_choreography',
      egress: { plane: 'script_http', roundId: null },
      method: 'PUT',
      pathAndQuery: '/api/user/2/password',
      ...PASSWORD_BODY,
    }),
    (e: unknown) => {
      assert.ok(e instanceof BrokerDenied)
      assert.match(e.message, /OWN principal \(principal id 2/)
      assert.match(e.message, /Every session of the persona/)
      return true
    },
  )
  assert.deepEqual(h.wire, [], 'the self-bricking credential rotation never reached the app')
})

test('A wordlist-free: own-principal secret routes in any naming scheme or language are refused pre-wire', async t => {
  const h = harness()
  t.after(h.dispose)
  await h.readIdentities()
  const routes: ReadonlyArray<readonly [BrokerHttpRequest['method'], string]> = [
    ['POST', '/api/user/2/api-key'],
    ['PUT', '/api/user/2/mfa'],
    ['PATCH', '/api/benutzer/2/kennwort'],
    ['POST', '/api/user/2/pin'],
    ['PUT', '/api/user/2'],
    ['DELETE', '/api/user/2'],
  ]
  for (const [method, pathAndQuery] of routes)
    await assert.rejects(
      h.send('owner', {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        method,
        pathAndQuery,
        ...PASSWORD_BODY,
      }),
      (e: unknown) => e instanceof BrokerDenied && /OWN principal \(principal id 2/.test(e.message),
      `${method} ${pathAndQuery}`,
    )
  // `/api/benutzer/2` sits outside the self-read parent `/api/user`: ONE lazy read-back GET (no record attested, so
  // the veto stands); no own-principal mutation of the shared session reached the app.
  assert.deepEqual(h.wire, ['GET /api/user/2 owner_tok_aaaaaaaaaaaa'])
  // The same routes on another principal stay admitted (IDOR / BFLA evidence).
  assert.equal(
    (
      await h.send('owner', {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        method: 'POST',
        pathAndQuery: '/api/user/3/api-key',
      })
    ).status,
    200,
  )
})

test('B: shared persona session mutating ANOTHER principal credential stays admitted (IDOR / BFLA)', async t => {
  const h = harness()
  t.after(h.dispose)
  await h.readIdentities()
  const res = await h.send('owner', {
    hopCustody: 'host_choreography',
    egress: { plane: 'script_http', roundId: null },
    method: 'PUT',
    pathAndQuery: '/api/user/3/password',
    ...PASSWORD_BODY,
  })
  assert.equal(res.status, 200)
  assert.deepEqual(h.wire, ['PUT /api/user/3/password owner_tok_aaaaaaaaaaaa'])
})

test('C: an isolated prove session rotating its own principal credential is refused pre-wire too', async t => {
  const h = harness()
  t.after(h.dispose)
  await h.readIdentities()
  // The isolated session logs into the SAME account: its own-principal rotation bricks the shared persona too.
  await assert.rejects(
    h.send('owner', {
      hopCustody: 'host_choreography',
      egress: { plane: 'script_http', roundId: null },
      method: 'PUT',
      pathAndQuery: '/api/user/2/password',
      session: brokerSessionHandle('r1:7'),
      ...PASSWORD_BODY,
    }),
    (e: unknown) => e instanceof BrokerDenied && /OWN principal \(principal id 2/.test(e.message),
  )
  assert.deepEqual(
    h.wire.filter(w => w.startsWith('PUT ')),
    [],
    'the isolated own-account rotation never reached the app',
  )
})

test('D: prior-2xx persona answering 401 with no replayable refresh emits a raw typed persona_dead fact', async t => {
  const h = harness(async () => ({ kind: 'skipped', reason: 'no_handler' }))
  t.after(h.dispose)
  await h.readIdentities()
  h.dead.add('owner_tok_aaaaaaaaaaaa')
  const res = await h.send('owner', {
    hopCustody: 'host_choreography',
    egress: { plane: 'script_http', roundId: null },
    method: 'GET',
    pathAndQuery: '/api/user/current',
  })
  assert.equal(res.status, 401, 'the rejection is returned as data, never gated')
  const dead = h.events.filter(e => e.kind === 'broker.persona_dead')
  assert.equal(dead.length, 1)
  assert.equal(dead[0]?.detail.persona, 'owner')
  assert.equal(dead[0]?.detail.status, 401)
  assert.equal(dead[0]?.detail.recovery, 'static_unrecoverable: no_refresh_handler')
  assert.equal(typeof dead[0]?.detail.lastOkSentAt, 'number')
  // The member persona is untouched and keeps working.
  assert.equal(
    (
      await h.send('member', {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        method: 'GET',
        pathAndQuery: '/api/user/current',
      })
    ).status,
    200,
  )
})

test('D clean twin: a typed failed re-auth stays refresh_failed (only typed no_handler is unconfigured)', async t => {
  const h = harness(async () => ({ kind: 'failed', reason: 'refresh_failed' }))
  t.after(h.dispose)
  await h.readIdentities()
  h.dead.add('owner_tok_aaaaaaaaaaaa')
  await h.send('owner', {
    hopCustody: 'host_choreography',
    egress: { plane: 'script_http', roundId: null },
    method: 'GET',
    pathAndQuery: '/api/user/current',
  })
  const dead = h.events.filter(e => e.kind === 'broker.persona_dead')
  assert.deepEqual(
    dead.map(e => e.detail.recovery),
    ['refresh_failed'],
  )
})

test('ledger: only caller-relative, non-echoed ids of distinct personas are attested', () => {
  const ledger = new PersonaSelfPrincipalLedger()
  const json = (id: unknown) => ({ body: JSON.stringify({ id }), mediaType: 'application/json' })
  const x = (handle: string, pathAndQuery: string) => ({
    ...{ runKey: 'r', handle, origin: APP_ORIGIN, pathAndQuery, method: 'GET', status: 200 },
  })
  const noTruncation = { event: () => assert.fail('no truncation') }
  // Echoed resource ids (the path names them) are never the caller.
  ledger.observe(x('owner', '/api/user/5'), json(5), noTruncation)
  ledger.observe(x('member', '/api/user/5'), json(5), noTruncation)
  // A value both personas share is not caller-relative.
  ledger.observe(x('owner', '/api/org/current'), json(1), noTruncation)
  ledger.observe(x('member', '/api/org/current'), json(1), noTruncation)
  // A single persona's read is not differential.
  ledger.observe(x('owner', '/api/settings'), json(9), noTruncation)
  for (const id of ['5', '1', '9'])
    assert.equal(
      ledger.ownPrincipalMutationDenial('r', 'owner', 'PUT', `/api/user/${id}/password`),
      null,
      id,
    )
  ledger.observe(x('owner', '/api/user/current'), json('u-2'), noTruncation)
  ledger.observe(x('member', '/api/user/current'), json('u-3'), noTruncation)
  for (const path of [
    '/users/u-2/credentials',
    '/users/u-2/secret',
    '/users/u-2/totp',
    '/users/u-2',
  ])
    assert.match(ledger.ownPrincipalMutationDenial('r', 'owner', 'POST', path) ?? '', /u-2/, path)
  assert.equal(ledger.ownPrincipalMutationDenial('r', 'owner', 'GET', '/users/u-2/password'), null)
  assert.equal(ledger.ownPrincipalMutationDenial('r', 'owner', 'PUT', '/users/u-3/secret'), null)
  assert.equal(ledger.ownPrincipalMutationDenial('r', 'member', 'PUT', '/users/u-2/password'), null)
  ledger.disposeRun('r')
  assert.equal(ledger.ownPrincipalMutationDenial('r', 'owner', 'PUT', '/users/u-2/password'), null)
})

test('ledger: the registered path budget truncates with telemetry instead of growing unbounded', () => {
  const ledger = new PersonaSelfPrincipalLedger()
  const truncated: Array<Record<string, unknown>> = []
  const host = {
    event: (_k: string, _m: string, d: Record<string, unknown>) => void truncated.push(d),
  }
  const body = { body: '{"id":7}', mediaType: 'application/json' }
  for (let i = 0; i <= PERSONA_SESSION_KEEPER_LIMITS.maxTemplates; i += 1)
    ledger.observe(
      {
        runKey: 'r',
        handle: 'owner',
        origin: APP_ORIGIN,
        pathAndQuery: `/p${i}`,
        method: 'GET',
        status: 200,
      },
      body,
      host,
    )
  assert.deepEqual(truncated, [
    { maxTemplates: PERSONA_SESSION_KEEPER_LIMITS.maxTemplates, omitted: 1 },
  ])
  ledger.disposeRun('r')
})
