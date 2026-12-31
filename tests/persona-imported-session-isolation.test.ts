/**
 * An `imported` persona holds one session the app already minted: re-reading the pasted credential is no login, so it is
 * never served as an isolated session. A session-ending round that needs its own login is refused before the wire (its
 * logout would end the shared session), while a control arm still rides the shared one. A persona with a scripted login
 * keeps its own isolated session.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import type { PersonaLoginConfig } from '../src/domain.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import {
  buildPersonaHeader,
  createProjectPersona,
  resolveRunPersonas,
} from '../src/server/boundary/custody/vault.ts'
import {
  BrokerDenied,
  type BrokerHttpRequest,
  type Grant,
} from '../src/server/boundary/transport/broker.ts'
import {
  CANONICAL_LOGIN,
  roundSessionBrokerHandle,
  upstreamLoginSessionKey,
} from '../src/server/broker-session-isolation.ts'
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import { listenDisposable } from '../src/server/runtime/disposable-handles.ts'
import { Store } from '../src/server/store.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const IMPORTED_TOKEN = 'sess_tok_imported_aaaaaaaaaaaaaaaa'
const HANDLE = 'member_a'
const ROUND_SESSION = roundSessionBrokerHandle(upstreamLoginSessionKey('r1:1@test'))

/** Loopback app: `/login` mints a session, `/logout` revokes the presented one, `/me` answers a live one. */
async function startApp(t: TestContext) {
  const live = new Set([IMPORTED_TOKEN])
  const wire: Array<{ readonly path: string; readonly token: string }> = []
  const server = await listenDisposable({ defer: () => undefined }, (req, res) => {
    const path = req.url ?? '/'
    const token =
      req.headers.authorization?.replace(/^Bearer /, '') ??
      req.headers.cookie
        ?.split('; ')
        .find(pair => pair.startsWith('sid='))
        ?.slice(4) ??
      ''
    wire.push({ path, token })
    const answer = (status: number, body: object) => {
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(body))
    }
    if (path === '/login' && req.method === 'POST') {
      const minted = `tok_minted_${randomUUID()}`
      live.add(minted)
      return answer(200, { access_token: minted })
    }
    if (!live.has(token)) return answer(401, { error: 'signed-out' })
    if (path === '/logout') live.delete(token)
    return answer(200, { me: HANDLE })
  })
  t.after(() => server.close())
  return { origin: requireCanonicalOrigin(server.origin), wire }
}

async function signedInRun(
  t: TestContext,
  credential: (origin: string) => {
    readonly loginConfig: PersonaLoginConfig
    readonly secret: string
  },
) {
  const app = await startApp(t)
  const { origin } = app
  const dir = mkdtempSync(join(tmpdir(), 'kovo-imported-isolation-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const storage = new Store(dir)
  t.after(() => storage.close())
  const { id: projectId } = storage.createProject({
    requestId: randomUUID(),
    name: 'Imported Session Isolation Project',
    seeds: [origin],
    environment: 'local-lab',
  })
  const { id: personaId } = createProjectPersona(storage, {
    requestId: randomUUID(),
    projectId,
    handle: HANDLE,
    roleLabel: 'Member A',
    originAllowlist: [origin],
    authKind: 'login',
    ...credential(origin),
    canaryMarkers: [],
  })
  const { id: runId } = storage.createRun({
    requestId: randomUUID(),
    projectId,
    goal: 'Verify imported session isolation',
    sourceMode: 'public',
    capabilityTier: 2,
    approvedPersonaIds: [personaId],
    budgetUsd: 10,
    budgetRequests: 0,
    maxRpsPerOrigin: 20,
    workerConcurrency: 2,
    workerMaxTurns: 10,
  })
  const manager = new PersonaAuthManager()
  t.after(() => manager.stopAll())
  await manager.startRunRefreshers(storage, runId, projectId, [personaId])
  const personas = resolveRunPersonas(storage, projectId, [personaId])
  const broker = new SealedRunBroker({
    resolve: async () => [{ address: '127.0.0.1', family: 4 }],
    mintIsolatedSession: input =>
      manager.mintIsolatedPersonaSession(input.personaHandle, input.runId, {
        ...{ storage, origin: input.origin, universe: input.universe, waiting: input.waiting },
      }),
  })
  t.after(() => broker.disposeRun(runId))
  const grant: Grant = {
    ...{ origin, tier: 3, allowLocalLab: true, maxRpsPerOrigin: 50, personas },
    canRead: o => o === origin,
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    audit: () => undefined,
  }
  const send = (
    method: 'GET' | 'POST',
    pathAndQuery: string,
    session: Pick<BrokerHttpRequest, 'session' | 'sessionGroupRole' | 'forkDial'> = {},
  ) =>
    broker.executeHttp(
      {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        ...{ origin, method, pathAndQuery, persona: HANDLE, runId, assignmentId: 'a1', ...session },
      },
      grant,
      AbortSignal.timeout(5_000),
    )
  const mint = () =>
    manager.mintIsolatedPersonaSession(HANDLE, runId, {
      storage,
      origin,
      universe: CANONICAL_LOGIN,
      waiting: new AbortController().signal,
    })
  return { app, send, mint, sharedHeader: () => buildPersonaHeader(personas.get(HANDLE)!, origin) }
}

for (const { form, adapter, secret } of [
  { form: 'cookie', adapter: 'imported', secret: `sid=${IMPORTED_TOKEN}` },
  { form: 'bearer', adapter: 'imported', secret: `Bearer ${IMPORTED_TOKEN}` },
] as const)
  test(`an imported ${form} session is never minted as isolated, and a session-ending round leaves it live`, async t => {
    const run = await signedInRun(t, () => ({ loginConfig: { adapter }, secret }))
    assert.deepEqual(await run.mint(), { kind: 'unisolatable', why: 'imported_session' })

    // A control arm has no login of its own to ride: the shared session stays authoritative.
    assert.equal((await run.send('GET', '/me', { sessionGroupRole: 'control' })).status, 200)

    await assert.rejects(
      run.send('POST', '/logout', { session: ROUND_SESSION }),
      err =>
        err instanceof BrokerDenied &&
        err.reasonCode === 'isolated_session_mint_failed' &&
        /imported/.test(err.message) &&
        !err.message.includes(IMPORTED_TOKEN),
    )
    assert.deepEqual(
      run.app.wire.filter(hop => hop.path === '/logout'),
      [],
    )

    // A lab fork holds its own copy of the session, so ending it there costs the live one nothing.
    const fork = await startApp(t)
    const forkDial = {
      ...{ forkId: 'f1', loopbackOrigin: fork.origin, canonicalOrigin: run.app.origin },
      s0Epoch: null,
      templateId: null,
    }
    const ended = await run.send('POST', '/logout', { session: ROUND_SESSION, forkDial })
    assert.equal(ended.status, 200)
    assert.deepEqual(fork.wire, [{ path: '/logout', token: IMPORTED_TOKEN }])
    assert.equal(
      (await run.send('GET', '/me')).status,
      200,
      'the shared persona is still signed in',
    )
  })

test('a scripted login still gets its own isolated session, whose logout leaves the shared one live', async t => {
  const run = await signedInRun(t, origin => ({
    loginConfig: { adapter: 'json', loginUrl: `${origin}/login`, email: 'member_a@app-a.example' },
    secret: 'MemberALoginPass!2026',
  }))
  const minted = await run.mint()
  assert.ok(minted.kind === 'minted', JSON.stringify(minted))
  assert.notDeepEqual(minted.session.headers, run.sharedHeader())

  assert.equal((await run.send('POST', '/logout', { session: ROUND_SESSION })).status, 200)
  assert.equal((await run.send('GET', '/me')).status, 200, 'the shared persona is still signed in')
  const [logout] = run.app.wire.filter(hop => hop.path === '/logout')
  assert.ok(logout && !run.sharedHeader()?.Authorization?.includes(logout.token))
})
