/**
 * Rung-1 loopback: always-on persona auth custody over a real 127.0.0.1 app and the real broker pipeline.
 *
 * - The self-credential lifecycle shield denies an unopted shared-persona `POST /api/current-user/reset-token/` before
 *   any byte reaches the app.
 * - An ordinary 401 on a restricted route probes the persona's known-good liveness endpoint, finds it alive, and
 *   publishes 0 `[auth_degraded]`.
 * - A same-principal JWT rotated in-band by a `2xx` persona mutation is escrowed; the later confirmed session death (known-good
 *   liveness endpoint -> 401) adopts it via `PersonaSessionPool.rotate()`, retries the request, and quarantines the
 *   self-bricking mutation for the run.
 * - An unrecoverable confirmed death posts exactly ONE deduplicated `[auth_degraded]` host note on the swarm board, and
 *   the degraded persona's further sends are refused pre-wire (`persona_degraded`).
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { once } from 'node:events'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, test } from 'node:test'
import { PersonaSessionPool } from '../src/server/boundary/auth/persona-auth-pool.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import type { SecondOrderStore } from '../src/server/boundary/transport/canary-broker.ts'
import {
  type PersonaAuthHealthEvent,
  personaAuthHealthFeed,
} from '../src/server/boundary/transport/persona-auth-custody.ts'
import { sessionDestructiveLogoutDenial } from '../src/server/boundary/transport/session-destructive-path.ts'
import { SHARED_SESSION_END_CUSTODY } from '../src/server/boundary/transport/session-end-carriers.ts'
import { bindPersonaAuthNotes } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import type { MinimalSwarmRuntime } from '../src/server/engine/coding-swarm/worker-loop.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const b64u = (value: unknown): string => Buffer.from(JSON.stringify(value)).toString('base64url')
/** A JWT for the loopback `member` principal (escrow only adopts a rotation bound to the persona's own `sub`). */
const mintToken = (): string =>
  `${b64u({ alg: 'HS256', typ: 'JWT' })}.${b64u({ sub: 'member', jti: randomBytes(8).toString('hex') })}.` +
  randomBytes(24).toString('base64url')

/** Loopback app: bearer tokens in `valid`; `/api/me` is the persona's liveness endpoint. */
const valid = new Set<string>()
const seen: string[] = []
let origin = ''
const server = createServer((req, res) => {
  const chunks: Buffer[] = []
  req.on('data', c => chunks.push(c as Buffer))
  req.on('end', () => {
    const path = (req.url ?? '/').split('?')[0]!
    // Credential-free hits (the custody's anonymous liveness control) are tagged `anon`.
    seen.push(`${req.headers.authorization ? '' : 'anon '}${req.method} ${path}`)
    const token = /^Bearer\s+(\S+)$/.exec(req.headers.authorization ?? '')?.[1] ?? ''
    const send = (status: number, body: unknown) => {
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(body))
    }
    if (path === '/api/admin/secret') return send(401, { error: 'forbidden for role' })
    if (!valid.has(token)) return send(401, { error: 'unauthenticated' })
    if (path === '/api/account/regenerate' && req.method === 'POST') {
      valid.delete(token)
      const next = mintToken()
      valid.add(next)
      return send(200, { ok: true, token: next })
    }
    if (path === '/api/account/kill' && req.method === 'POST') {
      valid.delete(token)
      return send(200, { ok: true })
    }
    return send(200, { ok: true, path })
  })
})

before(async () => {
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
})
after(() => new Promise<void>(r => server.close(() => r())))

function setup(runId: string) {
  const token = mintToken()
  valid.add(token)
  const persona: ResolvedPersona = {
    id: `persona-${runId}`,
    handle: 'member',
    roleLabel: 'member',
    originAllowlist: [origin],
    authKind: 'bearer',
    headerName: null,
    secret: token,
    canaryMarkers: [],
  }
  const grant: Grant = {
    canRead: o => o === origin,
    audit: () => undefined,
    allowLocalLab: true,
    maxRpsPerOrigin: 300,
    tier: 3,
    isStateChangeApproved: () => true,
    personas: new Map([['member', persona]]),
  }
  const events: { kind: string; detail: Record<string, unknown> }[] = []
  const storage = {
    insertSecondOrderCanary: () => assert.fail('no canary'),
    event: (_run: string | null, kind: string, _msg: string, detail?: Record<string, unknown>) =>
      void events.push({ kind, detail: detail ?? {} }),
  } as unknown as SecondOrderStore
  const broker = new RequestBroker({ transportConfig: { http2: false }, storage })
  const health: PersonaAuthHealthEvent[] = []
  const unsubscribe = personaAuthHealthFeed.subscribe(runId, e => void health.push(e))
  const send = (method: 'GET' | 'POST', pathAndQuery: string) =>
    broker.executeHttp(
      {
        origin,
        method,
        pathAndQuery,
        personaHandle: 'member',
        runId,
        ...(method === 'POST'
          ? { body: '{}', headers: { 'content-type': 'application/json' } }
          : {}),
      },
      grant,
      AbortSignal.timeout(4_000),
    )
  const dispose = () => {
    unsubscribe()
    broker.disposeRun(runId)
    broker.closeTransport()
  }
  return { token, persona, broker, events, health, send, dispose }
}

test('shield: unopted shared-persona self-credential rotation is denied before the wire', async () => {
  const t = setup('c46-shield')
  try {
    const before = seen.length
    await assert.rejects(
      t.send('POST', '/api/current-user/reset-token/'),
      /self-credential rotation/,
    )
    assert.equal(seen.length, before, 'the reset-token request never reached the app')
    const rule = sessionDestructiveLogoutDenial(
      { personaHandle: 'member', method: 'POST' },
      '/api/current-user/reset-token/',
      SHARED_SESSION_END_CUSTODY,
    )
    assert.equal(rule?.matchedRule, 'session_guard:self_credential_rotation')
    assert.equal(
      sessionDestructiveLogoutDenial(
        { personaHandle: 'member', method: 'GET' },
        '/api/current-user/reset-token/',
        SHARED_SESSION_END_CUSTODY,
      ),
      null,
    )
    const optIn = { personaHandle: 'member', method: 'POST', allowSessionDestructive: true }
    assert.equal(
      sessionDestructiveLogoutDenial(
        optIn,
        '/api/current-user/reset-token/',
        SHARED_SESSION_END_CUSTODY,
      ),
      null,
    )
    assert.ok(
      sessionDestructiveLogoutDenial(
        { personaHandle: 'member', method: 'GET' },
        '/logout',
        SHARED_SESSION_END_CUSTODY,
      ),
    )
  } finally {
    t.dispose()
  }
})

test('liveness: an ordinary 401 on a restricted route leaves the session healthy (0 false [auth_degraded])', async () => {
  const t = setup('c46-restricted')
  try {
    assert.equal((await t.send('GET', '/api/me')).status, 200)
    const probesBefore = seen.filter(s => s === 'GET /api/me').length
    assert.equal((await t.send('GET', '/api/admin/secret')).status, 401)
    assert.equal(
      seen.filter(s => s === 'GET /api/me').length,
      probesBefore + 1,
      'one known-good liveness probe',
    )
    assert.equal(seen.filter(s => s === 'anon GET /api/me').length, 1, 'one anonymous control')
    assert.equal((await t.send('GET', '/api/admin/secret')).status, 401)
    assert.deepEqual(t.health, [])
    assert.equal(t.events.filter(e => e.kind === 'broker.persona_auth.degraded').length, 0)
    assert.equal((await t.send('GET', '/api/orders')).status, 200)
  } finally {
    t.dispose()
  }
})

test('escrow: an in-band rotated token heals the confirmed death via PersonaSessionPool.rotate()', async () => {
  const runId = 'c46-escrow'
  const t = setup(runId)
  const pool = new PersonaSessionPool()
  pool.register(
    'member',
    {
      session: { headerType: 'bearer', value: t.token, adapterUsed: 'static' },
      allowlist: [origin],
      runId,
    },
    runId,
  )
  const generation0 = pool.generation('member', runId)
  const reauth = new Map([
    ['member', { kind: 'static_unrecoverable', reason: 'static bearer' } as const],
  ])
  const unbind = t.broker.bindRunPersonaCustody(runId, { reauth, pool })
  try {
    assert.equal((await t.send('GET', '/api/me')).status, 200)
    const rotated = await t.send('POST', '/api/account/regenerate')
    assert.equal(rotated.status, 200)
    // The old token is now dead server-side: the next request confirms death and adopts the escrowed token.
    const healed = await t.send('GET', '/api/orders')
    assert.equal(healed.status, 200, 'retried once with the adopted credential')
    assert.notEqual(t.persona.secret, t.token)
    assert.ok(valid.has(t.persona.secret), 'the grant persona now carries the rotated credential')
    assert.equal(pool.session('member', runId)?.value, t.persona.secret)
    assert.equal(pool.generation('member', runId), generation0 + 1)
    assert.equal(t.events.filter(e => e.kind === 'auth.rotation_escrow_adopted').length, 1)
    const quarantine = t.events.find(e => e.kind === 'broker.session_self_brick_quarantined')
    assert.equal(quarantine?.detail.method, 'POST')
    await assert.rejects(t.send('POST', '/api/account/regenerate'), /Quarantined/)
    assert.equal(t.health.filter(e => e.kind === 'degraded').length, 0)
    assert.ok(
      !JSON.stringify(healed).includes(t.persona.secret),
      'the adopted credential is redacted',
    )
  } finally {
    unbind()
    t.dispose()
  }
})

test('unrecoverable: a confirmed death posts ONE deduplicated [auth_degraded] host note', async () => {
  const runId = 'c46-degraded'
  const t = setup(runId)
  const board = new SwarmBoard(() => undefined)
  const counters = new Map<string, number>()
  const srt = { runId } as MinimalSwarmRuntime
  const notes = bindPersonaAuthNotes(
    srt,
    board,
    (name, d = 1) => void counters.set(name, (counters.get(name) ?? 0) + d),
  )
  const reauth = new Map([
    ['member', { kind: 'static_unrecoverable', reason: 'static bearer' } as const],
  ])
  const unbind = t.broker.bindRunPersonaCustody(runId, { reauth, pool: new PersonaSessionPool() })
  try {
    assert.equal((await t.send('GET', '/api/me')).status, 200)
    assert.equal((await t.send('POST', '/api/account/kill')).status, 200)
    assert.equal((await t.send('GET', '/api/orders')).status, 401)
    // The degraded persona is fenced pre-wire: its 401s would be dead credentials, not authorization evidence.
    const wireBefore = seen.length
    for (const path of ['/api/orders', '/api/me'])
      await assert.rejects(
        t.send('GET', path),
        (e: unknown) => (e as { reasonCode?: string }).reasonCode === 'persona_degraded',
      )
    assert.equal(seen.length, wireBefore, 'no fenced send reached the app')
    const degraded = t.events.filter(e => e.kind === 'broker.persona_auth.degraded')
    assert.equal(degraded.length, 1)
    assert.match(String(degraded[0]!.detail.reason), /^static_unrecoverable/)
    // A re-published duplicate (same persona + generation) never posts a second note.
    personaAuthHealthFeed.publish(runId, t.health[0]!)
    const notes = board.readDeltaSince(0).events.filter(e => e.kind === 'note')
    assert.equal(notes.length, 1)
    assert.match(JSON.stringify(notes[0]), /\[auth_degraded\] persona=member generation=0/)
    assert.equal(counters.get('persona_auth.degraded'), 1)
  } finally {
    unbind()
    notes.unbind()
    board.dispose()
    t.dispose()
  }
})
