/**
 * Rung-1 hermetic guard (C10V13-P0-3): per-round cookie/CSRF jar isolation is decoupled from isolated upstream login
 * minting. Real `CodingProveHost` -> `createSeamSend` -> `toBrokerRequest` -> real `RequestBroker` over an in-process
 * stateful target:
 *
 * - explore rounds (`explore:N`) and non-revocation proof rounds (`rN:M`) ride the persona's EXISTING session through
 *   a round-scoped jar: zero `mintIsolatedSession` calls (zero target logins), while a Set-Cookie captured in one round
 *   is replayed inside that round and never leaks into a sibling round;
 * - a proof round whose oracle contract records a `revocationEvent` still mints its own upstream session, ends only
 *   that session, and leaves the shared persona session live;
 * - a `forced_session_invalidation` round (its `victimAfter` arm proves another principal's session ended) mints a
 *   fresh upstream login for EVERY persona each round, whatever `revocationKind` it binds: the victim is live again in
 *   round 2 (`confirmed: true` on the vulnerable target), the clean twins are rejected, and no shared session ends;
 * - the round-end jar release resolves the same broker handle live egress sends (no leaked round jar).
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import {
  brokerSessionHandle,
  isUpstreamLoginSessionKey,
  resolveIsolatedSessionKey,
  roundSessionBrokerHandle,
  upstreamLoginSessionKey,
} from '../src/server/broker-session-isolation.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { bearerSignInRun } from './helpers/real-never-casts.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const PERSONA = 'alice'
const SHARED_TOKEN = `sess_tok_shared_${'a'.repeat(16)}`

interface WireHop {
  readonly method: string
  readonly path: string
  readonly token: string
  readonly cookie: string
  readonly status: number
}

/** What `/rp/hint?hint=<persona>` does (synthetic "sign out the newest device" fixture). */
type HintEffect = 'hint_revokes_victim' | 'hint_ignored' | 'revokes_everyone'

const sharedTokenOf = (persona: string): string =>
  persona === PERSONA ? SHARED_TOKEN : `sess_tok_shared_${persona}_${'c'.repeat(16)}`

/**
 * Stateful target: `/api/items` sets a fresh `round_jar` cookie on every GET; `POST /logout` revokes its token;
 * `/rp/hint` (outside the session-end vocabulary) ends the hinted persona's NEWEST login per `effect`.
 */
async function sessionTarget(t: TestContext, handles: readonly string[], effect: HintEffect) {
  let minted = 0
  let cookieSeq = 0
  const live = new Set<string>(handles.map(sharedTokenOf))
  const newest = new Map<string, string>()
  const wire: WireHop[] = []
  const login = (persona: string): string => {
    const token = `sess_tok_${++minted}_${'b'.repeat(16)}`
    live.add(token)
    newest.set(persona, token)
    return token
  }
  const { origin } = await listenDisposable(t, (req, res) => {
    const { method = 'GET' } = req
    const url = new URL(req.url ?? '/', 'http://app-a.test')
    const token = req.headers.authorization?.replace(/^Bearer\s+/i, '') ?? ''
    const { cookie = '' } = req.headers
    const respHeaders: Record<string, string> = { 'content-type': 'application/json' }
    let status = 200
    let body = '{"ok":true}'
    const hint = url.pathname === '/rp/hint' ? url.searchParams.get('hint') : null
    if (method === 'POST' && url.pathname === '/logout') {
      live.delete(token)
      status = 204
      body = ''
    } else if (!live.has(token)) {
      status = 401
      body = '{"error":"unauthorized"}'
    } else if (url.pathname === '/api/items') {
      respHeaders['set-cookie'] = `round_jar=${++cookieSeq}; Path=/; HttpOnly`
    } else if (hint !== null && effect === 'hint_revokes_victim') {
      live.delete(newest.get(hint) ?? '')
    } else if (hint !== null && effect === 'revokes_everyone') {
      for (const t of newest.values()) live.delete(t)
    }
    wire.push({ method, path: url.pathname, token, cookie, status })
    req.resume().on('end', () => {
      res.writeHead(status, respHeaders).end(body)
    })
  })
  return { origin, login, wire, live }
}

async function harness(
  t: TestContext,
  handles: readonly string[] = [PERSONA],
  effect: HintEffect = 'hint_ignored',
) {
  const target = await sessionTarget(t, handles, effect)
  const mints: Array<{ persona: string; sessionKey: string }> = []
  const { run, recording } = bearerSignInRun(t, {
    origin: target.origin,
    tokens: Object.fromEntries(handles.map(handle => [handle, sharedTokenOf(handle)])),
    signIn: target.login,
    onRoundSignIn: asked =>
      void mints.push({ persona: asked.personaHandle, sessionKey: asked.sessionKey }),
  })
  const released: Array<{ session: string; jars: number }> = []
  const host = createCodingProveHost({
    ...proveHostTestPorts(recording.evidence),
    // The production round-end release (`seam-kernel-port.ts` `endSession`).
    endSession: session =>
      void released.push({
        session,
        jars: run.broker.releaseRoundSessionJar(run.run.id, roundSessionBrokerHandle(session)),
      }),
    runId: run.run.id,
    targetOrigin: target.origin,
    personas: handles.map(id => ({
      id,
      tenant: 'tenant-a',
      role: 'member',
      authenticated: true,
      routingHeaders: {},
    })),
    send: recording.send,
  })
  return { host, target, mints, released }
}

const EXPLORE = `
await kovo.user('alice').fetch('/api/items')
await kovo.user('alice').fetch('/api/profile')
`

const REVOCATION = `
await kovo.control('baselineAuthRead', () => kovo.user('alice').fetch('/api/me'))
await kovo.control('effectBefore', () => kovo.user('alice').fetch('/api/settings'))
await kovo.control('revocationEvent', () => kovo.user('alice').fetch('/logout', { method: 'POST', json: {} }))
await kovo.control('effectAfter', () => kovo.user('alice').fetch('/api/settings'))
await kovo.control('anonControl', () => kovo.users.anon.fetch('/api/me'))
await kovo.control('postRevokeReplay', () => kovo.user('alice').fetch('/api/me'))
`

describe('per-round jar isolation never mints an upstream login', () => {
  test('broker handle grammar: round keys -> jar-only handles; upstream-login keys -> explicit isolated sessions', () => {
    for (const key of ['explore:1', 'explore:2', 'r1:3', 'r2:4']) {
      const handle = roundSessionBrokerHandle(key)
      assert.match(handle, /^jar-[0-9a-f]{28}$/, key)
      assert.equal(
        resolveIsolatedSessionKey(
          { session: handle, assignmentId: 'a1' },
          { personaHandle: PERSONA },
        ),
        null,
        `${key}: jar-only, no isolated login`,
      )
    }
    assert.notEqual(
      roundSessionBrokerHandle('r1:3'),
      roundSessionBrokerHandle('r1:4'),
      'rounds never share a jar',
    )
    const upstream = upstreamLoginSessionKey('r1:5')
    assert.equal(roundSessionBrokerHandle(upstream), brokerSessionHandle(upstream))
    assert.ok(
      resolveIsolatedSessionKey(
        { session: roundSessionBrokerHandle(upstream), assignmentId: 'a1' },
        { personaHandle: PERSONA },
      ),
      'an upstream-login round is an explicit isolated session',
    )
    // An explicit control arm stays isolated even on a round jar handle.
    assert.ok(
      resolveIsolatedSessionKey(
        { session: roundSessionBrokerHandle('r1:6'), sessionGroupRole: 'control' },
        { personaHandle: PERSONA },
      ),
    )
  })

  test('explore rounds: zero logins, shared credential, Set-Cookie stays inside its own round', async t => {
    const h = await harness(t)
    for (let i = 0; i < 4; i += 1) {
      const out = await h.host.runExploreScript({ script: EXPLORE, timeoutMs: 10_000 })
      assert.equal(out.ok, true, JSON.stringify(out.error))
    }
    assert.deepEqual(h.mints, [], 'no per-round isolated login was minted')
    const authed = h.target.wire.filter(w => w.token !== '')
    assert.equal(authed.length, 8)
    for (const hop of authed)
      assert.equal(hop.token, SHARED_TOKEN, 'rides the persona existing session')
    // Round n: `/api/items` (fresh jar, no round cookie) then `/api/profile` replays round n's own cookie only.
    for (let round = 0; round < 4; round += 1) {
      const [items, profile] = [authed[round * 2]!, authed[round * 2 + 1]!]
      assert.equal(items.path, '/api/items')
      assert.doesNotMatch(
        items.cookie,
        /round_jar=/,
        `round ${round} starts without a sibling round cookie`,
      )
      assert.match(
        profile.cookie,
        new RegExp(`(?:^|; )round_jar=${round + 1}(?:;|$)`),
        `round ${round} jar`,
      )
    }
    assert.equal(h.released.length, 4)
    for (const r of h.released)
      assert.equal(r.jars, 1, `${r.session}: the round jar is released at round end`)
  })

  test('revocation proof round still mints its own upstream session and ends only that session', async t => {
    const h = await harness(t)
    await h.host.runProofScript({
      oracle: 'temporal_revocation',
      mode: 'same_surface_reuse',
      args: { revocationKind: 'logout' },
      script: REVOCATION,
    })
    assert.ok(h.mints.length >= 1, 'the revocation round minted an isolated upstream session')
    const logouts = h.target.wire.filter(w => w.path === '/logout')
    assert.ok(logouts.length >= 1)
    for (const hop of logouts)
      assert.notEqual(hop.token, SHARED_TOKEN, 'logout never ends the shared session')
    assert.ok(
      h.target.live.has(SHARED_TOKEN),
      'the shared persona session survives the revocation round',
    )
    assert.ok(h.released.length >= 1)
    // The persona's and the anonymous control's round jars are both released under the upstream-login handle. The plain
    // round key, which nobody rode here, ends with them (no jar), so no late hop opens its egress judge.
    const [upstream, plain] = [true, false].map(login =>
      h.released.filter(r => isUpstreamLoginSessionKey(r.session) === login),
    )
    assert.ok(upstream!.length >= 1)
    for (const r of upstream!)
      assert.ok(r.jars >= 1, `${r.session}: the round jars are released at round end`)
    assert.equal(plain!.length, upstream!.length)
  })
})

const FSI_PERSONAS = ['victor', 'carol', 'bob'] as const

const FSI_SCRIPT = `
await kovo.control('controlAliveBefore', () => kovo.user('carol').fetch('/api/me'))
await kovo.control('victimAliveBefore', () => kovo.user('victor').fetch('/api/me'))
await kovo.control('actorBaselineDenied', () => kovo.user('bob').fetch('/rp/hint'))
await kovo.probe(() => kovo.user('bob').fetch('/rp/hint', { query: { hint: 'victor' } }))
await kovo.control('victimAfter', () => kovo.user('victor').fetch('/api/me'))
await kovo.control('controlAfter', () => kovo.user('carol').fetch('/api/me'))`

/** Every round of the run minted one fresh upstream login per persona, and no shared persona session ended. */
function assertPerRoundLogins(h: Awaited<ReturnType<typeof harness>>, rounds: number): void {
  for (const persona of FSI_PERSONAS) {
    const keys = h.mints.filter(m => m.persona === persona).map(m => m.sessionKey)
    assert.equal(new Set(keys).size, rounds, `${persona}: one fresh login per round (${keys})`)
    assert.ok(h.target.live.has(sharedTokenOf(persona)), `${persona}: shared session survives`)
  }
  for (const hop of h.target.wire)
    assert.ok(
      !FSI_PERSONAS.some(p => hop.token === sharedTokenOf(p)),
      `${hop.path}: a session-ending round never rides a shared session`,
    )
}

describe('forced_session_invalidation rounds ride per-round upstream logins', () => {
  test('vulnerable target: the victim is re-minted for round 2 and the run confirms', async t => {
    const h = await harness(t, FSI_PERSONAS, 'hint_revokes_victim')
    const out = await h.host.runProofScript({
      oracle: 'forced_session_invalidation',
      mode: 'isolated_generation_target',
      script: FSI_SCRIPT,
    })
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.equal(out.round, 2, JSON.stringify(out))
    assertPerRoundLogins(h, 2)
  })

  for (const [effect, expected] of [
    ['hint_ignored', 'forced_session_invalidation_victim_session_not_ended'],
    ['revokes_everyone', 'forced_session_invalidation_control_session_ended'],
  ] as const) {
    test(`clean twin (${effect}) is rejected with the kernel code, zero FP`, async t => {
      const h = await harness(t, FSI_PERSONAS, effect)
      const out = await h.host.runProofScript({
        oracle: 'forced_session_invalidation',
        mode: 'isolated_generation_target',
        script: FSI_SCRIPT,
      })
      assert.equal(out.confirmed, false)
      assert.equal(out.round, 1, JSON.stringify(out))
      assert.equal(out.reasonCode, expected, JSON.stringify(out))
      assertPerRoundLogins(h, 1)
    })
  }

  test('a bound non-login revocationKind never moves an FSI persona onto its shared session', async t => {
    const h = await harness(t, FSI_PERSONAS, 'hint_revokes_victim')
    const out = await h.host.runProofScript({
      oracle: 'forced_session_invalidation',
      mode: 'isolated_generation_target',
      args: { revocationKind: 'grant_revoke' },
      script: FSI_SCRIPT,
    })
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assertPerRoundLogins(h, 2)
  })
})
