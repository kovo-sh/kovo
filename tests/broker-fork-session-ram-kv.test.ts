/**
 * Rung-1 (<5s, $0): a target that keeps state only in the RAM of a key-value sibling. No freeze copies it, so a fork of the
 * run's `S_0` starts without it. The real broker, prove host and kernel run over one 127.0.0.1 server per universe; the
 * lab's fork checkout (the container boundary) is the one scripted edge.
 *   (1) sessions held in RAM: the fork knows nobody, so `runForkSessionSentinel` signs the persona in on that fork alone,
 *       and a sibling fork of the same `S_0` signs in before its first hop; the live store is asked for nothing;
 *   (2) a deny list held in RAM: a token revoked on the live target works again on a fresh fork. That is the fork's
 *       missing RAM and no flaw: a proof revokes and replays on one fork, so the clean twin stays `confirmed: false`,
 *       while the twin that ignores its deny list confirms the same way;
 *   (3) sessions a clone lacks while its app answers everybody `200`: one comparison with the signed-out answer finds the
 *       loss. A login persona signs in on the fork; a static one's answers are tagged as no evidence, and the agents are
 *       told. A clone that holds the session is asked for no login.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import {
  ForkLoginLatches,
  type ForkCarryKey,
} from '../src/server/boundary/auth/fork-session-contracts.ts'
import type {
  BrokerExchangeResult,
  BrokerHttpRequest,
  Grant,
} from '../src/server/boundary/transport/broker.ts'
import { sessionExpiredOf } from '../src/server/engine/live-egress-witness-fields.ts'
import { createSeamSend } from '../src/server/engine/coding-swarm/seam-runtime-assembly.ts'
import { bindPersonaAuthNotes } from '../src/server/engine/coding-swarm/persona-auth-notes.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import type { MinimalSwarmRuntime } from '../src/server/engine/coding-swarm/worker-loop.ts'
import type { ForkNeed, ForkServing } from '../src/server/core/ports/fork-entropy.ts'
import {
  sealForkIsolationAttestation,
  type ForkIsolationFacts,
} from '../src/server/verify/coding-prove/prove-fork-isolation.ts'
import {
  type ProveForkUniverse,
  type ProveForkUniversePort,
} from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import { buildProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import {
  dispatchPreparedExchange,
  prepareExchange,
} from '../src/server/verify/coding-prove/prove-host-dispatch.ts'
import {
  accessDecisionOf,
  isTenantWideDenial,
  rbacRefusalOf,
} from '../src/server/verify/coding-prove/prove-rbac-refusal-class.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import type { ProveHttpRequest } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { FORK_IDLE, FRESH_FORK_POD, NO_FORK_DB, OWN_BOOT } from './helpers/fork-db-ports.ts'
import { settlingForkLedger } from './helpers/round-universes.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { mintedLogin, STATIC_CREDENTIAL } from './helpers/isolated-mint.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { createTestSeamBridgeState } from './helpers/seam-test-factory.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

/** `sessions`: only a token in the RAM store is valid. The other two sign their tokens and hold a deny list in RAM. */
type RamHolds = 'sessions' | 'deny_list' | 'ignored_deny_list'

const ALICE = 'signed.alice.41c7d09ab2e6'
const PROFILE = { email: 'alice.private@app-a.test', displayName: 'Alice Fixture Private' }

interface Seen {
  readonly line: string
  readonly token: string
  readonly status: number
}

/** One universe of `app-a` with a RAM store of its own; `ram` is what that store holds when the universe starts. */
async function startUniverse(
  t: Pick<TestContext, 'after'>,
  holds: RamHolds,
  ram: ReadonlySet<string> = new Set(),
) {
  const kv = new Set(ram)
  const seen: Seen[] = []
  let logins = 0
  const answer = (line: string, token: string): [number, unknown] => {
    if (line === 'POST /login') {
      logins += 1
      const minted = `signed.alice.login${logins}`
      if (holds === 'sessions') kv.add(minted)
      return [200, { token: minted }]
    }
    const signed = token.startsWith('signed.')
    const known = holds === 'sessions' ? kv.has(token) : signed && !kv.has(token)
    if (line === 'POST /logout') {
      if (!known) return [401, { error: 'unauthorized' }]
      if (holds === 'sessions') kv.delete(token)
      else kv.add(token)
      return [200, { ok: true }]
    }
    const served = line === 'GET /api/me' && holds === 'ignored_deny_list' ? signed : known
    if (!served) return [401, { error: 'unauthorized' }]
    return [200, line === 'GET /api/me' ? PROFILE : { theme: 'dark' }]
  }
  const { origin } = await listenDisposable(t, (req, res) => {
    req.resume()
    req.on('end', () => {
      const token = req.headers.authorization?.replace('Bearer ', '') ?? ''
      const line = `${req.method} ${req.url}`
      const [status, body] = answer(line, token)
      seen.push({ line, token, status })
      res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
    })
  })
  const linesOf = () => seen.map(({ line, status }) => `${line} ${status}`)
  return { origin, kv, seen, linesOf }
}

type Universe = Awaited<ReturnType<typeof startUniverse>>

const as = (token: string, method = 'GET') => ({
  ...{ method, headers: { authorization: `Bearer ${token}` } },
})

describe('sessions held only in the RAM of a sibling', () => {
  async function openRun(t: TestContext) {
    const live = await startUniverse(t, 'sessions', new Set([ALICE]))
    const persona = {
      ...{ id: 'persona-alice', handle: 'alice', roleLabel: 'member:tenant-a' },
      ...{ originAllowlist: [live.origin], authKind: 'header', headerName: 'Authorization' },
      ...{ secret: ALICE, canaryMarkers: [] },
      session: { headerType: 'bearer', value: ALICE, adapterUsed: 'static' },
    } as ResolvedPersona
    const grant: Grant = {
      ...{ origin: live.origin, tier: 3, allowLocalLab: true, maxRpsPerOrigin: 1_000 },
      personas: new Map([['alice', persona]]),
      canRead: origin => origin === live.origin,
      audit: () => undefined,
      isStateChangeApproved: () => ({ kind: 'approved' as const }),
    }
    const broker = new SealedRunBroker({
      resolve: async () => [{ address: '127.0.0.1', family: 4 }],
      mintIsolatedSession: async ({ universe }) => {
        const at = universe.kind === 'fork' ? universe.dial.loopbackOrigin : live.origin
        const { token } = await (await fetch(`${at}/login`, { method: 'POST' })).json()
        return mintedLogin({ headers: { Authorization: `Bearer ${token}` } })
      },
    })
    t.after(async () => {
      broker.disposeRun('run-ram-kv')
      await broker.closeTransport()
    })
    const readOn = (forkId: string, { origin }: Universe) =>
      broker.executeHttp(
        {
          ...{ origin: live.origin, method: 'GET', pathAndQuery: '/api/me', persona: 'alice' },
          ...{ runId: 'run-ram-kv', assignmentId: 'a1', session: 'jar-r1' },
          ...{ hopCustody: 'host_choreography', egress: { plane: 'script_http', roundId: null } },
          forkDial: {
            ...{ forkId, templateId: null, loopbackOrigin: origin },
            ...{ canonicalOrigin: live.origin, s0Epoch: 's0-a' },
          },
        },
        grant,
        AbortSignal.timeout(4_000),
      )
    return { live, readOn }
  }

  it('signs the persona in on the fork alone, once, and first on a sibling of the same S_0', async t => {
    const { live, readOn } = await openRun(t)
    const [fork, sibling] = [await startUniverse(t, 'sessions'), await startUniverse(t, 'sessions')]
    for (let hop = 0; hop < 2; hop += 1) {
      const read = await readOn('fork-1', fork)
      assert.deepEqual(
        [read.status, read.forkSession],
        [200, { kind: 'fork_local_login', forkId: 'fork-1', personaHandle: 'alice' }],
        read.body,
      )
    }
    assert.deepEqual(fork.linesOf(), [
      'GET /api/me 401',
      'POST /login 200',
      'GET /api/me 200',
      'GET /api/me 200',
    ])
    assert.equal((await readOn('fork-2', sibling)).status, 200)
    assert.deepEqual(sibling.linesOf(), ['POST /login 200', 'GET /api/me 200'])
    assert.deepEqual(live.seen, [], 'the live target was sent nothing')
    assert.deepEqual([...live.kv], [ALICE], 'the live session is as it was')
  })
})

describe('a clone that lost the session and answers signed-out pages', () => {
  const RUN = 'run-fork-carry'
  const PAGE = 'GET /home 200'

  /** What the role-denial ledger reads: session loss is never a role denial. */
  const readsAsSessionLoss = (res: BrokerExchangeResult) =>
    sessionExpiredOf(res, res.respHeaders, res.body, null)

  /** `app-a`: `/home` greets the account or offers a sign-in, both `200`; `/api/items` needs a session. */
  async function startSoft(t: TestContext, sessions: readonly string[]) {
    const held = new Set(sessions)
    const seen: string[] = []
    const state = {
      loginDown: false,
      logoutTo: null as string | null,
      bounceTo: null as string | null,
      savedTo: null as string | null,
      /** How the app refuses a visitor its data; one that answers `403` serves `/` to everybody. */
      refusal: 401 as 401 | 403,
    }
    const { origin } = await listenDisposable(t, (req, res) => {
      req.resume()
      req.on('end', () => {
        const signedIn = held.has(req.headers.authorization?.replace('Bearer ', '') ?? '')
        const line = `${req.method} ${req.url}`
        const answer = (): [number, unknown] => {
          if (line === 'POST /login') {
            if (state.loginDown) return [503, { error: 'unavailable' }]
            const token = `signed.alice.login${held.size + 1}`
            held.add(token)
            return [200, { token }]
          }
          if (line === 'POST /logout') {
            held.clear()
            return [state.logoutTo === null ? 200 : 302, { ok: true }]
          }
          if (!signedIn && req.method === 'POST' && state.bounceTo !== null)
            return [302, { error: 'sign in' }]
          if (line === 'POST /save' && state.savedTo !== null) return [302, { ok: true }]
          if (line === 'POST /forbidden') return [403, { error: 'forbidden' }]
          if (req.url === '/home') return [200, signedIn ? PROFILE : { welcome: 'visitor' }]
          if (req.url === '/about') return [200, { about: 'app-a' }]
          if (req.url === '/' && state.refusal === 403) return [200, { welcome: 'anybody' }]
          if (!signedIn || req.url === '/admin')
            return [state.refusal, { error: state.refusal === 403 ? 'forbidden' : 'unauthorized' }]
          return [200, { items: [] }]
        }
        const [status, body] = answer()
        seen.push(`${line} ${status}`)
        const to = line === 'POST /logout' ? state.logoutTo : (state.savedTo ?? state.bounceTo)
        const location = status === 302 && to !== null ? { location: to } : {}
        res
          .writeHead(status, { 'content-type': 'application/json', ...location })
          .end(JSON.stringify(body))
      })
    })
    return { origin, seen, state }
  }

  async function openRun(
    t: TestContext,
    persona: {
      readonly login: 'replayable' | 'static'
      readonly verifyPath?: string
      readonly loginPath?: string
      readonly secret?: string
    },
  ) {
    const secret = persona.secret ?? ALICE
    const live = await startSoft(t, [secret])
    const alice = {
      ...{ id: 'persona-alice', handle: 'alice', roleLabel: 'member:tenant-a' },
      ...{ originAllowlist: [live.origin], authKind: 'login', headerName: 'Authorization' },
      ...{ secret, canaryMarkers: [] },
      session: { headerType: 'bearer', value: secret, adapterUsed: 'static' },
      ...(persona.verifyPath ? { loginConfig: { verifyPath: persona.verifyPath } } : {}),
      ...(persona.loginPath
        ? { loginConfig: { loginUrl: `${live.origin}${persona.loginPath}` } }
        : {}),
    } as unknown as ResolvedPersona
    const grant: Grant = {
      ...{ origin: live.origin, tier: 3, allowLocalLab: true, maxRpsPerOrigin: 1_000 },
      personas: new Map([['alice', alice]]),
      canRead: origin => origin === live.origin,
      audit: () => undefined,
      isStateChangeApproved: () => ({ kind: 'approved' as const }),
    }
    const events: { kind: string; detail: unknown }[] = []
    const broker = new SealedRunBroker({
      resolve: async () => [{ address: '127.0.0.1', family: 4 }],
      storage: {
        insertSecondOrderCanary: () => assert.fail('no canary'),
        event: (_run, kind, _message, detail) => void events.push({ kind, detail }),
      },
      mintIsolatedSession: async ({ universe }) => {
        if (persona.login === 'static') return STATIC_CREDENTIAL
        assert.equal(universe.kind, 'fork')
        if (universe.kind !== 'fork') return STATIC_CREDENTIAL
        const res = await fetch(`${universe.dial.loopbackOrigin}/login`, { method: 'POST' })
        if (!res.ok) throw new Error(`login answered ${res.status}`)
        return mintedLogin({ headers: { Authorization: `Bearer ${(await res.json()).token}` } })
      },
    })
    const alerts: string[] = []
    const board = new SwarmBoard()
    const post = board.postSystemAlert.bind(board)
    board.postSystemAlert = (author, text) => {
      alerts.push(text)
      return post(author, text)
    }
    const notes = bindPersonaAuthNotes({ runId: RUN } as MinimalSwarmRuntime, board, () => {})
    t.after(async () => {
      notes.unbind()
      broker.disposeRun(RUN)
      await broker.closeTransport()
    })
    const send = (
      forkId: string,
      { origin }: { readonly origin: string },
      pathAndQuery = '/home',
      extras: Partial<Omit<BrokerHttpRequest, 'egress'>> = {},
    ) =>
      broker.executeHttp(
        {
          ...{ origin: live.origin, method: 'GET', pathAndQuery, persona: 'alice' },
          ...{ runId: RUN, assignmentId: 'a1', session: 'jar-r1' },
          ...{ hopCustody: 'host_choreography', egress: { plane: 'script_http', roundId: null } },
          forkDial: {
            ...{ forkId, templateId: null, loopbackOrigin: origin },
            ...{ canonicalOrigin: live.origin, s0Epoch: 's0-a' },
          },
          ...extras,
        },
        grant,
        AbortSignal.timeout(4_000),
      )
    const carries = () =>
      events
        .filter(e => e.kind === 'broker.fork_session.carry_settled')
        .map(({ detail }) => {
          const { status, reason } = detail as { status: string; reason: string | null }
          return reason === null ? status : `${status}:${reason}`
        })
    return { live, send, carries, alerts }
  }

  it('lost, replayable login: signs in on the fork alone, and a sibling signs in first', async t => {
    const { live, send, carries, alerts } = await openRun(t, {
      ...{ login: 'replayable', verifyPath: '/home' },
    })
    const [fork, sibling] = [await startSoft(t, []), await startSoft(t, [])]
    for (let hop = 0; hop < 2; hop += 1) {
      const read = await send('fork-1', fork)
      assert.deepEqual(JSON.parse(read.body), PROFILE)
      assert.equal(read.forkSession?.kind, 'fork_local_login')
      assert.equal(read.evidenceInvalid, undefined)
    }
    // The hop, its page signed out, one login, then the hop again and the next one.
    assert.deepEqual(fork.seen, [PAGE, PAGE, 'POST /login 200', PAGE, PAGE])
    await send('fork-2', sibling)
    assert.deepEqual(sibling.seen, ['POST /login 200', PAGE])
    assert.deepEqual(carries(), ['lost:signed_out_differential'])
    assert.deepEqual(alerts, [], 'a session the host replaced is no news')
    assert.deepEqual(live.seen, [], 'the live target was sent nothing')
  })

  it('a refused page on a fork that holds the session signs no sibling in', async t => {
    const { send, carries } = await openRun(t, { login: 'replayable', verifyPath: '/home' })
    const [fork, sibling] = [await startSoft(t, [ALICE]), await startSoft(t, [ALICE])]
    await send('fork-1', fork)
    assert.deepEqual(carries(), ['carried'])
    await send('fork-1', fork, '/admin') // 401 for everybody
    await send('fork-2', sibling)
    assert.deepEqual(sibling.seen, [PAGE])
  })

  it('no sign-in page known: a page refused after the login too signs no sibling in', async t => {
    const { send, carries } = await openRun(t, { login: 'replayable' })
    const [fork, sibling] = [await startSoft(t, [ALICE]), await startSoft(t, [ALICE])]
    assert.equal((await send('fork-1', fork, '/admin')).status, 401)
    assert.deepEqual(fork.seen, ['GET /admin 401', 'POST /login 200', 'GET /admin 401'])
    await send('fork-2', sibling)
    assert.deepEqual(sibling.seen, [PAGE])
    assert.ok(!carries().some(c => c.startsWith('lost')), carries().join())
  })

  it('a session one fork ended by itself signs no sibling in', async t => {
    const { send } = await openRun(t, { login: 'replayable' })
    const [fork, sibling] = [await startSoft(t, [ALICE]), await startSoft(t, [ALICE])]
    await send('fork-1', fork, '/logout', { method: 'POST', body: 'x=1' })
    assert.equal((await send('fork-1', fork, '/api/items')).status, 200)
    await send('fork-2', sibling)
    assert.deepEqual(sibling.seen, [PAGE])
  })

  it('TP twin: a login that failed once is tried again, and its siblings sign in first', async t => {
    const { send, alerts } = await openRun(t, { login: 'replayable', verifyPath: '/home' })
    const [fork, sibling, next] = [
      await startSoft(t, []),
      await startSoft(t, []),
      await startSoft(t, []),
    ]
    fork.state.loginDown = true
    assert.equal((await send('fork-1', fork)).evidenceInvalid, 'stale_generation')
    const read = await send('fork-2', sibling)
    assert.deepEqual([read.evidenceInvalid, JSON.parse(read.body)], [undefined, PROFILE])
    await send('fork-3', next)
    assert.deepEqual(next.seen, ['POST /login 200', PAGE])
    assert.match(alerts.at(-1) ?? '', /it signs in on each fork/)
  })

  it('lost, static persona: every fork answer is tagged and the agents are told once', async t => {
    const { live, send, carries, alerts } = await openRun(t, {
      ...{ login: 'static', verifyPath: '/home' },
    })
    const fork = await startSoft(t, [])
    const paths = ['/home', '/about', '/api/items'] as const
    for (const path of paths)
      assert.equal((await send('fork-1', fork, path)).evidenceInvalid, 'stale_generation', path)
    const written = await send('fork-1', fork, '/home', { method: 'POST', body: 'x=1' })
    assert.equal(written.evidenceInvalid, 'stale_generation')
    assert.deepEqual(carries(), [
      'lost:signed_out_differential',
      'lost:unisolatable_static_persona',
    ])
    assert.equal(alerts.length, 1, alerts.join('\n'))
    assert.match(alerts[0]!, /persona=alice status=lost reason=unisolatable_static_persona/)
    assert.deepEqual(live.seen, [])
  })

  it('lost, static persona: an answer to its token alone is tagged once the loss is known, and says nothing about it', async t => {
    const { send, carries } = await openRun(t, { login: 'static', verifyPath: '/home' })
    const alone = { hostTokenAlone: true } as const
    const fork = await startSoft(t, [])
    assert.equal((await send('fork-1', fork, '/home', alone)).evidenceInvalid, undefined)
    assert.deepEqual(carries(), [], 'the token alone is no copy of the session')
    assert.equal((await send('fork-1', fork)).evidenceInvalid, 'stale_generation')
    const settled = carries()
    assert.equal((await send('fork-1', fork, '/home', alone)).evidenceInvalid, 'stale_generation')
    assert.deepEqual(carries(), settled)
    // TP twin: on a fork that holds the session the same answer stays evidence.
    const holds = await startSoft(t, [ALICE])
    await send('fork-2', holds)
    const read = await send('fork-2', holds, '/home', alone)
    assert.deepEqual([read.evidenceInvalid, JSON.parse(read.body)], [undefined, PROFILE])
  })

  for (const hostCrossSite of ['subresource', 'navigation', 'post_navigation'] as const)
    it(`lost, static persona: a request from another site (${hostCrossSite}) that carries its whole login settles it too`, async t => {
      const { send, carries } = await openRun(t, { login: 'static', verifyPath: '/home' })
      const read = await send('fork-1', await startSoft(t, []), '/home', { hostCrossSite })
      assert.equal(read.evidenceInvalid, 'stale_generation')
      assert.equal(carries().at(-1), 'lost:unisolatable_static_persona')
      const next = await openRun(t, { login: 'static', verifyPath: '/home' })
      const held = await next.send('fork-2', await startSoft(t, [ALICE]), '/home', {
        hostCrossSite,
      })
      assert.deepEqual([held.evidenceInvalid, next.carries()], [undefined, ['carried']])
    })

  it('no sign-in page known: a refusal nobody else is spared is session doubt, and no loss', async t => {
    const { send, carries, alerts } = await openRun(t, { login: 'static' })
    const denied = await send('fork-1', await startSoft(t, []), '/api/items')
    assert.deepEqual([denied.status, denied.sessionDoubt], [401, true])
    assert.equal(readsAsSessionLoss(denied), true, 'it denies no role')
    assert.deepEqual([carries(), alerts], [['undecided'], []])
  })

  it('lost, login down: tagged as a failed fork login', async t => {
    const { send, carries, alerts } = await openRun(t, {
      ...{ login: 'replayable', verifyPath: '/home' },
    })
    const fork = await startSoft(t, [])
    fork.state.loginDown = true
    assert.equal((await send('fork-1', fork)).evidenceInvalid, 'stale_generation')
    assert.deepEqual(carries(), ['lost:signed_out_differential', 'lost:fork_login_failed'])
    assert.match(alerts.join(), /reason=fork_login_failed/)
  })

  it('TP twin: a session its own fork ended is no lost one, and the next fork still decides', async t => {
    const { send, carries, alerts } = await openRun(t, { login: 'static', verifyPath: '/home' })
    const fork = await startSoft(t, [ALICE])
    await send('fork-1', fork, '/logout', { method: 'POST', body: 'x=1' })
    const revoked = await send('fork-1', fork, '/api/items')
    assert.deepEqual([revoked.status, revoked.evidenceInvalid], [401, undefined])
    assert.deepEqual([carries(), alerts], [['undecided'], []])
    await send('fork-2', await startSoft(t, [ALICE]))
    assert.deepEqual(carries(), ['undecided', 'carried'])
  })

  for (const [name, ride] of [
    ['from another site', { hostCrossSite: 'subresource' }],
    ['with the token alone', { hostTokenAlone: true }],
  ] as const)
    it(`TP twin: a sign-out ${name} is its own fork's, and a sibling still decides`, async t => {
      const { send, carries, alerts } = await openRun(t, { login: 'static', verifyPath: '/home' })
      const fork = await startSoft(t, [ALICE])
      await send('fork-1', fork, '/logout', { method: 'POST', body: 'x=1', ...ride })
      assert.equal(fork.seen[0], 'POST /logout 200')
      const revoked = await send('fork-1', fork, '/api/items')
      assert.deepEqual([revoked.status, revoked.evidenceInvalid], [401, undefined])
      const served = await send('fork-2', await startSoft(t, [ALICE]), '/api/items')
      assert.deepEqual([served.status, served.evidenceInvalid], [200, undefined])
      assert.deepEqual([carries().at(-1), alerts], ['carried', []])
      assert.ok(!carries().some(c => c.startsWith('lost')), carries().join())
    })

  for (const logoutTo of ['/', '/login'])
    it(`TP twin: a sign-out redirected to ${logoutTo} is its own fork's, and a sibling stays evidence`, async t => {
      const { send, carries, alerts } = await openRun(t, { login: 'static', loginPath: '/login' })
      const [fork, sibling] = [await startSoft(t, [ALICE]), await startSoft(t, [ALICE])]
      fork.state.logoutTo = logoutTo
      await send('fork-1', fork, '/logout', { method: 'POST', body: 'x=1' })
      assert.equal(fork.seen[0], 'POST /logout 302')
      const revoked = await send('fork-1', fork, '/api/items')
      assert.deepEqual([revoked.status, revoked.evidenceInvalid], [401, undefined])
      const served = await send('fork-2', sibling, '/api/items')
      assert.deepEqual([served.status, served.evidenceInvalid], [200, undefined])
      assert.deepEqual([carries(), alerts], [['undecided'], []])
    })

  for (const [name, refused] of [
    ['no write', null],
    ['a write refused 401', '/api/items'],
    ['a write refused 403', '/forbidden'],
  ] as const)
    it(`clean twin: after ${name}, a 401 on a clone without the session is lost for its siblings`, async t => {
      const { send, carries, alerts } = await openRun(t, { login: 'static', verifyPath: '/home' })
      const fork = await startSoft(t, [])
      if (refused) await send('fork-1', fork, refused, { method: 'POST', body: 'x=1' })
      const denied = await send('fork-1', fork, '/api/items')
      assert.deepEqual([denied.status, denied.evidenceInvalid], [401, 'stale_generation'])
      const next = await send('fork-2', await startSoft(t, []), '/api/items')
      assert.deepEqual([next.status, next.evidenceInvalid], [401, 'stale_generation'])
      assert.equal(carries().at(-1), 'lost:unisolatable_static_persona')
      assert.equal(alerts.length, 1, alerts.join('\n'))
    })

  for (const bounceTo of ['/', '/login'])
    it(`clean twin: a write a clone without the session redirects to ${bounceTo} denies no role later`, async t => {
      const { send, carries } = await openRun(t, { login: 'static', loginPath: '/login' })
      const [fork, sibling] = [await startSoft(t, []), await startSoft(t, [ALICE])]
      fork.state.bounceTo = bounceTo
      assert.equal((await send('fork-1', fork, '/about')).evidenceInvalid, undefined)
      const write = { method: 'POST', body: 'x=1' } as const
      await send('fork-1', fork, '/api/items', write)
      assert.ok(fork.seen.includes('POST /api/items 302'), fork.seen.join())
      for (let hop = 0; hop < 2; hop += 1) {
        const denied = await send('fork-1', fork, '/api/items')
        assert.deepEqual([denied.status, readsAsSessionLoss(denied)], [401, true])
      }
      assert.ok(!carries().some(c => c.startsWith('lost')), 'the doubt is that of one fork alone')
      const served = await send('fork-2', sibling, '/api/items')
      assert.deepEqual([served.status, served.evidenceInvalid], [200, undefined])
    })

  for (const logoutTo of ['/', '/login'])
    it(`TP twin: a page served before a sign-out redirected to ${logoutTo} proves the session was held`, async t => {
      const { send, carries, alerts } = await openRun(t, { login: 'static', loginPath: '/login' })
      const fork = await startSoft(t, [ALICE])
      fork.state.logoutTo = logoutTo
      assert.equal((await send('fork-1', fork, '/api/items')).status, 200)
      await send('fork-1', fork, '/logout', { method: 'POST', body: 'x=1' })
      const revoked = await send('fork-1', fork, '/api/items')
      assert.deepEqual([revoked.status, revoked.evidenceInvalid], [401, undefined])
      assert.equal(readsAsSessionLoss(revoked), false, 'the refusal stays a denial candidate')
      assert.deepEqual([carries().at(-1), alerts], ['carried', []])
    })

  for (const to of ['/', '/login']) {
    it(`clean twin: a 403 after a write redirected to ${to} denies no role on a clone without the session`, async t => {
      const { send, carries } = await openRun(t, { login: 'static', loginPath: '/login' })
      const [fork, sibling] = [await startSoft(t, []), await startSoft(t, [ALICE])]
      Object.assign(fork.state, { bounceTo: to, refusal: 403 })
      Object.assign(sibling.state, { refusal: 403 })
      await send('fork-1', fork, '/settings', { method: 'POST', body: 'x=1' })
      assert.equal(fork.seen[0], 'POST /settings 302')
      for (let hop = 0; hop < 2; hop += 1) {
        const denied = await send('fork-1', fork, '/api/items')
        assert.deepEqual([denied.status, denied.sessionDoubt], [403, true])
        assert.equal(readsAsSessionLoss(denied), true)
      }
      assert.ok(!carries().some(c => c.startsWith('lost')), 'the doubt is that of one fork alone')
      const served = await send('fork-2', sibling, '/api/items')
      assert.deepEqual(
        [served.status, served.evidenceInvalid, served.sessionDoubt],
        [200, undefined, undefined],
      )
    })

    it(`TP twin: a 403 after a sign-out redirected to ${to} counts when the page was served before`, async t => {
      const { send, carries, alerts } = await openRun(t, { login: 'static', loginPath: '/login' })
      const fork = await startSoft(t, [ALICE])
      Object.assign(fork.state, { logoutTo: to, refusal: 403 })
      assert.equal((await send('fork-1', fork, '/api/items')).status, 200)
      await send('fork-1', fork, '/logout', { method: 'POST', body: 'x=1' })
      if (to === '/') assert.ok(fork.seen.includes('GET / 200'), 'the redirect was followed')
      const revoked = await send('fork-1', fork, '/api/items')
      assert.deepEqual(
        [revoked.status, revoked.evidenceInvalid, revoked.sessionDoubt],
        [403, undefined, undefined],
      )
      assert.equal(readsAsSessionLoss(revoked), false, 'the refusal stays a denial candidate')
      assert.deepEqual([carries().at(-1), alerts], ['carried', []])
    })
  }

  it('TP twin: a page served after an ordinary redirected write proves the session for a later 403', async t => {
    const { send, carries } = await openRun(t, { login: 'static', loginPath: '/login' })
    const fork = await startSoft(t, [ALICE])
    Object.assign(fork.state, { savedTo: '/', refusal: 403 })
    await send('fork-1', fork, '/save', { method: 'POST', body: 'x=1' })
    assert.deepEqual(fork.seen, ['POST /save 302', 'GET / 200'])
    assert.equal((await send('fork-1', fork, '/api/items')).status, 200)
    const denied = await send('fork-1', fork, '/admin')
    assert.deepEqual([denied.status, denied.sessionDoubt], [403, undefined])
    assert.equal(carries().at(-1), 'carried')
  })

  /** A prove round of `alice` on one fork, through the real seam and broker; `record` returns the round's own record. */
  async function openForkRound(t: TestContext, sessions: readonly string[]) {
    const live = await startSoft(t, [ALICE])
    const fork = await startSoft(t, sessions)
    const rt = await createSeamScanRuntime({
      target: live.origin,
      personas: {
        alice: { headers: { authorization: `Bearer ${ALICE}` }, tenant: 't1', role: 'member' },
      },
    })
    t.after(() => rt.dispose())
    const { seam, run } = rt.cell
    assert.ok(seam.v9Transport)
    const st = createTestSeamBridgeState(run.id, seam)
    const { proveSend } = createSeamSend(st, new Set(['alice']), () => {}, seam.v9Transport)
    const forkDial = {
      ...{ forkId: 'fork-1', templateId: null, loopbackOrigin: fork.origin },
      ...{ canonicalOrigin: live.origin, s0Epoch: 's0-a' },
    }
    const core = buildProveHostCore({
      ...proveHostTestPorts(),
      ...{ runId: run.id, targetOrigin: live.origin },
      send: (persona, req, ...rest) => proveSend(persona, { ...req, forkDial }, ...rest),
      personas: attestedPersonas([
        { id: 'alice', tenant: 't1', role: 'member', authenticated: true, routingHeaders: {} },
      ]),
    })
    const { state } = openRoundSandbox(
      core,
      1,
      1,
      { args: {} },
      new Set(),
      new Map(),
      [],
      PROOF_ROUND_IO,
      null,
    )
    const record = async (request: ProveHttpRequest) =>
      dispatchPreparedExchange(
        core,
        state,
        await prepareExchange(core, state, 'alice', request, false),
      )
    return { live, fork, record }
  }

  type RoundRecord = Awaited<ReturnType<Awaited<ReturnType<typeof openForkRound>>['record']>>

  /** How the round settles `refused` beside a same-tenant privileged control that opened the operation. */
  const settledAs = (refused: RoundRecord) => {
    /** What `app-a` answers a visitor it serves: never the body of the refusal the exchange is copied from. */
    const served = (json: unknown) => ({
      ...{ status: 200, responseBody: JSON.stringify(json), responseJson: json },
    })
    const opened = { ...refused, ...served({ items: [] }) }
    const privControl = { ...opened, exchangeId: 'ex-lead', actorPersona: 'lead' }
    // The same credential is served a later page: alone, that would make a `401` a decision.
    const later = { ...refused, exchangeId: 'ex-later', seq: refused.seq + 1 }
    const page = { ...later, ...served({ about: 'app-a' }), path: '/about', pathAndQuery: '/about' }
    const exchanges = [refused, privControl, page]
    return {
      access: accessDecisionOf(refused, exchanges),
      refusal: rbacRefusalOf(refused, privControl, 'any').kind,
      tenantWide: isTenantWideDenial({
        ...{ probe: refused, privControl, exchanges, mutationMarker: undefined },
      }),
    }
  }

  for (const refusal of [403, 401] as const)
    it(`clean twin: the round keeps the doubt of a ${refusal}, and settles it as no denial`, async t => {
      const { live, fork, record } = await openForkRound(t, [])
      Object.assign(fork.state, { bounceTo: '/login', refusal })
      const write = await record({ url: '/settings', method: 'POST', json: {} })
      assert.deepEqual([write.status, write.sessionDoubt], [302, undefined])
      const denied = await record({ url: '/api/items' })
      assert.deepEqual([denied.status, denied.sessionDoubt], [refusal, true])
      assert.deepEqual(settledAs(denied), {
        ...{ access: 'unobserved', refusal: 'not_denial', tenantWide: false },
      })
      assert.deepEqual(live.seen, [], 'the live target was sent nothing')
    })

  it('TP twin: a 403 after a redirected write settles as the denial once a page proved the session', async t => {
    const { fork, record } = await openForkRound(t, [ALICE])
    Object.assign(fork.state, { savedTo: '/', refusal: 403 })
    assert.equal((await record({ url: '/save', method: 'POST', json: {} })).status, 302)
    assert.equal((await record({ url: '/api/items' })).status, 200)
    const denied = await record({ url: '/admin' })
    assert.deepEqual([denied.status, denied.sessionDoubt], [403, undefined])
    assert.deepEqual(settledAs(denied), {
      ...{ access: 'observed', refusal: 'denial', tenantWide: true },
    })
  })

  for (const login of ['replayable', 'static'] as const)
    it(`carried (${login}): compared once, no login, and every answer stays evidence`, async t => {
      const { live, send, carries, alerts } = await openRun(t, { login, verifyPath: '/home' })
      const fork = await startSoft(t, [ALICE])
      for (const path of ['/home', '/api/items', '/about']) {
        const read = await send('fork-1', fork, path)
        assert.deepEqual([read.status, read.evidenceInvalid], [200, undefined], path)
        assert.equal(read.forkSession?.kind, 's0_immutable_vault')
      }
      assert.deepEqual(carries(), ['carried'])
      assert.ok(!fork.seen.includes('POST /login 200'))
      assert.deepEqual([live.seen, alerts], [[], []])
    })

  it('TP twin: a refusal of a static persona whose session the fork holds stays evidence', async t => {
    const { send, carries } = await openRun(t, { login: 'static' })
    const fork = await startSoft(t, [ALICE])
    await send('fork-1', fork, '/home')
    const denied = await send('fork-1', fork, '/admin')
    assert.deepEqual([denied.status, denied.evidenceInvalid], [401, undefined])
    assert.deepEqual(carries(), ['undecided', 'carried'], 'the page visited before proves it')
  })

  it('TP twin: a page that proves the session ends the doubt one refusal left', async t => {
    const { send, carries, alerts } = await openRun(t, { login: 'static' })
    const fork = await startSoft(t, [ALICE])
    const sessionTags = async (path: string) => {
      const { evidenceInvalid, sessionDoubt } = await send('fork-1', fork, path)
      return [evidenceInvalid, sessionDoubt]
    }
    assert.deepEqual(await sessionTags('/admin'), [undefined, true])
    assert.deepEqual(await sessionTags('/home'), [undefined, undefined])
    assert.deepEqual(await sessionTags('/admin'), [undefined, undefined])
    assert.deepEqual([carries(), alerts], [['undecided', 'carried'], []])
  })

  for (const [name, probe] of [
    ['mutated', { authMutation: { kind: 'alg_none' } }],
    ['caller-set', { headers: { 'x-api-key': 'caller-set-key-0001' } }],
  ] as const satisfies readonly (readonly [string, Partial<BrokerHttpRequest>])[])
    it(`TP twin: a ${name} credential is judged by its own answer, not by the lost session`, async t => {
      const secret = [{ alg: 'HS256' }, { sub: 'alice' }]
        .map(part => Buffer.from(JSON.stringify(part)).toString('base64url'))
        .concat('c2lnbmF0dXJl')
        .join('.')
      const { send } = await openRun(t, { login: 'static', verifyPath: '/home', secret })
      const fork = await startSoft(t, [])
      assert.equal((await send('fork-1', fork)).evidenceInvalid, 'stale_generation')
      assert.equal((await send('fork-1', fork, '/home', probe)).evidenceInvalid, undefined)
    })

  it('reads back exactly the status it recorded, per `S_0`, persona and run', async () => {
    const latches = new ForkLoginLatches()
    const key: ForkCarryKey = {
      ...{ runId: RUN, s0Epoch: 's0-a', personaHandle: 'alice', forkId: 'fork-1' },
    }
    const lost = { kind: 'lost', reason: 'unisolatable_static_persona' } as const
    assert.deepEqual(latches.carryOf(key), { kind: 'undecided' })
    assert.deepEqual(latches.settleCarry(key, lost), { prior: null, status: lost })
    assert.deepEqual(latches.carryOf({ ...key, forkId: 'fork-2' }), lost)
    assert.equal(latches.settleCarry(key, { kind: 'undecided' }), null)
    assert.deepEqual(latches.carryOf({ ...key, personaHandle: 'bob' }), { kind: 'undecided' })
    const unattested = { ...key, s0Epoch: null }
    latches.settleCarry(unattested, lost)
    assert.deepEqual(latches.carryOf({ ...unattested, forkId: 'fork-2' }), { kind: 'undecided' })
    // Concurrent hops wait for the one comparison instead of asking twice.
    let asked = 0
    const ask = async () => {
      asked += 1
      return { kind: 'carried' } as const
    }
    await Promise.all([latches.checkOnce(key, 'p', ask), latches.checkOnce(key, 'p', ask)])
    assert.deepEqual([asked, latches.carryOf(key)], [1, { kind: 'carried' }])
    latches.disposeRun(RUN)
    assert.deepEqual(latches.carryOf(key), { kind: 'undecided' })
  })
})

/** The revocation, then the revoked token on the surface it opened (`/api/me`) and on one that shows it is revoked. */
const REVOKE_AND_REPLAY = `
await kovo.probe(() => kovo.user('alice').fetch('/logout', { method: 'POST', json: {} }), {
  observe: async () => {
    const me = await kovo.user('alice').fetch('/api/me')
    await kovo.user('alice').fetch('/api/settings')
    return me
  },
  params: { revocationKind: 'logout' },
})`

describe('a deny list held only in the RAM of a sibling', () => {
  /** A run whose live target revoked alice's token before any fork; every fork starts with an empty deny list. */
  async function revokedOnLive(t: TestContext, holds: RamHolds) {
    const live = await startUniverse(t, holds)
    assert.equal((await fetch(`${live.origin}/logout`, as(ALICE, 'POST'))).status, 200)
    live.seen.length = 0
    const forks: Universe[] = []
    const fork = async <N extends ForkNeed>(_signal: AbortSignal, _purpose: string, _need: N) => {
      const universe = await startUniverse(t, holds)
      forks.push(universe)
      const forked = {
        ...{ forkId: `kovo_fork_${String(forks.length).padStart(16, '0')}` },
        ...{ origin: universe.origin, fsSentinel: { kind: 'not_armed' } },
        ...{ ...FRESH_FORK_POD, ...FORK_IDLE, dbSnapshots: NO_FORK_DB, entropy: OWN_BOOT },
        dispose: async () => undefined,
      } satisfies ProveForkUniverse
      return { kind: 'forked' as const, fork: forked as ForkServing<N, typeof forked> }
    }
    const forkUniverse: ProveForkUniversePort = {
      kind: 'bound',
      port: { forkability: forkableAtS0, fork },
    }
    const rt = await createSeamScanRuntime({
      target: live.origin,
      personas: {
        alice: {
          headers: { authorization: `Bearer ${ALICE}` },
          tenant: 'tenant-a',
          role: 'member',
        },
      },
      forkUniverse,
    })
    t.after(() => rt.dispose())
    const prove = () =>
      rt.kernel.runProofScript({
        ...{ oracle: 'temporal_revocation', mode: 'same_surface_reuse' },
        ...{ args: { revocationKind: 'logout' }, script: REVOKE_AND_REPLAY },
      })
    return { live, forks, prove }
  }

  it('clean twin: the token works again on a fresh fork, and nothing is confirmed', async t => {
    const { live, forks, prove } = await revokedOnLive(t, 'deny_list')
    assert.equal((await fetch(`${live.origin}/api/me`, as(ALICE))).status, 401)
    live.seen.length = 0
    const out = await prove()
    assert.equal(out.confirmed, false, JSON.stringify(out))
    const [first] = forks
    assert.ok(first, 'the proof ran on a fork')
    assert.equal(first.linesOf()[0], 'GET /api/me 200', 'the fork never heard of the revocation')
    const revokedAt = first.linesOf().indexOf('POST /logout 200')
    assert.ok(revokedAt > 0, first.linesOf().join())
    const replays = first.seen.slice(revokedAt + 1).filter(({ token }) => token === ALICE)
    assert.ok(replays.length > 0, 'the token was replayed on the fork that revoked it')
    assert.ok(replays.every(({ status }) => status === 401))
    assert.deepEqual(live.seen, [], 'no round reached the live target')
  })

  it('vulnerable twin: a fork that serves the token it revoked itself confirms', async t => {
    const { live, forks, prove } = await revokedOnLive(t, 'ignored_deny_list')
    const out = await prove()
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.ok(forks.length > 0, 'the proof ran on a fork')
    assert.deepEqual(live.seen, [])
  })

  it('a round that revoked on the live target and replayed on a fork is exchange_off_fork', () => {
    const forkId = 'fork-1'
    const fork = {
      ...{ forkId, origin: 'http://127.0.0.1:4101', dbSnapshots: NO_FORK_DB },
      ...{ ...FRESH_FORK_POD, ...FORK_IDLE, fsSentinel: { kind: 'not_armed' } },
      dispose: async () => undefined,
    } satisfies ProveForkUniverse
    const session = { kind: 's0_immutable_vault', forkId, personaHandle: 'alice' } as const
    const round = (onFork: readonly string[]): ForkIsolationFacts => ({
      ...{ round: 1, mints: new Map(), oobMints: [] },
      fork: {
        universe: settlingForkLedger(fork, 'http://127.0.0.1:4201', 's0-a').universe,
        boot: 'by_need',
        scopes: onFork.map(exchangeId => ({
          ...{ exchangeId, forkId, s0Epoch: null },
          ...{ role: 'probe', session },
        })),
      },
      exchanges: [{ exchangeId: 'revocation' }, { exchangeId: 'replay' }],
      hostClock: {
        byId: new Map([
          ['revocation', { sentOrder: 1, doneOrder: 2 }],
          ['replay', { sentOrder: 3, doneOrder: 4 }],
        ]),
      },
    })
    assert.equal(sealForkIsolationAttestation(round(['revocation', 'replay'])).kind, 'attested')
    assert.deepEqual(sealForkIsolationAttestation(round(['replay'])), {
      ...{ kind: 'refused', reason: 'exchange_off_fork', exchangeId: 'revocation' },
    })
  })
})
