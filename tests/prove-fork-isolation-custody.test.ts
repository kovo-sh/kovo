/**
 * Fork session custody (<5s, `$0`): the real `RequestBroker`, prove host and round sandbox over one 127.0.0.1 server per
 * universe. The lab's fork checkout (the container boundary) is the one scripted edge.
 *   (1) the pre-run vault is immutable: a fork hop rides the credential frozen at the run's first hop, and a live
 *       re-login never reaches a fork: that persona signs in on the fork instead, once per fork;
 *   (2) a hop is attested by what it sent: a cookie inherited from a live jar, a caller credential or a live credential
 *       whose fork login failed reads `unattested`;
 *   (3) `sealForkIsolationAttestation` refuses a round any fact of which is missing or names another fork.
 * Synthetic names only.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import type { HttpMethod } from '../src/domain.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { BrokerHttpRequest, Grant } from '../src/server/boundary/transport/broker.ts'
import type {
  ForkHopSession,
  RuntimeForkDial,
} from '../src/server/core/ports/kovo-scan-runtime-http.ts'
import { roundSessionBrokerHandle } from '../src/server/broker-session-isolation.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  sealForkIsolationAttestation,
  type ForkIsolationFacts,
} from '../src/server/verify/coding-prove/prove-fork-isolation.ts'
import {
  UNREAD_FORK_SESSION,
  newSharedRoundForkLedger,
} from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import type { ProveForkUniverse } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { bindRecordedEvidence } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import {
  On,
  type RoundUniverseState,
} from '../src/server/verify/coding-prove/prove-round-universe-machine.ts'
import { sendBrokerProveHop } from '../src/server/verify/replay/broker-prove-hop.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { FORK_IDLE, FRESH_FORK_POD, NO_FORK_DB } from './helpers/fork-db-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { mintedLogin } from './helpers/isolated-mint.ts'
import { settlingForkLedger } from './helpers/round-universes.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const HANDLES = ['alice', 'bob'] as const
type Handle = (typeof HANDLES)[number]
const RUN = 'run-fork-custody'
const S0_TOKEN = { alice: 's0-alice-41c7d09ab2', bob: 's0-bob-93f1e6c054' } as const
const signal = () => AbortSignal.timeout(4_000)

/** One copy of the app: bearer sessions, a login, owner-only notes, and `/theme`, which sets a cookie. */
async function serveCopy(t: Pick<TestContext, 'after'>, name: string) {
  const sessions = new Map<string, Handle>(HANDLES.map(h => [S0_TOKEN[h], h]))
  const seen: { path: string; token: string | null; cookie: string | null }[] = []
  const state = { loginDown: false }
  const { origin } = await listenDisposable(t, (req, res) => {
    req.resume()
    req.on('end', () => {
      const path = req.url ?? '/'
      const token = req.headers.authorization?.replace('Bearer ', '') ?? null
      seen.push({ path, token, cookie: req.headers.cookie ?? null })
      const send = (status: number, body: unknown, headers: Record<string, string> = {}) =>
        void res
          .writeHead(status, { 'content-type': 'application/json', ...headers })
          .end(JSON.stringify(body))
      const login = /^\/login\/(alice|bob)$/.exec(path)?.[1] as Handle | undefined
      if (login !== undefined) {
        if (state.loginDown) return send(503, { error: 'unavailable' })
        const minted = `${name}-${login}-${sessions.size}-5b8e20c7d1`
        sessions.set(minted, login)
        return send(200, { token: minted })
      }
      const who = token === null ? undefined : sessions.get(token)
      if (who === undefined) return send(401, { error: 'unauthorized' })
      if (path === '/theme') return send(200, { ok: true }, { 'set-cookie': 'theme=dark; Path=/' })
      const note = /^\/notes\/(\w+)$/.exec(path)?.[1]
      return note === who ? send(200, { note: who }) : send(404, { error: 'not_found' })
    })
  })
  return { origin, sessions, seen, state }
}

const personaOf = (handle: Handle, origin: string): ResolvedPersona =>
  ({
    ...{ id: `persona-${handle}`, handle, roleLabel: `member:tenant-${handle}` },
    ...{ originAllowlist: [origin], authKind: 'header', headerName: 'Authorization' },
    ...{ secret: S0_TOKEN[handle], canaryMarkers: [] },
    session: { headerType: 'bearer', value: S0_TOKEN[handle], adapterUsed: 'static' },
  }) as ResolvedPersona

/** A run over the live copy and a broker whose persona logins are real HTTP logins on the universe they name. */
async function openRun(t: Pick<TestContext, 'after'>) {
  const [live, fork] = [await serveCopy(t, 'live'), await serveCopy(t, 'fork')]
  const personas = new Map<string, ResolvedPersona>(
    HANDLES.map(h => [h, personaOf(h, live.origin)]),
  )
  const broker = new SealedRunBroker({
    resolve: async () => [{ address: '127.0.0.1', family: 4 }],
    mintIsolatedSession: async ({ personaHandle, universe }) => {
      const at = universe.kind === 'fork' ? universe.dial.loopbackOrigin : live.origin
      const res = await fetch(`${at}/login/${personaHandle}`)
      if (!res.ok) throw new Error(`login answered ${res.status}`)
      const { token } = (await res.json()) as { token: string }
      return mintedLogin({ headers: { Authorization: `Bearer ${token}` } })
    },
  })
  t.after(async () => {
    broker.disposeRun(RUN)
    await broker.closeTransport()
  })
  const grant: Grant = {
    ...{ origin: live.origin, tier: 3, allowLocalLab: true, maxRpsPerOrigin: 1_000, personas },
    canRead: o => o === live.origin,
    audit: () => undefined,
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
  }
  const dialOf = (forkId: string): RuntimeForkDial => ({
    ...{ forkId, loopbackOrigin: fork.origin, canonicalOrigin: live.origin, s0Epoch: 's0-a' },
    templateId: null,
  })
  const send = (
    persona: Handle | null,
    path: string,
    forkDial: RuntimeForkDial | null,
    extras: Partial<Omit<BrokerHttpRequest, 'egress'>> = {},
  ) =>
    broker.executeHttp(
      {
        ...{ origin: live.origin, method: 'GET', pathAndQuery: path, runId: RUN },
        ...{ hopCustody: 'host_choreography', assignmentId: 'a1', session: 'jar-r1' },
        egress: { plane: 'script_http', roundId: null },
        ...(persona === null ? {} : { persona }),
        ...(forkDial === null ? {} : { forkDial }),
        ...extras,
      },
      grant,
      signal(),
    )
  /** The live run logs `handle` in again: its shared credential is a new one. */
  const relogin = (handle: Handle): string => {
    const token = `live-${handle}-relogin-77aa01`
    live.sessions.set(token, handle)
    const persona = personas.get(handle)!
    persona.secret = token
    persona.session = { ...persona.session!, value: token }
    return token
  }
  const logins = () => fork.seen.filter(s => s.path.startsWith('/login/')).length
  return { live, fork, personas, broker, grant, dialOf, send, relogin, logins }
}

describe('the pre-run vault', () => {
  it('rides a fork as frozen, and a live re-login signs in on each fork instead of following it there', async t => {
    const r = await openRun(t)
    // An anonymous hop opens the run: the vault holds both personas from here on.
    await r.send(null, '/notes/alice', null)
    const before = await r.send('alice', '/notes/alice', r.dialOf('fork-1'))
    assert.deepEqual(
      [before.status, before.forkSession],
      [200, { kind: 's0_immutable_vault', forkId: 'fork-1', personaHandle: 'alice' }],
    )
    assert.equal(r.fork.seen.at(-1)?.token, S0_TOKEN.alice)

    const relogged = r.relogin('alice')
    for (const forkId of ['fork-2', 'fork-2', 'fork-3']) {
      const res = await r.send('alice', '/notes/alice', r.dialOf(forkId))
      assert.deepEqual(
        [res.status, res.forkSession],
        [200, { kind: 'fork_local_login', forkId, personaHandle: 'alice' }],
      )
    }
    assert.equal(r.logins(), 2, 'one login per fork')
    assert.ok(!r.fork.seen.some(s => s.token === relogged), 'the live credential reached no fork')
    // Bob never re-logged in: still the vault's. The live run itself rides its own current credential, unread here.
    const bob = await r.send('bob', '/notes/bob', r.dialOf('fork-2'))
    assert.equal(bob.forkSession?.kind, 's0_immutable_vault')
    const onLive = await r.send('alice', '/notes/alice', null)
    assert.deepEqual([onLive.status, onLive.forkSession], [200, undefined])
    assert.equal(r.live.seen.at(-1)?.token, relogged)
  })

  it('attests nothing when the fork login fails, and asks for it once', async t => {
    const r = await openRun(t)
    await r.send(null, '/notes/alice', null)
    r.relogin('alice')
    r.fork.state.loginDown = true
    const dial = r.dialOf('fork-1')
    const first = await r.send('alice', '/notes/alice', dial, { disableAutoReauth: false })
    assert.deepEqual(first.forkSession, { kind: 'unattested', reason: 'live_credential' })
    const asked = r.logins()
    r.fork.sessions.set(
      r.live.sessions.size > 2 ? [...r.live.sessions.keys()].at(-1)! : '',
      'alice',
    )
    const second = await r.send('alice', '/notes/alice', dial)
    assert.deepEqual(second.forkSession, { kind: 'unattested', reason: 'live_credential' })
    assert.equal(r.logins(), asked, 'the vault never asks a fork twice')
  })

  it('a disposed run holds no vault: the next run of that id freezes its own', async t => {
    const r = await openRun(t)
    await r.send(null, '/notes/alice', null)
    const relogged = r.relogin('alice')
    r.broker.disposeRun(RUN)
    r.fork.sessions.set(relogged, 'alice')
    const res = await r.send('alice', '/notes/alice', r.dialOf('fork-1'))
    assert.equal(res.forkSession?.kind, 's0_immutable_vault')
    assert.equal(r.fork.seen.at(-1)?.token, relogged)
  })
})

describe('a hop is attested by what it sent', () => {
  it('a cookie inherited from the live jar is leakage until the fork itself sets it', async t => {
    const r = await openRun(t)
    await r.send('alice', '/theme', null)
    const dial = r.dialOf('fork-1')
    const leaked = await r.send('alice', '/theme', dial)
    assert.match(r.fork.seen.at(-1)?.cookie ?? '', /theme=dark/)
    assert.deepEqual(leaked.forkSession, { kind: 'unattested', reason: 'live_jar_cookie' })
    const own = await r.send('alice', '/notes/alice', dial)
    assert.match(r.fork.seen.at(-1)?.cookie ?? '', /theme=dark/)
    assert.equal(own.forkSession?.kind, 's0_immutable_vault')
  })

  it('a cookie the fork set itself keeps its custody; an anonymous hop is read as one', async t => {
    const r = await openRun(t)
    const dial = r.dialOf('fork-1')
    await r.send('alice', '/theme', dial)
    const own = await r.send('alice', '/notes/alice', dial)
    assert.equal(own.forkSession?.kind, 's0_immutable_vault')
    const anon = await r.send(null, '/notes/alice', dial)
    assert.deepEqual(anon.forkSession, { kind: 'anonymous', forkId: 'fork-1' })
  })
})

// ===== The seal =====

const ORIGIN = 'http://127.0.0.1:4201'
const FORK = 'fork-1'
const vault = (forkId = FORK): ForkHopSession => ({
  ...{ kind: 's0_immutable_vault', forkId, personaHandle: 'alice' },
})
const login = (forkId = FORK): ForkHopSession => ({
  ...{ kind: 'fork_local_login', forkId, personaHandle: 'bob' },
})
const anonymous: ForkHopSession = { kind: 'anonymous', forkId: FORK }

const freshFork = {
  ...{ forkId: FORK, origin: 'http://127.0.0.1:4101', dbSnapshots: NO_FORK_DB },
  ...{ ...FRESH_FORK_POD, ...FORK_IDLE, fsSentinel: { kind: 'not_armed' } },
  dispose: async () => undefined,
} satisfies ProveForkUniverse

const onFork = (
  s0Epoch: string | null = 's0-a',
  installedAt = 0,
  fork: ProveForkUniverse = freshFork,
): RoundUniverseState => settlingForkLedger(fork, ORIGIN, s0Epoch, installedAt).universe

/** A settled round whose exchange `x<i>` rode `sessions[i]`, spanning host ticks `2i+1` to `2i+2`. */
function roundOf(
  sessions: readonly ForkHopSession[],
  universe: RoundUniverseState = onFork(),
): ForkIsolationFacts {
  const ids = sessions.map((_, i) => `x${i}`)
  return {
    ...{ round: 1, mints: new Map(), oobMints: [] },
    fork: {
      ...{ universe, boot: 'by_need' },
      scopes: ids.map((exchangeId, i) => ({
        ...{ exchangeId, forkId: FORK, s0Epoch: null },
        ...{ role: 'probe', session: sessions[i]! },
      })),
    },
    exchanges: ids.map(exchangeId => ({ exchangeId })),
    hostClock: {
      byId: new Map(ids.map((id, i) => [id, { sentOrder: 2 * i + 1, doneOrder: 2 * i + 2 }])),
    },
  }
}

const refusalOf = (round: ForkIsolationFacts) => {
  const sealed = sealForkIsolationAttestation(round)
  return sealed.kind === 'refused' ? [sealed.reason, sealed.exchangeId] : sealed
}

describe('sealForkIsolationAttestation', () => {
  it('attests a round whose every exchange rode the vault, a login of its own fork, or no session', () => {
    const attested = (custody: string, exchangeIds: readonly string[]) => ({
      ...{ kind: 'attested', forkId: FORK, s0Epoch: 's0-a', heapEpoch: 0 },
      ...{ sessionCustody: custody, exchangeIds },
    })
    const sealed = sealForkIsolationAttestation(roundOf([vault(), anonymous]))
    assert.deepEqual(sealed, attested('s0_immutable_vault', ['x0', 'x1']))
    assert.ok(Object.isFrozen(sealed))
    assert.deepEqual(
      sealForkIsolationAttestation(roundOf([vault(), login()])),
      attested('fork_local_login', ['x0', 'x1']),
    )
    assert.deepEqual(
      sealForkIsolationAttestation(roundOf([anonymous])),
      attested('anonymous_only', ['x0']),
    )
  })

  it('refuses a session of another fork, whichever arm carried it', () => {
    for (const leaked of [vault('fork-2'), login('fork-2'), { ...anonymous, forkId: 'fork-2' }])
      assert.deepEqual(refusalOf(roundOf([vault(), leaked, vault()])), ['cross_fork_session', 'x1'])
  })

  it('refuses every session the broker could not attest', () => {
    for (const reason of ['live_credential', 'live_jar_cookie', 'caller_credential'] as const)
      assert.deepEqual(refusalOf(roundOf([vault(), { kind: 'unattested', reason }])), [
        reason,
        'x1',
      ])
    assert.deepEqual(refusalOf(roundOf([UNREAD_FORK_SESSION])), ['channel_unread', 'x0'])
    assert.deepEqual(refusalOf(roundOf([])), ['no_persona_session', null])
  })

  it('refuses an exchange off the fork: live, on a sibling, twice, or unknown to the round', () => {
    const base = roundOf([vault(), vault()])
    const [x0, x1] = base.fork.scopes
    const scoped = (scopes: typeof base.fork.scopes) => ({
      ...base,
      fork: { ...base.fork, scopes },
    })
    assert.deepEqual(refusalOf(scoped([x0!])), ['exchange_off_fork', 'x1'])
    const sibling = scoped([x0!, { ...x1!, forkId: 'fork-2' }])
    assert.deepEqual(refusalOf(sibling), ['exchange_off_fork', 'x1'])
    assert.deepEqual(refusalOf(scoped([x0!, x1!, x1!])), ['exchange_off_fork', 'x1'])
    const unknown = scoped([x0!, x1!, { ...x1!, exchangeId: 'y' }])
    assert.deepEqual(refusalOf(unknown), ['exchange_off_fork', 'y'])
  })

  it('refuses an exchange outside the host-order window of its fork', () => {
    const base = roundOf([vault()])
    for (const span of [
      undefined,
      { sentOrder: null, doneOrder: null },
      { sentOrder: 1, doneOrder: null },
      { sentOrder: 2, doneOrder: 2 },
      { sentOrder: 3, doneOrder: 2 },
    ]) {
      const byId = new Map(span === undefined ? [] : [['x0', span]])
      const round = { ...base, hostClock: { byId } }
      assert.deepEqual(refusalOf(round), ['exchange_outside_window', 'x0'])
    }
    // Sent at the very tick the fork was installed on, or before it.
    for (const installedAt of [1, 2])
      assert.deepEqual(refusalOf(roundOf([vault()], onFork('s0-a', installedAt))), [
        'exchange_outside_window',
        'x0',
      ])
  })

  it('refuses a round on no proof fork, an unread `S_0` and a fork that served before', () => {
    const { ScopeOpened, ScopeClosed, TwinsOnLive, DialedLive } = On
    for (const [kind, ...path] of [
      ['uncommitted'],
      ['live', DialedLive()],
      ['fork_scope', ScopeOpened()],
      ['twins_live', ScopeOpened(), TwinsOnLive()],
      ['fork_spent', ScopeOpened(), ScopeClosed()],
    ] as const) {
      const ledger = newSharedRoundForkLedger()
      for (const event of path) ledger.send(event)
      const { universe } = ledger
      assert.equal(universe.kind, kind)
      assert.deepEqual(refusalOf(roundOf([vault()], universe)), ['not_on_proof_fork', null])
    }
    assert.deepEqual(refusalOf(roundOf([vault()], onFork(null))), ['s0_epoch_unread', null])
  })
})

describe('the seal of a template clone', () => {
  const clone = {
    kind: 'template_clone',
    ...{ templateId: 'template-app-a', cloneId: FORK },
    vmgenidUuid: '6f1c0f52-9a51-4c1e-8d43-2b7a90c4e611',
  } as const
  const base = roundOf([vault(), login()], onFork('s0-a', 0, { ...freshFork, entropy: clone }))
  const refused = ['template_clone_entropy', null]

  it('attests a Round 1 that needs fresh state alone', () => {
    assert.equal(sealForkIsolationAttestation(base).kind, 'attested')
  })

  it('refuses every round that needs an independent boot', () => {
    assert.deepEqual(refusalOf({ ...base, round: 2 }), refused)
    const replay = { ...base, fork: { ...base.fork, boot: 'independent_only' as const } }
    assert.deepEqual(refusalOf(replay), refused)
    const mints = new Map([['h', { handle: 'h', kind: 'fsSentinel' as const, plaintext: 'p' }]])
    assert.deepEqual(refusalOf({ ...base, mints }), refused)
  })

  it('still refuses a session of a sibling clone', () => {
    const leaked = roundOf([vault(), login('fork-2')], base.fork.universe)
    assert.deepEqual(refusalOf(leaked), ['cross_fork_session', 'x1'])
  })
})

describe('a real proof round seals its fork', () => {
  /** The counters one proof round leaves, its hops sent by the run's own broker; `before` runs on the live target. */
  async function proofRound(
    t: TestContext,
    before: (r: Awaited<ReturnType<typeof openRun>>) => Promise<unknown>,
  ) {
    const r = await openRun(t)
    await before(r)
    const factLog = new HostFactLog()
    let seq = 0
    const recording = bindRecordedEvidence(factLog, async (actor, req, sent) => {
      const url = new URL(req.url)
      const brokerRequest: BrokerHttpRequest = {
        ...{ hopCustody: 'host_choreography', runId: RUN, assignmentId: 'a1' },
        egress: { plane: 'script_http', roundId: null },
        ...{ origin: url.origin, method: req.method.toUpperCase() as HttpMethod },
        ...{ pathAndQuery: `${url.pathname}${url.search}`, headers: { ...(req.headers ?? {}) } },
        ...(req.session === undefined ? {} : { session: roundSessionBrokerHandle(req.session) }),
        ...(actor === 'anonymous' ? {} : { persona: actor }),
        ...(req.forkDial ? { forkDial: req.forkDial } : {}),
      }
      return sendBrokerProveHop({
        ...{ factLog, scriptRequest: req, brokerRequest, grant: r.grant },
        exchangeIdOf: () => `fork-custody:x${++seq}`,
        execute: () => r.broker.executeHttp(brokerRequest, r.grant, sent),
        actorTenant: actor === 'anonymous' ? null : `tenant-${actor}`,
        onRecordedUnadmitted: () => undefined,
        onWireBodyRecorded: () => undefined,
      })
    })
    const counters = new Map<string, number>()
    const host = createCodingProveHost({
      ...proveHostTestPorts(recording.evidence),
      ...{ runId: RUN, targetOrigin: r.live.origin, send: recording.send },
      forkUniverse: {
        kind: 'bound',
        port: {
          forkability: forkableAtS0,
          fork: async () => ({
            kind: 'forked',
            fork: { ...freshFork, origin: r.fork.origin },
          }),
        },
      },
      personas: attestedPersonas(
        HANDLES.map(id => ({
          ...{ id, tenant: `tenant-${id}`, role: 'member', authenticated: true },
          routingHeaders: {},
        })),
      ),
      onCounter: (name, by = 1) => void counters.set(name, (counters.get(name) ?? 0) + by),
    })
    const script = `
      const url = '/notes/bob'
      await kovo.control(() => kovo.user('bob').fetch(url))
      await kovo.probe(() => kovo.user('alice').fetch(url))`
    const result = await host.runProofScript({ oracle: 'cross_tenant_read', script })
    const custody = [...counters.keys()].filter(k => /_bound$|isolation_refused/.test(k)).sort()
    return { r, result, custody: custody.filter(k => k.startsWith('coding_prove.fork.')) }
  }

  it('counts the vault custody of a clean round, which still confirms nothing', async t => {
    const { r, result, custody } = await proofRound(t, async () => undefined)
    assert.deepEqual(custody, ['coding_prove.fork.s0_immutable_vault_bound'])
    assert.equal(result.confirmed, false)
    assert.deepEqual(r.live.seen, [], 'the live target was sent nothing')
  })

  it('counts a fork login after a live re-login, and refuses a round that inherits a live cookie', async t => {
    const relogged = await proofRound(t, async r => {
      await r.send(null, '/notes/bob', null)
      r.relogin('bob')
    })
    assert.deepEqual(relogged.custody, ['coding_prove.fork.fork_local_login_bound'])
    const leaked = await proofRound(t, r => r.send('bob', '/theme', null, { session: undefined }))
    assert.deepEqual(leaked.custody, ['coding_prove.fork.isolation_refused.live_jar_cookie'])
  })
})
