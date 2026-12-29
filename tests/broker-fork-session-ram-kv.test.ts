/**
 * Rung-1 (<5s, $0): a target that keeps state only in the RAM of a key-value sibling. No freeze copies it, so a fork of the
 * run's `S_0` starts without it. The real broker, prove host and kernel run over one 127.0.0.1 server per universe; the
 * lab's fork checkout (the container boundary) is the one scripted edge.
 *   (1) sessions held in RAM: the fork knows nobody, so `runForkSessionSentinel` signs the persona in on that fork alone,
 *       and a sibling fork of the same `S_0` signs in before its first hop; the live store is asked for nothing;
 *   (2) a deny list held in RAM: a token revoked on the live target works again on a fresh fork. That is the fork's
 *       missing RAM and no flaw: a proof revokes and replays on one fork, so the clean twin stays `confirmed: false`,
 *       while the twin that ignores its deny list confirms the same way.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import type { ForkNeed, ForkServing } from '../src/server/core/ports/fork-entropy.ts'
import {
  sealForkIsolationAttestation,
  type ForkIsolationFacts,
} from '../src/server/verify/coding-prove/prove-fork-isolation.ts'
import { forkHopDialOf } from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import {
  NO_ROLE_DENIAL_WITNESSES,
  type ProveForkUniverse,
  type ProveForkUniversePort,
} from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { OriginStateEpochLedger } from '../src/server/verify/coding-prove/prove-origin-state-epoch.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { FORK_IDLE, FRESH_FORK_POD, NO_FORK_DB, OWN_BOOT } from './helpers/fork-db-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { mintedLogin } from './helpers/isolated-mint.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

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
        universe: {
          ...{ kind: 'fork_settling', entry: 'auto', fork, installedAt: 0 },
          dial: forkHopDialOf('probe', fork, 'http://127.0.0.1:4201', 's0-a'),
          roles: { witnesses: NO_ROLE_DENIAL_WITNESSES, close: () => undefined },
          epochs: new OriginStateEpochLedger(() => undefined),
        },
        boot: 'by_need',
        scopes: onFork.map(exchangeId => ({ exchangeId, forkId, role: 'probe', session })),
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
