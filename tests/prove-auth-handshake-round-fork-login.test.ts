/**
 * `user.loginAs` and the round's universe (pmr-1107f97a1944, pmr-617745246af2): a persona login no fork can serve (mailed link or code, sign-in
 * provider, captured browser session, a step on another origin) runs on the live target, never as a rejected login of the
 * round's fork. Used first it pins the round live; after an auto-fork it refuses with zero logins and the runner replays
 * the round live once. Twins of a target attested unforkable already run live, so it signs in there. A login the fork serves still signs in to the round's fork. The seam vault, prove host and round
 * runner are real; the broker mint, the container checkout and the target are scripted. Hermetic, `$0`, <5s.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import type { RuntimeHttpRequest } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { seamCredentialVaultPort } from '../src/server/engine/coding-swarm/seam-credential-vault.ts'
import type { V9ProveRoundBroker } from '../src/server/engine/index.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { NO_FORK_DB, FRESH_FORK_POD, FORK_IDLE } from './helpers/fork-db-ports.ts'
import { forkableAtS0, refusedAtS0 } from './helpers/forkable-at-s0.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const ORIGIN = 'http://127.0.0.1:41931'
const FORK_ORIGIN = 'http://127.0.0.1:41932'
const OTHER = 'http://127.0.0.1:41933'
const FORM = { adapter: 'browser_session', email: 'alice@lab.example' } as const

type LoginConfig = NonNullable<ResolvedPersona['loginConfig']>

const UNSERVED: Readonly<Record<string, LoginConfig>> = {
  'mailed link': { ...FORM, signInVia: 'mail-link' },
  'mailed code': { ...FORM, signInVia: 'mail-code' },
  'registered sign-in provider': { ...FORM, idpOrigins: ['https://idp.example'] },
  'lab sign-in provider': { ...FORM, signInVia: 'sso' },
  'captured browser session': { adapter: 'browser_session', verifyPath: '/me' },
  'login URL on another origin': { ...FORM, adapter: 'json', loginUrl: `${OTHER}/login` },
  'liveness read on another origin': { ...FORM, verifyPath: '/me', verifyOrigin: OTHER },
}

const SERVED: Readonly<Record<string, LoginConfig>> = {
  'password form': { ...FORM, loginUrl: `${ORIGIN}/login`, verifyPath: '/me' },
  'JSON login': { ...FORM, adapter: 'json', idpOrigins: ['https://idp.example'] },
}

function lab(loginConfig: LoginConfig, target: 'forkable' | 'unforkable' = 'forkable') {
  /** The universe of every upstream login and of every target hop, in order. */
  const logins: string[] = []
  const hops: string[] = []
  /** Every target hop as `METHOD /path`, in order. */
  const sent: string[] = []
  const counters = new Map<string, number>()
  const unused = (): never => assert.fail('the vault drives only mintRoundPersonaLogin')
  const broker: V9ProveRoundBroker['broker'] = {
    runtime: liveHostRuntime,
    mintRoundPersonaLogin: async ({ forkDial }) => {
      logins.push(forkDial === null ? 'live' : 'fork')
      return { kind: 'minted', headers: { cookie: `sid=fork-login-session-${logins.length}` } }
    },
    ...{ acquireQuiesceHold: unused, releaseQuiesceLease: unused, quiesceHoldDeadline: unused },
    ...{ renewQuiesceHold: unused },
    ...{ yieldQuiesceLease: unused, releaseRoundSessionJar: unused, quiesceTelemetry: unused },
    ...{ snapshotQuiesceLease: unused, registerRedeemedTokenDigests: unused },
    ...{ bindRedeemedBearer: unused },
    ...{ openSessionEndingRound: unused, addressesSharedPrincipal: unused },
    ...{ verifyRoundSessions: unused },
  }
  const alice: ResolvedPersona = {
    ...{ id: 'alice', handle: 'alice', roleLabel: 'member', originAllowlist: [ORIGIN] },
    ...{ authKind: 'login', headerName: null, loginConfig, secret: 'pw', canaryMarkers: [] },
  }
  const seam: Parameters<typeof seamCredentialVaultPort>[0] = {
    onEvent: null,
    swarmRuntime: { personas: new Map([['alice', alice]]), persistSwarmLead: unused },
    v9ProveRoundBroker: { workerId: 'fork-login', broker },
  }
  let forks = 0
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'fork-login',
    targetOrigin: ORIGIN,
    credentialVault: seamCredentialVaultPort(seam, 'fork-login', [ORIGIN], () => {}),
    personas: attestedPersonas([
      { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    forkUniverse: {
      kind: 'bound',
      port: {
        forkability: target === 'forkable' ? forkableAtS0 : refusedAtS0('fork_peers_unreachable'),
        fork: async () => {
          if (target === 'unforkable')
            return { kind: 'unavailable', reason: 'fork_peers_unreachable' }
          const fork = {
            forkId: `kovo_fork_${String(++forks).padStart(16, '0')}`,
            ...{ origin: FORK_ORIGIN, dbSnapshots: NO_FORK_DB, ...FRESH_FORK_POD },
            ...{ ...FORK_IDLE, fsSentinel: { kind: 'not_armed' } as const },
            dispose: async () => {},
          }
          return { kind: 'forked', fork }
        },
      },
    },
    send: async (_persona: string, req: RuntimeHttpRequest) => {
      hops.push(req.forkDial === undefined ? 'live' : 'fork')
      sent.push(`${req.method} ${new URL(req.url).pathname}`)
      return { status: 200, headers: {}, body: '{}' }
    },
    onCounter: (name, n = 1) => void counters.set(name, (counters.get(name) ?? 0) + n),
  })
  const prove = (script: string) =>
    host.runProofScript({ oracle: 'tenancy_canary', mode: 'read', timeoutMs: 4_000, script })
  const proveTwins = () =>
    host.runProofScript({ oracle: 'serial_twin_race', timeoutMs: 4_000, script: TWINS })
  const replays = () => counters.get('coding_prove.fork.prove_auto_canonical_replay') ?? 0
  const liveTwins = () => counters.get('coding_prove.prove.twins.race') ?? 0
  return { host, prove, proveTwins, logins, hops, sent, replays, liveTwins, forks: () => forks }
}

const LOGIN = 'const fresh = await kovo.users.anon.loginAs(kovo.users.owner)'
const LOGIN_FIRST = `${LOGIN}; await fresh.fetch('/notes/1')`
const HOP_FIRST = `await kovo.users.owner.fetch('/notes/1'); ${LOGIN}`
/** Every twin's setup signs in its own session, then creates its fresh state with it. */
const TWINS = `
  await kovo.setup(async () => {
    ${LOGIN}
    const code = kovo.mint('mutationCanary')
    await fresh.fetch('/coupons', { method: 'POST', json: { code } })
    return { fresh, code }
  })
  await kovo.probe(({ fresh, code }) => kovo.sync([1, 2].map(() => () => fresh.fetch('/redeem', { method: 'POST', json: { code } }))), {
    observe: ({ fresh }) => fresh.fetch('/balance'),
    params: { statePath: '/balance' },
  })`

describe('user.loginAs of a persona no lab fork can sign in', () => {
  for (const [name, config] of Object.entries(UNSERVED)) {
    it(`${name}: signed in first, the proof round stays on the live target`, async () => {
      const l = lab(config)
      await l.prove(LOGIN_FIRST)
      assert.deepEqual([...new Set(l.logins)], ['live'])
      assert.deepEqual([...new Set(l.hops)], ['live'])
      assert.equal(l.forks(), 0)
    })

    it(`${name}: after a forked hop, the round is replayed live and signs in there`, async () => {
      const l = lab(config)
      await l.prove(HOP_FIRST)
      assert.ok(l.replays() >= 1)
      assert.equal(l.hops[0], 'fork')
      assert.deepEqual([...new Set(l.logins)], ['live'], 'the fork never saw a login attempt')
    })
  }

  it('an explore round signs it in live, and names the split when its fork is already dialed', async () => {
    const l = lab(UNSERVED['mailed link']!)
    const first = await l.host.runExploreScript({ script: LOGIN })
    assert.equal(first.ok, true, JSON.stringify(first))
    assert.deepEqual(l.logins, ['live'])
    const later = await l.host.runExploreScript({ script: HOP_FIRST })
    assert.match(JSON.stringify(later), /fork_scope_unsupported/)
    assert.deepEqual(l.logins, ['live'], 'the refused login reached no universe')
  })

  it('inside an explicit kovo.fork it refuses and is never replayed live', async () => {
    const l = lab(UNSERVED['mailed link']!)
    const out = await l.prove(`await kovo.fork(async () => { ${HOP_FIRST} })`)
    assert.equal(out.reasonCode, 'fork_scope_unsupported', JSON.stringify(out))
    assert.equal(l.replays(), 0)
    assert.deepEqual(l.logins, [])
  })
})

describe('user.loginAs in the setup of a twins scope', () => {
  for (const [name, config] of Object.entries({ ...UNSERVED, ...SERVED }))
    it(`${name}: twins of an unforkable target sign in on the live target they run on`, async () => {
      const l = lab(config, 'unforkable')
      const out = await l.proveTwins()
      assert.notEqual(out.reasonCode, 'fork_scope_unsupported', JSON.stringify(out))
      assert.ok(l.liveTwins() >= 1, JSON.stringify(out))
      // The script's own setup, then one more run of it per twin.
      assert.equal(l.logins.length, 3 * l.liveTwins(), JSON.stringify(out))
      assert.deepEqual([...new Set(l.logins)], ['live'])
      assert.deepEqual([...new Set(l.hops)], ['live'])
      assert.equal(l.replays(), 0)
    })

  it('a race whose setup needs a login no fork serves is refused before any twin runs', async () => {
    const l = lab(UNSERVED['mailed link']!)
    const out = await l.proveTwins()
    assert.equal(out.reasonCode, 'fork_unavailable', JSON.stringify(out))
    assert.match(out.hint ?? '', /race twins run only on their own forks/)
    assert.equal(l.liveTwins(), 0)
    // The setup itself signed in live, created its coupon and was read back; no twin repeated it, nothing was redeemed.
    assert.deepEqual([l.logins, l.sent], [['live'], ['POST /coupons', 'GET /balance']])
  })
})

describe('user.loginAs of a persona a lab fork can sign in', () => {
  for (const [name, config] of Object.entries(SERVED))
    for (const script of [LOGIN_FIRST, HOP_FIRST])
      it(`${name}, ${script === LOGIN_FIRST ? 'login' : 'hop'} first: signs in to the round's fork`, async () => {
        const l = lab(config)
        await l.prove(script)
        assert.deepEqual([...new Set(l.logins)], ['fork'])
        assert.deepEqual([...new Set(l.hops)], ['fork'])
        assert.equal(l.replays(), 0)
      })
})
