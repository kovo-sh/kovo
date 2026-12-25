/**
 * `user.loginAs` on a forkable lab (pmr-1107f97a1944): a persona login no fork can serve (mailed link or code, sign-in
 * provider, captured browser session, a step on another origin) runs on the live target, never as a rejected login of the
 * round's fork. Used first it pins the round live; after an auto-fork it refuses with zero logins and the runner replays
 * the round live once. A login the fork serves still signs in to the round's fork. The seam vault, prove host and round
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
import { NO_FORK_DB, NO_WARM_RESET, FORK_ALIVE } from './helpers/fork-db-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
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

function lab(loginConfig: LoginConfig) {
  /** The universe of every upstream login and of every target hop, in order. */
  const logins: string[] = []
  const hops: string[] = []
  const counters = new Map<string, number>()
  const unused = (): never => assert.fail('the vault drives only mintRoundPersonaLogin')
  const broker: V9ProveRoundBroker['broker'] = {
    runtime: liveHostRuntime,
    mintRoundPersonaLogin: async ({ forkDial }) => {
      logins.push(forkDial === null ? 'live' : 'fork')
      return { kind: 'minted', headers: { cookie: `sid=fork-login-session-${logins.length}` } }
    },
    ...{ acquireQuiesceHold: unused, releaseQuiesceLease: unused, quiesceHoldDeadline: unused },
    ...{ yieldQuiesceLease: unused, releaseRoundSessionJar: unused, quiesceTelemetry: unused },
    ...{ snapshotQuiesceLease: unused, registerRedeemedTokenDigests: unused },
    ...{ openSessionEndingRound: unused, addressesSharedPrincipal: unused },
  }
  const alice: ResolvedPersona = {
    ...{ id: 'alice', handle: 'alice', roleLabel: 'member', originAllowlist: [ORIGIN] },
    ...{ authKind: 'login', headerName: null, loginConfig, secret: 'pw', canaryMarkers: [] },
  }
  const seam: Parameters<typeof seamCredentialVaultPort>[0] = {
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
        forkability: forkableAtS0,
        fork: async () => ({
          kind: 'forked',
          fork: {
            forkId: `kovo_fork_${String(++forks).padStart(16, '0')}`,
            ...{ origin: FORK_ORIGIN, dbSnapshots: NO_FORK_DB, warmReset: NO_WARM_RESET },
            ...{ isAlive: FORK_ALIVE, fsSentinel: { kind: 'not_mounted' } },
            dispose: async () => {},
          },
        }),
      },
    },
    send: async (_persona: string, req: RuntimeHttpRequest) => {
      hops.push(req.forkDial === undefined ? 'live' : 'fork')
      return { status: 200, headers: {}, body: '{}' }
    },
    onCounter: (name, n = 1) => void counters.set(name, (counters.get(name) ?? 0) + n),
  })
  const prove = (script: string) =>
    host.runProofScript({ oracle: 'tenancy_canary', mode: 'read', timeoutMs: 4_000, script })
  const replays = () => counters.get('coding_prove.fork.prove_auto_canonical_replay') ?? 0
  return { host, prove, logins, hops, replays, forks: () => forks }
}

const LOGIN = 'const fresh = await kovo.users.anon.loginAs(kovo.users.owner)'
const LOGIN_FIRST = `${LOGIN}; await fresh.fetch('/notes/1')`
const HOP_FIRST = `await kovo.users.owner.fetch('/notes/1'); ${LOGIN}`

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
