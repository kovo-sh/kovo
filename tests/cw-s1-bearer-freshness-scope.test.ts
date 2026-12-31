/**
 * Which earlier exchange makes a `kovo.jar({ bearer })` token stale (`prove-auth-jar-bearer.ts`):
 *  - on one custody, over the real run broker, fact log and dispatch ledger: later readbacks, a sibling fork's own mint
 *    of the same token and responses cut after either mint keep it; anything that could show a standing key refuses it;
 *  - end to end, over live loopback forks: forks that mint the same token confirm an elevation, and a login serving the
 *    key the live target publishes never does.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import { roundSessionBrokerHandle } from '../src/server/boundary/auth/broker-session-keys.ts'
import type { RedeemedForkScope } from '../src/server/boundary/transport/broker-redeemed-tokens.ts'
import type { EgressUniverse } from '../src/server/core/ids/exchange-universe.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { JarBearerCustody } from '../src/server/verify/coding-prove/prove-auth-jar-bearer.ts'
import {
  CANONICAL_DIAL,
  forkHopDialOf,
} from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import { originDispatchLedgerOf } from '../src/server/verify/coding-prove/prove-origin-dispatch-ledger.ts'
import { forkUniverseOf } from './helpers/coupon-fork-lab.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { boundForkUniverse, independentForks, OWN_BOOT } from './helpers/fork-db-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import {
  proveHostTestPorts,
  TEST_PROVE_ORIGIN as ORIGIN,
  testProveHostCore,
} from './helpers/prove-host-test-ports.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const TOKEN = 'app-token-00112233445566'
const RUN_ID = 'run-bearer-freshness'

const LIVE: EgressUniverse = { kind: 'canonical' }
const forkOf = (forkId: string): EgressUniverse => ({ kind: 'fork', forkId })
const FORK_A = forkOf('kovo_fork_000000000000000a')
const FORK_B = forkOf('kovo_fork_000000000000000b')

interface Hop {
  readonly method?: string
  readonly path?: string
  readonly status?: number
  readonly request?: string
  readonly response?: string
  readonly headers?: Readonly<Record<string, string>>
}

const MINT: Hop = {
  ...{ method: 'POST', path: '/tokens', status: 201 },
  response: JSON.stringify({ access_token: TOKEN }),
}
const CONFIG_JS: Hop = { path: '/config.js', response: `apiToken = '${TOKEN}'` }
const LISTING: Hop = { path: '/tokens', response: JSON.stringify([{ token: TOKEN }]) }
const USE: Hop = { path: `/me?access_token=${TOKEN}`, response: '{"id":"a"}' }
const CUT: Hop = { path: '/app.js', response: 'const', headers: { 'x-kovo-truncated': '1' } }

/** The run broker, which a test may hand a vault secret of the run. */
class VaultBroker extends SealedRunBroker {
  holdSecret(value: string): void {
    this.registerSecret(RUN_ID, 'persona-a', value)
  }
}

/** One run: its fact log, its dispatch ledger and its broker's token custody. */
function openRun(t: TestContext) {
  const factLog = new HostFactLog()
  const ledger = originDispatchLedgerOf(factLog)
  const broker = new VaultBroker({
    resolve: async () => [{ address: '127.0.0.1', family: 4 }],
  })
  t.after(() => broker.closeTransport())
  const scope = (session: string, origin: string, forkScope: RedeemedForkScope) => ({
    ...{ runId: RUN_ID, round: roundSessionBrokerHandle(session), origin, forkScope },
  })
  const recordedIds = new Set<string>()
  const core = testProveHostCore({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    runId: RUN_ID,
    redeemedTokens: {
      kind: 'bound',
      register: (session, at, digests, forkScope) =>
        broker.registerRedeemedTokenDigests(scope(session, at, forkScope), digests),
      bindBearer: (session, at, token, forkScope) =>
        broker.bindRedeemedBearer(scope(session, at, forkScope), token),
    },
  })
  const record = (hop: Hop): { readonly exchangeId: string; readonly seq: number } => {
    const fact = factLog.recordExchange({
      ...{ exchangeId: `hop:x${recordedIds.size + 1}`, origin: ORIGIN },
      ...{ method: hop.method ?? 'GET', pathAndQuery: hop.path ?? '/', status: hop.status ?? 200 },
      ...{ responseHeaders: hop.headers ?? {}, rawResponseBody: hop.response ?? '' },
      ...(hop.request === undefined ? {} : { rawRequestBody: hop.request }),
    })
    recordedIds.add(fact.exchangeId)
    return fact
  }
  /** Send `hop` to `universe` now; the returned call lands its answer. */
  const send = (universe: EgressUniverse, hop: Hop) => {
    const dispatch = ledger.dispatch(ORIGIN, hop.method ?? 'GET', universe)
    dispatch.admitted()
    return () => {
      const fact = record(hop)
      dispatch.recorded(fact)
      return fact
    }
  }
  /** What a jar holds of the recorded `exchangeId`, a {@link MINT} answered by `universe`. */
  const settle = (universe: EgressUniverse, exchangeId: string): string => {
    const custody = new JarBearerCustody('jar-1', ['access_token'])
    custody.readAnswer(201, { headers: {}, body: MINT.response ?? '' })
    const dial =
      universe.kind === 'canonical'
        ? CANONICAL_DIAL
        : forkHopDialOf(
            'probe',
            { forkId: universe.forkId, origin: 'http://127.0.0.1:10', entropy: OWN_BOOT },
            ORIGIN,
            's0-epoch-1',
          )
    custody.settle(core, 'round-1', exchangeId, { resolvedUrl: new URL('/tokens', ORIGIN), dial })
    const outcome = custody.outcomeOf(exchangeId)
    assert.ok(outcome)
    return outcome.kind === 'minted' ? 'minted' : outcome.reason
  }
  return { broker, send, record, settle }
}
type Run = ReturnType<typeof openRun>

/** Settle a mint on fork B after `before` ran, with `after` between its answer and the jar reading it. */
function mintAfter(
  t: TestContext,
  before: (run: Run) => void,
  { mint = MINT, after = () => {} }: { mint?: Hop; after?: (run: Run) => void } = {},
): string {
  const run = openRun(t)
  before(run)
  const { exchangeId } = run.send(FORK_B, mint)()
  after(run)
  return run.settle(FORK_B, exchangeId)
}

const landed =
  (universe: EgressUniverse, ...hops: readonly Hop[]) =>
  (run: Run): void =>
    hops.forEach(hop => void run.send(universe, hop)())

describe('a fresh token stays fresh', () => {
  for (const [name, universe] of [
    ['the same fork', FORK_B],
    ['a sibling fork', FORK_A],
    ['the live target', LIVE],
  ] as const)
    it(`a later readback on ${name} lists it`, t => {
      assert.equal(
        mintAfter(t, () => {}, { after: landed(universe, LISTING) }),
        'minted',
      )
    })

  it('a sibling fork minted the same token, then used and listed it', t => {
    assert.equal(mintAfter(t, landed(FORK_A, MINT)), 'minted')
    assert.equal(mintAfter(t, landed(FORK_A, MINT, USE, LISTING, MINT)), 'minted')
  })

  it('a response of a sibling fork was cut after that fork minted the same token', t => {
    assert.equal(mintAfter(t, landed(FORK_A, MINT, CUT)), 'minted')
  })

  for (const [name, universe] of [
    ['the same fork', FORK_B],
    ['a sibling fork', FORK_A],
    ['the live target', LIVE],
  ] as const)
    it(`a later response of ${name} was cut`, t => {
      assert.equal(
        mintAfter(t, () => {}, { after: landed(universe, CUT) }),
        'minted',
      )
    })
})

describe('clean twins: a token that may be a standing key is refused', () => {
  const NOT_FRESH = 'minted_bearer_not_fresh'
  const cases: readonly (readonly [string, (run: Run) => void])[] = [
    ['the live target served it on a read', landed(LIVE, CONFIG_JS)],
    ['the live target minted it', landed(LIVE, MINT)],
    ['a sibling fork served it on a read', landed(FORK_A, CONFIG_JS)],
    ['a sibling fork served it on a read, then on a login', landed(FORK_A, CONFIG_JS, MINT)],
    ['a sibling fork request carried it before its mint', landed(FORK_A, USE, MINT)],
    [
      'a sibling fork only echoed it',
      landed(FORK_A, { ...MINT, request: JSON.stringify({ token: TOKEN }) }),
    ],
    ['a sibling fork refused with it', landed(FORK_A, { ...MINT, status: 403 })],
    ['a sibling fork answered a partial 206 with it', landed(FORK_A, { ...MINT, status: 206 })],
    [
      'one sibling fork minted it, another served it on a read',
      run => {
        landed(FORK_A, MINT)(run)
        landed(forkOf('kovo_fork_000000000000000c'), CONFIG_JS)(run)
      },
    ],
    [
      'a sibling fork read sent before its mint landed after it',
      run => {
        const read = run.send(FORK_A, CONFIG_JS)
        run.send(FORK_A, MINT)()
        read()
      },
    ],
    ['the same fork served it on a read', landed(FORK_B, CONFIG_JS)],
    ['the same fork minted it before', landed(FORK_B, MINT)],
    ['no dispatch attests where it was served', run => void run.record(CONFIG_JS)],
  ]
  for (const [name, before] of cases)
    it(name, t => {
      assert.equal(mintAfter(t, before), NOT_FRESH)
    })

  it('a live read in flight while the mint landed served it', t => {
    const run = openRun(t)
    const read = run.send(LIVE, CONFIG_JS)
    const { exchangeId } = run.send(FORK_B, MINT)()
    read()
    assert.equal(run.settle(FORK_B, exchangeId), NOT_FRESH)
  })

  it('an earlier response of the same fork, or of no attested copy, was cut', t => {
    assert.equal(mintAfter(t, landed(FORK_B, CUT)), 'minted_bearer_prefix_unread')
    assert.equal(
      mintAfter(t, run => void run.record(CUT)),
      'minted_bearer_prefix_unread',
    )
  })

  // pmr-af07befc3fbc: the key each login serves may stand past the cut, where a whole body refuses it as not fresh.
  const cutCases: readonly (readonly [string, (run: Run) => void])[] = [
    ['the live target', landed(LIVE, CUT)],
    ['a sibling fork that minted nothing', landed(FORK_A, CUT)],
    ['a sibling fork before its own mint', landed(FORK_A, CUT, MINT)],
    [
      'the live target, before a sibling fork minted the same token and used it',
      run => {
        landed(LIVE, CUT)(run)
        landed(FORK_A, MINT, USE)(run)
      },
    ],
    [
      'a sibling fork, sent before its own mint and landed after it',
      run => {
        const read = run.send(FORK_A, CUT)
        run.send(FORK_A, MINT)()
        read()
      },
    ],
    [
      'one sibling fork, after another one minted the same token',
      run => {
        landed(FORK_A, MINT)(run)
        landed(forkOf('kovo_fork_000000000000000c'), CUT)(run)
      },
    ],
  ]
  for (const [name, before] of cutCases)
    it(`an earlier response was cut on ${name}`, t => {
      assert.equal(mintAfter(t, before), 'minted_bearer_prefix_unread')
    })

  it('no dispatch attests where it was minted, or the mint is not recorded', t => {
    const run = openRun(t)
    const { exchangeId } = run.record(MINT)
    assert.equal(run.settle(FORK_B, exchangeId), 'minted_bearer_prefix_unread')
    assert.equal(run.settle(FORK_B, 'hop:x99'), 'minted_bearer_prefix_unread')
  })

  it('the minting request already carried it', t => {
    const mint = { ...MINT, request: JSON.stringify({ device: TOKEN }) }
    assert.equal(
      mintAfter(t, () => {}, { mint }),
      'minted_bearer_request_echo',
    )
  })

  it('it is a vault secret of the run', t => {
    const vault = (run: Run): void => run.broker.holdSecret(TOKEN)
    assert.equal(mintAfter(t, vault), 'minted_bearer_custody_refused')
  })
})

// ------------------------------------------------------------------ end to end, over live loopback forks

const VAULT = 'alice-vault-credential-7f3a'

/** One copy of the app. Every copy starts from one state, so each serves the same token for its first login. */
async function startCopy(t: Pick<TestContext, 'after'>, login: 'mints' | 'serves_public_key') {
  const live = new Set<string>()
  const paths: string[] = []
  let minted = 0
  const { origin } = await listenDisposable(t, (req, res) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const path = req.url ?? '/'
      paths.push(path)
      const send = (status: number, body: unknown, headers: Record<string, string> = {}): void => {
        res.writeHead(status, { 'content-type': 'application/json', ...headers })
        res.end(JSON.stringify(body))
      }
      if (path === '/config.js') return send(200, { apiToken: TOKEN })
      if (path === '/api/auth/login') {
        const body = JSON.parse(raw) as Record<string, string>
        if (body['email'] !== 'alice' || body['password'] !== VAULT)
          return send(401, { error: 'login' })
        if (body['otp'] !== undefined)
          return send(401, { error: 'invalid_factor' }, { otp: 'required; app' })
        const token =
          login === 'mints' ? `seeded-token-${String(++minted).padStart(8, '0')}` : TOKEN
        live.add(token)
        return send(200, { access_token: token })
      }
      const bearer = req.headers.authorization?.replace(/^Bearer /, '') ?? ''
      return bearer === VAULT || live.has(bearer)
        ? send(200, { id: 'alice', mfa: { enrolled: true } })
        : send(401, { error: 'unauthenticated' })
    })
  })
  return { origin, paths }
}

const ELEVATION = `await kovo.fork(async () => {
  const alice = kovo.users.all.find(u => u.id === 'alice')
  const creds = { email: 'alice', password: alice.secret('secret') }
  const login = (jar, json) => jar.fetch('/api/auth/login', { method: 'POST', json })
  const open = () => kovo.jar({ bearer: '/access_token' })
  await kovo.control('enrollmentWitness', () => alice.fetch('/api/user'))
  const wrongJar = open()
  await kovo.control('wrongFactor', () => login(wrongJar, { ...creds, otp: '000000' }))
  await kovo.control('wrongFactorReadback', () => wrongJar.fetch('/api/user'))
  await kovo.control('unauthControl', () => login(open(), {}))
  const jar = open()
  await kovo.probe(() => login(jar, creds), { observe: () => jar.fetch('/api/user') })
})`

/** Read `/config.js` on `readOn`, then prove the elevation with each round on a fork of its own. */
async function proveOnForks(
  t: TestContext,
  login: Parameters<typeof startCopy>[1],
  readOn: 'live_target' | 'sibling_fork',
) {
  const target = await startCopy(t, login)
  const forks: Awaited<ReturnType<typeof startCopy>>[] = []
  const rt = await createSeamScanRuntime({
    target: target.origin,
    personas: {
      alice: { headers: { authorization: `Bearer ${VAULT}` }, principalIdentifier: 'alice' },
    },
    forkUniverse: boundForkUniverse({
      forkability: forkableAtS0,
      prewarm: async () => ({ kind: 'ready' }),
      fork: independentForks(async () => {
        const copy = await startCopy(t, login)
        const forkId = `kovo_fork_${String(forks.push(copy)).padStart(16, '0')}`
        return { kind: 'forked', fork: forkUniverseOf(forkId, copy.origin, async () => {}) }
      }),
    }),
  })
  t.after(() => rt.dispose())
  if (readOn === 'live_target')
    await rt.broker.send('anonymous', {
      ...{ method: 'GET', url: '/config.js' },
      round: { kind: 'no_round', reason: 'test' },
    })
  else await rt.kernel.runExploreScript({ script: "await kovo.users.anon.fetch('/config.js')" })
  const served = [target, ...forks].filter(c => c.paths.includes('/config.js'))
  const out = await rt.kernel.runProofScript({
    oracle: 'step_up_bypass',
    args: { effect: 'session_elevation', statePath: '/mfa/enrolled', identityPath: '/id' },
    script: ELEVATION,
  })
  assert.equal(served.length, 1)
  assert.equal(served[0] === target, readOn === 'live_target', `${readOn} served its public key`)
  assert.ok(!target.paths.includes('/api/auth/login'), 'every login ran on a fork')
  const logins = forks.filter(f => f.paths.includes('/api/auth/login')).length
  return { out, logins, minted: rt.counters()['coding_prove.auth_jar.bearer_minted'] ?? 0 }
}

describe('JSON token login elevation on forks, end to end', () => {
  it('TP twin: confirms when every fork mints the same first token', async t => {
    const { out, logins, minted } = await proveOnForks(t, 'mints', 'live_target')
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.ok(logins >= 2, `${logins} forks answered a login`)
    assert.ok(minted >= 2, `${minted} tokens held`)
  })

  for (const readOn of ['live_target', 'sibling_fork'] as const)
    it(`clean twin: a login serving the key the ${readOn} publishes fails closed`, async t => {
      const { out, logins, minted } = await proveOnForks(t, 'serves_public_key', readOn)
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.equal(out.reasonCode, 'step_up_bypass_jar_transition_unattested', JSON.stringify(out))
      const refusal = 'kovo.jar() transition: minted_bearer_not_fresh: '
      assert.ok(out.hint?.includes(refusal), String(out.hint))
      assert.ok(logins >= 1)
      assert.equal(minted, 0)
    })
})
