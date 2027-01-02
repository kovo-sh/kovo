/**
 * A topology the host cannot attest refuses a fork checkout with the host's own words, is asked for once more only
 * while its reading changes, and never lets a proof round run on the live target instead (`<5s`, `$0`, no Docker).
 * The real pool, `S_0` ledger, run binding, prove checkout and prove host run here; only the container engine's survey
 * and launch answers are scripted.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import { labForkIds } from '../src/server/core/ids/lab-ids.ts'
import { createContractScope, withContractScope } from '../src/server/core/contracts/index.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import {
  forkFactOf,
  recordingForkUniverse,
} from '../src/server/engine/coding-swarm/refused-write-lead.ts'
import type { LaunchedForkUniverse } from '../src/server/runtime/lab/lab-fork-coordinator.ts'
import { LabForkPool } from '../src/server/runtime/lab/lab-fork-pool.ts'
import type { PoolLaunchOutcome } from '../src/server/runtime/lab/lab-fork-pool-types.ts'
import { forkRefusal, S0Ledger, unsettled } from '../src/server/runtime/lab/lab-s0-forkability.ts'
import type { LabForkFault, S0Finding } from '../src/server/runtime/lab/lab-s0-forkability.ts'
import {
  checkoutFailureText,
  checkoutFork,
} from '../src/server/verify/coding-prove/prove-fork-checkout.ts'
import { ProveRoundClock } from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'
import {
  boundForkUniverse,
  pooledLaunch,
  testForkSizing,
  testForkSql,
} from './helpers/fork-db-ports.ts'
import {
  loopbackProveHost,
  startJsonFixture,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'
import { newSharedRoundForkLedger } from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import { noSqliteSearch } from './helpers/hermetic-db-reads.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const RUN = 'run-unattested'
const PEERS = 'fork_peers_unattested'
const POOLER = 'its bridge cannot carry pooler-1'
const TAP = 'its bridge cannot carry tap-1'
const FORKABLE: S0Finding = { kind: 'forkable', volatileSiblings: [] }

/** Proof checkouts over the real pool of a lab whose engine answers `engine.survey`, then `engine.refusal` at launch. */
function labOf(t: TestContext, survey: S0Finding, origin = 'http://127.0.0.1:3000') {
  const engine = {
    survey,
    refusal: null as { readonly reason: LabForkFault; readonly detail: string } | null,
    launches: 0,
  }
  const pool = new LabForkPool<
    { readonly kind: 'ready' },
    { readonly id: string },
    LaunchedForkUniverse
  >({
    label: 'lab fork',
    now: () => 0,
    s0: new S0Ledger(),
    exec: {
      listSqliteFiles: noSqliteSearch,
      run: argv => Promise.reject(new Error(`no engine to run ${argv.join(' ')}`)),
    },
    originOf: () => origin,
    keyOf: () => ({ id: 'template-a' }),
    gradeOf: () => 'independent_boot',
    sizing: testForkSizing(),
    survey: async () => engine.survey,
    start: async () => ({ kind: 'ready' }),
    dropStarted: async () => {},
    launch: async (): Promise<PoolLaunchOutcome<LaunchedForkUniverse>> => {
      engine.launches += 1
      if (engine.refusal !== null) return forkRefusal(engine.refusal.reason, engine.refusal.detail)
      const forkId = `kovo_fork_${String(engine.launches).padStart(16, '0')}`
      return pooledLaunch(
        {
          forkId: labForkIds.of(forkId),
          backend: 'sqlite_s0',
          origin: 'http://127.0.0.1:4999',
          containerName: `kovo-lab-fork-${engine.launches}`,
          sql: testForkSql({ engine: 'sqlite', container: 'app-a', file: ':memory:' }),
          fsSentinel: { kind: 'not_armed' },
        },
        async () => {},
      )
    },
  })
  t.after(() => pool.disposeAll())
  let asked = 0
  const bound = boundForkUniverse({
    forkability: signal => pool.forkability(RUN, signal),
    fork: (signal, need) => {
      asked += 1
      return pool.fork(RUN, signal, need)
    },
    prewarm: signal => pool.prewarm(RUN, signal),
  })
  const events: string[] = []
  const forkUniverse = recordingForkUniverse(bound, reason => void events.push(reason))
  const counters = new Map<string, number>()
  const core = {
    forkUniverse,
    targetOrigin: origin,
    onCounter: (name: string, by = 1) => void counters.set(name, (counters.get(name) ?? 0) + by),
  }
  return {
    ...{ engine, events, forkUniverse, bound },
    asked: () => asked,
    count: (name: string) => counters.get(`coding_prove.fork.${name}`) ?? 0,
    checkout: () =>
      checkoutFork(core, {
        signal: t.signal,
        clock: new ProveRoundClock(liveHostRuntime),
        explore: false,
        ...{ round: 1, mints: new Map(), oobMints: [], fork: newSharedRoundForkLedger() },
      }),
  }
}

const refusedWith = (refusal: LabForkFault, detail: string) => ({
  kind: 'failed',
  failure: { kind: 'refused', refusal, detail },
})
const TRIPPED = `unattested_breaker.${PEERS}`

describe('an unattested topology', { concurrency: true }, () => {
  it('keeps the host detail from the S_0 survey to the refusal, its text and the run events', async t => {
    const lab = labOf(t, unsettled(PEERS, POOLER))
    const out = await lab.checkout()
    assert.deepEqual(out, refusedWith(PEERS, POOLER))
    assert.ok(out.kind === 'failed')
    const text = `${PEERS}: ${POOLER}`
    assert.equal(checkoutFailureText(out.failure), text)
    assert.deepEqual(new Set(lab.events), new Set([text]))
    assert.deepEqual(forkFactOf(lab.bound), { kind: 'fork_unavailable', reason: text })
  })

  it('keeps the detail of a refused launch too, and masks credentials in it', async t => {
    const lab = labOf(t, FORKABLE)
    lab.engine.refusal = {
      reason: PEERS,
      detail: 'peer at postgres://app:hunter2pw@db/app is gone',
    }
    const out = await lab.checkout()
    assert.ok(out.kind === 'failed')
    const text = checkoutFailureText(out.failure)
    assert.match(text, /^fork_peers_unattested: peer at postgres:\/\/.*@db\/app is gone$/)
    assert.doesNotMatch(text + lab.events.join(), /hunter2pw/)
  })

  it('read twice alike trips the breaker: every later round asks the lab once and never retries', async t => {
    const lab = labOf(t, unsettled(PEERS, POOLER))
    await lab.checkout()
    assert.deepEqual([lab.asked(), lab.count('checkout_retried'), lab.count(TRIPPED)], [2, 1, 1])
    for (let nth = 1; nth <= 20; nth += 1)
      assert.deepEqual(await lab.checkout(), refusedWith(PEERS, POOLER))
    assert.deepEqual([lab.asked(), lab.count('checkout_retried'), lab.count(TRIPPED)], [22, 1, 21])
  })

  it('that reads differently is retried again, and a settled one forks at once', async t => {
    const lab = labOf(t, unsettled(PEERS, POOLER))
    await lab.checkout()
    lab.engine.survey = unsettled(PEERS, TAP)
    assert.deepEqual(await lab.checkout(), refusedWith(PEERS, TAP))
    assert.equal(lab.count('checkout_retried'), 2, 'another detail is another reading')
    lab.engine.survey = unsettled('fork_mounts_unattested', TAP)
    assert.deepEqual(await lab.checkout(), refusedWith('fork_mounts_unattested', TAP))
    assert.equal(lab.count('checkout_retried'), 3, 'another reason is another reading')
    lab.engine.survey = FORKABLE
    assert.equal((await lab.checkout()).kind, 'forked')
    assert.equal(lab.count('checkout_retried'), 3)
  })

  it('is forgotten once a fork was served: the same reading later is retried', async t => {
    const lab = labOf(t, FORKABLE)
    const refusal = { reason: PEERS, detail: POOLER } as const
    lab.engine.refusal = refusal
    await lab.checkout()
    lab.engine.refusal = null
    assert.equal((await lab.checkout()).kind, 'forked')
    lab.engine.refusal = refusal
    await lab.checkout()
    assert.equal(lab.count('checkout_retried'), 2)
  })
})

describe('the peers_unattested_refusal contract', { concurrency: true }, () => {
  const enforce = () => createContractScope({ kind: 'enforce', expectDiagnostics: [] })

  it('records every refused attempt with its masked detail and never throws', async t => {
    const scope = enforce()
    const secret = 'peer at postgres://app:hunter2pw@db/app is gone'
    const lab = labOf(t, unsettled(PEERS, secret))
    const out = await withContractScope(scope, () => lab.checkout())
    assert.ok(out.kind === 'failed' && out.failure.kind === 'refused')
    assert.ok(out.failure.detail !== undefined)
    const chars = out.failure.detail.length
    await withContractScope(scope, () => lab.checkout())
    assert.equal(lab.count(TRIPPED), 2, 'the breaker still stops the retry')
    assert.deepEqual(scope.trips(), [
      {
        first: {
          id: 'runtime.lab_fork.peers_unattested_refusal',
          severity: 'diagnostic',
          kind: 'invariant',
          facts: {
            reason: { kind: 'token', token: PEERS },
            detail: { kind: 'masked', chars },
          },
        },
        count: lab.asked(),
      },
    ])
    assert.doesNotMatch(JSON.stringify(scope.trips()), /hunter2pw|postgres/)
    assert.throws(() => scope.assertClean(), /runtime\.lab_fork\.peers_unattested_refusal/)
  })

  it('stays clean over a served fork and over any other refusal', async t => {
    const scope = enforce()
    const lab = labOf(t, FORKABLE)
    assert.equal((await withContractScope(scope, () => lab.checkout())).kind, 'forked')
    lab.engine.refusal = { reason: 'fork_mounts_unattested', detail: TAP }
    const refused = await withContractScope(scope, () => lab.checkout())
    assert.deepEqual(refused, refusedWith('fork_mounts_unattested', TAP))
    assert.deepEqual(scope.trips(), [])
    scope.assertClean()
  })
})

it('a passing fault is retried in every round, however often it repeats', async t => {
  const lab = labOf(t, unsettled('db_discovery_incomplete', 'a discovery gap'))
  for (let nth = 1; nth <= 3; nth += 1) {
    await lab.checkout()
    assert.equal(lab.count('checkout_retried'), nth)
  }
  assert.equal(lab.asked(), 6)
})

const PERSONAS: readonly LoopbackPersona[] = ['alice', 'bob'].map(handle => ({
  handle,
  tenant: `tenant-${handle}`,
  role: 'member',
  token: `sess-${handle}-51c0de77ab`,
}))

it('no proof round it refuses reaches the live target, and the refusal names the detail', async t => {
  const hops: string[] = []
  const origin = await startJsonFixture(t, PERSONAS, ({ method, url }) => {
    hops.push(`${method} ${url.pathname}`)
    return [201, { id: 1 }]
  })
  const lab = labOf(t, unsettled(PEERS, POOLER), origin)
  const { forkUniverse } = lab
  const { host, counters } = loopbackProveHost(t, origin, PERSONAS, { forkUniverse })
  const script = `await kovo.user('bob').fetch('/notes', { method: 'POST', json: { text: 'x' } })`
  const round = { oracle: 'tenancy_canary', mode: 'read', timeoutMs: 4_000, script } as const
  for (let nth = 1; nth <= 2; nth += 1) {
    const out = await host.runProofScript(round)
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'fork_unavailable', JSON.stringify(out))
    assert.ok(JSON.stringify(out).includes(`${PEERS}: ${POOLER}`), JSON.stringify(out))
  }
  assert.deepEqual(hops, [])
  assert.equal(counters.get('coding_prove.fork.prove_auto_live_fallback'), undefined)
  assert.equal(lab.asked(), 3, 'the second round asked once')
})
