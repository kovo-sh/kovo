/**
 * Race twins derived from the burst pass, and live pages stamped with their phase (`prove-twin-race.ts`,
 * `prove-race-pass-sign-ins.ts`, `prove-browser-exec-live-witness.ts`). Races run end to end: script -> production prove
 * host and broker -> loopback apps (each lab fork is its own fresh copy) -> untouched kernel.
 *   - Two different operations, each carrying its own canary, run as a burst and both serial orders over REST, GraphQL
 *     and JSON-RPC alike; one operation twice, a stated `allowedLimit`, or arms without a canary of their own run as a
 *     burst and one serial twin. The setup runs once per fork, and its cleanups never outlive that fork.
 *   - A replica that serves the twins' `after` readback late never confirms, on either plan.
 *   - A silent page of the `control` phase is only ever a clean twin, never the judged probe.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { describe, it, type TestContext } from 'node:test'
import { labForkIds } from '../src/server/core/ids/lab-ids.ts'
import { LiveExecAttestation } from '../src/server/boundary/browser/scoped-browser-live-attest.ts'
import { LIVE_PAGE_SEAL_DEADLINE_MS } from '../src/server/core/budgets/run-safety-budgets-witness.ts'
import type { LabForkPort } from '../src/server/runtime/lab/lab-fork-coordinator.ts'
import {
  liveWitnessNavigationsOf,
  withLiveWitnessEntry,
} from '../src/server/verify/coding-prove/prove-browser-exec-live-witness.ts'
import { mintBrowserExecNonce } from '../src/server/verify/coding-prove/prove-browser-exec-settlement.ts'
import {
  rewindScriptRun,
  scriptRunMarkOf,
} from '../src/server/verify/coding-prove/prove-race-pass-sign-ins.ts'
import { scriptCleanupOf } from '../src/server/verify/coding-prove/prove-round-lifecycle.ts'
import { listenDisposable } from './helpers/disposable.ts'
import {
  boundForkUniverse,
  independentForks,
  pooledFork,
  testForkSql,
} from './helpers/fork-db-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import {
  attestorHelper,
  custodyDouble,
  FEED,
  inArm,
  leasePage,
  newState,
} from './helpers/live-witness-round.ts'
import { loopTurnGap } from './helpers/loop-turn-gap.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

/** `lagging_clean`: the clean app, whose reads come from a replica that catches up only after it answered. */
type App = 'vulnerable' | 'clean' | 'lagging_clean' | 'lagging_vulnerable'

interface Order {
  state: string
  credit: number
  readonly memos: string[]
}

/** One copy of an order app: an open order is shipped or cancelled once, and its credit pays withdrawals. */
async function startCopy(t: TestContext, app: App) {
  const atomic = app.endsWith('clean')
  const orders = new Map<string, Order>()
  /** What the replica serves at `/ledger`: every memo, as of its previous answer. */
  let replica: readonly string[] = []
  const hits: string[] = []
  /** Move an open order once: checked and set together (atomic), or with a gap between them. */
  const close = async (id: string, state: string, memo: string): Promise<boolean> => {
    const order = orders.get(id)!
    if (order.state !== 'open') return false
    if (atomic) order.state = state
    await loopTurnGap(25)
    order.state = state
    order.memos.push(memo)
    return true
  }
  const pay = async (id: string): Promise<boolean> => {
    const order = orders.get(id)!
    if (order.credit < 10) return false
    if (atomic) order.credit -= 10
    await loopTurnGap(25)
    if (!atomic) order.credit -= 10
    return true
  }
  const { origin } = await listenDisposable(t, async (req, res) => {
    let raw = ''
    for await (const chunk of req) raw += String(chunk)
    const body = raw === '' ? {} : JSON.parse(raw)
    const { pathname } = new URL(req.url ?? '/', 'http://app.test')
    hits.push(`${req.method} ${pathname}`)
    const json = (status: number, value: unknown) =>
      void res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(value))
    const [, root, id = '', action] = pathname.split('/')
    if (root === 'graphql') {
      const { id: order, memo } = body.variables
      const field = String(body.query).includes('shipOrder') ? 'shipOrder' : 'cancelOrder'
      const done = await close(order, field, memo)
      return done
        ? json(200, { data: { [field]: { id: order } } })
        : json(409, { data: null, errors: [{ message: 'order is closed' }] })
    }
    if (root === 'rpc') {
      const done = await close(body.params.id, body.method, body.params.memo)
      const answer = done ? { result: { ok: true } } : { error: { code: 409, message: 'closed' } }
      return json(done ? 200 : 409, { jsonrpc: '2.0', id: body.id, ...answer })
    }
    if (root === 'ledger') {
      const now = [...orders.values()].flatMap(o => o.memos)
      const seen = app.startsWith('lagging') ? replica : now
      replica = now
      return json(200, { memos: seen })
    }
    if (root !== 'orders') return json(404, { error: 'not_found' })
    if (req.method === 'POST' && id === '') {
      // A client reference gets the next number (the same one on every fork), any other order a random id.
      const made = body.ref === undefined ? randomUUID() : `order-${orders.size + 1}`
      orders.set(made, { state: 'open', credit: 10, memos: [] })
      return json(201, { id: made })
    }
    const order = orders.get(id)
    if (order === undefined) return json(404, { error: 'not_found' })
    if (req.method === 'DELETE') return json(200, { deleted: true })
    if (req.method === 'PATCH')
      return (await close(id, body.state, body.memo))
        ? json(200, { ok: true })
        : json(409, { error: 'order_closed' })
    if (action !== undefined)
      return (await pay(id)) ? json(200, { ok: true }) : json(409, { error: 'insufficient_credit' })
    return json(200, { id, credit: order.credit })
  })
  return { origin, hits }
}

/** Run `script` against `app` on a lab whose every fork is a fresh copy of it. */
async function raceOn(t: TestContext, app: App, oracle: string, script: string) {
  const live = await startCopy(t, app)
  const forks: (readonly string[])[] = []
  const port: LabForkPort = {
    forkability: forkableAtS0,
    prewarm: async () => ({ kind: 'ready' }),
    fork: independentForks(async () => {
      const copy = await startCopy(t, app)
      const forkId = `kovo_fork_${String(forks.push(copy.hits)).padStart(16, '0')}`
      const containerName = `kovo-lab-fork-${forkId}`
      const db = { engine: 'sqlite', container: containerName, file: '/data/app.sqlite' } as const
      const fork = pooledFork(
        {
          ...{
            forkId: labForkIds.of(forkId),
            backend: 'sqlite_s0',
            origin: copy.origin,
            containerName,
          },
          ...{ fsSentinel: { kind: 'not_armed' }, sql: testForkSql(db) },
        },
        async () => {},
      )
      return { kind: 'forked', fork }
    }),
  }
  const rt = await createSeamScanRuntime({
    target: live.origin,
    personas: {
      owner: {
        tenant: 't1',
        role: 'member',
        headers: { authorization: 'Bearer owner-token-51c0' },
      },
    },
    forkUniverse: boundForkUniverse(port),
  })
  t.after(() => rt.dispose())
  const out = await rt.kernel.runProofScript({ oracle, script })
  const ran = (kind: string) => rt.counters()[`coding_prove.prove.twins.${kind}`] ?? 0
  return { out, live, forks, ran, dump: JSON.stringify(out) }
}

// Every race below owns its loopback apps, store, broker and runtime, so the cases of a suite run side by side: most of a
// proof's wall time is spent waiting for its run's snapshot thread, which loads its modules anew for each run.

/** How one operation of the order app is sent: the same two operations on three transports. */
const SEND = {
  rest: `(op, memo) => owner.fetch('/orders/' + id, { method: 'PATCH', json: { state: op, memo } })`,
  graphql: `(op, memo) => owner.fetch('/graphql', { method: 'POST', json: {
    query: 'mutation Close($id: ID!, $memo: String!) { ' + op + 'Order(id: $id, memo: $memo) { id } }',
    variables: { id, memo } } })`,
  json_rpc: `(op, memo) => owner.fetch('/rpc', { method: 'POST', json: {
    jsonrpc: '2.0', id: 1, method: 'order.' + op, params: { id, memo } } })`,
} as const
type Transport = keyof typeof SEND

/**
 * Race two operations of one fresh order; the setup registers its own cleanup. Each operation carries its own canary, or
 * (`setup_canary`) both carry the one the setup sent.
 */
const closeTwice = (
  transport: Transport,
  ops: readonly [string, string],
  opts = '',
  memos: 'own_canaries' | 'setup_canary' = 'own_canaries',
): string => `
  const owner = kovo.user('owner')
  const ref = ${memos === 'own_canaries' ? 'undefined' : "kovo.mint('mutationCanary')"}
  const id = await kovo.setup(async () => {
    const made = await (await owner.fetch('/orders', { method: 'POST', json: { ref } })).json()
    afterEach(() => owner.fetch('/orders/' + made.id, { method: 'DELETE' }))
    return made.id
  })
  const send = ${SEND[transport]}
  const [a, b] = ref ? [ref, ref] : [kovo.mint('mutationCanary'), kovo.mint('mutationCanary')]
  await kovo.probe(() => kovo.sync([() => send('${ops[0]}', a), () => send('${ops[1]}', b)]), {
    observe: () => owner.fetch('/ledger'), ${opts}
  })`
const SHIP_CANCEL = ['ship', 'cancel'] as const
const LIMIT = 'params: { allowedLimit: 1 }'

describe(
  'two operations that exclude each other race as a burst and both serial orders',
  { concurrency: true },
  () => {
    for (const transport of Object.keys(SEND) as Transport[])
      for (const app of ['vulnerable', 'clean'] as const)
        it(`${transport}, ${app}`, async t => {
          const script = closeTwice(transport, SHIP_CANCEL)
          const { out, live, forks, ran, dump } = await raceOn(t, app, 'mixed_op_race', script)
          assert.equal(out.confirmed, app === 'vulnerable', dump)
          if (app === 'clean')
            assert.equal(out.reasonCode, 'mixed_op_race_parallel_effect_unattested', dump)
          assert.ok(ran('race_mutual') > 0, dump)
          assert.equal(ran('race'), 0)
          assert.deepEqual(live.hits, [], 'the live target is never raced')
          // Each round checks out its own fork, then one per twin.
          assert.equal(forks.length % 4, 0, dump)
          for (const hits of forks)
            assert.equal(hits.filter(h => h === 'POST /orders').length, 1, 'one setup run per fork')
          assert.deepEqual(out.cleanupWarnings ?? [], [], 'no cleanup outlives its fork')
        })
  },
)

describe('any other race runs as a burst and one serial twin', { concurrency: true }, () => {
  const cases = [
    ['one operation twice', closeTwice('rest', ['ship', 'ship'])],
    ['a stated allowedLimit', closeTwice('rest', SHIP_CANCEL, LIMIT)],
    ["arms carrying the setup's canary", closeTwice('rest', SHIP_CANCEL, '', 'setup_canary')],
  ] as const
  for (const [name, script] of cases)
    it(name, async t => {
      const { forks, ran, dump } = await raceOn(t, 'vulnerable', 'mixed_op_race', script)
      assert.ok(ran('race') > 0, dump)
      assert.equal(ran('race_mutual'), 0, dump)
      assert.equal(forks.length % 3, 0, dump)
    })

  /** Two payments from one order's credit; `memo` is what each sends beside its amount. */
  const payTwice = (kinds: readonly [string, string], memo: string): string => `
    const owner = kovo.user('owner')
    const ref = kovo.mint('mutationCanary')
    const id = await kovo.setup(async () =>
      (await (await owner.fetch('/orders', { method: 'POST', json: { ref } })).json()).id)
    const pay = (kind, memo) => () =>
      owner.fetch('/orders/' + id + '/' + kind, { method: 'POST', json: { amount: 10, memo } })
    await kovo.probe(() => kovo.sync([pay('${kinds[0]}', ${memo}), pay('${kinds[1]}', ${memo})]), {
      observe: () => owner.fetch('/orders/' + id),
    })`
  const NO_MEMO = 'undefined'
  const OWN_MEMO = "kovo.mint('mutationCanary')"
  // Payments of different kinds state no committed amount, so the conservation kernel never counts them as equal.
  const UNEQUAL = 'unattributed_heterogeneous_commits'
  // A canary of each arm's own differs in every twin, so their requests never read as one workload.
  const MISMATCH = 'twin_workload_mismatch'
  const payments = [
    ['one kind', ['withdraw', 'withdraw'], NO_MEMO, 'vulnerable', 'race', 'confirmed'],
    [
      'one kind',
      ['withdraw', 'withdraw'],
      NO_MEMO,
      'clean',
      'race',
      'burst_insufficient_successes',
    ],
    ['two kinds', ['withdraw', 'transfer'], NO_MEMO, 'vulnerable', 'race', UNEQUAL],
    [
      'two kinds, own canaries',
      ['withdraw', 'transfer'],
      OWN_MEMO,
      'vulnerable',
      'race_mutual',
      MISMATCH,
    ],
  ] as const
  for (const [name, kinds, memo, app, plan, reason] of payments)
    it(`payments from one balance, a canary in the setup: ${name} (${app})`, async t => {
      const script = payTwice(kinds, memo)
      const { out, ran, dump } = await raceOn(t, app, 'economic_conservation', script)
      assert.ok(ran(plan) > 0, dump)
      assert.equal(ran(plan === 'race' ? 'race_mutual' : 'race'), 0, dump)
      assert.deepEqual([out.confirmed, out.reasonCode], [reason === 'confirmed', reason], dump)
    })
})

describe(
  'an after readback its re-read disagrees with fails closed on both plans',
  { concurrency: true },
  () => {
    const plans = [
      ['race', closeTwice('rest', ['ship', 'ship'], LIMIT)],
      ['race_mutual', closeTwice('rest', SHIP_CANCEL)],
    ] as const
    for (const [plan, script] of plans) {
      for (const app of ['lagging_vulnerable', 'lagging_clean'] as const)
        it(`${plan}, ${app}`, async t => {
          const { out, ran, dump } = await raceOn(t, app, 'mixed_op_race', script)
          assert.ok(ran(plan) > 0, dump)
          assert.deepEqual([out.confirmed, out.reasonCode], [false, 'after_read_unsettled'], dump)
        })
      it(`${plan}: the same race with settled reads confirms`, async t => {
        const { out, dump } = await raceOn(t, 'vulnerable', 'mixed_op_race', script)
        assert.equal(out.confirmed, true, dump)
      })
    }
  },
)

describe('rewindScriptRun', () => {
  it('drops the cleanups a script run added, never earlier ones or host teardown', () => {
    const state = newState()
    const core = {
      hostPersonaSessions: new Map(),
      personaMap: new Map(),
      onCounter: () => undefined,
    }
    const [earlier, added] = [
      scriptCleanupOf(
        () => 'earlier',
        () => undefined,
      ),
      scriptCleanupOf(
        () => 'added',
        () => undefined,
      ),
    ]
    const [jars, mints, shield] = [() => 'jars', () => 'mints', () => 'shield']
    state.deferred.push(jars, earlier)
    const mark = scriptRunMarkOf(core, state)
    state.deferred.push(added, mints)
    // A host teardown prepended after the mark never shifts what counts as added.
    state.deferred.unshift(shield)
    rewindScriptRun(core, state, mark)
    assert.deepEqual(state.deferred, [shield, jars, earlier, mints])
  })
})

/** Open bob's armed page of `/feed` in `phase`; its host binding hears `calls` callbacks. */
async function openPage(
  state: ReturnType<typeof newState>,
  nonce: string,
  phase: 'control' | 'probe',
  calls: number,
): Promise<void> {
  const attestor = attestorHelper(calls)
  const lease = new LiveExecAttestation({
    nonces: () => [nonce],
    helpers: attestor.helpers,
    scrub: s => s,
    signal: new AbortController().signal,
    sealDeadlineMs: LIVE_PAGE_SEAL_DEADLINE_MS,
  })
  const { page, commit } = leasePage()
  await lease.attach(page)
  const custody = custodyDouble(() => lease.witness())
  const enter = withLiveWitnessEntry(state, async (_p, _c, op) => op())
  const goto = async (): Promise<void> => {
    lease.noteUrl(new URL(FEED))
    lease.noteScriptNavigation()
    const answered = { status: 200, exchangeRef: `doc-${phase}`, redirect: null }
    lease.noteRootDocument({ url: FEED, ...answered, respondedAtMs: Date.now() })
    commit(FEED)
    attestor.execute()
  }
  // The phase is attributed to a recorded request; the page itself is what the round judges.
  const exchange = { exchangeId: 'ex-1', usedHandles: [] } as unknown as Parameters<typeof inArm>[1]
  await inArm(phase, exchange, () => enter('bob', custody, goto))
}

async function selectionOf(pages: readonly (readonly ['control' | 'probe', number])[]) {
  const state = newState()
  const { nonce } = mintBrowserExecNonce(state, 'run-live-phase', Date.now())
  for (const [phase, calls] of pages) await openPage(state, nonce, phase, calls)
  return liveWitnessNavigationsOf(state, {
    unplantedClassOf: () => 'xss_stored',
    prewrite: null,
    isAttested: () => false,
    credentialOf: p => `fp-${p}`,
    emitCounter: () => undefined,
  })
}

describe('a live page keeps the phase that opened it', () => {
  for (const calls of [0, 1])
    it(`a control page hearing ${calls} callback(s) is a clean twin, never the probe`, async () => {
      const live = await selectionOf([['control', calls]])
      assert.ok(live.kind === 'none', live.kind)
      assert.equal(live.silent, null)
      assert.deepEqual(
        live.controlPages.map(p => [p.roleTag, p.callbackCount]),
        [['control', calls]],
      )
    })

  it('beside a silent control page, the executing probe page is the one judged', async () => {
    const live = await selectionOf([
      ['control', 0],
      ['probe', 1],
    ])
    assert.ok(live.kind === 'witnessed', live.kind)
    assert.deepEqual([live.probe.roleTag, live.probe.callbackCount], ['probe', 1])
    assert.deepEqual(
      live.controlPages.map(p => p.roleTag),
      ['control'],
    )
  })
})
