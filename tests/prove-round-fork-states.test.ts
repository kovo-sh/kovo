/**
 * What one proof round does in each combination of its facts that can occur (`prove-round-runner.ts`, `prove-auto-fork.ts`,
 * `prove-fork-universe.ts`, `prove-twin-race.ts`): a stop while a copy of the lab boots, a copy that fails, a replay that
 * starts while the last round still gives its copy back, a race with one failing twin, and the explore round whose
 * `kovo.fork` runs beside its own copy. Real prove host, round sandbox and broker over loopback servers; the lab's fork
 * checkout is the one scripted edge.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import { roundDbUniverseOf } from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import {
  assertCanonicalUniverse,
  scriptPageDialOf,
  releaseRoundFork,
  runInFork,
  runTwinForks,
} from '../src/server/verify/coding-prove/prove-fork-universe.ts'
import { buildProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { dispatchExchange } from '../src/server/verify/coding-prove/prove-host-dispatch.ts'
import type { ProveForkUniversePort } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import { FORK_IDLE, FRESH_FORK_POD, NO_FORK_DB } from './helpers/fork-db-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import {
  loopbackPersonaInfos,
  loopbackProveHost,
  startJsonFixture,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const PERSONAS: readonly LoopbackPersona[] = ['alice', 'bob'].map(handle => ({
  handle,
  tenant: `tenant-${handle}`,
  role: 'member',
  token: `sess-${handle}-91c7e2d04b`,
}))

/** One copy of the app: notes that anybody reads, and coupons whose `uses` a check-then-act race overruns. */
async function serveUniverse(t: TestContext) {
  const notes: string[] = []
  const hops: string[] = []
  const origin = await startJsonFixture(t, PERSONAS, ({ actor, method, url, json }) => {
    hops.push(`${actor ?? 'anonymous'} ${method} ${url.pathname}`)
    if (method === 'POST') return [201, { id: notes.push(`${json.text}`), text: json.text }]
    const text = notes[Number(url.pathname.split('/').at(-1)) - 1]
    return text === undefined ? [404, { error: 'not_found' }] : [200, { text }]
  })
  return { origin, hops }
}

const forkIdOf = (n: number): string => `kovo_fork_${String(n).padStart(16, '0')}`
const [F1, F2] = [forkIdOf(1), forkIdOf(2)]

/** A forkable lab. `boot(n)` runs before copy `n` is served (`'refuse'`: it is not); `dispose(n)` before it is gone. */
async function labOf(t: TestContext) {
  const live = await serveUniverse(t)
  const forks: Awaited<ReturnType<typeof serveUniverse>>[] = []
  const events: string[] = []
  const edge = {
    boot: async (_n: number, _signal: AbortSignal): Promise<'serve' | 'refuse'> => 'serve',
    dispose: async (_n: number): Promise<void> => undefined,
  }
  let asked = 0
  const forkUniverse: ProveForkUniversePort = {
    kind: 'bound',
    port: {
      forkability: forkableAtS0,
      fork: async signal => {
        const n = ++asked
        events.push(`boot ${n}`)
        if ((await edge.boot(n, signal)) === 'refuse')
          return { kind: 'unavailable', reason: 'engine_unforkable' }
        const universe = await serveUniverse(t)
        forks.push(universe)
        const forkId = forkIdOf(n)
        events.push(`up ${n}`)
        const fork = {
          ...{ forkId, origin: universe.origin, dbSnapshots: NO_FORK_DB },
          ...{ ...FRESH_FORK_POD, ...FORK_IDLE, fsSentinel: { kind: 'not_armed' } as const },
          dispose: async () => {
            await edge.dispose(n)
            events.push(`gone ${n}`)
          },
        }
        return { kind: 'forked', fork }
      },
    },
  }
  return { live, forks, events, edge, forkUniverse }
}

async function roundOf(t: TestContext, kind: 'proof' | 'explore' = 'proof') {
  const lab = await labOf(t)
  const counters: string[] = []
  const second = await serveUniverse(t)
  const core = buildProveHostCore({
    ...proveHostTestPorts(),
    ...{ forkUniverse: lab.forkUniverse, runId: 'round-states', targetOrigin: lab.live.origin },
    allowedOrigins: [lab.live.origin, second.origin],
    personas: loopbackPersonaInfos(PERSONAS),
    onCounter: name => void counters.push(name),
    send: async (_persona, req) => {
      const { origin, pathname } = new URL(req.url)
      const res = await fetch(`${req.forkDial?.loopbackOrigin ?? origin}${pathname}`)
      const headers = Object.fromEntries(res.headers)
      return { status: res.status, headers, body: await res.text() }
    },
  })
  const io = { args: {} }
  const round = kind === 'proof' ? 1 : 0
  const used = new Set<string>()
  const { state } = openRoundSandbox(core, 1, round, io, used, new Map(), [], PROOF_ROUND_IO, null)
  const hop = (path: string, origin = lab.live.origin) =>
    dispatchExchange(core, state, 'alice', { url: `${origin}${path}` })
  const fork = (body: () => unknown) =>
    runInFork(core, state, body, async fn => await (fn() as Promise<unknown>))
  const dialed = () => state.fork.scopes.map(s => `${s.role}:${s.forkId}`)
  const release = () => releaseRoundFork(state, core)
  return { ...lab, second, core, state, counters, hop, fork, dialed, release }
}

const REFUSED = /fork_scope_unsupported/
const RELEASED = /fork_unavailable — the (explore )?round already released its fork universe/
const READ = { oracle: 'tenancy_canary', mode: 'read', timeoutMs: 4_000 } as const
const readNote = (between = '') => `
  const text = kovo.mint('victimCanary')
  const made = await kovo.setup(() => kovo.user('bob').fetch('/notes', { method: 'POST', json: { text } }))
  ${between}
  const url = '/notes/' + (await made.json()).id
  await kovo.control(() => kovo.user('bob').fetch(url))
  await kovo.user('anonymous').fetch('/notes', { method: 'POST', json: { text: 'draft' } })
  await kovo.user('alice').fetch(url)
  await kovo.probe(() => kovo.user('anonymous').fetch(url))`

/** A whole proof over the lab; `seen`: what the worker reads of it first, and which `fork` steps the host counted. */
function hostOf(t: TestContext, lab: Awaited<ReturnType<typeof labOf>>, approved: string[] = []) {
  const { host, counters } = loopbackProveHost(t, lab.live.origin, PERSONAS, {
    ...{ forkUniverse: lab.forkUniverse, allowedOrigins: [lab.live.origin, ...approved] },
  })
  const forkSteps = () =>
    Object.fromEntries(
      [...counters].flatMap(([name, n]) => {
        const step = name.split('coding_prove.fork.')[1]
        return step === undefined || step.startsWith('checkout_wait') ? [] : [[step, n]]
      }),
    )
  return { host, forkSteps }
}

describe('a proof whose copy of the lab does not come', () => {
  for (const late of ['comes late', 'never comes'] as const)
    it(`stopped while it boots, and the copy ${late}: run_aborted, nothing sent, nothing kept`, async t => {
      const lab = await labOf(t)
      const stop = new AbortController()
      lab.edge.boot = async (_n, signal) => {
        queueMicrotask(() => stop.abort(new Error('the run was stopped')))
        await new Promise<void>(resolve =>
          signal.aborted ? resolve() : signal.addEventListener('abort', () => resolve()),
        )
        if (late === 'never comes') throw signal.reason
        return 'serve'
      }
      const { host, forkSteps } = hostOf(t, lab)
      const input = { ...READ, script: readNote() }
      const { outcome } = await host.runProofScriptDecisive(input, stop.signal)
      assert.equal(outcome.reasonCode, 'run_aborted')
      assert.equal(outcome.hint, 'Verification script round 1 cancelled: the run was stopped')
      assert.deepEqual(outcome.trace, [])
      const came = late === 'comes late'
      assert.deepEqual(lab.events, came ? ['boot 1', 'up 1', 'gone 1'] : ['boot 1'])
      const taken = {
        s0_epoch_unread: 1,
        checked_out: 1,
        prove_auto_checked_out: 1,
        retired_async: 1,
      }
      assert.deepEqual(forkSteps(), came ? taken : { unavailable: 1 })
      assert.deepEqual(
        [lab.live, ...lab.forks].flatMap(u => u.hops),
        [],
      )
    })

  it('refused by the lab: the hop names why, and no replay follows', async t => {
    const lab = await labOf(t)
    lab.edge.boot = async () => 'refuse'
    const { host, forkSteps } = hostOf(t, lab)
    const out = await host.runProofScript({ ...READ, script: readNote() })
    assert.equal(out.reasonCode, 'fork_unavailable')
    assert.equal(
      out.hint,
      'fork_unavailable: ProveSandboxApiMisuseError: user.fetch: fork_unavailable — engine_unforkable. Usage: ' +
        'user.fetch(...) in a proof round on a forkable lab dials one disposable fork of the booted target ' +
        '(at script line 3)',
    )
    assert.deepEqual([lab.events, forkSteps(), lab.live.hops], [['boot 1'], { unavailable: 1 }, []])
  })
})

describe('a replay', () => {
  it('runs to its end while the last round still gives its copy back', async t => {
    const lab = await labOf(t)
    const second = await serveUniverse(t)
    const gone = Promise.withResolvers<void>()
    lab.edge.dispose = () => gone.promise
    const { host, forkSteps } = hostOf(t, lab, [second.origin])
    const script = readNote(`try { await kovo.user('bob').fetch('${second.origin}/x') } catch {}`)
    const out = await host.runProofScript({ ...READ, script })
    assert.equal(out.reasonCode, 'missing_same_operation_denied_control', JSON.stringify(out))
    assert.deepEqual(lab.events, ['boot 1', 'up 1'], 'the copy is still being removed')
    assert.deepEqual(forkSteps(), {
      ...{ checked_out: 1, prove_auto_checked_out: 1, 'isolation_refused.live_credential': 1 },
      ...{ retired_async: 1, prove_auto_canonical_replay: 1 },
    })
    assert.equal(lab.live.hops[0], 'bob POST /notes')
    assert.equal(second.hops.length, 1, 'only the live replay reached the second origin')
    gone.resolve()
    await new Promise(resolve => setImmediate(resolve))
    assert.deepEqual(lab.events, ['boot 1', 'up 1', 'gone 1'])
  })
})

/** Each run of the script counts itself, so a later twin's run can be told from the earlier ones. */
const race = (between = '') => `
  const post = text => kovo.user('bob').fetch('/notes', { method: 'POST', json: { text } })
  await post('first')
  globalThis.runs = (globalThis.runs ?? 0) + 1
  ${between}
  await kovo.setup(async () => (await (await post('raced')).json()).id)
  await kovo.probe(id => kovo.sync([() => post('a' + id), () => post('a' + id)]), {
    observe: id => kovo.user('bob').fetch('/notes/' + id),
  })`

describe('a race replay with one twin that fails ends there, and every copy is given back', () => {
  for (const [name, refusedBoot, between, reasonCode, hint] of [
    [
      'the copy of the first twin',
      2,
      '',
      'fork_unavailable',
      /^fork_unavailable: kovo\.probe: fork_unavailable — engine/,
    ],
    [
      'the copy of the second twin',
      3,
      '',
      'fork_unavailable',
      /^fork_unavailable: kovo\.probe: fork_unavailable — engine/,
    ],
    [
      ...(['the script of the second twin', 0] as const),
      "if (globalThis.runs === 2) throw new Error('this twin fails')",
      ...(['script_error', /^Error: this twin fails \(at script line 5\)/] as const),
    ],
  ] as const)
    it(name, async t => {
      const lab = await labOf(t)
      lab.edge.boot = async n => (n === refusedBoot ? 'refuse' : 'serve')
      const { host, forkSteps } = hostOf(t, lab)
      const script = race(between)
      const out = await host.runProofScript({ oracle: 'serial_twin_race', script })
      assert.deepEqual([out.confirmed, out.reasonCode], [false, reasonCode], JSON.stringify(out))
      assert.match(out.hint ?? '', hint)
      const all = [1, 2, 3].filter(n => refusedBoot === 0 || n <= refusedBoot)
      const steps = (n: number) =>
        n === refusedBoot ? [`boot ${n}`] : [`boot ${n}`, `up ${n}`, `gone ${n}`]
      assert.deepEqual(lab.events, all.flatMap(steps), 'one copy at a time')
      assert.equal(forkSteps()['race_twin_replay'], 1, 'a failed twin is not replayed again')
      assert.deepEqual(lab.live.hops, [])
    })
})

describe('one proof round', () => {
  it('a twins scope that outlives the round keeps its copy until it ends, and the round forks no more', async t => {
    const r = await roundOf(t)
    const inTwin = Promise.withResolvers<void>()
    const go = Promise.withResolvers<void>()
    const roleAt = (i: number) => (i === 0 ? 'race_parallel' : null)
    const twins = runTwinForks(r.core, r.state, 'usage', roleAt, async () => {
      inTwin.resolve()
      await go.promise
      await r.hop('/notes/1')
    })
    await inTwin.promise
    await r.release()
    assert.deepEqual(r.events, ['boot 1', 'up 1'])
    go.resolve()
    await twins
    assert.deepEqual(r.dialed(), [`race_parallel:${F1}`])
    assert.deepEqual(r.events, ['boot 1', 'up 1', 'gone 1'])
    await assert.rejects(r.hop('/notes/1'), REFUSED)
    await assert.rejects(
      r.fork(() => r.hop('/notes/1')),
      /fork_nested/,
    )
    assert.deepEqual(r.live.hops, [])
  })

  it('released before its first hop: every later hop and kovo.fork refuses', async t => {
    const r = await roundOf(t)
    await r.release()
    await assert.rejects(r.hop('/notes/1'), RELEASED)
    await assert.rejects(
      r.fork(() => r.hop('/notes/1')),
      RELEASED,
    )
    assert.deepEqual([r.events, r.live.hops], [[], []])
  })

  it('released while an explicit kovo.fork boots: the callback never runs and the copy goes', async t => {
    const r = await roundOf(t)
    const boot = Promise.withResolvers<'serve'>()
    r.edge.boot = () => boot.promise
    const refused = assert.rejects(
      r.fork(() => assert.fail('never runs')),
      RELEASED,
    )
    while (r.events.length === 0) await new Promise(resolve => setImmediate(resolve))
    const released = r.release()
    boot.resolve('serve')
    await Promise.all([refused, released])
    assert.deepEqual(r.events, ['boot 1', 'up 1', 'gone 1'])
  })

  it('a hop and a kovo.fork that wait for one copy share it, and the script then owns the isolation', async t => {
    const r = await roundOf(t)
    await Promise.all([r.hop('/notes/1'), r.fork(() => r.hop('/notes/2'))])
    assert.deepEqual(r.dialed(), [`probe:${F1}`, `probe:${F1}`])
    await assert.rejects(r.hop('/x', r.second.origin), REFUSED)
    assert.ok(r.counters.includes('coding_prove.fork.prove_auto_checked_out'))
  })

  it('a live plane pins the round, yet a kovo.fork before any request still gets its copy', async t => {
    const r = await roundOf(t)
    assertCanonicalUniverse(r.state, 'user.loginAs')
    await r.fork(() => r.hop('/notes/1'))
    await r.hop('/notes/2')
    assert.deepEqual(r.dialed(), [`probe:${F1}`, `probe:${F1}`])
    assert.deepEqual(r.live.hops, [])
    await r.release()
    assert.deepEqual(r.events, ['boot 1', 'up 1', 'gone 1'])
  })

  it('a page on the live target refuses a later kovo.fork, and nothing is left to release', async t => {
    const r = await roundOf(t)
    assert.equal((await scriptPageDialOf(r.core, r.state)).kind, 'canonical')
    await assert.rejects(
      r.fork(() => r.hop('/notes/1')),
      REFUSED,
    )
    await r.release()
    await r.hop('/notes/1')
    assert.deepEqual([r.events, r.live.hops.length], [[], 1])
  })
})

describe('one explore round', () => {
  it('a kovo.fork beside the copy its first hop waits for: two copies, both given back', async t => {
    const r = await roundOf(t, 'explore')
    const first = Promise.withResolvers<'serve'>()
    r.edge.boot = n => (n === 1 ? first.promise : Promise.resolve('serve'))
    const hop = r.hop('/notes/1')
    while (r.events.length === 0) await new Promise(resolve => setImmediate(resolve))
    const scope = r.fork(async () => {
      first.resolve('serve')
      await hop
      await r.hop('/notes/2')
    })
    await scope
    assert.deepEqual(r.dialed(), [`probe:${F2}`, `probe:${F2}`])
    await assert.rejects(r.hop('/notes/3'), REFUSED)
    await r.release()
    assert.deepEqual(r.events.toSorted(), ['boot 1', 'boot 2', 'gone 1', 'gone 2', 'up 1', 'up 2'])
    assert.deepEqual(r.live.hops, [])
  })

  it('a hop elsewhere first, then the target: the round still takes its copy, and gives it back', async t => {
    const r = await roundOf(t, 'explore')
    await r.hop('/x', r.second.origin)
    await r.hop('/notes/1')
    await r.hop('/x', r.second.origin)
    assert.deepEqual(r.dialed(), [`explore:${F1}`])
    assert.deepEqual(roundDbUniverseOf(r.state.fork), { kind: 'none' })
    await r.release()
    assert.deepEqual(r.events, ['boot 1', 'up 1', 'gone 1'])
    await assert.rejects(r.hop('/notes/1'), RELEASED)
  })

  it('a copy that fails turns the round to the live target for good', async t => {
    const r = await roundOf(t, 'explore')
    r.edge.boot = async () => 'refuse'
    await Promise.all([r.hop('/notes/1'), r.hop('/notes/2')])
    await r.hop('/notes/3')
    assert.deepEqual([r.events, r.live.hops.length], [['boot 1'], 3])
    await r.release()
    await r.hop('/notes/4')
    assert.equal(r.live.hops.length, 4)
  })
})
