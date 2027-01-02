/**
 * Rung-1 (<5s, $0) contract of the proof-round auto-fork (`prove-auto-fork.ts`): real prove host, round sandbox, broker
 * fork dial, fact log and untouched kernel over one loopback server per universe; the lab's fork checkout (the container
 * boundary) is the one scripted edge.
 *   (1) a plain proof round runs whole on its own fork: DB universe `probe_fork`, live target untouched, fork disposed;
 *       the vulnerable twin confirms there, the clean twin never does (0 FP), also side by side;
 *   (2) `kovo.fork` is idempotent: it joins the round's one fork, nested or repeated;
 *   (3) `user.loginAs`, `kovo.ws` and pages take that same fork; only a hop or page no fork serves (a second approved
 *       origin) keeps the round live: used first it pins it there, used after an HTTP hop it discards the fork and
 *       replays the round once live, unless the script forked by itself;
 *   (4) fail closed: a broken checkout on a target proven forkable is never a live hop; a target never proven forkable
 *       runs live, as it did before, but never inside an explicit `kovo.fork`.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import { createContractScope, withContractScope } from '../src/server/core/contracts/index.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import { roundDbUniverseOf } from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import {
  enterSettlementFork,
  openPageDialOf,
  pageHopDialOf,
  releaseRoundFork,
  runInFork,
  runTwinForks,
  scriptPageDialOf,
} from '../src/server/verify/coding-prove/prove-fork-universe.ts'
import { buildProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { dispatchExchange } from '../src/server/verify/coding-prove/prove-host-dispatch.ts'
import type {
  ProveDbSnapshotPort,
  ProveForkUniversePort,
} from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import { forkPageGuard } from '../src/server/verify/coding-prove/prove-round-browser.ts'
import { consoleTextOf } from './helpers/console-notes.ts'
import { FORK_IDLE, FRESH_FORK_POD } from './helpers/fork-db-ports.ts'
import { forkableAtS0, refusedAtS0 } from './helpers/forkable-at-s0.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { failureOf } from './helpers/result-arms.ts'
import {
  loopbackPersonaInfos,
  loopbackProveHost,
  startJsonFixture,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type Twin = 'vulnerable' | 'clean'
/** `not_started` breaks on a target attested forkable; the other two targets were never proven forkable. */
type Checkout = 'forks' | 'not_started' | 'engine_unforkable' | 'template_retargeting'

const PERSONAS: readonly LoopbackPersona[] = ['alice', 'bob'].map(handle => ({
  handle,
  tenant: `tenant-${handle}`,
  role: 'member',
  token: `sess-${handle}-7d20a4c911`,
}))

/** One universe: its own note store (the clean twin serves a note to its owner only) and a log of what it served. */
async function serveUniverse(t: TestContext, twin: Twin) {
  const notes: { owner: string; text: string }[] = []
  const hops: string[] = []
  const origin = await startJsonFixture(t, PERSONAS, ({ actor, method, url, json }) => {
    hops.push(`${actor ?? 'anonymous'} ${method} ${url.pathname}`)
    if (url.pathname === '/login') return [200, { ok: true }]
    if (actor === null && method !== 'GET') return [401, { error: 'unauthorized' }]
    if (method === 'POST') {
      const text = `${json.text}`
      return [201, { id: notes.push({ owner: `${actor}`, text }), text }]
    }
    const note = notes[Number(url.pathname.split('/').at(-1)) - 1]
    // The vulnerable twin's hole is the signed-out read; another member is refused on both.
    const isHole = twin === 'vulnerable' && actor === null
    const served = note !== undefined && (isHole || note.owner === actor)
    return served ? [200, { text: note.text }] : [404, { error: 'not_found' }]
  })
  return { origin, hops, notes }
}

async function labOf(t: TestContext, twin: Twin = 'vulnerable', checkout: Checkout = 'forks') {
  const live = await serveUniverse(t, twin)
  const forks: (Awaited<ReturnType<typeof serveUniverse>> & {
    dbSnapshots: ProveDbSnapshotPort
  })[] = []
  const disposed: string[] = []
  /** `onLive`: the lab serves a "fork" that dials the live target. */
  const gate = { boot: Promise.resolve(), onLive: false }
  const forkUniverse: ProveForkUniversePort = {
    kind: 'bound',
    port: {
      forkability:
        checkout === 'forks' || checkout === 'not_started' ? forkableAtS0 : refusedAtS0(checkout),
      fork: async () => {
        if (checkout !== 'forks') return { kind: 'unavailable', reason: checkout }
        await gate.boot
        const dbSnapshots = { kind: 'unavailable', reason: `fork_db_${forks.length + 1}` } as const
        const universe = { ...(await serveUniverse(t, twin)), dbSnapshots }
        const forkId = `kovo_fork_${String(forks.push(universe)).padStart(16, '0')}`
        return {
          kind: 'forked',
          fork: {
            ...{
              forkId,
              origin: gate.onLive ? live.origin : universe.origin,
              dbSnapshots,
              ...FRESH_FORK_POD,
              ...FORK_IDLE,
            },
            fsSentinel: { kind: 'not_armed' },
            dispose: async () => void disposed.push(forkId),
          },
        }
      },
    },
  }
  return { live, forks, disposed, gate, forkUniverse }
}

/** One open proof round over the lab, driven hop by hop. */
async function roundOf(
  t: TestContext,
  checkout: Checkout = 'forks',
  approved: readonly 'second'[] = ['second'],
) {
  const lab = await labOf(t, 'vulnerable', checkout)
  const counters: string[] = []
  const second = await serveUniverse(t, 'vulnerable')
  const core = buildProveHostCore({
    ...proveHostTestPorts(),
    forkUniverse: lab.forkUniverse,
    runId: 'prove-auto-fork',
    targetOrigin: lab.live.origin,
    allowedOrigins: [lab.live.origin, ...approved.map(() => second.origin)],
    personas: loopbackPersonaInfos(PERSONAS),
    onCounter: name => void counters.push(name),
    // The wire edge: a real socket to the universe the hop's own dial names.
    send: async (_persona, req) => {
      const { origin, pathname } = new URL(req.url)
      const dialed = req.forkDial?.loopbackOrigin ?? origin
      const res = await fetch(`${dialed}${pathname}`, { method: req.method ?? 'GET' })
      return {
        status: res.status,
        headers: Object.fromEntries(res.headers),
        body: await res.text(),
      }
    },
  })
  const io = { args: {} }
  const { state } = openRoundSandbox(core, 1, 1, io, new Set(), new Map(), [], PROOF_ROUND_IO, null)
  const hop = (path: string, origin = lab.live.origin) =>
    dispatchExchange(core, state, 'alice', { url: `${origin}${path}` })
  const fork = (body: () => unknown) =>
    runInFork(core, state, body, async fn => await (fn() as Promise<unknown>))
  const dialed = () => state.fork.scopes.map(s => `${s.role}:${s.forkId}`)
  return { ...lab, second, core, state, counters, hop, fork, dialed }
}

const F1 = 'kovo_fork_0000000000000001'
const REFUSED = /fork_scope_unsupported/
const ON_COPY = { kind: 'round_on_copy', entry: 'a browser page' }

describe('a plain proof round binds to its own fork', () => {
  it('first hop to settlement: one probe fork serves the wire and the DB brackets, then is disposed', async t => {
    const r = await roundOf(t)
    await Promise.all([r.hop('/notes/1'), r.hop('/notes/2')])
    assert.equal(r.forks.length, 1, 'concurrent first hops share one checkout')
    const db = { kind: 'probe_fork', forkId: F1, port: r.forks[0]!.dbSnapshots }
    assert.deepEqual(roundDbUniverseOf(r.state.fork), db)
    enterSettlementFork(r.state)
    assert.equal(r.state.fork.universe.kind, 'fork_settling')
    assert.deepEqual(roundDbUniverseOf(r.state.fork), db)
    await r.hop('/notes/3')
    assert.deepEqual(r.dialed(), Array(3).fill(`probe:${F1}`))
    assert.deepEqual(r.live.hops, [])
    assert.ok(r.counters.includes('coding_prove.fork.prove_auto_checked_out'))
    await releaseRoundFork(r.state, r.core)
    await releaseRoundFork(r.state, r.core)
    assert.deepEqual(r.disposed, [F1], 'disposed once')
    assert.deepEqual(roundDbUniverseOf(r.state.fork), { kind: 'none' })
    await assert.rejects(r.hop('/late'), REFUSED)
    assert.deepEqual(r.live.hops, [])
  })

  it('a round that ends while its checkout boots disposes the fork and sends nothing', async t => {
    const r = await roundOf(t)
    const boot = Promise.withResolvers<void>()
    r.gate.boot = boot.promise
    const refused = assert.rejects(r.hop('/notes/1'), /fork_unavailable/)
    while (r.state.fork.universe.plan.kind !== 'fork_checkout')
      await new Promise(resolve => setImmediate(resolve))
    const released = releaseRoundFork(r.state, r.core)
    boot.resolve()
    await Promise.all([refused, released])
    assert.deepEqual(r.disposed, [F1])
    assert.deepEqual([...r.live.hops, ...r.forks[0]!.hops], [])
  })

  it('a fork that dials the live target ends every hop of the round, and its release still settles', async t => {
    const r = await roundOf(t)
    r.gate.onLive = true
    const scope = createContractScope({ kind: 'enforce', expectDiagnostics: [] })
    const breached = /verify\.prove_fork\.dial_isolated/
    await withContractScope(scope, async () => {
      for (const path of ['/notes/1', '/notes/2']) await assert.rejects(r.hop(path), breached)
      await assert.rejects(
        r.fork(() => r.hop('/notes/3')),
        breached,
      )
      await releaseRoundFork(r.state, r.core)
    })
    assert.throws(() => scope.assertClean(), breached)
    assert.deepEqual(r.live.hops, [])
    assert.deepEqual(r.disposed, [F1])
  })

  it('a twins scope after a plain hop refuses instead of splitting the round', async t => {
    const r = await roundOf(t)
    await r.hop('/notes/1')
    const roleAt = (i: number) => (i === 0 ? 'race_parallel' : null)
    const twins = runTwinForks(r.core, r.state, 'usage', roleAt, async () => 0)
    await assert.rejects(twins, REFUSED)
    assert.equal(r.forks.length, 1)
  })
})

const READ = { oracle: 'tenancy_canary', mode: 'read', timeoutMs: 4_000 } as const
/** bob's note, refused to alice, read signed out; `between` runs after the first HTTP hop. */
const readNote = (between = '') => `
  const text = kovo.mint('victimCanary')
  const made = await kovo.setup(() => kovo.user('bob').fetch('/notes', { method: 'POST', json: { text } }))
  ${between}
  const url = '/notes/' + (await made.json()).id
  await kovo.control(() => kovo.user('bob').fetch(url))
  await kovo.user('anonymous').fetch('/notes', { method: 'POST', json: { text: 'draft' } })
  await kovo.user('alice').fetch(url)
  await kovo.probe(() => kovo.user('anonymous').fetch(url))`

describe('whole proofs through the untouched kernel', () => {
  for (const twin of ['vulnerable', 'clean'] as const)
    it(`${twin} twin: two side-by-side proofs never meet, and the live target sees no hop`, async t => {
      const lab = await labOf(t, twin)
      const { host, counters } = loopbackProveHost(t, lab.live.origin, PERSONAS, {
        forkUniverse: lab.forkUniverse,
      })
      const script = readNote()
      const outs = await Promise.all([0, 1].map(() => host.runProofScript({ ...READ, script })))
      for (const out of outs)
        assert.equal(out.confirmed, twin === 'vulnerable', JSON.stringify(out))
      assert.deepEqual(lab.live.hops, [])
      const rounds = twin === 'vulnerable' ? 4 : 2
      assert.equal(lab.forks.length, rounds)
      assert.equal(lab.disposed.length, rounds)
      for (const fork of lab.forks) assert.equal(fork.notes.length, 1, 'one round wrote here')
      assert.equal(counters.get('coding_prove.fork.prove_auto_checked_out'), rounds)
    })
})

describe('kovo.fork is idempotent in a proof round', () => {
  it('after a hop, nested, repeated, and for hops after the callback: always the one fork', async t => {
    const r = await roundOf(t)
    await r.hop('/notes/1')
    const nested = () => r.fork(() => r.hop('/notes/2'))
    await r.fork(nested)
    await r.fork(() => r.hop('/notes/3'))
    await r.hop('/notes/4')
    assert.deepEqual(r.dialed(), Array(4).fill(`probe:${F1}`))
    assert.equal(r.forks.length, 1)
    assert.deepEqual(r.live.hops, [])
  })
})

describe('a hop or page no fork serves keeps the live target', () => {
  {
    const entry = 'a page of a run with a second approved origin'
    it(`${entry} first: the round stays canonical and checks no fork out`, async t => {
      const r = await roundOf(t)
      assert.equal((await scriptPageDialOf(r.core, r.state)).kind, 'canonical')
      await r.hop('/notes/1')
      assert.deepEqual(roundDbUniverseOf(r.state.fork), { kind: 'canonical' })
      assert.equal(r.forks.length, 0)
      assert.equal(r.live.hops.length, 1)
      assert.equal(r.state.fork.canonicalDemanded, false)
    })

    it(`${entry} after a hop: refused, and only a host-made fork asks for the live replay`, async t => {
      const auto = await roundOf(t)
      await auto.hop('/notes/1')
      assert.deepEqual(failureOf(await openPageDialOf(auto.core, auto.state)), ON_COPY)
      await assert.rejects(scriptPageDialOf(auto.core, auto.state), REFUSED)
      assert.equal(auto.state.fork.canonicalDemanded, true)
      const explicit = await roundOf(t)
      await explicit.fork(() => explicit.hop('/notes/1'))
      assert.deepEqual(failureOf(await openPageDialOf(explicit.core, explicit.state)), ON_COPY)
      assert.equal(explicit.state.fork.canonicalDemanded, false)
    })
  }

  it('a hop to another allowed origin: live when it comes first, refused once the round forked', async t => {
    const first = await roundOf(t)
    await first.hop('/notes/1', first.second.origin)
    await first.hop('/notes/1')
    assert.equal(first.forks.length, 0)
    assert.equal(first.live.hops.length, 1)
    const later = await roundOf(t)
    await later.hop('/notes/1')
    await assert.rejects(later.hop('/notes/1', later.second.origin), REFUSED)
    assert.equal(later.state.fork.canonicalDemanded, true)
    assert.deepEqual(later.second.hops, [])
  })

  it('the runner replays an auto-forked round once on the live target; an explicit fork is never replayed', async t => {
    const lab = await labOf(t)
    const second = await serveUniverse(t, 'vulnerable')
    const { host, counters } = loopbackProveHost(t, lab.live.origin, PERSONAS, {
      forkUniverse: lab.forkUniverse,
      allowedOrigins: [lab.live.origin, second.origin],
    })
    // The scripted broker grants the target alone, so the live replay's own hop there is refused: caught, never sent.
    const elsewhere = `await kovo.user('bob').fetch('${second.origin}/login')`
    const replays = () => counters.get('coding_prove.fork.prove_auto_canonical_replay') ?? 0
    const explicit = `await kovo.fork(async () => {${readNote(elsewhere)}})`
    const refused = await host.runProofScript({ ...READ, script: explicit })
    assert.equal(refused.reasonCode, 'fork_scope_unsupported', JSON.stringify(refused))
    assert.equal(replays(), 0)
    assert.deepEqual(lab.live.hops, [])

    const out = await host.runProofScript({ ...READ, script: readNote(elsewhere) })
    assert.notEqual(out.reasonCode, 'fork_scope_unsupported', JSON.stringify(out))
    assert.ok(replays() >= 1)
    assert.equal(lab.live.hops[0], 'bob POST /notes')
    assert.equal(lab.disposed.length, lab.forks.length)
  })
})

describe('kovo.fork hands its callback result back inside the realm', () => {
  const forkScript = (body: string) => `
    await kovo.fork(async () => { await kovo.user('bob').fetch('/notes/1'); ${body} })`

  it('a plain object result reaches the script as the same object', async t => {
    const lab = await labOf(t)
    const { host } = loopbackProveHost(t, lab.live.origin, PERSONAS, {
      forkUniverse: lab.forkUniverse,
    })
    const out = await host.runProofScript({
      ...READ,
      script: `const made = { id: 7 }
        const got = ${forkScript('return made').trim()}
        console.log('same', got === made)`,
    })
    assert.match(consoleTextOf(out), /^same true$/m, JSON.stringify(out))
  })

  it('a slow `then` getter on the result is cut by the round watchdog, never run on the host', async t => {
    const lab = await labOf(t)
    const { host } = loopbackProveHost(t, lab.live.origin, PERSONAS, {
      forkUniverse: lab.forkUniverse,
    })
    // The callback's own await reads `then` once in the realm. Each later read outlasts the round: only a read outside
    // the watchdog can finish it and print.
    const out = await host.runProofScript({
      ...READ,
      timeoutMs: 500,
      script: `let reads = 0
        ${forkScript(`return { get then() {
          if (reads++ === 0) return undefined
          console.log('late read')
          const end = Date.now() + 1500
          while (Date.now() < end) {}
          console.log('outlived the watchdog')
        } }`)}`,
    })
    assert.equal(out.reasonCode, 'sandbox_timeout', JSON.stringify(out))
    assert.match(consoleTextOf(out), /^late read$/m)
    assert.doesNotMatch(consoleTextOf(out), /outlived the watchdog/)
  })
})

describe('a page lives on the round fork alone', () => {
  it('its writes need no live-write judgement, and a mint only the live target witnesses asks for the live replay', async t => {
    const r = await roundOf(t, 'forks', [])
    const page = await scriptPageDialOf(r.core, r.state)
    assert.ok(page.kind === 'fork' && r.counters.includes('coding_prove.fork.browser_auto_forked'))
    await forkPageGuard(r.core, r.state, page).admit({ method: 'POST', url: `${r.live.origin}/x` })
    assert.equal(r.state.fork.canonicalDemanded, false)
    r.state.oobMints.push({} as (typeof r.state.oobMints)[number])
    const late = pageHopDialOf(r.core, r.state, page, r.live.origin)
    await assert.rejects(late, REFUSED)
    assert.equal(r.state.fork.canonicalDemanded, true)
    assert.deepEqual(r.live.hops, [])
  })
})

describe('fail closed', () => {
  it('a broken checkout is fork_unavailable for every hop, never a live one', async t => {
    const r = await roundOf(t, 'not_started')
    await assert.rejects(r.hop('/notes/1'), /fork_unavailable — not_started/)
    await assert.rejects(r.hop('/notes/2'), /fork_unavailable — not_started/)
    await assert.rejects(
      r.fork(() => assert.fail('the callback never runs')),
      /fork_unavailable/,
    )
    await assert.rejects(r.hop('/notes/3'), REFUSED)
    assert.deepEqual(r.live.hops, [])
  })

  for (const refusal of ['engine_unforkable', 'template_retargeting'] as const)
    it(`${refusal}: a target never proven forkable runs live, but never an explicit kovo.fork`, async t => {
      const r = await roundOf(t, refusal)
      await Promise.all([r.hop('/notes/1'), r.hop('/notes/2')])
      assert.equal(r.live.hops.length, 2)
      assert.equal(r.counters.filter(c => c.endsWith('.prove_auto_live_fallback')).length, 1)
      assert.deepEqual(roundDbUniverseOf(r.state.fork), { kind: 'canonical' })
      const asked = await roundOf(t, refusal)
      const never = () => assert.fail('the callback never runs')
      await assert.rejects(asked.fork(never), /fork_unavailable/)
      await assert.rejects(asked.hop('/notes/1'), REFUSED)
      assert.deepEqual(asked.live.hops, [])
    })

  it('an FS sentinel listing that already read the live drop dir keeps the round live', async t => {
    const r = await roundOf(t)
    const tree = { name: 'kovo-fs-a', secretName: 's', secret: 'x', snapshots: { length: 1 } }
    r.state.fork.sentinels.planted.push(tree)
    await r.hop('/notes/1')
    assert.equal(r.forks.length, 0)
    assert.equal(tree.snapshots.length, 1)
  })
})
