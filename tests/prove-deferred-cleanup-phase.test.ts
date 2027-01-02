/**
 * `afterEach` cleanup phase: a cleanup that never settles (awaiting a parked halted `kovo.*` call, or a promise
 * nothing can settle) is abandoned at the round clock's phase end instead of holding every later LIFO entry — the
 * round's host teardown, registered first — forever; entries run after the phase see its aborted signal.
 */
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import {
  openProveRealm,
  ProveRoundClock,
} from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'
import {
  effectiveRoundSignal,
  runDeferredCleanups,
} from '../src/server/verify/coding-prove/prove-round-lifecycle.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { renderCleanupWarningLine } from '../src/server/engine/coding-swarm/kovo-run-cleanup-warnings.ts'

const PERSONAS = [
  { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
] as const

function driven() {
  const clock = new ProveRoundClock(liveHostRuntime)
  return { realm: openProveRealm(clock).realm, clock }
}

describe('deferred cleanup phase', () => {
  it('a never-settling cleanup is abandoned at phase end; earlier-registered teardown still runs', async () => {
    const counters: string[] = []
    const ran: string[] = []
    const neverSignal = new AbortController().signal
    let teardownSignal = neverSignal
    const deferred = [
      () => {
        ran.push('host_teardown')
        teardownSignal = effectiveRoundSignal(neverSignal)
      },
      () => {
        ran.push('stuck')
        return new Promise<never>(() => {})
      },
    ]
    const started = Date.now()
    await runDeferredCleanups(deferred, 40, n => counters.push(n), driven())
    checkPerfBudget({
      file: import.meta.filename,
      name: 'stuck-cleanup-phase-end',
      ms: Date.now() - started,
      budgetMs: 2_000,
    })
    assert.deepEqual(ran, ['stuck', 'host_teardown'], 'LIFO order, teardown not starved')
    assert.notEqual(teardownSignal, neverSignal, 'teardown runs under the cleanup phase signal')
    assert.equal(teardownSignal.aborted, true, 'an entry run after phase end cannot reach the wire')
    assert.ok(counters.includes('coding_prove.deferred_cleanup_grace_exceeded'))
    assert.ok(counters.includes('coding_prove.deferred_cleanup_after_phase'))
  })

  it('settled cleanups run in LIFO order under a live signal and end the phase early', async () => {
    const counters: string[] = []
    const seen: boolean[] = []
    const root = new AbortController()
    root.abort()
    const step = async () => {
      await new Promise(resolve => setImmediate(resolve))
      seen.push(effectiveRoundSignal(root.signal).aborted)
    }
    const started = Date.now()
    await runDeferredCleanups([step, step], 5_000, n => counters.push(n), driven())
    checkPerfBudget({
      file: import.meta.filename,
      name: 'settled-cleanups-no-grace',
      ms: Date.now() - started,
      budgetMs: 1_000,
    })
    assert.deepEqual(
      seen,
      [false, false],
      'cleanups see their own live signal, not the halted script signal',
    )
    assert.deepEqual(counters, [])
  })

  it('a round whose cleanup awaits a parked script call finishes; the halted call never sends', async () => {
    const sent: string[] = []
    const counters: string[] = []
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      runId: 'deferred-cleanup-parked',
      targetOrigin: 'http://127.0.0.1:9',
      personas: attestedPersonas([...PERSONAS]),
      onCounter: (name: string) => counters.push(name),
      send: async (_persona, req) => {
        sent.push(`${req.method} ${new URL(req.url).pathname}`)
        return { status: 200, headers: {}, body: '{}' }
      },
    })
    const started = Date.now()
    await host.runProofScript({
      oracle: 'tenancy_canary',
      timeoutMs: 150,
      script: `
        let go
        const gate = new Promise(r => { go = r })
        const later = gate.then(() => kovo.user('alice').fetch('/halted', { method: 'DELETE' }))
        afterEach(async () => { go(); await later })
        await kovo.user('alice').fetch('/read')
      `,
    })
    checkPerfBudget({
      file: import.meta.filename,
      name: 'parked-cleanup-round',
      ms: Date.now() - started,
      budgetMs: 5_000,
    })
    assert.deepEqual(sent, ['GET /read'])
    assert.ok(counters.includes('coding_prove.halted_call_parked'))
    assert.ok(counters.includes('coding_prove.deferred_cleanup_grace_exceeded'))
    // The round's websocket teardown (registered before the script ran) still ran after the stuck cleanup.
    assert.ok(counters.includes('coding_prove.deferred_cleanup_after_phase'))
  })

  /** A 300ms round on a real server whose `DELETE /slow` takes 600ms; `last` is registered last, so it runs first. */
  async function roundWithCleanups(t: TestContext, last: string) {
    const seen: string[] = []
    const listener = await listenDisposable(
      t,
      (req, res) => {
        seen.push(`${req.method} ${req.url}`)
        const answer = () => res.writeHead(200, { 'content-type': 'application/json' }).end('{}')
        if (req.url === '/slow') setTimeout(answer, 600)
        else answer()
      },
      { host: '127.0.0.1' },
    )
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      runId: 'deferred-cleanup-abandoned',
      targetOrigin: listener.origin,
      personas: attestedPersonas([...PERSONAS]),
      send: async (_persona, req, signal) => {
        const res = await fetch(req.url, { method: req.method ?? 'GET', signal })
        return { status: res.status, headers: {}, body: await res.text() }
      },
    })
    const out = await host.runProofScript({
      oracle: 'tenancy_canary',
      timeoutMs: 300,
      script: `
        afterEach(() => kovo.user('alice').fetch('/queued', { method: 'DELETE' }))
        afterEach(${last})
        await kovo.user('alice').fetch('/read')
      `,
    })
    return { seen, warnings: out.cleanupWarnings ?? [] }
  }

  it('every script cleanup the time limit cut off leaves a typed `abandoned` warning', async t => {
    const { seen, warnings } = await roundWithCleanups(
      t,
      `async () => {
        await kovo.user('alice').fetch('/first', { method: 'DELETE' })
        await new Promise(resolve => setTimeout(resolve, 5_000))
        await kovo.user('alice').fetch('/second', { method: 'DELETE' })
      }`,
    )
    assert.deepEqual(
      warnings.filter(w => w.round === 1),
      [
        { kind: 'abandoned', round: 1, progress: 'in_flight' },
        { kind: 'abandoned', round: 1, progress: 'not_started' },
      ],
    )
    assert.ok(seen.includes('DELETE /first'))
    assert.ok(!seen.includes('DELETE /second'))
    assert.ok(!seen.includes('DELETE /queued'), 'a cleanup reported as not started never sent')
    const [inFlight, notStarted] = warnings.map(renderCleanupWarningLine)
    assert.match(inFlight!, /^cleanup_warning r1: afterEach ran out of time/)
    assert.match(notStarted!, /^cleanup_warning r1: afterEach never ran/)
  })

  it('a cleanup whose request outlasts the limit is awaited (target time is credited): no warning', async t => {
    const { seen, warnings } = await roundWithCleanups(
      t,
      `() => kovo.user('alice').fetch('/slow', { method: 'DELETE' })`,
    )
    assert.ok(seen.includes('DELETE /queued'))
    assert.deepEqual(warnings, [])
  })
})
