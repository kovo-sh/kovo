/**
 * `afterEach` cleanup phase: a cleanup that never settles (awaiting a parked halted `kovo.*` call, or a promise
 * nothing can settle) is abandoned at the round clock's phase end instead of holding every later LIFO entry — the
 * round's host teardown, registered first — forever; entries run after the phase see its aborted signal.
 */
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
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
})
