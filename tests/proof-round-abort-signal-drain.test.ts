/**
 * Per-child proof-round cancellation + strict bridge `drain -> close` custody, over a real 127.0.0.1 loopback target:
 *   1. A swarm worker's proof round runs on `AbortSignal.any([runSignal, childController.signal])` (stamped on its
 *      host caller by `withWorkerIdentity`): the Root's `stop_worker` aborts that child's active round promptly, while a
 *      sibling's round and the run signal stay live.
 *   2. `drainProofs` awaits the aborted child's round settlement (no drain timer), records `kernel.proof_drain_ms`, and
 *      only then may the bridge close its transcript.
 */
import assert from 'node:assert/strict'
import { createServer, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import test, { type TestContext } from 'node:test'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import type { RuntimeRoundCaller } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { createSeamKernelPort } from '../src/server/engine/coding-swarm/seam-kernel-port.ts'
import {
  roundCancelOf,
  withWorkerIdentity,
} from '../src/server/engine/coding-swarm/seam-worker-identity.ts'
import type { MinimalSwarmRuntime } from '../src/server/engine/coding-swarm/worker-loop.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

/**
 * A real seam kernel port over a 127.0.0.1 loopback target: every request parks until the test releases its path; a
 * request whose socket closes before its response ended was aborted on the wire by its round signal.
 */
async function harness(t: TestContext, run: AbortController) {
  const counters = new Map<string, number>()
  /** Seam counter bumps and bridge steps in host order (a settled round bumps its verdict before it resolves). */
  const log: string[] = []
  const aborted: string[] = []
  const parked = new Map<string, ServerResponse>()
  const server = createServer((req, res) => {
    const path = new URL(req.url ?? '/', 'http://loopback').pathname
    parked.set(path, res)
    res.on('close', () => void (res.writableEnded || aborted.push(path)))
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(() => (server.closeAllConnections(), server.close()))
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  const kernel = createSeamKernelPort(
    {
      runId: 'proof-abort-signal',
      seam: {
        hostRuntime: liveHostRuntime,
        browser: null,
        deadlineMs: Date.now() + 60_000,
        signal: run.signal,
        storage: { event: () => {}, run: (id: string) => ({ id, approvedPersonaIds: [] }) },
        v9FsSentinel: { kind: 'host_local_tmp', reason: 'loopback_fixture' },
      },
      counters,
      bump: (name: string, delta = 1) => {
        log.push(name)
        counters.set(name, (counters.get(name) ?? 0) + delta)
      },
    } as unknown as Parameters<typeof createSeamKernelPort>[0],
    async (_persona, req, signal) => {
      const res = await fetch(req.url, { method: req.method ?? 'GET', signal })
      return {
        status: res.status,
        headers: Object.fromEntries(res.headers),
        body: await res.text(),
      }
    },
    [origin],
    [{ id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} }],
  )
  /** One pool child: its own controller, the composed signal, and its identity-stamped runtime view. */
  const child = (workerId: string) => {
    const controller = new AbortController()
    const signal = AbortSignal.any([run.signal, controller.signal])
    const rt = withWorkerIdentity(
      { broker: {}, kernel } as unknown as MinimalSwarmRuntime,
      workerId,
      signal,
      new AbortController().signal,
      { refusedWrite: () => {} },
    )
    const prove = (path: string) =>
      rt.kernel.runProofScript({
        oracle: 'tenancy_canary',
        timeoutMs: 20_000,
        script: `await kovo.http('alice', { url: '${path}' })`,
      })
    return { controller, prove }
  }
  const sent = async (path: string): Promise<void> => {
    while (!parked.has(path)) await new Promise(resolve => setTimeout(resolve, 5))
  }
  const release = (path: string): void => {
    const res = parked.get(path)!
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end('{}')
  }
  return { kernel, counters, log, aborted, parked, child, sent, release }
}

test('stop_worker aborts only that child proof round; the sibling round and the run signal stay live', async t => {
  const run = new AbortController()
  const h = await harness(t, run)
  const [a, b] = [h.child('w-a'), h.child('w-b')]
  const started = Date.now()
  const proofA = a.prove('/api/slow-a')
  const proofB = b.prove('/api/slow-b')
  await Promise.all([h.sent('/api/slow-a'), h.sent('/api/slow-b')])

  a.controller.abort(new Error('stop_worker: pivot'))
  const outA = await proofA
  assert.equal(outA.confirmed, false)
  assert.equal(outA.reasonCode, 'run_aborted', JSON.stringify(outA))
  checkPerfBudget({
    file: import.meta.filename,
    name: 'child-stop-ends-round',
    ms: Date.now() - started,
    budgetMs: 5_000,
  })
  await new Promise(resolve => setTimeout(resolve, 20)) // the server observes the aborted socket close
  assert.deepEqual(
    h.aborted,
    ['/api/slow-a'],
    'only the stopped child request was aborted on the wire',
  )
  assert.equal(run.signal.aborted, false, 'the run signal is untouched')

  h.release('/api/slow-b')
  const outB = await proofB
  assert.notEqual(outB.reasonCode, 'run_aborted', 'the sibling round settled on its own')
  assert.deepEqual(h.aborted, ['/api/slow-a'])

  const late = await a.prove('/api/after-stop')
  assert.equal(late.reasonCode, 'run_aborted', 'a stopped child never starts another round')
  assert.equal(h.parked.has('/api/after-stop'), false, 'no request reached the wire')
})

test('drainProofs awaits the stopped child round with no drain timer, then the bridge closes (drain -> close)', async t => {
  const run = new AbortController()
  const h = await harness(t, run)
  const a = h.child('w-a')
  const proof = a.prove('/api/slow-a')
  await h.sent('/api/slow-a')
  const close = h.kernel.drainProofs().then(() => h.log.push('transcript_close'))
  await new Promise(resolve => setTimeout(resolve, 50))
  assert.equal(
    h.log.includes('transcript_close'),
    false,
    'drain holds while the round runs (no timer settles it)',
  )

  a.controller.abort(new Error('stop_worker: done'))
  await close
  const at = (name: string) => h.log.indexOf(name)
  assert.ok(at('kernel.rejected.run_aborted') >= 0, h.log.join(','))
  assert.ok(
    at('kernel.rejected.run_aborted') < at('kernel.proof_drain_ms'),
    'the round settled inside the drain',
  )
  assert.equal(
    h.log.at(-1),
    'transcript_close',
    'the transcript closes only after the drain resolved',
  )
  assert.equal((await proof).reasonCode, 'run_aborted')
  await new Promise(resolve => setTimeout(resolve, 20))
  assert.deepEqual(h.aborted, ['/api/slow-a'], 'the stop aborted the in-flight request on the wire')
  assert.equal(h.counters.get('kernel.proof_drain_awaited'), 1)
  const drainMs = h.counters.get('kernel.proof_drain_ms')
  assert.ok(drainMs !== undefined && drainMs >= 40, `drain wall time recorded: ${drainMs}`)
  assert.equal(run.signal.aborted, false)
})

test('roundCancelOf: run-session rounds ride the run signal; a worker composes its own', () => {
  const run = new AbortController()
  const child = new AbortController()
  const caller: RuntimeRoundCaller = {
    kind: 'swarm_worker',
    workerId: 'w',
    signal: child.signal,
    sessionEnd: new AbortController().signal,
    refusedWrites: { refusedWrite: () => {} },
  }
  assert.equal(roundCancelOf(run.signal, undefined), run.signal)
  assert.equal(roundCancelOf(run.signal, { kind: 'run_session' }), run.signal)
  assert.equal(roundCancelOf(null, { kind: 'run_session' }), null)
  assert.equal(roundCancelOf(null, caller), child.signal)
  const composed = roundCancelOf(run.signal, caller)!
  assert.equal(composed.aborted, false)
  child.abort()
  assert.equal(composed.aborted, true)
  assert.equal(run.signal.aborted, false)
})
