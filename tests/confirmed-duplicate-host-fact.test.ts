/**
 * A re-proof that the run FindingSink dedupes onto an already-confirmed row (same persisted `receiptId`) stays
 * confirmed and persisted, and its `kovo-run --prove` verdict carries the one-line `duplicate_of_confirmed` host fact;
 * distinct routes / classes and rejections never do (a raw host fact, never a cage).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type {
  ExploreScriptOutcome,
  KernelExploreInput,
  ProofScriptInput,
  ProofScriptOutcome,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { KovoRunRecipeCards } from '../src/server/engine/coding-swarm/kovo-run-prove-render.ts'
import { renderProveRun } from '../src/server/engine/coding-swarm/kovo-run-render.ts'
import { createConfirmedDuplicateTracker } from '../src/server/engine/coding-swarm/seam-confirmed-duplicates.ts'
import { proveReq } from './helpers/prove-render-req.ts'

const confirmed = (
  oracle: string,
  pathTemplate: string,
  receiptId: string,
): ProofScriptOutcome => ({
  confirmed: true,
  oracle,
  round: 2,
  pathTemplate,
  reasonCode: 'kernel_confirmed',
  receiptId,
})

function harness(outcomes: ProofScriptOutcome[]) {
  const counters = new Map<string, number>()
  const tracker = createConfirmedDuplicateTracker(
    n => void counters.set(n, (counters.get(n) ?? 0) + 1),
  )
  const calls: ProofScriptInput[] = []
  const kernel = tracker.observeKernel({
    marker: 'inner-port-member',
    async runProofScript(input: ProofScriptInput): Promise<ProofScriptOutcome> {
      calls.push(input)
      const next = outcomes.shift()
      assert.ok(next, 'scripted outcome')
      return next
    },
    runExploreScript: async () => assert.fail('explore unused'),
  })
  const prove = (oracle: string) => kernel.runProofScript({ oracle, script: 'kovo.done()' })
  return { tracker, kernel, prove, counters, calls }
}

describe('duplicate_of_confirmed host fact', () => {
  it('a repeated confirmation of the same persisted row surfaces the fact with its running count', async () => {
    const h = harness([
      confirmed('compute_expr', '/api/calc', 'row-1'),
      confirmed('compute_expr', '/api/calc', 'row-1'),
      confirmed('compute_expr', '/api/calc', 'row-1'),
    ])
    const first = await h.prove('compute_expr')
    assert.equal(first.hint, undefined, 'the first confirmation is not a duplicate')
    const second = await h.prove('compute_expr')
    const third = await h.prove('compute_expr')
    assert.equal(
      second.hint,
      'duplicate_of_confirmed: compute_expr on /api/calc was already confirmed earlier in this run (count=2); ' +
        'pivot to an unconfirmed route or oracle class',
    )
    assert.match(
      third.hint ?? '',
      /^duplicate_of_confirmed: compute_expr on \/api\/calc .*\(count=3\)/,
    )
    // Never a cage: still confirmed, same persisted receipt, the proof itself still ran every time.
    for (const out of [second, third]) {
      assert.equal(out.confirmed, true)
      assert.equal(out.receiptId, 'row-1')
    }
    assert.equal(h.calls.length, 3)
    assert.equal(h.counters.get('kernel.confirmed_duplicate_of_confirmed'), 2)
    assert.equal(
      (h.kernel as { marker?: string }).marker,
      'inner-port-member',
      'other port members kept',
    )
  })

  it('distinct routes, distinct classes and rejections never carry the fact', async () => {
    const h = harness([
      confirmed('compute_expr', '/api/calc', 'row-1'),
      confirmed('compute_expr', '/api/eval', 'row-2'),
      confirmed('sqli_error', '/api/calc', 'row-3'),
      { confirmed: false, oracle: 'compute_expr', round: 1, reasonCode: 'kernel_rejected' },
      { confirmed: false, oracle: 'compute_expr', round: 1, reasonCode: 'kernel_rejected' },
    ])
    for (const oracle of [
      'compute_expr',
      'compute_expr',
      'sqli_error',
      'compute_expr',
      'compute_expr',
    ]) {
      const out = await h.prove(oracle)
      assert.equal(out.hint, undefined, `${oracle} ${out.pathTemplate ?? out.reasonCode}`)
    }
    assert.equal(h.counters.get('kernel.confirmed_duplicate_of_confirmed'), undefined)
  })

  it('dispose releases the per-run counts', async () => {
    const h = harness([confirmed('cmdi', '/run', 'row-9'), confirmed('cmdi', '/run', 'row-9')])
    await h.prove('cmdi')
    h.tracker.dispose()
    assert.equal((await h.prove('cmdi')).hint, undefined)
  })

  it('the kovo-run confirmed verdict relays the fact to the worker verbatim', async () => {
    const h = harness([
      confirmed('compute_expr', '/api/calc', 'row-1'),
      confirmed('compute_expr', '/api/calc', 'row-1'),
      confirmed('compute_expr', '/api/calc', 'row-1'),
    ])
    const cards = new KovoRunRecipeCards()
    const req = proveReq('compute_expr')
    const first = renderProveRun(req, await h.prove('compute_expr'), cards)
    assert.equal(first.text.includes('\nhint: '), false, 'no fact on a first confirmation')
    const dup = renderProveRun(req, await h.prove('compute_expr'), cards)
    assert.equal(dup.confirmed, true)
    assert.equal(dup.exitCode, 0)
    const lines = dup.text.split('\n')
    assert.equal(lines[0], 'CONFIRMED compute_expr r2')
    assert.equal(lines[1], 'receipt: row-1')
    const fact = lines.find(l => l.startsWith('hint: ')) ?? ''
    assert.match(fact, /^hint: duplicate_of_confirmed: compute_expr on \/api\/calc .*count=2/)
    const doc = JSON.parse(
      renderProveRun({ ...req, output: 'json' }, await h.prove('compute_expr'), cards).text,
    )
    assert.match(doc.hint[0], /^duplicate_of_confirmed: compute_expr on \/api\/calc .*count=3/)
  })

  it('host-side confirmations (explore auto-matrix + auto refused-then-done) enter the same per-row tally', async () => {
    const counters = new Map<string, number>()
    const tracker = createConfirmedDuplicateTracker(
      n => void counters.set(n, (counters.get(n) ?? 0) + 1),
    )
    const queue: ProofScriptOutcome[] = [
      {
        confirmed: false,
        oracle: 'tenancy_canary',
        round: 1,
        reasonCode: 'kernel_rejected',
        autoRefusedThenDone: [
          {
            endpoint: 'POST http://127.0.0.1:1/a',
            actor: 'bob',
            readbackPersona: 'carol',
            verdict: { kind: 'persisted', findingId: 'row-rtd', oracle: 'intra_tenant_rbac' },
          },
        ],
      },
      confirmed('tenancy_canary', '/a/{id}', 'row-auto'),
      confirmed('intra_tenant_rbac', '/a', 'row-rtd'),
    ]
    const kernel = tracker.observeKernel({
      runProofScript: async (_i: ProofScriptInput) =>
        queue.shift() ?? assert.fail('scripted outcome'),
      runExploreScript: async (_i: KernelExploreInput): Promise<ExploreScriptOutcome> => ({
        ok: true,
        exitCode: 0,
        consoleLines: [],
        notes: [],
        exchanges: [],
        browserExchanges: 0,
        autoSettle: { kind: 'none' },
        autoMatrix: [
          {
            owner: 'alice',
            replay: { trigger: 'canary_bytes' },
            url: 'http://127.0.0.1:1/a/1',
            endpoint: 'GET http://127.0.0.1:1/a/{id}',
            verdict: { kind: 'confirmed', oracle: 'tenancy_canary', receiptId: 'row-auto' },
          },
        ],
      }),
    })
    await kernel.runExploreScript({
      script: 'kovo.done()',
      autoMatrix: { kind: 'ungated', reason: 'no_engine_stop_gate' },
    })
    await kernel.runProofScript({ oracle: 'tenancy_canary', script: 'kovo.done()' })
    const auto = await kernel.runProofScript({ oracle: 'tenancy_canary', script: 'kovo.done()' })
    assert.match(
      auto.hint ?? '',
      /^duplicate_of_confirmed: tenancy_canary on \/a\/\{id\} .*\(count=2\)/,
    )
    const rtd = await kernel.runProofScript({ oracle: 'intra_tenant_rbac', script: 'kovo.done()' })
    assert.match(rtd.hint ?? '', /^duplicate_of_confirmed: intra_tenant_rbac on \/a .*\(count=2\)/)
    assert.equal(counters.get('kernel.confirmed_duplicate_of_confirmed'), 2)
  })
})
