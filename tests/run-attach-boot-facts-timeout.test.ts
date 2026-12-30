/**
 * The pre-drive attach boot-facts engine reads (`docker ps` / `docker inspect`) are bounded by a registered probe
 * timeout: a wedged container engine degrades the step to `probe_timeout` instead of stalling the run before
 * `source.drive()`, while the run's own cancellation still propagates. The only fake is the outer-edge container-CLI
 * `exec`, which hangs until its `AbortSignal` fires (exactly what a wedged engine child does under `runEngineArgv`).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { originBootFactsOf } from '../src/server/boundary/transport/origin-recovery-probe.ts'
import { seedAttachBootFacts } from '../src/server/orchestration/run-attach-boot-facts.ts'
import { LAB_ATTACH_BOOT_FACTS_PROBE_TIMEOUT_MS } from '../src/server/run-safety-budgets.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'

/** A container CLI that never answers: every call settles only by rejecting when its signal aborts. */
function wedgedEngine(argvs: string[][]) {
  return {
    run: (argv: readonly string[], signal: AbortSignal): Promise<string> => {
      argvs.push([...argv])
      return new Promise((_, reject) => {
        signal.addEventListener('abort', () => reject(signal.reason as Error), { once: true })
      })
    },
    listSqliteFiles: noSqliteSearch,
    readSession: HERMETIC_READS,
  }
}

function attachInput(origin: string, signal: AbortSignal, argvs: string[][], events: unknown[]) {
  return {
    runId: 'run-attach-timeout',
    primaryOrigin: origin,
    labBooted: false,
    deadlineMs: Date.now() + 60_000,
    signal,
    execFor: () => wedgedEngine(argvs),
    event: (kind: string, _message: string, detail: Record<string, unknown>) =>
      void events.push({ kind, detail }),
  }
}

describe('attach boot facts: the pre-drive engine read is bounded by a registered probe timeout', () => {
  it('the default bound is the registered safety budget', () => {
    assert.ok(LAB_ATTACH_BOOT_FACTS_PROBE_TIMEOUT_MS > 0)
  })

  it('a wedged engine degrades to probe_timeout (reported, nothing recorded) instead of hanging', async () => {
    const origin = 'http://127.0.0.1:47101'
    const argvs: string[][] = []
    const events: unknown[] = []
    const outcome = await seedAttachBootFacts(
      attachInput(origin, new AbortController().signal, argvs, events),
      50,
    )
    assert.deepEqual(outcome, { kind: 'probe_timeout', timeoutMs: 50 })
    assert.deepEqual(events, [
      { kind: 'lab.attach.boot_facts', detail: { origin, kind: 'probe_timeout', timeoutMs: 50 } },
    ])
    assert.equal(argvs[0]?.[0], 'ps', 'the wedged read was the first engine call')
    assert.equal(originBootFactsOf(origin), null)
  })

  it('run cancellation still propagates promptly (rethrown, never degraded)', async () => {
    const origin = 'http://127.0.0.1:47102'
    const run = new AbortController()
    const events: unknown[] = []
    const pending = seedAttachBootFacts(attachInput(origin, run.signal, [], events), 60_000)
    const reason = new Error('run cancelled')
    setImmediate(() => run.abort(reason))
    await assert.rejects(pending, err => err === reason)
    assert.deepEqual(events, [])
    assert.equal(originBootFactsOf(origin), null)
  })
})
