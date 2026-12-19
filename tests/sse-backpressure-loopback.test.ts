/**
 * SSE backpressure loopback (SL2-07 F1): a 20k-event backlog streamed to a reader that is slow or
 * stopped must never freeze the event loop, must stop reading the store once the queue is full,
 * must resume as soon as the reader pulls (no waiting for the 15s keepalive), and must stay
 * revocable by the kill switch mid-backlog.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, describe, test } from 'node:test'
import { eventsResponse } from '../src/actions/run-events.ts'
import { historyBackfillNotice } from '../src/components/run/history-backfill.ts'
import type { HistoryBackfillOutcome } from '../src/components/run/history-backfill.ts'
import { getAppRuntime, store } from '../src/server/app-runtime.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

const BACKLOG = 20_000

let dir = ''
let prevDataDir: string | undefined
let runId = ''

const settle = (ms: number) => new Promise(resolve => setTimeout(resolve, ms))

/** Max observed delay of a 0ms timer re-armed back to back over `windowMs`. */
async function maxTimerLag(windowMs: number): Promise<number> {
  let worst = 0
  const end = Date.now() + windowMs
  while (Date.now() < end) {
    const t0 = performance.now()
    await new Promise(resolve => setTimeout(resolve, 0))
    worst = Math.max(worst, performance.now() - t0)
  }
  return worst
}

function countEventIds(text: string): number[] {
  const ids: number[] = []
  for (const m of text.matchAll(/^id: (\d+)$/gm)) ids.push(Number(m[1]))
  return ids
}

describe('SSE run-event stream backpressure (pull-driven drain)', () => {
  before(() => {
    prevDataDir = process.env.KOVO_DATA_DIR
    dir = mkdtempSync(join(tmpdir(), 'kovo-sse-backpressure-'))
    process.env.KOVO_DATA_DIR = dir
    const db = store()
    const project = db.createProject({
      requestId: randomUUID(),
      name: 'SSE Backpressure',
      seeds: ['https://app.example.test'],
      environment: 'public',
    })
    const run = db.createRun({
      requestId: randomUUID(),
      projectId: project.id,
      goal: 'Stream a large backlog under backpressure',
      sourceMode: 'public',
      capabilityTier: 1,
      approvalPolicy: 'auto_review',
      approvedPersonaIds: [],
      budgetUsd: 5,
      budgetRequests: 0,
      maxRpsPerOrigin: 3,
      workerConcurrency: 2,
      workerMaxTurns: 20,
    })
    runId = run.id
    const base = db.eventsAfter(runId, 0, 1_000_000).length
    for (let i = 0; i < BACKLOG; i += 1) db.event(runId, 'run.note', `backlog ${i}`)
    assert.equal(db.eventsAfter(runId, 0, 1_000_000).length, base + BACKLOG)
  })

  after(() => {
    getAppRuntime({ dataDir: dir }).killSwitch.resetAll?.()
    if (prevDataDir === undefined) delete process.env.KOVO_DATA_DIR
    else process.env.KOVO_DATA_DIR = prevDataDir
    rmSync(dir, { recursive: true, force: true })
  })

  test('stalled reader: bounded store reads, responsive event loop, immediate resume on pull', async () => {
    const db = store()
    const origEventsAfter = db.eventsAfter.bind(db)
    let reads = 0
    db.eventsAfter = ((...args: Parameters<typeof db.eventsAfter>) => {
      reads += 1
      return origEventsAfter(...args)
    }) as typeof db.eventsAfter
    const ac = new AbortController()
    try {
      const res = eventsResponse(
        new Request(`http://localhost/api/runs/${runId}/events?since=0`, { signal: ac.signal }),
        runId,
      )
      assert.equal(res.status, 200)
      const reader = res.body!.getReader()

      // Nobody reads: the drain must stop after the queue fills instead of reading all 20 batches,
      // and timers must keep firing promptly while it runs.
      const lag = await maxTimerLag(150)
      const readsWhileStalled = reads
      assert.ok(
        readsWhileStalled >= 1,
        'the first pull() starts draining without waiting for keepalive',
      )
      assert.ok(
        readsWhileStalled < BACKLOG / 1000,
        `stalled reader must apply backpressure (store reads: ${readsWhileStalled})`,
      )
      assert.ok(
        lag < 250,
        `event loop stayed responsive while draining (max timer lag ${lag.toFixed(1)}ms)`,
      )

      // Reader resumes: every backlog event arrives in order, driven by pull() — far below 15s keepalive.
      const decoder = new TextDecoder()
      const ids: number[] = []
      let text = ''
      const started = Date.now()
      while (ids.length < BACKLOG) {
        const { value, done } = await reader.read()
        assert.equal(done, false, 'stream must stay open until the backlog is delivered')
        text += decoder.decode(value, { stream: true })
        const cut = text.lastIndexOf('\n\n')
        if (cut >= 0) {
          ids.push(...countEventIds(text.slice(0, cut + 2)))
          text = text.slice(cut + 2)
        }
      }
      checkPerfBudget({
        file: import.meta.filename,
        name: 'stalled-reader-bounded-store-reads-responsive',
        ms: Date.now() - started,
        budgetMs: 4_000,
      })
      assert.ok(reads > readsWhileStalled, 'reading resumed the store drain')
      for (let i = 1; i < ids.length; i += 1)
        assert.ok(ids[i] > ids[i - 1], 'event ids stay strictly ordered')
      assert.equal(new Set(ids).size, ids.length, 'no event is delivered twice')
      await reader.cancel()
    } finally {
      db.eventsAfter = origEventsAfter
      ac.abort()
    }
  })

  test('kill switch revocation closes a backpressured stream mid-backlog', async () => {
    const ac = new AbortController()
    const res = eventsResponse(
      new Request(`http://localhost/api/runs/${runId}/events?since=0`, { signal: ac.signal }),
      runId,
    )
    assert.equal(res.status, 200)
    const reader = res.body!.getReader()
    await reader.read()
    await settle(20)

    const killSwitch = getAppRuntime({ dataDir: dir }).killSwitch
    const t0 = Date.now()
    killSwitch.trip({ reason: 'sse backpressure loopback', trippedBy: 'test' })
    try {
      // Queued chunks may still be read out, but the stream must end promptly with no further store reads.
      let done = false
      let chunks = 0
      while (!done) {
        const next = await reader.read()
        done = next.done
        chunks += 1
        assert.ok(chunks < 10_000, 'stream must terminate after revocation')
      }
      checkPerfBudget({
        file: import.meta.filename,
        name: 'kill-switch-revocation-closes-a-backpressured',
        ms: Date.now() - t0,
        budgetMs: 1_000,
      })
    } finally {
      killSwitch.reset({ resetBy: 'test' })
      ac.abort()
    }
  })

  test('history backfill outcome copy: timeouts, failures, truncation surfaced; clean/cancelled silent', () => {
    const base: HistoryBackfillOutcome = {
      status: 'complete',
      targetCursor: 900,
      reachedId: 900,
      delivered: 900,
      truncated: 0,
    }
    assert.equal(historyBackfillNotice(base), null, 'a complete backfill says nothing')
    assert.equal(
      historyBackfillNotice({ ...base, status: 'cancelled', reachedId: 10, truncated: 40 }),
      null,
    )
    assert.match(
      historyBackfillNotice({ ...base, delivered: 500, truncated: 400 }) ?? '',
      /400 older events were skipped/,
    )
    assert.match(
      historyBackfillNotice({ ...base, status: 'timeout', reachedId: 640 }) ?? '',
      /stopped at #640 of #900/,
    )
    assert.match(
      historyBackfillNotice({ ...base, status: 'timeout', reachedId: 0, delivered: 0 }) ?? '',
      /timed out/,
    )
    assert.match(
      historyBackfillNotice({ ...base, status: 'failed', reachedId: 0, delivered: 0 }) ?? '',
      /could not be loaded/,
    )
  })
})
