/**
 * The run page over a connection that goes quiet for a moment while the event history loads (an SSH tunnel; loopback never
 * does). Real page, store, event stream and HTTP; only the silence is scripted.
 * Activity must still hold the newest events, without a hole between them and the live stream.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { Readable } from 'node:stream'
import test, { type TestContext } from 'node:test'
import { setTimeout as sleep } from 'node:timers/promises'
import { answer, openPage, settle } from './helpers/web-page.ts'
import {
  historyBackfillNotice,
  hydrateHistoricalEvents,
} from '../src/components/run/history-backfill.ts'
import { eventsResponse } from '../src/actions/run-events.ts'
import { createActionContext } from '../src/server/app/action-context.ts'
import { runProjectionRpc } from '../src/server/app/rpc/run-projection.ts'
import { getAppRuntime } from '../src/server/app-runtime.ts'
import { makeTempDir, setupApprovedRun, withEnv } from './v4-tier-helpers.ts'

// After the helper has run: a static import would load the real `@tanstack/react-start` before its hooks are there.
const actions = await import('../src/actions.ts')
const { Route: runRoute } = await import('../src/routes/runs.$runId.tsx')

const EVENTS = 6000
const QUIET_AFTER = 3000

/** Opens Activity on a run of `EVENTS` events; the connection is silent once for `quietMs`, half way through the history. */
async function activityAfter(t: TestContext, quietMs: number) {
  const dataDir = makeTempDir(t, 'kovo-history-stall-')
  await withEnv({ KOVO_DATA_DIR: dataDir }, async () => {
    const runtime = getAppRuntime()
    const { store } = runtime
    const { runId } = await setupApprovedRun(store, {})
    store.client.exec('BEGIN')
    for (let n = 1; n <= EVENTS; n += 1)
      store.event(runId, 'broker.allowed', `Allowed request ${n}.`, {})
    store.client.exec('COMMIT')
    const ids = store.eventsAfter(runId, 0, EVENTS * 2).map(event => event.id)

    const server = createServer((req, res) => {
      const gone = new AbortController()
      res.on('close', () => gone.abort())
      const response = eventsResponse(
        new Request(`http://127.0.0.1${req.url}`, { signal: gone.signal }),
        runId,
      )
      res.writeHead(response.status, Object.fromEntries(response.headers))
      let sent = 0
      const quietOnce = async function* (chunks: AsyncIterable<Uint8Array>) {
        for await (const chunk of chunks) {
          const before = sent
          sent += Buffer.from(chunk).toString().split('\ndata: ').length - 1
          yield chunk
          if (before < QUIET_AFTER && sent >= QUIET_AFTER) await sleep(quietMs)
        }
      }
      Readable.from(quietOnce(response.body! as unknown as AsyncIterable<Uint8Array>))
        .on('error', () => res.destroy())
        .pipe(res)
    })
    await new Promise<void>(done => server.listen(0, '127.0.0.1', done))
    const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
    const realFetch = globalThis.fetch
    t.mock.method(globalThis, 'fetch', (url: string, init?: RequestInit) =>
      realFetch(new URL(url, origin), init),
    )
    const ctx = createActionContext({ store: () => store })
    const askedBefore: (number | undefined)[] = []
    answer(actions.runData, data => runProjectionRpc.runData(ctx, data))
    answer(actions.runShellData, data => runProjectionRpc.runShellData(ctx, data))
    answer(actions.readRunEventsPage, async (data: { runId: string; beforeId?: number }) => {
      askedBefore.push(data.beforeId)
      if (askedBefore.length === 2) await sleep(quietMs)
      return runProjectionRpc.readRunEventsPage(ctx, data)
    })
    try {
      const page = await openPage(t, runRoute, '/runs/$runId', `/runs/${runId}?view=activity`)
      await settle(2500)
      const shown = page.text()
      const loaded = Number(/Showing the latest ([\d,]+) of/.exec(shown)?.[1]?.replaceAll(',', ''))
      assert.ok(loaded > 0, shown)
      const newestRow = Math.max(
        ...[...shown.matchAll(/Allowed request (\d+)\./g)].map(m => Number(m[1])),
      )
      assert.equal(
        newestRow,
        EVENTS,
        `the newest event is listed; "the latest ${loaded}" end at request ${newestRow}`,
      )
      // "The latest N" are the newest N of the log: what comes next is right before them, so nothing is skipped.
      await page.click('Load older')
      assert.equal(askedBefore.at(-1), ids.at(-loaded))
    } finally {
      server.closeAllConnections()
      server.close()
      await runtime.dispose()
    }
  })
}

test('Activity holds the newest events of a long run', t => activityAfter(t, 0))

test('Activity holds the newest events of a long run when the connection was quiet for 600 ms', t =>
  activityAfter(t, 600))

test('a history that stops early keeps the newest events and says where it stopped', async () => {
  const load = async (second: (signal: AbortSignal) => Promise<never>) => {
    const loaded: number[] = []
    let calls = 0
    const outcome = await hydrateHistoricalEvents(5000, {
      ...{ signal: new AbortController().signal, maxEvents: 2000 },
      readPage: async ({ beforeId, limit }, signal) => {
        calls += 1
        if (calls === 2) return second(signal)
        const events = Array.from({ length: limit }, (_, i) => ({
          id: beforeId - limit + i,
          kind: 'k',
        }))
        return { events, hasMore: true, oldestId: events[0]!.id }
      },
      onBatch: batch => void loaded.unshift(...batch.map(event => event.id)),
      onQuarantine: () => assert.fail('no event is malformed'),
    })
    assert.equal(loaded.at(-1), 5000, 'the history touches the cursor the live stream resumes at')
    assert.equal(loaded[0], outcome.reachedId)
    assert.equal(loaded.length, 5000 - outcome.reachedId + 1, 'no hole')
    return {
      status: outcome.status,
      notice: historyBackfillNotice(outcome) ?? '',
      from: outcome.reachedId,
    }
  }
  const failed = await load(() => Promise.reject(new TypeError('Failed to fetch')))
  assert.equal(failed.status, 'failed')
  assert.ok(failed.notice.includes(`before #${failed.from} could not be loaded`), failed.notice)

  const silent = await load(
    signal =>
      new Promise((_, reject) => {
        // `AbortSignal.timeout` alone does not keep Node alive; a pending request would.
        const pending = setInterval(() => {}, 1000)
        signal.addEventListener('abort', () => {
          clearInterval(pending)
          reject(signal.reason)
        })
      }),
  )
  assert.equal(silent.status, 'timeout')
  assert.ok(silent.notice.includes(`stopped at #${silent.from}`), silent.notice)
})
