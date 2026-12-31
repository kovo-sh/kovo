/**
 * `GET /api/runs/:id/events` as its route calls it (`eventsResponse`), over a real store: a client that comes back with the
 * id of the last event it saw gets the later ones only.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { eventsResponse } from '../src/actions/run-events.ts'
import { getAppRuntime } from '../src/server/app-runtime.ts'
import { makeTempDir, setupApprovedRun, withEnv } from './v4-tier-helpers.ts'

test('Last-Event-ID resumes after that event, and the stream holds no persona secret', async t => {
  const dataDir = makeTempDir(t, 'kovo-event-stream-')
  await withEnv({ KOVO_DATA_DIR: dataDir }, async () => {
    const runtime = getAppRuntime()
    const { store } = runtime
    assert.equal(store.directory, dataDir)
    const secret = 'SSE_SECRET_TOKEN_DO_NOT_LEAK_999'
    const { runId } = await setupApprovedRun(store, {
      personas: [{ handle: 'sse_user', roleLabel: 'User', authKind: 'bearer', secret }],
    })
    const seen = store.event(runId, 'phase.update', 'Phase 0 started', { endpoints: 1 })
    const missed = store.event(runId, 'phase.update', 'Phase 0 completed', { endpoints: 12 })

    const gone = new AbortController()
    const response = eventsResponse(
      new Request(`http://127.0.0.1/api/runs/${runId}/events`, {
        headers: { 'Last-Event-ID': String(seen.id) },
        signal: gone.signal,
      }),
      runId,
    )
    assert.equal(response.status, 200)
    assert.equal(response.headers.get('content-type'), 'text/event-stream')
    let text = ''
    for await (const chunk of response.body!.pipeThrough(new TextDecoderStream())) {
      text += chunk
      if (text.includes('Phase 0 completed')) break
    }
    gone.abort()
    assert.match(text, new RegExp(`^id: ${missed.id}$`, 'm'))
    assert.ok(!text.includes('Phase 0 started'), 'the event the client had seen is not sent again')
    assert.ok(!text.includes(secret))
    await runtime.dispose()
  })
})
