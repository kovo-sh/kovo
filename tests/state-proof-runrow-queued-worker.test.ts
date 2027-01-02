/**
 * A scan worker that a crash or a pause cut off does not wait as `queued`, because nothing would start it: a resumed scan makes
 * a worker of its own. Real `Execution`, `Store`, commands, crash recovery and coding swarm; the model,
 * the target and the worker container are scripted.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { cpSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { createSynthLlmServer, DEFAULT_SYNTH_SESSION } from '../scripts/lib/synth-llm/server.ts'
import { promptAwarePolicy } from '../scripts/lib/synth-llm/policies.ts'
import { Execution } from '../src/server/execution.ts'
import { saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'
import { coordinatorScriptReply } from './helpers/option7-live-harness.ts'
import { realRunStore } from './helpers/real-run-store.ts'
import { withEnv } from './helpers/with-env.ts'
import { simWorkerBackend } from './sim/sim-engine-exec.ts'
import { setupApprovedRun, startHttpFixture } from './v4-tier-helpers.ts'

/** A real scan of a loopback app, without accounts or a browser (tier 1). Its model answers once `release()` was called. */
async function heldScan(t: TestContext, opts = { holdTarget: false }) {
  // First of all teardowns: what runs on the store stops, then the store closes.
  const engines: Execution[] = []
  const { store } = realRunStore(close =>
    t.after(async () => {
      for (const engine of engines) await engine.stop()
      close()
    }),
  )
  const engineOn = () => {
    const engine = new Execution(store, { backend: simWorkerBackend() })
    engines.push(engine)
    return engine
  }
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1', KOVO_ALLOW_LOCAL_MODEL: '1' })
  t.after(() => env[Symbol.dispose]())
  let holdTarget = opts.holdTarget
  const targetAsked = Promise.withResolvers<void>()
  const targetLeft = Promise.withResolvers<void>()
  const app = await startHttpFixture(t, (_req, _body, res) => {
    targetAsked.resolve()
    res.on('close', () => targetLeft.resolve())
    // A held request is never answered: only its abort ends it.
    if (!holdTarget) res.end('ok')
  })
  const script = promptAwarePolicy(ctx => {
    if (!ctx.toolNames.length) return { kind: 'text', text: 'It goes well.' }
    const done = { name: 'end_task', arguments: { summary: 'done' } }
    return coordinatorScriptReply(ctx) ?? { kind: 'tool_calls', calls: [done] }
  })
  const synth = await createSynthLlmServer({ seed: 'held-scan', policy: script })
  t.after(() => synth.close())
  const gate = Promise.withResolvers<void>()
  let asked = Promise.withResolvers<void>()
  const asks: string[] = []
  const front = await startHttpFixture(t, async (req, body, res) => {
    asks.push(body)
    asked.resolve()
    await gate.promise
    const headers = { 'content-type': 'application/json' }
    const answer = await fetch(`${synth.url}${req.url}`, { method: 'POST', headers, body })
    res.writeHead(answer.status, { 'content-type': answer.headers.get('content-type') ?? '' })
    res.end(Buffer.from(await answer.arrayBuffer()))
  })
  await saveModelProfile(
    {
      ...{ name: 'M', model: 'm', protocol: 'responses', key: 'sk-held-scan-12345678' },
      endpoint: synth.baseUrlFor(DEFAULT_SYNTH_SESSION).replace(synth.url, front.origin),
      ...{ priority: 100, enabled: true, contextWindow: 128_000, maxTokens: 4096 },
      ...{ thinkingLevel: 'low', roleAffinity: 'any' },
      ...{ inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0 },
    },
    store,
    { skipConnectionCheck: true },
  )
  const { runId } = await setupApprovedRun(store, { seeds: [app.origin], tier: 1 })
  return {
    ...{ store, runId, asks, engineOn },
    release: () => gate.resolve(),
    targetAsked: targetAsked.promise,
    targetLeft: targetLeft.promise,
    answerTarget: () => void (holdTarget = false),
    /** Resolves with the next request to the model (or one already made since the last call). */
    nextAsk: async () => {
      await asked.promise
      asked = Promise.withResolvers<void>()
    },
  }
}

/** What a crash right now leaves on disk, opened by the next Kovo: the store recovers itself when it opens. */
function afterCrash(t: TestContext, directory: string) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-crashed-'))
  cpSync(directory, join(root, 'data'), { recursive: true })
  const store = new Store(join(root, 'data'))
  const execution = new Execution(store, { backend: simWorkerBackend() })
  t.after(async () => {
    await execution.stop()
    store.close()
    rmSync(root, { recursive: true, force: true })
  })
  return { store, execution }
}

const waiting = (store: Store, runId: string) =>
  store
    .workerList(runId)
    .filter(w => w.status === 'queued')
    .map(w => w.title)

const command = (store: Store, runId: string, action: 'pause' | 'resume') =>
  store.command({ requestId: randomUUID(), runId, action })

test('a scan worker cut off by a crash has ended, not queued, once the resumed scan works', async t => {
  const scan = await heldScan(t)
  const { runId, nextAsk } = scan
  await scan.engineOn().start()
  await nextAsk()
  const { store, execution } = afterCrash(t, scan.store.directory)
  assert.equal(store.run(runId).status, 'paused')
  await execution.start()
  command(store, runId, 'resume')
  await nextAsk() // the resumed scan is at work, with a worker of its own
  assert.deepEqual(waiting(store, runId), [], 'no worker waits for a start that never comes')
})

test('a mapping worker cut off by a pause has ended, not queued, once the resumed scan works', async t => {
  const scan = await heldScan(t, { holdTarget: true })
  const { store, runId, nextAsk, engineOn } = scan
  const execution = engineOn()
  await execution.start()
  await scan.targetAsked
  command(store, runId, 'pause')
  await scan.targetLeft // the pause ended the request it cut off
  scan.answerTarget()
  command(store, runId, 'resume')
  await nextAsk()
  assert.deepEqual(waiting(store, runId), [], 'no worker waits for a start that never comes')
})

test('normal: a scan worker cut off by a pause is closed, and the resumed scan leaves none waiting', async t => {
  const { store, runId, nextAsk, engineOn } = await heldScan(t)
  const execution = engineOn()
  await execution.start()
  await nextAsk()
  const closed = Promise.withResolvers<void>()
  store.onRunEvent(runId, ({ kind }) => {
    if (kind === 'seam.session.closed') closed.resolve()
  })
  command(store, runId, 'pause')
  await closed.promise
  command(store, runId, 'resume')
  await nextAsk()
  assert.deepEqual(waiting(store, runId), [])
})
