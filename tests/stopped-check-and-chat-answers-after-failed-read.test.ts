/**
 * The scan chat after one failed read of the store, or one answer that could not start. Real: `Execution` and its wake, the chat,
 * the coding swarm and the store, whose database fails the read. Stand-ins: the model and the target app, both on
 * 127.0.0.1, and the worker container. The model answers the chat and never the scan, which so goes on.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { test, type TestContext } from 'node:test'
import { promptAwarePolicy } from '../scripts/lib/synth-llm/policies.ts'
import { createSynthLlmServer, DEFAULT_SYNTH_SESSION } from '../scripts/lib/synth-llm/server.ts'
import { Execution } from '../src/server/execution.ts'
import { realRunStore } from './helpers/real-run-store.ts'
import { seedEnabledModelProfile } from './helpers/seed-model-profile.ts'
import { soloModelProfile } from './helpers/solo-model-profile.ts'
import { withEnv } from './helpers/with-env.ts'
import { simWorkerBackend } from './sim/sim-engine-exec.ts'
import { setupApprovedRun, startHttpFixture } from './v4-tier-helpers.ts'

const QUESTIONS = ['How does the scan go?', 'Is anybody there?']
/** Both answers come in well under a second. */
const PATIENCE_MS = 2_500

/** The operator asks two questions during a scan; returns the answer to each, and which reads failed. */
async function askTwice(t: TestContext, isFirstReadRefused: boolean) {
  const engines: Execution[] = []
  const { store, events } = realRunStore(close =>
    t.after(async () => {
      for (const engine of engines) await engine.stop()
      close()
    }),
  )
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1', KOVO_ALLOW_LOCAL_MODEL: '1' })
  t.after(() => env[Symbol.dispose]())
  const app = await startHttpFixture(t, (_req, _body, res) => res.end('ok'))
  const policy = promptAwarePolicy(() => ({ kind: 'text', text: 'It goes well.' }))
  const chat = await createSynthLlmServer({ seed: 'chat-after-failed-read', policy })
  t.after(() => chat.close())
  const isScanning = Promise.withResolvers<void>()
  const model = await startHttpFixture(t, async (req, body, res) => {
    if (!QUESTIONS.some(question => body.includes(question))) return isScanning.resolve()
    const headers = { 'content-type': 'application/json' }
    const answer = await fetch(`${chat.url}${req.url}`, { method: 'POST', headers, body })
    res.writeHead(answer.status, { 'content-type': answer.headers.get('content-type') ?? '' })
    res.end(Buffer.from(await answer.arrayBuffer()))
  })
  const endpoint = chat.baseUrlFor(DEFAULT_SYNTH_SESSION).replace(chat.url, model.origin)
  await seedEnabledModelProfile(store, { endpoint })
  const { runId } = await setupApprovedRun(store, { seeds: [app.origin], tier: 1 })
  const execution = new Execution(store, { backend: simWorkerBackend() })
  engines.push(execution)
  await execution.start()
  await isScanning.promise

  const ask = (message: string) =>
    store.command({ requestId: randomUUID(), runId, action: 'message', message })
  const answers = () => {
    const { messages } = store.runDetail(runId)
    return QUESTIONS.map(question => {
      const asked = messages.find(m => m.role === 'operator' && m.content === question)
      return messages.find(m => asked && m.replyTo === asked.id)?.content ?? 'no answer'
    })
  }
  ask(QUESTIONS[0]!)
  // The wake that picks the question up cannot read one table. The next wake can again.
  if (isFirstReadRefused) store.client.exec('ALTER TABLE retest_runs RENAME TO unreadable')
  execution.wake()
  if (isFirstReadRefused) store.client.exec('ALTER TABLE unreadable RENAME TO retest_runs')
  ask(QUESTIONS[1]!)
  execution.wake()
  for (const end = Date.now() + PATIENCE_MS; Date.now() < end;) {
    if (!answers().includes('no answer')) break
    await new Promise(resolve => setTimeout(resolve, 10))
  }
  assert.equal(store.run(runId).status, 'running', 'the scan still goes on')
  const failures = events('run.wake_step_failed').map(e => String(e.detail['error']))
  return { answers: answers(), failures }
}

test('the scan chat answers again after one failed read', async t => {
  const { answers, failures } = await askTwice(t, true)
  assert.equal(failures.length, 1, 'one read failed')
  assert.match(failures[0]!, /from "retest_runs"/)
  assert.deepEqual(answers, ['It goes well.', 'It goes well.'])
})

test('works: the scan chat answers both questions when every read works', async t => {
  const { answers, failures } = await askTwice(t, false)
  assert.deepEqual(failures, [])
  assert.deepEqual(answers, ['It goes well.', 'It goes well.'])
})

/** A run with one question in its chat. The test itself picks the question up, so no scan is needed. */
async function oneQuestion(t: TestContext) {
  const runId = 'run-chat-start'
  const closeStore: (() => void)[] = []
  const { store } = realRunStore(close => void closeStore.push(close), { runs: [runId] })
  const env = withEnv({ KOVO_ALLOW_LOCAL_MODEL: '1' })
  const policy = promptAwarePolicy(() => ({ kind: 'text', text: 'It goes well.' }))
  const chat = await createSynthLlmServer({ seed: 'chat-start', policy })
  const execution = new Execution(store, { backend: simWorkerBackend() })
  t.after(async () => {
    await execution.stop()
    await chat.close()
    for (const close of closeStore) close()
    env[Symbol.dispose]()
  })
  const profile = soloModelProfile({
    ...{ endpoint: chat.baseUrlFor(DEFAULT_SYNTH_SESSION), model: 'synthetic' },
    ...{ protocol: 'responses', key: 'inert-chat-fixture-key' },
  })
  const run = store.run(runId)
  const asked = store.message(runId, run.coordinatorId, 'operator', QUESTIONS[0]!)
  const pickUp = () => execution.reconPlanner.startCoordinator(run, [profile])
  const answer = async () => {
    assert.equal(execution.coordinator.has(runId), false, 'the chat is free again')
    pickUp()
    while (execution.coordinator.has(runId)) await new Promise(resolve => setTimeout(resolve, 5))
    return store.runDetail(runId).messages.find(m => m.replyTo === asked)?.content
  }
  return { execution, runId, pickUp, answer }
}

test('the scan chat answers after its task was refused while the run was being cleaned up', async t => {
  const { execution, runId, pickUp, answer } = await oneQuestion(t)
  const actor = execution.ensureRunActor(runId)
  const cleanedUp = execution.disposeRun(runId)
  pickUp()
  assert.equal(actor.activeTaskCount, 0, 'no task started')
  await cleanedUp
  assert.equal(await answer(), 'It goes well.')
})
