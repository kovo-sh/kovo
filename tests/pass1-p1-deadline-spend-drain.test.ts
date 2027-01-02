/**
 * A scan stopped at its deadline while a review still waits for its model: that answer is charged during the teardown, and
 * `summary.json` must end with what the run row says. Real SQLite, `Execution`, provider call, spend meter and end of
 * `kovo scan` (`finishCliScan`); only the model is a loopback stand-in. The same over a real `scripts/cli.ts` process, with a
 * real review: the deadline cases of `tests/e2e-whitebox-cli-chaos-and-scale.test.ts`.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { createServer, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { join } from 'node:path'
import { test } from 'node:test'
import { finishCliScan } from '../scripts/lib/cli-scan-finish.ts'
import { runSpendMeter } from '../src/server/engine/llm-spend-ledger.ts'
import { Execution } from '../src/server/execution.ts'
import { makeFreshProviderCall } from '../src/server/remediation/patch-workflow-generate.ts'
import { resolveRuntimeModelProfiles } from '../src/server/orchestration/resolve-runtime-profiles.ts'
import { advisoryRun, SEARCH } from './helpers/advisory-run.ts'
import { jsonOf, scanOf } from './helpers/hung-browser-scan.ts'
import { seedPricedModel } from './helpers/patch-budget-run.ts'
import { withEnv } from './helpers/with-env.ts'

/** 1,000 input tokens at $1 and 100 output tokens at $10 per million. */
const ANSWER_USD = 0.002
const USAGE = { input_tokens: 1_000, output_tokens: 100, total_tokens: 1_100 }

function answer(res: ServerResponse): void {
  const text = { type: 'output_text', text: 'open', annotations: [] }
  const item = { type: 'message', id: 'm1', role: 'assistant', content: [text] }
  const at = { output_index: 0, content_index: 0, item_id: item.id }
  const response = { id: 'r1', status: 'completed', output: [item], usage: USAGE }
  const events = [
    { type: 'response.created', response: { id: 'r1' } },
    { type: 'response.output_item.added', output_index: 0, item: { ...item, content: [] } },
    { type: 'response.content_part.added', ...at, part: { ...text, text: '' } },
    { type: 'response.output_text.delta', ...at, delta: text.text },
    { type: 'response.output_item.done', output_index: 0, item },
    { type: 'response.completed', response },
  ]
  res.writeHead(200, { 'content-type': 'text/event-stream' })
  res.end(events.map(e => `event: ${e.type}\ndata: ${JSON.stringify(e)}\n\n`).join(''))
}

test('a review answered after the deadline stop is in the spend of summary.json', async t => {
  using _env = withEnv({ KOVO_ALLOW_LOCAL_MODEL: '1' })
  const asked = Promise.withResolvers<ServerResponse>()
  const model = createServer((req, res) => {
    req.resume().on('end', () => asked.resolve(res))
  })
  model.listen(0, '127.0.0.1')
  await once(model, 'listening')
  t.after(() => {
    model.closeAllConnections()
    model.close()
  })

  const fixture = await advisoryRun(t, [SEARCH], undefined, 'running')
  const { store, runId, outDir } = fixture
  await seedPricedModel(store, `http://127.0.0.1:${(model.address() as AddressInfo).port}/v1`)
  const engine = new Execution(store)
  t.after(() => engine.stop())
  const resolved = resolveRuntimeModelProfiles(store)
  assert.ok(resolved.ok)
  const { profiles } = resolved.value
  const judge = makeFreshProviderCall(profiles, `review:${runId}`, {
    runId,
    spend: runSpendMeter(store, runId, { part: 'judging', turnsPerCall: 0 }),
  })
  // As a deadline review does, it outlives the stop of its run: the engine's drain waits for it.
  const review = engine.spawnRunTask(runId, 'review', async () => {
    await judge({ systemPrompt: 'Judge.', userPrompt: 'One case.' })
  })
  const held = await asked.promise

  store.lostAnswers.endBeforeForcing(runId, () =>
    store.command({ requestId: randomUUID(), runId, action: 'stop' }),
  )
  await store.lostAnswers.settleEnd(runId)
  const printed = t.mock.method(console, 'log', () => {})
  const summary = () => jsonOf(join(outDir, 'summary.json'))
  let early: unknown = 'never exported'
  await finishCliScan({
    ...scanOf(fixture),
    stopEngine: async () => {
      early = summary()['spentUsd']
      const stopped = engine.stop()
      answer(held)
      await stopped
    },
  })
  await review.promise

  const { spentUsd, judgingUsd } = store.run(runId)
  assert.equal(early, 0, 'the files are there before the teardown, which the review may hold up')
  assert.ok(Math.abs(spentUsd - ANSWER_USD) < 1e-9, `charged $${spentUsd}`)
  assert.equal(judgingUsd, spentUsd)
  assert.equal(summary()['spentUsd'], spentUsd)
  assert.equal(summary()['status'], 'stopped')
  assert.deepEqual(JSON.parse(String(printed.mock.calls.at(-1)?.arguments[0])), summary())
})
