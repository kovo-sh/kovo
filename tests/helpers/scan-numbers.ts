/**
 * A scan against a model on 127.0.0.1, for tests of the numbers it saves about its model calls. Real: the run session, its
 * store and money meter, the live turn driver, the coordinator chat and the record written when the scan closes
 * (`v9.option7.llm_telemetry`). The run row (`spentUsd`) holds what the run is charged, so that record must name the same sum.
 */
import assert from 'node:assert/strict'
import type { ServerResponse } from 'node:http'
import type { TestContext } from 'node:test'
import { isErr } from '../../src/server/core/fx/result.ts'
import { brandPhase1AbortSignal } from '../../src/server/core/lifecycle/phase-signals.ts'
import { buildCodingSwarmRuntimeFromSeam } from '../../src/server/engine/coding-swarm/seam-runtime-bridge.ts'
import type { Option7TurnRequest } from '../../src/server/engine/engine-contracts.ts'
import { buildV9LiveSeam } from '../../src/server/engine/live-adapters.ts'
import { Execution } from '../../src/server/execution.ts'
import { sessionSeamRunFields } from '../../src/server/orchestration/run-session-turn-sources.ts'
import { openRunSession } from '../../src/server/orchestration/run-session.ts'
import { realGrant } from './real-grant.ts'
import { soloModelProfile } from './solo-model-profile.ts'
import { mountSourceRepo, sourceDirOf } from './source-repo.ts'
import { withEnv } from './with-env.ts'
import { simWorkerBackend } from '../sim/sim-engine-exec.ts'
import { startHttpFixture } from '../v4-tier-helpers.ts'

/** What the model does with one request. `silent`: nothing at all; `opened`: a stream that never says a word. */
type Answer = 'served' | 'throttled' | 'told_to_wait' | 'silent' | 'opened'

const sse = (events: readonly Readonly<Record<string, unknown>>[]): string =>
  events.map(e => `event: ${String(e['type'])}\ndata: ${JSON.stringify(e)}\n\n`).join('')

function serve(res: ServerResponse, n: number): void {
  const text = { type: 'output_text', text: 'It goes well.', annotations: [] }
  const item = { type: 'message', id: `m${n}`, role: 'assistant', content: [text] }
  const usage = { input_tokens: 1_000, output_tokens: 100, total_tokens: 1_100 }
  const at = { output_index: 0, item_id: item.id }
  res.writeHead(200, { 'content-type': 'text/event-stream' })
  res.end(
    sse([
      { type: 'response.created', response: { id: `r${n}` } },
      { type: 'response.output_item.added', output_index: 0, item: { ...item, content: [] } },
      { type: 'response.content_part.added', ...at, part: text },
      { type: 'response.output_text.delta', ...at, delta: text.text },
      { type: 'response.output_item.done', output_index: 0, item },
      {
        type: 'response.completed',
        response: { id: `r${n}`, status: 'completed', output: [item], usage },
      },
    ]),
  )
}

/** A scan whose model gives `answers` in turn, and then always serves. `hasBackup`: a second profile, `backup-model`. */
export async function scanOf(
  t: TestContext,
  answers: Answer[],
  { budgetUsd = 5, maxTokens = 1_000, firstEventTimeoutMs = 300, hasBackup = false } = {},
) {
  const env = withEnv({
    ...{ KOVO_ALLOW_LOCAL_LAB: '1', KOVO_ALLOW_LOCAL_MODEL: '1' },
    DOCKER_HOST: 'unix:///nonexistent/kovo-test-docker.sock',
  })
  const ends: (() => Promise<unknown>)[] = []
  const after: TestContext['after'] = fn =>
    t.after(async context => {
      for (const end of ends.splice(0)) await end()
      await fn?.(context, () => {})
      env[Symbol.dispose]()
    })
  const asked: string[] = []
  const model = await startHttpFixture(t, (_req, body, res) => {
    asked.push(body)
    switch (answers.shift() ?? 'served') {
      case 'served':
        return serve(res, asked.length)
      case 'throttled':
        res.writeHead(429, { 'content-type': 'application/json' })
        return res.end('{"error":{"message":"slow down"}}')
      case 'told_to_wait':
        res.writeHead(429, { 'content-type': 'application/json', 'retry-after': '20' })
        return res.end('{"error":{"message":"slow down"}}')
      case 'silent':
        return
      case 'opened':
        res.writeHead(200, { 'content-type': 'text/event-stream' })
        return res.flushHeaders()
    }
  })
  const profile = soloModelProfile({
    ...{ endpoint: `${model.origin}/v1`, model: 'priced-model', protocol: 'responses' },
    key: 'inert-scan-numbers-key',
  })
  const priced = {
    ...{ ...profile, contextWindow: 128_000, maxTokens, thinkingLevel: 'off' as const },
    ...{ inputCostPerMtok: 10, cachedInputCostPerMtok: 1, outputCostPerMtok: 100 },
  }
  const backup = {
    ...priced,
    id: 'backup',
    name: 'Backup fixture',
    model: 'backup-model',
    priority: 1,
  }
  const app = await startHttpFixture(t, (_req, _body, res) => res.end('ok'))
  const { graph, run: seeded, stored } = realGrant({ after }, { origins: [app.origin] })
  const { store } = stored
  store.updateRun(seeded.id, { budgetUsd })
  mountSourceRepo(store.directory, stored.projectId)
  const stop = new AbortController()
  const session = openRunSession(
    {
      ...graph,
      ...{
        profiles: hasBackup ? [priced, backup] : [priced],
        config: { ...graph.config, turnTimeouts: { firstEventTimeoutMs } },
      },
      signal: brandPhase1AbortSignal(AbortSignal.any([graph.signal, stop.signal])),
    },
    store.run(seeded.id),
    { kind: 'null', worker: { title: 'Scan', objective: 'Scan the target' } },
    sourceDirOf(store, seeded.id),
  )
  const { run } = session
  const seam = {
    ...buildV9LiveSeam(session, { kind: 'live' }),
    ...sessionSeamRunFields(session, { approvedHosts: () => 1, mountedRepos: () => 0 }),
  }
  const bridge = buildCodingSwarmRuntimeFromSeam(seam, run)
  ends.push(async () => {
    stop.abort(new Error('the test is over'))
    await bridge.close()
    await session.dispose()
  })
  const driver = seam.v9Llm?.turnDriver
  assert.ok(driver)
  /** One turn of a worker. */
  const turn = (branchId = 'w') =>
    driver({
      ...{ asset: { assetId: 'a' }, branchId, turn: 0, toolNames: [], role: 'tactical' },
      messages: [
        { role: 'system', content: 'Verify the operation.' },
        { role: 'user', content: 'x'.repeat(4_000) },
      ],
    } as unknown as Option7TurnRequest)
  const served = async () => {
    const result = await turn()
    assert.ok(!isErr(result), JSON.stringify(result))
  }
  /** The operator asks in the chat of the run, and gets an answer. */
  const chat = async (question: string) => {
    const execution = new Execution(store, { backend: simWorkerBackend() })
    ends.push(() => execution.stop())
    const id = store.message(run.id, run.coordinatorId, 'operator', question)
    execution.reconPlanner.startCoordinator(run, [priced])
    while (execution.coordinator.has(run.id)) await new Promise(r => setTimeout(r, 5))
    const reply = store.runDetail(run.id).messages.find(m => m.replyTo === id)
    assert.equal(reply?.content, 'It goes well.')
  }
  /** The scan closes: the numbers it saved, and what the run was charged. */
  const closed = async () => {
    await bridge.close()
    const [event] = stored.events('v9.option7.llm_telemetry')
    const counters = event?.detail['counters'] as Record<string, number> | undefined
    assert.ok(counters, JSON.stringify(event))
    const chargedMicroUsd = Math.round(store.run(run.id).spentUsd * 1e6)
    assert.ok(chargedMicroUsd > 0)
    return { counters, savedMicroUsd: counters['llm.cost_micro_usd'], chargedMicroUsd }
  }
  const assignmentId = session.assignment.id
  const { events } = stored
  return { asked, store, run, events, assignmentId, seam, stop, turn, served, chat, closed }
}
