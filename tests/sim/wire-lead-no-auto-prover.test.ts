/**
 * Host wire facts start no prover (`scenarios/wire-lead-no-auto-prover.ts`), through the real `Execution` over loopback
 * HTTP, SQLite and SSE with sub-workers on: the Root's explore rounds make the host post wire-fact leads, the Root posts
 * its own beside them, and the host starts one prover per session-authored lead. Only the model is scripted.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { runSynthExecution } from '../../scripts/lib/synth-llm/execution-harness.ts'
import {
  promptAwarePolicy,
  type PromptReply,
  type PromptScript,
} from '../../scripts/lib/synth-llm/policies.ts'
import { createSynthLlmServer } from '../../scripts/lib/synth-llm/server.ts'
import type { SynthToolCall } from '../../scripts/lib/synth-llm/types.ts'
import { FaultSchedule, openLoopbackTarget, type TwinMode } from './sim-loopback-edge.ts'
import { scenario } from './scenarios/wire-lead-no-auto-prover.ts'

const SESSION = 'lead'
const ORACLE = 'tenancy_canary'
const LISTING = '/api/exports'
/** The Root's own hypotheses: the app's flaw, and one its prover leaves open. */
const FLAW = `GET ${LISTING}/:id/file`
const MODEL_LEADS = [FLAW, `GET ${LISTING}/:id`]

const calls = (...all: readonly SynthToolCall[]): PromptReply => ({
  kind: 'tool_calls',
  calls: all,
})
const bash = (command: string, stdin?: string): SynthToolCall => ({
  name: 'bash',
  arguments: { command, ...(stdin === undefined ? {} : { stdin }) },
})
const list = (persona: string): string =>
  `await kovo.http('${persona}', { method: 'GET', url: '${LISTING}' })`

const root = (step: number): PromptReply => {
  switch (step) {
    case 0:
      return calls(bash('kovo-run', list('member_a')))
    case 1:
      return calls(bash('kovo-run', ['member_a', 'member_b', 'anon'].map(list).join('\n')))
    case 2:
      return calls(
        ...MODEL_LEADS.map(route =>
          bash(`kovo-board lead src --route '${route}' --oracle ${ORACLE} no owner check`),
        ),
      )
    case 3:
      return calls({ name: 'wait_for_workers', arguments: {} })
    default:
      return calls({
        name: 'finish_scan',
        arguments: { disposition: 'inconclusive', summary: 'done' },
      })
  }
}

/** The Root is the session offered `finish_scan`; every other one is a prover, told apart by the lead in its brief. */
const script: PromptScript = ({ toolNames, sessionStep, userPrompt }) => {
  if (toolNames.length === 0) return undefined
  if (toolNames.includes('finish_scan')) return root(sessionStep)
  if (sessionStep === 0 && userPrompt.includes(FLAW))
    return calls(bash(`kovo-run --prove ${ORACLE} --mode read`, scenario.app.proof))
  return { kind: 'text', text: 'report: done' }
}

async function scan(mode: TwinMode) {
  const schedule = new FaultSchedule(scenario.faults)
  await using target = await openLoopbackTarget(scenario.app, mode, schedule)
  await using cleanup = new AsyncDisposableStack()
  const server = await createSynthLlmServer()
  cleanup.defer(() => server.close())
  const policy = promptAwarePolicy(script)
  server.registerSession(SESSION, { policy, seed: scenario.app.name })
  let counters: Readonly<Record<string, number>> = {}
  const result = await runSynthExecution({
    target: target.target,
    server,
    sessionIds: [SESSION],
    agents: 4,
    onBeforeTeardown: (storage, runId) => {
      const row = storage.client
        .prepare("SELECT detail FROM events WHERE run_id = ? AND kind = 'v9.option7.completed'")
        .get(runId) as { detail: string } | undefined
      if (row === undefined) return // an aborted run: its status fails the test
      counters = (JSON.parse(row.detail) as { engineCounters: typeof counters }).engineCounters
    },
  })
  return { result, missed: schedule.missed(), count: (name: string) => counters[name] ?? 0 }
}

for (const [mode, confirmed] of [
  ['vulnerable', 1],
  ['hardened', 0],
] as const)
  test(`${mode}: one prover per model-authored lead, none for a wire fact`, async () => {
    const { result, missed, count } = await scan(mode)
    const diag = JSON.stringify(result)
    assert.deepEqual(missed, [], diag)
    assert.equal(result.status, 'complete', diag)
    assert.equal(count('coding_swarm.wire_lead.posted'), 2, 'one split by status, one by sign-in')
    assert.equal(count('coding_swarm.root.spawn.prover'), MODEL_LEADS.length)
    assert.equal(count('coding_swarm.root.spawn'), MODEL_LEADS.length)
    assert.equal(result.eventKinds['contract.violation'], undefined, 'no contract tripped')
    assert.equal(result.confirmed, confirmed, diag)
    if (mode === 'hardened') assert.ok(result.verifyRejections > 0, 'the kernel refused the proof')
  })
