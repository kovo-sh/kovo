/**
 * No lead starts a worker (`scenarios/wire-lead-no-auto-prover.ts`), through the real `Execution` over loopback HTTP,
 * SQLite and SSE with idle sub-worker slots: the Root's explore rounds make the host record wire facts, the Root posts its
 * own leads beside them and proves the flaw itself. Only the model is scripted.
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
import { LAB_HOST_PROCESS_ORIGIN_ENV } from '../../src/server/runtime/lab/lab-host-process-target.ts'
import { applyEnv } from './cassette-replay-harness.ts'
import { FaultSchedule, openLoopbackTarget, type TwinMode } from './sim-loopback-edge.ts'
import { hideEngine } from './sim-loopback-scenario.ts'
import { scenario } from './scenarios/wire-lead-no-auto-prover.ts'

const SESSION = 'lead'
const ORACLE = 'tenancy_canary'
const LISTING = '/api/exports'
/** The Root's own hypotheses: the app's flaw, and one it leaves open. */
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
      return calls(bash(`kovo-run --prove ${ORACLE} --mode read`, scenario.app.proof))
    case 4:
      return calls({ name: 'wait_for_workers', arguments: {} })
    default:
      return calls({
        name: 'finish_scan',
        arguments: { disposition: 'inconclusive', summary: 'done' },
      })
  }
}

/** The Root is the session offered `finish_scan`; no other worker session may open. */
const script: PromptScript = ({ toolNames, sessionStep }) => {
  if (toolNames.length === 0) return undefined
  if (toolNames.includes('finish_scan')) return root(sessionStep)
  return { kind: 'text', text: 'report: done' }
}

/**
 * This process serves the app and declares it, so no fork checkout asks the host's container engine who holds the port:
 * that listed every container of the host per checkout, and the scan's length followed whatever else ran there.
 */
async function scan(mode: TwinMode) {
  using _engine = hideEngine()
  const schedule = new FaultSchedule(scenario.faults)
  await using target = await openLoopbackTarget(scenario.app, mode, schedule)
  await using cleanup = new AsyncDisposableStack()
  const server = await createSynthLlmServer()
  cleanup.defer(() => server.close())
  cleanup.defer(applyEnv({ [LAB_HOST_PROCESS_ORIGIN_ENV]: target.live.origin }))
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
  test(`${mode}: a model-authored lead or a wire fact starts no worker`, async () => {
    const { result, missed, count } = await scan(mode)
    const diag = JSON.stringify(result)
    assert.deepEqual(missed, [], diag)
    assert.equal(result.status, 'complete', diag)
    assert.equal(count('coding_swarm.wire_lead.posted'), 2, 'one split by status, one by sign-in')
    assert.ok(count('coding_swarm.board.lead_opened') >= MODEL_LEADS.length, diag)
    assert.equal(count('coding_swarm.root.spawn'), 0)
    assert.equal(count('coding_swarm.worker.started'), 0)
    assert.equal(result.eventKinds['contract.violation'], undefined, 'no contract tripped')
    assert.equal(result.confirmed, confirmed, diag)
    if (mode === 'hardened') assert.ok(result.verifyRejections > 0, 'the kernel refused the proof')
  })
