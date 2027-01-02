/**
 * A provider turn truncated at its output-token ceiling continues instead of ending the child session (`<5s`, `$0`):
 *   1. `turnStopReasonOf` maps the served pi-ai stop reasons (`length` / `toolUse` / `stop`) exhaustively;
 *   2. the seam LLM port forwards the driver-attached stop reason as `finishReason` (tool calls stay `tool_calls`; a
 *      scripted driver that attaches none stays `stop`);
 *   3. the worker loop answers a text-only `length` turn with ONE appended continuation notice: the truncated reply
 *      stays verbatim in history (Harness Law 1: every request is a byte prefix of the next) and the session finishes
 *      only on the later clean `stop` turn.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'

import type { ContextMessage, TurnWireOrigin } from '../src/server/engine/engine-contracts.ts'
import { extractActionsFromContent } from '../src/server/engine/live-turn-output.ts'
import { createSeamLlmPort } from '../src/server/engine/coding-swarm/seam-llm-port.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import {
  createSwarmRunLedger,
  runMinimalCodingWorker,
  type MinimalSwarmRuntime,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import {
  attachTurnStopReason,
  readTurnStopReason,
  turnStopReasonOf,
  type TurnStopReason,
} from '../src/server/engine/turn-stop-reason.ts'
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import { testKernelPort } from './helpers/kernel-port-test-factory.ts'
import { liveRuntimeAtWall } from './helpers/virtual-host-runtime.ts'
import { hostOnlySession } from './helpers/worker-session-options.ts'
import { endsByTask } from './helpers/ends-by-task.ts'
import { sourceRepoPort } from './helpers/source-repo.ts'
import { ok } from '../src/server/core/fx/result.ts'

const TARGET = 'http://app.test'
const WIRE: TurnWireOrigin = {
  api: 'openai-responses',
  provider: 'kovo',
  model: 'm',
  baseUrl: 'http://127.0.0.1:1',
}
const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

function workerRuntime(): MinimalSwarmRuntime {
  return {
    ...inertScanRuntimePorts(),
    hostRuntime: liveRuntimeAtWall(() => 0),
    allowedOrigins: [TARGET],
    personas: [{ id: 'alice', authenticated: true, tenant: null, role: null }],
    broker: { send: async () => ({ status: 200, headers: {}, body: '{}' }), factLogCount: () => 0 },
    kernel: testKernelPort({ listOracles: () => ['bola'] }),
    vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
    surface: { read: () => null },
    repo: sourceRepoPort(),
    transcript: { recordTurn: () => {}, flush: async () => {} },
    telemetry: {
      recordEvent: () => undefined,
      recordCounter: () => {},
      spendUsd: () => 0,
      mainPartMoney: () => ({ kind: 'unlimited' }),
      elapsedSec: () => 0,
    },
  }
}

/** A seam port over a scripted driver whose turn `n` replies `text` with the attached stop reason (if any). */
function scriptedPort(turns: { text: string; stop?: TurnStopReason }[], seen: ContextMessage[][]) {
  return createSeamLlmPort(
    {
      model: 'm',
      contextWindow: 128_000,
      turnDriver: async req => {
        seen.push([...req.messages])
        const turn = turns[seen.length - 1]!
        const actions = extractActionsFromContent([{ type: 'text', text: turn.text }], WIRE)
        return ok(turn.stop ? attachTurnStopReason(actions, turn.stop) : actions)
      },
    },
    () => {},
  )
}

describe('turn stop reason channel', () => {
  test('maps served pi-ai stop reasons and round-trips on the action list', () => {
    assert.equal(turnStopReasonOf('length'), 'length')
    assert.equal(turnStopReasonOf('toolUse'), 'tool_calls')
    assert.equal(turnStopReasonOf('stop'), 'stop')
    const actions: object[] = []
    assert.equal(readTurnStopReason(actions), undefined)
    assert.equal(attachTurnStopReason(actions, 'length'), actions)
    assert.equal(readTurnStopReason(actions), 'length')
  })

  test('the seam port forwards length; an unattached text turn stays stop', async () => {
    const seen: ContextMessage[][] = []
    const port = scriptedPort([{ text: 'cut', stop: 'length' }, { text: 'plain' }], seen)
    const req = { messages: [{ role: 'user' as const, content: 'go' }] }
    assert.equal(
      (await port.complete({ ...req, conversation: { id: 'c', turn: 1 } })).finishReason,
      'length',
    )
    assert.equal(
      (await port.complete({ ...req, conversation: { id: 'c', turn: 2 } })).finishReason,
      'stop',
    )
  })
})

describe('worker loop: length-truncated text turn', () => {
  test('appends one continuation notice, keeps the truncated reply verbatim, finishes on the clean stop', async () => {
    const seen: ContextMessage[][] = []
    const llm = endsByTask(
      scriptedPort(
        [
          { text: 'partial analysis of the route tab', stop: 'length' },
          { text: 'area exhausted', stop: 'stop' },
        ],
        seen,
      ),
    )
    const counters: string[] = []
    const rt = workerRuntime()
    const root = mkdtempSync(join(tmpdir(), 'ha-w0-length-'))
    dirs.push(root)
    const r = await runMinimalCodingWorker({
      role: { kind: 'subworker', duty: 'prover', brief: '' } as const,
      rt: { ...rt, telemetry: { ...rt.telemetry, recordCounter: n => void counters.push(n) } },
      llm,
      board: new SwarmBoard(),
      ledger: createSwarmRunLedger(),
      workerId: 'w1',
      area: 'repo:svc',
      target: TARGET,
      sessionId: 's-w1',
      ...hostOnlySession(join(root, 'w1')),
      signal: new AbortController().signal,
      admitTurn: () => true,
      contextWindow: 128_000,
      toolOutputMaxBytes: 16_384,
    })
    assert.equal(r.stopReason, 'finished')
    assert.equal(seen.length, 2, 'the truncated turn never ended the session')
    assert.equal(
      counters.filter(n => n === 'coding_swarm_minimal.llm.length_continuation').length,
      1,
    )
    // Law 1: turn 2's history extends turn 1's verbatim, then the truncated reply, then the one continuation notice.
    const [first, second] = [seen[0]!, seen[1]!]
    assert.equal(JSON.stringify(second.slice(0, first.length)), JSON.stringify(first))
    const tail = second.slice(first.length)
    const assistant = tail.find(m => m.role === 'assistant')
    assert.ok(assistant && String(assistant.content).includes('partial analysis of the route tab'))
    const last = tail.at(-1)!
    assert.equal(last.role, 'user')
    assert.match(String(last.content), /cut off at the output-token limit/)
  })
})
