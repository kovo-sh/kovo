/**
 * `agentTurn` carries no invented turn cage: absent an operator `maxTurns`, the durable harness runs until the model
 * answers (bounded by the caller's deadline/abort), and a cage stored on the transcript by an earlier job is cleared.
 * Loopback chat-completions fixture; well under 5s.
 */
import { unlimitedSpend } from './helpers/unlimited-spend.ts'
import assert from 'node:assert/strict'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { agentTurn } from '../src/server/runtime/agent/agent-session.ts'
import { soloModelProfile } from './helpers/solo-model-profile.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { withEnv } from './helpers/with-env.ts'
import { answerOf } from './helpers/served-turn.ts'

const sse = (frames: readonly unknown[]) =>
  frames.map(frame => 'data: ' + JSON.stringify(frame) + '\n\n').join('') + 'data: [DONE]\n\n'

const toolRound = () =>
  sse([
    {
      choices: [
        {
          index: 0,
          delta: {
            role: 'assistant',
            tool_calls: [
              {
                index: 0,
                id: 'call_fixture',
                type: 'function',
                function: { name: 'status_probe', arguments: '{}' },
              },
            ],
          },
        },
      ],
    },
    { choices: [{ index: 0, delta: {}, finish_reason: 'tool_calls' }] },
  ])

const textAnswer = (text: string) =>
  sse([
    { choices: [{ index: 0, delta: { role: 'assistant', content: text } }] },
    { choices: [{ index: 0, delta: {}, finish_reason: 'stop' }] },
  ])

/** Scripted model: tool round (job 1), then tool round + final text answer (job 2). */
async function startToolThenTextModel(t: Parameters<typeof listenDisposable>[0]) {
  const script = [toolRound(), toolRound(), textAnswer('Coordinator summary ready.')]
  let requests = 0
  const listener = await listenDisposable(t, (request, response) => {
    request.resume()
    const body = script[requests++]
    response.writeHead(body === undefined ? 500 : 200, { 'Content-Type': 'text/event-stream' })
    response.end(body ?? '')
  })
  return { endpoint: listener.origin, requests: () => requests }
}

function coordinatorJob(directory: string, endpoint: string, requestId: string) {
  return {
    runId: 'run-coordinator-cage',
    spend: unlimitedSpend(),
    secrets: [],
    directory,
    sessionId: 'coordinator-cage',
    requestId,
    prompt: 'Summarize the run status.',
    profiles: [
      soloModelProfile({
        endpoint,
        model: 'synthetic',
        protocol: 'chat-completions',
        key: 'inert-cage-fixture-key',
      }),
    ],
    scenario: 'coordinator' as const,
    roleAffinity: 'fast' as const,
    thinkingLevel: 'off' as const,
    signal: AbortSignal.timeout(4_000),
  }
}

test('agentTurn: no operator maxTurns => no turn cage, and a stored cage from an earlier job is cleared', async t => {
  const env = withEnv({ KOVO_ALLOW_LOCAL_MODEL: '1' })
  t.after(() => env[Symbol.dispose]())
  const directory = await mkdtemp(join(tmpdir(), 'kovo-agent-cage-'))
  t.after(() => rm(directory, { recursive: true, force: true }))
  const model = await startToolThenTextModel(t)

  // An explicit operator ceiling is honored: the tool round reaches it and the run ends `turn_limit`.
  const capped = await answerOf(
    agentTurn({ ...coordinatorJob(directory, model.endpoint, 'job-capped'), maxTurns: 1 }),
  )
  assert.match(capped, /Reached maxTurns \(1\)/)
  assert.equal(model.requests(), 1)

  // Same durable transcript, no ceiling: the stored `maxTurns: 1` is cleared and the model is re-asked after the
  // tool round until it answers (previously an invented protocol default of 1 ended it at `turn_limit`).
  const answer = await answerOf(
    agentTurn(coordinatorJob(directory, model.endpoint, 'job-uncapped')),
  )
  assert.equal(answer, 'Coordinator summary ready.')
  assert.equal(model.requests(), 3)
})
