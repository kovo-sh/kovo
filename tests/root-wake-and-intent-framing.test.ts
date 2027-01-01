/**
 * When a new lead wakes a parked Root, and the intent framing auditors and provers read (Rung 1, `$0`). The engine, its
 * sessions, the board and the worker pool are the production ones; only the model is scripted.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { after, describe, it } from 'node:test'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import { shouldWakeRoot } from '../src/server/engine/coding-swarm/root-wake-state.ts'
import { SESSION_STATIC_HEAD } from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import type {
  SwarmLlmRequest,
  SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import {
  FORKED_PROVER_LINE,
  workerDutyLine,
} from '../src/server/engine/coding-swarm/worker-mode.ts'
import { chaosRuntime } from './helpers/engine-chaos-harness.ts'
import { factBoundBoard } from './helpers/swarm-board-test-factory.ts'
import { withEnv } from './helpers/with-env.ts'

const env = withEnv({ KOVO_OFFLINE: undefined, KOVO_NETWORK_FIXTURE: undefined })
after(() => env[Symbol.dispose]())

type Turn = (req: SwarmLlmRequest) => SwarmLlmResponse | Promise<SwarmLlmResponse>

let callSeq = 0
const act = (name: string, args: object): SwarmLlmResponse => ({
  text: '',
  toolCalls: [
    {
      ...{ id: `c${++callSeq}`, type: 'function' },
      function: { name, arguments: JSON.stringify(args) },
    },
  ],
  ...{ finishReason: 'tool_calls', model: 'fixture' },
  usage: { inputTokens: 20, cachedInputTokens: 0, outputTokens: 5, costUsd: 0 },
})
const lead = (area: string) =>
  act('bash', { command: `kovo-board lead ${area} --route 'GET /api/${area}/:id' no check` })
const end = () => act('end_task', { summary: 'done' })
const waiting = (): SwarmLlmResponse => ({
  ...{ ...end(), toolCalls: [] },
  ...{ text: 'Waiting.', finishReason: 'stop' },
})

function gate() {
  let open = (): void => {}
  const opened = new Promise<void>(resolve => (open = resolve))
  return { opened, open: () => open() }
}

describe('a new lead wakes a parked Root', () => {
  it('each module an auditor finishes wakes it while a prover forked from that auditor still runs', async () => {
    const [forkRuns, billingSeen, done] = [gate(), gate(), gate()]
    const wokenOn: string[] = []
    /** What the Root was shown since its last answer. */
    const news = (req: SwarmLlmRequest): string =>
      req.messages
        .slice(req.messages.findLastIndex(m => m.role === 'assistant') + 1)
        .map(m => m.content ?? '')
        .join('\n')
    const turns: Readonly<Record<string, readonly Turn[]>> = {
      coordinator: [
        () => act('spawn_worker', { area: 'src', brief: 'go', duty: 'auditor' }),
        waiting,
        () => act('spawn_worker', { area: 'src', brief: 'go', duty: 'prover', lead: 2 }),
        waiting,
        req => {
          wokenOn.push(news(req))
          billingSeen.open()
          return waiting()
        },
        req => {
          wokenOn.push(news(req))
          done.open()
          return act('finish_scan', { disposition: 'inconclusive', summary: 'done' })
        },
      ],
      w1: [
        () => lead('items'),
        async () => (await forkRuns.opened, lead('billing')),
        async () => (await billingSeen.opened, lead('exports')),
        async () => (await done.opened, end()),
      ],
      w2: [
        async req => {
          assert.equal(req.conversation!.forkedFrom, 'w1')
          forkRuns.open()
          await done.opened
          return end()
        },
      ],
    }
    const { rt } = chaosRuntime({
      ...{ runId: 'root-wake-multi-module', target: 'http://app-a.test' },
      llm: {
        ...{ model: 'fixture', contextWindow: 200_000, calls: () => 0, spendUsd: () => 0 },
        complete: async req => {
          const { id, turn } = req.conversation!
          const step = turns[id]?.[turn]
          if (step) return await step(req)
          return id === 'coordinator'
            ? act('finish_scan', { disposition: 'inconclusive', summary: 'done' })
            : end()
        },
      },
    })
    await codingSwarmEngine.run(rt, {
      ...{ target: 'http://app-a.test', budgetUsd: 50, deadlineMs: undefined },
      concurrencyTopology: { explicitOverride: 6 },
      signal: AbortSignal.timeout(8_000),
    })
    assert.equal(wokenOn.length, 2)
    assert.match(wokenOn[0]!, /lead \(w1\) -> billing /)
    assert.match(wokenOn[1]!, /lead \(w1\) -> exports /)
    for (const text of wokenOn) assert.doesNotMatch(text, /^report /m, 'no worker settled')
  })

  it('a lead waits on the board only while every prover slot is taken', () => {
    const { board } = factBoundBoard()
    const { event } = board.postLead('w1', 'src', 'x', { kind: 'model_authored' })
    const wakes = (activeProvers: number) =>
      shouldWakeRoot({ kind: 'board', event }, { activeProvers, liveMaxProvers: 2 })
    assert.deepEqual([wakes(0), wakes(1), wakes(2)], [true, true, false])
  })

  it('no swarm module tracks the parents of running forks', () => {
    const dir = new URL('../src/server/engine/coding-swarm/', import.meta.url)
    const files = readdirSync(dir, { recursive: true, encoding: 'utf8' }).filter(f =>
      f.endsWith('.ts'),
    )
    assert.ok(files.includes('root-wake-state.ts'))
    const hits = files.filter(f =>
      readFileSync(new URL(f, dir), 'utf8').includes('activeForkParents'),
    )
    assert.deepEqual(hits, [])
  })
})

describe('what the sessions read', () => {
  it('an auditor is told to skip intended role features', () => {
    const framing =
      'We are hunting serious, unintended security defects — not intentional role features. Before posting an access-control lead, ' +
      "check `/kovo-shared/personas.json` and the app's own role and permission model in source: skip actions clearly intended for " +
      'that role, and focus on real boundary crossings (crossing tenant, team, or owner isolation, bypassing a permission check, ' +
      'or escalating privilege).'
    assert.equal(SESSION_STATIC_HEAD.child_auditor.split(framing).length, 2)
  })

  it('every prover is told to choose personas that cross an unintended boundary', () => {
    const framing =
      'Choose personas from `/kovo-shared/personas.json` that actually cross an unintended boundary (peer-to-peer across tenants, ' +
      'teams, or owners, or a lower-privilege actor invoking a higher-privilege action); proving an intended feature for an ' +
      'authorized role is never a finding.'
    for (const line of [
      FORKED_PROVER_LINE,
      workerDutyLine('prover', 'mounted'),
      workerDutyLine('prover', 'black_box'),
    ])
      assert.equal(line.split(framing).length, 2)
  })

  it('the Root prefers a fork of an auditor that read the area, and is not told it sleeps through its leads', () => {
    const { root } = SESSION_STATIC_HEAD
    assert.match(
      root,
      /already read the target area, prefer a prover forked from it .* as lead, or name it in fork_from\./,
    )
    assert.match(root, /you are woken on each new one while a prover slot is free/)
    assert.doesNotMatch(root, /not woken/)
  })
})
