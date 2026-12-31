/**
 * Arm B v5 (Rung 1, `$0`): provers that open on their auditor's own context, leads tagged with an impact, and mounts shown by
 * facts instead of a share of the traffic. The engine, its sessions, the board, the ledger and the turn driver are the
 * production ones; only the model is scripted.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it, type TestContext } from 'node:test'
import { parseResponsesRequest, PrefixMonitor } from '../scripts/lib/synth-llm/world-tracker.ts'
import { RUN_SHARED_COOLDOWN_POLICY } from '../src/server/core/budgets/run-safety-budgets-llm.ts'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import type { ExploreScriptExchange } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import { SPAWN_WORKER_PI_TOOL } from '../src/server/engine/coding-swarm/coordinator-tool-surface.ts'
import { runKovoBoardCommand } from '../src/server/engine/coding-swarm/kovo-board-command.ts'
import { createStallCreditedRunTimeHorizon } from '../src/server/engine/coding-swarm/seam-contracts.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { readLedgerRows } from '../src/server/engine/coding-swarm/source-leads.ts'
import { SourceRouteSink } from '../src/server/engine/coding-swarm/source-route-sink.ts'
import { ROUND_TARGET_FACT } from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import { CODING_SWARM_PROOF_API_PREAMBLE } from '../src/server/engine/coding-swarm/swarm-proof-api-preamble.ts'
import {
  attestedOperationOf,
  attestedOriginOf,
} from '../src/server/engine/coding-swarm/prove-rejection-disposition.ts'
import {
  AuditorSnapshots,
  endsOnAnsweredBatch,
  renderForkHandoff,
  type AuditorContextSnapshot,
} from '../src/server/engine/coding-swarm/worker-context-fork.ts'
import type {
  SwarmLlmMessage,
  SwarmLlmRequest,
  SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { AttemptGroupForks } from '../src/server/engine/coding-swarm/worker-prefix-fork.ts'
import type { ContextMessage } from '../src/server/engine/engine-contracts.ts'
import { TOOL_CALL_ID_FAILOVER_SANITIZED_COUNTER } from '../src/server/engine/live-turn-call-ids.ts'
import {
  createV9TurnDriver,
  readTurnLlmCounters,
  type V9TurnDriverMetrics,
} from '../src/server/engine/live-turn-driver.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import { ProviderFailureError } from '../src/server/runtime/llm/provider-core-errors.ts'
import {
  crossScript,
  proveOnForks,
  TWO_WORKSPACES,
  useAuthzLoopbackHost,
} from './helpers/authz-core-loopback.ts'
import { chaosRuntime } from './helpers/engine-chaos-harness.ts'
import { tapExchanges } from './helpers/route-hops.ts'
import { storeScratchDir } from './helpers/store-scratch-root.ts'
import { openPrimedStore } from './helpers/store-template.ts'
import { boardLeadHost, factBoundBoard } from './helpers/swarm-board-test-factory.ts'
import { withEnv } from './helpers/with-env.ts'
import { createSimProvider, type SimProviderOptions } from './sim/sim-provider.ts'
import { createSimRuntime } from './sim/sim-runtime.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const TARGET = 'http://app-a.test'
const env = withEnv({ KOVO_OFFLINE: undefined, KOVO_NETWORK_FIXTURE: undefined })
after(() => env[Symbol.dispose]())
useAuthzLoopbackHost()

type Call = readonly [name: string, args: object]
let callSeq = 0
const act = (...calls: readonly Call[]): SwarmLlmResponse => ({
  text: '',
  toolCalls: calls.map(([name, args]) => ({
    ...{ id: `c${++callSeq}`, type: 'function' },
    function: { name, arguments: JSON.stringify(args) },
  })),
  ...{ finishReason: 'tool_calls', model: 'fixture' },
  usage: { inputTokens: 20, cachedInputTokens: 0, outputTokens: 5, costUsd: 0 },
})
const bash = (command: string): Call => ['bash', { command }]
const spawn = (more: object): Call => ['spawn_worker', { area: 'src', brief: 'go', ...more }]
const end = (): Call => ['end_task', { summary: 'done' }]
const waiting = (): SwarmLlmResponse => ({ ...act(), text: 'Waiting.', finishReason: 'stop' })
const textOf = (messages: readonly SwarmLlmMessage[]): string =>
  messages.map(m => m.content ?? '').join('\n')

type Turn = (req: SwarmLlmRequest) => SwarmLlmResponse | Promise<SwarmLlmResponse>

/** One scan whose sessions play `turns` by conversation id; every request is kept. */
async function scan(turns: Readonly<Record<string, readonly Turn[]>>) {
  const requests = new Map<string, SwarmLlmRequest[]>()
  const { rt, c } = chaosRuntime({
    ...{ runId: `arm-b-v5-${++callSeq}`, target: TARGET },
    llm: {
      ...{ model: 'fixture', contextWindow: 200_000, calls: () => 0, spendUsd: () => 0 },
      complete: async req => {
        const { id, turn } = req.conversation!
        requests.set(id, [...(requests.get(id) ?? []), req])
        const step = turns[id]?.[turn]
        if (step) return await step(req)
        return id === 'coordinator'
          ? act(['finish_scan', { disposition: 'inconclusive', summary: 'done' }])
          : act(end())
      },
    },
  })
  await codingSwarmEngine.run(rt, {
    ...{ target: TARGET, budgetUsd: 50, deadlineMs: undefined },
    concurrencyTopology: { explicitOverride: 4 },
    signal: AbortSignal.timeout(8_000),
  })
  const of = (id: string): readonly SwarmLlmRequest[] =>
    requests.get(id) ?? assert.fail(`${id} never asked the model`)
  return { of, c, rootText: () => textOf(of('coordinator').at(-1)!.messages) }
}

const LEAD = "kovo-board lead src --route 'GET /api/items/:id' --impact High no owner check"
const auditorTurns: readonly Turn[] = [
  () => act(bash(LEAD), bash('kovo-run --help')),
  () => act(bash('kovo-board leads'), end(), bash('ls')),
]

describe('a prover forked from its auditor', () => {
  it('opens on the auditor’s bytes and tools, plus one handoff; every fork of it does', async () => {
    const r = await scan({
      coordinator: [
        () => act(spawn({ duty: 'auditor' })),
        waiting,
        () =>
          act(
            spawn({ fork_from: 'w9' }),
            spawn({ duty: 'auditor', fork_from: 'w1' }),
            spawn({ lead: 2 }),
            spawn({ fork_from: 'w1' }),
          ),
        waiting,
        waiting,
      ],
      w1: auditorTurns,
      w2: [() => act(bash('kovo-run --help'), bash('kovo-board claim 2'))],
    })
    const auditor = r.of('w1')
    const [first, second] = r.of('w2')
    assert.ok(first && second)
    assert.equal(JSON.stringify(first.tools), JSON.stringify(auditor[0]!.tools))
    assert.deepEqual(first.conversation, { id: 'w2', turn: 0, forkedFrom: 'w1' })

    // The latest whole batch was the auditor's first: its second one was cut by `end_task`, so it is never inherited.
    const inherited = auditor[1]!.messages.map(m => JSON.stringify(m))
    const at = first.messages.findIndex(m => m.content?.startsWith('[forked context] '))
    assert.deepEqual(
      first.messages.slice(0, at).map(m => JSON.stringify(m)),
      inherited.slice(0, at),
    )
    assert.ok(endsOnAnsweredBatch(first.messages.slice(0, at)))
    const handoff = first.messages[at]!
    assert.equal(handoff.role, 'user')
    for (const part of [
      'worker=w2 parent=w1',
      "You are now forked as a Live Prover (kovo-run enabled) inheriting Auditor w1's read-only code audit context.",
      "(parent w1's spilled files are not mounted here)",
      CODING_SWARM_PROOF_API_PREAMBLE,
      ROUND_TARGET_FACT,
      '#2 lead (w1) [high] -> src',
    ])
      assert.ok(handoff.content!.includes(part), part)
    assert.doesNotMatch(textOf(first.messages.slice(at + 1)), /#2 lead \(w1\)/, 'no echo')

    // Same tools, another duty: the host refuses the auditor and serves the prover.
    assert.match(textOf(auditor[1]!.messages), /Source Auditors are read-only/)
    const answers = textOf(second.messages.slice(first.messages.length))
    assert.doesNotMatch(answers, /read-only; emit leads/)
    assert.match(answers, /claimed #2 /)

    const root = r.rootText()
    assert.match(root, /refused: fork_from: 'w9' is no Source Auditor .* fork from: w1$/m)
    assert.match(root, /^spawn_worker: lead \(an existing/m, 'an auditor forks nobody')
    assert.match(root, /^spawned w2 .* lead=#2 forked_from=w1 existing_forks=none; /m)
    assert.match(root, /^spawned w3 .* forked_from=w1 existing_forks=w2; /m)
    assert.equal(r.c('root.spawn.context_forked'), 2)
    assert.equal(textOf(r.of('w3')[0]!.messages).split('[forked context]').length, 2)
  })

  it('inherits a clean `end_task` with its result', async () => {
    const r = await scan({
      coordinator: [
        () => act(spawn({ duty: 'auditor' })),
        waiting,
        () => act(spawn({ fork_from: 'w1' })),
        waiting,
      ],
      w1: [() => act(bash('kovo-board leads')), () => act(end())],
    })
    const { messages } = r.of('w2')[0]!
    const at = messages.findIndex(m => m.content?.startsWith('[forked context] '))
    assert.match(messages[at - 1]!.content!, /^exit=0\nend_task accepted/)
    assert.equal(messages[at - 1]!.role, 'tool')
  })

  it('starts fresh when the copy would open at the checkpoint of its window', async () => {
    const r = await scan({
      coordinator: [
        () => act(spawn({ duty: 'auditor' })),
        waiting,
        () => act(spawn({ lead: 2 })),
        waiting,
      ],
      w1: [bash('kovo-board leads'), bash(LEAD)].map(call => () => {
        const { usage, ...served } = act(call)
        return { ...served, usage: { ...usage, inputTokens: 159_000 } }
      }),
    })
    assert.equal(r.c('root.spawn.fork_skipped_near_window'), 1)
    assert.match(r.rootText(), /^spawned w2 .* fork_skipped_near_window=w1 projected_tokens=\d+ /m)
    const [first] = r.of('w2')
    assert.match(first!.messages[0]!.content!, /^You are a prover/)
    assert.equal(first!.conversation!.forkedFrom, undefined)
  })

  it('starts fresh, and says so, when the auditor of its lead has published no context yet', async () => {
    const r = await scan({
      coordinator: [
        () => act(spawn({ duty: 'auditor' })),
        waiting,
        () => act(spawn({ lead: 2 }), spawn({ duty: 'prover' })),
        waiting,
        waiting,
      ],
      // `end_task` cuts its only batch, so no whole batch was ever answered.
      w1: [() => act(bash(LEAD), end(), bash('ls'))],
    })
    assert.equal(r.c('root.spawn.fork_skipped_no_snapshot'), 1, 'a plain spawn skips no fork')
    assert.equal(r.c('root.spawn.context_forked'), undefined)
    const root = r.rootText()
    assert.match(
      root,
      /^spawned w2 .* lead=#2 fork_skipped_no_snapshot=w1 \(no completed turn .*; w2 starts fresh\); /m,
    )
    assert.doesNotMatch(root, /^spawned w3 .*fork_skipped/m)
    const [first] = r.of('w2')
    assert.match(first!.messages[0]!.content!, /^You are a prover/)
    assert.match(textOf(first!.messages), /#2 lead \(w1\) \[high\] -> src/)
    assert.equal(first!.conversation!.forkedFrom, undefined)
  })

  it('rolls over on its first turn when the provider refuses the size, onto its own prompt and its auditor’s leads', async () => {
    let ledger = ''
    const r = await scan({
      coordinator: [
        () => act(spawn({ duty: 'auditor' })),
        waiting,
        () => act(spawn({ lead: 2 })),
        waiting,
      ],
      w1: [() => act(bash('kovo-board leads')), () => act(bash(LEAD))],
      w2: [
        () => {
          const told = { emitted: false, retryable: false, hard: false }
          throw new ProviderFailureError('too long', { kind: 'context_overflow', ...told })
        },
      ],
      'w2.r1': [
        req => {
          const path = /checkpoint ledger: (\S+)/.exec(textOf(req.messages))?.[1] ?? ''
          assert.ok(existsSync(path), path)
          ledger = readFileSync(path, 'utf8')
          return act(end())
        },
      ],
    })
    const [fresh] = r.of('w2.r1')
    assert.match(fresh!.messages[0]!.content!, /^You are a prover/)
    assert.equal(fresh!.conversation!.forkedFrom, undefined)
    assert.match(textOf(fresh!.messages), /#2 lead \(w1\) \[high\] -> src/)
    assert.match(ledger, /My board events:\n(?:.*\n)*#2 lead \(w1\) \[high\]/)
    assert.equal(r.c('worker.stop.finished'), 2)
  })

  it('a history cut inside a batch, or on a plain reply, is no context to fork', () => {
    const [a, b] = act(bash('ls'), bash('cat x')).toolCalls
    const asked: SwarmLlmMessage = { role: 'assistant', content: '', tool_calls: [a!, b!] }
    const answer = (id: string): SwarmLlmMessage => ({
      ...{ role: 'tool', content: '', tool_call_id: id },
    })
    assert.equal(endsOnAnsweredBatch([]), false)
    assert.equal(endsOnAnsweredBatch([asked, answer(a!.id)]), false)
    assert.equal(endsOnAnsweredBatch([asked, answer(a!.id), answer(b!.id)]), true)
    assert.equal(endsOnAnsweredBatch([{ role: 'assistant', content: 'done' }]), false)
  })

  it('holds a forked attempt to its own head and its siblings to the group’s', () => {
    const forks = new AttemptGroupForks(() => {})
    const member = { isSettledBy: () => false, cancel: () => {} }
    for (const id of ['w2', 'w3']) forks.join('g', id, member)
    const on = (system: string): SwarmLlmMessage[] => [
      { role: 'system', content: system },
      { role: 'user', content: 'prelude' },
    ]
    forks.observeRequest('w2', on('auditor'), true)
    forks.observeRequest('w3', on('prover'))
    forks.observeRequest('w2', on('auditor'), true)
    assert.throws(() => forks.observeRequest('w2', on('edited'), true), /drifted/)
    forks.observeRequest('w2', on('prover')) // after its rollover
    assert.throws(() => forks.observeRequest('w3', on('auditor')), /drifted/)
  })

  it('drops every context at the run’s end, one published later included', () => {
    const snapshots = new AuditorSnapshots()
    const at = { workerId: 'w1', area: 'src', brief: 'b' }
    const { context } = snapshots.open('auditor', null, at)
    assert.ok(context.kind === 'publishes')
    context.publish({ workerId: 'w1' } as AuditorContextSnapshot)
    assert.ok(snapshots.get('w1'))
    snapshots.dispose()
    context.publish({ workerId: 'w1' } as AuditorContextSnapshot)
    assert.equal(snapshots.get('w1'), undefined)
  })

  it('spawn_worker offers fork_from as a plain optional string', () => {
    const { properties, required } = SPAWN_WORKER_PI_TOOL.parameters as {
      properties: Record<string, { type: string }>
      required: string[]
    }
    assert.equal(properties['fork_from']?.type, 'string')
    assert.deepEqual(required, ['area', 'brief'])
  })
})

it('on the wire: a fork reads its parent’s cache shard on its parent’s provider, and knows its calls after a failover', async t => {
  const dir = storeScratchDir('kovo-arm-b-v5-')
  const storage = openPrimedStore(dir)
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { runId } = await setupApprovedRun(storage)
  t.after(() => disposeRunScope(runId))
  const runtime = createSimRuntime(1)
  // Every reply takes the same time: no profile is the slower one.
  const EVEN = { draw: () => 0 } as unknown as SimProviderOptions['latency']
  const down = new Set<string>()
  const cut = { sse: { kind: 'tcp_reset' } } as const
  const provider = createSimProvider({
    ...{ seed: 1, latency: EVEN, runtime },
    profiles: ['primary', 'fallback'].map(id => ({
      id,
      fault: () => (down.has(id) ? cut : undefined),
    })),
    brain: () => ({
      ...{ kind: 'tool_calls', label: 'read' },
      calls: [{ name: 'bash', arguments: { command: 'ls' } }],
    }),
  })
  const wire: { profileId: string; key: string; affinity: string | null; body: string }[] = []
  const monitor = new PrefixMonitor()
  const sessions: string[] = []
  let drift = 0
  const fetch: typeof globalThis.fetch = async (input, init) => {
    const request = new Request(input, init)
    const text = await request.clone().text()
    const body = JSON.parse(text)
    const affinity = request.headers.get('x-session-id')
    const profileId = new URL(request.url).pathname.split('/')[2]!
    wire.push({ profileId, key: body.prompt_cache_key, affinity, body: text })
    const view = parseResponsesRequest({ body, headers: { 'x-session-id': affinity ?? undefined } })
    sessions.push(`${view.sessionKey.split(':').at(-1)}@${view.conversationTurn}`)
    if (monitor.observe(view)) drift += 1
    return provider.seams.fetch!(request)
  }
  const { signal } = new AbortController()
  const metrics: V9TurnDriverMetrics = { costUsd: 0, tokens: 0, terminationReason: 'completed' }
  const driver = createV9TurnDriver({
    ...{ runtime, storage, signal, metrics, providerSeams: { ...provider.seams, fetch } },
    ...{ run: storage.run(runId), pool: provider.profiles, secrets: [] },
    horizon: createStallCreditedRunTimeHorizon({
      ...{ baseDeadlineMs: runtime.wallNow() + 3_600_000, maxDurationMs: 3_600_000 },
      ...{ signal, runtime },
    }),
    ...{ checkRunLimit: () => null, assertRunLimit: () => undefined },
  })
  const send = async (
    branchId: string,
    turn: number,
    messages: readonly ContextMessage[],
    forkedFromBranchId?: string,
  ) => {
    const from = wire.length
    const fork = forkedFromBranchId === undefined ? {} : { forkedFromBranchId }
    const asset = { assetId: 'coding-swarm' }
    const actions = await driver({ asset, branchId, turn, messages, toolNames: ['bash'], ...fork })
    const id = String((actions[0] as unknown as { callId: string }).callId)
    const toolCalls = [{ id, tool: 'bash', args: { command: 'ls' } }]
    const history: readonly ContextMessage[] = [
      ...messages,
      { role: 'assistant', content: JSON.stringify({ text: '', toolCalls }) },
      { role: 'tool', name: id, content: 'src' },
    ]
    return { id, history, sent: wire.slice(from), counters: readTurnLlmCounters(actions) ?? {} }
  }
  const opening: readonly ContextMessage[] = [
    { role: 'system', content: 'Auditor.' },
    { role: 'user', content: 'Prelude.' },
  ]
  const { stickyCooldownMs } = RUN_SHARED_COOLDOWN_POLICY.failback
  await runtime.run(async () => {
    await send('w1', 0, opening) // the primary's own latency is known: a pin on the fallback is no guess
    down.add('primary')
    const parent = await send('w3', 0, opening)
    assert.deepEqual(parent.sent.map(s => s.profileId).at(-1), 'fallback')
    down.clear()
    await runtime.sleep(stickyCooldownMs, signal)

    const request = { workerId: 'w12', area: 'src', brief: 'b' }
    const handoff = renderForkHandoff({ workerId: 'w3', proverRules: 'rules' }, request)
    const forkOpening = [...parent.history, { role: 'user', content: handoff } as const]
    const fork = await send('w12', 0, forkOpening, 'w3')
    const [first] = fork.sent
    assert.equal(first!.profileId, 'fallback', 'the provider that holds the warm cache')
    assert.equal(first!.key, parent.sent.at(-1)!.key)
    assert.equal(first!.affinity, parent.sent.at(-1)!.affinity)
    assert.match(first!.key, /:w3$/)
    const stranger = await send('w20', 0, opening)
    assert.equal(stranger.sent[0]!.profileId, 'primary', 'a conversation of its own leads there')

    // The parent goes on beside its fork, then the fork's provider fails: the calls it inherited replay portable.
    await send('w3', 1, parent.history)
    down.add('fallback')
    const moved = await send('w12', 1, fork.history, 'w3')
    assert.equal(moved.sent.at(-1)!.profileId, 'primary')
    assert.match(moved.sent.at(-1)!.key, /:w3$/, 'the fork keeps its shard until its rollover')
    const foreign = [parent.id, fork.id].filter(id => id.includes('|'))
    assert.equal(foreign.length, 2, 'ids with an item part only their own wire takes')
    for (const id of foreign)
      assert.ok(!moved.sent.at(-1)!.body.includes(id.split('|')[1]!), `item id of ${id}`)
    assert.ok((moved.counters[TOOL_CALL_ID_FAILOVER_SANITIZED_COUNTER] ?? 0) >= 2)

    const rolled = await send('w12.r1', 0, opening)
    assert.match(rolled.sent.at(-1)!.key, /:w12\.r1$/)
  })
  assert.equal(metrics.kvPrefix?.conversationPrefixInvalidations, 0)
  assert.equal(metrics.kvPrefix?.kvPrefixStable, true)
  assert.equal(metrics.kvPrefix?.branches, 5)
  assert.equal(drift, 0)
  assert.ok(sessions.includes('w12@0') && sessions.includes('w12@1'), sessions.join())
})

function boardHarness(t: TestContext, target = TARGET) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-arm-b-v5-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  mkdirSync(join(dir, 'shared'))
  const { board } = factBoundBoard()
  const ledger = new RunSurfaceLedger()
  board.leads.bindDeclaredVariants(ledger)
  const routeLedger = new RunSurfaceAdapter({
    ...{ ledger, target, counter: () => {}, onAnomaly: () => {} },
    personas: [{ id: 'olga', authenticated: true }],
  })
  const plane = { hostDir: join(dir, 'shared'), mountedAt: '/kovo-shared' }
  const sources = new SourceRouteSink()
  sources.bind({ repoRoot: dir, plane, routeLedger, spillRouteCoverage: () => {} })
  const readWire = (cursor: number) =>
    readLedgerRows(plane.hostDir, cursor, () => assert.fail('an unparsable ledger row'))
  const host = boardLeadHost({ repoRoot: () => dir, readWire })
  const run = (...argv: string[]) =>
    runKovoBoardCommand(board, 'w1', argv, undefined, sources, host)
  let sent = 0
  let rounds = 0
  const explore = (...answers: [op: string, status: number][]) => {
    const roundId = `r${++rounds}`
    const exchanges = answers.map(([op, status]): ExploreScriptExchange => {
      const [method = '', path = ''] = op.split(' ')
      return {
        ...{ exchangeId: `e${++sent}`, persona: 'olga', method, path, status },
        ...{ bytes: 2, preview: '{}', bodyDigest: `sha256:${sent}`, foreignCanaryHits: [] },
      }
    })
    routeLedger.foldExplore({
      ...{ workerId: 'w1', roundId, personaCount: 1, plane: plane.hostDir },
      exchanges: tapExchanges(routeLedger, target, exchanges),
    })
    return roundId
  }
  /** Asks, each time it is called, whether one recorded answer on `op` is on the route of a lead spelled `route`. */
  const matcher = (route: string, op: string): (() => boolean) => {
    const { event } = board.postLead(
      'w1',
      'src',
      `${route} ${op}`,
      { kind: 'model_authored' },
      {
        ...{ origin: null, route: route as never, oracle: 'access_control' },
      },
    )
    const roundId = explore([op, 403])
    const rows = readWire(0).rows.filter(r => r.roundId === roundId)
    assert.equal(rows.length, 1)
    const { lead } = board.leads.rows().find(r => r.lead.seq === event.seq)!
    return () => board.leads.rowsOnRoute(rows, lead).length === 1
  }
  return {
    ...{ board, ledger, run, explore, matcher },
    ok: (...argv: string[]) => {
      const out = run(...argv)
      assert.equal(out.exitCode, 0, out.text)
      return out.text
    },
    source: (...ops: string[]) => {
      for (const op of ops) {
        const [method = '', path = ''] = op.split(' ')
        ledger.recordDiscovery({ source: 'source_attested', origin: target, method, path })
      }
    },
    /** Whether an answer on `op` is one on the route of a lead spelled `route`. */
    matches: (route: string, op: string): boolean => matcher(route, op)(),
  }
}

describe('kovo-board lead --impact', () => {
  const ROUTE = ['--route', 'GET /api/items/:id'] as const

  it('is shown in any letter case, in board order', t => {
    const { ok } = boardHarness(t)
    ok('lead', 'src', ...ROUTE, '--impact', 'low', 'a')
    ok('lead', 'src', ...ROUTE, 'b')
    ok('lead', 'src', '--impact', 'CRITICAL', ...ROUTE, 'c')
    assert.deepEqual(ok('leads', '--open').match(/#\d+ lead \(w1\)( \[\w+\])?/g), [
      ...['#1 lead (w1) [low]', '#2 lead (w1)', '#3 lead (w1) [critical]'],
    ])
  })

  it('that names no level costs the tag, never the post nor the flag after it', t => {
    const { ok, board } = boardHarness(t)
    const typo = ok('lead', 'src', ...ROUTE, '--impact', 'severe', 'a')
    assert.match(typo, /^posted lead #1 .*--impact 'severe' not kept: it is one of critical\|high/)
    assert.match(ok('lead', 'src', '--impact', ...ROUTE, 'b'), /^posted lead #2 .*'--route' not/)
    assert.deepEqual(
      board.leads.rows().map(r => [r.lead.impact, r.lead.route]),
      [1, 2].map(() => [null, 'GET /api/items/:id']),
    )
  })

  it('is no part of what tells two leads apart, and moves along with an attached route', t => {
    const { ok, run, board } = boardHarness(t)
    ok('lead', 'src', ...ROUTE, '--impact', 'medium', 'same')
    const again = ok('lead', 'src', ...ROUTE, '--impact', 'high', 'same')
    assert.match(again, /^lead already on the board as #1 .*its impact stays as posted$/)
    assert.equal(board.leads.rows().length, 1)
    const unrouted = { origin: null, route: null, oracle: null }
    board.postLead(
      ...(['w1', 'src', 'x', { kind: 'model_authored' }, unrouted, null, null, null] as const),
      'high',
    )
    ok('attach', '2', '--route', 'GET /api/x')
    assert.equal(board.leads.rows().at(-1)!.lead.impact, 'high')
    assert.match(run('fact', '--impact', 'high', 'text').text, /--impact is a lead flag/)
  })
})

describe('mounts shown by facts, not by their share of the traffic', () => {
  const SITES = ['/site-a', '/site-b', '/site-c']

  it('two or three sibling mounts of equal share each match a lead spelled without them', t => {
    for (const sites of [SITES.slice(0, 2), SITES]) {
      const h = boardHarness(t)
      h.source('GET /projects', 'GET /teams/:id', 'GET /users/:id')
      for (const site of sites)
        h.explore([`GET ${site}/projects`, 200], [`GET ${site}/teams/7`, 403])
      for (const site of sites) assert.ok(h.matches('GET /users/:id', `GET ${site}/users/7`), site)
    }
  })

  it('are seen as soon as source spells the routes, after the wire was already read without them', t => {
    const h = boardHarness(t)
    const sites = SITES.slice(0, 2)
    for (const site of sites) h.explore([`GET ${site}/projects`, 200], [`GET ${site}/teams/7`, 403])
    const onSites = sites.map(site => h.matcher('GET /users/:id', `GET ${site}/users/7`))
    const read = () => onSites.map(isMatch => isMatch())
    assert.deepEqual(read(), [false, false])
    h.source('GET /projects')
    assert.deepEqual(read(), [false, false], 'one route shows no mount')
    h.source('GET /teams/:id')
    assert.deepEqual(read(), [true, true])

    const moves = h.ledger.answerRevision
    h.source('GET /projects', 'GET /teams/:id')
    assert.equal(h.ledger.answerRevision, moves, 'a route named again is no news')
  })

  it('are dropped as soon as other handler files turn out to register the live paths', t => {
    const h = boardHarness(t)
    h.source('GET /projects', 'GET /teams')
    h.explore(['GET /admin/projects', 200], ['GET /admin/teams', 200])
    const isMatch = h.matcher('GET /users/:id', 'GET /admin/users/7')
    assert.equal(isMatch(), true)
    const handle = (path: string, at: string) =>
      h.ledger.recordSourceHandler({ origin: TARGET, method: 'GET', path }, at)
    for (const [i, path] of ['/projects', '/teams'].entries()) {
      handle(path, `src/public.ts:${i + 1}`)
      handle(`/admin${path}`, `src/admin.ts:${i + 1}`)
    }
    assert.equal(isMatch(), false)
    const moves = h.ledger.answerRevision
    handle('/projects', 'src/public.ts:1')
    assert.equal(h.ledger.answerRevision, moves, 'a handler named again is no news')
  })

  it('close a lead on either of two equal siblings: by a refusal, and by a proof sealed there', async t => {
    const script = crossScript(false).replaceAll('%72eports', 'reports')
    const { out, why } = await proveOnForks({
      ...{ oracle: 'cross_tenant_read', tenants: TWO_WORKSPACES, script, guard: 'none' },
    })
    assert.equal(out.reasonCode, 'effect_policy_open', why)
    assert.match(attestedOperationOf(out) ?? '', /^GET \/api\/reports\//)
    const h = boardHarness(t, attestedOriginOf(out) ?? assert.fail(why))
    h.source('GET /projects', 'GET /teams')
    for (const site of ['/api', '/site-b'])
      h.explore([`GET ${site}/projects`, 200], [`GET ${site}/teams`, 200])
    const lead = ['lead', 'src', '--route', 'GET /reports/:id', '--oracle'] as const
    h.ok(...lead, 'access_control', 'any member reads it')
    h.ok(...lead, 'tenancy_canary', 'any workspace reads it')
    for (const seq of ['1', '2']) h.ok('claim', seq)
    const round = h.explore(['GET /site-b/reports/7', 403])
    h.ok('acquit', '1', '--basis', 'wire', '--round', round, 'the member is refused')
    h.board.leads.observeProof('w1', ['p1'], out)
    assert.deepEqual(
      h.board.leads.rows().map(r => r.state.kind),
      ['acquitted', 'settled_policy_sealed'],
    )
  })

  it('one route under a prefix, or live paths no source route spells, show none', t => {
    const one = boardHarness(t)
    one.source('GET /projects', 'GET /teams')
    one.explore(['GET /site-a/projects', 200], ['GET /site-a/teams', 404])
    assert.equal(one.matches('GET /users/:id', 'GET /site-a/users/7'), false)
    const unspelled = boardHarness(t)
    unspelled.explore(
      ...['a', 'b', 'c', 'd'].map((p): [string, number] => [`GET /admin/${p}`, 200]),
    )
    assert.equal(unspelled.matches('GET /users/:id', 'GET /admin/users/7'), false)
  })

  it('never takes the id of a record for a mount', t => {
    const h = boardHarness(t)
    h.source('GET /projects', 'GET /teams')
    h.explore(['GET /orgs/7/projects', 200], ['GET /orgs/7/teams', 200], ['GET /orgs', 200])
    assert.equal(h.matches('GET /users/:id', 'GET /orgs/7/users/9'), false)
  })

  it('source routes the app serves as spelled show no mount, and a served bare path is never aliased', t => {
    const h = boardHarness(t)
    h.source('GET /projects', 'GET /teams')
    h.explore(['GET /projects', 200], ['GET /teams', 200])
    h.explore(['GET /admin/projects', 200], ['GET /admin/teams', 200])
    assert.equal(h.matches('GET /users/:id', 'GET /admin/users/7'), false)
    const bare = boardHarness(t)
    bare.source('GET /projects', 'GET /teams')
    bare.explore(['GET /site-a/projects', 200], ['GET /site-a/teams', 200], ['GET /users/7', 403])
    assert.equal(bare.matches('GET /users/:id', 'GET /site-a/users/7'), false)
  })

  it('matches the exact method and template past the mount, and no path without a literal', t => {
    for (const [route, op] of [
      ['POST /users/:id', 'GET /site-a/users/7'],
      ['GET /users/:id', 'GET /site-a/users/7/keys'],
      ['GET /:id', 'GET /site-a/7'],
    ] as const) {
      const h = boardHarness(t)
      h.source('GET /projects', 'GET /teams')
      h.explore(['GET /site-a/projects', 200], ['GET /site-a/teams', 200])
      assert.equal(h.matches(route, op), false, `${route} <- ${op}`)
    }
  })
})
