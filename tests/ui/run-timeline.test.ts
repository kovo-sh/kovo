/**
 * The run viewer's timeline page in a real browser: first view, keyboard, URL state, step pages, live rows and layout;
 * and Kovo's own web app without it. Set `KOVO_UI_SHOTS_DIR=<dir>` to also capture screenshots.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { mkdirSync, writeFileSync } from 'node:fs'
import { mkdtemp, rm } from 'node:fs/promises'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import test from 'node:test'
import type { Locator } from '@playwright/test'
import { RunSurfaceLedger } from '../../src/server/core/coverage/run-surface-ledger.ts'
import { writeSurfaceCheckpoint } from '../../src/server/engine/coding-swarm/seam-surface-checkpoint.ts'
import { createV9DurableTranscriptWriter } from '../../src/server/engine/live-transcript-writer.ts'
import {
  failedWith,
  type CallDetail,
  type CallFacts,
  type CallOutput,
} from '../../src/server/observability/loop-call-facts.ts'
import {
  openLoopTimeline,
  type LoopAgentLife,
  type StartedAgent,
} from '../../src/server/observability/loop-timeline.ts'
import type { ProofVerdict } from '../../src/server/observability/loop-end.ts'
import { PostLoopStepAttempt } from '../../src/server/observability/post-loop-timeline.ts'
import { reviewTranscriptDir } from '../../src/server/orchestration/reviewer-conversation.ts'
import { StepAttempt } from '../../src/server/observability/run-timeline-tracer.ts'
import { Store } from '../../src/server/store.ts'
import { RunViewer } from '../../tools/run-viewer/server/app.ts'
import { recordSyntheticLoop } from '../helpers/synthetic-loop-run.ts'
import { spawnKovoServer } from '../helpers/kovo-server.ts'
import { seedEnabledModelProfile } from '../helpers/seed-model-profile.ts'
import { assertLayoutGates, settleUi } from './_gates.ts'
import { ensureUiBuilt, resolveSharedChromium } from './shared-browser-fixture.ts'

const REPO_ROOT = resolve(import.meta.dirname, '../..')
const SHOTS_DIR = process.env.KOVO_UI_SHOTS_DIR ?? ''
const TOKEN = 'test-token-0123456789-0123456789-abcdef'
const ORIGIN = 'https://app-a.example'
const BRIEF = `# Turn-0 brief for app-a\n\n${'- GET /items/{id}\n'.repeat(120)}LAST LINE OF THE BRIEF`

function createRun(store: Store, projectId: string, goal: string): string {
  return store.createRun({
    requestId: randomUUID(),
    projectId,
    goal,
    sourceMode: 'public',
    capabilityTier: 2,
    approvedPersonaIds: [],
    budgetUsd: 5,
    budgetRequests: 0,
    maxRpsPerOrigin: 5,
    workerConcurrency: 1,
    workerMaxTurns: 5,
  }).id
}

/** Records steps through the real tracer, on a hand-moved clock. */
function tracer(sink: ConstructorParameters<typeof StepAttempt>[0], runId: string) {
  let now = Date.now()
  const clock = { wallNow: () => now, monotonicNow: () => now }
  const took = (ms: number) => () => void (now += ms)
  const nothing = { failed: () => null, scrub: String }
  const login = (on: StepAttempt<'persona_auth'>, handle: string, ms: number, fails = false) => {
    const detail = () => ({
      kind: 'persona_login' as const,
      handle,
      adapter: 'json',
      signInOrigin: ORIGIN,
      refreshIntervalSec: 900,
      requests: {
        kind: 'recorded' as const,
        requests: [
          {
            ...{ method: 'POST', path: '/login', purpose: 'sign_in' as const },
            ...{ status: fails ? 401 : 200, durationMs: ms },
          },
          ...(fails
            ? []
            : [
                {
                  ...{ method: 'GET', path: '/api/me', purpose: 'token_baseline' as const },
                  ...{ status: 401, durationMs: 3 },
                },
                {
                  ...{ method: 'GET', path: '/api/me', purpose: 'token_replay' as const },
                  ...{ status: 200, durationMs: 4 },
                },
              ]),
        ],
      },
    })
    const run = () => {
      now += ms
      if (fails)
        throw Object.assign(new Error('The sign-in was rejected.'), { code: 'LOGIN_REJECTED' })
    }
    const call = { atom: { kind: 'persona_login' as const, handle }, run, scrub: String }
    try {
      on.trace({ ...call, succeeded: detail, failed: detail })
    } catch (error) {
      if (!fails) throw error
    }
  }
  return {
    failedAttempt() {
      const auth = new StepAttempt(sink, runId, 'persona_auth', clock)
      auth.trace({
        atom: { kind: 'personas_loaded' },
        run: took(4),
        succeeded: () => ({
          kind: 'personas_loaded',
          personas: [
            { handle: 'user_a', authKind: 'login', signsIn: true },
            { handle: 'user_c', authKind: 'cookie', signsIn: false },
          ],
        }),
        ...nothing,
      })
      login(auth, 'user_a', 213)
      login(auth, 'user_b', 190, true)
    },
    /** A second attempt that signs in and gets as far as the brief. */
    resumedAttempt() {
      now += 400
      const auth = new StepAttempt(sink, runId, 'persona_auth', clock)
      login(auth, 'user_a', 180)
      login(auth, 'user_b', 205)
      new StepAttempt(sink, runId, 'workspace', clock).trace({
        atom: { kind: 'sdk_docs_written' },
        run: took(35),
        succeeded: () => ({
          kind: 'sdk_docs_written',
          files: [{ path: 'shared/sdk.md', bytes: 21 }],
        }),
        ...nothing,
      })
      new StepAttempt(sink, runId, 'root_brief', clock).trace({
        atom: { kind: 'brief_rendered' },
        run: took(60),
        succeeded: () => ({ kind: 'brief_rendered', text: BRIEF }),
        ...nothing,
      })
    },
  }
}

const UPDATE = `Board update (#4..#5):\n${'- lead #5 GET /items/{id}\n'.repeat(60)}LAST LINE OF THE UPDATE`

const progressOf = (turn: number) =>
  `[host progress] turn ${turn} · ${'open_leads 3 · explores_since_prove 4 · '.repeat(8)}END OF PROGRESS`

/**
 * A Root loop recorded turn by turn through the real recorder and transcript writer. Turn 2 runs two calls at once,
 * turn 3's call fails, turn 4's reply is empty, and turn 5's model call fails.
 */
function loopRecorder(
  sink: Parameters<typeof openLoopTimeline>[0],
  dataDir: string,
  runId: string,
) {
  let now = Date.now()
  const clock = { wallNow: () => now, monotonicNow: () => now }
  const file = randomUUID()
  const loop = openLoopTimeline(sink, runId, file, clock)
  const transcript = createV9DurableTranscriptWriter({ directory: dataDir, sessionId: file })
  const { signal } = new AbortController()
  const root = loop.openAgent({ kind: 'root', sessionId: 'root', signal, scrub: String })
  const say = (text: string) =>
    loop.hostMessage({ sessionId: 'root', role: 'user', text: () => text })
  const record = async (turn: number) => {
    root.beginTurn(turn)
    if (turn > 1) say(UPDATE)
    say(progressOf(turn))
    now += 2
    const calls = (turn === 2 ? ['slow', 'fast'] : ['only']).map(name => ({
      ...{
        id: `call_${turn}_${name}`,
        function: { name: name === 'fast' ? 'spawn_worker' : 'bash' },
      },
      ms: name === 'slow' ? 1200 : 400,
    }))
    const usage = {
      inputTokens: 41_250,
      cachedInputTokens: 40_100,
      outputTokens: 312,
      costUsd: 0.0021,
    }
    const asked = root.ask(turn, async () => {
      now += 2100
      if (turn === 5) throw Object.assign(new Error('The provider hung up.'), { code: 'HUNG_UP' })
      return { model: 'mock-model', finishReason: 'tool_calls', toolCalls: calls, usage }
    })
    if (turn === 5) return void (await asked.catch(() => {}))
    await asked
    const from = now
    const running = calls.map(call => {
      const { promise, resolve: finish, reject: fail } = Promise.withResolvers<void>()
      return { ...call, finish, fail, done: root.tool(call, () => promise) }
    })
    for (const call of running.toSorted((a, b) => a.ms - b.ms)) {
      now = from + call.ms
      if (turn === 3) call.fail(new Error('The shell went away.'))
      else call.finish()
      await call.done.catch(() => {})
    }
    transcript.recordTurn({
      ...{ assetId: 'root', branchId: 'root', turn, turnsExecuted: turn },
      ...{
        thinking: `Weighing turn ${turn}`,
        text: turn === 4 ? '' : `The reply of turn ${turn}`,
      },
      entries: calls.map(({ id, function: { name } }) => ({
        ...{ callId: id, tool: name, arguments: { command: `rg -n handler # ${id}` } },
        result: `exit=0\noutput of ${id}`,
      })),
    })
  }
  return { record, close: () => transcript.close() }
}

/** The Root starts a finder, whose lead Kovo gives a prover; the prover dies while the finder is stopped by the Root. */
async function recordAgents(
  sink: Parameters<typeof openLoopTimeline>[0],
  dataDir: string,
  runId: string,
) {
  let now = Date.now()
  const clock = { wallNow: () => now, monotonicNow: () => now }
  const file = randomUUID()
  const loop = openLoopTimeline(sink, runId, file, clock)
  const transcript = createV9DurableTranscriptWriter({ directory: dataDir, sessionId: file })
  const { signal } = new AbortController()
  const usage = { inputTokens: 900, cachedInputTokens: 0, outputTokens: 80, costUsd: 0.001 }
  const turnOf = async (
    agent: ReturnType<typeof loop.openAgent>,
    [branchId, id, name]: readonly [branch: string, callId: string, tool: string],
    during: () => void = () => {},
  ) => {
    const call = { id, function: { name } }
    agent.beginTurn(1)
    await agent.ask(1, async () => {
      now += 700
      return { model: 'mock-model', finishReason: 'tool_calls', toolCalls: [call], usage }
    })
    await agent.tool(call, async () => {
      now += 300
      during()
    })
    transcript.recordTurn({
      ...{ assetId: branchId, branchId, turn: 1, turnsExecuted: 1, text: `${branchId} speaking` },
      entries: [{ callId: id, tool: name, arguments: { area: 'src/items' }, result: 'started' }],
    })
  }
  const start = (agentId: string, more: Pick<StartedAgent, 'role' | 'route' | 'start' | 'lead'>) =>
    loop.startAgent({
      ...{ agentId, sessionId: agentId, signal, area: 'src/items', scrub: String, ...more },
      brief: `The brief of ${agentId}\n${'Read every handler. '.repeat(40)}END OF BRIEF`,
      cutOffBy: () => 'run_stopped',
      savePrompt: text => {
        const path = 'sub-agent-system-prompt.md'
        const scratch = join(dataDir, 'scratch', runId)
        mkdirSync(scratch, { recursive: true })
        writeFileSync(join(scratch, path), text)
        return { path, bytes: text.length }
      },
    })
  const open = async (agentId: string, life: LoopAgentLife) => {
    await life.workspace(
      async () => void (now += 40),
      () => `/scratch/${agentId}`,
    )
    const text = () => 'You are a sub-agent.'
    loop.hostMessage({ sessionId: agentId, role: 'system', text })
    return loop.openAgent({ kind: 'subworker', sessionId: agentId, signal, scrub: String })
  }
  const root = loop.openAgent({ kind: 'root', sessionId: 'root', signal, scrub: String })
  const lives: LoopAgentLife[] = []
  await turnOf(root, ['root', 'call_spawn', 'spawn_worker'], () => {
    const by = { by: 'root', toolCallId: 'call_spawn' } as const
    lives.push(start('w1', { role: 'finder', route: null, start: by, lead: null }))
  })
  const [finder] = lives
  await turnOf(await open('w1', finder!), ['w1', 'call_lead', 'bash'])
  const route = 'POST /api/orgs/:id/members/:id/roles'
  const lead = { seq: 12, postedBy: 'w1' }
  const prover = start('w2', { role: 'prover', route, start: { by: 'kovo' }, lead })
  await turnOf(await open('w2', prover), ['w2', 'call_probe', 'bash'])
  const none = { confirmed: [], unsettled: [] }
  prover.stopped(() => ({
    ...{ cause: { kind: 'worker_error', status: 'unexpected' }, confirmed: [] },
    ...{ report: 'TypeError: cannot read the reply', unsettled: [{ seq: 12, route }] },
  }))
  now += 400
  finder!.stopped(() => ({ ...none, cause: { kind: 'stopped_by_root' }, report: 'Half done.' }))
  await transcript.close()
}

/** One Root turn with a call of every kind, each with the facts the engine hands the recorder. */
async function recordResults(
  sink: Parameters<typeof openLoopTimeline>[0],
  dataDir: string,
  runId: string,
) {
  let now = Date.now()
  const clock = { wallNow: () => now, monotonicNow: () => now }
  const file = randomUUID()
  const loop = openLoopTimeline(sink, runId, file, clock)
  const transcript = createV9DurableTranscriptWriter({ directory: dataDir, sessionId: file })
  const { signal } = new AbortController()
  const root = loop.openAgent({ kind: 'root', sessionId: 'root', signal, scrub: String })
  const scratch = join(dataDir, 'scratch', runId, 'timeline')
  mkdirSync(scratch, { recursive: true })
  const save = (name: string, text: string) => {
    writeFileSync(join(scratch, name), text)
    return { path: `timeline/${name}`, bytes: text.length }
  }
  const request = (persona: string, method: string, path: string, status: number) => ({
    ...{ exchangeId: randomUUID(), persona, method, path, status },
  })
  const script = save(
    'p1.js',
    "await kovo.probe(() => kovo.user('user_b').fetch('/api/items/7'))\n",
  )
  const proof = (proofId: string): CallDetail => ({
    ...{ kind: 'proof', proofId, script, oracle: 'bola', mode: 'read' },
    ...{ target: 'GET /api/items/:id', leads: [] },
    requests: {
      kind: 'recorded',
      round1: [
        request('user_a', 'GET', '/api/items/7', 200),
        request('user_b', 'GET', '/api/items/7', 403),
      ],
      round2: [request('user_a', 'GET', '/api/items/8', 200)],
    },
  })
  const calls: {
    id: string
    name: string
    args: Record<string, unknown>
    run: (facts: CallFacts) => CallOutput
  }[] = []
  const call = (
    id: string,
    args: Record<string, unknown>,
    run: (facts: CallFacts) => CallOutput,
    name = 'bash',
  ) => calls.push({ id, name, args, run })
  call('call_probe', { command: 'kovo-run' }, facts => {
    facts.describe(() => ({
      ...{ kind: 'probe', roundId: 'r1', script, consoleLines: 2 },
      requests: [request('user_a', 'GET', '/api/items', 200)],
    }))
    return { exitCode: 0, text: '' }
  })
  call('call_rejected', { command: 'kovo-run --oracle bola' }, facts => {
    facts.describe(() => proof('p1'))
    const reasonCode = 'missing_host_victim_canary'
    const witness = { kind: 'none', round: 1, stage: 'settlement' } as const
    facts.settle(() => ({ kind: 'result', result: { kind: 'rejected', reasonCode, witness } }))
    return { exitCode: 1, text: '' }
  })
  call('call_confirmed', { command: 'kovo-run --oracle bola' }, facts => {
    facts.describe(() => proof('p2'))
    const result = { kind: 'confirmed', receiptId: 'receipt-1', scored: true } as const
    facts.settle(() => ({ kind: 'result', result }))
    return { exitCode: 0, text: '' }
  })
  call('call_crashed', { command: 'kovo-run --oracle bola' }, facts => {
    facts.describe(() => proof('p3'))
    facts.settle(() => failedWith('ProofScriptError', 'TypeError: no such field', 'script_error'))
    return { exitCode: 1, text: '' }
  })
  call('call_shell', { command: 'kovo-board claim 5; exit 1' }, facts => {
    facts.describe(() => ({ kind: 'shell' }))
    return { exitCode: 1, text: '' }
  })
  call(
    'call_finish',
    { disposition: 'verified' },
    facts => {
      const reason = 'sub-worker results not delivered yet (active_children=2)'
      facts.settle(() => ({ kind: 'result', result: { kind: 'held_back', reason } }))
      return { exitCode: 0, text: '' }
    },
    'finish_scan',
  )
  root.beginTurn(1)
  const toolCalls = calls.map(({ id, name }) => ({ id, function: { name } }))
  const usage = { inputTokens: 900, cachedInputTokens: 0, outputTokens: 80, costUsd: 0.001 }
  await root.ask(1, async () => {
    now += 700
    return { model: 'mock-model', finishReason: 'tool_calls', toolCalls, usage }
  })
  for (const { id, name, run } of calls)
    await root.tool({ id, function: { name } }, async facts => {
      const output = run(facts)
      now += 150
      if (id === 'call_shell')
        await root.relayed(
          { builtin: 'kovo-board', argv: ['claim', '5'], stdin: undefined, save },
          async own => {
            now += 20
            const move = { kind: 'claimed', seq: 5, route: 'GET /api/items/:id' } as const
            own.describe(() => ({ kind: 'leads_board', leads: [move] }))
            return { exitCode: 0, text: 'claimed #5' }
          },
        )
      now += 100
      return output
    })
  transcript.recordTurn({
    ...{ assetId: 'root', branchId: 'root', turn: 1, turnsExecuted: 1, text: 'Trying it all' },
    entries: calls.map(({ id, name, args }) => ({
      ...{ callId: id, tool: name, arguments: args, result: `output of ${id}` },
    })),
  })
  await transcript.close()
}

/** A loop the deadline ended: a finder and a prover at work, a proof in flight, and a Root that had restarted. */
async function recordEnding(store: Store, runId: string) {
  let now = Date.now()
  const clock = { wallNow: () => now, monotonicNow: () => now }
  const file = randomUUID()
  const loop = openLoopTimeline(store, runId, file, clock)
  const transcript = createV9DurableTranscriptWriter({
    directory: store.directory,
    sessionId: file,
  })
  const { signal } = new AbortController()
  const root = loop.openAgent({ kind: 'root', sessionId: 'root', signal, scrub: String })
  const usage = { inputTokens: 900, cachedInputTokens: 0, outputTokens: 80, costUsd: 0.001 }
  for (const turn of [1, 2]) {
    root.beginTurn(turn)
    if (turn === 2)
      await root.restart('context_overflow', async () => {
        now += 30
        return '# Resuming from checkpoint 1\ncheckpoint ledger: /kovo-scratch/checkpoints/r1.md'
      })
    await root.ask(turn, async () => {
      now += 700
      return { model: 'mock-model', finishReason: 'stop', toolCalls: [], usage }
    })
    transcript.recordTurn({
      ...{ assetId: 'root', branchId: 'root', turn, turnsExecuted: turn, entries: [] },
      text: `The Root in turn ${turn}`,
    })
  }
  const route = 'POST /api/orgs/:id/members/:id/roles'
  const agent = (agentId: string, more: Pick<StartedAgent, 'role' | 'route' | 'lead'>) =>
    loop.startAgent({
      ...{ agentId, sessionId: agentId, signal, area: 'src/items', scrub: String, brief: 'Go' },
      ...{ start: { by: 'kovo' }, cutOffBy: () => 'deadline_passed', ...more },
      savePrompt: () => assert.fail('no session opened'),
    })
  const lives = [
    agent('w1', { role: 'finder', route: null, lead: null }),
    agent('w2', { role: 'prover', route, lead: { seq: 12, postedBy: 'w1' } }),
  ]
  const { promise, resolve: settle } = Promise.withResolvers<{
    target: string
    verdict: ProofVerdict
  }>()
  loop.end.began({
    scrub: String,
    openProofs: () => [{ agentId: 'w2', oracle: 'bola', target: route, settled: promise }],
  })
  now += 400
  const witness = { kind: 'none', round: 1, stage: 'settlement' } as const
  const reasonCode = 'missing_host_victim_canary'
  settle({ target: route, verdict: { kind: 'rejected', reasonCode, witness } })
  await promise
  await new Promise(setImmediate)
  now += 200
  for (const life of lives)
    life.stopped(() => ({
      ...{ cause: { kind: 'run_stopped', status: 'aborted' }, report: '', confirmed: [] },
      unsettled: [],
    }))
  loop.end.stopReason({
    ...{ reason: 'deadline', failure: null, unsettled: () => [{ seq: 12, route }] },
  })
  const ledger = new RunSurfaceLedger()
  for (const path of ['/api/items/{id}', '/api/keys/{id}/rotate'])
    ledger.recordDiscovery({ origin: ORIGIN, method: 'POST', path, source: 'declared_spec' })
  loop.end.results(() => {
    now += 5
    writeSurfaceCheckpoint({ db: store.client, runId }, ledger.snapshot())
    return { kind: 'saved', untestedCount: 2 }
  })
  await transcript.close()
}

/** The Root's and one sub-agent's transcript of a run older than the loop's records. */
async function saveOldTranscript(store: Store, runId: string) {
  const { sessionId } = store.makeWorker(
    ...([store.run(runId), 'investigation', undefined, 'scan', 'scan'] as const),
  )
  const transcript = createV9DurableTranscriptWriter({ directory: store.directory, sessionId })
  for (let turn = 1; turn <= 3; turn += 1)
    transcript.recordTurn({
      ...{ assetId: 'root', branchId: `${runId}:coordinator`, turn, turnsExecuted: turn },
      ...{ thinking: `Weighing turn ${turn}`, text: `The old reply of turn ${turn}` },
      entries: ['a', 'b'].map(name => ({
        ...{ callId: `call|${turn}/${name}`, tool: 'bash', arguments: { command: `ls ${name}` } },
        ...{ result: `old output ${turn} ${name}`, isError: name === 'b' },
      })),
    })
  transcript.recordTurn({
    ...{ assetId: 'src', branchId: `${runId}:w1`, turn: 1, turnsExecuted: 4 },
    ...{ text: 'The old reply of w1', entries: [] },
  })
  await transcript.close()
}

/** A close that chose its leads, recorded through the real recorder on a hand-moved clock. */
function recordChosenLeads(
  sink: ConstructorParameters<typeof PostLoopStepAttempt>[0],
  runId: string,
) {
  let now = Date.now()
  const clock = { wallNow: () => now, monotonicNow: () => now }
  const took = <T>(ms: number, value: T) => {
    now += ms
    return value
  }
  const timeline = new PostLoopStepAttempt(sink, runId, clock, String)
  const operationKey = 'POST /api/orgs/{id}/api-keys/rotate'
  const seen = { oracle: 'access_control', origin: ORIGIN, operationKey, reasonCode: 'no_control' }
  const dropped = { ...seen, disposition: 'dropped' as const, unregisteredCode: null }
  const targets = [
    {
      ...{ origin: ORIGIN, responses: 1204, timeouts: 2, throttled: 3, tarpitExempt: 0 },
      ...{ recoveries: 1, quarantined: false },
    },
  ]
  timeline.coverage(
    () => took(12, undefined),
    () => targets,
  )
  const lead = (id: string) => ({
    ...{ ...seen, id, admitClass: 'premise_gap', rejectCode: 'no_control' },
    ...{ kisSnapshotId: `snapshot-${id}`, operatorDisposition: 'open' },
  })
  timeline.attempts(() =>
    took(340, {
      ...{ evaluated: 4, unreadable: 0 },
      selection: {
        decisions: [
          { ...seen, kisSnapshotId: 's1', probeExchangeId: 'x1', disposition: 'kept' },
          { ...seen, kisSnapshotId: 's2', probeExchangeId: 'x2', disposition: 'alternate' },
          {
            ...{ ...dropped, kisSnapshotId: 's3', probeExchangeId: 'x3' },
            dropReason: 'probe_not_live_2xx',
          },
          {
            ...{ ...dropped, kisSnapshotId: 's4', probeExchangeId: null },
            ...{ dropReason: 'reject_code_unregistered', unregisteredCode: 'newer_code' },
          },
        ],
      },
    }),
  )
  const endSave = timeline.savingLeads()
  took(8, null)
  endSave({ kind: 'reconciled', leads: [lead('new')] }, [lead('old')], null)
  timeline.boardLeads(() =>
    took(3, {
      leads: [
        {
          ...{ id: 'm1', area: 'src/keys', origin: ORIGIN, route: operationKey, routePath: null },
          ...{ oracle: 'intra_tenant_rbac', text: 'The handler never checks the role.' },
        },
      ],
      posts: [{ id: 'm1', body: '[board_lead w1 (prover) @ src/keys]\nThe handler' }],
    }),
  )
}

/** A review of three leads through the real recorder: a corrected flaw, a cleared lead, and one the budget refused. */
async function recordReview(store: Store, runId: string) {
  let now = Date.now()
  const clock = { wallNow: () => now, monotonicNow: () => now }
  const attempt = new PostLoopStepAttempt(store, runId, clock, String)
  const review = attempt.review(() => 'failed_budget')
  review.reviewersReady(() => ({
    ...{ model: 'mock-model', lanes: 3, maxWallMs: 600_000, deadlineMs: now + 600_000 },
    budget: { limitUsd: 0.25, spentUsd: 0.2, remainingUsd: 0.05 },
  }))
  const packets = ['flaw', 'cleared', 'refused'].map(leadId => ({
    ...{ leadId, packetSha256: `sha-${leadId}` },
  }))
  review.planning(
    () => packets,
    cases => ({
      leads: cases.map(({ leadId, packetSha256 }) => ({
        ...{ leadId, source: 'board_post', operation: `POST /${leadId}/{id}`, origin: ORIGIN },
        ...{
          vulnClass: 'rbac',
          decision: { kind: 'reviewed', review: 'source_only', packetSha256 },
        },
      })),
      cases: cases.map(packet => ({
        ...{ ...packet, system: 'Review the source.' },
        caseFile: `CASE FILE of ${packet.leadId}\n${'one line of the case file\n'.repeat(20)}`,
      })),
    }),
  )
  review.leadOrigins(() =>
    packets.map(({ leadId }) => ({
      ...{ leadId, agent: 'w1 (prover)', from: { kind: 'board_post' } },
    })),
  )
  const [flaw, cleared, refused] = packets
  for (const packet of packets) review.opened(packet)
  const file = review.transcriptFile
  const transcript = createV9DurableTranscriptWriter({
    ...{ directory: reviewTranscriptDir(store.directory, runId), sessionId: file },
  })
  const verdict = { label: 'EXPLICIT_RESTRICTION_VIOLATED' }
  for (const [index, name, args, result] of [
    [0, 'bash', { command: 'cat src/keys.js' }, 'the source'],
    [1, 'submit_verdict', {}, 'violationCase is missing'],
    [2, 'submit_verdict', verdict, 'accepted'],
  ] as const) {
    const ref = { file, branch: 'reviewer.sha-flaw', index }
    now += 900
    review.turn({
      ...{ ...flaw!, startedAt: now - 900, durationMs: 900, transcript: ref, hostMessages: [] },
      outcome: {
        ...{ kind: 'served', model: 'mock-model', finishReason: 'tool_calls', toolCallCount: 1 },
        ...{ inputTokens: 100, cachedInputTokens: 0, outputTokens: 10, costUsd: 0.001 },
      },
    })
    transcript.recordTurn({
      ...{ assetId: 'reviewer', branchId: ref.branch, turn: index, turnsExecuted: index + 1 },
      ...{ text: `Reviewer reply ${index + 1}`, thinking: 'Weighing it.' },
      entries: [{ callId: `call-${index}`, tool: name, arguments: args, result }],
    })
    if (index === 1) review.sentBack(flaw!, { transcript: ref, callId: 'call-1', reason: result })
  }
  await transcript.close()
  const lines = { path: 'src/keys.js', startLine: 1, endLine: 4, role: 'unguarded_path' }
  review.verdictGiven(flaw!, () => ({
    ...{ ...verdict, violationCase: 'Nothing checks the role.', facts: {} },
    ...{ steelmanDefense: 'It may be open to all.', citations: [{ ...lines, check: null }] },
  }))
  const check = review.factChecking(flaw!, [lines])
  await check.watch({ system: 'Check the claims.', user: 'THE CLAIMS' }, async () => ({
    ...{ text: 'They hold.', toolCalls: [], finishReason: 'stop', model: 'mock-model' },
    usage: { inputTokens: 5, cachedInputTokens: 0, outputTokens: 5, costUsd: 0.001 },
  }))
  check.ended({ kind: 'consistent' })
  review.settled(flaw!, { kind: 'settled', result: { kind: 'flaw_source_only' } })
  review.settled(cleared!, { kind: 'settled', result: { kind: 'no_violation' } })
  review.threw(refused!, new Error('Run spend or request budget exceeded.'))
  review.settled(refused!, { kind: 'faulted' })
  review.ended(null)
}

/** Writes event rows beside the running server, which holds the store's lock. */
const eventsTable = (dataDir: string) => ({
  event(runId: string, kind: string, message: string, detail: Record<string, unknown>) {
    using db = new DatabaseSync(join(dataDir, 'kovo.sqlite'))
    db.exec('PRAGMA busy_timeout = 5000;')
    db.prepare(
      `INSERT INTO events (workspace_id, run_id, kind, message, detail, created_at)
         SELECT workspace_id, id, ?, ?, ?, ? FROM runs WHERE id = ?`,
    ).run(kind, message, JSON.stringify(detail), Date.now(), runId)
  },
})

test('run timeline page', async t => {
  const chromium = await resolveSharedChromium()
  if (!chromium) return t.skip('Chromium is not available')
  ensureUiBuilt()
  const dataDir = await mkdtemp(join(tmpdir(), 'kovo-ui-timeline-'))
  t.after(() => rm(dataDir, { recursive: true, force: true }))
  await seedEnabledModelProfile(dataDir)
  const store = new Store(dataDir)
  const { id: projectId } = store.createProject({
    requestId: randomUUID(),
    name: 'app-a',
    seeds: [ORIGIN],
    environment: 'public',
  })
  const runId = createRun(store, projectId, 'Check app-a')
  const olderRunId = createRun(store, projectId, 'An older run')
  const loopRunId = createRun(store, projectId, 'A run with a loop')
  tracer(store, runId).failedAttempt()
  const liveRunId = createRun(store, projectId, 'A run still going')
  const finished = loopRecorder(store, dataDir, loopRunId)
  for (let turn = 1; turn <= 30; turn += 1) await finished.record(turn)
  await finished.close()
  const reviewedRunId = createRun(store, projectId, 'A run that chose its leads')
  recordChosenLeads(store, reviewedRunId)
  const leadsRunId = createRun(store, projectId, 'A run that reviewed its leads')
  await recordReview(store, leadsRunId)
  const transcriptRunId = createRun(store, projectId, 'An older run with a transcript')
  await saveOldTranscript(store, transcriptRunId)
  const agentsRunId = createRun(store, projectId, 'A run with sub-agents')
  await recordAgents(store, dataDir, agentsRunId)
  const resultsRunId = createRun(store, projectId, 'A run with results')
  await recordResults(store, dataDir, resultsRunId)
  const endedRunId = createRun(store, projectId, 'A run the deadline ended')
  await recordEnding(store, endedRunId)
  const syntheticRunId = createRun(store, projectId, 'A synthetic run of 1,000 turns')
  await recordSyntheticLoop(store, syntheticRunId, 1_000)
  store.close() // Kovo's server takes the data directory's lock
  {
    using db = new DatabaseSync(join(dataDir, 'kovo.sqlite'))
    const start = db.prepare("UPDATE runs SET status = 'running' WHERE id = ?")
    for (const id of [runId, liveRunId]) start.run(id) // only a run that is going has a live stream
  }
  const shared = join(dataDir, 'scratch', runId, 'shared')
  mkdirSync(shared, { recursive: true })
  writeFileSync(join(shared, 'sdk.md'), 'SDK docs for the run\n')

  const [pagesDir, workRoot] = [join(dataDir, 'viewer-pages'), join(dataDir, 'viewer-work')]
  mkdirSync(workRoot)
  const vite = join(REPO_ROOT, 'node_modules/vite/bin/vite.js')
  const build = ['build', 'tools/run-viewer', '--outDir', pagesDir, '--emptyOutDir']
  execFileSync(process.execPath, [vite, ...build], { cwd: REPO_ROOT, stdio: 'pipe' })
  const viewer = new RunViewer({
    roots: [dataDir],
    auth: { kind: 'token', token: TOKEN },
    pagesDir,
    workRoot,
  })
  const server = await viewer.listen(0, '127.0.0.1')
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  const browser = await chromium.launch()
  t.after(() => browser.close())
  const context = await browser.newContext({ viewport: { width: 1280, height: 720 } })
  const page = await context.newPage()
  const pageErrors: string[] = []
  page.on('pageerror', error => pageErrors.push(String(error)))
  await page.goto(`${origin}/`)
  await page.getByLabel('Access token').fill(TOKEN)
  await page.getByRole('button', { name: 'Sign in' }).click()

  const step = page.getByTestId('timeline-step')
  const closeStep = async () => {
    await page.keyboard.press('Escape')
    await step.waitFor({ state: 'detached' })
  }
  const backToChat = async () => {
    await page.getByRole('button', { name: 'Back to chat' }).click()
    await step.waitFor({ state: 'detached' })
  }
  const row = (name: string) => page.locator('[data-row]').filter({ hasText: name })
  const focused = () => page.evaluate(() => document.activeElement?.textContent ?? '')
  const colorOf = (el: Locator) => el.evaluate(node => getComputedStyle(node).color)
  /** The computed text colour of a design token's class. */
  const tokenColor = (className: string) =>
    page.evaluate(name => {
      const probe = document.body.appendChild(document.createElement('i'))
      probe.className = name
      const { color } = getComputedStyle(probe)
      probe.remove()
      return color
    }, className)
  /** Only the label of a row that merely contains a failure is red. */
  const assertOnlyLabelRed = async (container: Locator) => {
    const [danger, normal] = [await tokenColor('text-danger'), await tokenColor('text-fg')]
    assert.notEqual(danger, normal)
    assert.equal(await colorOf(container.getByText('has failure')), danger)
    assert.equal(await colorOf(container), normal)
    for (const cell of [0, 2, 3, 4])
      assert.equal(await colorOf(container.getByRole('gridcell').nth(cell)), normal)
    const bar = container.locator('[data-bar]')
    assert.equal(await bar.count(), 1)
    const barColor = await bar.evaluate(el => getComputedStyle(el).backgroundColor)
    assert.equal(barColor, await tokenColor('text-fg-subtle'))
  }
  const checkLayout = async (name: string) => {
    for (const [width, height] of [
      [1280, 720],
      [1440, 900],
    ] as const) {
      await page.setViewportSize({ width, height })
      for (const theme of ['light', 'dark'] as const) {
        await page.emulateMedia({ colorScheme: theme })
        await settleUi(page)
        await assertLayoutGates(page, { label: `${name} ${width} ${theme}` })
        if (!SHOTS_DIR) continue
        mkdirSync(SHOTS_DIR, { recursive: true })
        await page.screenshot({ path: join(SHOTS_DIR, `${name}-${width}-${theme}.png`) })
      }
    }
    await page.setViewportSize({ width: 1280, height: 720 })
  }

  await t.test('the runs list links to three collapsed rows', async () => {
    await page.locator(`a[href="/runs/${runId}"]`).click()
    await row('Turn-0').waitFor()
    assert.equal(new URL(page.url()).pathname, `/runs/${runId}`)
    assert.equal(await page.locator('[data-row]').count(), 3)
    await checkLayout('first-view')
  })

  await t.test('the keyboard opens rows into the URL, and Escape returns to them', async () => {
    assert.match(await focused(), /^Turn-0/)
    await page.keyboard.press('ArrowRight')
    await row('Run persona auth preflight').waitFor()
    await page.keyboard.press('ArrowDown')
    await checkLayout('turn0-open')
    await page.keyboard.press('Enter')
    await row('user_b login').waitFor()
    assert.equal(new URL(page.url()).searchParams.get('open'), 'persona_auth.turn0')
    await checkLayout('persona-auth-open')
    for (let i = 0; i < 3; i += 1) await page.keyboard.press('ArrowDown')
    assert.match(await focused(), /^user_b login/)
    await page.keyboard.press('Enter')
    await page.getByRole('heading', { name: 'user_b login' }).waitFor()
    await page.getByRole('alert').filter({ hasText: 'LOGIN_REJECTED' }).waitFor()
    await checkLayout('failed-login')
    await closeStep()
    assert.match(await focused(), /^user_b login/, 'the keyboard is where it was')
    await page.reload()
    await row('user_b login').waitFor()
  })

  await t.test('steps recorded while the page is open appear without a reload', async () => {
    assert.equal(await row("Render Root's Turn-0 brief").getAttribute('aria-expanded'), null)
    tracer(eventsTable(dataDir), runId).resumedAttempt()
    await row('user_b login (attempt 2)').waitFor()
    await checkLayout('resumed')
  })

  await t.test('the brief and written files show in full', async () => {
    await row("Render Root's Turn-0 brief").click()
    await row('render the brief').click()
    const text = await page.locator('[data-testid=timeline-step] pre').textContent()
    assert.equal(text, BRIEF)
    await checkLayout('brief')
    await closeStep()
    await row('user_a login (attempt 2)').click()
    await page.getByRole('heading', { name: 'user_a login' }).waitFor()
    await checkLayout('successful-login')
    await closeStep()
    await row('Provision workspaces and shared plane').click()
    await row('write the SDK docs').click()
    await page.getByRole('button', { name: 'shared/sdk.md' }).click()
    await page.getByText('SDK docs for the run').waitFor()
    await checkLayout('written-files')
  })

  const chat = page.getByTestId('agent-chat')
  const turns = page.getByTestId('agent-chat-turns')
  const turn = (position: number) => turns.locator(`[data-turn="${position}"]`)
  const inUrl = () => {
    const { searchParams } = new URL(page.url())
    return [searchParams.get('agent'), searchParams.get('turn')]
  }
  const untilTurnInUrl = (position: number) =>
    page.waitForURL(url => url.searchParams.get('turn') === String(position))
  const fromBottom = () =>
    turns.evaluate(el => Math.round(el.scrollHeight - el.clientHeight - el.scrollTop))
  const scrollToTop = (el: Element) =>
    void (el.parentElement!.scrollTop = (el as HTMLElement).offsetTop)
  /** Where a turn's top edge is, below the top edge of the panel. */
  const topOf = async (position: number) =>
    (await turn(position).boundingBox())!.y - (await turns.boundingBox())!.y

  await t.test(
    'clicking the Root opens its chat beside the table, newest turns first',
    async () => {
      const fetched: string[] = []
      page.on('request', request => {
        const { pathname, search } = new URL(request.url())
        const [, rest] = pathname.split(`/api/runs/${loopRunId}/timeline`)
        if (rest !== undefined && !fetched.includes(rest + search)) fetched.push(rest + search)
      })
      await page.goto(`${origin}/runs/${loopRunId}`)
      await row('Continuous loop').click()
      await row('Root (30 turns)').waitFor()
      assert.deepEqual(fetched, [''])
      await checkLayout('loop-agents')
      await row('Root (30 turns)').click()
      await turn(30).waitFor()
      assert.deepEqual(fetched, ['', '/agents/root?start=-20'])
      assert.equal(await row('Root (30 turns)').getAttribute('aria-expanded'), null)
      assert.equal(await page.locator('[data-row][aria-level="3"]').count(), 0)
      assert.equal(await row('Turn-0').isVisible(), true)
      assert.equal(await turns.locator('[data-turn]').count(), 20)
      assert.equal(
        await page.getByTestId('agent-chat-earlier').innerText(),
        'Earlier turns not loaded (10 remaining)\nLoad earlier',
      )
      await untilTurnInUrl(30)
      assert.deepEqual(inUrl(), ['root', '30'])
      assert.ok((await fromBottom()) <= 1)
      await checkLayout('chat-open')
    },
  )

  await t.test(
    'Escape and the close button close it; the keyboard stays on the agent',
    async () => {
      await page.keyboard.press('Escape')
      await chat.waitFor({ state: 'detached' })
      assert.deepEqual(inUrl(), [null, null])
      assert.match(await focused(), /^Root/)
      await page.keyboard.press('ArrowUp')
      assert.match(await focused(), /^Continuous loop/)
      await page.keyboard.press('ArrowDown')
      await page.keyboard.press('Enter')
      await turn(30).waitFor()
      await page.getByRole('button', { name: 'Close chat' }).click()
      await chat.waitFor({ state: 'detached' })
      assert.match(await focused(), /^Root/)
      await page.keyboard.press('Enter')
      await turn(30).waitFor()
    },
  )

  await t.test(
    'scrolling up loads earlier turns in place and puts the turn in the URL',
    async () => {
      const before = await turn(11).locator('[data-testid=turn-divider]').textContent()
      await turns.evaluate(el => void (el.scrollTop = 0))
      await turn(1).waitFor({ state: 'attached' })
      assert.ok(Math.abs(await topOf(11)) < 60, 'the turn being read did not move')
      assert.equal(await page.getByTestId('agent-chat-earlier').count(), 0)
      const dividers = await turns.getByTestId('turn-divider').allTextContents()
      assert.equal(dividers.length, 30)
      assert.equal(dividers[10], before)
      dividers.forEach((text, index) => assert.ok(text.startsWith(`Turn ${index + 1} -- `), text))
      assert.match(
        dividers[1]!,
        /^Turn 2 -- \d\d:\d\d:\d\d\.\d{3} -- 3\.3 s -- 41,562 tokens -- \$0\.0021$/,
      )
      await turn(2).evaluate(scrollToTop)
      await untilTurnInUrl(2)
      await page.reload()
      await turn(2).waitFor()
      assert.ok(Math.abs(await topOf(2)) < 2)
      assert.deepEqual(inUrl(), ['root', '2'])
    },
  )

  await t.test('Kovo and the Root speak on opposite sides, with every text in full', async () => {
    const update = turn(2).locator('[data-from=kovo]').filter({ hasText: 'Board update' })
    assert.equal(await update.locator('p').textContent(), UPDATE)
    const progress = turn(2).locator('[data-progress]')
    assert.equal(await progress.textContent(), progressOf(2))
    assert.ok(await progress.evaluate(el => el.scrollHeight <= el.clientHeight + 1))
    const reply = turn(2).locator('[data-from=agent]')
    await reply.getByText('The reply of turn 2').waitFor()
    const [left, right] = [(await update.boundingBox())!, (await reply.boundingBox())!]
    assert.ok(left.x < right.x && left.x + left.width < right.x + right.width)
    await turn(4).getByText('(empty reply)').waitFor()

    assert.equal(await reply.getByText('Weighing turn 2').count(), 0)
    await reply.getByRole('button', { name: 'Reasoning' }).click()
    await reply.getByText('Weighing turn 2').waitFor()
    await reply.scrollIntoViewIfNeeded()
    await checkLayout('chat-reasoning')
  })

  await t.test('overlapping calls are grouped, and only what failed is all red', async () => {
    const together = turns.getByTestId('ran-together')
    assert.equal(await together.count(), 1)
    const group = turn(2).getByRole('group', { name: 'Ran together (2 calls)' })
    assert.equal(await group.locator('[data-step]').count(), 2)
    const card = group.locator('[data-step]').filter({ hasText: 'start a worker' })
    assert.match(
      (await card.innerText()).replace(/\s+/g, ' '),
      /^start a worker ok rg -n handler # call_2_fast \d\d:\d\d:\d\d\.\d{3} · 400 ms$/,
    )
    const failedCard = turn(3).locator('[data-step][data-failed]')
    await failedCard.getByText('The shell went away.').waitFor()
    assert.equal(await colorOf(failedCard), await tokenColor('text-danger'))
    for (const container of [row('Root (30 turns)'), row('Continuous loop')])
      await assertOnlyLabelRed(container)
    await turn(5).getByText('HUNG_UP: The provider hung up.').waitFor()
    await failedCard.scrollIntoViewIfNeeded()
    await checkLayout('chat-failures')
  })

  await t.test(
    'a card opens its step over the chat, and Back to chat returns to the same card',
    async () => {
      const card = turn(2).locator('[data-step]').filter({ hasText: 'start a worker' })
      const returned = async () => {
        await card.waitFor()
        assert.deepEqual(inUrl(), ['root', '2'])
        const [box, panel] = [(await card.boundingBox())!, (await turns.boundingBox())!]
        assert.ok(box.y >= panel.y && box.y + box.height <= panel.y + panel.height, 'in view')
        assert.equal(await card.evaluate(el => el === document.activeElement), true)
      }
      await card.click()
      await page.getByText('output of call_2_fast').waitFor()
      await checkLayout('loop-tool-call')
      await backToChat()
      await returned()
      await page.keyboard.press('Enter')
      await page.getByText('output of call_2_fast').waitFor()
      await backToChat()
      await returned()
    },
  )

  await t.test('a live run adds turns below, followed only from the bottom', async () => {
    const live = loopRecorder(eventsTable(dataDir), dataDir, liveRunId)
    t.after(() => live.close())
    for (let n = 1; n <= 7; n += 1) await live.record(n)
    await page.goto(`${origin}/runs/${liveRunId}?open=continuous_loop&agent=root`)
    await turn(7).waitFor()
    await untilTurnInUrl(7)
    await live.record(8)
    await turn(8).waitFor()
    await untilTurnInUrl(8)
    assert.ok((await fromBottom()) <= 1, 'followed')
    const jump = page.getByTestId('agent-chat-jump')
    assert.equal(await jump.count(), 0)

    await turn(6).evaluate(scrollToTop)
    await jump.waitFor()
    await untilTurnInUrl(6)
    await live.record(9)
    await turn(9).waitFor({ state: 'attached' })
    assert.ok(Math.abs(await topOf(6)) < 2, 'the reader was left alone')
    assert.deepEqual(inUrl(), ['root', '6'])
    await checkLayout('chat-live')
    await jump.click()
    await untilTurnInUrl(9)
    assert.ok((await fromBottom()) <= 1)
  })

  await t.test('an older run says it was not recorded', async () => {
    await page.goto(`${origin}/runs/${olderRunId}?open=turn0`)
    await page.getByRole('row', { name: /^Turn-0 not recorded for this run/ }).waitFor()
    await page.getByRole('row', { name: /^Continuous loop not recorded for this run/ }).waitFor()
    await row('Post-loop review').getByText('not recorded for this run').waitFor()
    await row('Post-loop review').click()
    await row('Choose the leads to review').getByText('not recorded for this run').waitFor()
    assert.equal(await page.locator('[data-bar]').count(), 0)
    await checkLayout('older-run')
  })

  await t.test(
    'an older run with a transcript shows its chat and what was not recorded',
    async () => {
      await page.goto(`${origin}/runs/${transcriptRunId}?open=continuous_loop`)
      await row('Root (3 turns)').getByText('times not recorded').waitFor()
      await row('Root (3 turns)').click()
      await turn(3).getByText('The old reply of turn 3').waitFor()
      assert.match(
        (await turn(3).getByTestId('turn-divider').textContent()) ?? '',
        /^Turn 3 -- saved \d\d:\d\d:\d\d\.\d{3} -- duration not recorded -- — tokens -- — cost$/,
      )
      const kovo = turn(3).locator('[data-from=kovo]')
      assert.deepEqual(await kovo.allTextContents(), ['Kovo’s messages: not recorded'])
      assert.equal(await turns.getByTestId('ran-together').count(), 0)
      const card = turn(3).locator('[data-step]').first()
      assert.match(await card.innerText(), /saved \d\d:\d\d:\d\d\.\d{3} · duration not recorded$/)
      await turn(3).getByText('returned an error').waitFor()
      await checkLayout('older-run-chat')
      await card.click()
      await page.getByText('old output 3 a').waitFor()
      await step.getByText('duration not recorded').waitFor()
      await checkLayout('older-run-tool-call')
      await backToChat()
      await card.waitFor()
      assert.equal(await card.evaluate(el => el === document.activeElement), true)
      await row('w1 (1 turn)').getByText('times not recorded').waitFor()
      await row('w1 (1 turn)').click()
      await turn(1).getByText('The old reply of w1').waitFor()
    },
  )

  await t.test('sub-agents have rows and chats, linked to each other', async () => {
    await page.goto(`${origin}/runs/${agentsRunId}?open=continuous_loop`)
    const names = page.locator('[data-row][aria-level="2"] [role=gridcell]:first-child')
    await names.first().waitFor()
    const prover = 'w2 prover: lead #12 POST /api/orgs/:id/members/:id/roles'
    assert.deepEqual(await names.allTextContents(), [
      'Root (1 turn)',
      'w1 finder: src/items',
      prover,
    ])
    await row('w1 finder').getByText('stopped by the Root').waitFor()
    await row('w2 prover').getByText('has failure').waitFor()
    assert.equal(await page.locator('[data-row] [data-bar]').count(), 4)
    await checkLayout('agents')

    await row('Root (1 turn)').click()
    await chat.getByRole('link', { name: 'w1 finder: src/items' }).click()
    await turn(1).getByText('w1 speaking').waitFor()
    assert.equal(inUrl()[0], 'w1')
    assert.equal(await names.count(), 3, 'the table stayed open')
    const lines = turns.locator('[data-system]')
    assert.deepEqual(
      await lines.evaluateAll(all => all.map(line => (line as HTMLElement).dataset.system)),
      ['agent_started', 'workspace_opened', 'agent_stopped'],
    )
    assert.equal(await lines.locator('visible=true').count(), 3)
    await checkLayout('finder-chat')

    await row('w2 prover').click()
    await turn(1).getByText('w2 speaking').waitFor()
    const started = lines.first()
    await started.getByText('Kovo, which started one prover on each open lead').waitFor()
    await started.getByRole('button', { name: 'Brief' }).click()
    await started.getByText('END OF BRIEF').waitFor()
    assert.equal(await turns.locator('[data-system][data-failed]').count(), 1)
    await turns.evaluate(el => void (el.scrollTop = 0))
    await checkLayout('prover-chat')
    await started.getByRole('link', { name: /^lead #12/ }).click()
    await page.getByRole('heading', { name: 'start the agent' }).waitFor()
    await page.getByText('You are a sub-agent.').waitFor()
    await checkLayout('agent-start')
    await backToChat()
    await started.getByRole('link', { name: 'w1 finder: src/items' }).click()
    await turn(1).getByText('w1 speaking').waitFor()
  })

  await t.test('results have their own column, beside a waterfall that stays visible', async () => {
    await page.goto(`${origin}/runs/${resultsRunId}?open=continuous_loop.turn0&agent=root`)
    await turn(1).getByText('Trying it all').waitFor()
    const resultOf = (name: string) => row(name).first().locator('[data-result]').innerText()
    assert.equal(await resultOf('Root (1 turn)'), '1 confirmed')
    assert.equal(await resultOf('Continuous loop'), '1 confirmed')
    for (const name of ['Turn-0', 'Run persona auth preflight', 'Post-loop review'])
      assert.equal(await resultOf(name), '', name)

    await page.setViewportSize({ width: 1440, height: 900 })
    await settleUi(page)
    const table = page.getByRole('treegrid')
    assert.ok(await table.evaluate(el => el.scrollWidth <= el.clientWidth), 'no sideways scroll')
    const right = await table.evaluate(el => el.getBoundingClientRect().right)
    const headers = await table
      .getByRole('columnheader')
      .evaluateAll(all =>
        all.map(el => ({ name: el.firstChild?.textContent, box: el.getBoundingClientRect() })),
      )
    assert.deepEqual(
      headers.map(({ name }) => name),
      ['Name', 'Status', 'Result', 'Started', 'Time', 'Waterfall'],
    )
    for (const { name, box } of headers) assert.ok(box.right <= right + 1, name ?? '')
    assert.ok(headers[2]!.box.width >= 150 && headers[5]!.box.width >= 150)
    assert.ok((await turns.boundingBox())!.width >= 420)
    await checkLayout('results-chat')
  })

  await t.test('a rejected proof is no failure; a crashed script is', async () => {
    const card = (id: string) => turns.locator('[data-step]').filter({ hasText: id })
    const rejected = card('rejected: missing_host_victim_canary')
    assert.equal(await rejected.getAttribute('data-failed'), null)
    await rejected.getByText('ok', { exact: true }).waitFor()
    const crashed = turns.locator('a[data-step][data-failed]')
    assert.equal(await crashed.count(), 1)
    await crashed.getByText('script_error: TypeError: no such field').waitFor()
    await card('held back').getByText('active_children=2').waitFor()
    const exited = card('exit 1')
    const exitLabel = exited.getByText('exit 1', { exact: true })
    assert.equal(await exitLabel.count(), 1, 'said once')
    assert.equal(await colorOf(exitLabel), await tokenColor('text-warn-text'))
    assert.equal(await exited.getByText('ok', { exact: true }).count(), 0)
    assert.equal(await exited.getAttribute('data-failed'), null)
    assert.equal(await colorOf(exited), await tokenColor('text-fg'))
    const iconOf = (el: Locator) => el.locator('svg').first().innerHTML()
    assert.notEqual(await iconOf(exited), await iconOf(rejected), 'no check icon')
    const relayed = turns.getByRole('list', { name: 'Kovo tools this command called' })
    assert.match(await relayed.innerText(), /use the leads board/)

    const opened = async (link: ReturnType<typeof card>, name: string) => {
      await link.click()
      await step.waitFor()
      await settleUi(page)
      await checkLayout(`results-${name}`)
      return step.innerText()
    }
    const proof = await opened(rejected, 'rejected-proof')
    assert.match(proof, /Result\s+rejected: missing_host_victim_canary/)
    assert.match(proof, /Round 1, 2 requests[^]*user_b[^]*403[^]*Round 2, 1 request/)
    await page.getByText("fetch('/api/items/7')").waitFor()
    await backToChat()
    const confirmed = await opened(card('confirmed').last(), 'confirmed-proof')
    assert.match(confirmed, /Finding\s+bola \(receipt receipt-1\)/)
    await backToChat()
    await opened(crashed, 'crashed-proof')
    await backToChat()
    assert.match(await opened(card('probe the target'), 'probe'), /Requests, 1 request[^]*user_a/)
    await backToChat()
    assert.match(await opened(card('exit 1'), 'shell'), /output of call_shell/)
    await page.getByRole('link', { name: 'use the leads board' }).click()
    await page.getByRole('heading', { name: 'use the leads board' }).waitFor()
    await page.getByText('claimed #5').waitFor()
    await checkLayout('results-relayed-call')
    await page.getByRole('link', { name: 'run a shell command' }).click()
    await page.getByRole('heading', { name: 'run a shell command' }).waitFor()
    await backToChat()
    await turn(1).waitFor()
    assert.equal(inUrl()[0], 'root')
  })

  await t.test('the end of the loop opens to its four steps, each with its page', async () => {
    await page.goto(`${origin}/runs/${endedRunId}?open=continuous_loop`)
    const end = row('End the loop')
    await end.waitFor()
    assert.match(await end.innerText(), /ok\s+deadline/)
    assert.equal(
      await page.locator('[data-row][aria-level="2"]').last().innerText(),
      await end.innerText(),
    )
    assert.equal(await end.getAttribute('aria-expanded'), 'false')
    await end.click()
    const steps = page.locator('[data-row][aria-level="3"]')
    await steps.first().waitFor()
    const names = steps.locator('[role=gridcell]:first-child')
    assert.deepEqual(await names.allTextContents(), [
      'record why it stopped',
      'stop the remaining agents',
      'settle open proof attempts',
      'save the results',
    ])
    assert.deepEqual(await steps.locator('[data-result]').allTextContents(), [
      ...['deadline', '2 agents', '1 rejected', '2 untested, 1 open lead'],
    ])
    await checkLayout('end-the-loop')
    const opened = async (name: string) => {
      await row(name).click()
      await page.getByRole('heading', { name }).waitFor()
      await checkLayout(`end-${name.replaceAll(' ', '-')}`)
      const text = await page.getByTestId('timeline-step').innerText()
      await closeStep()
      return text
    }
    assert.match(await opened('record why it stopped'), /The run’s deadline passed\./)
    const agents = await opened('stop the remaining agents')
    assert.match(agents, /w1\s+finder: src\/items\s+stopped\s+deadline/)
    assert.match(agents, /w2\s+prover: lead #12 POST \/api\/orgs/)
    assert.match(
      await opened('settle open proof attempts'),
      /rejected in round 1: missing_host_victim_canary/,
    )
    const results = await opened('save the results')
    assert.match(
      results,
      /Endpoints never tested, 2[^]*POST \/api\/items[^]*Leads no agent settled, 1/,
    )
  })

  await t.test('a fresh-context restart is a system line at its place in the chat', async () => {
    await row('Root (2 turns)').click()
    const line = turn(2).locator('[data-system=context_restarted]')
    await line.getByText('The conversation got too long for the model.').waitFor()
    const reply = turn(2).locator('[data-from=agent]')
    assert.ok((await line.boundingBox())!.y < (await reply.boundingBox())!.y)
    await line.getByRole('button', { name: 'Carried over' }).click()
    await line.getByText('checkpoint ledger: /kovo-scratch/checkpoints/r1.md').waitFor()
    await checkLayout('chat-restart')
    await line.getByRole('link', { name: 'restart with a fresh context' }).click()
    await page.getByRole('heading', { name: 'restart with a fresh context' }).waitFor()
    await checkLayout('restart-page')
  })

  await t.test(
    'SYNTHETIC run of 1,000 turns: open the page and scroll its longest chat',
    async () => {
      const timed = async (what: string, run: () => Promise<void>) => {
        const from = performance.now()
        await run()
        t.diagnostic(`SYNTHETIC, in Chromium, ${what}: ${Math.round(performance.now() - from)} ms`)
      }
      await timed('page load', async () => {
        await page.goto(`${origin}/runs/${syntheticRunId}?open=continuous_loop`)
        await row('Root (1000 turns)').waitFor()
      })
      await timed('open the longest chat', async () => {
        await row('Root (1000 turns)').click()
        await turn(1_000).waitFor()
      })
      const earlier = page.getByTestId('agent-chat-earlier')
      const toTop = async () => {
        const [first] = await turns
          .locator('[data-turn]')
          .evaluateAll(all => [Number((all[0] as HTMLElement).dataset.turn)])
        await turns.evaluate(el => void (el.scrollTop = 0))
        await turn(first! - 1).waitFor({ state: 'attached' })
      }
      await timed('scroll up past the first 20 turns', toTop)
      await timed('scroll on to its first turn', async () => {
        while (await earlier.count()) await toTop()
      })
      assert.equal(await turns.locator('[data-turn]').count(), 1_000)
      await timed('jump back to its newest turn', async () => {
        await turns.evaluate(el => void (el.scrollTop = el.scrollHeight))
        await untilTurnInUrl(1_000)
      })
    },
  )

  await t.test('the post-loop review opens to how the leads were chosen', async () => {
    await page.goto(`${origin}/runs/${reviewedRunId}`)
    await row('Post-loop review').getByText('partly recorded').waitFor()
    assert.equal(await page.locator('[data-row]').count(), 3, 'collapsed at first')
    await row('Post-loop review').click()
    await row('Choose the leads to review').click()
    const names = page.locator('[data-row][aria-level="3"] [role=gridcell]:first-child')
    await names.first().waitFor()
    assert.deepEqual(await names.allTextContents(), [
      'record what the run covered',
      'check every rejected proof attempt',
      'save the leads',
      'collect the leads agents posted',
    ])
    await checkLayout('post-loop-open')

    const opened = async (name: string) => {
      await row(name).click()
      await page.getByRole('heading', { name }).waitFor()
      await checkLayout(`post-loop-${name.replaceAll(' ', '-')}`)
      return page.getByTestId('timeline-step').innerText()
    }
    assert.match(await opened('check every rejected proof attempt'), /Rejected attempts/)
    const cells = await page
      .locator('tbody tr')
      .evaluateAll(rows => rows.map(tr => [...tr.children].map(td => td.textContent)))
    assert.deepEqual(
      cells.map(([decision, reason, , , , , request, snapshot]) => [
        ...[decision, reason, snapshot, request],
      ]),
      [
        ['kept', '—', 's1', 'open'],
        ['alternate (backs a kept lead)', '—', 's2', 'open'],
        [
          ...['dropped', 'The test request never got a successful answer probe_not_live_2xx'],
          ...['s3', 'open'],
        ],
        [
          ...[
            'dropped',
            'Kovo does not know this reject code reject_code_unregistered: newer_code',
          ],
          ...['s4', 'not recorded'],
        ],
      ],
    )
    await page.getByLabel('Show').selectOption('dropped:probe_not_live_2xx')
    assert.deepEqual(await page.locator('tbody tr td:last-child').allTextContents(), ['s3'])
    await page.getByLabel('Show').selectOption('every')
    assert.equal(
      await page.getByRole('link', { name: 'open', exact: true }).first().getAttribute('href'),
      `/runs/${reviewedRunId}?view=exchanges&sel=exchange%3Ax1`,
    )
    await closeStep()
    assert.match(await opened('record what the run covered'), /Coverage saved\s+yes[^]*1,204/)
    await closeStep()
    assert.match(await opened('save the leads'), /Added, 1[^]*snapshot-new[^]*snapshot-old/)
    await closeStep()
    const board = await opened('collect the leads agents posted')
    assert.match(board, /w1 \(prover\)[^]*The handler never checks the role\./)
  })

  await t.test('each reviewed lead has its result, and opens the reviewer’s chat', async () => {
    await page.goto(`${origin}/runs/${leadsRunId}?open=post_loop_review.review_leads`)
    await row('POST /flaw').waitFor()
    const cells = await page
      .locator('[data-row][aria-level="3"]')
      .evaluateAll(rows =>
        rows.map(({ children }) => [...children].slice(0, 3).map(cell => cell.textContent)),
      )
    assert.deepEqual(cells, [
      ['POST /flaw/{id}', 'ok', 'flaw, source only'],
      ['POST /cleared/{id}', 'ok', 'no violation'],
      ['POST /refused/{id}', 'failed', 'budget spent'],
    ])
    for (const container of [row('Review the leads'), row('Post-loop review')])
      await assertOnlyLabelRed(container)
    assert.equal(await colorOf(row('POST /refused')), await tokenColor('text-danger'))
    await checkLayout('post-loop-leads')

    const chat = page.getByTestId('agent-chat')
    await row('POST /flaw').click()
    await chat.getByRole('heading', { name: 'review: POST /flaw/{id}' }).waitFor()
    await chat.getByText('Kovo did not prove it in the loop').waitFor()
    await checkLayout('post-loop-flaw-chat')
    const said = await chat.innerText()
    let from = 0
    for (const text of [
      ...['CASE FILE of flaw', 'Reviewer reply 1', 'Verdict sent back for correction'],
      ...['violationCase is missing', 'Reviewer reply 3', 'Nothing checks the role.'],
      ...['The cited lines support the claims.', 'They hold.', 'For the team only', 'w1 (prover)'],
    ]) {
      const at = said.indexOf(text, from)
      assert.ok(at >= from, `${text} is missing or out of order`)
      from = at
    }
    await chat.locator('a[data-step]').first().click()
    await page.getByRole('heading', { name: 'bash' }).waitFor()
    assert.match(await page.getByTestId('timeline-step').innerText(), /the source/)
    await backToChat()
    await chat.getByRole('button', { name: 'Close chat' }).click()

    await row('POST /cleared').click()
    await chat.getByRole('heading', { name: 'review: POST /cleared/{id}' }).waitFor()
    await checkLayout('post-loop-cleared-chat')
    await row('POST /refused').click()
    await chat.getByText('Run spend or request budget exceeded.').waitFor()
    await chat.getByText('No turn of the reviewer was recorded.').waitFor()
    await checkLayout('post-loop-refused-chat')
  })

  await t.test('Kovo’s own web app has no link to it and no such page or API', async () => {
    ensureUiBuilt()
    const kovo = await spawnKovoServer({
      dataDir,
      cwd: REPO_ROOT,
      env: { KOVO_ALLOW_LOCAL_MODEL: '1', KOVO_OFFLINE: '', KOVO_PUBLIC_ORIGIN: '' },
    })
    t.after(() => kovo.stop())
    const secret = await kovo.readBootstrapSecret()
    await page.goto(`${kovo.origin}/?bootstrap=${encodeURIComponent(secret ?? '')}`)
    await page.goto(`${kovo.origin}/runs/${loopRunId}`)
    await page.getByTestId('run-header-actions').waitFor()
    assert.equal(await page.getByRole('link', { name: 'Timeline' }).count(), 0)
    await page.goto(`${kovo.origin}/runs/${loopRunId}/timeline`)
    await page.getByTestId('run-header-actions').waitFor() // the run page itself: it has no such child page
    assert.equal(await page.getByRole('treegrid').count(), 0)
    const api = await page.request.get(`${kovo.origin}/api/runs/${loopRunId}/timeline`)
    assert.doesNotMatch(api.headers()['content-type'] ?? '', /json/)
  })
  assert.deepEqual(pageErrors, [])
})
