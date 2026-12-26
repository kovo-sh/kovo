/**
 * Run timeline, continuous loop: what came out of each tool call, and the facts its page shows. One run through the
 * production bridge, engine, prove host, kernel, relay and Store against a loopback app; only the LLM is scripted, and a
 * real host `bash` stands in for the worker container (<5s).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import {
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test, { type TestContext } from 'node:test'
import type { AgentChat, LoopStepPage } from '../src/actions/run-timeline.ts'
import { chatBlocks, resultLabel, timelineRows } from '../src/components/run-timeline/model.ts'
import {
  runTimelineResponse,
  type RunTimelineQuery,
} from '../src/server/api/routes/run-timeline.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import { RELAY_DIRNAME } from '../src/server/engine/coding-swarm/builtin-sandbox-relay.ts'
import { buildCodingSwarmRuntimeFromSeam } from '../src/server/engine/coding-swarm/seam-runtime-bridge.ts'
import type {
  SwarmLlmRequest,
  SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { createWorkerShellPool } from '../src/server/engine/worker-shell-pool.ts'
import { LoopReader } from '../src/server/observability/loop-timeline-reader.ts'
import {
  LOOP_EVENT_KINDS,
  openLoopTimeline,
  type LoopTimeline,
} from '../src/server/observability/loop-timeline.ts'
import type { RunTimeline } from '../src/server/observability/run-timeline-tracer.ts'
import type { RunTimelineEvent } from '../src/server/observability/step-record.ts'
import type { Store } from '../src/server/store.ts'
import { listenDisposable, spawnDisposable } from './helpers/disposable.ts'
import { UNRECORDED_LOOP } from './helpers/inert-scan-runtime-ports.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { withEnv } from './helpers/with-env.ts'

const SECRET = 'planted-session-token-9b77aa10'
const USAGE = { inputTokens: 1200, cachedInputTokens: 800, outputTokens: 40, costUsd: 0.0021 }

/** Saved filters: `/api/open` runs one as SQL would, `/api/safe` compares it as plain text. */
async function filtersApp(t: TestContext): Promise<string> {
  const saved = new Map<string, string>()
  const { origin } = await listenDisposable(t, (req, res) => {
    let body = ''
    req.setEncoding('utf8')
    req.on('data', chunk => (body += chunk))
    req.on('end', () => {
      const json = (status: number, value: unknown) => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(value))
      }
      const [, , kind, , id = ''] = (req.url ?? '/').split('/')
      if (req.method === 'POST') {
        const next = String(saved.size + 1)
        saved.set(next, String((JSON.parse(body) as { filter?: unknown }).filter ?? ''))
        return json(201, { id: next })
      }
      const filter = saved.get(id)
      if (filter === undefined) return json(404, { error: 'no such filter' })
      const eq = /(\d+)\s*=\s*(\d+)/.exec(filter)
      const shown = kind === 'open' ? !eq || Number(eq[1]) === Number(eq[2]) : filter === '1'
      return json(200, { rows: shown ? [{ label: 'alpha-record' }] : [] })
    })
  })
  return origin
}

type Call = readonly [id: string, name: string, args: object]
const reply = (text: string, ...calls: readonly Call[]): SwarmLlmResponse => ({
  text,
  toolCalls: calls.map(([id, name, args]) => ({
    ...{ id, type: 'function' as const, function: { name, arguments: JSON.stringify(args) } },
  })),
  finishReason: calls.length ? 'tool_calls' : 'stop',
  usage: USAGE,
  model: 'mock-model',
})
const shell = (id: string, command: string): Call => [id, 'bash', { command }]
const heredoc = (command: string, script: string) => `${command} <<'EOF'\n${script}\nEOF`

const proofOf = (kind: 'open' | 'safe') => `
  // ${SECRET}
  const bp = kovo.mint('booleanPair', { baseValue: '1', style: 'numeric' });
  const store = v => kovo.http('anonymous', { method: 'POST', url: '/api/${kind}/filters', json: { filter: v } });
  const run = async saved => {
    const { id } = await saved.json();
    return kovo.http('anonymous', { method: 'GET', url: \`/api/${kind}/filters/\${id}\` });
  };
  kovo.bind({ baseline: await store(bp.base) });
  await run(await store(bp.trueArm));
  await run(await store(bp.falseArm));`
const PROVE = 'kovo-run --oracle query_differential --mode sqli_boolean'
const PROBE = `
  console.log('looking with ${SECRET}');
  await kovo.http('anonymous', { method: 'GET', url: '/api/safe/filters/none' });`

/** A shell session on the host whose `/kovo-scratch` is the workspace's own folder. */
function hostShell(t: TestContext, scratchDir: string | undefined) {
  const real = (text: string) => text.replaceAll('/kovo-scratch', scratchDir ?? '/nowhere')
  return async ({ command }: { command: string }) => {
    const bin = mkdtempSync(join(tmpdir(), 'kovo-shims-'))
    if (scratchDir !== undefined) {
      const shims = join(scratchDir, RELAY_DIRNAME, 'bin')
      for (const name of readdirSync(shims))
        writeFileSync(join(bin, name), real(readFileSync(join(shims, name), 'utf8')), {
          mode: 0o700,
        })
    }
    const env = { PATH: `${bin}:${dirname(process.execPath)}:/usr/bin:/bin` }
    try {
      const { child } = spawnDisposable(t, 'bash', ['-c', real(command)], {
        ...{ env, stdio: ['ignore', 'pipe', 'pipe'], timeout: 4_000 },
      })
      const texts = ['', '']
      child.stdout?.on('data', chunk => (texts[0] += String(chunk)))
      child.stderr?.on('data', chunk => (texts[1] += String(chunk)))
      const exitCode = await new Promise<number>((resolve, reject) => {
        child.on('error', reject)
        child.on('close', code => resolve(code ?? 1))
      })
      const [stdout = '', stderr = ''] = texts
      return {
        ...{ exitCode, stdout, stderr, signal: null, timedOut: false, durationMs: 1 },
        ...{ truncated: false as const, totalBytes: Buffer.byteLength(stdout + stderr) },
      }
    } finally {
      rmSync(bin, { recursive: true, force: true })
    }
  }
}

type Turn = (sent: SwarmLlmRequest['messages']) => SwarmLlmResponse

/** The Root plays `turns`; every sub-worker replies until it is done. */
async function runRoot(
  t: TestContext,
  turns: readonly Turn[],
  loopOf: (recorded: LoopTimeline) => LoopTimeline = recorded => recorded,
) {
  const target = await filtersApp(t)
  const cell = await createSeamScanRuntime({
    target,
    repoDir: null,
    personas: { user_a: { headers: { authorization: `Bearer ${SECRET}` }, tenant: 't1' } },
  })
  const scratch = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-ls3-')))
  t.after(async () => {
    await cell.dispose()
    rmSync(scratch, { recursive: true, force: true })
  })
  const { seam, run } = cell.cell
  const store = seam.storage as Store
  const pool = createWorkerShellPool({
    ...{ assignmentId: 'a1', runId: run.id, reposDir: null, capacity: 6 },
    onCloseFailed: error => assert.fail(String(error)),
    backend: {
      openSession: async (_assignment, _signal, { scratchDir }) => ({
        shellExec: hostShell(t, scratchDir),
        close: async () => undefined,
      }),
    },
  })
  const bridge = buildCodingSwarmRuntimeFromSeam(
    {
      ...seam,
      transcript: { ...seam.transcript!, sessionId: randomUUID() },
      swarmRuntime: { ...seam.swarmRuntime!, workerShellPool: pool, runScratchDir: scratch },
    },
    { id: run.id },
  )
  const seen: SwarmLlmRequest['messages'][] = []
  const llm = {
    ...{ model: 'mock-model', contextWindow: 200_000, calls: () => 0, spendUsd: () => 0 },
    complete: async (request: SwarmLlmRequest) => {
      if (request.conversation!.id !== 'coordinator') return reply('nothing here')
      seen.push(structuredClone(request.messages))
      const turn = turns[seen.length - 1] ?? assert.fail(`unscripted turn ${seen.length}`)
      return turn(request.messages)
    },
  }
  // The progress line shows whole seconds: a slow host must not make two runs differ.
  const telemetry = { ...bridge.runtime.telemetry, elapsedSec: () => 0 }
  const loopTimeline = loopOf(bridge.runtime.loopTimeline)
  const runtime = { ...bridge.runtime, llm, telemetry, loopTimeline }
  await codingSwarmEngine.run(runtime, {
    ...{ target: `${target}/`, budgetUsd: 1, signal: undefined, deadlineMs: undefined },
    concurrencyTopology: { explicitOverride: 3 },
  })
  await bridge.close()
  await pool.close()
  const runId = run.id
  const get = async <T>(query: RunTimelineQuery): Promise<T> => {
    const response = runTimelineResponse(() => store, query)
    assert.equal(response.status, 200, JSON.stringify(query))
    return (await response.json()) as T
  }
  return {
    ...{ store, scratch, runId, seen },
    timeline: () => get<RunTimeline>({ kind: 'timeline', runId }),
    chat: () => get<AgentChat>({ kind: 'agent', runId, agentId: 'root', start: null, end: null }),
    page: (stepId: string) => get<LoopStepPage>({ kind: 'step', runId, stepId }),
  }
}

const finish = (id: string): Call => [
  id,
  'finish_scan',
  { disposition: 'inconclusive', summary: 'done' },
]
const SHELL = [
  heredoc('kovo-run', PROBE),
  "kovo-board lead src/items --route 'GET /api/items/1' 'no owner check'",
  'exit 3',
].join('\n')
const TURNS: readonly Turn[] = [
  () =>
    reply(
      'probe and prove',
      shell('probe', heredoc('kovo-run', PROBE)),
      shell('confirmed', heredoc(`${PROVE} --op 'POST /api/open/filters'`, proofOf('open'))),
      shell('rejected', heredoc(PROVE, proofOf('safe'))),
      shell('crashed', heredoc(PROVE, `throw new TypeError('no such field ${SECRET}')`)),
      shell('broken', heredoc('kovo-run', `throw new Error('probe broke')`)),
    ),
  () => reply('compound', shell('compound', SHELL)),
  () =>
    reply(
      'ask around',
      shell('leads', 'kovo-board leads'),
      shell('refused', 'kovo-board claim 9999'),
      shell('graph', 'kovo-graph overview'),
      shell('role', "kovo-run --premise 'GET /api/items/1' --as user_a"),
      ['message', 'message_worker', { workerId: SECRET, message: 'hello' }],
      ['spawn', 'spawn_worker', { area: 'src/users', brief: 'read the users' }],
    ),
  () => reply('stop now', finish('held')),
  ({ length }) => reply('stop', finish(`done-${length}`)),
  ({ length }) => reply('stop', finish(`done-${length}`)),
]

type CallDetail = Extract<LoopStepPage['detail'], { kind: 'tool_called' }>
type RelayedDetail = Extract<LoopStepPage['detail'], { kind: 'relayed_tool_called' }>
const factsOf = <K extends NonNullable<CallDetail['facts']>['kind']>(
  { facts }: CallDetail | RelayedDetail,
  kind: K,
) => {
  assert.ok(facts?.kind === kind, `${facts?.kind} is no ${kind}`)
  return facts as Extract<typeof facts, { kind: K }>
}

test('one run: every result and every detail page, with no credential saved or served', async t => {
  using _env = withEnv({ KOVO_DEV_RUN_TIMELINE: '1' })
  const run = await runRoot(t, TURNS)
  const [timeline, chat] = [await run.timeline(), await run.chat()]
  assert.deepEqual([timeline.lostWrites, timeline.unreadableRecords], [0, 0])
  const steps = chat.turns.flatMap(turn => turn.steps)
  const pages: LoopStepPage[] = []
  for (const { row } of steps) pages.push(await run.page(row.stepId))
  const callPage = (id: string) => {
    const page = pages.find(
      ({ detail }) => detail.kind === 'tool_called' && detail.toolCallId === id,
    )
    assert.ok(page?.detail.kind === 'tool_called', id)
    return { ...page, detail: page.detail }
  }
  const outcomeOf = (id: string) => {
    const { row } = callPage(id)
    return [row.name, row.state.kind, row.result && resultLabel(row.result)]
  }

  await t.test('a rejected proof is ok with its reason code; a crashed one failed', () => {
    assert.deepEqual(outcomeOf('confirmed'), [
      ...['try to prove a flaw: POST /api/open/filters', 'succeeded', 'confirmed'],
    ])
    const rejected = callPage('rejected')
    assert.equal(rejected.row.state.kind, 'succeeded')
    assert.ok(rejected.row.result?.kind === 'rejected')
    const { proofId } = factsOf(rejected.detail, 'proof')
    const script = factsOf(rejected.detail, 'proof').script!
    const recordFile = join(run.scratch, dirname(script.path), `${proofId}.json`)
    const engine = JSON.parse(readFileSync(recordFile, 'utf8')) as { reasonCode: string }
    assert.equal(rejected.row.result.reasonCode, engine.reasonCode)
    for (const [id, message] of [
      ['crashed', /TypeError: no such field /],
      ['broken', /probe broke/],
    ] as const) {
      const { state, result } = callPage(id).row
      assert.ok(state.kind === 'failed' && result === null, id)
      assert.match(state.error.message, message)
    }
  })

  await t.test(
    'a proof page has both rounds with times, and the finding; a probe its requests',
    () => {
      const { detail, requestMs, row } = callPage('confirmed')
      const { requests, script, oracle } = factsOf(detail, 'proof')
      assert.ok(requests.kind === 'recorded')
      for (const round of [requests.round1, requests.round2]) {
        assert.ok(round.length >= 5)
        assert.deepEqual([round[0]!.persona, round[0]!.method], ['anonymous', 'POST'])
        for (const { exchangeId } of round) assert.equal(typeof requestMs[exchangeId], 'number')
      }
      assert.ok(row.result?.kind === 'confirmed' && row.result.scored && row.result.receiptId)
      assert.equal(oracle, 'query_differential')
      assert.match(readFileSync(join(run.scratch, script!.path), 'utf8'), /booleanPair/)
      const probe = factsOf(callPage('probe').detail, 'probe')
      assert.deepEqual(
        probe.requests.map(({ persona, path, status }) => [persona, path, status]),
        [['anonymous', '/api/safe/filters/none', 404]],
      )
      assert.equal(probe.consoleLines, 1)
    },
  )

  await t.test('a shell command keeps its exit code and the Kovo tools it called', () => {
    assert.deepEqual(outcomeOf('compound'), ['run a shell command', 'succeeded', 'exit 3'])
    const shellPage = callPage('compound')
    assert.deepEqual(
      shellPage.detail.relayed.map(({ name, result }) => [name, result?.kind]),
      [
        ['probe the target', 'finished'],
        ['use the leads board', 'finished'],
      ],
    )
    const children = pages.flatMap(({ detail }) =>
      detail.kind === 'relayed_tool_called' ? [detail] : [],
    )
    assert.equal(children.length, 2)
    for (const child of children) assert.equal(child.parent?.stepId, shellPage.row.stepId)
    const [probe, lead] = children
    assert.match(
      readFileSync(join(run.scratch, factsOf(probe!, 'probe').script!.path), 'utf8'),
      /looking with /,
    )
    assert.equal(probe!.stdin, null, 'the script is kept once')
    assert.match(readFileSync(join(run.scratch, probe!.output!.path), 'utf8'), /\[r3\] explore ok/)
    assert.equal(lead!.argv[0], 'lead')
    const [posted] = lead!.leads
    assert.deepEqual([posted?.kind, posted?.route], ['posted', 'GET /api/items/:id'])
    assert.ok(posted!.later.some(({ kind }) => kind === 'prover_started'))

    const cards = chatBlocks(chat.turns[1]!.steps).flatMap(block =>
      block.kind === 'tools' ? block.calls : [],
    )
    assert.deepEqual(
      cards.map(({ relayed }) => relayed.length),
      [2],
    )
  })

  await t.test('the other tools and the Root’s own calls say what came of them', () => {
    for (const [id, ...expected] of [
      ['leads', 'use the leads board', 'succeeded', 'finished'],
      ['refused', 'use the leads board', 'succeeded', 'refused'],
      ['graph', 'query the code graph', 'succeeded', 'exit 1'],
      ['role', 'look up role facts', 'succeeded', 'finished'],
      ['message', 'message an agent', 'succeeded', 'refused'],
      ['held', 'finish the scan', 'succeeded', 'held back'],
    ])
      assert.deepEqual(outcomeOf(id!), expected, id)
    const spawned = callPage('spawn')
    assert.ok(spawned.row.result?.kind === 'started')
    assert.equal(spawned.detail.startedAgent?.id, spawned.row.result.agentId)
    const { result } = callPage('message').row
    assert.ok(result?.kind === 'refused')
    assert.match(result.reason, /message_worker refused: .+ is not running/)
    const held = callPage('held').row.result
    assert.ok(held?.kind === 'held_back')
    assert.match(held.reason, /^sub-worker results not delivered yet \(active_children=\d/)
  })

  await t.test('only the loop has results: Turn-0 and the review have none', () => {
    const open = new Set(
      timeline.phases.flatMap(phase => [
        phase.key,
        ...(phase.kind === 'loop' ? [] : phase.steps.map(({ key }) => key)),
      ]),
    )
    const rows = timelineRows(timeline.phases, open)
    const loopRows = rows.filter(
      ({ id, parentId }) => id === 'continuous_loop' || parentId === 'continuous_loop',
    )
    assert.deepEqual(
      loopRows.slice(0, 2).map(({ result }) => result),
      ['1 confirmed', '1 confirmed, finished'],
    )
    const others = rows.filter(row => !loopRows.includes(row))
    assert.ok(others.length > 10)
    for (const { name, result } of others) assert.equal(result, null, name)
  })

  const events = run.store.eventsOfKinds(run.runId, LOOP_EVENT_KINDS)
  const kept = join(run.scratch, 'timeline')
  const texts = {
    events: JSON.stringify(run.store.eventsAfter(run.runId, 0, 10_000)),
    served: JSON.stringify({ timeline, chat, pages }),
    kept: readdirSync(kept)
      .map(name => readFileSync(join(kept, name), 'utf8'))
      .join('\n'),
  }
  for (const [where, text] of Object.entries(texts))
    assert.equal(text.includes(SECRET), false, where)

  const bytesOf = (value: unknown) => Buffer.byteLength(JSON.stringify(value) ?? '')
  const all = events.map(({ detail }) => detail as RecordedEvent)
  const relayed = all.filter(({ step }) => step?.kind === 'relayed_tool_called')
  const added = all.filter(record => !relayed.includes(record)).map(callFieldsOf)
  t.diagnostic(`${all.length} loop events, ${bytesOf(all)} bytes`)
  t.diagnostic(`of these for relayed calls: ${relayed.length} events, ${bytesOf(relayed)} bytes`)
  t.diagnostic(
    `results and facts on the other calls: ${added.reduce((n, f) => n + bytesOf(f), 0)} bytes`,
  )
})

interface RecordedEvent {
  readonly step?: { readonly kind: string }
  readonly outcome?: { readonly result?: Record<string, unknown>; readonly facts?: unknown }
}
const callFieldsOf = ({ outcome }: RecordedEvent) => [
  outcome?.result?.kind === 'tool_called' ? [outcome.result.result, outcome.result.facts] : [],
  outcome?.facts ?? [],
]

test('the Root is sent byte-identical messages with recording on, off, and failing to write', async t => {
  const turns: readonly Turn[] = [
    () =>
      reply(
        'compound',
        shell('c1', "kovo-board note 'seen'; kovo-board claim 9999; exit 4"),
        shell('c2', 'kovo-board claim 9999'),
        ['c3', 'stop_worker', { workerId: 'w7', reason: 'none' }],
      ),
    () => reply('stop', finish('c4')),
  ]
  const seenWith = async (loop?: LoopTimeline) => {
    const { seen } = await runRoot(t, turns, recorded => loop ?? recorded)
    assert.equal(seen.length, 2)
    // Each run has its own loopback port.
    return JSON.stringify(seen).replaceAll(/127\.0\.0\.1:\d+/g, 'target')
  }
  const broken = {
    event: () => {
      throw new Error('database is locked')
    },
  }
  const clock = { wallNow: () => 0, monotonicNow: () => 0 }
  const off = await seenWith(UNRECORDED_LOOP)
  assert.equal(await seenWith(), off)
  assert.equal(await seenWith(openLoopTimeline(broken, 'run-1', 'file-1', clock)), off)
})

/** The recorder alone. */
function recorder() {
  const events: RunTimelineEvent[] = []
  const sink = {
    event: (_run: string, kind: string, _message: string, detail: Record<string, unknown>) =>
      void events.push({ kind, detail: structuredClone(detail) }),
  }
  const clock = { wallNow: () => 1_000, monotonicNow: () => 1_000 }
  const { signal } = new AbortController()
  const root = openLoopTimeline(sink, 'run-1', 'file-1', clock).openAgent({
    ...{ kind: 'root', sessionId: 'root', signal, scrub: String },
  })
  root.beginTurn(1)
  return { events, root }
}
const unread = () => ({ kind: 'unavailable', reason: 'none' }) as const
const OK = { exitCode: 0, text: '' }
const bash = (id: string) => ({ id, function: { name: 'bash' } })

test('a relayed call names its shell command only while exactly one is running', async () => {
  const { events, root } = recorder()
  const gates = ['a', 'b'].map(id => {
    const gate = Promise.withResolvers<typeof OK>()
    const done = root.tool(bash(id), facts => {
      facts.describe(() => ({ kind: 'shell' }))
      return gate.promise
    })
    return { end: () => (gate.resolve(OK), done) }
  })
  const relay = () =>
    root.relayed(
      { builtin: 'kovo-board', argv: ['leads'], stdin: 'x', save: () => assert.fail('disk full') },
      async () => OK,
    )
  await relay()
  await gates[0]!.end()
  await relay()
  await gates[1]!.end()
  await relay()
  const loop = new LoopReader(events, false)
  const parents = loop.chat('root')!.turns[0]!.stepIds.flatMap(id => {
    const { detail } = loop.stepPage(id, unread)!
    if (detail.kind !== 'relayed_tool_called') return []
    return [detail.parent && 'known']
  })
  assert.deepEqual(parents, [null, 'known', null])
  assert.equal(loop.lostWrites, 3, 'a text that could not be kept costs only itself')
})

test('a reader that throws never reaches the call, and older records still open', async () => {
  const { events, root } = recorder()
  const answer = await root.tool(bash('a'), async facts => {
    facts.describe(() => assert.fail('no such file'))
    return OK
  })
  assert.equal(answer, OK)
  const loop = new LoopReader(events, false)
  assert.equal(loop.lostWrites, 1)
  assert.equal(loop.phase().agents[0]!.confirmed, 0)

  const older = events.map(({ kind, detail }) => {
    const record = structuredClone(detail) as { outcome?: { result: Record<string, unknown> } }
    delete record.outcome?.result.result
    delete record.outcome?.result.facts
    return { kind, detail: record }
  })
  const old = new LoopReader(older, false)
  assert.equal(old.unreadableRecords, 0)
  assert.equal(old.phase().agents[0]!.confirmed, null, 'not known, rather than none')
})
