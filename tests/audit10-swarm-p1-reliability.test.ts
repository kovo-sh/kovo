/**
 * Audit 10 P1 swarm reliability (`A10-06..12`; `<5s`, `$0`): the real board, receipt plane, worker loop, worker pool and
 * engine over a scripted LLM port and kernel boundary. Each case drives one way finished work used to be lost or redone:
 *   06 a refused capsule write never blocks boarding, and is retried;
 *   07 an attempt's confirmation cancels only the siblings whose own lead it settles;
 *   08 a stop on a run with no deadline waits for the round in flight;
 *   09 a checkpoint reset points at the tool results no turn read, and `finish_scan` is held until one did;
 *   10 failed host bookkeeping after a finished round is a note on its outcome, never a retryable host error;
 *   11 a final reply served after the stop reaches the report, the transcript and the durable leads;
 *   12 a message to a finishing child is read, else listed undelivered in its report;
 *   13 a parked Root never wakes on what it already read.
 * R4C-02: a child whose opening prompt is too large retires alone; a real provider fault still fails the run.
 */
import { operationKey } from './helpers/branded-seams.ts'
import assert from 'node:assert/strict'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import type {
  ExploreScriptOutcome,
  RuntimeSourceLead,
  RuntimeTranscriptTurn,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import { SPAWN_WORKER_PI_TOOL } from '../src/server/engine/coding-swarm/coordinator-tool-surface.ts'
import { RefusedWriteFrontier } from '../src/server/engine/coding-swarm/refused-write-lead.ts'
import { SharedReceiptCapsules } from '../src/server/engine/coding-swarm/shared-plane-receipts.ts'
import {
  CONFIRMED_FINDINGS_FILE,
  RECEIPT_CAPSULES_SUBDIR,
} from '../src/server/engine/coding-swarm/shared-plane-readme.ts'
import { SwarmBoard, UNANCHORED_LEAD } from '../src/server/engine/coding-swarm/swarm-board.ts'
import type { SettleableLead } from '../src/server/engine/coding-swarm/worker-prefix-fork.ts'
import {
  COORDINATOR_BOARD_ID,
  SwarmWorkerPool,
} from '../src/server/engine/coding-swarm/swarm-worker-loop.ts'
import {
  createSwarmRunLedger,
  type MinimalSwarmRuntime,
  type SwarmLlmPort,
  type SwarmLlmRequest,
  type SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { exhaustedTurnError } from '../src/server/engine/live-turn-exhaustion.ts'
import { ProviderFailureError } from '../src/server/runtime/llm/provider-core-errors.ts'
import { chaosRuntime, type ChaosRuntimeOptions } from './helpers/engine-chaos-harness.ts'
import { UNMETERED_OUTAGE } from './helpers/outage-account.ts'
import { nextReports } from './helpers/worker-events.ts'

const TARGET = 'http://app.test'
const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
const tempDir = (): string => {
  const d = mkdtempSync(join(tmpdir(), 'kovo-audit10-'))
  roots.push(d)
  return d
}

type Call = readonly [name: string, args: Record<string, unknown>]
let callSeq = 0
/** One served turn: prose, tool calls and the provider-reported context size. */
function served(text: string, calls: readonly Call[] = [], inputTokens = 100): SwarmLlmResponse {
  return {
    text,
    toolCalls: calls.map(([name, args]) => ({
      id: `call-${++callSeq}`,
      type: 'function',
      function: { name, arguments: JSON.stringify(args) },
    })),
    finishReason: calls.length > 0 ? 'tool_calls' : 'stop',
    model: 'fixture',
    usage: { inputTokens, cachedInputTokens: 0, outputTokens: 10, costUsd: 0 },
  }
}
const FINISH: Call = ['finish_scan', { disposition: 'inconclusive', summary: 'done' }]

const scriptedLlm = (
  complete: (req: SwarmLlmRequest) => SwarmLlmResponse | Promise<SwarmLlmResponse>,
): SwarmLlmPort => ({
  model: 'fixture',
  contextWindow: 200_000,
  calls: () => 0,
  spendUsd: () => 0,
  complete: async req => complete(req),
})
/** A sub-worker's closing report. */
const ends = (summary: string): SwarmLlmResponse => served('', [['end_task', { summary }]])
const isRoot = (req: SwarmLlmRequest): boolean =>
  (req.tools ?? []).some(t => t.function.name === 'spawn_worker')
const workerOf = (req: SwarmLlmRequest): string => req.conversation?.id ?? ''
const transcriptOf = (req: SwarmLlmRequest): string =>
  req.messages.map(m => m.content ?? '').join('\n')
const lastOf = (req: SwarmLlmRequest): string => req.messages.at(-1)?.content ?? ''

/** A real pool on a live board; the scripted `complete` is every child's provider. */
function poolOf(o: {
  readonly complete: (req: SwarmLlmRequest) => SwarmLlmResponse | Promise<SwarmLlmResponse>
  readonly kernel?: ChaosRuntimeOptions['kernel']
  /** Observes a fatal child failure; the run is then aborted like the engine does (default: the test fails). */
  readonly onRunFailed?: (err: unknown) => void
}) {
  const llm = scriptedLlm(o.complete)
  const { rt, c, counters } = chaosRuntime({
    runId: 'audit10',
    target: TARGET,
    llm,
    ...(o.kernel ? { kernel: o.kernel } : {}),
  })
  const turns: RuntimeTranscriptTurn[] = []
  const board = new SwarmBoard()
  const run = new AbortController()
  const live: MinimalSwarmRuntime = {
    ...rt,
    transcript: { recordTurn: t => void turns.push(t), flush: async () => {} },
  }
  const pool = new SwarmWorkerPool({
    rt: live,
    llm,
    board,
    refusedWrites: new RefusedWriteFrontier(),
    ledger: createSwarmRunLedger(),
    target: `${TARGET}/`,
    sessionPrefix: 'audit10',
    signal: run.signal,
    admitTurn: () => !run.signal.aborted,
    budgetUsd: 1,
    deadlineMs: () => null,
    outage: UNMETERED_OUTAGE,
    contextWindow: 200_000,
    toolOutputMaxBytes: 64_000,
    scratchRoot: tempDir(),
    counter: (n, d = 1) => rt.telemetry.recordCounter(`coding_swarm.${n}`, d),
    failRun: err => {
      if (o.onRunFailed === undefined) assert.fail(String(err))
      o.onRunFailed(err)
      run.abort(err)
    },
  })
  const launch = (
    workerId: string,
    lead: SettleableLead = UNANCHORED_LEAD,
    group?: string,
  ): void => {
    const area = group ?? workerId
    if (group !== undefined)
      assert.equal(board.claimAttempt(workerId, area, { group, k: 4 }).kind, 'claimed')
    board.recordWorkerLifecycle(workerId, { phase: 'spawned', area })
    pool.launch({
      ...{ workerId, area, brief: 'prove it', lead },
      duty: 'prover',
      start: { toolCallId: 'call_1', lead: null },
      context: { kind: 'fresh' },
    })
  }
  const close = async (): Promise<void> => {
    run.abort()
    await pool.drain()
    pool.dispose()
    board.dispose()
  }
  return { pool, board, run, c, counters, turns, launch, close }
}

/** A provider call that never answers: it rejects on the caller's abort like the real port. */
const parked = (req: SwarmLlmRequest): Promise<SwarmLlmResponse> =>
  new Promise((_resolve, reject) =>
    req.signal?.addEventListener('abort', () => reject(new Error('aborted')), { once: true }),
  )

const confirmation = (workerId: string, receiptId: string, operationKey: string, oracle = 'bola') =>
  ({ kind: 'floor', workerId, oracle, receiptId, operationKey, origin: null }) as const

describe('A10-06: the receipt plane is a projection of the board', () => {
  it('boards a confirmation whose capsule the disk refuses, and writes it on the next one', t => {
    const hostDir = tempDir()
    const counts = new Map<string, number>()
    const board = new SwarmBoard()
    const capsules = new SharedReceiptCapsules({
      runId: 'run-audit10-capsules',
      secrets: () => [],
      count: (n, d = 1) => void counts.set(n, (counts.get(n) ?? 0) + d),
    })
    t.after(() => {
      capsules.dispose()
      board.dispose()
    })
    board.bindReceiptPlane(capsules)
    const receipts = join(hostDir, RECEIPT_CAPSULES_SUBDIR)
    writeFileSync(receipts, 'not a directory')
    // The held floor row meets the broken disk at binding: neither the bind nor a later reject line throws.
    assert.ok(board.markConfirmed(confirmation('floor', 'r0', 'GET /floor')))
    capsules.bindPlane({ hostDir, mountedAt: '/kovo-shared' })
    const row = board.markConfirmed(confirmation('w1', 'r1', 'GET /a'))
    assert.ok(row?.kind === 'confirmed')
    assert.deepEqual(row.capsule, { kind: 'withheld', reason: 'write_failed' })
    assert.equal(board.confirmedCount, 2)
    assert.equal(board.markConfirmed(confirmation('w1', 'r1', 'GET /a')), null, 'still one receipt')
    assert.ok([...counts.keys()].some(k => k.startsWith('shared_plane.receipt_write_failed.E')))

    rmSync(receipts)
    const next = board.markConfirmed(confirmation('w2', 'r2', 'GET /b'))
    assert.ok(next?.kind === 'confirmed' && next.capsule.kind === 'written')
    const index = readFileSync(join(hostDir, CONFIRMED_FINDINGS_FILE), 'utf8')
      .trimEnd()
      .split('\n')
      .map(l => (JSON.parse(l) as { receiptId: string }).receiptId)
    assert.deepEqual(index, ['r0', 'r1', 'r2'], 'every held row landed once, in board order')
    for (const id of index) assert.ok(existsSync(join(receipts, `${id}.json`)), id)
  })
})

describe('A10-07: an attempt cancels only siblings whose lead it settled', () => {
  it('keeps every sibling running on an unrelated confirmation; the matching one stops the anchored ones', async () => {
    const f = poolOf({ complete: parked })
    const lead = {
      ...{ origin: null, route: operationKey('GET /api/items/:id'), oracle: 'bola' },
      input: { kind: 'whole_operation' },
    } as const
    for (const id of ['w1', 'w2', 'w3']) f.launch(id, lead, 'g1')
    f.launch('w4', UNANCHORED_LEAD, 'g1')
    const stopping = (): (number | undefined)[] => [
      f.c('fork.siblings_cancelled'),
      f.c('worker.stop_requested_by_root'),
    ]
    f.board.markConfirmed(confirmation('w1', 'r1', 'POST /api/other'))
    f.board.markConfirmed(confirmation('w1', 'r2', 'GET /api/items/:id', 'missing_auth'))
    assert.deepEqual(stopping(), [undefined, undefined], 'another operation, another oracle')

    f.board.markConfirmed(confirmation('w1', 'r3', 'GET /api/items/:id'))
    assert.deepEqual(
      stopping(),
      [2, undefined],
      'the host stops w2 and w3; the Root asked for nothing',
    )
    const reports: { workerId: string; status: string; summary: string }[] = []
    while (reports.length < 2) reports.push(...(await nextReports(f.pool, f.run.signal)))
    assert.deepEqual(reports.map(r => [r.workerId, r.status]).sort(), [
      ['w2', 'sibling_confirmed'],
      ['w3', 'sibling_confirmed'],
    ])
    for (const { summary } of reports)
      assert.match(
        summary,
        /^sibling_confirmed \(reason: attempt_group g1 confirmed by w1: bola on /,
      )
    assert.equal(f.c('worker.stop.sibling_confirmed'), 2)
    assert.equal(f.c('worker.stop.stopped_by_root'), undefined)
    assert.deepEqual(
      f.pool.activeFacts().map(w => w.workerId),
      ['w1', 'w4'],
      'the confirming attempt and the sibling with no anchored lead keep going',
    )
    assert.match(
      SPAWN_WORKER_PI_TOOL.description,
      /stops each sibling whose own lead that proof settles/,
    )
    await f.close()
  })
})

describe('A10-08: no deadline is unbounded grace', () => {
  it('defers the abort to the round in flight and arms no timer', async () => {
    const round = Promise.withResolvers<void>()
    const started = Promise.withResolvers<AbortSignal>()
    const abortedAtTheEnd: boolean[] = []
    const prove = { command: 'kovo-run --prove bola --op "GET /api/items/{id}"', stdin: 's' }
    const f = poolOf({
      complete: () => served('', [['bash', prove]]),
      kernel: {
        runProofScript: async i => {
          assert.ok(i.caller?.kind === 'swarm_worker')
          const { signal } = i.caller
          started.resolve(signal)
          await round.promise
          abortedAtTheEnd.push(signal.aborted)
          return { confirmed: true, oracle: i.oracle, round: 2, receiptId: 'r1', receipt: {} }
        },
      },
    })
    f.launch('w1')
    const signal = await started.promise
    f.pool.stop('w1', 'covered')
    await new Promise(r => setImmediate(r))
    assert.equal(signal.aborted, false)
    round.resolve()
    const [report] = await nextReports(f.pool, f.run.signal)
    assert.deepEqual(abortedAtTheEnd, [false])
    assert.equal(report?.confirmed, 1)
    assert.equal(signal.aborted, true, 'the stop lands once the round settled')
    assert.deepEqual(
      [...f.counters.keys()].filter(n => /\.worker\.stop_(deferred|grace)/.test(n)),
      [
        'coding_swarm.worker.stop_deferred_active_settlement',
        'coding_swarm.worker.stop_grace_round_settled',
      ],
    )
    await f.close()
  })
})

/** Run the real engine over a scripted provider. */
async function runEngine(
  complete: (req: SwarmLlmRequest) => SwarmLlmResponse | Promise<SwarmLlmResponse>,
  kernel: NonNullable<ChaosRuntimeOptions['kernel']> = {},
) {
  const { rt, c } = chaosRuntime({
    runId: `audit10-${++callSeq}`,
    target: TARGET,
    llm: scriptedLlm(complete),
    kernel,
  })
  const result = await codingSwarmEngine.run(rt, {
    target: TARGET,
    budgetUsd: 1,
    signal: AbortSignal.timeout(4_000),
    deadlineMs: undefined,
  })
  return { result, c }
}

describe('A10-09: a checkpoint never swallows an unread tool result', () => {
  it('points the fresh session at the archived result and holds finish_scan until a turn had it', async () => {
    let opening = ''
    let archived = ''
    let held = ''
    const { c } = await runEngine(req => {
      // The provider reports a nearly full window: the command's result tips the session over its checkpoint.
      if (workerOf(req) === 'coordinator')
        return served(
          '',
          [
            [
              'bash',
              { command: 'kovo-board fact --basis source_only "items skips the owner check"' },
            ],
          ],
          190_000,
        )
      if (opening === '') {
        opening = transcriptOf(req)
        const at = /bash at line (\d+) of (\S+);/.exec(opening)
        assert.ok(at, opening)
        const line = readFileSync(at[2]!, 'utf8').split('\n')[Number(at[1]) - 1]!
        archived = (JSON.parse(line) as { content: string }).content
        return served('', [FINISH])
      }
      held ||= lastOf(req) + transcriptOf(req)
      return served('', [FINISH])
    })
    assert.match(opening, /Unread tool results/)
    assert.match(archived, /^exit=0/)
    assert.match(held, /finish_scan not applied: tool calls returned tool_results=1 /)
    assert.equal(c('root.finish.held_same_turn_tool_results'), 1, 'held exactly once')
    assert.equal(c('stop.finished'), 1)
  })
})

const exploreOutcome = (): ExploreScriptOutcome => ({
  ok: true,
  exitCode: 0,
  consoleLines: ['probe-output-200'],
  notes: [],
  exchanges: [],
  browserExchanges: 0,
})

describe('A10-10: failed bookkeeping never turns a finished round into a retry', () => {
  it('delivers the explore outcome with a host note when a projection cannot be written', async () => {
    const EXPLORE = 'console.log("audit10")'
    let blocked = ''
    let output = ''
    const { c } = await runEngine(
      req => {
        const results = req.messages.filter(m => m.role === 'tool')
        if (results.length === 0)
          return served('', [['bash', { command: 'kovo-run', stdin: EXPLORE }]])
        output ||= results[0]!.content ?? ''
        rmSync(blocked, { recursive: true, force: true })
        return served('', [FINISH])
      },
      {
        runExploreScript: async input => {
          if (input.script === EXPLORE && input.archive) {
            blocked = join(input.archive.shared.dir, 'route-coverage.json')
            rmSync(blocked, { force: true })
            mkdirSync(join(blocked, 'in-the-way'), { recursive: true })
          }
          return exploreOutcome()
        },
      },
    )
    assert.match(output, /^exit=0/)
    assert.match(output, /probe-output-200/)
    assert.match(output, /host\.projection_failed.*route_coverage/)
    assert.doesNotMatch(output, /kovo-run: host error/)
    assert.equal(c('explore.projection_failed.route_coverage'), 1)
    assert.equal(c('stop.finished'), 1)
  })

  it('keeps the prove verdict and its boarded finding when its artifacts cannot be staged', async () => {
    let output = ''
    let scratch = ''
    const { result } = await runEngine(
      req => {
        const results = req.messages.filter(m => m.role === 'tool')
        if (results.length === 0)
          return served('', [['bash', { command: 'kovo-run', stdin: 'console.log(1)' }]])
        if (results.length === 1) {
          // The scratch the container can write: a planted link where the host stages its prove artifacts.
          const exchanges = join(scratch, 'exchanges')
          rmSync(exchanges, { recursive: true, force: true })
          symlinkSync(dirname(scratch), exchanges)
          return served('', [
            [
              'bash',
              {
                command: 'kovo-run --prove bola --op "GET /api/items/{id}"',
                stdin: 'proof script',
              },
            ],
          ])
        }
        output ||= results[1]!.content ?? ''
        return served('', [FINISH])
      },
      {
        runExploreScript: async input => {
          if (input.archive) scratch = input.archive.scratchDir
          return exploreOutcome()
        },
        runProofScript: async i => ({
          confirmed: true,
          oracle: i.oracle,
          round: 2,
          receiptId: 'r1',
          receipt: {},
        }),
      },
    )
    assert.match(output, /^exit=0/)
    assert.match(
      output,
      /\[host notice\] exchanges\/p1\.json not written \(this verdict is final\)/,
    )
    assert.equal(result.confirmedCount, 1)
  })
})

describe('A10-11: a final reply served after the stop is kept', () => {
  it('reaches the report, the transcript and the durable leads; a late tool call still never runs', async () => {
    const ids = ['w1', 'w2', 'w3'] as const
    const inFlight = {
      w1: Promise.withResolvers<void>(),
      w2: Promise.withResolvers<void>(),
      w3: Promise.withResolvers<void>(),
    }
    const answer = Promise.withResolvers<void>()
    const leads: RuntimeSourceLead[] = []
    const f = poolOf({
      complete: async req => {
        const id = ids.find(w => w === workerOf(req)) ?? assert.fail('unknown worker')
        inFlight[id].resolve()
        await answer.promise // a provider answer already on the wire when the stop lands
        if (id === 'w1') return served('FINAL: export leaks other tenants')
        if (id === 'w3') return ends('import skips the owner check')
        return served('going on', [['bash', { command: 'ls' }]])
      },
      kernel: { postSourceLead: l => void leads.push(l) },
    })
    for (const id of ids) f.launch(id)
    await Promise.all(ids.map(id => inFlight[id].promise))
    for (const id of ids) f.pool.stop(id, 'covered')
    answer.resolve()
    await f.pool.drain()
    const reports = await nextReports(f.pool, f.run.signal)
    const summary = (id: string) => reports.find(r => r.workerId === id)?.summary ?? ''
    assert.match(summary('w1'), /^stopped_by_root \(reason: covered\)\nFINAL: export leaks/)
    assert.match(
      summary('w3'),
      /^stopped_by_root \(reason: covered\)\nimport skips the owner check/,
    )
    assert.doesNotMatch(summary('w2'), /going on/)
    assert.deepEqual(leads.map(l => [l.workerId, l.source, l.text]).sort(), [
      ['w1', 'final_reply', 'FINAL: export leaks other tenants'],
      ['w3', 'final_reply', 'import skips the owner check'],
    ])
    const recorded = f.turns
      .filter(t => t.role === 'assistant')
      .map(t => t.content)
      .sort()
    assert.deepEqual(
      recorded,
      ['', 'FINAL: export leaks other tenants'],
      'the blank one is an end_task call',
    )
    assert.equal(f.turns.filter(t => t.role === 'tool').length, 0)
    await f.close()
  })
})

describe('A10-12: a message to a finishing child never vanishes', () => {
  it('is read by one more turn, and the report is what end_task hands over', async () => {
    let turns = 0
    let read = ''
    const f = poolOf({
      complete: req => {
        turns += 1
        if (turns === 1) {
          f.board.postMessage(COORDINATOR_BOARD_ID, 'w1', 'also check DELETE')
          return served('GET leaks')
        }
        read = transcriptOf(req)
        return ends('DELETE is enforced')
      },
    })
    f.launch('w1')
    await f.pool.drain()
    const reports = await nextReports(f.pool, f.run.signal)
    assert.equal(turns, 2)
    assert.match(read, /also check DELETE/)
    assert.equal(reports[0]?.summary, 'DELETE is enforced')
    assert.equal(f.c('worker.messages_undelivered'), undefined)
    await f.close()
  })

  it('is listed undelivered when the child settles without another turn', async () => {
    const started = Promise.withResolvers<void>()
    const f = poolOf({
      complete: req => {
        started.resolve()
        return parked(req)
      },
    })
    f.launch('w1')
    await started.promise
    const { seq } = f.board.postMessage(COORDINATOR_BOARD_ID, 'w1', 'also check DELETE')
    f.pool.stop('w1', 'covered')
    await f.pool.drain()
    const reports = await nextReports(f.pool, f.run.signal)
    assert.ok(reports[0]?.summary.startsWith(`undelivered_messages=#${seq} (no turn of w1`))
    assert.equal(f.c('worker.messages_undelivered'), 1)
    await f.close()
  })
})

describe('A10-13: a parked Root wakes only on what it has not read', () => {
  it('sleeps through a note a Root turn already had in context, and wakes on the next one or a lead', async () => {
    const f = poolOf({ complete: parked })
    const { events } = f.pool
    const read = () => f.board.reads.acknowledge(COORDINATOR_BOARD_ID, f.board.head)
    /** Whether a park started now ends without another event. */
    const wakesAtOnce = async (): Promise<boolean> => {
      const giveUp = new AbortController()
      let released = false
      const park = events
        .parkUntilEvent(giveUp.signal, () => ({
          ...{ activeProvers: 1, liveMaxProvers: 2 },
        }))
        .then(() => void (released = true))
      await new Promise(r => setImmediate(r))
      const woke = released
      giveUp.abort()
      await park
      return woke
    }
    f.launch('w1')
    f.board.postLead('w1', 'w1', 'lead one', { kind: 'model_authored' })
    f.board.postNote('w1', 'note one')
    read()
    assert.equal(await wakesAtOnce(), false)
    assert.deepEqual(events.openLeadsDelta(), { openLeadCount: 1, openLeads: [] }, 'read already')

    f.board.postLead('w1', 'w1', 'lead two', { kind: 'model_authored' })
    assert.equal(await wakesAtOnce(), true, 'an unread lead wakes the Root')
    assert.deepEqual(
      events.openLeadsDelta().openLeads.map(l => l.text),
      ['lead two'],
      'the next push names it until the Root read its board line',
    )
    read()
    assert.equal(await wakesAtOnce(), false)
    f.board.postNote('w1', 'note two')
    assert.equal(await wakesAtOnce(), true)
    read()
    f.board.postSystemAlert('host', '[auth_degraded] alice')
    assert.equal(await wakesAtOnce(), true)
    read()
    f.board.markConfirmed({
      ...{ kind: 'floor', workerId: 'w1', oracle: 'cross_tenant_read', receiptId: 'rcpt-1' },
      ...{ operationKey: 'GET /api/items/:id', origin: null },
    })
    assert.equal(await wakesAtOnce(), true)
    // An exit is delivered by its report alone: reading the board's `stopped` line never consumes it.
    f.pool.stop('w1', 'covered')
    await f.pool.drain()
    read()
    assert.equal((await nextReports(f.pool, f.run.signal)).length, 1)
    await f.close()
  })
})

describe("R4C-02: a prompt that is too large is the failing child's own, never the shared provider's", () => {
  const overflow = () =>
    new ProviderFailureError('prompt too long', { kind: 'context_overflow', status: 400 })
  /** The turn driver's throw for a request over Kovo's size limit (never sent). */
  const oversized = () =>
    exhaustedTurnError(
      'request too large',
      new ProviderFailureError('request too large', { kind: 'request_size_limit' }),
      { kind: 'no_cooling_profile' },
    )
  const unauthorized = () => new ProviderFailureError('bad key', { kind: 'auth', status: 401 })

  /** `w1` throws `failure` on its first turn while `w2`'s first turn is in flight; `w2` answers after `w1` settled. */
  async function failFirstTurn(failure: Error) {
    const failed: unknown[] = []
    const siblingInFlight = Promise.withResolvers<void>()
    const answer = Promise.withResolvers<void>()
    const f = poolOf({
      complete: async req => {
        if (workerOf(req) === 'w1') {
          await siblingInFlight.promise
          throw failure
        }
        siblingInFlight.resolve()
        await Promise.race([answer.promise, parked(req)])
        return ends('w2 finished its check')
      },
      onRunFailed: err => void failed.push(err),
    })
    f.launch('w1')
    f.launch('w2')
    const first = await nextReports(f.pool, f.run.signal)
    answer.resolve()
    await f.pool.drain()
    const rest = await nextReports(f.pool, f.run.signal)
    const reports = new Map([...first, ...rest].map(r => [r.workerId, r]))
    await f.close()
    return { failed, w1: reports.get('w1'), w2: reports.get('w2'), c: f.c }
  }

  for (const [name, failure, summary] of [
    ['overflowing', overflow(), /prompt too long/],
    ['oversized', oversized(), /request too large/],
  ] as const)
    it(`retires the ${name} child alone; its sibling finishes`, async () => {
      const r = await failFirstTurn(failure)
      assert.deepEqual(r.failed, [])
      assert.equal(r.w1?.status, 'failed_isolated')
      assert.match(r.w1?.summary ?? '', summary)
      assert.equal(r.c('worker.failed_isolated.unexpected'), 1)
      assert.equal(r.w2?.status, 'finished')
      assert.equal(r.w2?.summary, 'w2 finished its check')
    })

  for (const [name, failure] of [
    ['an overflow bundled with a 401', new AggregateError([overflow(), unauthorized()])],
    ['an oversized request bundled with a 401', new AggregateError([oversized(), unauthorized()])],
    ['a 401 alone', unauthorized()],
  ] as const)
    it(`still fails the run on ${name}`, async () => {
      const r = await failFirstTurn(failure)
      assert.deepEqual(r.failed, [failure], 'failRun fired exactly once')
      assert.equal(r.w1?.status, 'failed')
      assert.equal(r.w2?.status, 'aborted')
    })
})
