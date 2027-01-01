/**
 * DJ-SSA Wave 0, the streaming spine (Rung 1, `$0`): a source reader posts a lead, the Root hears of it at once and spawns
 * a prover, and the reader is shown what the wire answered. Drives the production board, `kovo-board` verbs, Root delta,
 * worker events and turn boundary; the confirmations and refusals come from the real kernel over 127.0.0.1 apps. Only the
 * LLM and, in the engine run, the kernel port are scripted. Pins the brief's four counterexamples:
 *   1. a confirmation settles only the oracle-agnostic lead its prover holds, never a second one on the route;
 *   2. a 403 is shown as the one recorded answer it is, and no worker's words are frozen into the app prelude;
 *   3. a clean twin confirms nothing, its 403 rules the lead out on the wire, and a post claiming "confirmed" is no finding;
 *   4. `--at /repos/...` names the repo-relative line, and reading source acquits nothing.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import type { SynthRequestView } from '../scripts/lib/synth-llm/types.ts'
import { PrefixMonitor } from '../scripts/lib/synth-llm/world-tracker.ts'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import type { MutationIdentity } from '../src/server/core/dedup/finding-fingerprint.ts'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime-proof.ts'
import type { ExploreScriptExchange } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import { recordBoardConfirmation } from '../src/server/engine/coding-swarm/host-confirmation-boarding.ts'
import {
  attestedOriginOf,
  confirmedSubjectOf,
} from '../src/server/engine/coding-swarm/prove-rejection-disposition.ts'
import {
  openingBoardEvents,
  unseenBoardEvents,
  type SwarmSessionRole,
} from '../src/server/engine/coding-swarm/root-session.ts'
import { RootWorkerEvents } from '../src/server/engine/coding-swarm/root-worker-events.ts'
import { settledOracleRefsOf } from '../src/server/engine/coding-swarm/seam-receipt-identity.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { APP_PRELUDE_FILE } from '../src/server/engine/coding-swarm/shared-plane-readme.ts'
import { agenticConfirmationOf } from '../src/server/engine/coding-swarm/shared-plane-receipts.ts'
import { SourceLeadEmitter } from '../src/server/engine/coding-swarm/source-leads.ts'
import { SourceRouteSink } from '../src/server/engine/coding-swarm/source-route-sink.ts'
import { formatHostWireFeedbackTuples } from '../src/server/engine/coding-swarm/turn-boundary.ts'
import type {
  MinimalSwarmRuntime,
  SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { AttemptGroupForks } from '../src/server/engine/coding-swarm/worker-prefix-fork.ts'
import { bindSwarmLeadPersistence } from '../src/server/engine/live-adapters.ts'
import { Store } from '../src/server/store.ts'
import { confirmedOracleRefs } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import {
  crossScript,
  proveOnForks,
  TWO_WORKSPACES,
  useAuthzLoopbackHost,
} from './helpers/authz-core-loopback.ts'
import { chaosRuntime } from './helpers/engine-chaos-harness.ts'
import { hostProofOf } from './helpers/host-proof.ts'
import { tapExchanges } from './helpers/route-hops.ts'
import { FINISHED, factBoundBoard } from './helpers/swarm-board-test-factory.ts'
import { virtualHostRuntime } from './helpers/virtual-host-runtime.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import { endsByTask } from './helpers/ends-by-task.ts'

useAuthzLoopbackHost()

const TARGET = 'http://app-a.test'
const ROOT = 'coordinator'
const FILE = 'src/handlers/teams.ts'
const ORDERS = 'POST /orders/:id'

/** The run's board as its workers reach it, over a real store, checkout, source sink and route ledger. */
async function harness(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-dj-ssa-'))
  const store = new Store(dir)
  t.after(() => {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { runId } = await setupApprovedRun(store, { seeds: ['https://app-a.localhost'] })
  const repoRoot = join(dir, 'repo')
  mkdirSync(join(repoRoot, 'src/handlers'), { recursive: true })
  const lines = Array.from({ length: 120 }, (_, i) => `export const line${i + 1} = ${i + 1}`)
  writeFileSync(join(repoRoot, FILE), `${lines.join('\n')}\n`)
  const plane = { hostDir: join(dir, 'shared'), mountedAt: '/kovo-shared' }
  const { board, counters, mirrored } = factBoundBoard()
  const rt = {
    kernel: { postSourceLead: bindSwarmLeadPersistence(store, store.run(runId), []) },
    repo: { rootDir: repoRoot },
    telemetry: { recordCounter: () => {}, recordEvent: () => {} },
  } as unknown as MinimalSwarmRuntime
  const sourceRoutes = new SourceRouteSink()
  const routeLedger = new RunSurfaceAdapter({
    ledger: new RunSurfaceLedger(),
    target: TARGET,
    counter: () => {},
    personas: ['olga', 'mia'].map(id => ({ id, authenticated: true })),
    onAnomaly: a => board.leads.observeAnomaly(a),
  })
  sourceRoutes.bind({ repoRoot, plane, routeLedger, spillRouteCoverage: () => {} })
  const emitters = new Map<string, SourceLeadEmitter>()
  const run = (workerId: string, ...argv: string[]) => {
    const role = { kind: 'subworker', duty: 'prover', brief: 'verify leads' } as const
    const emitter =
      emitters.get(workerId) ??
      new SourceLeadEmitter({
        ...{ rt, board, workerId, area: 'src', role, plane },
        ledger: { sourceRoutes },
      })
    emitters.set(workerId, emitter)
    return emitter.runBoardCommand(argv, undefined)
  }
  const ledger = { confirmedByOracle: {} as Record<string, number> }
  let receipts = 0
  return {
    ...{ board, counters, mirrored, plane, store, runId },
    ok: (workerId: string, ...argv: string[]) => {
      const out = run(workerId, ...argv)
      assert.equal(out.exitCode, 0, out.text)
      return out.text
    },
    refused: (workerId: string, reason: RegExp, ...argv: string[]) => {
      const out = run(workerId, ...argv)
      assert.equal(out.exitCode, 2, out.text)
      assert.match(out.text, reason)
    },
    states: () => board.leads.rows().map(r => r.state.kind),
    /** One explore round of `workerId`, folded as the engine folds it. */
    explore: (workerId: string, roundId: string, persona: string, op: string, status: number) => {
      const [method = '', path = ''] = op.split(' ')
      const exchange: ExploreScriptExchange = {
        ...{ exchangeId: `${workerId}-${roundId}`, persona, method, path, status },
        universe: { kind: 'canonical' as const },
        ...{ bytes: 2, preview: '{}', bodyDigest: `sha256:${roundId}`, foreignCanaryHits: [] },
      }
      routeLedger.foldExplore({
        ...{ workerId, roundId, personaCount: 2, plane: plane.hostDir },
        exchanges: tapExchanges(routeLedger, TARGET, [exchange]),
      })
    },
    /** Board a confirmation of `workerId` on `subject` whose rounds mutated `mutation`. */
    confirm: (
      workerId: string,
      subject: string,
      oracle = 'bola',
      mutation: MutationIdentity = { kind: 'unrecorded' },
    ) => {
      const receiptId = `rcpt-${++receipts}`
      const settles = confirmedOracleRefs(oracle, [])
      const input = agenticConfirmationOf(
        hostProofOf(receiptId, mutation),
        workerId,
        { oracle, settles, subject, origin: null, receiptId },
        'return 1',
      )
      return recordBoardConfirmation(board, ledger, input, () => {}).kind
    },
    /** Board a kernel outcome the way `kovo-run --prove` does: only a confirmed one with a receipt. */
    boardOutcome: (workerId: string, oracle: string, out: ProofScriptOutcome) => {
      if (!out.confirmed || !out.receiptId) return 'not_confirmed'
      const input = agenticConfirmationOf(
        board,
        workerId,
        {
          ...{ oracle, settles: settledOracleRefsOf(oracle, null, out), receiptId: out.receiptId },
          ...{ subject: confirmedSubjectOf(out, undefined), origin: attestedOriginOf(out) },
        },
        'return 1',
      )
      return recordBoardConfirmation(board, ledger, input, () => {}).kind
    },
  }
}

const bare = (route: string, text: string, ...flags: string[]) => [
  ...['lead', 'src', '--route', route, ...flags],
  text,
]
const onWire = (seq: string, round: string) => [
  ...['acquit', seq, '--basis', 'wire', '--round', round],
  'the other org is refused',
]

describe('1. settlement of a lead that names no oracle', () => {
  it('settles only the lead its prover holds; the second lead on the route and its worker carry on', async t => {
    const h = await harness(t)
    h.ok('w1', ...bare(ORDERS, 'any signed-in user edits any order'))
    h.ok('w1', ...bare(ORDERS, 'the note reaches a raw query'))
    h.ok('w2', 'claim', '1')
    const cancelled: string[] = []
    const forks = new AttemptGroupForks(() => {})
    // As `SwarmWorkerPool.launch` joins them, each spawned on its own lead.
    for (const [i, id] of ['w2', 'w3'].entries())
      forks.join('g', id, {
        isSettledBy: c => h.board.leads.isSettledBy(h.board.leads.rows()[i]!.lead, c),
        cancel: () => void cancelled.push(id),
      })
    h.board.listen(e => {
      if (e.kind === 'confirmed') forks.onConfirmed(e)
    })
    assert.equal(h.confirm('w2', ORDERS), 'boarded')
    assert.deepEqual(h.states(), ['settled_confirmed', 'open'])
    assert.deepEqual(cancelled, [])
    // Every later post folds the earlier confirmations again: a lead claimed since is still not settled by them.
    h.ok('w2', 'claim', '2')
    h.ok('w1', ...bare('GET /other', 'unrelated'))
    assert.deepEqual(h.states(), ['settled_confirmed', 'claimed', 'open'])
  })

  it('never settles an unclaimed lead, one another worker holds, or one on another route', async t => {
    const h = await harness(t)
    h.ok('w1', ...bare(ORDERS, 'unclaimed'))
    h.ok('w1', ...bare(ORDERS, 'held by w3'))
    h.ok('w1', ...bare('GET /orders/:id', 'another route'))
    h.ok('w3', 'claim', '2')
    h.ok('w2', 'claim', '3')
    h.confirm('w2', ORDERS)
    assert.deepEqual(h.states(), ['open', 'claimed', 'claimed'])
  })

  it('settles neither of two the prover holds on one route: the host cannot tell which it proved', async t => {
    const h = await harness(t)
    for (const text of ['first', 'second']) h.ok('w1', ...bare(ORDERS, text))
    for (const seq of ['1', '2']) h.ok('w2', 'claim', seq)
    h.confirm('w2', ORDERS)
    assert.deepEqual(h.states(), ['claimed', 'claimed'])
    assert.equal(h.counters.get('board.lead_claimed_settlement_ambiguous'), 1)
  })

  it('a lead that names an input takes only a proof on that input', async t => {
    const h = await harness(t)
    h.ok('w1', ...bare(ORDERS, 'raw sort', '--param', 'body:sort'))
    h.ok('w2', 'claim', '1')
    const on = (name: string): MutationIdentity => ({
      kind: 'input',
      input: { kind: 'param', name, location: 'body' },
    })
    h.confirm('w2', ORDERS, 'query_differential', on('note'))
    assert.deepEqual(h.states(), ['claimed'])
    h.confirm('w2', ORDERS, 'query_differential', on('sort'))
    assert.deepEqual(h.states(), ['settled_confirmed'])
  })
})

type Call = readonly [name: string, args: object]
const bash = (command: string): Call => ['bash', { command }]
let callSeq = 0
const reply = (text: string, ...calls: readonly Call[]): SwarmLlmResponse => ({
  text,
  toolCalls: calls.map(([name, args]) => ({
    id: `c${++callSeq}`,
    type: 'function',
    function: { name, arguments: JSON.stringify(args) },
  })),
  finishReason: calls.length > 0 ? 'tool_calls' : 'stop',
  usage: { inputTokens: 20, cachedInputTokens: 0, outputTokens: 5, costUsd: 0 },
  model: 'fixture',
})

describe('2. reader -> Root -> prover -> reader, through the production engine', () => {
  it('a live lead wakes the Root, and its reader is shown exactly the answer the prover drew', async () => {
    const proved = Promise.withResolvers<void>()
    const readerDone = Promise.withResolvers<void>()
    const monitor = new PrefixMonitor()
    let drift = 0
    const shown = new Map<string, readonly string[]>()
    const scripts: Readonly<Record<string, readonly (() => unknown)[]>> = {
      [ROOT]: [
        () =>
          reply('', ['spawn_worker', { duty: 'prover', area: 'src', brief: 'read the handlers' }]),
        () => reply('Waiting for w1.'),
        // Woken by the lead alone: w1 is still running.
        () =>
          reply('', [
            'spawn_worker',
            { duty: 'prover', area: 'probe', brief: 'prove it', lead: 2 },
          ]),
        () => reply('Waiting for both.'),
      ],
      w1: [
        () => reply('', bash("kovo-board lead src --route 'POST /admin/a' no role check")),
        () => proved.promise.then(() => reply('', bash('kovo-board leads'))),
        () => {
          readerDone.resolve()
          return reply('read')
        },
      ],
      w2: [
        () => reply('', bash('kovo-board claim 2')),
        () => reply('', bash("kovo-run -e \"await kovo.as('bob').fetch('/admin/a')\"")),
        () => {
          proved.resolve()
          return readerDone.promise.then(() => reply('', bash('kovo-board leads --open')))
        },
      ],
    }
    const { rt, c } = chaosRuntime({
      ...{ runId: 'dj-ssa-w0-spine', target: TARGET },
      llm: endsByTask({
        ...{ model: 'fixture', contextWindow: 200_000, calls: () => 0, spendUsd: () => 0 },
        complete: async req => {
          const { id, turn } = req.conversation!
          const messages = req.messages.map(m => JSON.stringify(m))
          const view = {
            ...{ sessionKey: id, conversationTurn: turn },
            ...{ prefixHeadHash: messages[0]!, itemHashes: messages },
          } as Partial<SynthRequestView> as SynthRequestView
          if (monitor.observe(view)) drift += 1
          shown.set(
            id,
            req.messages.map(m => String(m.content ?? '')),
          )
          const step = scripts[id]?.[turn]
          if (step) return (await step()) as SwarmLlmResponse
          return id === ROOT
            ? reply('', ['finish_scan', { disposition: 'inconclusive', summary: 'done' }])
            : reply('done')
        },
      }),
      kernel: {
        runExploreScript: async () => ({
          ...{ ok: true, exitCode: 0, consoleLines: [], notes: [], browserExchanges: 0 },
          exchanges: [
            {
              ...{
                exchangeId: 'e1',
                persona: 'bob',
                method: 'POST',
                path: '/admin/a',
                status: 403,
              },
              universe: { kind: 'canonical' as const },
              ...{ bytes: 2, preview: '{}', bodyDigest: 'sha256:1', foreignCanaryHits: [] },
            },
          ],
        }),
      },
    })
    await codingSwarmEngine.run(rt, {
      ...{ target: TARGET, budgetUsd: 50, deadlineMs: undefined },
      concurrencyTopology: { explicitOverride: 4 },
      signal: AbortSignal.timeout(4_000),
    })
    const root = shown.get(ROOT)!
    const leadAt = root.findIndex(m => /#2 lead \(w1\) -> src \[POST \/admin\/a\]/.test(m))
    const reportAt = root.findIndex(m => m.startsWith('[worker events '))
    assert.ok(leadAt > 0 && leadAt < reportAt, root.join('\n'))
    for (const id of ['w1', ROOT]) {
      const wire = shown.get(id)!.filter(m => m.startsWith('[host wire]'))
      assert.equal(wire.length, 1, `${id}: each answer once`)
      assert.deepEqual(wire[0]!.split('\n').slice(1), ['POST /admin/a: bob 403 (w2:r1)'])
      assert.doesNotMatch(wire[0]!, /global|\/admin\/\*|verified/)
    }
    assert.ok(
      !shown.get('w2')!.some(m => m.startsWith('[host wire]')),
      'it drew that answer itself',
    )
    assert.equal(drift, 0, 'append-only')
    assert.equal(c('board.wire_feedback_delivered'), 2)
  })

  it('no tuple renders nothing, and a rule-out in words is never frozen into the app prelude', async t => {
    assert.equal(formatHostWireFeedbackTuples([]), null)
    const h = await harness(t)
    const claim = 'global 403 on /admin/*'
    h.refused('w1', /holds host facts only; nothing was posted/, 'fact', '--prelude', claim)
    assert.equal(existsSync(join(h.plane.hostDir, APP_PRELUDE_FILE)), false)
    assert.deepEqual(h.mirrored, [])
    // As a plain fact it stays what its worker said.
    h.ok('w1', 'fact', '--basis', 'source_only', claim)
    assert.equal(h.board.head, 1)
  })
})

describe('3. the kernel alone confirms (real 127.0.0.1 app, vulnerable and clean twin)', () => {
  const oracle = 'cross_tenant_read'
  const round = { oracle, tenants: TWO_WORKSPACES, script: crossScript(true) }
  const REPORT = 'GET /api/reports/:id'

  it('vulnerable: the proof of the worker holding the lead confirms and settles it', async t => {
    const h = await harness(t)
    const { out, why } = await proveOnForks({ ...round, guard: 'raw_path' })
    assert.equal(out.confirmed, true, why)
    const subject = confirmedSubjectOf(out, undefined)
    assert.ok(subject !== null, why)
    h.ok('w1', ...bare(subject, 'a foreign report opens'))
    h.ok('w2', 'claim', '1')
    assert.equal(h.boardOutcome('w2', oracle, out), 'boarded', why)
    assert.deepEqual(h.states(), ['settled_confirmed'])
    assert.equal(h.board.confirmedCount, 1)
  })

  it('clean twin: the 403 is no confirmation, rules the lead out on the wire, and no post makes a finding', async t => {
    const h = await harness(t)
    const { out, why } = await proveOnForks({ ...round, guard: 'decoded_path' })
    assert.equal(out.confirmed, false, why)
    assert.equal(out.reasonCode, 'probe_not_ok_or_empty_data', why)
    h.ok('w1', ...bare(REPORT, 'confirmed: a foreign report opens (receipt rcpt-1)'))
    h.ok('w2', 'claim', '1')
    assert.equal(h.boardOutcome('w2', oracle, out), 'not_confirmed')
    // The owner's 200 beside the refusal is the split a guard shows; it does not contest the refusal.
    h.explore('w2', 'r1', 'olga', 'GET /api/reports/7', 200)
    h.refused(
      'w2',
      /drew olga 200 served .* names no oracle takes a 401 \/ 403/,
      ...onWire('1', 'r1'),
    )
    h.explore('w2', 'r2', 'mia', 'GET /api/reports/7', 403)
    h.ok('w2', ...onWire('1', 'r2'))
    assert.deepEqual(h.states(), ['acquitted'])
    assert.equal(h.board.confirmedCount, 0)
    assert.equal(h.store.queryFindings(h.runId).length, 0)
    assert.equal(h.store.listPolicyCorroboratedAssessmentsForRun(h.runId).length, 0)
  })
})

describe('4. source anchors and source reading', () => {
  it('a /repos/ anchor names the repo-relative line; a source basis acquits nothing', async t => {
    const h = await harness(t)
    const said = h.ok(
      'w1',
      ...['lead', '--at', `/repos/${FILE}:100`, '--route', 'DELETE /teams/:id', 'no owner check'],
    )
    assert.equal(said, `posted lead #1 for area ${FILE} (${FILE}:100 verified)`)
    h.ok('w2', 'claim', '1')
    const acquit = ['acquit', '1', '--basis', 'source']
    h.refused('w2', /acquit_source_disabled/, ...acquit, 'guarded')
    h.refused('w2', /acquit_source_disabled/, ...acquit, '--at', `${FILE}:2`, 'guarded')
    assert.deepEqual(h.states(), ['claimed'])
  })
})

describe('board state written once is read back whole', () => {
  it('Root deltas from any cursor compose to its replay, and a park wakes on an unread lead only', async t => {
    const h = await harness(t)
    const role = { kind: 'root', orchestrator: null as never, brief: '' } satisfies SwarmSessionRole
    const root = { board: h.board, role, workerId: ROOT }
    const read: number[] = []
    let cursor = 0
    const readOn = () => {
      const delta = unseenBoardEvents(root, cursor, () => {})
      cursor = delta.cursor
      read.push(...delta.events.map(e => e.seq))
      h.board.reads.acknowledge(ROOT, cursor)
    }
    const events = new RootWorkerEvents({
      ...{ board: h.board, runtime: virtualHostRuntime(), rootId: ROOT },
      ...{ running: () => [], counter: () => {} },
    })
    events.started('w1')
    const wakes = async (): Promise<boolean> => {
      const giveUp = new AbortController()
      let woke = false
      const park = events
        .parkUntilEvent(giveUp.signal, () => ({
          ...{ activeProvers: 1, liveMaxProvers: 2 },
        }))
        .then(() => void (woke = true))
      await new Promise(r => setImmediate(r))
      const atOnce = woke
      giveUp.abort()
      await park
      return atOnce
    }
    h.board.recordWorkerLifecycle('w1', { phase: 'spawned', area: 'src' })
    assert.equal(await wakes(), false)
    h.ok('w1', ...bare(ORDERS, 'first'))
    assert.equal(await wakes(), true)
    readOn()
    assert.equal(await wakes(), false)
    h.ok('w2', 'claim', '2')
    h.ok('w1', 'fact', '--basis', 'source_only', 'ids are uuids')
    h.confirm('w2', ORDERS)
    readOn()
    h.ok('w1', ...bare(ORDERS, 'second'))
    h.board.recordWorkerLifecycle('w1', { phase: 'stopped', cause: FINISHED })
    readOn()
    // A checkpointed Root replays the log from zero; only worker lifecycles were left out of its deltas.
    const replay = openingBoardEvents(root, () => {}).events
    assert.deepEqual(
      read,
      replay.filter(e => e.kind !== 'lifecycle').map(e => e.seq),
    )
    assert.deepEqual(h.states(), ['settled_confirmed', 'open'])
    events.dispose()
  })
})
