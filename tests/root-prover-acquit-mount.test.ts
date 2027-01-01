/**
 * The Root's raw progress facts, board acquittal soundness and served-mount source routes (Rung 1, `$0`, `<5s`): the real
 * engine, board, `kovo-board` / `kovo-run` builtins and route ledger; only the LLM and the kernel's answers are scripted.
 */
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import type { SynthRequestView } from '../scripts/lib/synth-llm/types.ts'
import { PrefixMonitor } from '../scripts/lib/synth-llm/world-tracker.ts'
import type { ProveOutcomeEvidence } from '../src/server/core/coverage/prove-outcome-classifier.ts'
import type { KovoScanRuntime } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  leadWireAnswerOf,
  type LeadWireRow,
} from '../src/server/engine/coding-swarm/lead-wire-answer.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import type { ObservedProof } from '../src/server/engine/coding-swarm/board-lead-lifecycle.ts'
import { runKovoBoardCommand } from '../src/server/engine/coding-swarm/kovo-board-command.ts'
import { SourceRouteSink } from '../src/server/engine/coding-swarm/source-route-sink.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import type { SwarmLlmResponse } from '../src/server/engine/coding-swarm/worker-loop.ts'
import type { WireAnomalyKind } from '../src/server/engine/coding-swarm/seam-surface-anomaly.ts'
import { operationKey } from './helpers/branded-seams.ts'
import { chaosRuntime } from './helpers/engine-chaos-harness.ts'
import { discoveredRoutes } from './helpers/route-coverage.ts'
import { boardLeadHost, factBoundBoard } from './helpers/swarm-board-test-factory.ts'
import { toCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import { endsByTask } from './helpers/ends-by-task.ts'

const TARGET = 'http://app-a.test'
const ORIGIN = toCanonicalOrigin(TARGET)!
const ROUTE = 'GET /api/bills/:id'

function tmp(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-p46-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

type Call = readonly [name: string, args: object]
const bash = (command: string): Call => ['bash', { command }]
const FINISH: Call = ['finish_scan', { disposition: 'inconclusive', summary: 'done' }]

let callSeq = 0
const reply = (...calls: readonly Call[]): SwarmLlmResponse => ({
  text: calls.length === 0 ? 'covered' : '',
  toolCalls: calls.map(([name, args]) => ({
    id: `call-${++callSeq}`,
    type: 'function',
    function: { name, arguments: JSON.stringify(args) },
  })),
  finishReason: calls.length > 0 ? 'tool_calls' : 'stop',
  model: 'fixture',
  usage: { inputTokens: 100, cachedInputTokens: 0, outputTokens: 10, costUsd: 0 },
})

type Turn = () => SwarmLlmResponse | Promise<SwarmLlmResponse>

/** Run the real engine on scripted sessions; every session's request history is checked for KV-prefix drift. */
async function runEngine(o: {
  readonly runId: string
  readonly root: readonly Turn[]
  readonly child?: readonly Turn[]
  /** Total agents (`1`: a solo Root, which settles its own leads). */
  readonly agents: number
  readonly kernel?: Partial<KovoScanRuntime['kernel']>
}) {
  const monitor = new PrefixMonitor()
  let kvPrefixDriftCount = 0
  let rootMessages: readonly string[] = []
  const { rt, c } = chaosRuntime({
    runId: o.runId,
    target: TARGET,
    ...(o.kernel ? { kernel: o.kernel } : {}),
    llm: endsByTask({
      ...{ model: 'fixture', contextWindow: 200_000, calls: () => 0, spendUsd: () => 0 },
      complete: async req => {
        const { id, turn } = req.conversation!
        const child = id === 'w1'
        const messages = req.messages.map(m => JSON.stringify(m))
        const view = {
          sessionKey: id,
          conversationTurn: turn,
          prefixHeadHash: messages[0]!,
          itemHashes: messages,
        } as Partial<SynthRequestView> as SynthRequestView
        if (monitor.observe(view)) kvPrefixDriftCount += 1
        if (!child) rootMessages = req.messages.map(m => String(m.content ?? ''))
        const step = (child ? o.child : o.root)?.[turn]
        return step ? step() : child ? reply() : reply(FINISH)
      },
    }),
  })
  await codingSwarmEngine.run(rt, {
    target: TARGET,
    budgetUsd: 50,
    concurrencyTopology: { explicitOverride: o.agents },
    signal: AbortSignal.timeout(4_000),
    deadlineMs: undefined,
  })
  return { c, rootText: rootMessages.join('\n'), kvPrefixDriftCount }
}

describe('Root [host progress] raw facts', () => {
  it('renders the area worker coming and going, append-only', async () => {
    const workerHeld = Promise.withResolvers<void>()
    const { rootText, kvPrefixDriftCount } = await runEngine({
      runId: 'p46-root-facts',
      agents: 2,
      root: [
        () => reply(['spawn_worker', { duty: 'prover', area: 'src', brief: 'sweep' }]),
        () => reply(bash('kovo-board fact --basis source_only one')),
        () => {
          workerHeld.resolve()
          return reply()
        },
      ],
      child: [() => workerHeld.promise.then(() => reply()), () => reply()],
    })
    const lines = rootText.split('\n').filter(l => l.startsWith('[host progress]'))
    assert.match(
      lines[0] ?? '',
      / active_children=1 .* anchored_dirs=0\/\S+ .* unsent_operations=0 /,
    )
    const withWorker = lines.findIndex(l => l.includes(' active_children=1 '))
    const workerGone = lines.findLastIndex(l => l.includes(' active_children=0'))
    assert.ok(withWorker >= 0 && workerGone > withWorker, lines.join('\n'))
    assert.equal(kvPrefixDriftCount, 0)
  })
})

const OPEN_REJECT = {
  confirmed: false,
  reasonCode: 'insufficient_evidence',
} as const satisfies ProveOutcomeEvidence

describe('a wire acquittal of a round the kernel left open (real kovo-run --prove --from)', () => {
  it('is refused, and so is a served 200 []; a fresh 403 to another org acquits', async () => {
    let exchange = 0
    const wire = (round: string) =>
      bash(`kovo-board acquit 1 --basis wire --round ${round} the other org reads an empty list`)
    const explore = bash("kovo-run -e \"await kovo.as('bob').fetch('/api/bills/7')\"")
    const { c, rootText } = await runEngine({
      runId: 'p46-wire-acquit',
      agents: 1,
      root: [
        () => reply(bash(`kovo-board lead src --route '${ROUTE}' --oracle cross_tenant_read thin`)),
        () => reply(bash('kovo-board claim 1')),
        () => reply(explore),
        () => reply(bash('kovo-run --prove cross_tenant_read --from r1')),
        () => reply(wire('r1')),
        () => reply(wire('p1')),
        () => reply(explore),
        () => reply(wire('r2')),
        () => reply(explore),
        () => reply(wire('r3')),
      ],
      kernel: {
        runProofScript: async i => ({ ...OPEN_REJECT, oracle: i.oracle, round: 1 }),
        runExploreScript: async () => ({
          ok: true,
          exitCode: 0,
          consoleLines: [],
          notes: [],
          browserExchanges: 0,
          exchanges: [
            {
              exchangeId: `e${++exchange}`,
              persona: exchange === 3 ? 'carol' : 'bob',
              method: 'GET',
              path: '/api/bills/7',
              status: exchange === 3 ? 403 : 200,
              bytes: 2,
              preview: '[]',
              bodyDigest: 'sha256:empty',
              universe: { kind: 'canonical' as const },
              foreignCanaryHits: [],
            },
          ],
        }),
      },
    })
    for (const round of ['r1', 'p1'])
      assert.ok(
        rootText.includes(`the kernel judged the proof on round ${round} and left its claim open`),
        rootText,
      )
    assert.ok(
      rootText.includes(`acquitted #1 for [${ROUTE} cross_tenant_read] on wire evidence`),
      rootText,
    )
    assert.match(rootText, /round r2 drew bob 200 served on .*, which rules nothing out/)
    assert.equal(c('board.wire_acquit_refused'), 3)
    assert.equal(c('board.lead_acquitted_wire'), 1)
  })
})

describe('board acquittals', () => {
  const FILE = 'src/bills.ts'
  function harness(t: TestContext) {
    const repoRoot = tmp(t)
    mkdirSync(join(repoRoot, 'src'))
    writeFileSync(join(repoRoot, FILE), 'if (bill.org !== user.org) throw forbidden()\n')
    const { board } = factBoundBoard()
    const sources = new SourceRouteSink()
    const routeLedger = new RunSurfaceAdapter({
      ledger: new RunSurfaceLedger(),
      target: TARGET,
      counter: () => {},
      personas: [],
      onAnomaly: () => {},
    })
    const plane = { hostDir: join(repoRoot, 'shared'), mountedAt: '/kovo-shared' }
    sources.bind({ repoRoot, plane, routeLedger, spillRouteCoverage: () => {} })
    const rows: LeadWireRow[] = []
    const host = boardLeadHost({
      repoRoot: () => repoRoot,
      readWire: cursor => ({ rows: rows.slice(cursor), cursor: rows.length }),
    })
    const run = (workerId: string, ...argv: string[]) =>
      runKovoBoardCommand(board, workerId, argv, undefined, sources, host)
    const post = (text: string) =>
      run('w1', 'lead', 'src', '--route', ROUTE, '--oracle', 'cross_tenant_read', text)
    const answer = (workerId: string, roundId: string, status = 403) =>
      rows.push({
        ...{ origin: ORIGIN, workerId, roundId, op: ROUTE, path: null, persona: 'bob' },
        ...{
          universe: { kind: 'canonical' },
          answer: leadWireAnswerOf(status),
          attestedOwners: [],
        },
      })
    const wire = (workerId: string, seq: string, round: string) =>
      run(workerId, 'acquit', seq, '--basis', 'wire', '--round', round, 'empty list').exitCode
    const source = (seq: string) => run('w2', 'acquit', seq, '--basis', 'source', 'org check')
    const states = () => board.leads.rows().map(r => r.state.kind)
    return { board, run, post, answer, wire, source, states }
  }

  it('never retire a sibling lead of the same (route, oracle)', t => {
    const h = harness(t)
    for (const text of ['read by id', 'read through the export job']) h.post(text)
    h.run('w2', 'claim', '1')
    h.answer('w2', 'r1')
    assert.equal(h.wire('w2', '1', 'r1'), 0)
    assert.deepEqual(h.states(), ['acquitted', 'open'])
    h.run('w2', 'claim', '2')
    h.answer('w2', 'r2')
    assert.equal(h.wire('w2', '2', 'r2'), 0)
    assert.deepEqual(h.states(), ['acquitted', 'acquitted'])
  })

  it('on wire: only a claim the kernel left open bars the round, whoever proved it', t => {
    const h = harness(t)
    const verdicts: readonly (readonly [string, ObservedProof, 0 | 2])[] = [
      ['r1', OPEN_REJECT, 2],
      ['r2', { confirmed: false, reasonCode: 'probe_empty_data' }, 0],
      ['r3', { confirmed: false, reasonCode: 'probe_not_2xx' }, 0],
      ['r4', { ...OPEN_REJECT, preflightRefused: true }, 0],
    ]
    for (const [i, [round, outcome, exitCode]] of verdicts.entries()) {
      const seq = String(i + 1)
      h.post(`hypothesis ${seq}`)
      h.run('w2', 'claim', seq)
      h.answer('w2', round)
      h.board.leads.observeProof('w3', ['p1', `w2:${round}`], outcome)
      assert.equal(h.wire('w2', seq, round), exitCode, `${round} ${outcome.reasonCode}`)
    }
    assert.deepEqual(h.states(), ['claimed', 'acquitted', 'acquitted', 'acquitted'])
    // The same round number of another worker is another round.
    h.board.leads.observeProof('w3', ['r9'], OPEN_REJECT)
    h.answer('w2', 'r9')
    assert.equal(h.wire('w2', '1', 'r9'), 0)
  })

  it('on source: refused, whatever the wire said', t => {
    const h = harness(t)
    h.post('thin check')
    h.run('w2', 'claim', '1')
    const out = h.source('1')
    assert.equal(out.exitCode, 2)
    assert.match(out.text, /acquit_source_disabled/)
    assert.deepEqual(h.states(), ['claimed'])
  })

  it('on wire, for a lead naming no oracle: only an anomaly that served the claim contests a denial', t => {
    const h = harness(t)
    const postBare = (text: string) => h.run('w1', 'lead', 'src', '--route', ROUTE, text)
    const anomaly = (kind: WireAnomalyKind) =>
      h.board.leads.observeAnomaly({
        ...{ kind, route: operationKey(ROUTE), detail: 'split', exchangeIds: ['x1'] },
        servedBy: { origin: ORIGIN, target: true },
        origin: { kind: 'round', workerId: 'w1', roundId: 'r1' },
      })
    // A denial is what a status split shows, and an unexplored template is a coverage fact.
    for (const kind of ['principal_split', 'authentication_split', 'unexplored_template'] as const)
      anomaly(kind)
    postBare('no owner check')
    h.run('w2', 'claim', '1')
    h.answer('w2', 'r1')
    assert.equal(h.wire('w2', '1', 'r1'), 0)
    anomaly('foreign_canary')
    postBare('second hypothesis')
    h.post('one that names its oracle')
    for (const seq of ['2', '3']) h.run('w2', 'claim', seq)
    h.answer('w2', 'r2')
    const blocked = h.run('w2', ...['acquit', '2', '--basis', 'wire', '--round', 'r2', 'refused'])
    assert.equal(blocked.exitCode, 2)
    assert.match(blocked.text, /already answered anomalously on .* \(foreign_canary exchanges=x1\)/)
    assert.equal(h.wire('w2', '3', 'r2'), 0)
    assert.deepEqual(h.states(), ['acquitted', 'claimed', 'acquitted'])
  })
})

describe('declareSource beside a served base path', () => {
  function harness(t: TestContext) {
    const dir = tmp(t)
    const ledger = new RunSurfaceAdapter({
      ledger: new RunSurfaceLedger(),
      target: TARGET,
      counter: () => {},
      personas: [{ id: 'alice', authenticated: true }],
      onAnomaly: () => {},
    })
    let n = 0
    /** Fold one served OpenAPI document whose default server is `server`. */
    const serve = (server: string, path: string) => {
      const stem = `r${++n}-e1`
      const servers = [{ url: server }]
      const info = { title: 'app-a', version: '1' }
      const body = JSON.stringify({
        openapi: '3.0.3',
        info,
        servers,
        paths: { [path]: { get: {} } },
      })
      const bodyDigest = `digest-${n}`
      writeFileSync(join(dir, `${stem}.body`), body)
      const artifact = `/kovo-scratch/exchanges/${stem}.body`
      ledger.foldServedSpecs({
        exchangesDir: dir,
        plane: join(dir, 'shared'),
        exchanges: [
          {
            ...{ exchangeId: stem, persona: 'alice', method: 'GET', path: '/openapi.json' },
            universe: { kind: 'canonical' as const },
            ...{ status: 200, bytes: body.length, preview: '', bodyDigest, foreignCanaryHits: [] },
            archive: {
              ...{
                origin: new URL(TARGET).origin,
                artifact,
                meta: `${artifact}.meta.json`,
                contentType: 'application/json',
              },
              ...{ bodyBytes: body.length, bodyDigest, bodyTruncated: false },
            },
          },
        ],
      })
    }
    const declare = (method: string, pathTemplate: string) =>
      ledger.declareSource([{ method, pathTemplate }])
    return { ledger, serve, declare }
  }

  it('keeps the source spelling, and lists the served base path as its own fact', t => {
    const { ledger, serve, declare } = harness(t)
    serve('/ctx/api', '/bills/{id}')
    declare('GET', '/bills/:id')
    declare('POST', '/ctx/api/bills')
    assert.deepEqual(discoveredRoutes(ledger), [
      { op: 'GET /ctx/api/bills/:id', sources: ['served_spec'] },
      { op: 'GET /bills/:id', sources: ['source_attested'] },
      { op: 'POST /ctx/api/bills', sources: ['source_attested'] },
    ])
    assert.deepEqual(ledger.coverage().mounts, [
      { kind: 'served_spec', origin: ORIGIN, path: '/ctx/api' },
    ])
  })

  it('lists the mount of a document Phase-0 already folded, and every mount two documents declare', t => {
    const { ledger, serve } = harness(t)
    ledger.seedServedSpecDocuments([{ bodyDigest: 'digest-0', mount: '/ctx' }])
    serve('/other', '/orders')
    assert.deepEqual(
      ledger.coverage().mounts.map(m => m.path),
      ['/ctx', '/other'],
    )
  })
})
