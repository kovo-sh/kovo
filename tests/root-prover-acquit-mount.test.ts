/**
 * The Root's raw progress facts, board acquittal soundness and served-mount source routes (Rung 1, `$0`, `<5s`): the real
 * engine, board, `kovo-board` / `kovo-run` builtins and route ledger; only the LLM and the kernel's answers are scripted.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import type { SynthRequestView } from '../scripts/lib/synth-llm/types.ts'
import { PrefixMonitor } from '../scripts/lib/synth-llm/world-tracker.ts'
import { HostCoverageLedger } from '../src/server/core/coverage/host-coverage-ledger.ts'
import type { ProveOutcomeEvidence } from '../src/server/core/coverage/prove-outcome-classifier.ts'
import { NO_AUTO_SETTLE } from '../src/server/core/ports/explore-auto-settle.ts'
import type { KovoScanRuntime } from '../src/server/core/ports/kovo-scan-runtime.ts'
import type { LeadWireRow } from '../src/server/engine/coding-swarm/board-lead-lifecycle.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import { runKovoBoardCommand } from '../src/server/engine/coding-swarm/kovo-board-command.ts'
import { SourceRouteSink } from '../src/server/engine/coding-swarm/source-route-sink.ts'
import { SwarmRouteLedger } from '../src/server/engine/coding-swarm/swarm-route-ledger.ts'
import type { SwarmLlmResponse } from '../src/server/engine/coding-swarm/worker-loop.ts'
import { chaosRuntime } from './helpers/engine-chaos-harness.ts'
import { discoveredOps } from './helpers/route-coverage.ts'
import { tappedHop } from './helpers/route-hops.ts'
import { boardLeadHost, factBoundBoard } from './helpers/swarm-board-test-factory.ts'

const TARGET = 'http://app-a.test'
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
  readonly coverage?: HostCoverageLedger
  readonly kernel?: Partial<KovoScanRuntime['kernel']>
}) {
  const monitor = new PrefixMonitor()
  let kvPrefixDriftCount = 0
  let rootMessages: readonly string[] = []
  const { coverage } = o
  const { rt, c } = chaosRuntime({
    runId: o.runId,
    target: TARGET,
    ...(coverage ? { getCoverageSummary: () => coverage.exportSummary() } : {}),
    ...(o.kernel ? { kernel: o.kernel } : {}),
    llm: {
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
    },
  })
  await codingSwarmEngine.run(rt, {
    target: TARGET,
    budgetUsd: 50,
    concurrencyTopology: { explicitOverride: 2 },
    signal: AbortSignal.timeout(4_000),
  })
  return { c, rootText: rootMessages.join('\n'), kvPrefixDriftCount }
}

describe('Root [host progress] raw facts', () => {
  it('renders active_provers=0 and delta unread_dirs while a finder runs, append-only', async () => {
    const coverage = new HostCoverageLedger({
      actors: [{ role: 'member', authenticated: true }],
      oracleFamiliesFor: () => ['cross_tenant_read'],
      whiteBox: true,
    })
    coverage.seedSourceModules(
      ['src/billing/pay.ts', 'src/exports/csv.ts', 'src/web/page.ts'].map(rel => ({
        rel,
        ext: '.ts',
      })),
    )
    const finderHeld = Promise.withResolvers<void>()
    const { c, rootText, kvPrefixDriftCount } = await runEngine({
      runId: 'p46-root-facts',
      coverage,
      root: [
        () => reply(['spawn_worker', { area: 'src', brief: 'sweep' }]),
        () => {
          coverage.recordSourceInspection('src/billing/pay.ts')
          return reply(bash('kovo-board note one'))
        },
        () => reply(bash('kovo-board note two')),
        () => {
          finderHeld.resolve()
          return reply(['wait_for_workers', {}])
        },
      ],
      child: [() => finderHeld.promise.then(() => reply()), () => reply()],
    })
    const lines = rootText.split('\n').filter(l => l.startsWith('[host progress]'))
    assert.match(lines[0] ?? '', / active_provers=0 /)
    const withFinder = lines.findIndex(l => l.includes(' active_finders=1 '))
    const read = lines.findIndex(l => l.includes('unread_dirs=2/3 (read since: src/billing/)'))
    const finderGone = lines.findIndex(l => l.includes('active_finders=none'))
    assert.ok(withFinder >= 0 && read >= withFinder && finderGone > read, lines.join('\n'))
    assert.deepEqual(
      lines.flatMap(l => / · (unread_dirs=.*)$/.exec(l)?.[1] ?? []),
      [
        'unread_dirs=3/3: src/billing/, src/exports/, src/web/',
        'unread_dirs=2/3 (read since: src/billing/)',
      ],
      'an unchanged list is not repeated',
    )
    assert.equal(c('root.unread_dirs_injected'), 2)
    assert.equal(kvPrefixDriftCount, 0)
  })
})

const OPEN_REJECT = {
  confirmed: false,
  reasonCode: 'insufficient_evidence',
} as const satisfies ProveOutcomeEvidence

describe('a wire acquittal of a round the kernel left open (real kovo-run --prove --from)', () => {
  it('is refused; a fresh 200 [] negative control acquits', async () => {
    let exchange = 0
    const wire = (round: string) =>
      bash(`kovo-board acquit 1 --basis wire --round ${round} the other org reads an empty list`)
    const explore = bash("kovo-run -e \"await kovo.as('bob').fetch('/api/bills/7')\"")
    const { c, rootText } = await runEngine({
      runId: 'p46-wire-acquit',
      root: [
        () => reply(bash(`kovo-board lead src --route '${ROUTE}' --oracle cross_tenant_read thin`)),
        () => reply(bash('kovo-board claim 1')),
        () => reply(explore),
        () => reply(bash('kovo-run --prove cross_tenant_read --from r1')),
        () => reply(wire('r1')),
        () => reply(wire('p1')),
        () => reply(explore),
        () => reply(wire('r2')),
      ],
      kernel: {
        runProofScript: async i => ({ ...OPEN_REJECT, oracle: i.oracle, round: 1 }),
        runExploreScript: async () => ({
          ok: true,
          exitCode: 0,
          consoleLines: [],
          notes: [],
          browserExchanges: 0,
          autoSettle: NO_AUTO_SETTLE,
          exchanges: [
            {
              exchangeId: `e${++exchange}`,
              persona: 'bob',
              method: 'GET',
              path: '/api/bills/7',
              status: 200,
              bytes: 2,
              preview: '[]',
              bodyDigest: 'sha256:empty',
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
    assert.equal(c('board.wire_acquit_refused'), 2)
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
    const routeLedger = new SwarmRouteLedger({
      target: TARGET,
      counter: () => {},
      personas: [],
      onAnomaly: () => {},
    })
    const plane = { hostDir: join(repoRoot, 'shared'), mountedAt: '/kovo-shared' }
    sources.bind({ repoRoot, plane, routeLedger })
    const rows: LeadWireRow[] = []
    const host = boardLeadHost({
      repoRoot: () => repoRoot,
      readWire: cursor => ({ rows: rows.slice(cursor), cursor: rows.length }),
    })
    const run = (workerId: string, ...argv: string[]) =>
      runKovoBoardCommand(board, workerId, argv, undefined, sources, host)
    const post = (text: string) =>
      run('w1', 'lead', 'src', '--route', ROUTE, '--oracle', 'cross_tenant_read', text)
    const answer = (workerId: string, roundId: string, status = 200) =>
      rows.push({ workerId, roundId, op: ROUTE, persona: 'bob', status })
    const wire = (workerId: string, seq: string, round: string) =>
      run(workerId, 'acquit', seq, '--basis', 'wire', '--round', round, 'empty list').exitCode
    const source = (seq: string) =>
      run('w2', 'acquit', seq, '--basis', 'source', '--at', `${FILE}:1`, 'org check')
    const states = () => board.leads.rows().map(r => r.state.kind)
    return { board, run, post, answer, wire, source, states }
  }

  it('never retire a sibling lead of the same (route, oracle)', t => {
    const h = harness(t)
    for (const text of ['read by id', 'read through the export job']) h.post(text)
    h.run('w2', 'claim', '1')
    assert.equal(h.source('1').exitCode, 0)
    assert.deepEqual(h.states(), ['acquitted', 'open'])
    h.run('w2', 'claim', '2')
    h.answer('w2', 'r1')
    assert.equal(h.wire('w2', '2', 'r1'), 0)
    assert.deepEqual(h.states(), ['acquitted', 'acquitted'])
  })

  it('on wire: only a claim the kernel left open bars the round, whoever proved it', t => {
    const h = harness(t)
    const verdicts: readonly (readonly [string, ProveOutcomeEvidence, 0 | 2])[] = [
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

  it('on source: a rejected proof does not block it, a standing wire anomaly does', t => {
    const h = harness(t)
    h.post('thin check')
    h.run('w2', 'claim', '1')
    h.board.leads.observeProof('w2', ['r1'], OPEN_REJECT)
    assert.equal(h.source('1').exitCode, 0)
    h.post('second hypothesis')
    h.run('w2', 'claim', '2')
    h.post('host fact')
    h.board.leads.bindWireFact(3, 'principal_split')
    const blocked = h.source('2')
    assert.equal(blocked.exitCode, 2)
    assert.match(blocked.text, /already answered anomalously on .* \(lead #3\)/)
  })
})

describe('declareSource under the served base prefix', () => {
  function harness(t: TestContext) {
    const dir = tmp(t)
    const ledger = new SwarmRouteLedger({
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

  it('mounts a source path, folds it onto the served operation and never doubles the prefix', t => {
    const { ledger, serve, declare } = harness(t)
    serve('/ctx/api', '/bills/{id}')
    declare('GET', '/bills/:id')
    declare('DELETE', '/bills/:id')
    declare('POST', '/ctx/api/bills')
    assert.deepEqual(ledger.coverage().discoveredRoutes, [
      { op: 'GET /ctx/api/bills/:id', origin: 'served_spec' },
      { op: 'DELETE /ctx/api/bills/:id', origin: 'source_attested' },
      { op: 'POST /ctx/api/bills', origin: 'source_attested' },
    ])
  })

  it('reads the mount of a document Phase-0 already folded', t => {
    const { ledger, declare } = harness(t)
    ledger.seedServedSpecDocuments([{ bodyDigest: 'digest-0', mount: '/ctx' }])
    declare('GET', '/bills')
    assert.deepEqual(discoveredOps(ledger), ['GET /ctx/bills'])
  })

  it('keeps the source spelling without one served mount, and of a path that answers live', t => {
    const h = harness(t)
    h.declare('GET', '/early')
    h.serve('/ctx', '/bills')
    const live = { exchangeId: 'x1', persona: 'alice', url: `${TARGET}/health`, status: 200 }
    h.ledger.recordHop(tappedHop(live))
    h.ledger.recordHop(
      tappedHop({ ...live, exchangeId: 'x2', url: `${TARGET}/users`, status: 404 }),
    )
    h.declare('GET', '/health')
    h.declare('GET', '/users')
    h.serve('/other', '/orders')
    h.declare('GET', '/late')
    assert.deepEqual(discoveredOps(h.ledger), [
      'GET /early',
      'GET /ctx/bills',
      'GET /health',
      'GET /ctx/users',
      'GET /other/orders',
      'GET /late',
    ])
  })
})
