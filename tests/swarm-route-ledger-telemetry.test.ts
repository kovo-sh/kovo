/**
 * Link 3 (Rung 1, hermetic, `$0`, < 5s): the swarm route ledger and the Root's repeat telemetry over the real modules
 * (only the LLM provider and the loopback target are fixtures):
 *
 *   (a) declared spellings and refused sends are listed side by side, never joined;
 *   (b) a repeated send is never blocked, and a direct host send is a sighting;
 *   (d) an unchanged Root footer segment is elided from the delta, a cleared one reads `none` once;
 *   (e) a browser `unexplored_template` anomaly is handed off once; a Root-only lead is spawnable on any area;
 *   (f) a child reads a lead or confirmation that landed during its last reply before it exits.
 */
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'

import type { ExploreScriptExchange } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { foldExploreRound } from '../src/server/engine/coding-swarm/kovo-run-diff.ts'
import { RefusedWriteFrontier } from '../src/server/engine/coding-swarm/refused-write-lead.ts'
import {
  FRESH_ROOT_FOOTER,
  renderRootFooterDelta,
  type RootFooterSegment,
} from '../src/server/engine/coding-swarm/root-finish-telemetry.ts'
import { parseSpawnFocus } from '../src/server/engine/coding-swarm/root-spawn-focus.ts'
import {
  SwarmBoard,
  UNANCHORED_LEAD,
  WHOLE_TARGET_LEASE_AREA,
} from '../src/server/engine/coding-swarm/swarm-board.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import type { WireAnomaly } from '../src/server/engine/coding-swarm/seam-surface-anomaly.ts'
import { SwarmWorkerPool } from '../src/server/engine/coding-swarm/swarm-worker-loop.ts'
import {
  createSwarmRunLedger,
  type SwarmLlmPort,
  type SwarmLlmRequest,
  type SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { chaosRuntime } from './helpers/engine-chaos-harness.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { tapExchanges } from './helpers/route-hops.ts'
import { discoveredRoutes, liveRoutes, sentRoutes } from './helpers/route-coverage.ts'
import { UNMETERED_OUTAGE } from './helpers/outage-account.ts'
import { nextReports } from './helpers/worker-events.ts'

const TARGET = 'http://app-a.test'
const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})
const tempDir = (): string => {
  const d = mkdtempSync(join(tmpdir(), 'kovo-link3-'))
  dirs.push(d)
  return d
}

const PERSONAS = [
  { id: 'alice', authenticated: true, tenant: 't1', role: 'member' },
  { id: 'bob', authenticated: true, tenant: 't2', role: 'member' },
]

let seq = 0
const ex = (
  persona: string,
  method: string,
  path: string,
  status: number,
): ExploreScriptExchange => ({
  exchangeId: `x${(seq += 1)}`,
  persona,
  method,
  path,
  status,
  bytes: 2,
  preview: '{}',
  bodyDigest: `sha256:${seq}`,
  universe: { kind: 'canonical' as const },
  foreignCanaryHits: [],
})

function harness(
  onAnomaly: ConstructorParameters<typeof RunSurfaceAdapter>[0]['onAnomaly'] = () => {},
  target = TARGET,
) {
  const ledger = new RunSurfaceAdapter({
    ledger: new RunSurfaceLedger(),
    target,
    counter: () => {},
    personas: PERSONAS,
    onAnomaly,
  })
  const dir = tempDir()
  /** One finished explore round through the engine's fold; returns its `[rN facts]` footer. */
  const round = (runTag: string, exchanges: ExploreScriptExchange[]): string => {
    const out = foldExploreRound({
      landings: [],
      ledger,
      input: {
        script: '',
        archive: { scratchDir: dir, shared: { dir, containerDir: '/kovo-shared' }, runTag },
      },
      outcome: {
        ok: true,
        exitCode: 0,
        consoleLines: [],
        notes: [],
        exchanges,
        browserExchanges: 0,
      },
      personas: PERSONAS,
      sessionWorkerId: 'w1',
      counter: () => {},
    })
    assert.deepEqual(out.exchanges, exchanges, 'a repeat never blocks or drops an exchange')
    return out.notes.find(n => n.label === 'host.round_facts')?.detail ?? ''
  }
  return { ledger, round, dir }
}

const declared = (method: string, pathTemplate: string) => ({ method, pathTemplate })

describe('(a) refused writes stay listed', () => {
  test('a refused write under a mount leaves the mount-less declared spellings verbatim', () => {
    const { ledger, round } = harness()
    const spec = [declared('GET', '/a'), declared('POST', '/a')]
    ledger.seedDeclaredRoutes(spec)
    round('r1', [ex('alice', 'GET', '/ctx/a', 200), ex('alice', 'POST', '/ctx/a', 422)])
    assert.deepEqual(
      discoveredRoutes(ledger),
      ['GET /a', 'POST /a'].map(op => ({ op, sources: ['declared_spec'] })),
    )
    const drew = (status: number) => [{ persona: 'alice', status, locationTemplate: null }]
    assert.deepEqual(sentRoutes(ledger), [
      { op: 'GET /ctx/a', sightings: drew(200) },
      { op: 'POST /ctx/a', sightings: drew(422) },
    ])
    assert.deepEqual(liveRoutes(ledger), [
      { op: 'GET /ctx/a', statuses: [200], liveExemplar: null },
    ])
  })
})

describe('(b) round footer and host sends', () => {
  test('the round footer names its personas and role tags alone; a repeat adds nothing', () => {
    const { round } = harness()
    const sends = () => [ex('alice', 'GET', '/api/notes/1', 200)]
    assert.equal(round('r1', sends()), '[r1 facts] personas=alice · role_tags=member')
    assert.equal(round('r2', sends()), '[r2 facts] personas=alice · role_tags=member')
  })

  test('direct GETs over a live loopback target are sightings', async t => {
    const server = createServer((req, res) => {
      res.statusCode = req.headers['x-persona'] === 'alice' ? 200 : 403
      res.end('{}')
    })
    await new Promise<void>(done => server.listen(0, '127.0.0.1', done))
    t.after(() => {
      server.closeAllConnections()
      server.close()
    })
    const target = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
    const headersOf = (id: string) => ({
      headers: { 'x-persona': id },
      tenant: 't1',
      role: 'member',
    })
    const rt = await createSeamScanRuntime({
      target,
      personas: { alice: headersOf('alice'), bob: headersOf('bob') },
      seedTemplates: [{ method: 'GET', pathTemplate: '/api/reports', provenance: 'captured' }],
    })
    t.after(() => rt.dispose())
    const { ledger } = harness(() => {}, target)
    rt.hopTap.subscribe(hop => ledger.recordHop(hop))
    for (const { id } of PERSONAS)
      await rt.broker.send(id, {
        ...{ method: 'GET', url: `${target}/api/reports` },
        round: { kind: 'no_round', reason: 'test' },
      })
    assert.deepEqual(sentRoutes(ledger), [
      {
        op: 'GET /api/reports',
        sightings: [
          { persona: 'alice', status: 200, locationTemplate: null },
          { persona: 'bob', status: 403, locationTemplate: null },
        ],
      },
    ])
  })
})

describe('(d) Root footer delta', () => {
  test('an unchanged segment is elided; a cleared count reads none once', () => {
    const footer = (leads: number): readonly RootFooterSegment[] => [
      { key: 'left', text: 'left=$1.00 (50%) / 9s' },
      { key: 'active_children', text: 'active_children=0' },
      ...(leads === 0 ? [] : [{ key: 'open_leads' as const, text: `open_leads=${leads}` }]),
      { key: 'live_routes', text: 'live_routes=4' },
    ]
    const first = renderRootFooterDelta(footer(3), FRESH_ROOT_FOOTER)
    assert.equal(first.text, 'left=$1.00 (50%) / 9s active_children=0 open_leads=3 live_routes=4')
    const same = renderRootFooterDelta(footer(3), first.state)
    assert.equal(
      same.text,
      'left=$1.00 (50%) / 9s active_children=0 open_leads=3',
      'live_routes is stated once',
    )
    const cleared = renderRootFooterDelta(footer(0), same.state)
    assert.equal(cleared.text, 'left=$1.00 (50%) / 9s active_children=0 open_leads=none')
    assert.equal(
      renderRootFooterDelta(footer(0), cleared.state).text,
      'left=$1.00 (50%) / 9s active_children=0',
    )
  })
})

describe('(e) browser coverage leads', () => {
  test('unexplored_template is handed off once; a lead on its route anchors a spawn on any area', () => {
    const board = new SwarmBoard()
    for (const [id, area] of [
      ['w1', 'src/api'],
      ['w2', WHOLE_TARGET_LEASE_AREA],
    ] as const)
      board.recordWorkerLifecycle(id, { phase: 'spawned', area })
    const anomalies: WireAnomaly[] = []
    const { ledger, round, dir } = harness(a => void anomalies.push(a))
    const wireIndexFile = join(dir, 'wire-index.jsonl')
    const frame = { method: 'GET', url: `${TARGET}/api/exports/3`, persona: 'alice', status: 200 }
    writeFileSync(wireIndexFile, `${JSON.stringify({ ...frame, visit: 'v1', line: 1 })}\n`)
    ledger.foldWireIndex(wireIndexFile)
    assert.deepEqual(
      anomalies.map(a => [a.kind, a.route, a.origin]),
      [['unexplored_template', 'GET /api/exports/:id', { kind: 'browser', visit: 'v1', line: 1 }]],
    )
    const { origin } = anomalies[0]!.servedBy
    const anchor = { origin, route: anomalies[0]!.route, oracle: null }
    const authorship = { kind: 'model_authored' } as const
    board.postLead('w9', 'web/exports', 'unexplored export', authorship, anchor)
    const leads = () =>
      board
        .readDeltaSince(0)
        .events.flatMap(e => (e.kind === 'note' && e.audience === 'lead' ? [e] : []))
    assert.deepEqual(
      leads().map(l => [l.targetArea, l.route]),
      [['web/exports', 'GET /api/exports/:id']],
    )
    const leadsSeenBy = (id: string) =>
      board.readScopedDeltaFor(id, 0).events.filter(e => e.kind === 'note').length
    assert.deepEqual([leadsSeenBy('w1'), leadsSeenBy('w2')], [0, 1], 'only an overlapping area')
    const focus = parseSpawnFocus(
      { duty: 'prover', lead: leads()[0]!.seq },
      board,
      () => null,
      'black_box',
    )
    assert.ok(typeof focus !== 'string' && focus.lead?.route === 'GET /api/exports/:id')

    const split = [ex('alice', 'GET', '/api/x/1', 200), ex('bob', 'GET', '/api/x/1', 500)]
    round('r2', tapExchanges(ledger, TARGET, split))
    assert.deepEqual(
      anomalies.map(a => a.kind),
      ['unexplored_template', 'principal_split'],
    )
    assert.equal(leads().length, 1, 'a wire differential posts no lead')
  })
})

/** The external provider: one scripted reply per served turn, prose or an `end_task` report. */
type Reply = Pick<SwarmLlmResponse, 'text' | 'toolCalls' | 'finishReason'>
const says = (text: string): Reply => ({ text, toolCalls: [], finishReason: 'stop' })
const ends = (summary: string): Reply => ({
  text: '',
  toolCalls: [
    {
      ...{ id: 'end', type: 'function' },
      function: { name: 'end_task', arguments: JSON.stringify({ summary }) },
    },
  ],
  finishReason: 'tool_calls',
})
function scripted(reply: (req: SwarmLlmRequest) => Reply): SwarmLlmPort {
  return {
    model: 'fixture',
    contextWindow: 200_000,
    calls: () => 0,
    spendUsd: () => 0,
    complete: async req => ({
      ...reply(req),
      model: 'fixture',
      usage: { inputTokens: 100, cachedInputTokens: 0, outputTokens: 10, costUsd: 0 },
    }),
  }
}

describe('(f) a child that only talks reads the board on its next turn', () => {
  async function runChild(duringFirstReply: (board: SwarmBoard) => void) {
    const board = new SwarmBoard()
    const transcripts: string[] = []
    const llm = scripted(req => {
      transcripts.push(req.messages.map(m => m.content ?? '').join('\n'))
      if (transcripts.length === 1) duringFirstReply(board)
      return transcripts.length === 1 ? says('reply 1') : ends('reply 2')
    })
    const { rt } = chaosRuntime({
      runId: 'link3-child',
      target: TARGET,
      llm,
      kernel: { postSourceLead: () => {} },
    })
    const run = new AbortController()
    const pool = new SwarmWorkerPool({
      rt,
      llm,
      board,
      refusedWrites: new RefusedWriteFrontier(),
      ledger: createSwarmRunLedger(),
      target: `${TARGET}/`,
      sessionPrefix: 'link3',
      signal: run.signal,
      admitTurn: () => true,
      budgetUsd: 1,
      deadlineMs: () => null,
      outage: UNMETERED_OUTAGE,
      contextWindow: 200_000,
      toolOutputMaxBytes: 64_000,
      scratchRoot: tempDir(),
      counter: () => {},
      failRun: err => assert.fail(String(err)),
    })
    const [workerId, area] = ['w1', 'src/api']
    board.recordWorkerLifecycle(workerId, { phase: 'spawned', area })
    pool.launch({
      ...{ workerId, area, brief: 'prove it', lead: UNANCHORED_LEAD },
      duty: 'prover',
      start: { toolCallId: 'call_1', lead: null },
      context: { kind: 'fresh' },
    })
    await pool.drain()
    const reports = await nextReports(pool, run.signal)
    pool.dispose()
    board.dispose()
    return { transcripts, report: reports[0] }
  }

  test('a lead that landed during its prose is in front of it before it ends', async () => {
    const { transcripts, report } = await runChild(board =>
      board.postLead('w9', 'src/api', 'owner check skipped on PATCH', { kind: 'model_authored' }),
    )
    assert.equal(transcripts.length, 2)
    assert.match(transcripts[1]!, /Board update .*\n.*owner check skipped on PATCH/)
    assert.equal(report?.summary, 'reply 2')
  })

  test('a sibling lifecycle event is shown to it and a Root-only note is not', async () => {
    const { transcripts, report } = await runChild(board => {
      board.recordWorkerLifecycle('w9', { phase: 'spawned', area: 'src/api' })
      board.postNote('w9', 'plain note')
    })
    assert.equal(transcripts.length, 2)
    assert.match(transcripts[1]!, /The session stays open until end_task\./)
    assert.match(transcripts[1]!, /Board update .*\n#\d+ w9 spawned on src\/api/)
    assert.doesNotMatch(transcripts[1]!, /plain note/)
    assert.equal(report?.status, 'finished')
  })
})
