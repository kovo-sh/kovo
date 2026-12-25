/**
 * Link 3 (Rung 1, hermetic, `$0`, < 5s): the swarm route ledger and the Root's repeat telemetry over the real modules
 * (only the LLM provider and the loopback target are fixtures):
 *
 *   (a) a write route answered only `4xx` / `422`, or whose prove ended on a setup gap, stays unprobed; `2xx` retires it;
 *   (b) a round footer names what an earlier round (or the floor) already drew as `seen_before`, and never blocks it;
 *   (c) `observed_read_only_id_route` is scoped per shape (a declared-spec write under a mount included);
 *   (d) `idle_worker_slots` / `unprobed_write_routes` ride every Root footer delta;
 *   (e) a browser `unexplored_template` lead is Root-only and spawnable on any area through its route anchor;
 *   (f) a child reads a lead or confirmation that landed during its last reply before it exits.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'

import { NO_AUTO_SETTLE } from '../src/server/core/ports/explore-auto-settle.ts'
import type { ExploreScriptExchange } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { foldExploreRound } from '../src/server/engine/coding-swarm/kovo-run-diff.ts'
import { proveDispositionOf } from '../src/server/engine/coding-swarm/prove-rejection-disposition.ts'
import { RefusedWriteFrontier } from '../src/server/engine/coding-swarm/refused-write-lead.ts'
import {
  FRESH_ROOT_FOOTER,
  observedReadOnlyIdRoutesOf,
  renderRootFooterDelta,
  unprobedWriteRouteCount,
} from '../src/server/engine/coding-swarm/root-finish-telemetry.ts'
import { parseSpawnFocus } from '../src/server/engine/coding-swarm/root-spawn-focus.ts'
import { SourceRouteSink } from '../src/server/engine/coding-swarm/source-route-sink.ts'
import { postWireFactLead } from '../src/server/engine/coding-swarm/source-leads.ts'
import {
  ROOT_ONLY_LEAD_AREA,
  SwarmBoard,
  UNANCHORED_LEAD,
  WHOLE_TARGET_LEASE_AREA,
} from '../src/server/engine/coding-swarm/swarm-board.ts'
import {
  runSwarmDeterministicFloor,
  swarmFloorPersonasOf,
} from '../src/server/engine/coding-swarm/swarm-floor.ts'
import { SwarmRouteLedger } from '../src/server/engine/coding-swarm/swarm-route-ledger.ts'
import { SwarmWorkerPool } from '../src/server/engine/coding-swarm/swarm-worker-loop.ts'
import {
  createSwarmRunLedger,
  type SwarmLlmPort,
  type SwarmLlmRequest,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { chaosRuntime } from './helpers/engine-chaos-harness.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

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
  foreignCanaryHits: [],
})

function harness(
  onAnomaly: ConstructorParameters<typeof SwarmRouteLedger>[0]['onAnomaly'] = () => {},
  target = TARGET,
) {
  const ledger = new SwarmRouteLedger({
    target,
    counter: () => {},
    personas: PERSONAS,
    onAnomaly,
  })
  const dir = tempDir()
  /** One finished explore round through the engine's fold; returns its `[rN facts]` footer. */
  const round = (runTag: string, exchanges: ExploreScriptExchange[]): string => {
    const out = foldExploreRound({
      ledger,
      input: {
        script: '',
        archive: { scratchDir: dir, shared: { dir, containerDir: '/kovo-shared' }, runTag },
        autoMatrix: { kind: 'gated', admit: () => true },
      },
      outcome: {
        ok: true,
        exitCode: 0,
        consoleLines: [],
        notes: [],
        exchanges,
        browserExchanges: 0,
        autoSettle: NO_AUTO_SETTLE,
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
const settle = (ledger: SwarmRouteLedger, opId: string, reasonCode: string) => {
  const d = proveDispositionOf({ oracle: 'bola', opId }, { confirmed: false, reasonCode })
  ledger.settleProve(d)
  return d.kind
}

describe('(a) refused or gap-ended writes stay unprobed', () => {
  test('401 / 403 / 404 / 422 never retire a write; a 2xx does; a live 403 retires a read', () => {
    const { ledger, round } = harness()
    ledger.seedDeclaredRoutes([
      declared('POST', '/api/notes'),
      declared('PATCH', '/api/notes/{noteId}'),
      declared('GET', '/api/admin'),
    ])
    round('r1', [
      ex('alice', 'POST', '/api/notes', 422),
      ex('alice', 'PATCH', '/api/notes/1', 403),
      ex('bob', 'PATCH', '/api/notes/2', 404),
      ex('alice', 'GET', '/api/admin', 403),
    ])
    const open = () => ledger.probeCoverage().unprobedRoutes
    assert.deepEqual(open(), ['POST /api/notes', 'PATCH /api/notes/{noteId}'])
    assert.equal(unprobedWriteRouteCount(open()), 2)
    round('r2', [ex('alice', 'POST', '/api/notes', 201)])
    assert.deepEqual(open(), ['PATCH /api/notes/{noteId}'])
  })

  test('a setup gap, one refused actor or a not_applicable leaves the write open; a confirmation retires it', () => {
    const { ledger, round } = harness()
    ledger.seedDeclaredRoutes([declared('DELETE', '/api/notes/{noteId}')])
    round('r1', [ex('alice', 'DELETE', '/api/notes/1', 403)])
    const write = 'DELETE /api/notes/1'
    assert.equal(settle(ledger, write, 'no_isolated_id'), 'host_unarmed')
    settle(ledger, write, 'enforced_control')
    assert.equal(settle(ledger, write, 'not_applicable'), 'not_applicable')
    assert.deepEqual(ledger.probeCoverage().unprobedRoutes, ['DELETE /api/notes/{noteId}'])
    assert.deepEqual(ledger.unprobedRouteFamilies(), ['/api/notes'])
    ledger.settleProve(
      proveDispositionOf({ oracle: 'bola', opId: write }, { confirmed: true, receiptId: 'rc-1' }),
    )
    assert.deepEqual(ledger.probeCoverage().unprobedRoutes, [])
    assert.deepEqual(ledger.unprobedRouteFamilies(), [])
  })

  test('a refused write under a mount leaves the mount-less declared spellings verbatim', () => {
    const { ledger, round } = harness()
    ledger.seedDeclaredRoutes([
      declared('GET', '/a'),
      declared('GET', '/b'),
      declared('GET', '/c'),
      declared('POST', '/a'),
    ])
    round('r1', [
      ex('alice', 'GET', '/ctx/a', 200),
      ex('alice', 'GET', '/ctx/b', 200),
      ex('alice', 'GET', '/ctx/c', 200),
      ex('alice', 'POST', '/ctx/a', 422),
    ])
    const { unprobedRoutes } = ledger.probeCoverage()
    assert.deepEqual(unprobedRoutes, ['GET /a', 'GET /b', 'GET /c', 'POST /a'])
  })
})

describe('(b) seen_before round footer', () => {
  test('names each earlier (persona, status) with its first round; first and same-round sends do not', () => {
    const { round } = harness()
    const first = round('r1', [
      ex('alice', 'GET', '/api/notes/1', 200),
      ex('alice', 'GET', '/api/notes/2', 200),
    ])
    assert.equal(first, '[r1 facts] personas=alice · role_tags=member')
    const again = round('r2', [
      ex('alice', 'GET', '/api/notes/3', 200),
      ex('alice', 'GET', '/api/notes/3', 200),
      ex('bob', 'GET', '/api/notes/3', 404),
    ])
    assert.equal(
      again,
      '[r2 facts] personas=alice,bob · role_tags=member · seen_before=GET /api/notes/:id (alice 200 w1:r1)',
    )
  })

  test('floor GETs over a live loopback target are sightings: covered routes and later repeats', async t => {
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
    const { ledger, round } = harness(() => {}, target)
    ledger.seedDeclaredRoutes([declared('GET', '/api/reports')])
    assert.deepEqual(ledger.probeCoverage().unprobedRoutes, ['GET /api/reports'])
    rt.hopTap.subscribe(hop => ledger.recordHop(hop))
    await runSwarmDeterministicFloor({
      rt,
      personas: swarmFloorPersonasOf(PERSONAS),
      target,
      ledger: createSwarmRunLedger(),
      shouldStop: () => false,
      counterPrefix: 'link3',
    })
    assert.deepEqual(ledger.probeCoverage().unprobedRoutes, [])
    assert.match(
      round('r1', [ex('bob', 'GET', '/api/reports', 403)]),
      / · seen_before=GET \/api\/reports \(bob 403 floor:floor\)$/,
    )
  })
})

describe('(c) observed_read_only_id_route per shape', () => {
  test('a declared write silences its own exact shape only', () => {
    const { ledger, round } = harness()
    round('r1', [
      ex('alice', 'GET', '/ctx/api/notes/1', 200),
      ex('alice', 'GET', '/ctx/api/tags/1', 200),
    ])
    const observed = () => observedReadOnlyIdRoutesOf(ledger.coverage())
    assert.deepEqual(observed(), ['GET /ctx/api/notes/:id', 'GET /ctx/api/tags/:id'])
    ledger.seedDeclaredRoutes([declared('PATCH', '/api/tags/{tagId}')])
    assert.equal(observed().length, 2, 'a mount-less spelling is another shape')
    ledger.seedDeclaredRoutes([declared('PATCH', '/ctx/api/tags/{tagId}')])
    assert.deepEqual(observed(), ['GET /ctx/api/notes/:id'])
  })
})

describe('(d) standing Root footer facts', () => {
  test('idle slots and unprobed writes repeat every turn; a cleared count reads none once', () => {
    const footer = (writes: string) =>
      `left=$1.00 (50%) / 9s active_children=0 idle_worker_slots=2 unprobed_routes=4${writes}`
    const first = renderRootFooterDelta(footer(' unprobed_write_routes=3'), FRESH_ROOT_FOOTER)
    let { state } = first
    for (let turn = 0; turn < 3; turn += 1) {
      const next = renderRootFooterDelta(footer(' unprobed_write_routes=3'), state)
      assert.equal(next.text, 'left=$1.00 (50%) / 9s idle_worker_slots=2 unprobed_write_routes=3')
      state = next.state
    }
    const cleared = renderRootFooterDelta(footer(''), state)
    assert.equal(
      cleared.text,
      'left=$1.00 (50%) / 9s idle_worker_slots=2 unprobed_write_routes=none',
    )
    const later = renderRootFooterDelta(footer(''), cleared.state)
    assert.equal(later.text, 'left=$1.00 (50%) / 9s idle_worker_slots=2')
  })
})

describe('(e) browser coverage leads', () => {
  test('unexplored_template reaches the Root only, and its route anchors a spawn on any area', () => {
    const board = new SwarmBoard(() => {})
    for (const [id, area] of [
      ['w1', 'src/api'],
      ['w2', WHOLE_TARGET_LEASE_AREA],
    ] as const)
      board.recordWorkerLifecycle(id, { phase: 'spawned', area })
    const { rt } = chaosRuntime({
      runId: 'link3-leads',
      target: TARGET,
      llm: scripted(() => 'unused'),
      kernel: { postSourceLead: () => {} },
    })
    const sink = {
      rt,
      board,
      workerId: 'host',
      area: WHOLE_TARGET_LEASE_AREA,
      sources: new SourceRouteSink(),
    }
    const { ledger, round, dir } = harness(a => postWireFactLead(sink, a))
    const wireIndexFile = join(dir, 'wire-index.jsonl')
    const frame = { method: 'GET', url: `${TARGET}/api/exports/3`, persona: 'alice', status: 200 }
    writeFileSync(wireIndexFile, `${JSON.stringify({ ...frame, visit: 'v1', line: 1 })}\n`)
    ledger.foldRound({ workerId: 'w1', roundId: 'r1', autoMatrix: [], wireIndexFile })
    const leads = () =>
      board
        .readDeltaSince(0)
        .events.flatMap(e => (e.kind === 'note' && e.audience === 'lead' ? [e] : []))
    assert.deepEqual(
      leads().map(l => [l.targetArea, l.route]),
      [[ROOT_ONLY_LEAD_AREA, 'GET /api/exports/:id']],
    )
    const leadsSeenBy = (id: string) =>
      board.readScopedDeltaFor(id, 0).events.filter(e => e.kind === 'note').length
    assert.deepEqual([leadsSeenBy('w1'), leadsSeenBy('w2')], [0, 0])
    const focus = parseSpawnFocus({ lead: leads()[0]!.seq }, board, () => null)
    assert.ok(typeof focus !== 'string' && focus.lead?.route === 'GET /api/exports/:id')

    round('r2', [ex('alice', 'GET', '/api/x/1', 200), ex('bob', 'GET', '/api/x/1', 500)])
    assert.deepEqual(
      [leadsSeenBy('w1'), leadsSeenBy('w2')],
      [1, 1],
      'a wire differential still fans out',
    )
  })
})

/** The external provider: one scripted prose reply per served turn. */
function scripted(reply: (req: SwarmLlmRequest) => string): SwarmLlmPort {
  return {
    model: 'fixture',
    contextWindow: 200_000,
    calls: () => 0,
    spendUsd: () => 0,
    complete: async req => ({
      text: reply(req),
      toolCalls: [],
      finishReason: 'stop',
      model: 'fixture',
      usage: { inputTokens: 100, cachedInputTokens: 0, outputTokens: 10, costUsd: 0 },
    }),
  }
}

describe('(f) a child re-reads the board before it exits', () => {
  async function runChild(duringFirstReply: (board: SwarmBoard) => void) {
    const board = new SwarmBoard(() => {})
    const transcripts: string[] = []
    const llm = scripted(req => {
      transcripts.push(req.messages.map(m => m.content ?? '').join('\n'))
      if (transcripts.length === 1) duringFirstReply(board)
      return `reply ${transcripts.length}`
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
      admitsWork: () => true,
      budgetUsd: 1,
      deadlineMs: () => null,
      contextWindow: 200_000,
      toolOutputMaxBytes: 64_000,
      scratchRoot: tempDir(),
      counter: () => {},
      failRun: err => assert.fail(String(err)),
    })
    const [workerId, area] = ['w1', 'src/api']
    board.recordWorkerLifecycle(workerId, { phase: 'spawned', area })
    pool.launch({ workerId, area, mode: 'prover', brief: 'prove it', lead: UNANCHORED_LEAD })
    await pool.drain()
    const { reports } = await pool.wait(run.signal)
    pool.dispose()
    board.dispose()
    return { transcripts, report: reports[0] }
  }

  test('a lead that landed during the last reply gets one more turn', async () => {
    const { transcripts, report } = await runChild(board =>
      board.postLead('w9', 'src/api', 'owner check skipped on PATCH'),
    )
    assert.equal(transcripts.length, 2)
    assert.match(transcripts[1]!, /Board update .*\n.*owner check skipped on PATCH/)
    assert.equal(report?.summary, 'reply 1\n\nreply 2')
  })

  test('a sibling lifecycle event or a Root-only note adds no turn past the one text-only warning', async () => {
    const { transcripts, report } = await runChild(board => {
      board.recordWorkerLifecycle('w9', { phase: 'spawned', area: 'src/api' })
      board.postNote('w9', 'plain note')
    })
    assert.equal(transcripts.length, 2)
    assert.match(transcripts[1]!, /your next text-only reply ends this session/)
    assert.equal(report?.status, 'finished')
  })
})
