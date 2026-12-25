/**
 * INSPECT-W12 S1: the read-only `session-query` core (`src/server/session-query/`).
 *
 *   1. Zero truncation: a >100 KB turn (thinking / text / tool args / tool result) returns byte-identical, while the
 *      delegated `readWorkerSession()` UI preview keeps its clip contract.
 *   2. `why` parity: `SessionQuery.why` equals `scripts/kovo-why.ts --json` and a direct `analyzeCounterfactuals` call.
 *   3. Sidecar joins: `exchanges/r<N>.call.json` and `browser/<visitId>.meta.json` resolve fully when present and fall
 *      back (`*_sidecar_absent`) when absent; a malformed sidecar is reported, never treated as absent.
 *   4. Read-only opens: no `-wal` / `-shm` creation and no mtime change on either SQLite file.
 *   5. Writer -> reader round trip: sidecars written by the real producers (`WorkerScratch.stageExploreScript`,
 *      `summarizeExploreExchange`'s archive, `openBrowserScratchVisit(...).close`) resolve through `SessionQuery`, with
 *      `visit -> toolCall` derived through the shared exchange ids.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import test from 'node:test'
import { newRun } from '../src/domain.ts'
import {
  evaluateFlowCanary,
  type FlowCanaryFact,
  type FlowCanaryInput,
  type FlowCanaryMint,
} from '../src/server/kernel/index.ts'
import { parseSessionId } from '../src/server/core/ids/custody-ids.ts'
import { createSessionQuery, type ScratchScope } from '../src/server/session-query/index.ts'
import { Store } from '../src/server/store.ts'
import {
  analyzeCounterfactuals,
  type CounterfactualStats,
} from '../src/server/verify/diagnostics/counterfactual-diff.ts'
import {
  saveKernelInputSnapshot,
  type KernelInputSnapshotV1,
  type KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { readWorkerSession } from '../src/server/worker-session-reader.ts'
import { WorkerScratch } from '../src/server/engine/coding-swarm/run-artifacts.ts'
import { summarizeExploreExchange } from '../src/server/verify/coding-prove/prove-explore.ts'
import {
  browserScratchTargetOf,
  openBrowserScratchVisit,
} from '../src/server/boundary/browser/har-scratch-sink.ts'
import { main as kovoWhyMain, safeOpId, type KovoWhyReport } from '../scripts/kovo-why.ts'

const STORE_ORIGIN = 'https://app.inspect-fixture.example'

// ------------------------------------------------------------------------------------------------
// Fixtures
// ------------------------------------------------------------------------------------------------

/** Flow-canary capsule (same historic producer shape as `tests/v11-kis-counterfactual-kovo-why.test.ts`). */
const FLOW_CANARY = 'Qx7Zk2Vb9Wm4Np8Rt3Ys'
function flowSnapshot(
  mut: { probeCookie?: boolean; probeTenant?: null } = {},
): KernelInputSnapshotV1 {
  const fact = (
    f: Omit<FlowCanaryFact, 'requestHeaderBytes'> & { headers: string },
  ): FlowCanaryFact => {
    const { headers, ...rest } = f
    return { ...rest, requestHeaderBytes: headers }
  }
  const origin = 'http://127.0.0.1:4400'
  const factLog: FlowCanaryFact[] = [
    fact({
      exchangeId: 'seed',
      seq: 2,
      principalId: 'alice',
      tenantId: 'org-a',
      status: 201,
      origin,
      requestTarget: 'POST /api/notes',
      headers: 'content-type: application/json',
      requestBytes: `{"body":"${FLOW_CANARY}"}`,
      responseBytes: '{"id":"n1"}',
    }),
    fact({
      exchangeId: 'probe',
      seq: 3,
      principalId: 'mallory',
      tenantId: 'probeTenant' in mut ? null : 'org-b',
      status: 200,
      origin,
      requestTarget: 'GET /api/notes/n1',
      headers: `accept: application/json${mut.probeCookie ? '\r\ncookie: sid=mallory-0b7d1e' : ''}`,
      requestBytes: '',
      responseBytes: `{"id":"n1","body":"${FLOW_CANARY}"}`,
    }),
    fact({
      exchangeId: 'anon',
      seq: 4,
      principalId: 'anon',
      tenantId: null,
      isAnonymous: true,
      status: 401,
      origin,
      requestTarget: 'GET /api/notes/n1',
      headers: 'accept: application/json',
      requestBytes: '',
      responseBytes: '{"error":"auth"}',
    }),
  ]
  const input: FlowCanaryInput = {
    canary: FLOW_CANARY,
    factLog,
    seedExchangeId: 'seed',
    probeExchangeId: 'probe',
    anonControlExchangeId: 'anon',
    mintLedger: new Map([
      [
        FLOW_CANARY,
        {
          value: FLOW_CANARY,
          purpose: 'tenancy_seed',
          ownerPrincipalId: 'alice',
          ownerTenantId: 'org-a',
          seq: 1,
        },
      ],
    ]),
  }
  const v = evaluateFlowCanary(input)
  const facts: KisFact[] = factLog.map(f => {
    const [method, path] = f.requestTarget.split(' ') as [string, string]
    const requestHeaders = Object.fromEntries(
      String(f.requestHeaderBytes)
        .split('\r\n')
        .map(l => [l.slice(0, l.indexOf(':')), l.slice(l.indexOf(':') + 2)]),
    )
    return {
      exchangeId: f.exchangeId,
      seq: f.seq,
      origin: f.origin,
      method,
      path,
      requestHeaders,
      requestBody: String(f.requestBytes),
      status: f.status,
      responseBody: String(f.responseBytes),
      actorPersona: f.principalId,
      actorTenant: f.tenantId,
      ...(f.isAnonymous !== undefined ? { isAnonymous: f.isAnonymous } : {}),
    }
  })
  const canaries = [...(input.mintLedger as Map<string, FlowCanaryMint>).values()].map(m => ({
    value: m.value,
    purpose: m.purpose,
    ownerPersona: m.ownerPrincipalId,
    ownerTenant: m.ownerTenantId ?? null,
    mintedInExchangeId: null,
    mintedSeq: m.seq,
  }))
  return {
    schemaVersion: 1,
    oracle: 'flow_canary',
    opId: 'GET /api/notes/:id',
    outcome: v.confirmed ? 'confirmed' : 'rejected',
    reasonCode: v.confirmed ? null : v.reasonCode,
    failedStage: v.missingFact,
    facts,
    personas: [
      { handle: 'alice', tenantRef: 'org-a', role: 'owner' },
      { handle: 'mallory', tenantRef: 'org-b', role: 'owner' },
      { handle: 'anon', tenantRef: null, role: null },
    ],
    canaries,
    policyPremise: null,
    claims: {
      probe: 'probe',
      anchor: 'seed',
      anonControls: ['anon'],
      controls: [],
      transcript: facts.map(f => f.exchangeId),
      victimCanary: FLOW_CANARY,
    },
    verdict: {
      confirmed: v.confirmed,
      reasonCode: v.reasonCode,
      rejectedBy: v.rejectedBy,
      reason: v.reason,
      missingFact: v.missingFact,
    },
  }
}

const BIG = (label: string): string =>
  `${label}:${'x'.repeat(120_000)}\n  trailing whitespace kept  `
const BIG_THINKING = BIG('thinking')
const BIG_TEXT = BIG('text')
const BIG_ARG = BIG('command')
const BIG_RESULT = BIG('result')

/** A pi-durable-shaped session DB (`entries(id, commit_seq, record)`), written in WAL mode and closed cleanly. */
function writeSessionDb(path: string): void {
  mkdirSync(join(path, '..'), { recursive: true })
  const db = new DatabaseSync(path)
  db.exec(
    'PRAGMA journal_mode = WAL; CREATE TABLE entries (id TEXT PRIMARY KEY, commit_seq INTEGER NOT NULL, record TEXT NOT NULL)',
  )
  const insert = db.prepare('INSERT INTO entries (id, commit_seq, record) VALUES (?, ?, ?)')
  insert.run(
    'e1',
    1,
    JSON.stringify({
      model: [
        {
          role: 'assistant',
          timestamp: 1000,
          durationMs: 250,
          model: 'deepseek/deepseek-v4.1-flash-1017',
          provider: 'openrouter',
          stopReason: 'toolUse',
          usage: {
            input: 1200,
            output: 340,
            cacheRead: 800,
            cacheWrite: 0,
            reasoning: 90,
            totalTokens: 2340,
            cost: { total: 0.0123 },
          },
          content: [
            { type: 'thinking', thinking: BIG_THINKING },
            { type: 'text', text: BIG_TEXT },
            { type: 'toolCall', id: 'call-1', name: 'bash', arguments: { command: BIG_ARG } },
          ],
        },
        {
          role: 'toolResult',
          toolCallId: 'call-1',
          isError: false,
          durationMs: 42,
          timestamp: 1300,
          content: [{ type: 'text', text: BIG_RESULT }],
        },
      ],
    }),
  )
  insert.run('e2', 2, 'not json')
  insert.run(
    'e3',
    3,
    JSON.stringify({
      model: [
        {
          role: 'assistant',
          timestamp: 2000,
          content: [{ type: 'toolCall', id: 'call-2', name: 'bash', arguments: { command: 'ls' } }],
        },
        { role: 'toolResult', toolCallId: 'call-unknown', content: 'orphan' },
      ],
    }),
  )
  db.close()
}

function writeScratch(dir: string): void {
  const ex = join(dir, 'exchanges')
  const br = join(dir, 'browser')
  mkdirSync(ex, { recursive: true })
  mkdirSync(br, { recursive: true })
  const json = (p: string, v: unknown): void => writeFileSync(p, JSON.stringify(v))
  writeFileSync(join(ex, 'r1.js'), 'await fetch("/a")')
  json(join(ex, 'r1-e2.meta.json'), { exchangeId: 'ex-b' })
  json(join(ex, 'r1-e1.meta.json'), { exchangeId: 'ex-a' })
  json(join(ex, 'r1.call.json'), { toolCallId: 'call-1', sessionId: 'sess-1' })
  writeFileSync(join(ex, 'r2.js'), 'await fetch("/c")')
  json(join(ex, 'r2-e1.meta.json'), { exchangeId: 'ex-c' })
  writeFileSync(join(ex, 'r3.js'), '')
  json(join(ex, 'r3-e1.meta.json'), { exchangeId: 'ex-d' })
  json(join(ex, 'r3.call.json'), { toolCallId: 'call-2' })
  writeFileSync(join(ex, 'p1.json'), '{}')
  writeFileSync(join(br, 'v1.jsonl'), '{"url":"/a"}\n{"url":"/b"}\n')
  // `HarVisitMeta` shape (`har-scratch-sink.ts`): no tool call id; the join derives it through `exchangeIds`.
  json(join(br, 'v1.meta.json'), {
    visitId: 'v1',
    har: '/kovo-scratch/browser/v1.jsonl',
    frames: 2,
    exchangeIds: ['ex-a'],
  })
  writeFileSync(join(br, 'v2.jsonl'), '{"url":"/c"}\n')
  writeFileSync(join(br, 'v2.dom-1.html'), '<html></html>')
}

function insertExchange(
  db: DatabaseSync,
  runId: string,
  workerId: string,
  id: string,
  x: {
    status: number
    persona: string | null
    headers: Record<string, string>
    sha: string
  },
): void {
  db.prepare(`INSERT INTO broker_exchanges (id, run_id, assignment_id, scope_revision, origin, final_origin, redirect_origins, method,
    path_and_query, persona_handle, status, media_type, req_headers, resp_headers, body_preview, body_artifact_id, body_sha256,
    duration_ms, created_at) VALUES (?, ?, ?, 0, ?, ?, '[]', 'GET', '/api/notes/n1', ?, ?, 'application/json', '{}', ?, ?, NULL, ?, 7, ?)`).run(
    id,
    runId,
    workerId,
    STORE_ORIGIN,
    STORE_ORIGIN,
    x.persona,
    x.status,
    JSON.stringify(x.headers),
    `{"id":"${id}"}`,
    x.sha,
    Date.now(),
  )
}

interface Harness {
  readonly dir: string
  readonly dataDir: string
  readonly scratch: ScratchScope
  readonly scratchDir: string
  readonly runId: string
  readonly workerId: string
  readonly sessionId: NonNullable<ReturnType<typeof parseSessionId>>
  readonly snapshots: KernelInputSnapshotV1[]
}

function harness(t: { after(fn: () => void): void }): Harness {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-inspect-s1-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const dataDir = join(dir, 'data')
  const store = new Store(dataDir)
  const snapshots = [
    flowSnapshot({ probeCookie: true }),
    flowSnapshot({ probeCookie: true }),
    flowSnapshot(),
    flowSnapshot({ probeTenant: null }),
  ]
  let runId: string, workerId: string, rawSessionId: string
  try {
    const project = store.createProject({
      requestId: randomUUID(),
      name: 'inspect',
      seeds: [STORE_ORIGIN],
      environment: 'public',
    })
    const run = store.run(
      store.createRun(
        newRun.parse({
          requestId: randomUUID(),
          projectId: project.id,
          goal: 'inspect',
          capabilityTier: 2,
        }),
      ).id,
    )
    const worker = store.makeWorker(run, 'investigation', run.candidates[0], 'inspect', 'test')
    for (const s of snapshots) assert.ok(saveKernelInputSnapshot(store, s, { runId: run.id }).saved)
    runId = run.id
    workerId = worker.id
    rawSessionId = worker.sessionId
  } finally {
    store.close()
  }
  const sessionId = parseSessionId(rawSessionId)
  assert.ok(sessionId)
  const db = new DatabaseSync(join(dataDir, 'kovo.sqlite'))
  insertExchange(db, runId, workerId, 'ex-a', {
    status: 200,
    persona: 'alice',
    headers: { 'Content-Type': 'application/json', 'X-A': '1' },
    sha: 'aa',
  })
  insertExchange(db, runId, workerId, 'ex-b', {
    status: 403,
    persona: 'mallory',
    headers: { 'content-type': 'text/plain', 'x-b': '2' },
    sha: 'bb',
  })
  db.close()
  writeSessionDb(join(dataDir, 'agent-sessions', `${sessionId}.sqlite`))
  const scratchDir = join(dir, 'scratch', workerId)
  writeScratch(scratchDir)
  return {
    dir,
    dataDir,
    scratch: { kind: 'scratch', roots: [scratchDir] },
    scratchDir,
    runId,
    workerId,
    sessionId,
    snapshots,
  }
}

// ------------------------------------------------------------------------------------------------
// Tests
// ------------------------------------------------------------------------------------------------

test('session: >100 KB turn content round-trips byte-identical with timing, model, usage and cost', t => {
  const h = harness(t)
  const sq = createSessionQuery(h.dataDir)
  const read = sq.session(h.sessionId)
  assert.equal(read.kind, 'read')
  if (read.kind !== 'read') return
  assert.equal(read.unreadableRows, 1)
  assert.equal(read.orphanToolResults, 1)
  assert.equal(read.turns.length, 2)
  const [first, second] = read.turns as [(typeof read.turns)[0], (typeof read.turns)[0]]
  assert.deepEqual(first.thinking, [BIG_THINKING])
  assert.deepEqual(first.text, [BIG_TEXT])
  assert.ok(BIG_THINKING.length > 100_000)
  assert.equal(first.toolCalls.length, 1)
  const call = first.toolCalls[0]!
  assert.deepEqual(call.arguments, { command: BIG_ARG })
  assert.equal(call.result.kind, 'returned')
  if (call.result.kind === 'returned') {
    assert.equal(call.result.text, BIG_RESULT)
    assert.equal(call.result.durationMs, 42)
    assert.equal(call.result.isError, false)
  }
  assert.equal(first.durationMs, 250)
  assert.equal(first.model, 'deepseek/deepseek-v4.1-flash-1017')
  assert.equal(first.provider, 'openrouter')
  assert.deepEqual(first.usage, {
    inputTokens: 1200,
    outputTokens: 340,
    cacheReadTokens: 800,
    cacheWriteTokens: 0,
    reasoningTokens: 90,
    totalTokens: 2340,
    costUsd: 0.0123,
  })
  assert.equal(second.turn, 2)
  assert.equal(second.usage, null)
  assert.equal(second.toolCalls[0]!.result.kind, 'pending')

  const turn = sq.turn(h.sessionId, 1)
  assert.equal(turn.kind, 'found')
  assert.equal(sq.turn(h.sessionId, 9).kind, 'not_found')
  const missing = parseSessionId('no-such-session')
  assert.ok(missing)
  assert.equal(sq.session(missing).kind, 'absent')
  assert.equal(sq.turn(missing, 1).kind, 'session_absent')
})

test('readWorkerSession delegates to session-query and keeps its clipped, redacted UI preview contract', t => {
  const h = harness(t)
  const store = new Store(h.dataDir)
  try {
    const ui = readWorkerSession(store, h.runId, h.workerId)
    assert.equal(ui.unreadableRows, 1)
    assert.deepEqual(
      ui.turns.map(turn => turn.turn),
      [1, 2],
    )
    const [first] = ui.turns
    assert.equal(first!.thinking!.length, 1400)
    assert.equal(first!.text!.length, 1400)
    assert.equal(first!.durationMs, 250)
    const tool = first!.tools[0]!
    assert.equal(tool.id, 'call-1')
    assert.ok(tool.argsPreview.length <= 340)
    assert.equal(tool.resultPreview!.length, 600)
    assert.equal(tool.durationMs, 42)
    assert.equal(ui.turns[1]!.tools[0]!.status, 'pending')
  } finally {
    store.close()
  }
})

test('why: SessionQuery.why matches scripts/kovo-why.ts --json and a direct analyzeCounterfactuals call', async t => {
  const h = harness(t)
  const why = createSessionQuery(h.dataDir).why(h.runId, {
    oracle: null,
    opSubstring: null,
    limit: null,
  })
  assert.equal(why.snapshots, 4)
  assert.equal(why.invalidSnapshots, 0)
  assert.equal(why.analysis.totalRejected, 3)
  assert.ok(why.unlocks.length >= 1)

  let direct: CounterfactualStats | undefined
  const directUnlocks = analyzeCounterfactuals(h.snapshots, s => {
    direct = s
  })
  const stable = (s: CounterfactualStats) => ({ ...s, elapsedMs: 0 })
  assert.deepEqual(stable(why.analysis), stable(direct!))
  assert.deepEqual(why.unlocks, directUnlocks)

  let out = ''
  const io = {
    stdout: {
      write: (s: string) => {
        out += s
        return true
      },
    },
    stderr: { write: () => true },
  }
  const code = await kovoWhyMain(
    ['--db', join(h.dataDir, 'kovo.sqlite'), '--json', '--top', '1000', '--run', h.runId],
    io as unknown as Parameters<typeof kovoWhyMain>[1],
  )
  assert.equal(code, 0)
  const report = JSON.parse(out) as KovoWhyReport
  assert.equal(report.mode, 'kis')
  assert.equal(report.kis!.snapshots, why.snapshots)
  assert.equal(report.kis!.invalidSnapshots, why.invalidSnapshots)
  assert.deepEqual(stable(report.kis!.analysis), stable(why.analysis))
  assert.deepEqual(
    report.kis!.topUnlocks,
    why.unlocks.map(u => ({ ...u, sampleOpIds: u.sampleOpIds.map(safeOpId) })),
  )
  assert.deepEqual(
    report.kis!.topRejectTuples.map(r => [r.reasonCode, r.count]),
    why.rejectTuples.map(r => [r.reasonCode, r.count]),
  )
})

test('joins: call / visit sidecars resolve fully when present and fall back when absent or invalid', t => {
  const h = harness(t)
  const sq = createSessionQuery(h.dataDir)
  const exA = sq.exchange(h.runId, 'ex-a', h.scratch)
  assert.equal(exA.record.kind, 'found')
  assert.deepEqual(exA.rounds, [
    {
      kind: 'linked',
      scratchRoot: h.scratchDir,
      round: 1,
      toolCallId: 'call-1',
      exchangeIds: ['ex-a', 'ex-b'],
    },
  ])
  assert.deepEqual(exA.visits, [
    { kind: 'linked', scratchRoot: h.scratchDir, visitId: 'v1', frames: 2, exchangeIds: ['ex-a'] },
  ])

  // r2 has no call sidecar: the round still resolves to its archived exchange.
  const exC = sq.exchange(h.runId, 'ex-c', h.scratch)
  assert.equal(exC.record.kind, 'not_found')
  assert.deepEqual(exC.rounds, [
    { kind: 'call_sidecar_absent', scratchRoot: h.scratchDir, round: 2, exchangeIds: ['ex-c'] },
  ])
  assert.deepEqual(exC.visits, [])

  const call = sq.toolCall(h.sessionId, h.scratch, 'call-1')
  assert.equal(call.turn.kind, 'found')
  assert.equal(call.turn.kind === 'found' ? call.turn.value.turn : 0, 1)
  assert.deepEqual(
    call.rounds.map(r => r.round),
    [1],
  )
  assert.deepEqual(
    call.visits.map(v => v.visitId),
    ['v1'],
  )

  // A call sidecar without its sessionId is reported invalid (never linked, never silently absent).
  assert.deepEqual(sq.exchange(h.runId, 'ex-d', h.scratch).rounds, [
    {
      kind: 'call_sidecar_invalid',
      scratchRoot: h.scratchDir,
      round: 3,
      exchangeIds: ['ex-d'],
      reason: 'missing sessionId',
    },
  ])
  assert.deepEqual(sq.toolCall(h.sessionId, h.scratch, 'call-2').rounds, [])

  // Visit without a meta sidecar falls back to its frame count; DB-only scope reads no scratch.
  const scratchDir = h.scratchDir
  rmSync(join(scratchDir, 'browser', 'v1.meta.json'))
  rmSync(join(scratchDir, 'exchanges', 'r1.call.json'))
  const fallback = sq.exchange(h.runId, 'ex-a', h.scratch)
  assert.deepEqual(fallback.rounds, [
    {
      kind: 'call_sidecar_absent',
      scratchRoot: scratchDir,
      round: 1,
      exchangeIds: ['ex-a', 'ex-b'],
    },
  ])
  assert.deepEqual(fallback.visits, [])
  const noCall = sq.toolCall(h.sessionId, h.scratch, 'call-1')
  assert.deepEqual([noCall.rounds, noCall.visits], [[], []])
  const dbOnly = sq.exchange(h.runId, 'ex-a', { kind: 'db_only' })
  assert.deepEqual([dbOnly.record.kind, dbOnly.rounds, dbOnly.visits], ['found', [], []])
})

test('writer -> reader: real explore + browser sidecar writers resolve through SessionQuery', t => {
  const h = harness(t)
  const scratchDir = join(h.dir, 'real-scratch')
  const scratch = new WorkerScratch(scratchDir, undefined)
  const origin = { kind: 'tool_call', toolCallId: 'call-1' } as const
  scratch.stageExploreScript('r1', 'await fetch("/api/notes/n1")', () => {}, origin, h.sessionId)
  scratch.stageExploreScript('r2', 'await fetch("/x")', () => {}, { kind: 'relayed' }, h.sessionId)
  const archive = (runTag: string, exchangeId: string) =>
    summarizeExploreExchange(
      {
        exchangeId,
        actorPersona: 'alice',
        method: 'GET',
        origin: 'http://app-a.test',
        pathAndQuery: '/api/notes/n1',
        status: 200,
        responseBody: '{"id":"n1"}',
        requestBody: undefined,
      },
      text => text,
      undefined,
      {
        exchangesDir: scratch.exploreDir,
        containerDir: '/kovo-scratch/exchanges',
        runTag,
        index: 1,
      },
    )
  assert.ok(archive('r1', 'ex-a').archive, 'r1-e1 archived')
  assert.ok(archive('r2', 'ex-b').archive, 'r2-e1 archived')
  const shared = { dir: join(h.dir, 'shared'), containerDir: '/kovo-shared' }
  const target = browserScratchTargetOf(scratchDir, '/kovo-scratch', shared)
  const linkedVisit = openBrowserScratchVisit(target, { scrub: text => text })
  linkedVisit.close(['ex-a'])
  const relayedVisit = openBrowserScratchVisit(target, { scrub: text => text })
  relayedVisit.close(['ex-b'])

  const scope: ScratchScope = { kind: 'scratch', roots: [scratchDir] }
  const sq = createSessionQuery(h.dataDir)
  const ex = sq.exchange(h.runId, 'ex-a', scope)
  assert.equal(ex.record.kind, 'found')
  assert.deepEqual(ex.rounds, [
    {
      kind: 'linked',
      scratchRoot: scratchDir,
      round: 1,
      toolCallId: 'call-1',
      exchangeIds: ['ex-a'],
    },
  ])
  assert.deepEqual(ex.visits, [
    {
      kind: 'linked',
      scratchRoot: scratchDir,
      visitId: linkedVisit.visitId,
      frames: 0,
      exchangeIds: ['ex-a'],
    },
  ])

  const call = sq.toolCall(h.sessionId, scope, 'call-1')
  assert.equal(call.turn.kind === 'found' && call.turn.value.turn, 1)
  assert.deepEqual(
    call.rounds.map(r => [r.kind, r.round]),
    [['linked', 1]],
  )
  assert.deepEqual(
    call.visits.map(v => v.visitId),
    [linkedVisit.visitId],
    'visit -> toolCall derives through the shared exchange id, never a visit-sidecar field',
  )
  // The relayed round (no provider call id) attributes neither itself nor its visit to any tool call.
  assert.deepEqual(sq.exchange(h.runId, 'ex-b', scope).rounds, [
    { kind: 'relayed', scratchRoot: scratchDir, round: 2, exchangeIds: ['ex-b'] },
  ])
  const unknown = sq.toolCall(h.sessionId, scope, 'call-unknown')
  assert.deepEqual([unknown.turn.kind, unknown.rounds, unknown.visits], ['not_found', [], []])
})

test('summary / timeline / diff read the run DB verbatim', t => {
  const h = harness(t)
  const sq = createSessionQuery(h.dataDir)
  const summary = sq.summary(h.runId)
  assert.equal(summary.kind, 'found')
  if (summary.kind === 'found') {
    assert.deepEqual(
      summary.value.workers.map(w => [w.workerId, w.sessionId]),
      [[h.workerId, h.sessionId]],
    )
    assert.equal(summary.value.counts.exchanges, 2)
    assert.deepEqual(summary.value.counts.kisByOutcome, { confirmed: 1, rejected: 3 })
  }
  assert.equal(sq.summary('no-such-run').kind, 'not_found')
  const timeline = sq.timeline(h.runId, { kind: null, afterId: null, limit: null })
  assert.deepEqual(
    timeline.map(e => e.id),
    [...timeline.map(e => e.id)].sort((a, b) => a - b),
  )

  const diff = sq.diff(h.runId, 'ex-a', 'ex-b')
  assert.equal(diff.kind, 'found')
  if (diff.kind === 'found') {
    assert.deepEqual(diff.value.status, { a: 200, b: 403, same: false })
    assert.deepEqual(diff.value.persona, { a: 'alice', b: 'mallory', same: false })
    assert.equal(diff.value.target.same, true)
    assert.equal(diff.value.bodySame, false)
    assert.deepEqual(diff.value.responseHeaders, {
      added: ['x-b'],
      removed: ['x-a'],
      changed: ['content-type'],
    })
  }
  assert.deepEqual(sq.diff(h.runId, 'ex-a', 'missing'), { kind: 'not_found', id: 'missing' })
})

test('read-only: no query creates -wal / -shm files or changes either SQLite file mtime', t => {
  const h = harness(t)
  const sessionPath = join(h.dataDir, 'agent-sessions', `${h.sessionId}.sqlite`)
  const runPath = join(h.dataDir, 'kovo.sqlite')
  const listing = () => ({
    data: readdirSync(h.dataDir)
      .filter(f => f.startsWith('kovo.sqlite'))
      .sort(),
    sessions: readdirSync(join(h.dataDir, 'agent-sessions')).sort(),
  })
  const before = listing()
  assert.deepEqual(before.sessions, [`${h.sessionId}.sqlite`])
  const mtimes = [statSync(sessionPath).mtimeMs, statSync(runPath).mtimeMs]
  const sq = createSessionQuery(h.dataDir)
  sq.session(h.sessionId)
  sq.turn(h.sessionId, 1)
  sq.toolCall(h.sessionId, h.scratch, 'call-1')
  sq.summary(h.runId)
  sq.timeline(h.runId, { kind: null, afterId: null, limit: null })
  sq.exchange(h.runId, 'ex-a', h.scratch)
  sq.diff(h.runId, 'ex-a', 'ex-b')
  sq.why(h.runId, { oracle: null, opSubstring: null, limit: null })
  assert.deepEqual(listing(), before)
  assert.deepEqual([statSync(sessionPath).mtimeMs, statSync(runPath).mtimeMs], mtimes)
})
