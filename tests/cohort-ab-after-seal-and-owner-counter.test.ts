/**
 * Rung 1 (`<5s`, `$0`, no internal mocks): a prover is told which operation is sealed before it proves it again, and the
 * owner reads the policy review counts reach the readers of `engineCounters`. Every seal comes from the real prover and
 * kernel over a loopback app; the board, the session, the engine, the store and the close are the product's own.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { readRunEngineCounters } from '../scripts/lib/upper-bound-diagnostics.ts'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import { createSwarmRunLedger } from '../src/server/engine/coding-swarm/swarm-run-ledger.ts'
import { runKovoBoardCommand } from '../src/server/engine/coding-swarm/kovo-board-command.ts'
import { WorkerScratch } from '../src/server/engine/coding-swarm/run-artifacts.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { SourceRouteSink } from '../src/server/engine/coding-swarm/source-route-sink.ts'
import {
  deliverBoardDelta,
  freshTurnBoundary,
} from '../src/server/engine/coding-swarm/turn-boundary.ts'
import { WorkerSession } from '../src/server/engine/coding-swarm/worker-checkpoint.ts'
import type {
  SwarmLlmPort,
  SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import type { MinimalWorkerOptions } from '../src/server/engine/coding-swarm/worker-session-options.ts'
import { collectRunSensorHealth } from '../src/server/orchestration/run-sensor-health-summary.ts'
import type { KernelInputSnapshotV1 } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  crossScript,
  proveOnForks,
  TWO_WORKSPACES,
  useAuthzLoopbackHost,
} from './helpers/authz-core-loopback.ts'
import { ACQUITS, closeScan, stripped } from './helpers/close-scan.ts'
import { endsByTask } from './helpers/ends-by-task.ts'
import { chaosRuntime } from './helpers/engine-chaos-harness.ts'
import { kx } from './helpers/review-lead-premise-fixture.ts'
import { tappedHop } from './helpers/route-hops.ts'
import { boardLeadHost, factBoundBoard } from './helpers/swarm-board-test-factory.ts'
import { hostOnlySession } from './helpers/worker-session-options.ts'

useAuthzLoopbackHost()

const ORACLE = 'cross_tenant_read'
const REPORT = 'GET /api/reports/:id'
const [FIRST, SECOND] = ['515d5f76', '9ab04c21'].map(
  id => `/api/reports/rep_${id}-d00f-44d0-b9fc-81a175a3c2ba`,
) as [string, string]

let proved: Promise<ProofScriptOutcome> | null = null
/** Mia's real sealed read. `path`: the object this round made, since every round mints its own. */
async function sealedRead(path: string): Promise<ProofScriptOutcome> {
  proved ??= proveOnForks({
    ...{ oracle: ORACLE, tenants: TWO_WORKSPACES, guard: 'none' },
    script: crossScript(false).replaceAll('%72eports', 'reports'),
  }).then(({ out, why }) => {
    assert.equal(out.reasonCode, 'effect_policy_open', why)
    return out
  })
  const out = await proved
  const probe = out.decisive?.probe ?? assert.fail('the seal attests its probe')
  return { ...out, decisive: { ...out.decisive, probe: { ...probe, wireRoute: path } } }
}

function scratchDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-cohort-ab-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** The production board over a ledger that saw the operation answer, so it is a row of the open work. */
async function harness(t: TestContext) {
  const origin = (await sealedRead(FIRST)).probeOrigin!
  const { board } = factBoundBoard()
  const ledger = new RunSurfaceLedger()
  board.leads.bindDeclaredVariants(ledger)
  const routeLedger = new RunSurfaceAdapter({
    ...{ ledger, target: origin, counter: () => {}, onAnomaly: () => {} },
    personas: ['olga', 'mia', 'vic'].map(id => ({ id, authenticated: true })),
  })
  const url = `${origin}/api/reports/7`
  routeLedger.recordHop(tappedHop({ url, persona: 'mia', status: 200, exchangeId: 'x1' }))
  const sources = new SourceRouteSink()
  const repoRoot = scratchDir(t)
  const plane = { hostDir: join(repoRoot, 'shared'), mountedAt: '/kovo-shared' }
  sources.bind({ repoRoot, plane, routeLedger, spillRouteCoverage: () => {} })
  return {
    ...{ board, sealedAt: REPORT.replace(' ', ` ${origin}`) },
    ok: (workerId: string, ...argv: string[]) => {
      const said = runKovoBoardCommand(board, workerId, argv, undefined, sources, boardLeadHost())
      assert.equal(said.exitCode, 0, said.text)
    },
    seal: async (workerId: string, round: string, path: string) =>
      board.leads.observeProof(workerId, [round], await sealedRead(path)),
    sealEvents: () => board.readDeltaSince(0).events.filter(e => e.kind === 'policy_sealed'),
    /** A prover's real session: each `next` is one turn boundary, and returns what it appended. */
    session: (workerId: string) => {
      const dir = scratchDir(t)
      const llm: SwarmLlmPort = {
        ...{ model: 'fixture', calls: () => 0, spendUsd: () => 0 },
        complete: () => assert.fail('no model is asked'),
      }
      const o: MinimalWorkerOptions = {
        ...{ rt: chaosRuntime({ runId: 'cohort-ab', target: origin, llm }).rt, llm, board },
        ...{ ledger: createSwarmRunLedger(), workerId, area: 'src', target: origin },
        ...{ sessionId: `cohort-ab:${workerId}`, ...hostOnlySession(dir) },
        ...{ signal: t.signal, admitTurn: () => true },
        ...{ contextWindow: 64_000, toolOutputMaxBytes: 16_384 },
        role: { kind: 'subworker', duty: 'prover', brief: 'x' },
      }
      const session = new WorkerSession({
        ...{ o, scratch: new WorkerScratch(dir, undefined), systemPrompt: 'SYSTEM' },
        ...{ outputsDir: join(dir, 'outputs'), now: () => 0 },
        ...{ counter: () => {}, swarmCounter: () => {} },
        stats: () => ({ turns: 0, toolCalls: 0, spills: 0 }),
        observeRestart: (_reason, restart) => restart(),
      })
      const state = freshTurnBoundary()
      const deps = {
        ...{ o, session, swarmCounter: () => {} },
        readWire: (cursor: number) => ({ rows: [], cursor }),
      }
      return async (): Promise<string[]> => {
        const before = session.snapshot().map(m => JSON.stringify(m))
        await deliverBoardDelta(deps, state)
        const after = session.snapshot()
        const kept = after.slice(0, before.length).map(m => JSON.stringify(m))
        assert.deepEqual(kept, before, 'a boundary only appends')
        return after.slice(before.length).map(m => String(m.content))
      }
    },
  }
}

describe('a seal names the operation, not the object its round minted', () => {
  it('so a second round on another object is the same news, told once', async t => {
    const h = await harness(t)
    h.ok('w5', 'lead', 'src', '--route', REPORT, '--oracle', 'csrf_bypass', 'no token on it')
    await h.seal('w2', 'p1', FIRST)
    await h.seal('w3', 'p1', SECOND)
    assert.equal(h.sealEvents().length, 1)
    const update = (await h.session('w6')()).find(m => m.startsWith('Board update')) ?? ''
    const line = `policy_sealed access control on ${h.sealedAt} by w2: mia:tenancy_canary(w2:p1)`
    assert.ok(update.includes(line), update)
    assert.ok(!update.includes('rep_'), update)
  })

  it('on another operation it is news of its own', async t => {
    const h = await harness(t)
    for (const route of [REPORT, 'GET /api/invoices/:id'])
      h.ok('w5', 'lead', 'src', '--route', route, '--oracle', 'csrf_bypass', 'no token on it')
    await h.seal('w2', 'p1', FIRST)
    await h.seal('w2', 'p2', FIRST.replace('reports', 'invoices'))
    assert.equal(h.sealEvents().length, 2)
  })
})

describe('the prover on a row of the open work', () => {
  it('is told of its own seal there at its next turn, once, and a bystander is not', async t => {
    const h = await harness(t)
    const [holder, bystander] = [h.session('w1'), h.session('w4')]
    h.ok('w1', 'claim', REPORT)
    assert.deepEqual(await holder(), [], 'nothing is sealed yet')
    await h.seal('w1', 'p1', FIRST)
    const [told = '', ...more] = await holder()
    assert.deepEqual(more, [])
    assert.ok(told.startsWith('[host seal]'), told)
    assert.deepEqual(told.split('\n').slice(1), [
      `[the open-work row you hold] ${h.sealedAt} sealed=mia:tenancy_canary(w1:p1)`,
    ])
    assert.deepEqual(await holder(), [], 'once')
    assert.deepEqual(await bystander(), [])
  })

  it('is told nothing once it moved on to another row', async t => {
    const h = await harness(t)
    const holder = h.session('w1')
    h.ok('w1', 'claim', REPORT)
    h.ok('w1', 'release', REPORT)
    await h.seal('w1', 'p1', FIRST)
    assert.deepEqual(await holder(), [])
  })
})

it('a checkpoint hands a prover its own seals back before its first turn, and nothing to one without', async () => {
  const out = await sealedRead(FIRST)
  const reply = (inputTokens: number, tools: readonly (readonly [string, object])[]) =>
    ({
      ...{ text: 'on it', finishReason: tools.length > 0 ? 'tool_calls' : 'stop' },
      toolCalls: tools.map(([name, args], i) => ({
        ...{ id: `c${inputTokens}-${i}`, type: 'function' },
        function: { name, arguments: JSON.stringify(args) },
      })),
      usage: { inputTokens, cachedInputTokens: 0, outputTokens: 5, costUsd: 0 },
      model: 'fixture',
    }) as SwarmLlmResponse
  const bash = (command: string) => ['bash', { command }] as const
  const spawn = ['spawn_worker', { duty: 'prover', area: 'src', brief: 'go on' }] as const
  const FULL = 199_000
  const scripts: Readonly<Record<string, readonly SwarmLlmResponse[]>> = {
    coordinator: [reply(20, [spawn, spawn]), reply(20, [])],
    w1: [
      reply(20, [bash(`kovo-run --prove ${ORACLE} -e 'return 1'`)]),
      reply(FULL, [bash('kovo-board leads')]),
    ],
    w2: [reply(FULL, [bash('kovo-board leads')])],
  }
  /** What each conversation held at its first turn. */
  const opened = new Map<string, readonly string[]>()
  const { rt } = chaosRuntime({
    ...{ runId: 'cohort-ab-reset', target: 'http://app-a.test' },
    llm: endsByTask({
      ...{ model: 'fixture', contextWindow: 200_000, calls: () => 0, spendUsd: () => 0 },
      complete: async req => {
        const { id, turn } = req.conversation!
        if (!opened.has(id))
          opened.set(
            id,
            req.messages.map(m => String(m.content ?? '')),
          )
        const end = ['finish_scan', { disposition: 'inconclusive', summary: 'done' }] as const
        return scripts[id]?.[turn] ?? reply(20, id === 'coordinator' ? [end] : [])
      },
    }),
    kernel: { runProofScript: async () => out },
  })
  await codingSwarmEngine.run(rt, {
    ...{ target: 'http://app-a.test', budgetUsd: 50, deadlineMs: undefined },
    concurrencyTopology: { explicitOverride: 3 },
    signal: AbortSignal.timeout(8_000),
  })
  const sealsIn = (id: string) =>
    (opened.get(id) ?? assert.fail(`${id} never opened: ${[...opened.keys()].join(' ')}`))
      .filter(m => m.startsWith('[host seal]'))
      .flatMap(m => m.split('\n').slice(1))
  const on = REPORT.replace(' ', ` ${out.probeOrigin}`)
  assert.deepEqual(sealsIn('w1.r1'), [
    `[proved by you before this conversation] ${on} sealed=mia:tenancy_canary(w1:p1)`,
  ])
  assert.deepEqual(sealsIn('w2.r1'), [])
})

it('the owner reads a review counts reach the readers of engineCounters, beside the engine totals', async t => {
  const s = await closeScan(t)
  const { storage, runId } = s
  const snapshot = JSON.parse(
    JSON.stringify(stripped()).replaceAll('/orgs/org-a/', '/orgs/7/'),
  ) as KernelInputSnapshotV1
  const org = kx('org', 4.5, 'GET', '/api/orgs/7', 'owner_a', 200, {
    ...{ id: 7, user: { id: 1 } },
  }) as KernelInputSnapshotV1['facts'][number]
  s.seal({
    ...{ ...snapshot, facts: [...snapshot.facts, org] },
    claims: { ...snapshot.claims, controls: [org.exchangeId] },
  })
  s.record(
    ['owner_a', 'member_a'].map((who, i) => ({
      ...{ who, status: 200, method: 'GET', path: '/api/me' },
      response: JSON.stringify({ id: i + 1, login: who }),
    })),
  )
  const session = s.open()
  // The engine reports its totals when its loop ends, before the close reviews anything.
  const engineCounters = { 'board.lead_opened': 3, 'coding_prove.sensors.oob.landed': 2 }
  storage.event(runId, 'v9.option7.completed', 'done', { engineCounters })
  const sensors = collectRunSensorHealth(storage.db, runId)
  await s.close(session, 'complete', async () => ACQUITS)

  const events = storage.eventsAfter(runId, 0)
  const settled = events.find(e => e.kind === 'policy.tier2_judged.settled')?.detail
  const reads = settled?.ownerIdentityCount
  assert.ok(typeof reads === 'number' && reads > 0, JSON.stringify(settled))
  const read = readRunEngineCounters(storage, runId)
  assert.equal(read.get('policy.review.owner_identity_reads'), reads)
  // A reader that takes the last snapshot alone finds the engine's own totals there too, each counted once.
  const last = events.findLast(e => 'engineCounters' in e.detail)?.detail.engineCounters
  const { 'policy.review.owner_identity_reads': shown, ...rest } = last as Record<string, number>
  assert.equal(shown, reads)
  for (const [name, n] of Object.entries(engineCounters)) assert.equal(rest[name], n, name)
  assert.deepEqual(collectRunSensorHealth(storage.db, runId), sensors, 'no total is added twice')
})
