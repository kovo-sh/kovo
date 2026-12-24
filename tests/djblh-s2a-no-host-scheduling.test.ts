/**
 * DJBLH S2a — live `NO-HOST-SCHEDULING` cutover (`<5s`, `$0`, real prompt renders / orchestrator / receipt plane /
 * worker loop over a scripted kernel):
 *
 *   (a) Turn 0 delivers raw host facts inline (personas + planted counts, observed routes, white-box structure) and the
 *       Root owns the full read / explore / prove loop: no Turn-0 blind fan-out imperative, no class-balance cue, no
 *       audit-vs-verify lane split in its brief, static head or opening tail;
 *   (b) `spawn_worker` offers no lens; its optional `mode` (C3-M5 sign-off) only frames the brief: a bare
 *       `{ area, brief }` spawn launches a full Script API worker;
 *   (c) every kernel-settled unconfirmed prove appends one `outcome: 'rejected'` raw fact line beside the
 *       `outcome: 'confirmed'` rows of `/kovo-shared/confirmed-findings.jsonl`;
 *   (d) an agent's own explore round admits each auto-matrix proof through its live stop facts (`{ kind: 'gated' }`:
 *       abort, operator deadline, USD budget), and the seam still drops the rows of an `off` round.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'

import { withoutExploreAutoMatrix } from '../src/server/core/ports/explore-auto-matrix.ts'
import { NO_AUTO_SETTLE } from '../src/server/core/ports/explore-auto-settle.ts'
import type {
  ExploreScriptOutcome,
  KernelExploreInput,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { renderRootBrief } from '../src/server/engine/coding-swarm/coordinator-prompts.ts'
import { SPAWN_WORKER_PI_TOOL } from '../src/server/engine/coding-swarm/coordinator-tool-surface.ts'
import {
  RootOrchestrator,
  type RootOrchestrationHost,
  type RootWorkerSpec,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import { CONFIRMED_FINDINGS_FILE } from '../src/server/engine/coding-swarm/shared-plane-readme.ts'
import {
  rejectedProveOf,
  SharedReceiptCapsules,
} from '../src/server/engine/coding-swarm/shared-plane-receipts.ts'
import { buildRootOrientationCard } from '../src/server/engine/coding-swarm/shared-plane-surface.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import type {
  SwarmLlmPort,
  SwarmLlmToolCall,
} from '../src/server/engine/coding-swarm/swarm-llm-types.ts'
import {
  buildWorkerSystemPrompt,
  SESSION_OPENING_TAIL,
} from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import {
  createSwarmRunLedger,
  runMinimalCodingWorker,
  type MinimalSwarmRuntime,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { renderWorkerModeLine } from '../src/server/engine/coding-swarm/worker-mode.ts'
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import { unwiredPremiseQuery } from './helpers/kernel-port-test-factory.ts'

const TARGET = 'http://127.0.0.1:9'
const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})
const tempDir = (tag: string): string => {
  const d = mkdtempSync(join(tmpdir(), `kovo-djblh-s2a-${tag}-`))
  dirs.push(d)
  return d
}

/** Every Turn-0 fan-out / lens / lane-split cue the cutover deleted. */
// Unconditional host-style fan-out cues. The model-decided, condition-gated spawn opening (multiple disjoint areas
// AND idle_worker_slots > 0) is asserted separately below: the model still decides, the host schedules nothing.
const SCHEDULING_CUES = [
  /fan (them|it) out/i,
  /balance the first spawn_worker lanes/,
  /Lane roles:/,
  /audit lanes/,
  /keeping idle worker slots filled/,
]

describe('(a) Turn-0 inline raw host facts, zero blind fan-out', () => {
  it('the card carries personas + planted counts beside the floor and observed surface', () => {
    const card = buildRootOrientationCard({
      whitebox: true,
      planeHostDir: tempDir('card'),
      observed: [],
      bootEvidence: [],
      authPaths: [],
      floorSummary: '3 deterministic probes ran, 0 confirmed.',
      personas: [
        { id: 'owner', canaryMarkers: ['m1', 'm2'] },
        { id: 'peer', canaryMarkers: ['m3'] },
        { id: 'anon' },
      ],
      maxBytes: 16_384,
    })
    const lines = card.text.split('\n')
    assert.ok(
      lines.includes(
        'Host deterministic floor (already ran): 3 deterministic probes ran, 0 confirmed.',
      ),
    )
    assert.ok(lines.includes('Personas (planted record markers): owner=2 peer=1 anon=0'))
    // The raw marker values never render: only their count.
    assert.equal(/\bm[123]\b/.test(card.text), false)
  })

  it('the Root brief, static head and opening tail hand the Root the full loop with no host scheduling cue', () => {
    const brief = renderRootBrief({
      target: `${TARGET}/`,
      targetMode: { kind: 'whitebox', repoRoot: '/repos', liveBaseUrl: TARGET },
      orientationCard: 'Personas (planted record markers): owner=2',
      maxChildren: 6,
      wireIndex: { path: '/kovo-shared/wire-index.jsonl' },
    })
    const head = buildWorkerSystemPrompt(
      {
        allowedOrigins: [TARGET],
        personas: [],
        repo: null,
        kernel: { listOracles: () => [] },
        telemetry: { recordCounter: () => {} },
      },
      `${TARGET}/`,
      'root',
    )
    for (const text of [brief, head, SESSION_OPENING_TAIL.root])
      for (const cue of SCHEDULING_CUES) assert.doesNotMatch(text, cue)
    assert.match(brief, /own the full loop/)
    assert.match(brief, /spawn_worker delegates an independent source area/)
    assert.ok(brief.includes('Personas (planted record markers): owner=2'), 'the card is inlined')
    assert.match(head, /you own the full loop/)
    // The spawn opening is ONE model decision gated on raw facts (the opening tail only), with no stay-solo cue.
    assert.doesNotMatch(head, /spawn_worker sub-workers/)
    assert.equal(brief.includes('Action for this turn:'), false)
    assert.match(SESSION_OPENING_TAIL.root, /multiple disjoint areas/)
    assert.match(SESSION_OPENING_TAIL.root, /idle_worker_slots > 0/)
    assert.match(SESSION_OPENING_TAIL.root, /one disjoint area each/)
    assert.doesNotMatch(SESSION_OPENING_TAIL.root, /solo|single-area/)
  })
})

const call = (name: string, args: unknown): SwarmLlmToolCall => ({
  id: `c-${name}`,
  type: 'function',
  function: { name, arguments: JSON.stringify(args) },
})

function orchestrator() {
  const launched: RootWorkerSpec[] = []
  const host: RootOrchestrationHost = {
    launch: spec => void launched.push(spec),
    isRunning: id => launched.some(s => s.workerId === id),
    stopWorker: () => 'not_running',
    activeChildren: () => launched.length,
    activeModes: () => ({ finder: 0, prover: 0 }),
    uncollectedReports: () => 0,
    waitForWorkers: async () => ({ text: '{}', reports: 0, openLeads: 0 }),
    provesRun: () => ({ authz: 0, nonAuthz: 0 }),
    confirmed: () => ({ authz: 0, nonAuthz: 0 }),
    unresolvedTransportErrorProves: () => 0,
    repeatedRejectClasses: () => [],
    proveRejects: () => ({
      split: { notApplicable: 0, noRound: 0, hostUnarmed: 0, kernelOpen: 0, transient: 0 },
    }),
    forbiddenShare: () => ({ forbidden: 0, sends: 0 }),
    authenticatedPersonaSends: () => [],
    personaExchanges: () => [],
    openFrontier: () => ({ tier0Open: [] }),
    sourceModulesProgress: () => ({ inspected: 0, total: 0, dirsTouched: 0, dirsTotal: 0 }),
    unprobedRouteFamilies: () => [],
    routeCoverage: () => ({
      redirected_writes: [],
      unprovedLive2xxOps: [],
      routeStrataGaps: [],
      untouchedDirs: [],
      unprobedRoutes: [],
      notFoundOnlyRoutes: [],
      observedLivePrefixes: [],
      unprefixedNotFoundOnly: [],
      thrashRoutes: [],
    }),
    spendUsd: () => 0,
    elapsedSec: () => 0,
    counter: () => {},
  }
  const board = new SwarmBoard(() => assert.fail('no truncation expected'))
  const now = 1_000_000
  const root = new RootOrchestrator({
    cfg: { budgetUsd: 20, deadlineMs: now + 1_800_000 },
    board,
    host,
    rootId: 'root',
    hostMemory: { memAvailableBytes: 64 * 1024 ** 3, standbyReserveBytes: 0 },
    leadPacket: () => null,
    now: () => now,
  })
  return { root, launched, board }
}

describe('(b) spawn_worker: no forced lens, no audit-vs-verify split', () => {
  it('the schema offers no lens; the optional mode is the C3-M5 finder / prover framing', () => {
    const params = SPAWN_WORKER_PI_TOOL.parameters as {
      properties: Record<string, unknown>
      required: string[]
    }
    assert.deepEqual(Object.keys(params.properties).sort(), [
      'area',
      'attempt',
      'brief',
      'lead',
      'mode',
    ])
    assert.deepEqual(params.required, ['area', 'brief'])
    const text = JSON.stringify(SPAWN_WORKER_PI_TOOL)
    for (const token of ['lens', 'audit', 'mode=', 'cross_tenant', 'browser_client'])
      assert.equal(text.includes(token), false, token)
    assert.match(
      SPAWN_WORKER_PI_TOOL.description,
      /^Launch one parallel sub-worker on an independent area while you investigate another/,
    )
  })

  it('a bare { area, brief } spawn launches a full Script API worker with no lens paragraph', async () => {
    const { root, launched, board } = orchestrator()
    const out = await root.dispatch(
      call('spawn_worker', { area: 'src/api', brief: 'check owners' }),
    )
    assert.equal(out.kind, 'output')
    assert.match(out.kind === 'output' ? out.text : '', /^spawned w1 area='src\/api'; /)
    assert.deepEqual(
      launched.map(s => [s.workerId, s.area, s.brief]),
      [['w1', 'src/api', `${renderWorkerModeLine('finder')}\ncheck owners`]],
    )
    board.dispose()
  })
})

describe('(c) raw reject facts ride confirmed-findings.jsonl', () => {
  it('appends outcome=rejected lines (held until the plane binds) beside outcome=confirmed rows', t => {
    const hostDir = tempDir('plane')
    const counts: Record<string, number> = {}
    const board = new SwarmBoard(() => undefined)
    const capsules = new SharedReceiptCapsules({
      runId: 'run-djblh-s2a',
      secrets: () => [],
      count: (name, delta = 1) => void (counts[name] = (counts[name] ?? 0) + delta),
    })
    board.bindReceiptPlane(capsules)
    t.after(() => {
      capsules.dispose()
      board.dispose()
    })
    const disposition = {
      kind: 'not_applicable',
      operationKey: 'GET /api/orders/:id cross_tenant_read',
      reasonCode: 'enforced_control',
      scope: { kind: 'actor', persona: 'bob' },
    } as const
    const input = { oracle: 'cross_tenant_read', targetPath: '/api/orders/7' }
    assert.equal(rejectedProveOf(input, { confirmed: true }, disposition, 'w1'), null)
    const rejected = rejectedProveOf(input, { confirmed: false }, disposition, 'w1')
    assert.ok(rejected)
    capsules.recordReject(rejected)
    capsules.bindPlane({ hostDir, mountedAt: '/kovo-shared' })
    board.markConfirmed({
      kind: 'floor',
      workerId: 'floor',
      oracle: 'bola',
      receiptId: 'rcpt-1',
      operationKey: 'GET /api/docs/:id',
    })
    const lines = readFileSync(join(hostDir, CONFIRMED_FINDINGS_FILE), 'utf8')
      .split('\n')
      .filter(Boolean)
      .map(l => JSON.parse(l) as Record<string, unknown>)
    assert.deepEqual(lines[0], {
      outcome: 'rejected',
      workerId: 'w1',
      oracle: 'cross_tenant_read',
      disposition: 'not_applicable',
      reasonCode: 'enforced_control',
      operationKey: 'GET /api/orders/:id cross_tenant_read',
      targetPath: '/api/orders/7',
      scope: { kind: 'actor', persona: 'bob' },
    })
    assert.equal(lines[1]?.['outcome'], 'confirmed')
    assert.equal(lines[1]?.['receiptId'], 'rcpt-1')
    assert.equal(counts['shared_plane.reject_fact_written'], 1)
  })
})

/** One explore round whose runtime still returns host auto-matrix rows. */
const ROUND: ExploreScriptOutcome = {
  ok: true,
  exitCode: 0,
  consoleLines: [],
  notes: [],
  browserExchanges: 0,
  autoSettle: NO_AUTO_SETTLE,
  exchanges: [],
  autoMatrix: [
    {
      owner: 'a',
      replay: { trigger: 'canary_bytes', headers: {} },
      url: `${TARGET}/api/docs/5`,
      endpoint: `GET ${TARGET}/api/docs/:id`,
      verdict: { kind: 'pending' },
    },
  ],
}

function scriptedLlm(): SwarmLlmPort {
  let calls = 0
  const usage = { inputTokens: 10, cachedInputTokens: 0, outputTokens: 5, costUsd: 0 }
  return {
    model: 'mock',
    contextWindow: 200_000,
    calls: () => calls,
    spendUsd: () => 0,
    async complete() {
      calls += 1
      const args = { command: 'kovo-run', stdin: "await kovo.http('a', '/api/docs/5')" }
      const fn = { name: 'bash', arguments: JSON.stringify(args) }
      const toolCalls = calls === 1 ? [{ id: 'c0', type: 'function' as const, function: fn }] : []
      return {
        text: 'probe',
        toolCalls,
        finishReason: toolCalls.length > 0 ? 'tool_calls' : 'stop',
        usage,
        model: 'mock',
      }
    },
  }
}

describe('(d) worker-explore auto_matrix is gated on the session stop facts', () => {
  it('admits a row only while the session is live and the run stop gate admits new work', async () => {
    const explores: KernelExploreInput[] = []
    const llm = scriptedLlm()
    const ac = new AbortController()
    let gateAdmits = true // the run stop gate's pure `admits()` read (any trip, spent USD, passed deadline)
    const rt: MinimalSwarmRuntime = {
      ...inertScanRuntimePorts(),
      allowedOrigins: [TARGET],
      llm,
      personas: [{ id: 'a', authenticated: true, tenant: 't1', role: null }],
      broker: { send: async () => ({ status: 200, headers: {}, body: '' }), factLogCount: () => 0 },
      kernel: {
        queryRbacPremise: unwiredPremiseQuery,
        postSourceLead: () => {},
        prove: async i => ({
          confirmed: false,
          oracle: i.oracle,
          reasonCode: 'insufficient_evidence',
        }),
        listOracles: () => ['tenancy_canary'],
        runProofScript: async () => assert.fail('the model never proves in this round'),
        runExploreScript: async i => (explores.push(i), withoutExploreAutoMatrix(ROUND)),
      },
      vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
      repo: null,
      transcript: { recordTurn: () => {}, flush: async () => {} },
      telemetry: {
        recordEvent: () => undefined,
        recordCounter: () => {},
        spendUsd: () => 0,
        elapsedSec: () => 1,
      },
      surface: { read: () => null },
    }
    const board = new SwarmBoard(() => {})
    await runMinimalCodingWorker({
      role: { kind: 'child', brief: '' } as const,
      rt,
      llm,
      board,
      ledger: createSwarmRunLedger(),
      workerId: 'w1',
      area: 'repo:svc',
      target: TARGET,
      sessionId: 's-w1',
      scratchDir: join(tempDir('worker'), 'w1'),
      signal: ac.signal,
      admitTurn: () => true,
      admitsWork: () => gateAdmits,
      contextWindow: 32_000,
      toolOutputMaxBytes: 16_384,
      budgetUsd: 50,
      deadlineMs: () => null,
    })
    assert.equal(explores.length, 1)
    const admission = explores[0]!.autoMatrix
    assert.ok(admission.kind === 'gated')
    assert.equal(admission.admit(), true, 'live session, the run gate admits')
    gateAdmits = false
    assert.equal(admission.admit(), false, 'the run stop gate refuses new work')
    gateAdmits = true
    assert.equal(admission.admit(), true, 'the gate is re-read per row')
    ac.abort()
    assert.equal(admission.admit(), false, 'aborted')
    assert.equal(board.confirmedCount, 0)
    board.dispose()
  })

  it('an off round carries no auto-matrix rows', () => {
    const out = withoutExploreAutoMatrix(ROUND)
    assert.equal('autoMatrix' in out, false)
    assert.equal(out.exitCode, 0)
  })
})
