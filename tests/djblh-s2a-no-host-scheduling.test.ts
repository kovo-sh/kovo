/**
 * DJBLH S2a — live `NO-HOST-SCHEDULING` cutover (`<5s`, `$0`, real prompt renders / orchestrator / receipt plane):
 *
 *   (a) Turn 0 delivers raw host facts inline (personas + planted counts, observed routes, white-box structure) and the
 *       Root owns the full read / explore / prove loop: no Turn-0 blind fan-out imperative, no class-balance cue, no
 *       audit-vs-verify lane split in its brief, static head or opening tail;
 *   (b) `spawn_worker` offers no lens; its optional `mode` (C3-M5 sign-off) only frames the brief: a bare
 *       `{ duty, area, brief }` spawn launches a full Script API worker;
 *   (c) every kernel-settled unconfirmed prove appends one `outcome: 'rejected'` raw fact line beside the
 *       `outcome: 'confirmed'` rows of `/kovo-shared/confirmed-findings.jsonl`.
 */
import assert from 'node:assert/strict'
import { operationKey } from './helpers/branded-seams.ts'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'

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
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import type { SwarmLlmToolCall } from '../src/server/engine/coding-swarm/swarm-llm-types.ts'
import {
  buildWorkerSystemPrompt,
  SESSION_OPENING_TAIL,
} from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import { workerDutyLine } from '../src/server/engine/coding-swarm/worker-mode.ts'
import { emptySurfaceHost } from './helpers/root-surface-host.ts'
import { moneyLeft } from './helpers/main-part-money.ts'

const PROVER_LINE = workerDutyLine('prover')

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
// with source mounted) is asserted separately below: the model still decides, the host schedules nothing.
const SCHEDULING_CUES = [
  /fan (them|it) out/i,
  /balance the first spawn_worker lanes/,
  /Lane roles:/,
  /audit lanes/,
  /keeping idle worker slots filled/,
]

describe('(a) Turn-0 inline raw host facts, zero blind fan-out', () => {
  it('the Root brief, static head and opening tail carry no host scheduling cue; a solo Root owns the full loop', () => {
    const briefOf = (maxChildren: number): string =>
      renderRootBrief({
        target: `${TARGET}/`,
        maxChildren,
        wireIndex: { path: '/kovo-shared/wire-index.jsonl' },
      })
    const headOf = (kind: 'root' | 'root_solo'): string =>
      buildWorkerSystemPrompt(
        {
          allowedOrigins: [TARGET],
          personas: [],
          kernel: { listOracles: () => [] },
          telemetry: { recordCounter: () => {} },
        },
        `${TARGET}/`,
        kind,
      )
    const roots = [
      { brief: briefOf(6), head: headOf('root'), solo: false },
      { brief: briefOf(0), head: headOf('root_solo'), solo: true },
    ]
    for (const { brief, head, solo } of roots) {
      for (const text of [brief, head, SESSION_OPENING_TAIL.root])
        for (const cue of SCHEDULING_CUES) assert.doesNotMatch(text, cue)
      assert.equal(/own the full loop/.test(brief), solo)
      assert.match(brief, /spawn_worker delegates an independent source area/)
      assert.equal(/you own the full loop/.test(head), solo)
      // The spawn opening is ONE model decision gated on raw facts (the opening tail only), with no stay-solo cue.
      assert.doesNotMatch(head, /spawn_worker sub-workers/)
      assert.equal(brief.includes('Action for this turn:'), false)
    }
    assert.match(SESSION_OPENING_TAIL.root, /multiple disjoint areas/)
    assert.match(SESSION_OPENING_TAIL.root, /within the remaining budget/)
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
    uncollectedReports: () => 0,
    provesRun: () => ({ authz: 0, nonAuthz: 0 }),
    confirmed: () => ({ authz: 0, nonAuthz: 0 }),
    unresolvedTransportErrorProves: () => 0,
    repeatedRejectClasses: () => [],
    proveRejects: () => ({
      split: {
        policySealed: 0,
        notApplicable: 0,
        noRound: 0,
        hostUnarmed: 0,
        kernelOpen: 0,
        transient: 0,
      },
    }),
    forbiddenShare: () => ({ forbidden: 0, sends: 0 }),
    authenticatedPersonaSends: () => [],
    personaExchanges: () => [],
    ...emptySurfaceHost(),
    spendUsd: () => 0,
    mainPartMoney: () => moneyLeft(20, 0),
    elapsedSec: () => 0,
    counter: () => {},
  }
  const board = new SwarmBoard()
  const now = 1_000_000
  const root = new RootOrchestrator({
    cfg: { budgetUsd: 20, deadlineMs: now + 1_800_000 },
    board,
    host,
    rootId: 'root',
    hostMemory: () => ({ memAvailableBytes: 64 * 1024 ** 3, standbyReserveBytes: 0 }),
    leadPacket: () => null,
    now: () => now,
  })
  return { root, launched, board }
}

describe('(b) spawn_worker: no forced lens, no audit-vs-verify split', () => {
  it('the schema offers no lens and no mode: only the duty of the worker', () => {
    const params = SPAWN_WORKER_PI_TOOL.parameters as {
      properties: Record<string, unknown>
      required: string[]
    }
    assert.deepEqual(Object.keys(params.properties).sort(), [
      'area',
      'attempt',
      'brief',
      'duty',
      'fork_from',
      'lead',
    ])
    assert.deepEqual(params.required, ['area', 'brief', 'duty'])
    const text = JSON.stringify(SPAWN_WORKER_PI_TOOL)
    for (const token of ['lens', 'mode=', 'cross_tenant', 'browser_client'])
      assert.equal(text.includes(token), false, token)
    assert.match(
      SPAWN_WORKER_PI_TOOL.description,
      /^Launch one parallel sub-worker on an area or a lead \(idle slots = spare wall\)\./,
    )
  })

  it('a bare { duty, area, brief } spawn launches a full Script API worker with no lens paragraph', async () => {
    const { root, launched, board } = orchestrator()
    const out = await root.dispatch(
      call('spawn_worker', { duty: 'prover', area: 'src/api', brief: 'check owners' }),
    )
    assert.equal(out.kind, 'output')
    assert.match(out.kind === 'output' ? out.text : '', /^spawned w1 area='src\/api'; /)
    assert.deepEqual(
      launched.map(s => [s.workerId, s.area, s.brief]),
      [['w1', 'src/api', `${PROVER_LINE}\ncheck owners`]],
    )
    board.dispose()
  })
})

describe('(c) raw reject facts ride confirmed-findings.jsonl', () => {
  it('appends outcome=rejected lines (held until the plane binds) beside outcome=confirmed rows', t => {
    const hostDir = tempDir('plane')
    const counts: Record<string, number> = {}
    const board = new SwarmBoard()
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
      operation: operationKey('GET /api/orders/:id'),
      origin: null,
      targetPath: null,
      oracle: 'cross_tenant_read',
      reasonCode: 'enforced_control',
      scope: { kind: 'actor', persona: 'bob' },
      tier1Reach: null,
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
      origin: null,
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
