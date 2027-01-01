/**
 * Flash discovery scaling wave 2 (rung 1, hermetic, `$0`, well under 5s): first-class pass@k attempt groups on the Root's
 * `spawn_worker`.
 *
 *   1. Areas never refuse a spawn: any number of plain workers share one. A (k+1)th attempt and a k mismatch are refused.
 *   2. When one attempt of a group confirms, the host posts an `attempt_group` fact to the running siblings and Root.
 *   3. `finish_scan` stays ungated (`FINISH-SCAN-POLICY: a`): no attempt / lead state holds it.
 */
import { confirmedOracleRefs } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import { operationKey } from './helpers/branded-seams.ts'
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { SPAWN_WORKER_PI_TOOL } from '../src/server/engine/coding-swarm/coordinator-tool-surface.ts'
import {
  RootOrchestrator,
  type RootOrchestrationHost,
  type RootWorkerSpec,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import type { SwarmConfirmationInput } from '../src/server/engine/coding-swarm/shared-plane-receipts.ts'
import { SwarmBoard, type SwarmBoardEvent } from '../src/server/engine/coding-swarm/swarm-board.ts'
import type { SwarmLlmToolCall } from '../src/server/engine/coding-swarm/swarm-llm-types.ts'
import {
  buildWorkerSystemPrompt,
  SESSION_OPENING_TAIL,
  WORKER_WORKFLOW_LINE,
} from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import { emptySurfaceHost } from './helpers/root-surface-host.ts'
import { moneyLeft } from './helpers/main-part-money.ts'

const NOW = 1_000_000

const call = (name: string, args: unknown): SwarmLlmToolCall => ({
  id: `c-${name}`,
  type: 'function',
  function: { name, arguments: JSON.stringify(args) },
})

function harness() {
  const board = new SwarmBoard(() => assert.fail('no truncation expected'))
  const launched: RootWorkerSpec[] = []
  const counters: string[] = []
  const host: RootOrchestrationHost = {
    launch: spec => void launched.push(spec),
    isRunning: id => launched.some(s => s.workerId === id),
    stopWorker: () => 'not_running',
    activeChildren: () => 0,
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
    spendUsd: () => 0.25,
    mainPartMoney: () => moneyLeft(20, 0.25),
    elapsedSec: () => 30,
    counter: name => void counters.push(name),
  }
  const root = new RootOrchestrator({
    cfg: {
      budgetUsd: 20,
      deadlineMs: NOW + 600_000,
      concurrencyTopology: { explicitOverride: 12 },
    },
    board,
    host,
    rootId: 'root',
    hostMemory: () => ({ memAvailableBytes: 64 * 1024 ** 3, standbyReserveBytes: 0 }),
    leadPacket: () => null,
    now: () => NOW,
  })
  const spawn = async (args: Record<string, unknown>): Promise<string> => {
    const out = await root.dispatch(call('spawn_worker', { duty: 'prover', brief: 'b', ...args }))
    return out.kind === 'output' ? out.text : assert.fail('spawn never finishes')
  }
  return { board, root, launched, counters, spawn }
}

const confirm = (workerId: string, receiptId: string): SwarmConfirmationInput => ({
  kind: 'agentic',
  workerId,
  oracle: 'bola',
  settles: confirmedOracleRefs('bola', []),
  receiptId,
  operationKey: 'GET /items/:id',
  origin: null,
  proof: { kind: 'worker_script', scriptSource: 'return 1' },
})

describe('static prompt text', () => {
  it('drops the tenancy-only bias and the finish-early cues from the static prompt text', () => {
    assert.doesNotMatch(WORKER_WORKFLOW_LINE, /tenant|kovo\.matrix/)
    const root = buildWorkerSystemPrompt(
      {
        allowedOrigins: ['http://127.0.0.1:9'],
        personas: [],
        repo: null,
        kernel: { listOracles: () => [] },
        telemetry: { recordCounter: () => {} },
      },
      'http://127.0.0.1:9/',
      'root',
    )
    assert.doesNotMatch(
      `${root}\n${SESSION_OPENING_TAIL.root}`,
      /finish early|call finish_scan once/,
    )
  })
})

describe('pass@k attempt slots', () => {
  it('admits overlapping plain spawns and k attempt slots on one area; refuses a (k+1)th attempt', async () => {
    const { spawn, launched, counters } = harness()
    assert.match(await spawn({ area: 'src/api' }), /^spawned w1 /)
    assert.match(await spawn({ area: 'src/api/users' }), /^spawned w2 /)
    const attempt = { group: 'g1', k: 3 }
    for (const slot of [1, 2, 3])
      assert.match(
        await spawn({ area: 'src/api', attempt }),
        new RegExp(`^spawned w${slot + 2} .* attempt=g1#${slot}/3;`),
      )
    assert.equal(
      await spawn({ area: 'src/api', attempt }),
      "[host facts] spawn_worker refused: attempt group 'g1' has all k=3 slots running on area 'src/api'",
    )
    assert.equal(
      await spawn({ area: 'src/web', attempt: { group: 'g1', k: 2 } }),
      "[host facts] spawn_worker refused: attempt group 'g1' was declared with k=3",
    )
    assert.equal(counters.filter(c => c === 'root.spawn.refused_attempt').length, 2)
    assert.match(await spawn({ area: 'src/api', attempt: { group: 'g2', k: 2 } }), /g2#1\/2/)
    assert.ok(launched[2]!.brief.includes('\n[attempt g1 slot 1/3] 3 independent attempts'))
    assert.ok(
      Object.keys((SPAWN_WORKER_PI_TOOL.parameters as { properties: object }).properties).includes(
        'attempt',
      ),
    )
  })

  it('follows one board lead (#seq): any area; refuses a non-lead', async () => {
    const { spawn, board, launched } = harness()
    board.postNote('w9', 'plain note')
    board.postLead(
      'w9',
      'src/items',
      'owner check skipped',
      { kind: 'model_authored' },
      {
        origin: null,
        route: operationKey('GET /items/1'),
        oracle: 'bola',
      },
    )
    board.postLead('w9', 'src/items', 'free-text hunch', { kind: 'model_authored' })
    assert.match(await spawn({ area: 'src/items', lead: 1 }), /board #1 is not a kovo-board lead/)
    assert.match(
      await spawn({ area: 'src/items', lead: 2, attempt: { group: 'L2', k: 2 } }),
      / lead=#2;/,
    )
    assert.ok(
      launched[0]!.brief.includes(
        '[lead] #2 lead (w9) -> src/items [GET /items/:id bola]: owner check',
      ),
    )
    assert.match(await spawn({ area: 'src/web', lead: 3 }), / lead=#3;/)
  })
})

describe('attempt-group confirmation broadcast', () => {
  it('posts one host fact to the running sibling attempts and the Root when one attempt confirms', async () => {
    const { spawn, board } = harness()
    const attempt = { group: 'g7', k: 3 }
    for (let i = 0; i < 3; i += 1) await spawn({ area: 'src/items', attempt })
    await spawn({ area: 'src/items' })
    const before = board.head
    assert.notEqual(board.markConfirmed(confirm('w2', 'r1')), null)
    const posted = board.readDeltaSince(before).events
    assert.equal(posted.length, 2, 'the confirmation plus one attempt_group fact')
    const fact = posted[1] as Extract<SwarmBoardEvent, { kind: 'note' }>
    assert.ok(fact.kind === 'note' && fact.audience === 'attempt_group')
    assert.deepEqual([fact.group, fact.toWorkerIds], ['g7', ['w1', 'w3']])
    assert.match(
      fact.text,
      /^\[attempt_group g7\] w2 \(slot g7#2\/3, .*\) confirmed bola on GET \/items\/:id \(receipt r1\)/,
    )
    const sees = (id: string) =>
      board.readScopedDeltaFor(id, before).events.some(e => e.seq === fact.seq)
    assert.deepEqual(['w1', 'w2', 'w3', 'w4'].map(sees), [true, false, true, false])
    // The confirmation of w4 broadcasts nothing (it is no attempt).
    const head = board.head
    board.markConfirmed({ ...confirm('w4', 'r2'), operationKey: 'GET /items' })
    assert.equal(board.readDeltaSince(head).events.length, 1)
  })
})

describe('finish_scan stays ungated (FINISH-SCAN-POLICY: a)', () => {
  it('accepts the first valid call with attempt / lead state on the board and no child in flight', async () => {
    const { root, spawn, board } = harness()
    board.postLead('w9', 'src/items', 'unproven lead', { kind: 'model_authored' })
    await spawn({
      area: 'src/items',
      lead: 1,
      attempt: { group: 'g', k: 2 },
    })
    const out = await root.dispatch(
      call('finish_scan', { disposition: 'inconclusive', summary: 's' }),
    )
    assert.deepEqual(out, { kind: 'finished', disposition: 'inconclusive', summary: 's' })
  })
})
