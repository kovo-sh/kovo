/**
 * Flash discovery scaling wave 2 (rung 1, hermetic, `$0`, well under 5s): shared-prefix orthogonal lenses and
 * first-class pass@k composite leases on the Root's `spawn_worker`.
 *
 *   1. KV prefix: the `child_verify` system prompt is byte-identical across `general` and every lens; the lens
 *      paragraph lands only in the opening brief (`renderRootWorkerBrief`).
 *   2. Composite `(area, lens, attempt slot)` leases: distinct lenses and the k slots of one attempt group lease the same
 *      area concurrently; an identical composite lease, a (k+1)th attempt and a k mismatch are refused.
 *   3. When one attempt of a group confirms, the host posts an `attempt_group` fact to the running siblings and Root.
 *   4. `finish_scan` stays ungated (`FINISH-SCAN-POLICY: a`): no lens / attempt / lead state holds it.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { renderRootWorkerBrief } from '../src/server/engine/coding-swarm/coordinator-prompts.ts'
import {
  SPAWN_WORKER_PI_TOOL,
  SWARM_LENSES,
} from '../src/server/engine/coding-swarm/coordinator-tool-surface.ts'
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
  type WorkerPromptRuntime,
} from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'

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
    waitForWorkers: async () => ({ text: '{}', reports: 0, openLeads: 0 }),
    provesRun: () => ({ authz: 0, nonAuthz: 0 }),
    confirmed: () => ({ authz: 0, nonAuthz: 0 }),
    unresolvedTransportErrorProves: () => 0,
    repeatedRejectClasses: () => [],
    proveRejects: () => ({
      split: { notApplicable: 0, gap: 0, transient: 0 },
    }),
    forbiddenShare: () => ({ forbidden: 0, sends: 0 }),
    authenticatedPersonaSends: () => [],
    personaExchanges: () => [],
    openFrontier: () => ({ tier0Open: [] }),
    sourceModulesProgress: () => ({ inspected: 0, total: 0, dirsTouched: 0, dirsTotal: 0 }),
    unprobedRouteFamilies: () => [],
    routeCoverage: () => ({
      unprovedLive2xxOps: [],
      routeStrataGaps: [],
      untouchedDirs: [],
      unprobedRoutes: [],
      notFoundOnlyRoutes: [],
      observedLivePrefixes: [],
      unprefixedNotFoundOnly: [],
      thrashRoutes: [],
    }),
    spendUsd: () => 0.25,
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
    now: () => NOW,
  })
  const spawn = async (args: Record<string, unknown>): Promise<string> => {
    const out = await root.dispatch(call('spawn_worker', { brief: 'b', ...args }))
    return out.kind === 'output' ? out.text : assert.fail('spawn never finishes')
  }
  return { board, root, launched, counters, spawn }
}

const confirm = (workerId: string, receiptId: string): SwarmConfirmationInput => ({
  kind: 'agentic',
  workerId,
  oracle: 'bola',
  receiptId,
  operationKey: 'GET /items/:id',
  proof: { kind: 'worker_script', scriptSource: 'return 1' },
})

describe('shared-prefix lenses', () => {
  it('keeps ONE byte-identical child_verify system prompt; the lens paragraph rides the opening brief only', async () => {
    const rt: WorkerPromptRuntime = {
      allowedOrigins: ['http://127.0.0.1:9'],
      personas: [],
      repo: null,
      kernel: { listOracles: () => ['bola'] },
      telemetry: { recordCounter: () => {} },
    }
    const system = buildWorkerSystemPrompt(rt, 'http://127.0.0.1:9/', 'child_verify')
    const { spawn, launched } = harness()
    assert.match(await spawn({ area: 'src/items' }), /^spawned w1 mode=verify area='src\/items'; /)
    for (const lens of SWARM_LENSES)
      assert.match(await spawn({ area: 'src/items', lens }), new RegExp(` lens=${lens}; `))
    const briefs = launched.map(spec => renderRootWorkerBrief(spec.workerId, spec))
    assert.equal(
      briefs[0],
      '[root brief for w1 — mode verify, area src/items]\nb',
      'general brief unchanged',
    )
    SWARM_LENSES.forEach((lens, i) => {
      assert.ok(briefs[i + 1]!.includes(`Lens ${lens}:`), lens)
      assert.equal(system.includes(`Lens ${lens}`), false, `${lens} never enters the system prompt`)
      // The session kind (hence the system prompt) never depends on the lens: one KV prefix for all five.
      assert.equal(buildWorkerSystemPrompt(rt, 'http://127.0.0.1:9/', 'child_verify'), system)
    })
    assert.equal(new Set(briefs).size, briefs.length, 'each lens opens on its own brief')
  })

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

describe('composite (area, lens, attempt slot) leases', () => {
  it('admits distinct lenses and k attempt slots on one area; refuses identical composite leases', async () => {
    const { spawn, launched } = harness()
    assert.match(await spawn({ area: 'src/api' }), /^spawned w1 /)
    assert.equal(
      await spawn({ area: 'src/api/users' }),
      "[host facts] spawn_worker refused: area 'src/api/users' overlaps lease 'src/api' held by w1",
    )
    assert.match(
      await spawn({ area: 'src/api', lens: 'cross_tenant' }),
      /^spawned w2 .* lens=cross_tenant;/,
    )
    assert.equal(
      await spawn({ area: 'src/api/users', lens: 'cross_tenant' }),
      "[host facts] spawn_worker refused: area 'src/api/users' overlaps lease 'src/api' held by w2 " +
        '(lens cross_tenant, lane primary)',
    )
    const attempt = { group: 'g1', k: 3 }
    for (const slot of [1, 2, 3])
      assert.match(
        await spawn({ area: 'src/api', attempt }),
        new RegExp(`^spawned w${slot + 2} .* attempt=g1#${slot}/3;`),
      )
    assert.match(
      await spawn({ area: 'src/api', attempt }),
      /^\[host facts\] spawn_worker refused: .* \(lens general, lane g1#3\/3\)$/,
    )
    assert.equal(
      await spawn({ area: 'src/web', attempt: { group: 'g1', k: 2 } }),
      "[host facts] spawn_worker refused: attempt group 'g1' was declared with k=3",
    )
    assert.match(
      await spawn({ area: 'src/api', lens: 'vertical_role', attempt: { group: 'g2', k: 2 } }),
      /g2#1\/2/,
    )
    assert.ok(launched[2]!.brief.startsWith('[attempt g1 slot 1/3] 3 independent attempts'))
    assert.match(await spawn({ area: 'src/api', mode: 'audit', attempt }), /attempt .* verify only/)
    assert.match(await spawn({ area: 'src/api', lens: 'nope' }), /^spawn_worker: lens \(/)
    assert.ok(
      Object.keys((SPAWN_WORKER_PI_TOOL.parameters as { properties: object }).properties).includes(
        'attempt',
      ),
    )
  })

  it('follows one board lead (#seq): any area when it names a route, else an overlapping one; refuses a non-lead', async () => {
    const { spawn, board, launched } = harness()
    board.postNote('w9', 'plain note')
    board.postLead('w9', 'src/items', 'owner check skipped', {
      route: 'GET /items/1',
      oracle: 'bola',
    })
    board.postLead('w9', 'src/items', 'free-text hunch')
    assert.match(await spawn({ area: 'src/items', lead: 1 }), /board #1 is not a kovo-board lead/)
    assert.match(
      await spawn({ area: 'src/web', lead: 3 }),
      /does not overlap lead #3 area 'src\/items'/,
    )
    assert.match(
      await spawn({ area: 'src/items', lead: 2, attempt: { group: 'L2', k: 2 } }),
      / lead=#2;/,
    )
    assert.ok(
      launched[0]!.brief.includes(
        '[lead] #2 lead (w9) -> src/items [GET /items/:id bola]: owner check',
      ),
    )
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
    // The primary-lane confirmation of w4 broadcasts nothing (it is no attempt).
    const head = board.head
    board.markConfirmed({ ...confirm('w4', 'r2'), operationKey: 'GET /items' })
    assert.equal(board.readDeltaSince(head).events.length, 1)
  })
})

describe('finish_scan stays ungated (FINISH-SCAN-POLICY: a)', () => {
  it('accepts the first valid call with lens / attempt / lead state on the board and no child in flight', async () => {
    const { root, spawn, board } = harness()
    board.postLead('w9', 'src/items', 'unproven lead')
    await spawn({
      area: 'src/items',
      lens: 'state_mutation',
      lead: 1,
      attempt: { group: 'g', k: 2 },
    })
    const out = await root.dispatch(
      call('finish_scan', { disposition: 'inconclusive', summary: 's' }),
    )
    assert.deepEqual(out, { kind: 'finished', disposition: 'inconclusive', summary: 's' })
  })
})
