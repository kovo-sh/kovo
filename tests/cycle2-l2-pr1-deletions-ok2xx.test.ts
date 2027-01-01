/**
 * Cycle 2 lens 2 PR-1 contract (`<5s`, `$0`): the swarm spawn cages are gone and their survivors are intact.
 *   1. Overlapping areas never refuse a spawn; a stale `lens` / `mode` argument selects nothing.
 *   2. pass@k attempt groups keep their k slots per area, their fixed k, slot reuse and the sibling broadcast.
 *   3. `tallyLedgerSend` is the one writer of the run ledger's sends and `ok2xxOps`; a real worker explore round lands
 *      its sends and 2xx op keys through it, and an unparsable path still counts as a send.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'

import type { ExploreScriptExchange } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { SPAWN_WORKER_PI_TOOL } from '../src/server/engine/coding-swarm/coordinator-tool-surface.ts'
import { parseSpawnFocus } from '../src/server/engine/coding-swarm/root-spawn-focus.ts'
import { attemptSlotLabel, SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { tallyLedgerSend } from '../src/server/engine/coding-swarm/swarm-floor.ts'
import type { SwarmLlmPort } from '../src/server/engine/coding-swarm/swarm-llm-types.ts'
import {
  createSwarmRunLedger,
  runMinimalCodingWorker,
  type MinimalSwarmRuntime,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import {
  noForkBoot,
  noOpenRounds,
  unwiredPremiseQuery,
} from './helpers/kernel-port-test-factory.ts'
import { hostOnlySession } from './helpers/worker-session-options.ts'
import { endsByTask } from './helpers/ends-by-task.ts'
import { sourceRepoPort } from './helpers/source-repo.ts'

const TARGET = 'http://127.0.0.1:9'
const newBoard = () => new SwarmBoard()

describe('deleted spawn cages', () => {
  it('spawn_worker offers no lens or lease; a stale lens and a foreign lead area parse, any mode is refused', () => {
    const schema = JSON.stringify(SPAWN_WORKER_PI_TOOL)
    for (const token of ['lens', 'lease', 'overlapping a running'])
      assert.equal(schema.includes(token), false, token)
    const board = newBoard()
    const lead = board.postLead('w9', 'src/items', 'free-text hunch', {
      kind: 'model_authored',
    }).event
    const parse = (args: Readonly<Record<string, unknown>>) =>
      parseSpawnFocus(args, board, () => null, 'mounted')
    const focus = parse({ duty: 'prover', lens: 'nope', lead: lead.seq })
    assert.deepEqual(focus, {
      duty: 'prover',
      attempt: null,
      forkFrom: null,
      lead,
      packet: null,
    })
    for (const mode of ['prover', 'finder'])
      assert.match(
        String(parse({ duty: 'prover', mode, lead: lead.seq })),
        /there is no mode argument$/,
      )
  })
})

describe('surviving attempt groups', () => {
  const G = { group: 'g', k: 2 }
  const slotOf = (board: SwarmBoard, id: string, area: string, attempt = G): string => {
    const claim = board.claimAttempt(id, area, attempt)
    return claim.kind === 'claimed' ? attemptSlotLabel(claim.lease) : claim.kind
  }

  it('hands out k slots per overlapping area, fixes k, and reuses a released slot', () => {
    const board = newBoard()
    assert.equal(slotOf(board, 'w1', 'src/api'), 'g#1/2')
    assert.equal(slotOf(board, 'w1', 'src/api'), 'g#1/2', 'a re-claim is a no-op')
    assert.equal(slotOf(board, 'w2', 'src/api/users'), 'g#2/2')
    assert.equal(slotOf(board, 'w3', 'src/api'), 'slots_held')
    assert.equal(slotOf(board, 'w3', 'src/api', { group: 'g', k: 3 }), 'attempt_k_mismatch')
    assert.equal(slotOf(board, 'w4', 'web'), 'g#1/2', 'a disjoint area has its own slots')
    board.releaseAttempt('w1')
    assert.equal(board.attemptGroupOf('w1'), null)
    assert.equal(slotOf(board, 'w3', 'src/api'), 'g#1/2')
  })

  it('a confirmation reaches the running siblings only', () => {
    const board = newBoard()
    for (const id of ['w1', 'w2', 'w3'])
      board.recordWorkerLifecycle(id, { phase: 'spawned', area: 'src/api' })
    for (const id of ['w1', 'w2']) slotOf(board, id, 'src/api')
    const before = board.head
    board.markConfirmed({
      kind: 'floor',
      workerId: 'w1',
      oracle: 'bola',
      receiptId: 'r1',
      operationKey: 'GET /items/:id',
      origin: null,
    })
    const facts = (id: string) =>
      board
        .readScopedDeltaFor(id, before)
        .events.flatMap(e => (e.kind === 'note' && e.audience === 'attempt_group' ? [e.text] : []))
    assert.deepEqual(facts('w2'), [
      '[attempt_group g] w1 (slot g#1/2, area src/api) confirmed bola on GET /items/:id (receipt r1); ' +
        'running siblings: w2',
    ])
    assert.deepEqual([facts('w1'), facts('w3')], [[], []])
  })
})

describe('one ok2xxOps writer', () => {
  it('tallyLedgerSend records an op only on a 2xx that names one', () => {
    const ledger = createSwarmRunLedger()
    assert.equal(tallyLedgerSend(ledger, 'alice', 200, 'GET /a', null), true)
    assert.equal(tallyLedgerSend(ledger, 'alice', 201, null, null), true)
    assert.equal(tallyLedgerSend(ledger, 'bob', 403, 'GET /b', null), false)
    assert.deepEqual([ledger.sends, ledger.sends2xx, ledger.sends403], [3, 2, 1])
    assert.deepEqual([...ledger.ok2xxOps], ['GET /a'])
  })

  it("a worker's explore round tallies every send and keys its 2xx ops", async t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-c2l2-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const ex = (
      persona: string,
      method: string,
      path: string,
      status: number,
    ): ExploreScriptExchange => ({
      exchangeId: `${persona}-${path}`,
      persona,
      method,
      path,
      status,
      bytes: 2,
      preview: '{}',
      bodyDigest: 'sha256:0',
      universe: { kind: 'canonical' as const },
      foreignCanaryHits: [],
    })
    const usage = { inputTokens: 1, cachedInputTokens: 0, outputTokens: 1, costUsd: 0 }
    let turn = 0
    const llm = endsByTask({
      model: 'mock',
      contextWindow: 200_000,
      calls: () => turn,
      spendUsd: () => 0,
      complete: async () => {
        const args = JSON.stringify({ command: 'kovo-run', stdin: 'return 1' })
        const call = {
          id: 'c1',
          type: 'function',
          function: { name: 'bash', arguments: args },
        } as const
        return turn++ === 0
          ? { text: '', toolCalls: [call], finishReason: 'tool_calls', usage, model: 'mock' }
          : { text: 'done', toolCalls: [], finishReason: 'stop', usage, model: 'mock' }
      },
    })
    const counters: string[] = []
    const rt: MinimalSwarmRuntime = {
      ...inertScanRuntimePorts(),
      allowedOrigins: [TARGET],
      llm,
      personas: [{ id: 'alice', authenticated: true, tenant: null, role: null }],
      broker: { send: async () => assert.fail('no direct send'), factLogCount: () => 0 },
      kernel: {
        drainProofs: noOpenRounds,
        observedForkBootMs: noForkBoot,
        queryRbacPremise: unwiredPremiseQuery,
        postSourceLead: () => {},
        listOracles: () => ['bola'],
        runProofScript: async () => assert.fail('no proof round'),
        runExploreScript: async () => ({
          ok: true,
          exitCode: 0,
          consoleLines: [],
          notes: [],
          exchanges: [
            ex('alice', 'get', '/items/1?x=1', 200),
            ex('alice', 'POST', 'http://127.0.0.1:10/peer', 201),
            ex('bob', 'GET', '/items/1', 403),
            ex('bob', 'GET', 'http://[', 200),
          ],
          browserExchanges: 0,
        }),
      },
      vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
      surface: { read: () => null },
      repo: sourceRepoPort(),
      transcript: { recordTurn: () => {}, flush: async () => {} },
      telemetry: {
        recordEvent: () => undefined,
        recordCounter: n => void counters.push(n),
        spendUsd: () => 0,
        mainPartMoney: () => ({ kind: 'unlimited' }),
        elapsedSec: () => 1,
      },
    }
    const ledger = createSwarmRunLedger()
    await runMinimalCodingWorker({
      rt,
      llm,
      board: newBoard(),
      ledger,
      workerId: 'w1',
      area: 'src',
      target: `${TARGET}/`,
      sessionId: 'c2l2:w1',
      ...hostOnlySession(join(dir, 'w1')),
      signal: new AbortController().signal,
      admitTurn: () => true,
      contextWindow: 200_000,
      toolOutputMaxBytes: 64_000,
      role: { kind: 'subworker', duty: 'prover', brief: 'b' },
    })
    assert.deepEqual([ledger.sends, ledger.sends2xx, ledger.sends403], [4, 3, 1])
    assert.deepEqual([...ledger.ok2xxOps], ['GET /items/1', 'POST http://127.0.0.1:10/peer'])
    assert.equal(ledger.sendsByPersona.size, 2)
    assert.ok(counters.some(c => c.endsWith('kovo_run.unparsable_exchange_path')))
  })
})
