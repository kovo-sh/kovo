/**
 * The shared KV head of sub-worker conversations and the idle-wake write-route delta (`<5s`, `$0`), over the real
 * `SwarmWorkerPool` + `WorkerSession` and the real idle surface; only the LLM is scripted.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'

import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { RefusedWriteFrontier } from '../src/server/engine/coding-swarm/refused-write-lead.ts'
import type { RouteCoverageFacts } from '../src/server/engine/coding-swarm/root-finish-telemetry.ts'
import {
  rootIdleSurfaceOf,
  UnprobedWriteRouteDeltas,
} from '../src/server/engine/coding-swarm/root-idle-surface.ts'
import { hostOnlyPlaneOf } from '../src/server/engine/coding-swarm/run-artifacts.ts'
import { SwarmBoard, UNANCHORED_LEAD } from '../src/server/engine/coding-swarm/swarm-board.ts'
import type {
  SwarmLlmPort,
  SwarmLlmRequest,
} from '../src/server/engine/coding-swarm/swarm-llm-types.ts'
import { SwarmWorkerPool } from '../src/server/engine/coding-swarm/swarm-worker-loop.ts'
import {
  createSwarmRunLedger,
  type MinimalSwarmRuntime,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { forkWorkerPrefix } from '../src/server/engine/coding-swarm/worker-prefix-fork.ts'
import {
  freezeAppPrelude,
  type AppPreludeState,
} from '../src/server/engine/coding-swarm/worker-prelude.ts'
import { createKvPrefixGuard } from '../src/server/engine/live-turn-kv-prefix.ts'

const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})
const tmp = (): string => {
  const d = mkdtempSync(join(tmpdir(), 'kovo-c3-prelude-'))
  dirs.push(d)
  return d
}
const sha256 = (v: unknown): string => createHash('sha256').update(JSON.stringify(v)).digest('hex')

function poolHarness(scratchRoot: string) {
  const controller = new AbortController()
  const first = new Map<string, SwarmLlmRequest>()
  const counters = new Map<string, number>()
  const count = (name: string, delta = 1) =>
    void counters.set(name, (counters.get(name) ?? 0) + delta)
  const llm: SwarmLlmPort = {
    model: 'fixture',
    calls: () => 0,
    spendUsd: () => 0,
    complete: async req => {
      const id = req.conversation?.id ?? '?'
      if (!first.has(id)) first.set(id, req)
      const usage = { inputTokens: 1, cachedInputTokens: 0, outputTokens: 1, costUsd: 0 }
      return { text: 'done', toolCalls: [], finishReason: 'stop', model: 'fixture', usage }
    },
  }
  const rt = {
    allowedOrigins: ['http://127.0.0.1:9'],
    hostRuntime: liveHostRuntime,
    personas: [{ id: 'owner', authenticated: true, tenant: 't1', role: 'member' }],
    repo: null,
    kernel: { postSourceLead: () => {}, listOracles: () => [] },
    broker: { factLogCount: () => 0 },
    vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
    surface: { read: () => null },
    transcript: { recordTurn: () => {}, flush: async () => {} },
    telemetry: { recordCounter: count, spendUsd: () => 0, elapsedSec: () => 0 },
  } as unknown as MinimalSwarmRuntime
  const board = new SwarmBoard(() => {})
  const pool = new SwarmWorkerPool({
    rt,
    llm,
    board,
    refusedWrites: new RefusedWriteFrontier(),
    ledger: createSwarmRunLedger(),
    target: 'http://127.0.0.1:9/',
    sessionPrefix: 'c3-w0',
    signal: controller.signal,
    admitTurn: () => true,
    admitsWork: () => true,
    budgetUsd: 1,
    deadlineMs: () => null,
    contextWindow: 200_000,
    toolOutputMaxBytes: 64_000,
    scratchRoot,
    counter: name => count(`coding_swarm.${name}`),
    failRun: err => {
      throw err
    },
  })
  const wave = async (ids: readonly string[]) => {
    for (const id of ids) {
      const area = `area-${id}`
      board.recordWorkerLifecycle(id, { phase: 'spawned', area })
      pool.launch({
        workerId: id,
        area,
        mode: 'prover',
        brief: `verify ${id}`,
        lead: UNANCHORED_LEAD,
      })
    }
    await pool.drain()
  }
  const dispose = () => {
    pool.dispose()
    board.dispose()
    controller.abort()
  }
  return { wave, dispose, first, counters }
}

describe('write-once app prelude and the 2-message KV head', () => {
  it('8 workers over two waves share messages[0..1]; assignments and newer plane facts ride messages[2]', async () => {
    const root = tmp()
    const plane = hostOnlyPlaneOf(root)
    const h = poolHarness(root)
    await h.wave(['w1', 'w2', 'w3', 'w4', 'w5'])
    // The plane grows between waves: the frozen head must not move.
    writeFileSync(join(plane.hostDir, 'wire-index.jsonl'), '{}\n')
    await h.wave(['w6', 'w7', 'w8'])
    h.dispose()

    const ids = [1, 2, 3, 4, 5, 6, 7, 8].map(n => `w${n}`)
    const guard = createKvPrefixGuard({ prefixMessages: 2 })
    const heads = ids.map((id, turn) => {
      const { messages } = h.first.get(id)!
      assert.equal(messages.length, 3, id)
      const assignment = messages[2]!.content ?? ''
      assert.match(assignment, new RegExp(`^Your area: area-${id}\n\nWorker id: ${id}\n`))
      assert.ok(assignment.includes(`verify ${id}`), id)
      assert.equal(assignment.includes('Plane facts changed'), turn >= 5, id)
      forkWorkerPrefix(guard, 'g', turn, id, messages)
      return sha256(messages.slice(0, 2))
    })
    assert.equal(new Set(heads).size, 1)
    const { kvPrefixMutations, kvPrefixDriftAbsorbed, guardedTurns } = guard.telemetry()
    assert.deepEqual([kvPrefixMutations, kvPrefixDriftAbsorbed, guardedTurns], [0, 0, 8])
    assert.equal(
      readFileSync(join(plane.hostDir, 'app-prelude.md'), 'utf8'),
      h.first.get('w1')!.messages[1]!.content,
    )
    assert.equal(h.counters.get('coding_swarm.prelude.frozen_shared_hits'), 7)
  })

  it('a second freeze is refused and leaves the frozen bytes alone; workers open over the first note', async () => {
    const root = tmp()
    const plane = hostOnlyPlaneOf(root)
    const firstFreeze = freezeAppPrelude(plane, 'Auth: token in X-Auth')
    const second = freezeAppPrelude(plane, 'Auth: something else')
    const states: AppPreludeState[] = [firstFreeze.prior, second.prior]
    assert.deepEqual(states, ['unfrozen', 'frozen'])
    assert.match(firstFreeze.text, /Auth: token in X-Auth$/)
    assert.deepEqual([second.text, second.sha256], [firstFreeze.text, firstFreeze.sha256])
    assert.equal(readFileSync(join(plane.hostDir, 'app-prelude.md'), 'utf8'), firstFreeze.text)

    const h = poolHarness(root)
    await h.wave(['w1'])
    h.dispose()
    const { messages } = h.first.get('w1')!
    assert.equal(messages[1]!.content, firstFreeze.text)
    assert.equal(messages[2]!.content?.includes('Plane facts changed'), false)
  })

  it('a code graph that became ready after the freeze still reaches a later worker', async () => {
    const root = tmp()
    const plane = hostOnlyPlaneOf(root)
    mkdirSync(plane.hostDir, { recursive: true })
    writeFileSync(join(plane.hostDir, 'code-graph.status.json'), '{"kind":"pending"}\n')
    const h = poolHarness(root)
    await h.wave(['w1'])
    writeFileSync(join(plane.hostDir, 'code-graph.md'), '# code graph · 3 files\n')
    await h.wave(['w2'])
    h.dispose()
    const [w1, w2] = ['w1', 'w2'].map(id => h.first.get(id)!.messages)
    assert.match(w1![1]!.content ?? '', /still building/)
    assert.equal(w2![1]!.content, w1![1]!.content)
    assert.match(w2![2]!.content ?? '', /Code graph READY[\s\S]*# code graph · 3 files/)
  })
})

describe('idle wakes carry the unprobed write routes as a delta', () => {
  const FILE = '/kovo-shared/route-coverage.json'
  const routes = (unprobedRoutes: readonly string[]): RouteCoverageFacts => ({
    redirected_writes: [],
    unprovedLive2xxOps: [],
    routeStrataGaps: [],
    untouchedDirs: [],
    unprobedRoutes,
    notFoundOnlyRoutes: [],
    observedLivePrefixes: [],
    unprefixedNotFoundOnly: [],
    thrashRoutes: [],
  })
  const wake = (writeRouteDeltas: UnprobedWriteRouteDeltas, rows: readonly string[], active = 0) =>
    rootIdleSurfaceOf({
      maxChildren: 1,
      activeChildren: active,
      remainingWallSec: 60,
      tier0Open: () => [],
      unprobedRouteFamilies: () => [],
      routes: routes(rows),
      routeCoverageFile: FILE,
      writeRouteDeltas,
      provesRun: { authz: 0, nonAuthz: 0 },
      repeatedRejectClasses: [],
    })
  const deltaOf = (s: ReturnType<typeof wake>) => {
    assert.ok(s?.slots === 'idle')
    return s.unprobedWriteRoutes
  }

  it('names each row once, then only new rows, with the total and the file pointer', () => {
    const deltas = new UnprobedWriteRouteDeltas()
    const base = ['GET /a', 'POST /a', 'PUT /b/{id}']
    assert.deepEqual(deltaOf(wake(deltas, base)), {
      total: 2,
      added: ['POST /a', 'PUT /b/{id}'],
      file: FILE,
    })
    assert.deepEqual(deltaOf(wake(deltas, base)), { total: 2, added: [], file: FILE })
    // A busy wake names no write route, so it must not swallow one.
    assert.equal(wake(deltas, [...base, 'DELETE /x/{id}'], 1), null)
    assert.deepEqual(deltaOf(wake(deltas, [...base, 'DELETE /x/{id}'])), {
      total: 3,
      added: ['DELETE /x/{id}'],
      file: FILE,
    })
    deltas.reset()
    assert.deepEqual(deltaOf(wake(deltas, base)).added, ['POST /a', 'PUT /b/{id}'])
  })
})
