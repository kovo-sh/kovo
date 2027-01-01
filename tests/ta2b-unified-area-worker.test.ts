/**
 * TA2 Track B pin (`<5s`, `$0`): the real `RootOrchestrator` over the real board, with only the worker pool stood in for.
 * Open leads launch nothing, `spawn_worker` opens an area worker that proves its own leads, and what
 * differs between two workers never reaches their KV-shared `messages[0..1]`.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  RootOrchestrator,
  type RootOrchestrationHost,
  type RootWorkerSpec,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import type { SwarmLlmMessage } from '../src/server/engine/coding-swarm/swarm-llm-types.ts'
import {
  buildWorkerSystemPrompt,
  sessionKindOf,
} from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import { workerDutyLine } from '../src/server/engine/coding-swarm/worker-mode.ts'
import { forkWorkerPrefix } from '../src/server/engine/coding-swarm/worker-prefix-fork.ts'
import { createKvPrefixGuard } from '../src/server/engine/live-turn-kv-prefix.ts'
import { emptySurfaceHost } from './helpers/root-surface-host.ts'
import { moneyLeft } from './helpers/main-part-money.ts'

const PROVER_LINE = workerDutyLine('prover', 'mounted')
const BLACK_BOX_LINE = workerDutyLine('prover', 'black_box')

function rootHarness(agents = 4) {
  const board = new SwarmBoard(() => assert.fail('no truncation expected'))
  const launched: RootWorkerSpec[] = []
  const host: RootOrchestrationHost = {
    ...emptySurfaceHost(),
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
    spendUsd: () => 0,
    mainPartMoney: () => moneyLeft(20, 0),
    elapsedSec: () => 1,
    counter: () => {},
  }
  const root = new RootOrchestrator({
    cfg: {
      budgetUsd: 20,
      concurrencyTopology: { explicitOverride: agents },
      deadlineMs: undefined,
    },
    ...{ board, host, rootId: 'root', leadPacket: () => null, now: () => 0 },
    hostMemory: () => ({ memAvailableBytes: 64 * 1024 ** 3, standbyReserveBytes: 0 }),
  })
  const call = async (name: string, args: object): Promise<string> => {
    const out = await root.dispatch({
      id: 'c1',
      type: 'function',
      function: { name, arguments: JSON.stringify(args) },
    })
    return out.kind === 'output' ? out.text : out.kind
  }
  const post = (text: string) => board.postLead('w9', 'src', text, { kind: 'model_authored' })
  return { board, launched, root, call, post }
}

describe('no auto-prover queue', () => {
  it('board leads launch nothing across footers and a finish, and take no slot', async () => {
    const h = rootHarness()
    for (let i = 0; i < 25; i++) h.post(`flaw ${i}`)
    assert.match(h.root.hostFacts(), / active_children=0 open_leads=25 .* idle_worker_slots=3 /)
    assert.doesNotMatch(h.root.hostFacts(), /prover|finder|queued/)
    assert.deepEqual(h.launched, [])
    assert.equal(await h.call('finish_scan', { disposition: 'verified', summary: 'x' }), 'finished')
    assert.deepEqual(h.launched, [])
  })

  it('a spawn starts at once or is refused by the live ceiling: nothing queues', async () => {
    const h = rootHarness(3)
    for (let i = 0; i < 25; i++) h.post(`flaw ${i}`)
    for (const n of [1, 2])
      assert.match(
        await h.call('spawn_worker', { duty: 'prover', area: `src/${n}`, brief: 'b' }),
        /^spawned w/,
      )
    assert.match(
      await h.call('spawn_worker', { duty: 'prover', area: 'src/3', brief: 'b' }),
      /^\[host facts\] spawn_worker refused: active_children=2 max_children=2$/,
    )
    assert.deepEqual(
      h.launched.map(s => s.workerId),
      ['w1', 'w2'],
    )
  })
})

describe('the unified area worker', () => {
  const inOrder = (line: string, steps: readonly string[]) => {
    let from = 0
    for (const step of steps) {
      const at = line.indexOf(step, from)
      assert.ok(at >= from, `missing or out of order: ${step}`)
      from = at + step.length
    }
  }

  it('with source: an auditor reads, registers, posts and reads on; it is told nothing about proving', () => {
    const auditor = workerDutyLine('auditor', 'mounted')
    inOrder(auditor, [
      'depth first',
      '`kovo-board route GET,POST,DELETE /path --at <file:line>`',
      'then keep reading',
      '`kovo-board lead <area> --at <file:line>',
    ])
    assert.doesNotMatch(auditor, /kovo-run|kovo\.probe|kovo-board claim/)
  })

  it('black box: explores, posts, then proves its own lead with kovo-run in the same session', () => {
    inOrder(BLACK_BOX_LINE, [
      'explore the live surface of your area',
      '`kovo-board lead <area> --route',
      'prove that lead right away in this same session',
      '`kovo-board claim <lead#>`',
      'Step A, source triage',
      'Step B, live proof',
      'run it with `kovo-run`',
      '`await kovo.setup(fn)`, `await kovo.control(fn)` and `await kovo.probe(fn)`',
      'Area covered: `kovo-board open`',
    ])
  })

  it('opens every spawn on that brief, over a byte-identical messages[0..1]', async () => {
    const h = rootHarness()
    const { seq } = h.post('owner check skipped').event
    await h.call('spawn_worker', { duty: 'prover', area: 'src/a', brief: 'sweep a' })
    await h.call('spawn_worker', { duty: 'prover', area: 'src/b', brief: 'settle it', lead: seq })
    const [plain, onLead] = h.launched
    assert.equal(plain!.brief, `${PROVER_LINE}\nsweep a`)
    assert.ok(onLead!.brief.startsWith(`${PROVER_LINE}\n[lead] #${seq} lead`))
    const guard = createKvPrefixGuard({ prefixMessages: 2 })
    for (const [turn, { workerId, brief }] of h.launched.entries()) {
      const rt = {
        allowedOrigins: ['http://127.0.0.1:9'],
        personas: [],
        repo: null,
        kernel: { listOracles: () => ['cross_tenant_read'] },
        telemetry: { recordCounter: () => {} },
      }
      const kind = sessionKindOf({ kind: 'subworker', duty: 'prover', brief })
      const messages: SwarmLlmMessage[] = [
        { role: 'system', content: buildWorkerSystemPrompt(rt, 'http://127.0.0.1:9/', kind) },
        { role: 'user', content: 'shared plane facts' },
        { role: 'user', content: brief },
      ]
      assert.doesNotMatch(messages[0]!.content ?? '', /\[(?:source auditor|prover)\] /)
      forkWorkerPrefix(guard, 'spawns', turn, workerId, messages)
    }
    assert.deepEqual([guard.telemetry().guardedTurns, guard.telemetry().kvPrefixMutations], [2, 0])
  })
})
