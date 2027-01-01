/**
 * V7-L1 (Rung 1, `$0`): what the Root spawns and waits by never drops out of a footer delta, and `spawn_worker` takes no
 * default duty.
 *   1. a real `RootOrchestrator` footer over identical turns repeats the live worker and open lead counts;
 *   2. an omitted or `null` `duty` launches nothing, whatever source the run has and whatever else the call names;
 *   3. no Root-facing text gives auditors a pool of their own.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { SPAWN_WORKER_PI_TOOL } from '../src/server/engine/coding-swarm/coordinator-tool-surface.ts'
import { renderRootProgressLegend } from '../src/server/engine/coding-swarm/host-facts.ts'
import {
  FRESH_ROOT_FOOTER,
  renderRootFooterDelta,
} from '../src/server/engine/coding-swarm/root-finish-telemetry.ts'
import {
  RootOrchestrator,
  type RootOrchestrationHost,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import type { RootWorkerSpec } from '../src/server/engine/coding-swarm/root-worker-spec.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { moneyLeft } from './helpers/main-part-money.ts'
import { emptySurfaceHost } from './helpers/root-surface-host.ts'

function rootOn(source: 'mounted' | 'black_box') {
  const running = new Map<string, RootWorkerSpec>()
  const zero = { authz: 0, nonAuthz: 0 }
  const host: RootOrchestrationHost = {
    ...emptySurfaceHost(),
    liveSourceDirs: () =>
      source === 'mounted' ? { kind: 'listed', dirs: new Set(['src/']) } : { kind: 'black_box' },
    launch: spec => void running.set(spec.workerId, spec),
    isRunning: id => running.has(id),
    stopWorker: () => 'not_running',
    activeChildren: () => running.size,
    uncollectedReports: () => 0,
    provesRun: () => zero,
    confirmed: () => zero,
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
    mainPartMoney: () => moneyLeft(50, 0),
    elapsedSec: () => 1,
    counter: () => {},
  }
  const board = new SwarmBoard()
  const root = new RootOrchestrator({
    cfg: {
      budgetUsd: 50,
      concurrencyTopology: { explicitOverride: 5 },
      deadlineMs: undefined,
    },
    ...{ board, host, rootId: 'root', leadPacket: () => null, now: () => 0 },
    hostMemory: () => ({ memAvailableBytes: 64 * 1024 ** 3, standbyReserveBytes: 0 }),
  })
  const spawn = async (args: object): Promise<string> => {
    const call = {
      name: 'spawn_worker',
      arguments: JSON.stringify({ area: 'src', brief: 'x', ...args }),
    }
    const out = await root.dispatch({ id: 'c', type: 'function', function: call })
    return out.kind === 'output' ? out.text : assert.fail('spawn never finishes')
  }
  let state = FRESH_ROOT_FOOTER
  const turn = (): string => {
    const delta = renderRootFooterDelta(root.footerSegments(), state)
    state = delta.state
    return delta.text
  }
  return { board, running, spawn, turn }
}

describe('the footer delta of an unchanged turn', () => {
  it('repeats the worker and open lead counts, by duty once workers run', async () => {
    const r = rootOn('mounted')
    r.board.postLead('w9', 'src/items', 'owner check skipped', { kind: 'model_authored' })
    r.turn()
    for (let i = 0; i < 3; i++) {
      const text = r.turn()
      assert.match(
        text,
        / active_children=0 open_leads=1 \([^)]*\) idle_worker_slots=4 open_work\(open_leads=1\)$/,
      )
      assert.doesNotMatch(text, /active_auditors|active_provers|max_children/)
    }

    assert.match(await r.spawn({ duty: 'auditor' }), /^spawned w1 /)
    assert.match(await r.spawn({ duty: 'auditor' }), /^spawned w2 /)
    assert.match(await r.spawn({ duty: 'prover' }), /^spawned w3 /)
    r.turn()
    for (let i = 0; i < 3; i++)
      assert.match(
        r.turn(),
        / active_children=3 open_leads=1 \([^)]*\) idle_worker_slots=1 active_auditors=2 active_provers=1 open_work\(open_leads=1\)$/,
      )

    r.running.clear()
    assert.match(r.turn(), / active_children=0 .* active_auditors=none active_provers=none$/)
    assert.match(
      r.turn(),
      / active_children=0 open_leads=1 \([^)]*\) idle_worker_slots=4 open_work\(open_leads=1\)$/,
    )
  })

  it('is what the legend says a later line carries', () => {
    assert.ok(
      renderRootProgressLegend().includes(
        'later ones only left, worker and open lead counts, open_work, unsent_mutating_ops, ' +
          'probed_unserved_ops, route_coverage and changed facts',
      ),
    )
  })
})

describe('spawn_worker duty', () => {
  it('is required by the schema, which names no default', () => {
    const { required, properties } = SPAWN_WORKER_PI_TOOL.parameters as {
      required: readonly string[]
      properties: Readonly<Record<string, { readonly description: string }>>
    }
    assert.deepEqual(required, ['area', 'brief', 'duty'])
    assert.doesNotMatch(properties.duty!.description, /omit|default/i)
    assert.match(
      properties.fork_from!.description,
      /already read the target area, prefer fork_from/,
    )
  })

  for (const source of ['mounted', 'black_box'] as const)
    it(`omitted, null or unknown launches nothing on a ${source} run`, async () => {
      const r = rootOn(source)
      const lead = r.board.postLead('w9', 'src', 'owner check skipped', {
        kind: 'model_authored',
      }).event.seq
      const attempt = { group: 'g', k: 2 }
      for (const args of [
        {},
        { duty: null },
        { duty: '' },
        { duty: 'finder' },
        { lead },
        { attempt },
      ])
        assert.match(
          await r.spawn(args),
          /duty is required, auditor or prover /,
          JSON.stringify(args),
        )
      assert.equal(r.running.size, 0)
      assert.match(await r.spawn({ duty: 'prover', lead }), /^spawned w1 /)
      assert.equal(r.running.get('w1')?.duty, 'prover')
    })
})

it('no coding-swarm source gives a duty slots of its own', () => {
  const dir = join(import.meta.dirname, '../src/server/engine/coding-swarm')
  const files = readdirSync(dir, { recursive: true, encoding: 'utf8' }).filter(f =>
    f.endsWith('.ts'),
  )
  assert.ok(files.includes('host-facts.ts'))
  for (const file of files)
    assert.doesNotMatch(
      readFileSync(join(dir, file), 'utf8'),
      /separate slots|slots of their own/,
      file,
    )
})
