// Pool mode (the registry parks `local`): one (base, tip) plans BOTH halves (the tree-attestation lane and the sharded
// gate's selection) in ONE pool-node trip, the real `merge-tip-plan.mts tip-plans` CLI run in the node's tip checkout.
// Every consumer of that (base, tip) reads the same answer; another tip is another trip; a failed trip keeps the
// per-call selection path (its capacity deferral to shard 1's node).
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  createTipPlans,
  defaultTipPlanSources,
  type TipPlanAt,
  type TipPlanSources,
} from '../scripts/lib/merge-tip-plan.mts'
import type {
  GateSelection,
  PoolTipPlan,
  PoolTipRun,
  ShardedGateRequest,
} from '../scripts/lib/remote-sharded-gate.mts'
import type { ShardRequest } from '../scripts/lib/merge-batch-shard-request.mts'
import type { TreeGit } from '../scripts/lib/pre-enqueue-tree-attestation.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const { NODE_TEST_CONTEXT: _ctx, ...BASE_ENV } = process.env
const B1 = 'b'.repeat(40)
const T1 = '1'.repeat(40)
const T2 = '2'.repeat(40)
const treeGit: TreeGit = () => ({ ok: false, out: '' })
const at = (tipSha: string): TipPlanAt => ({ repo: '/r', baseRef: 'main', baseSha: B1, tipSha })
const req = (tipSha: string, shardRequest: ShardRequest = { kind: 'default' }) =>
  ({ ...at(tipSha), label: 'l', shardRequest }) as ShardedGateRequest

type Trip = Omit<PoolTipRun, 'logPath' | 'timeoutMs'>

/** Pool-mode production sources whose pool trips go through `planOnPool` (the pick + remote-gate boundary). */
function poolSources(planOnPool: (o: Trip) => Promise<PoolTipPlan>): TipPlanSources {
  return { ...defaultTipPlanSources(planOnPool), executor: () => ({ kind: 'pool' }) }
}

describe('pool mode: one shared tip-plan trip per (base, tip)', () => {
  const SELECTED: GateSelection = {
    kind: 'selected',
    lane: 'graph',
    reason: 'graph',
    files: ['tests/a.test.ts', 'tests/b.test.ts'],
    total: 9,
    buildConsumers: [],
  }
  const REQUIRED = { ok: true, lane: 'scoped', tests: ['tests/a.test.ts'], reason: 'plan' } as const

  it('attestation + sharded selection of two consumers share one trip; another tip plans separately', async () => {
    const trips: Trip[] = []
    const plans = createTipPlans(
      poolSources(async o => {
        trips.push(o)
        await new Promise(r => setImmediate(r))
        return {
          kind: 'planned',
          node: 'node-a',
          value: { required: REQUIRED, selection: SELECTED },
        }
      }),
    )
    const gateA = plans.open(at(T1))
    const gateB = plans.open(at(T1))
    const [reqA, reqB, selA, selB] = await Promise.all([
      plans.required({ ...at(T1), git: treeGit }),
      plans.required({ ...at(T1), git: treeGit }),
      plans.selection(req(T1)),
      plans.selection(req(T1, { kind: 'residual', files: ['tests/a.test.ts'] })),
    ])
    assert.equal(trips.length, 1, 'one planning trip for both halves and both consumers')
    assert.deepEqual(reqA, REQUIRED)
    assert.equal(reqA, reqB, 'both consumers read the identical attestation plan')
    assert.deepEqual(selA, SELECTED)
    assert.equal(selA, selB, 'both consumers read the identical gate selection')
    assert.match(
      trips[0]!.cmd,
      new RegExp(`KOVO_MERGE_BATCH_TIP=${T1} node scripts/lib/merge-tip-plan\\.mts tip-plans$`),
    )
    assert.deepEqual(
      {
        repo: trips[0]!.repo,
        tipSha: trips[0]!.tipSha,
        baseSha: trips[0]!.baseSha,
        baseRef: trips[0]!.baseRef,
      },
      at(T1),
    )
    assert.deepEqual(await plans.shardedSuites(at(T1), { kind: 'default' }), {
      lane: 'scoped',
      files: SELECTED.files,
    })

    const gateC = plans.open(at(T2))
    await plans.required({ ...at(T2), git: treeGit })
    await plans.selection(req(T2))
    assert.equal(trips.length, 2, 'another tip is another trip')
    assert.equal(trips[1]!.tipSha, T2)
    await Promise.all([gateA.close(), gateB.close(), gateC.close()])
  })

  it('a failed trip is the attestation miss and leaves the selection on its per-call path', async () => {
    let trips = 0
    const ownPath: ShardedGateRequest[] = []
    const plans = createTipPlans({
      ...poolSources(async () => {
        trips += 1
        return { kind: 'failed', cause: 'capacity', reason: 'pick: waiting on pool headroom' }
      }),
      selection: async (r, wt) => {
        assert.equal(wt, null)
        ownPath.push(r)
        return { kind: 'fallback', reason: 'own path' }
      },
    })
    const hold = plans.open(at(T1))
    assert.deepEqual(await plans.required({ ...at(T1), git: treeGit }), {
      ok: false,
      reason: 'pool_plan_failed:pick:_waiting_on_pool_headroom',
    })
    assert.deepEqual(await plans.selection(req(T1)), { kind: 'fallback', reason: 'own path' })
    assert.equal(trips, 1, 'the shared trip is never retried for the same entry')
    assert.equal(ownPath.length, 1)
    await hold.close()
  })
})

describe('merge-tip-plan.mts tip-plans (real process in a tip checkout)', () => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-tip-plans-cli-'))
  after(() => rmSync(root, { recursive: true, force: true }))
  const tip = join(root, 'tip')
  const envLog = join(root, 'print-plan-env.log')
  mkdirSync(join(tip, 'scripts'), { recursive: true })
  symlinkSync(join(REPO_ROOT, 'scripts', 'lib'), join(tip, 'scripts', 'lib'))
  const stub = join(tip, 'scripts', 'worker-gate.sh')
  writeFileSync(
    stub,
    [
      '#!/usr/bin/env bash',
      `echo "$1 shard_child=\${KOVO_GATE_SHARD_CHILD:-unset} base=$KOVO_CONTRACT_BASE gate_base=$KOVO_GATE_BASE_REF` +
        ` stream=$KOVO_MERGE_STREAM_BASE tip=$KOVO_MERGE_BATCH_TIP" >> '${envLog}'`,
      `echo '{"mode":"docs-only","fastTestMode":"skip","reason":"docs"}'`,
    ].join('\n'),
  )
  chmodSync(stub, 0o755)

  it('one trip answers both halves under the exact local plan envs', async () => {
    let trips = 0
    // The pool boundary: remote-gate runs `cmd` in the node's tip checkout with the base / stream refs exported.
    const node = async (o: Trip): Promise<PoolTipPlan> => {
      trips += 1
      const env = {
        ...BASE_ENV,
        KOVO_CONTRACT_BASE: o.baseSha,
        KOVO_GATE_BASE_REF: o.baseSha,
        KOVO_MERGE_STREAM_BASE: o.baseRef,
      }
      const r = spawnSync('bash', ['-c', o.cmd], { cwd: tip, env, encoding: 'utf8' })
      assert.equal(r.status, 0, r.stderr)
      const line = r.stdout.split('\n').findLast(l => l.startsWith('KOVO_TIP_PLAN '))
      assert.ok(line, r.stdout)
      return {
        kind: 'planned',
        node: 'node-a',
        value: JSON.parse(line.slice('KOVO_TIP_PLAN '.length)),
      }
    }
    const plans = createTipPlans(poolSources(node))
    const hold = plans.open(at(T1))
    assert.deepEqual(await plans.required({ ...at(T1), git: treeGit }), {
      ok: true,
      lane: null,
      tests: [],
      reason: 'plan mode=docs-only fast=skip',
    })
    assert.deepEqual(await plans.selection(req(T1)), {
      kind: 'fallback',
      reason: "gate scope 'docs-only' runs no shardable fast suites",
    })
    assert.equal(trips, 1)
    const refs = `base=${B1} gate_base=${B1} stream=main tip=${T1}`
    assert.deepEqual(readFileSync(envLog, 'utf8').trim().split('\n'), [
      `--print-plan shard_child=unset ${refs}`,
      `--print-plan shard_child=1 ${refs}`,
    ])
    await hold.close()
  })

  it('refuses to plan without the remote-gate base / stream refs', () => {
    const r = spawnSync(process.execPath, ['scripts/lib/merge-tip-plan.mts', 'tip-plans'], {
      cwd: tip,
      env: {
        ...BASE_ENV,
        KOVO_CONTRACT_BASE: '',
        KOVO_MERGE_STREAM_BASE: '',
        KOVO_MERGE_BATCH_TIP: T1,
      },
      encoding: 'utf8',
    })
    assert.equal(r.status, 2)
    assert.match(
      r.stderr,
      /KOVO_CONTRACT_BASE, KOVO_MERGE_STREAM_BASE and KOVO_MERGE_BATCH_TIP are required/,
    )
    assert.doesNotMatch(r.stdout, /KOVO_TIP_PLAN/)
  })
})
