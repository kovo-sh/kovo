import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  AUTO_MODEL,
  resolveAutoModelTier,
  routeAutoJob,
  SOL_LANE_MIN_LOCAL_HEADROOM_RATIO,
  type AutoRoutePoolState,
} from '../scripts/lib/dispatch-model-auto-route.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const helpers = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts/lib/kovo-dispatch-helpers.mjs')).href
)) as Record<string, any>
const KERNEL_FILES: ReadonlySet<string> = new Set(
  JSON.parse(readFileSync(join(REPO_ROOT, 'scripts/kernel-manifest.json'), 'utf8'))
    .files as string[],
)
const KERNEL_FILE = [...KERNEL_FILES][0]!

const roomy: AutoRoutePoolState = {
  kernelFiles: KERNEL_FILES,
  localCodexAuth: true,
  localHeadroomRatio: 0.5,
}
const smallJob = {
  stream: 's',
  mode: 'implement',
  model: AUTO_MODEL,
  effort: 'high',
  reviewEffort: 'high',
  lease: ['scripts/lib/foo.mts', 'tests/foo.test.ts'],
}

describe('dispatch --model auto tier router', () => {
  it('routes a <=3-file non-kernel script/test stream with local headroom to sol@local and strips effort', () => {
    const out = routeAutoJob(smallJob, roomy)
    assert.equal(out.model, 'sol')
    assert.equal(out.pool, 'local')
    assert.equal(out.autoRoute, 'small_nonkernel_fast_lane')
    assert.equal('effort' in out, false)
    assert.equal('reviewEffort' in out, false)
    assert.deepEqual(out.lease, smallJob.lease)
    const exact = { ...roomy, localHeadroomRatio: SOL_LANE_MIN_LOCAL_HEADROOM_RATIO }
    assert.equal(
      resolveAutoModelTier({ ...smallJob, lease: ['a.ts', 'b.ts', './c.ts'] }, exact).model,
      'sol',
    )
  })

  it('falls back to opus@remote (keeping effort) when local headroom is low, unknown, or codex auth is missing', () => {
    const low = routeAutoJob(smallJob, { ...roomy, localHeadroomRatio: 0.19 })
    assert.deepEqual(
      [low.model, low.pool, low.autoRoute, low.effort],
      ['opus', 'remote', 'local_headroom_low', 'high'],
    )
    assert.equal(
      resolveAutoModelTier(smallJob, { ...roomy, localHeadroomRatio: null }).reason,
      'local_headroom_unknown',
    )
    assert.equal(
      resolveAutoModelTier(smallJob, { ...roomy, localHeadroomRatio: Number.NaN }).model,
      'opus',
    )
    assert.equal(
      resolveAutoModelTier(smallJob, { ...roomy, localCodexAuth: false }).reason,
      'no_local_codex_auth',
    )
    assert.equal(
      resolveAutoModelTier({ ...smallJob, pool: 'local' }, { ...roomy, localHeadroomRatio: 0 })
        .pool,
      'local',
    )
  })

  it('always keeps kernel, R3-05, agent-doc, wide, glob, empty, and non-implement work on opus', () => {
    const cases: [Record<string, unknown>, string][] = [
      [{ lease: [KERNEL_FILE] }, 'kernel_file_leased'],
      [{ lease: ['scripts/kernel-manifest.json'] }, 'kernel_file_leased'],
      [{ allowKernel: true }, 'kernel_lane'],
      [{ kernelReview: true }, 'kernel_lane'],
      [{ lease: ['.agents/rules/x.md'] }, 'agent_docs_leased'],
      [{ lease: ['AGENTS.md'] }, 'agent_docs_leased'],
      [{ lease: ['worker/CLAUDE.md'] }, 'agent_docs_leased'],
      [{ lease: ['a.ts', 'b.ts', 'c.ts', 'd.ts'] }, 'lease_too_wide'],
      [{ lease: ['tests/**'] }, 'lease_glob'],
      [{ lease: [] }, 'lease_empty'],
      [{ lease: undefined }, 'lease_empty'],
      [{ mode: 'research' }, 'not_implement'],
      [{ mode: 'review' }, 'not_implement'],
    ]
    for (const [patch, reason] of cases) {
      const tier = resolveAutoModelTier({ ...smallJob, ...patch }, roomy)
      assert.deepEqual([tier.model, tier.reason], ['opus', reason], JSON.stringify(patch))
    }
  })

  it('applyAutoModelRoute derives headroom from the probed local node and passes non-auto jobs through', () => {
    const idleNode = {
      name: 'local',
      online: true,
      nproc: 16,
      load1: 0,
      memTotalKb: 64 * 1024 * 1024,
      memAvailKb: 60 * 1024 * 1024,
    }
    const routed = helpers.applyAutoModelRoute(smallJob, {
      kernelFiles: KERNEL_FILES,
      localNode: idleNode,
      codexAvailable: () => true,
    })
    assert.equal(routed.job.model, 'sol')
    assert.match(
      routed.line,
      /AUTO_MODEL_ROUTE stream=s model=sol pool=local reason=small_nonkernel_fast_lane/,
    )
    const offline = helpers.applyAutoModelRoute(smallJob, {
      kernelFiles: KERNEL_FILES,
      localNode: { ...idleNode, online: false },
      codexAvailable: () => true,
    })
    assert.deepEqual([offline.job.model, offline.job.autoRoute], ['opus', 'local_headroom_unknown'])
    const pinned = { ...smallJob, model: 'opus' }
    assert.deepEqual(
      helpers.applyAutoModelRoute(pinned, { kernelFiles: KERNEL_FILES, localNode: idleNode }),
      {
        job: pinned,
        line: null,
      },
    )
  })
})
