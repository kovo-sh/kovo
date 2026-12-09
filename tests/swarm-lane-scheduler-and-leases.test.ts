/**
 * C29 W0A swarm scheduling primitives (pure, hermetic, `$0` LLM): the asset pool width never short-circuits on an
 * internally scaled `run.workerConcurrency`.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { maxWorkerConcurrency } from '../src/domain.ts'
import {
  resolveV9AssetConcurrency,
  sessionAssetSurface,
} from '../src/server/orchestration/run-session-turn-sources.ts'

const ORIGIN = 'http://app.test'

describe('asset pool width', () => {
  const surface = { endpoints: 800, sdlOperations: 0, serverActions: 0, origins: 1 }
  it('does not short-circuit on an internally scaled workerConcurrency of 7', () => {
    const r = resolveV9AssetConcurrency({ workerConcurrency: 7 }, surface, undefined, {})
    assert.deepEqual([r.source, r.concurrency], ['surface', r.surface.slots])
    assert.equal(r.surface.slots, 24)
    const multi = resolveV9AssetConcurrency(
      { workerConcurrency: 7 },
      { ...surface, endpoints: 2000, origins: 3 },
      undefined,
      {},
    )
    assert.equal(multi.concurrency, 32)
  })

  it('a scaled run value only floors the surface; operator narrowing and explicit overrides still win', () => {
    const small = { ...surface, endpoints: 10 }
    assert.deepEqual(
      [resolveV9AssetConcurrency({ workerConcurrency: 12 }, small, undefined, {}).concurrency],
      [12],
    )
    assert.equal(
      resolveV9AssetConcurrency({ workerConcurrency: 3 }, surface, undefined, {}).source,
      'run',
    )
    assert.equal(resolveV9AssetConcurrency({ workerConcurrency: 7 }, surface, 5, {}).concurrency, 5)
    assert.equal(
      resolveV9AssetConcurrency({ workerConcurrency: 7 }, surface, 99, {}).concurrency,
      maxWorkerConcurrency,
    )
  })

  it('counts max(live ops, static route IR ops) at T=0', () => {
    const base = {
      routes: ['GET /a', 'GET /b'],
      sdlOperations: [{}],
      runtimeServerActions: [],
      approvedOrigins: [ORIGIN],
    }
    const live = sessionAssetSurface({ ...base, staticSurface: { routeIr: [] } } as never)
    assert.equal(live.endpoints + live.sdlOperations + live.serverActions, 3)
    const statics = sessionAssetSurface({
      ...base,
      staticSurface: { routeIr: Array.from({ length: 400 }) },
    } as never)
    assert.equal(statics.endpoints + statics.sdlOperations + statics.serverActions, 400)
  })
})
