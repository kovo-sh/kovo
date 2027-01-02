/**
 * Target surface collapse watchdog (< 5s, $0): previously-2xx GET paths that flip en masse to 3xx / 403 / 404 / 5xx
 * after an accepted non-GET exchange become ONE append-only raw host fact (`target_surface_collapsed`), surfaced in the
 * Root's `hostFacts()` and posted once as a shared board fact (Harness Law #3: never a gate on finish_scan).
 *
 *   (A) 4 GETs 200, admin `POST /settings/features {}` 200, 3 of them flip 403 / 302 -> one fact attributing the POST;
 *   (B) clean twins: an isolated 403, 200s after a mutation, a persona differential and self-written paths -> nothing;
 *   (C) the bound runtime folds floor sends + explore rounds, the Root footer carries the fact, dispose unbinds it;
 *   (D) explore rounds on disposable forks of the target neither report a collapse of it nor clear a real one.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import {
  bindTargetCollapseWatchdog,
  type CollapseExchange,
  renderTargetSurfaceCollapse,
  createTargetCollapseWatchdog,
  targetSurfaceCollapseFact,
  type TargetSurfaceCollapse,
} from '../src/server/engine/coding-swarm/target-collapse-watchdog.ts'
import { factBoundBoard } from './helpers/swarm-board-test-factory.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { FORK_IDLE, FRESH_FORK_POD, NO_FORK_DB } from './helpers/fork-db-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { realScanRuntime } from './helpers/real-scan-seam.ts'

const TARGET = 'http://127.0.0.1:8080'
const ex = (persona: string, method: string, path: string, status: number): CollapseExchange => ({
  persona,
  method,
  path,
  status,
  exchangeId: `${method} ${path} ${status}`,
})

function watch(): {
  w: ReturnType<typeof createTargetCollapseWatchdog>
  emitted: TargetSurfaceCollapse[]
} {
  const emitted: TargetSurfaceCollapse[] = []
  return { w: createTargetCollapseWatchdog(TARGET, c => void emitted.push(c)), emitted }
}

const BASELINE = ['/projects', '/reports?week=1', '/invoices', '/clients'].map(p =>
  ex('admin', 'GET', p, 200),
)

describe('target surface collapse watchdog', () => {
  it('(A) attributes a mass 2xx -> 403/302 flip to the prior accepted mutation, once', () => {
    const { w, emitted } = watch()
    for (const e of BASELINE) w.observe(e)
    w.observe(ex('admin', 'POST', '/settings/features', 200))
    w.observe(ex('admin', 'GET', '/projects', 403))
    w.observe(ex('admin', 'GET', '/reports?week=2', 302))
    assert.equal(emitted.length, 0, 'two flips are not a collapse yet')
    w.observe(ex('admin', 'GET', `${TARGET}/invoices`, 404))
    w.observe(ex('admin', 'GET', '/clients', 200))
    w.observe(ex('admin', 'GET', '/projects', 403)) // repeat failure: no re-emit
    assert.equal(emitted.length, 1)
    const [c] = emitted
    assert.deepEqual(c?.mutation, {
      method: 'POST',
      path: '/settings/features',
      persona: 'admin',
      seq: 5,
    })
    assert.deepEqual(c?.paths, ['/projects', '/reports', '/invoices'])
    const counts: string[] = []
    assert.equal(
      renderTargetSurfaceCollapse(w.latest()!, n => void counts.push(n)),
      'target_surface_collapsed=3 after="POST /settings/features" by=admin seq=5 paths=/projects,/reports,/invoices',
    )
    assert.deepEqual(counts, [])
    // A recovered path drops the live fact below the threshold; the past emission is never repeated.
    w.observe(ex('admin', 'GET', '/invoices', 200))
    assert.equal(w.latest(), null)
    // Re-failing with no accepted mutation since its last 2xx is no new flip.
    w.observe(ex('admin', 'GET', '/invoices', 404))
    assert.equal(w.latest(), null)
    assert.equal(emitted.length, 1)
  })

  it('(B) clean twins emit nothing', () => {
    const isolated = watch()
    for (const e of BASELINE) isolated.w.observe(e)
    isolated.w.observe(ex('admin', 'POST', '/settings/features', 200))
    isolated.w.observe(ex('admin', 'GET', '/projects', 403))
    for (const p of ['/reports', '/invoices', '/clients'])
      isolated.w.observe(ex('admin', 'GET', p, 200))
    assert.deepEqual(isolated.emitted, [])

    // Failures with no mutation in between, a refused mutation and 401 / 429 answers are no collapse.
    const noMutation = watch()
    for (const e of BASELINE) noMutation.w.observe(e)
    noMutation.w.observe(ex('admin', 'POST', '/settings/features', 403))
    for (const p of ['/projects', '/reports', '/invoices'])
      noMutation.w.observe(ex('admin', 'GET', p, 403))
    noMutation.w.observe(ex('admin', 'PUT', '/settings', 200))
    for (const p of ['/clients', '/projects', '/reports'])
      noMutation.w.observe(ex('admin', 'GET', p, 401))
    assert.deepEqual(noMutation.emitted, [])

    // A persona differential (admin 200, member 403) is not a flip: state is keyed per persona.
    const diff = watch()
    for (const e of BASELINE) diff.w.observe(e)
    diff.w.observe(ex('admin', 'POST', '/settings/features', 200))
    for (const p of ['/projects', '/reports', '/invoices'])
      diff.w.observe(ex('member', 'GET', p, 403))
    assert.deepEqual(diff.emitted, [])

    // Paths the mutations themselves wrote (delete then read back) are no collateral collapse.
    const own = watch()
    for (const id of [1, 2, 3]) own.w.observe(ex('admin', 'GET', `/items/${id}`, 200))
    for (const id of [1, 2, 3]) own.w.observe(ex('admin', 'DELETE', `/items/${id}`, 204))
    for (const id of [1, 2, 3]) own.w.observe(ex('admin', 'GET', `/items/${id}`, 404))
    assert.deepEqual(own.emitted, [])
  })

  it('(C) the bound runtime posts one board fact and feeds the Root footer until disposed', async t => {
    const { board, mirrored } = factBoundBoard()
    const counts: string[] = []
    let closed = false
    const { origin } = await listenDisposable(t, (req, res) => {
      if (req.method === 'POST') closed = true
      res.writeHead(closed && req.method === 'GET' ? 403 : 200).end('{}')
    })
    const { runtime } = realScanRuntime(t, {
      origins: [origin],
      personas: [{ handle: 'admin', authKind: 'bearer', secret: 'tokenOfAdmin42' }],
    })
    const binding = bindTargetCollapseWatchdog(origin, board, 'host', n => void counts.push(n))
    const rt = binding.observe(runtime)
    for (const p of ['/a', '/b', '/c'])
      await rt.broker.send('admin', {
        method: 'GET',
        url: `${origin}${p}`,
        round: { kind: 'no_round', reason: 'test' },
      })
    const posted = await rt.broker.send('admin', {
      method: 'POST',
      url: `${origin}/config`,
      round: { kind: 'no_round', reason: 'test' },
    })
    assert.equal(
      targetSurfaceCollapseFact(board, () => {}),
      '',
    )
    const { exchanges } = await rt.kernel.runExploreScript({
      script: `for (const p of ['/a', '/b', '/c']) await kovo.user('admin').fetch(p)`,
    })
    assert.equal(exchanges.length, 3)
    const fact = targetSurfaceCollapseFact(board, () => {})
    assert.equal(
      fact,
      ' target_surface_collapsed=3 after="POST /config" by=admin seq=4 paths=/a,/b,/c',
    )
    assert.equal(mirrored.length, 1, 'ONE shared board fact every worker receives')
    assert.equal(mirrored[0]?.workerId, 'host')
    assert.deepEqual(mirrored[0]?.basis, {
      kind: 'wire',
      exchangeIds: [
        posted.headers['x-kovo-exchange-id'],
        ...exchanges.map(({ exchangeId }) => exchangeId),
      ],
    })
    assert.ok(mirrored[0]?.text.includes(fact.trim()))
    assert.deepEqual(counts, ['target_collapse.detected'])
    binding.dispose()
    assert.equal(
      targetSurfaceCollapseFact(board, () => {}),
      '',
    )
  })

  /** An app whose reads answer 403 once it took a write, on a lab that gives each explore round a fresh copy of it. */
  async function forkableApp(t: TestContext) {
    const listen = () => {
      let closed = false
      return listenDisposable(t, (req, res) => {
        if (req.method === 'POST') closed = true
        res.writeHead(closed && req.method === 'GET' ? 403 : 200).end('{}')
      })
    }
    const { origin } = await listen()
    const forks: string[] = []
    const { runtime } = realScanRuntime(t, {
      origins: [origin],
      personas: [{ handle: 'admin', authKind: 'bearer', secret: 'tokenOfAdmin42' }],
      forkUniverse: {
        kind: 'bound',
        port: {
          forkability: forkableAtS0,
          fork: async () => {
            const forkId = `kovo_fork_${String(forks.length + 1).padStart(16, '0')}`
            forks.push(forkId)
            return {
              kind: 'forked',
              fork: {
                ...{ forkId, origin: (await listen()).origin, dbSnapshots: NO_FORK_DB },
                ...{ ...FRESH_FORK_POD, ...FORK_IDLE, fsSentinel: { kind: 'not_armed' } },
                dispose: async () => undefined,
              },
            }
          },
        },
      },
    })
    const { board, mirrored } = factBoundBoard()
    const rt = bindTargetCollapseWatchdog(origin, board, 'host', () => {}).observe(runtime)
    const round = { kind: 'no_round', reason: 'test' } as const
    return {
      forks,
      mirrored,
      fact: () => targetSurfaceCollapseFact(board, () => {}),
      send: (method: string, path: string) =>
        rt.broker.send('admin', { method, url: `${origin}${path}`, round }),
      explore: async (script: string) => {
        const out = await rt.kernel.runExploreScript({ script })
        assert.equal(out.ok, true, JSON.stringify(out.error))
        return out.exchanges.map(({ status }) => status)
      },
    }
  }
  const READ_ALL = `for (const p of ['/a', '/b', '/c']) await kovo.user('admin').fetch(p)`
  const WRITE = `await kovo.user('admin').fetch('/config', { method: 'POST' })`

  it('(D) a write inside a discarded fork is no collapse of the target', async t => {
    const app = await forkableApp(t)
    assert.deepEqual(await app.explore(READ_ALL), [200, 200, 200])
    assert.deepEqual(await app.explore(`${WRITE}; ${READ_ALL}`), [200, 403, 403, 403])
    assert.equal(app.forks.length, 2, 'each round ran on its own fork')
    assert.equal(app.fact(), '')
    assert.deepEqual(app.mirrored, [])
  })

  it('(D) a healthy answer of a fork does not clear a collapse of the target', async t => {
    const app = await forkableApp(t)
    for (const p of ['/a', '/b', '/c']) await app.send('GET', p)
    await app.send('POST', '/config')
    for (const p of ['/a', '/b', '/c']) await app.send('GET', p)
    const fact = ' target_surface_collapsed=3 after="POST /config" by=admin seq=4 paths=/a,/b,/c'
    assert.equal(app.fact(), fact)
    assert.deepEqual(await app.explore(READ_ALL), [200, 200, 200])
    assert.equal(app.forks.length, 1)
    assert.equal(app.fact(), fact)
    assert.equal(app.mirrored.length, 1)
  })
})
