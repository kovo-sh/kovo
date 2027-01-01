/**
 * Two raw surface facts reach the Root and `/kovo-shared/route-coverage.json` through the real sink, adapter, ledger and
 * orchestrator: how many operations a spec names (an explicit `0` when there is no spec), and the files that sit beside
 * a registered route's handler file but hold no registered route.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import type { RouteCoverageFacts } from '../src/server/engine/coding-swarm/root-finish-telemetry.ts'
import { RootOrchestrator } from '../src/server/engine/coding-swarm/root-orchestration.ts'
import type { RootOrchestrationHost } from '../src/server/engine/coding-swarm/root-orchestration.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { SourceRouteSink } from '../src/server/engine/coding-swarm/source-route-sink.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { emptySurfaceHost } from './helpers/root-surface-host.ts'
import { moneyLeft } from './helpers/main-part-money.ts'

function harness(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'p48-raw-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repoRoot = join(dir, 'repo')
  const hostDir = join(dir, 'shared')
  mkdirSync(join(repoRoot, 'src/orders/nested'), { recursive: true })
  mkdirSync(join(repoRoot, 'src/other'), { recursive: true })
  for (const file of ['orders/a.x', 'orders/b.y', 'orders/c', 'orders/nested/d.x', 'other/e.x'])
    writeFileSync(join(repoRoot, 'src', file), 'handler\n')
  writeFileSync(join(repoRoot, 'src/orders/.env'), 'K=v\n')
  symlinkSync('a.x', join(repoRoot, 'src/orders/link.x'))
  const plane = { hostDir, mountedAt: '/kovo-shared' }
  const adapter = new RunSurfaceAdapter({
    target: 'http://app-a.test',
    ledger: new RunSurfaceLedger(),
    counter: () => {},
    personas: [],
    onAnomaly: () => {},
  })
  const sink = new SourceRouteSink()
  const host: RootOrchestrationHost = {
    launch: () => assert.fail('no spawn'),
    isRunning: () => false,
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
    anchoredDirs: () => sink.anchoredDirs(),
    surfaceTally: () => adapter.tally(),
    routeCoverage: () => ({
      ...adapter.coverage(),
      anchoredDirs: sink.anchoredDirs(),
      unvisitedDirs: [],
    }),
    spendUsd: () => 0,
    mainPartMoney: () => moneyLeft(2, 0),
    elapsedSec: () => 1,
    counter: () => {},
  }
  const root = new RootOrchestrator({
    cfg: { budgetUsd: 2, concurrencyTopology: { explicitOverride: 1 }, deadlineMs: undefined },
    board: new SwarmBoard(() => {}),
    host,
    rootId: 'root',
    hostMemory: () => ({ memAvailableBytes: 64 * 1024 ** 3, standbyReserveBytes: 0 }),
    leadPacket: () => null,
    now: () => 0,
  })
  root.bindSharedPlane(plane)
  sink.bind({
    repoRoot,
    plane,
    routeLedger: adapter,
    spillRouteCoverage: () => root.spillRouteCoverage(),
  })
  return {
    adapter,
    footer: () => root.hostFacts(),
    spilled: async (): Promise<RouteCoverageFacts> => {
      await root.flushRouteCoverage()
      return JSON.parse(readFileSync(join(hostDir, 'route-coverage.json'), 'utf8'))
    },
    register: (batch: string) => sink.registerRoutes('w1', batch),
  }
}

describe('declared_spec_ops', () => {
  it('is an explicit 0 without a spec, source routes included', async t => {
    const h = harness(t)
    assert.equal((await h.spilled()).declared_spec_ops, 0)
    assert.match(h.footer(), / declared_spec_ops=0 /)
    assert.equal(h.register('GET /orders src/orders/a.x:1').kind, 'registered')
    assert.equal((await h.spilled()).declared_spec_ops, 0)
    assert.match(h.footer(), / declared_spec_ops=0 /)
  })

  it('is the exact number of distinct spec operations', async t => {
    const h = harness(t)
    h.adapter.seedDeclaredRoutes([
      { method: 'GET', pathTemplate: '/orders/{id}' },
      { method: 'GET', pathTemplate: '/orders/{orderId}' },
      { method: 'POST', pathTemplate: '/orders' },
    ])
    assert.equal((await h.spilled()).declared_spec_ops, 2)
    assert.match(h.footer(), / declared_spec_ops=2 /)
  })
})

describe('unanchored sibling files', () => {
  it('lists the direct siblings of a route file and drops one once a route names it', async t => {
    const h = harness(t)
    assert.deepEqual((await h.spilled()).unanchored_sibling_files, [])
    assert.doesNotMatch(h.footer(), /unanchored_sibling_files/)

    h.register('GET /orders src/orders/a.x:1')
    // Not the nested or unanchored directories, the symlink or the secret file.
    assert.deepEqual((await h.spilled()).unanchored_sibling_files, [
      'src/orders/b.y',
      'src/orders/c',
    ])
    assert.match(h.footer(), / unanchored_sibling_files=2 /)

    h.register('POST /orders src/orders/b.y:1')
    assert.deepEqual((await h.spilled()).unanchored_sibling_files, ['src/orders/c'])
    assert.match(h.footer(), / unanchored_sibling_files=1 /)

    h.register('DELETE /orders src/orders/c:1')
    assert.deepEqual((await h.spilled()).unanchored_sibling_files, [])
    assert.doesNotMatch(h.footer(), /unanchored_sibling_files/)
  })

  it('a refused batch anchors nothing', t => {
    const h = harness(t)
    assert.equal(h.register('GET /orders src/orders/a.x:99').kind, 'refused')
    assert.deepEqual(h.adapter.coverage().unanchored_sibling_files, [])
  })
})
