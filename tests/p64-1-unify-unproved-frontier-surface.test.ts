/**
 * The Root footer names every unproved frontier list, redirects included, and a source route the app itself redirects
 * under a mount is listed once (< 5s, `$0`), over the real surface ledger, adapter, footer renderer and `finish_scan`.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { SightingUniverse } from '../src/server/core/coverage/surface-ledger-types.ts'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import { isMountRedirect } from '../src/server/core/url/mount-prefix.ts'
import {
  RootOrchestrator,
  type RootOrchestrationHost,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { emptySurfaceHost } from './helpers/root-surface-host.ts'
import { moneyLeft } from './helpers/main-part-money.ts'
import {
  accessOpenOps,
  crossPersonaOps,
  redirectOnlyOps,
  servedOpenOps,
  sourceOpenOps,
} from './helpers/open-rows.ts'

const A = 'http://app-a.test'
const NOW = 1_000_000
const LIVE: SightingUniverse = { kind: 'canonical' }

const spelled = (op: string): { method: string; path: string } => {
  const [method = '', path = ''] = op.split(' ')
  return { method, path }
}

function rootOver(dirs: readonly string[] = []) {
  const ledger = new RunSurfaceLedger()
  const adapter = new RunSurfaceAdapter({
    target: A,
    ledger,
    counter: () => {},
    personas: ['mia', 'max'].map(id => ({ id, authenticated: true })),
    onAnomaly: () => {},
  })
  let n = 0
  const answer = (
    op: string,
    persona: string,
    status: number,
    locationTemplate: string | null = null,
    universe = LIVE,
  ): void => {
    const id = `ex-${++n}`
    const by = {
      exchangeId: id,
      persona,
      authenticated: true,
      status,
      locationTemplate,
      credentialBearing: { kind: 'none' } as const,
      wireObservedServedIdParams: [],
      attestedOwners: [],
    }
    const round = { workerId: 'w1', roundId: id, liveExemplar: null, universe }
    const out = ledger.recordExchange({ origin: A, ...spelled(op), ...by, ...round })
    assert.equal(out.kind, 'recorded')
  }
  const prove = (op: string): void => {
    const verdict = { kind: 'kernel_judged', outcome: 'enforced_control' } as const
    const by = {
      oracle: 'intra_tenant_rbac',
      persona: 'mia',
      verdict,
      reasonCode: 'public_operation_veto',
    }
    assert.equal(
      ledger.recordProve({
        attestedOwners: [],
        wireObservedServedIdParams: [],
        origin: A,
        ...spelled(op),
        ...by,
      }).kind,
      'recorded',
    )
  }
  const source = (...ops: string[]): void => {
    adapter.declareSource(
      ops.map(op => ({ method: spelled(op).method, pathTemplate: spelled(op).path })),
    )
  }
  const host: RootOrchestrationHost = {
    launch: () => {},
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
    liveSourceDirs: () => ({ kind: 'listed', dirs: new Set(dirs) }),
    surfaceTally: () => adapter.tally(),
    spendUsd: () => 4,
    mainPartMoney: () => moneyLeft(10, 4),
    elapsedSec: () => 60,
    counter: () => {},
  }
  const root = new RootOrchestrator({
    cfg: {
      budgetUsd: 10,
      deadlineMs: NOW + 1_260_000,
      concurrencyTopology: { explicitOverride: 2 },
    },
    board: new SwarmBoard(() => {}),
    host,
    rootId: 'root',
    hostMemory: () => ({ memAvailableBytes: 64 * 1024 ** 3, standbyReserveBytes: 0 }),
    leadPacket: () => null,
    now: () => NOW,
  })
  const sourceRoutes = () => sourceOpenOps(adapter.coverage())
  return { adapter, answer, prove, source, root, sourceRoutes }
}

/** Letters only: a digit-bearing segment could template to `:id`. */
const word = (i: number): string =>
  `area-${[...String(i).padStart(4, '0')].map(d => 'bcdfghjklm'[Number(d)]).join('')}`

describe('operations served to several personas', () => {
  it('counts every row, and the coverage lists each', () => {
    const { adapter, answer, root } = rootOver()
    const names = Array.from({ length: 12 }, (_, i) => `/${word(i)}`)
    for (const name of names) for (const p of ['mia', 'max']) answer(`GET ${name}`, p, 200)
    assert.ok(
      root.hostFacts().includes(` open_work(unproved_2xx_reads=${names.length} `),
      root.hostFacts(),
    )
    assert.deepEqual(
      crossPersonaOps(adapter.coverage().open_operations),
      names.map(name => `GET ${name}`),
    )
  })
})

describe('operations answered only by a redirect', () => {
  it('lists redirect-only reads and Post/Redirect/Get writes in first-seen order until a kernel judges them', () => {
    const { adapter, answer, prove, root } = rootOver()
    answer('GET /go', 'mia', 302, '/landing')
    answer('POST /orders', 'mia', 302, '/orders/:id')
    answer('POST /orders', 'max', 303, '/login')
    assert.ok(root.hostFacts().includes(' unproved_3xx_ops=2 '), root.hostFacts())
    const { open_operations: open } = adapter.coverage()
    assert.deepEqual(redirectOnlyOps(open), ['GET /go', 'POST /orders'])
    assert.deepEqual(
      open.map(r => [r.answeringPersonas, r.redirectLocations]),
      [
        [{ mia: [302] }, ['/landing']],
        [{ mia: [302], max: [303] }, ['/orders/:id', '/login']],
      ],
    )
    prove('POST /orders')
    prove('GET /go')
    assert.ok(!root.hostFacts().includes('unproved_3xx_ops'), root.hostFacts())
  })

  it('leaves out a refusal, a 304 and an operation somebody was answered 2xx on', () => {
    const { adapter, answer } = rootOver()
    answer('GET /denied', 'mia', 403)
    answer('GET /cached', 'mia', 304)
    answer('GET /both', 'mia', 302, '/login')
    answer('GET /both', 'max', 200)
    const { open_operations: open } = adapter.coverage()
    assert.deepEqual(redirectOnlyOps(open), [])
    assert.deepEqual(servedOpenOps(open), ['GET /both'])
    assert.deepEqual(open.find(r => r.pathTemplate === '/both')?.answeringPersonas, {
      ...{ mia: [302], max: [200] },
    })
  })
})

describe('a source route the app redirects under a mount', () => {
  it('is listed once, as its mounted operation, and closes with it', () => {
    const { adapter, answer, prove, source, root, sourceRoutes } = rootOver()
    source('GET /admin/users/{id}', 'GET /en/admin/users/{id}', 'POST /admin/users')
    answer('GET /admin/users/7', 'mia', 307, '/en/admin/users/:id')
    answer('POST /admin/users', 'mia', 308, '/en/admin/users')
    assert.equal(sourceRoutes().length, 3) // nothing answered at the mounted paths yet
    answer('GET /en/admin/users/7', 'mia', 200)
    answer('POST /en/admin/users', 'mia', 403)
    assert.deepEqual(sourceRoutes(), ['GET /en/admin/users/:id', 'POST /en/admin/users'])
    assert.ok(!root.hostFacts().includes('unproved_3xx_ops'), root.hostFacts())
    // The raw operation rows keep both spellings.
    assert.ok(adapter.coverage().operations.some(o => o.op === 'GET /admin/users/:id'))
    prove('GET /en/admin/users/7')
    assert.deepEqual(sourceRoutes(), ['POST /en/admin/users'])
  })

  it('keeps its own row without that redirect: never sent, answered otherwise, or sent elsewhere', () => {
    const kept = (arrange: (s: ReturnType<typeof rootOver>) => void): void => {
      const s = rootOver()
      s.source('GET /admin/users')
      for (const path of ['admin/users', 'items', 'orders']) s.answer(`GET /en/${path}`, 'mia', 200)
      arrange(s)
      const open = accessOpenOps(s.adapter.coverage().open_operations)
      assert.ok(open.includes('GET /admin/users'), arrange.toString())
    }
    const to = '/en/admin/users'
    kept(() => {}) // `/en` is dominant, yet nobody sent the source spelling
    kept(s => s.answer('GET /admin/users', 'mia', 404))
    kept(s => s.answer('GET /admin/users', 'mia', 302, '/en/login'))
    kept(s => s.answer('GET /admin/users', 'mia', 302, `http://app-b.test${to}`))
    kept(s =>
      s.answer('GET /admin/users', 'mia', 302, to, {
        kind: 'fork',
        forkId: 'f1',
        baselineEpoch: { kind: 'unread' },
      }),
    )
    kept(s => {
      s.answer('GET /admin/users', 'mia', 302, to)
      s.answer('GET /admin/users', 'max', 200) // served unmounted to someone
    })
  })

  it('a write redirected with 302 / 303 is a Post/Redirect/Get, never the same write mounted', () => {
    const { answer, source, root, sourceRoutes } = rootOver()
    source('POST /orders')
    answer('POST /en/orders', 'mia', 200)
    answer('POST /orders', 'mia', 303, '/en/orders')
    assert.ok(sourceRoutes().includes('POST /orders'))
    assert.match(root.hostFacts(), / unproved_3xx_ops=1 /)
  })

  it('a mount is literal segments in front of the same template', () => {
    assert.ok(isMountRedirect('/admin', '/en/admin'))
    assert.ok(isMountRedirect('/admin/:id', '/ctx/app/admin/:id'))
    for (const [from, to] of [
      ['/admin', '/admin'],
      ['/admin', '/superadmin'],
      ['/users', '/orgs/:id/users'],
      ['/', '/en'],
      ['/admin', '/en/login'],
    ] as const)
      assert.ok(!isMountRedirect(from, to), `${from} -> ${to}`)
  })
})

describe('the Root footer and finish_scan', () => {
  it('ten times the operations add digits only, and anchored_dirs stays a scalar', () => {
    const over = (count: number): string => {
      const names = Array.from({ length: count }, (_, i) => word(i))
      const { answer, root } = rootOver(names.map(name => `src/${name}/`))
      for (const name of names) {
        for (const persona of ['mia', 'max']) answer(`GET /${name}`, persona, 200)
        answer(`POST /${name}`, 'mia', 302, `/${name}`)
      }
      const footer = root.hostFacts()
      assert.match(footer, new RegExp(` anchored_dirs=0/${count} `))
      assert.ok(!footer.includes('src/'), footer)
      assert.ok(!footer.includes('POST /') && !footer.includes('GET /'), footer)
      return footer.replaceAll(/\d+/g, 'N')
    }
    assert.equal(over(400), over(40))
  })

  it('finish_scan is accepted on call #1 with every list open', async () => {
    const { answer, source, root } = rootOver(['src/'])
    source('GET /reports')
    for (const persona of ['mia', 'max']) answer('GET /reports', persona, 200)
    answer('POST /orders', 'mia', 302, '/orders/:id')
    assert.match(root.hostFacts(), / open_work\(.*unproved_2xx_reads=1 unproved_3xx_ops=1 /)
    const args = { disposition: 'inconclusive', summary: 'done' }
    const call = { name: 'finish_scan', arguments: JSON.stringify(args) }
    const answered = await root.dispatch({ id: 'f', type: 'function', function: call })
    assert.deepEqual(answered, { kind: 'finished', ...args })
  })
})
