/**
 * A source route nobody sent is spelled under the mount the app already answers beneath, with no `404` on its bare spelling
 * first, and an invariant number in front of every live path (`/en/123/...`) is such a mount (Rung 1, hermetic, `$0`).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import type { ObservedMountKind } from '../src/server/core/coverage/surface-ledger-types.ts'
import { isMountRedirect, observedNumericMountOf } from '../src/server/core/url/mount-prefix.ts'
import { MethodSiblingFrontier } from '../src/server/engine/coding-swarm/method-sibling-frontier.ts'
import type { SightingUniverse } from '../src/server/core/coverage/surface-ledger-types.ts'
import { mountedSpellingsOf } from '../src/server/engine/coding-swarm/mounted-source-spelling.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { liveExemplarOf, mountPathOf } from '../src/server/engine/coding-swarm/surface-spelling.ts'
import { tappedHop } from './helpers/route-hops.ts'

const APP = 'http://app-a.test'

const splitOp = (op: string) => {
  const [method, path] = op.split(' ') as [string, string]
  return { method, path }
}

function app() {
  const ledger = new RunSurfaceLedger()
  let exchanges = 0
  return {
    source: (op: string, handler: string | null = null) => {
      const spelling = { origin: APP, ...splitOp(op) }
      const out = ledger.recordDiscovery({ source: 'source_attested', ...spelling })
      assert.ok(out.kind === 'recorded')
      if (handler !== null)
        assert.equal(ledger.recordSourceHandler(spelling, handler, '').kind, 'recorded')
    },
    mount: (path: string, kind: ObservedMountKind = 'served_spec') =>
      assert.equal(ledger.recordMount({ kind, origin: APP, path }).kind, 'recorded'),
    send: (
      op: string,
      status: number,
      locationTemplate: string | null = null,
      universe: SightingUniverse = { kind: 'canonical' },
    ) => {
      const id = `x${++exchanges}`
      const { method, path } = splitOp(op)
      const out = ledger.recordExchange({
        ...{ origin: APP, method, path, persona: 'mia', status, authenticated: true },
        ...{
          locationTemplate,
          credentialBearing: { kind: 'none' } as const,
          wireObservedServedIdParams: [],
          attestedOwners: [],
        },
        ...{ exchangeId: id, workerId: 'w1', roundId: id },
        liveExemplar: status >= 200 && status < 300 ? path : null,
        universe,
      })
      assert.equal(out.kind, 'recorded')
    },
    spellings: (op: string) => {
      const { operations, mounts } = ledger.snapshot()
      const source = operations.find(o => o.identity.operation.key === op)
      assert.ok(source !== undefined)
      return mountedSpellingsOf(operations, mounts)(source).map(m => m.operation.key)
    },
    unsent: () => {
      const { operations, mounts } = ledger.snapshot()
      const { unsentMutating } = new MethodSiblingFrontier().read(operations, mounts)
      return unsentMutating.map(r => [r.op, r.siblingActedPersonas])
    },
    reads: () => {
      const { operations, mounts } = ledger.snapshot()
      return new MethodSiblingFrontier().read(operations, mounts).unsentSourceReads.map(r => r.op)
    },
  }
}

describe('a source route nobody sent', () => {
  const MOUNTED = 'POST /api/apps/:id/clients'

  it('is spelled under a mount that already answers there, with no 404 at the root', () => {
    const a = app()
    a.source('POST /clients')
    a.mount('/api/apps/:id')
    assert.deepEqual(a.spellings('POST /clients'), []) // nothing answered beneath the mount yet
    a.send('GET /api/apps/7/clients', 404)
    assert.deepEqual(a.spellings('POST /clients'), [])
    a.send('GET /api/apps/7/clients', 200)
    assert.deepEqual(a.spellings('POST /clients'), [MOUNTED])
    assert.deepEqual(a.unsent(), [[MOUNTED, ['mia']]])
  })

  it('finds the same mount from the live paths alone, when all of them run through one number', () => {
    const a = app()
    a.source('POST /clients')
    for (const leaf of ['clients', 'notes', 'files']) a.send(`GET /api/apps/7/${leaf}`, 200)
    assert.deepEqual(a.unsent(), [[MOUNTED, ['mia']]])
    // The collection above the number answers: it is a record id, so no mount.
    a.send('GET /api/apps', 403)
    assert.deepEqual(a.unsent(), [['POST /clients', []]])
  })

  it('stays as spelled once the app answers there itself', () => {
    const a = app()
    a.source('POST /clients')
    a.mount('/api')
    a.send('GET /api/clients', 200)
    assert.deepEqual(a.spellings('POST /clients'), ['POST /api/clients'])
    a.send('GET /clients', 403)
    assert.deepEqual(a.spellings('POST /clients'), [])
    assert.deepEqual(a.unsent(), [['POST /clients', []]])
  })

  it('is never closed by an operation already on record under the mount, until the root answers 404', () => {
    const a = app()
    a.source('POST /clients')
    a.mount('/api')
    a.send('GET /api/clients', 200)
    a.send('POST /api/clients', 201)
    assert.deepEqual(a.unsent(), [['POST /clients', []]])
    a.send('GET /clients', 404)
    assert.deepEqual(a.unsent(), [])
  })

  it('needs a literal segment: a bare parameter matches any live path', () => {
    const a = app()
    a.source('DELETE /:id')
    a.mount('/api')
    a.send('GET /api/7', 200)
    assert.deepEqual(a.spellings('DELETE /:id'), [])
  })

  it('takes the mount two routes of its handler file show, never one', () => {
    const a = app()
    a.source('POST /clients', 'src/clients.ts:9')
    a.send('GET /api/clients', 200)
    for (const [i, route] of ['/tags', '/labels'].entries()) {
      assert.deepEqual(a.spellings('POST /clients'), [], `${i} routes show it`)
      a.source(`GET ${route}`, `src/clients.ts:${i + 1}`)
      a.send(`GET ${route}`, 404)
      a.send(`GET /api${route}`, 200)
    }
    assert.deepEqual(a.spellings('POST /clients'), ['POST /api/clients'])
  })
})

describe('a numeric mount', () => {
  const served = ['/en/123/import_leads/', '/en/123/users/', '/en/123/orders/']

  it('is a mount in a redirect only where the live paths show it', () => {
    const mount = observedNumericMountOf(served, [])
    assert.deepEqual(mount, ['en', '123'])
    const [from, to] = ['/import_leads', '/en/:id/import_leads']
    assert.ok(isMountRedirect(from, to, mount))
    assert.ok(isMountRedirect('/import_leads/', '/en/123/import_leads/', mount))
    assert.ok(!isMountRedirect(from, to))
    for (const other of [
      '/fr/:id/import_leads',
      '/en/:id/orgs/:id/import_leads',
      '/:id/import_leads',
    ])
      assert.ok(!isMountRedirect(from, other, mount), other)
    assert.ok(isMountRedirect('/admin', '/en/admin', mount)) // a literal mount beside it
  })

  it('spells an unsent source route beneath it', () => {
    const a = app()
    a.source('POST /import_leads')
    for (const path of served) a.send(`GET ${path}`, 200)
    assert.deepEqual(a.unsent(), [['POST /en/:id/import_leads', ['mia']]])
  })

  it('resolves a route the app redirects into it', () => {
    const a = app()
    a.source('GET /import_leads')
    for (const path of served) a.send(`GET ${path}`, 200)
    for (const leaf of ['import_leads', 'users', 'orders'])
      a.send(`GET /${leaf}`, 302, `/en/:id/${leaf}`)
    assert.deepEqual(a.spellings('GET /import_leads'), ['GET /en/:id/import_leads'])
  })
})

describe('a live mount, on a route nobody asked for beneath it', () => {
  const [READ, WRITE] = ['GET /import_items', 'POST /import_items']
  const mountedAt = (path: string, kind: ObservedMountKind) => (a: ReturnType<typeof app>) => {
    a.mount(path, kind)
    a.send('GET /ctx/users', 200)
  }
  const shownBy: Record<string, (a: ReturnType<typeof app>) => void> = {
    'a served spec': mountedAt('/ctx', 'served_spec'),
    'a root redirect': mountedAt('/ctx/', 'root_redirect'),
    'a sign-in path': mountedAt('/ctx', 'auth_path'),
    'an invariant number': a => {
      for (const leaf of ['users', 'orders', 'notes']) a.send(`GET /en/123/${leaf}/`, 200)
    },
  }

  for (const [by, show] of Object.entries(shownBy))
    it(`stands as the source spells it: an unrelated answer beneath ${by} says nothing of it`, () => {
      const a = app()
      for (const op of [READ, WRITE]) a.source(op)
      show(a)
      const isAsSpelled = (why: string) => {
        for (const op of [READ, WRITE]) assert.deepEqual(a.spellings(op), [], `${op} ${why}`)
        assert.deepEqual(a.unsent(), [[WRITE, []]], why)
      }
      isAsSpelled('unasked')
      assert.deepEqual(a.reads(), [READ])
      a.send(READ, 404)
      isAsSpelled('404 as spelled')
    })

  it('moves once the mounted path itself answers, and only to the mount that answered', () => {
    const a = app()
    a.source(READ)
    for (const at of ['/a', '/b']) {
      a.mount(at)
      a.send(`GET ${at}/users`, 200)
    }
    assert.deepEqual(a.spellings(READ), [])
    a.send('POST /b/import_items', 403)
    assert.deepEqual(a.spellings(READ), ['GET /b/import_items'])
  })

  it('leaves a route the root itself answers, and one without a literal segment', () => {
    const a = app()
    for (const op of [READ, 'GET /:id']) a.source(op)
    a.mount('/ctx')
    a.send('GET /ctx/users', 200)
    a.send('POST /import_items', 403)
    for (const op of [READ, 'GET /:id']) assert.deepEqual(a.spellings(op), [], op)
  })

  it('pairs a 404 as spelled only with an answer on the mounted path in the same universe', () => {
    const a = app()
    a.source(READ)
    a.mount('/ctx')
    a.send(READ, 404)
    a.send('POST /ctx/import_items', 403, null, {
      kind: 'fork',
      forkId: 'f1',
      baselineEpoch: { kind: 'unread' },
    })
    assert.deepEqual(a.spellings(READ), [])
    a.send('POST /ctx/import_items', 403)
    assert.deepEqual(a.spellings(READ), ['GET /ctx/import_items'])
  })
})

describe('a numeric mount only lab forks were asked beneath', () => {
  /** One `200` a lab fork gave; `wireRoute`: as the tap scrubbed it, when a segment carried a host value. */
  const forkHop = (path: string, wireRoute: string = path) => ({
    ...tappedHop({
      ...{ url: `${APP}${path}`, persona: 'mia', status: 200 },
      ...{ exchangeId: `x-${path}`, wireRoute },
    }),
    fork: { kind: 'fork', forkId: 'f1', baselineEpoch: { kind: 'unread' } } as const,
  })

  /** The unsent writes the real adapter lists once `hops` landed. */
  const unsentAfter = (source: readonly string[], hops: readonly ReturnType<typeof forkHop>[]) => {
    const ledger = new RunSurfaceLedger()
    const adapter = new RunSurfaceAdapter({
      ...{ target: APP, ledger, counter: () => {}, onAnomaly: () => {} },
      personas: [{ id: 'mia', authenticated: true, role: 'member' }],
    })
    adapter.declareSource(source.map(pathTemplate => ({ method: 'POST', pathTemplate })))
    for (const hop of hops) adapter.recordHop(hop)
    const { operations } = ledger.snapshot()
    assert.ok(operations.every(o => o.liveExemplar === null)) // a fork's path is never exported
    return adapter.coverage().unsent_mutating_ops.map(r => r.op)
  }

  const served = [
    forkHop('/v2/101/items/42'),
    forkHop('/v2/101/items'),
    forkHop('/v2/101/users'),
    forkHop('/v2/101/orders/7'),
  ]

  it('keeps the number of a fork path, and never as a live exemplar', () => {
    const [item] = served
    assert.equal(mountPathOf(item!), '/v2/101/items/{id}')
    assert.equal(liveExemplarOf(item!), null)
    assert.deepEqual(
      observedNumericMountOf(
        served.map(h => mountPathOf(h)!),
        [],
      ),
      ['v2', '101'],
    )
  })

  it('keeps the number ahead of a scrubbed segment, and nothing behind another id', () => {
    assert.equal(
      mountPathOf(forkHop('/v2/101/items/42', '/v2/101/items/:id')),
      '/v2/101/items/{id}',
    )
    assert.equal(mountPathOf(forkHop('/v2/9/items/42', '/v2/:id/items/42')), null)
    assert.equal(mountPathOf(forkHop('/v2/items')), null)
    assert.equal(mountPathOf({ ...forkHop('/v2/101/items'), status: 404 }), null)
  })

  it('TP: spells an unsent source write beneath it', () => {
    assert.deepEqual(unsentAfter(['/items'], served), ['POST /v2/:id/items'])
    const scrubbed = served.map(h =>
      h.wireRoute.endsWith('/42') ? forkHop('/v2/101/items/42', '/v2/101/items/:id') : h,
    )
    assert.deepEqual(unsentAfter(['/items'], scrubbed), ['POST /v2/:id/items'])
  })

  it('clean: a record id makes no mount, a second one of the same operation included', () => {
    for (const [why, extra] of [
      ['the number varies on one operation', '/v2/202/users'],
      ['a leaf record', '/v2/101'],
      ['the collection above it', '/v2'],
    ] as const)
      assert.deepEqual(unsentAfter(['/items'], [...served, forkHop(extra)]), ['POST /items'], why)
  })

  it('clean: an app served at its root has none', () => {
    const atRoot = ['/items/42', '/users/7', '/orders/9/lines'].map(path => forkHop(path))
    assert.deepEqual(unsentAfter(['/lines'], atRoot), ['POST /lines'])
  })
})
