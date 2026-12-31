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
import type { EgressUniverse } from '../src/server/core/ids/exchange-universe.ts'
import { mountedSpellingsOf } from '../src/server/engine/coding-swarm/mounted-source-spelling.ts'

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
        assert.equal(ledger.recordSourceHandler(spelling, handler).kind, 'recorded')
    },
    mount: (path: string, kind: ObservedMountKind = 'served_spec') =>
      assert.equal(ledger.recordMount({ kind, origin: APP, path }).kind, 'recorded'),
    send: (
      op: string,
      status: number,
      locationTemplate: string | null = null,
      universe: EgressUniverse = { kind: 'canonical' },
    ) => {
      const id = `x${++exchanges}`
      const { method, path } = splitOp(op)
      const out = ledger.recordExchange({
        ...{ origin: APP, method, path, persona: 'mia', status, authenticated: true },
        ...{ locationTemplate, wireObservedServedIdParams: [], attestedOwners: [] },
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
      return unsentMutating.map(r => [r.op, r.sibling2xxPersonas])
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
    const mount = observedNumericMountOf(served)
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

describe('a mount the whole origin showed, on a route nobody asked for beneath it', () => {
  const READ = 'GET /import_items'
  const numeric = (a: ReturnType<typeof app>) => {
    for (const leaf of ['users', 'orders', 'notes']) a.send(`GET /en/123/${leaf}/`, 200)
  }

  it('spells an unasked read and write beneath the invariant number', () => {
    const a = app()
    for (const op of [READ, 'POST /import_items', 'DELETE /items/:id']) a.source(op)
    numeric(a)
    assert.deepEqual(a.spellings(READ), ['GET /en/:id/import_items'])
    assert.deepEqual(a.reads(), ['GET /en/:id/import_items'])
    assert.deepEqual(a.unsent(), [
      ['POST /en/:id/import_items', []],
      ['DELETE /en/:id/items/:id', []],
    ])
    // A `404` as spelled keeps it there; the mounted read, once sent, stands for the bare one.
    a.send('GET /import_items', 404)
    assert.deepEqual(a.spellings('POST /import_items'), ['POST /en/:id/import_items'])
    a.send('GET /en/123/import_items', 200)
    assert.deepEqual(a.reads(), [])
  })

  for (const [kind, path] of [
    ['served_spec', '/ctx'],
    ['root_redirect', '/ctx/'],
  ] as const)
    for (const bare of ['unasked', '404'] as const)
      it(`spells a route (${bare} as spelled) beneath a live ${kind}`, () => {
        const a = app()
        a.source(READ)
        a.mount(path, kind)
        if (bare === '404') a.send(READ, 404)
        assert.deepEqual(a.spellings(READ), [], 'nothing answered beneath the mount yet')
        a.send('GET /ctx/users', 404)
        assert.deepEqual(a.spellings(READ), [], 'only a 404 beneath it')
        a.send('GET /ctx/orders', 200)
        assert.deepEqual(a.spellings(READ), ['GET /ctx/import_items'])
        a.send('POST /ctx/import_items', 404)
        assert.deepEqual(a.spellings(READ), [], 'the app has no such path there')
      })

  it('needs one mount: two that spell it differently, or a spec at the root, name none', () => {
    const two = app()
    two.source(READ)
    for (const at of ['/a', '/b']) {
      two.mount(at)
      two.send(`GET ${at}/users`, 200)
    }
    assert.deepEqual(two.spellings(READ), [])
    two.send('POST /b/import_items', 403) // an answer on the path itself still settles which
    assert.deepEqual(two.spellings(READ), ['GET /b/import_items'])

    const root = app()
    root.source(READ)
    numeric(root)
    root.mount('/')
    assert.deepEqual(root.spellings(READ), [])
  })

  it('leaves a route spelled with one live mount out of the other', () => {
    const a = app()
    a.source('GET /api/items')
    a.mount('/api')
    a.mount('/ctx')
    a.send('GET /ctx/users', 200)
    assert.deepEqual(a.spellings('GET /api/items'), [])
  })

  it('takes no page for a mount: a sign-in path, or a root redirect to a leaf', () => {
    for (const kind of ['auth_path', 'root_redirect'] as const) {
      const a = app()
      a.source(READ)
      a.mount('/login', kind)
      a.send('GET /login/help', 200)
      assert.deepEqual(a.spellings(READ), [], kind)
    }
  })

  it('leaves a route the root itself answers, and one without a literal segment', () => {
    const a = app()
    for (const op of [READ, 'GET /:id']) a.source(op)
    a.mount('/ctx')
    a.send('GET /ctx/users', 200)
    a.send('POST /import_items', 403)
    for (const op of [READ, 'GET /:id']) assert.deepEqual(a.spellings(op), [], op)
  })

  it('pairs a 404 as spelled only with a mount live in the same universe', () => {
    const a = app()
    a.source(READ)
    a.mount('/ctx')
    a.send(READ, 404)
    a.send('GET /ctx/users', 200, null, { kind: 'fork', forkId: 'f1' })
    assert.deepEqual(a.spellings(READ), [])
    a.send('GET /ctx/users', 200)
    assert.deepEqual(a.spellings(READ), ['GET /ctx/import_items'])
  })
})
