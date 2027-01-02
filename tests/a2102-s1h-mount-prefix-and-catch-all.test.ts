/**
 * A literal page beside a numeric mount (`/en/login` beside `/en/123/...`) no longer hides the mount from source routes,
 * and a catch-all stays one (`/*`) from its source spelling to the open work and `kovo-board lead` (Rung 1, hermetic, `$0`).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import {
  confirmedOperationKeyCovers,
  leadOperationKeyCovers,
} from '../src/server/core/url/lead-operation-key.ts'
import { observedNumericMountOf } from '../src/server/core/url/mount-prefix.ts'
import { normalizeRouteTemplate, routeSegmentOf } from '../src/server/core/url/route-template.ts'
import { isMatchableCatchAllTemplate } from '../src/server/engine/coding-swarm/catch-all-projection.ts'
import { MethodSiblingFrontier } from '../src/server/engine/coding-swarm/method-sibling-frontier.ts'
import { ParamFrontier } from '../src/server/engine/coding-swarm/param-frontier.ts'
import {
  openOperationsOf,
  openOpOf,
} from '../src/server/engine/coding-swarm/unproved-operations.ts'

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
      assert.equal(out.kind, 'recorded')
      if (handler !== null)
        assert.equal(ledger.recordSourceHandler(spelling, handler, '').kind, 'recorded')
    },
    send: (op: string, status: number) => {
      const id = `x${++exchanges}`
      const { method, path } = splitOp(op)
      const out = ledger.recordExchange({
        ...{ origin: APP, method, path, persona: 'mia', status, authenticated: true },
        ...{
          locationTemplate: null,
          credentialBearing: { kind: 'none' } as const,
          wireObservedServedIdParams: [],
          attestedOwners: [],
        },
        ...{ exchangeId: id, workerId: 'w1', roundId: id },
        liveExemplar: status >= 200 && status < 300 ? path : null,
        universe: { kind: 'canonical' },
      })
      assert.equal(out.kind, 'recorded')
    },
    unsentWrites: () => {
      const { operations, mounts } = ledger.snapshot()
      return new MethodSiblingFrontier().read(operations, mounts).unsentMutating.map(r => r.op)
    },
    open: () => {
      const { operations, mounts } = ledger.snapshot()
      return openOperationsOf(operations, mounts, new ParamFrontier(ledger), ['mia']).map(openOpOf)
    },
  }
}

describe('a numeric mount beside a literal page', () => {
  const LIVE = ['/en/123/import_contacts', '/en/123/import_leads/', '/en/123/users', '/en/login']
  const SOURCE = ['/import_contacts', '/import_leads', '/users']

  it('TP: is inferred once source spells the paths past it', () => {
    assert.deepEqual(observedNumericMountOf(LIVE, SOURCE), ['en', '123'])
  })

  it('TP: carries an unsent source write', () => {
    const a = app()
    for (const op of ['POST /import_leads/', 'GET /import_contacts']) a.source(op)
    for (const path of LIVE) a.send(`GET ${path}`, 200)
    assert.deepEqual(a.unsentWrites(), ['POST /en/:id/import_leads'])
  })

  it('clean: record ids never make a mount, whatever source spells', () => {
    const nested = ['/items/17/notes', '/items/17/tags', '/items/17/files', '/items/recent']
    const relative = ['/notes', '/tags', '/files']
    for (const [why, live, source] of [
      ['the wire alone cannot tell', nested, []],
      ['source makes the number its parameter', nested, nested.map(p => p.replace('17', ':id'))],
      [
        'both spellings are declared',
        nested,
        [...relative, ...nested.map(p => p.replace('17', '{id}'))],
      ],
      ['one shared suffix names none', nested, ['/notes']],
      [
        'the app serves the short spellings too',
        [...nested, '/notes', '/tags'],
        ['/notes', '/tags'],
      ],
      ['the ids vary', [...nested, '/items/18/edit'], relative],
      ['a leaf record', [...nested, '/items/17'], relative],
      ['a collection', [...nested, '/items'], relative],
      ['another id shape at the slot', [...nested, '/items/usr_12ab34cd/x'], relative],
    ] as const)
      assert.deepEqual(observedNumericMountOf(live, source), [], why)
  })
})

describe('the mount one handler file shows, through a number', () => {
  /** Two reads of one file, `404` as spelled and served under `/en/<number>`, on an app with many other pages. */
  const servedUnder = (tags: string, labels: string) => {
    const a = app()
    for (const page of ['a', 'b', 'c', 'd', 'e', 'f']) a.send(`GET /${page}`, 200)
    a.source('POST /clients', 'src/clients.ts:9')
    for (const [route, at] of [
      ['/tags', tags],
      ['/labels', labels],
    ] as const) {
      a.source(`GET ${route}`, 'src/clients.ts:1')
      a.send(`GET ${route}`, 404)
      a.send(`GET ${at}${route}`, 200)
    }
    a.send(`GET ${tags}/clients`, 200)
    return a.unsentWrites()
  }

  it('TP: is the one number both routes were served under', () => {
    assert.deepEqual(servedUnder('/en/123', '/en/123'), ['POST /en/:id/clients'])
  })

  it('clean: is none where the number varies or a second id follows', () => {
    assert.deepEqual(servedUnder('/items/17', '/items/18'), ['POST /clients'])
    assert.deepEqual(servedUnder('/en/1/items/17', '/en/1/items/17'), ['POST /clients'])
  })
})

describe('a catch-all', () => {
  it('reads `*` in every spelling, and a one-segment parameter still `:id`', () => {
    for (const tail of ['[...path]', '[[...path]]', ':path+', ':path*', '*path', '*']) {
      const template = normalizeRouteTemplate(`/sd/{id}/${tail}`, { collapseConcreteIds: false })
      assert.equal(template, '/sd/:id/*', tail)
      assert.equal(normalizeRouteTemplate(template), template)
      assert.equal(routeSegmentOf(template.split('/').at(-1)!).kind, 'catch_all')
    }
    for (const tail of ['[path]', '{path}', ':path', '<int:path>', '42'])
      assert.equal(normalizeRouteTemplate(`/sd/${tail}`), '/sd/:id', tail)
  })

  it('TP: is matchable below a literal segment', () => {
    for (const path of ['/openai/v1/*', '/sd/:id/*', '/dav/*path'])
      assert.equal(isMatchableCatchAllTemplate(path), true, path)
  })

  it('clean: a site-wide or inner wildcard is not', () => {
    for (const path of ['/*', '*', '/*path', '/:id/*', '/api/*/x', '/api/*/x/*', ''])
      assert.equal(isMatchableCatchAllTemplate(path), false, path)
  })

  it('TP: stays open until a path beneath it shows a route', () => {
    const a = app()
    a.source('POST /openai/v1/:path+')
    a.source('GET /sd/:id/[...path]')
    a.send('GET /sd/7', 200)
    a.send('POST /openai/v1/x/y', 404)
    const open = ['POST /openai/v1/*', 'GET /sd/:id/*']
    assert.deepEqual(
      open.filter(op => a.open().includes(op)),
      open,
    )
    a.send('POST /openai/v1/x/z', 403)
    assert.ok(!a.open().includes(open[0]!))
    assert.ok(a.open().includes(open[1]!))
  })

  it('covers one segment as its `:id` spelling did, and no other method, prefix or depth', () => {
    assert.ok(leadOperationKeyCovers('GET /docs/*', 'GET /docs/:id'))
    assert.ok(confirmedOperationKeyCovers('GET /docs/:id', 'GET /docs/*'))
    for (const op of ['POST /docs/:id', 'GET /files/:id', 'GET /docs', 'GET /docs/a/b'])
      assert.equal(leadOperationKeyCovers('GET /docs/*', op), false, op)
  })
})
