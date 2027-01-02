/**
 * A route the source spells without its mount is no open work once it was sent under that mount, and the reads still unsent
 * are named to the Root (Rung 1, hermetic, `$0`). Each case where the two spellings may be separate routes keeps the row.
 */
import { NO_PROVES } from './helpers/root-surface-host.ts'
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import { toCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import { parseVariantOperationKey } from '../src/server/core/url/lead-operation-key.ts'
import { LeadRouteReader } from '../src/server/engine/coding-swarm/lead-route-reader.ts'
import {
  FRESH_OPEN_WORK,
  renderRootOpenWork,
  rootOpenWorkOf,
} from '../src/server/engine/coding-swarm/root-open-work-lines.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { tappedHop } from './helpers/route-hops.ts'

const APP = 'http://app-a.test'
const [ITEMS, TAGS, REPORTS] = ['src/routes.ts:3', 'src/routes.ts:4', 'src/routes.ts:5']

function app() {
  const ledger = new RunSurfaceLedger()
  const adapter = new RunSurfaceAdapter({
    target: APP,
    ledger,
    counter: () => {},
    personas: [{ id: 'mia', authenticated: true }],
    onAnomaly: () => {},
  })
  let sent = 0
  const openWork = () => rootOpenWorkOf(adapter.tally(), [], [], NO_PROVES)
  return {
    ledger,
    source: (op: string, handler: string) => {
      const [method = '', path = ''] = op.split(' ')
      const spelling = { origin: APP, method, path }
      const out = ledger.recordDiscovery({ source: 'source_attested', ...spelling })
      assert.equal(out.kind, 'recorded')
      assert.equal(ledger.recordSourceHandler(spelling, handler, '').kind, 'recorded')
    },
    send: (op: string, status: number) => {
      const [method = '', path = ''] = op.split(' ')
      const exchangeId = `x${++sent}`
      const hop = { url: `${APP}${path}`, method, persona: 'mia', status, exchangeId }
      adapter.recordHop(tappedHop(hop))
    },
    openWork,
    unsent: () => {
      const { unsent_source_reads: reads, unsent_mutating_ops: writes } = openWork()
      return { reads: [...reads.keys()], writes: [...writes.keys()] }
    },
  }
}

/** Source spells four routes; `GET /items` and `GET /tags` were sent under `/api` alone. */
function mountedApp(status = 200) {
  const a = app()
  a.source('GET /items', ITEMS)
  a.source('POST /items', ITEMS)
  a.source('GET /tags', TAGS)
  a.source('GET /reports', REPORTS)
  a.send('GET /api/items', status)
  a.send('GET /api/tags', status)
  return a
}

describe('a source route sent under the mount two routes of its file show', () => {
  it('TP: is no longer unsent, and the read nobody sent is named', () => {
    const a = mountedApp()
    assert.deepEqual(a.unsent(), { reads: ['GET /reports'], writes: ['POST /api/items'] })
    const shown = a.openWork()
    assert.match(
      renderRootOpenWork(shown, FRESH_OPEN_WORK),
      /\n\[host facts\] unsent_source_reads=1 \[GET \/reports handler_file_acted=GET \/api\/items,GET \/api\/tags\]/,
    )
    a.send('POST /api/items', 201)
    a.send('GET /api/reports', 403)
    assert.deepEqual(a.unsent(), { reads: [], writes: [] })
    assert.match(
      renderRootOpenWork(a.openWork(), shown),
      /\n\[host facts\] unsent_source_reads=none/,
    )
  })

  it('clean twin: one shared route shows no mount', () => {
    const a = app()
    a.source('GET /items', ITEMS)
    a.source('GET /tags', TAGS)
    a.send('GET /api/items', 200)
    assert.deepEqual(a.unsent().reads, ['GET /items', 'GET /tags'])
  })

  it('clean twin: one route of each of two files shows no mount', () => {
    const a = app()
    a.source('GET /items', ITEMS)
    a.source('GET /tags', 'src/tags.ts:3')
    a.send('GET /api/items', 200)
    a.send('GET /api/tags', 200)
    assert.deepEqual(a.unsent().reads, ['GET /items', 'GET /tags'])
  })

  it('clean twin: two methods of one path are one route', () => {
    const a = app()
    a.source('GET /items', ITEMS)
    a.source('POST /items', ITEMS)
    a.send('GET /api/items', 200)
    a.send('POST /api/items', 201)
    assert.deepEqual(a.unsent(), { reads: ['GET /items'], writes: ['POST /items'] })
  })

  it('clean twin: a path the app serves as spelled is a route of its own', () => {
    const a = mountedApp()
    a.send('POST /items', 403)
    // `/items` no longer shows the mount, and one route alone names none.
    assert.deepEqual(a.unsent().reads, ['GET /items', 'GET /tags', 'GET /reports'])
  })

  it('clean twin: a mounted path another file registers is that file’s route', () => {
    const a = mountedApp()
    a.source('GET /labels', TAGS)
    a.send('GET /api/labels', 200)
    a.source('GET /api/items', 'src/admin.ts:9')
    assert.deepEqual(a.unsent().reads, ['GET /items', 'GET /reports'])
  })

  it('clean twin: a spelling two files register is not closed by one of them', () => {
    const a = mountedApp()
    a.source('GET /items', 'src/admin.ts:9')
    assert.ok(a.unsent().reads.includes('GET /items'))
  })

  it('clean twin: refusals beneath a prefix may be one guard, so they close nothing', () => {
    assert.deepEqual(mountedApp(401).unsent().reads, ['GET /items', 'GET /tags', 'GET /reports'])
  })

  it('clean twin: a 404 under the mount leaves the source route open', () => {
    const a = mountedApp()
    a.send('GET /api/reports', 404)
    a.send('POST /api/reports', 403)
    assert.ok(a.unsent().reads.includes('GET /reports'))
  })
})

it('a lead reads the same mount, and is still settled only once the app disclaims its own path', () => {
  const a = mountedApp()
  const reader = new LeadRouteReader()
  reader.bind(a.ledger)
  const keyOf = (op: string) => parseVariantOperationKey(op) ?? assert.fail(op)
  const lead = { origin: null, route: keyOf('GET /items') }
  const sent = { origin: toCanonicalOrigin(APP), operationKey: keyOf('GET /api/items') }
  assert.equal(reader.mayBeOnRoute(lead, sent), true)
  assert.equal(reader.isOnRoute(lead, sent), false)
  a.send('GET /items', 404)
  assert.equal(reader.isOnRoute(lead, sent), true)
})
