/**
 * An app served under a base path names two nested mounts of itself: `/x` (its `/login` redirects to `/x/login`) and
 * `/x/api` (the base path of the spec it serves). A source route that already spells `/api` is one mounted operation under
 * either of them, so the open-work lists name that operation, not the spelling the live target answered `404`.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { accessOpenOps } from './helpers/open-rows.ts'
import { tappedHop } from './helpers/route-hops.ts'

const A = 'http://app-a.test'

interface App {
  /** Base paths of the specs the app serves. */
  readonly specs: readonly string[]
  /** Base path the app redirects `/login` to. */
  readonly loginUnder?: string
  /** Where the live item answers. */
  readonly liveItems: readonly string[]
}

/** How the open-work lists spell the source route `DELETE /api/items/:id`, which answers `404` at the root. */
function openWorkOf({ specs, loginUnder, liveItems }: App) {
  const adapter = new RunSurfaceAdapter({
    target: A,
    ledger: new RunSurfaceLedger(),
    personas: [{ id: 'ada', authenticated: true }],
    counter: () => {},
    onAnomaly: () => {},
  })
  let seq = 0
  const get = (path: string, status: number, location?: string): void =>
    adapter.recordHop(
      tappedHop({
        url: `${A}${path}`,
        persona: 'ada',
        status,
        exchangeId: `x${++seq}`,
        ...(location === undefined ? {} : { location }),
      }),
    )
  adapter.seedServedSpecDocuments(specs.map((mount, i) => ({ bodyDigest: `spec-${i}`, mount })))
  adapter.declareSource([{ method: 'DELETE', pathTemplate: '/api/items/{id}' }])
  if (loginUnder !== undefined) {
    get('/login', 302, `${loginUnder}/login`)
    get(`${loginUnder}/login`, 200)
  }
  get('/api/items', 404)
  get('/api/items/7', 404)
  for (const path of liveItems) get(path, 200)
  const { unsent_mutating_ops, open_operations } = adapter.coverage()
  return {
    unsent: unsent_mutating_ops.map(r => r.op),
    unproved: accessOpenOps(open_operations).filter(op => op.startsWith('DELETE ')),
  }
}

const listedAs = (op: string) => ({ unsent: [op], unproved: [op] })
const MOUNTED = listedAs('DELETE /x/api/items/:id')
const AS_SPELLED = listedAs('DELETE /api/items/:id')
const liveItems = ['/x/api/items/7']

describe('a source route under two nested observed mounts', () => {
  it('either mount alone lists the mounted operation', () => {
    assert.deepEqual(openWorkOf({ specs: ['/x/api'], liveItems }), MOUNTED)
    assert.deepEqual(openWorkOf({ specs: [], loginUnder: '/x', liveItems }), MOUNTED)
  })

  it('a served spec under the base path a redirect names lists the one mounted operation', () => {
    assert.deepEqual(openWorkOf({ specs: ['/x/api'], loginUnder: '/x', liveItems }), MOUNTED)
  })

  it('two served specs with nested base paths list the one mounted operation', () => {
    assert.deepEqual(openWorkOf({ specs: ['/x/api', '/x'], liveItems }), MOUNTED)
  })

  it('clean twin: two mounts that both serve the path are two operations, so it stands as spelled', () => {
    const both = ['/x/api/items/7', '/y/api/items/7']
    assert.deepEqual(
      openWorkOf({ specs: ['/x/api'], loginUnder: '/y', liveItems: both }),
      AS_SPELLED,
    )
  })
})
