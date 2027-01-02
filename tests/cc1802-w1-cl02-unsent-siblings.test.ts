/**
 * Every operation no request reached, write or read, carries the same sibling facts (Rung 1, `<5s`, `$0`, no internal
 * mocks: real tap projection, ledger, adapter, `route-coverage.json` rows, Root lines and `kovo-board open`):
 *   - TP twin: a create of the same handler file answered by Post/Redirect/Get or `200` is named on the unsent `POST` and the
 *     unsent `GET` alike, and whom it acted for on their own path;
 *   - clean twin: a create bounced to the sign-in page acted on nothing, so it is named nowhere.
 */
import { NO_PROVES } from './helpers/root-surface-host.ts'
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import { renderFrontierItem } from '../src/server/engine/coding-swarm/board-frontier.ts'
import {
  FRESH_OPEN_WORK,
  renderRootOpenWork,
  rootOpenWorkOf,
} from '../src/server/engine/coding-swarm/root-open-work-lines.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { tappedHop } from './helpers/route-hops.ts'

const APP = 'http://app-a.test'
const [FILE, OTHER] = ['src/routes/items.ts', 'src/routes/tags.ts']
const CREATE = 'POST /items'
/** On the path of the create, another path of its file, and another file. */
const [LIST, IMPORT, EXPORT] = ['GET /items', 'POST /items/import', 'GET /items/export']
const ELSEWHERE = ['POST /tags', 'GET /tags']

const partsOf = (op: string) => {
  const [method = '', path = ''] = op.split(' ')
  return { method, path }
}

function app() {
  const ledger = new RunSurfaceLedger()
  const adapter = new RunSurfaceAdapter({
    ...{ target: APP, ledger, counter: () => {}, onAnomaly: () => {} },
    personas: [
      { id: 'mia', authenticated: true },
      { id: 'anonymous', authenticated: false },
    ],
  })
  const register = (op: string, at: string) => {
    const route = { origin: APP, ...partsOf(op) }
    ledger.recordDiscovery({ source: 'source_attested', ...route })
    assert.equal(ledger.recordSourceHandler(route, at, '').kind, 'recorded')
  }
  for (const [i, op] of [CREATE, LIST, IMPORT, EXPORT].entries()) register(op, `${FILE}:${i + 1}`)
  for (const [i, op] of ELSEWHERE.entries()) register(op, `${OTHER}:${i + 1}`)
  let n = 0
  return {
    send(op: string, persona: string, status: number, location?: string) {
      const { method, path } = partsOf(op)
      const sent = { url: `${APP}${path}`, method, persona, status, exchangeId: `x${++n}` }
      adapter.recordHop(tappedHop({ ...sent, ...(location === undefined ? {} : { location }) }))
    },
    coverage: () => adapter.coverage(),
    root: () => rootOpenWorkOf(adapter.tally(), [], [], NO_PROVES),
    /** The sibling cells of an operation's `kovo-board open` row. */
    board(op: string): string[] {
      const row = adapter
        .frontier()
        .map(item => renderFrontierItem(item, { kind: 'open' }).split('\t'))
        .find(cells => cells[1] === `${op} @${APP}`)
      assert.ok(row !== undefined, op)
      return row.filter(c => /^(?:siblingActedPersonas|handler_file_acted)=/.test(c))
    },
  }
}

const BESIDE = `handler_file_acted=${CREATE}`

describe('an unsent operation beside an acted one of its handler file', () => {
  for (const [label, persona, status, location] of [
    ['a 302 to the new record', 'mia', 302, '/items/7'],
    ['a signed-out 302 to a page of the app', 'anonymous', 302, '/thanks'],
    ['a 200', 'mia', 200, undefined],
  ] as const)
    it(`TP twin: ${label} is named on the unsent POST and the unsent GET`, () => {
      const s = app()
      s.send(CREATE, persona, status, location)
      const { unsent_mutating_ops: writes, unsent_source_reads: reads } = s.root()
      const elsewhere = (op: string) => [op, ''] as const
      assert.deepEqual([...writes], [[IMPORT, BESIDE], elsewhere('POST /tags')])
      assert.deepEqual(
        [...reads],
        [[LIST, `(sibling_acted=${persona}) ${BESIDE}`], [EXPORT, BESIDE], elsewhere('GET /tags')],
      )
      for (const op of [IMPORT, EXPORT]) assert.deepEqual(s.board(op), [BESIDE], op)
      assert.deepEqual(s.board(LIST), [`siblingActedPersonas=${persona}`, BESIDE])
      for (const op of ELSEWHERE) assert.deepEqual(s.board(op), [], op)

      const rows = s.coverage()
      const raw = {
        origin: APP,
        guardNotes: [],
        siblingReadOwners: [],
        handlerFileSiblingsActed: [CREATE],
      }
      assert.deepEqual(rows.unsent_mutating_ops[0], {
        ...{ op: IMPORT, siblingActedPersonas: [], ...raw },
      })
      assert.deepEqual(rows.unsent_source_reads[0], {
        ...{ op: LIST, siblingActedPersonas: [persona], ...raw },
      })
    })

  for (const persona of ['anonymous', 'mia'])
    for (const location of ['/login', '/login?next=%2Fitems'])
      it(`clean twin: a create of ${persona} bounced to ${location} is named nowhere`, () => {
        const s = app()
        s.send(CREATE, persona, 302, location)
        const text = renderRootOpenWork(s.root(), FRESH_OPEN_WORK)
        assert.match(text, /unsent_mutating_ops=2 \[POST \/items\/import; POST \/tags\]/)
        assert.match(text, /unsent_source_reads=3 \[GET \/items; GET \/items\/export; GET \/tags\]/)
        assert.doesNotMatch(text, /handler_file_acted|sibling_acted/)
        for (const op of [LIST, IMPORT, EXPORT, ...ELSEWHERE]) assert.deepEqual(s.board(op), [], op)
      })

  it('clean twin: an operation that was sent and refused names no sibling as unsent work', () => {
    const s = app()
    s.send(CREATE, 'mia', 200)
    s.send(IMPORT, 'mia', 403)
    assert.deepEqual([...s.root().unsent_mutating_ops], [['POST /tags', '']])
    assert.deepEqual(s.board(IMPORT), [])
  })
})
