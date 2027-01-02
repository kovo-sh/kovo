/**
 * One persona's refusal hides no operation (Rung 1, `$0`, no internal mocks): a row whose only answers are refusals
 * stays unserved, prints whom it refused and who is untested, and names who a sibling method served.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import { renderFrontierItem } from '../src/server/engine/coding-swarm/board-frontier.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { tappedHop } from './helpers/route-hops.ts'

const A = 'http://app-a.test'

function surface() {
  const member = (id: string) => ({ id, authenticated: true, role: 'member' })
  const adapter = new RunSurfaceAdapter({
    ...{ target: A, ledger: new RunSurfaceLedger(), counter: () => {}, onAnomaly: () => {} },
    personas: [member('ada'), member('bob'), { ...member('root'), role: 'admin' }],
  })
  let n = 0
  const partsOf = (op: string) => {
    const [method = '', path = ''] = op.split(' ')
    return { method, path }
  }
  return {
    source: (...ops: string[]) =>
      adapter.declareSource(
        ops.map(partsOf).map(({ method, path }) => ({ method, pathTemplate: path })),
      ),
    hop: (op: string, persona: string, status: number, origin = A) => {
      const { method, path } = partsOf(op)
      const exchangeId = `x${++n}`
      adapter.recordHop(tappedHop({ url: `${origin}${path}`, persona, exchangeId, method, status }))
    },
    /** Each operation row of `kovo-board open`: its name, coverage, `2xx` siblings and printed facts. */
    rows: () =>
      adapter.frontier().flatMap(item => {
        if (item.kind !== 'operation') return []
        const [, name = '', , ...facts] = renderFrontierItem(item, { kind: 'open' }).split('\t')
        const op = name.replace(` @${A}`, '')
        return [
          {
            op,
            coverage: item.row.personaCoverage,
            siblings: item.row.siblingActedPersonas,
            facts,
          },
        ]
      }),
  }
}

const cellsOf = (facts: readonly string[] | undefined, ...keys: string[]) =>
  facts?.filter(f => keys.some(key => f.startsWith(`${key}=`)))

describe('an operation that only refused', () => {
  for (const status of [401, 403, 404])
    it(`stays unserved after a single ${status}`, () => {
      const s = surface()
      s.source('DELETE /items/:id', 'POST /refused', 'GET /refused')
      s.source('PUT /items/:id', 'POST /unsent', 'GET /unsent')
      s.hop('GET /items/7', 'ada', 200)
      s.hop('POST /drafts', 'ada', 201)
      const before = s.rows()
      for (const op of ['DELETE /items/7', 'POST /refused', 'GET /refused'])
        s.hop(op, 'bob', status)
      const rows = s.rows()
      assert.deepEqual(
        rows.map(r => [r.op, r.coverage]),
        [
          ['DELETE /items/:id', 'unserved'],
          ['POST /refused', 'unserved'],
          ['GET /refused', 'unserved'],
          ['PUT /items/:id', 'unserved'],
          ['POST /unsent', 'unserved'],
          ['GET /unsent', 'unserved'],
          ['GET /items/:id', 'single_persona_2xx'],
          ['POST /drafts', 'single_persona_2xx'],
        ],
      )
      assert.deepEqual(
        rows.map(r => r.op),
        before.map(r => r.op),
        'the refusals moved no row',
      )
    })

  it('prints whom it refused with the raw statuses, and who is untested', () => {
    const s = surface()
    s.source('DELETE /items/:id', 'GET /unsent')
    const cells = (op: string) =>
      cellsOf(s.rows().find(r => r.op === op)?.facts, 'refusedPersonas', 'untestedPersonas')
    assert.deepEqual(cells('DELETE /items/:id'), ['untestedPersonas=ada,bob,root'])
    s.hop('DELETE /items/7', 'bob', 403)
    s.hop('DELETE /items/8', 'bob', 404)
    const some = ['refusedPersonas=bob:403/404', 'untestedPersonas=ada,root']
    assert.deepEqual(cells('DELETE /items/:id'), some)
    s.hop('DELETE /items/7', 'ada', 403)
    s.hop('DELETE /items/7', 'root', 204)
    const all = ['refusedPersonas=bob:403/404,ada:403']
    assert.deepEqual(cells('DELETE /items/:id'), all, 'a served persona is not refused')
    assert.deepEqual(cells('GET /unsent'), ['untestedPersonas=ada,bob,root'])
  })
})

describe('siblingActedPersonas', () => {
  it('is populated on a refused row as on an unsent one, from its own origin and template only', () => {
    const s = surface()
    s.source('DELETE /items/:id', 'PATCH /items/:id', 'DELETE /other/:id')
    s.hop('GET /items/7', 'ada', 200)
    s.hop('GET /items/7', 'root', 200) // declared admin: its `2xx` shows the path is live too
    s.hop('DELETE /items/7', 'bob', 403)
    s.hop('DELETE /other/7', 'bob', 403)
    s.hop('GET /other/7', 'ada', 200, 'http://app-b.test')
    const at = (op: string) => s.rows().find(r => r.op === op)
    for (const op of ['DELETE /items/:id', 'PATCH /items/:id']) {
      assert.deepEqual(at(op)?.siblings, ['ada', 'root'], op)
      assert.deepEqual(cellsOf(at(op)?.facts, 'siblingActedPersonas'), [
        'siblingActedPersonas=ada,root',
      ])
    }
    assert.deepEqual(at('DELETE /other/:id')?.siblings, [])
  })

  it('never counts what the operation itself served', () => {
    const s = surface()
    s.hop('GET /items/7', 'ada', 200)
    s.hop('PUT /items/7', 'bob', 200)
    assert.deepEqual(
      s.rows().map(r => [r.op, r.siblings]),
      [
        ['GET /items/:id', ['bob']],
        ['PUT /items/:id', ['ada']],
      ],
    )
  })
})
