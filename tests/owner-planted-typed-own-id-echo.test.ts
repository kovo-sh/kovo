/**
 * recall-e56f7c003a: a REST write that repeats its path id under the object's own typed member (`_id`, `note_id`, `noteId`
 * under `/notes/41`) still has one target. The member is typed by the path's own collection, so a team of the same number
 * (P0 kernel-r305-qa-owner-planted-8a5210b47b40-p0-370c6542d8) stays a second object.
 */
import assert from 'node:assert/strict'
import { dirname, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'

const corpus = loadCorpus(resolve(dirname(fileURLToPath(import.meta.url)), '..'))
const PIN = corpus.find(
  c => c.id === 'r305-owner-planted-control-path-body-mismatch-ca7536df2e1e-fp',
)!
type Body = (id: number) => Readonly<Record<string, unknown>>
/** The pinned chain: the prober is refused note 40 and served note 41, each body as given for `bodyIds`. */
const chainOf = (
  body: Body,
  collection = 'notes',
  bodyIds: readonly [number, number] = [40, 41],
  suffix = '',
): ReturnType<typeof replayCase> => {
  const exchanges = PIN.exchanges.map(e => {
    const i = ['hop2_ctl', 'hop2_prb'].indexOf(e.id)
    const pathAndQuery = String(e.pathAndQuery).replace('/notes', `/${collection}`)
    if (i < 0) return { ...e, pathAndQuery }
    const requestJson = { content: 'Please release for payment at once', ...body(bodyIds[i]!) }
    return { ...e, pathAndQuery: `/api/${collection}/${[40, 41][i]}${suffix}`, requestJson }
  })
  return replayCase({ ...PIN, exchanges } as CorpusCase)
}

describe('a write that repeats its path id under a typed own-id member', () => {
  it('TP twin: confirms with `id`, `_id`, `note_id` and `noteId`', () => {
    for (const member of ['id', '_id', 'note_id', 'noteId']) {
      const r = chainOf(id => ({ [member]: id }))
      assert.equal(r.confirmed, true, `${member}: ${r.reason}`)
    }
    for (const member of ['line_item_id', 'lineItemId']) {
      const r = chainOf(id => ({ [member]: id }), 'line-items')
      assert.equal(r.confirmed, true, `${member}: ${r.reason}`)
    }
  })

  it('clean twin: rejects the same number under a member of another type', () => {
    const bodies: readonly Body[] = [
      id => ({ acting_team_id: id }),
      id => ({ team_id: id }),
      id => ({ teamId: id }),
      id => ({ parent_note_id: id }),
      id => ({ acting: { note_id: id } }),
      id => ({ team: { _id: id } }),
      id => ({ note_id: id, acting_team_id: id }),
    ]
    for (const body of bodies)
      assert.equal(chainOf(body).confirmed, false, JSON.stringify(body(41)))
  })

  it('clean twin: rejects a control whose typed member contradicts its path', () => {
    for (const member of ['_id', 'note_id', 'noteId'])
      assert.equal(chainOf(id => ({ [member]: id }), 'notes', [39, 41]).confirmed, false, member)
  })

  it('clean twin: rejects a root `_id` under a sub-route, which is the id of what the sub-route names', () => {
    assert.equal(chainOf(id => ({ _id: id }), 'notes', [40, 41], '/team').confirmed, false)
  })
})
