/**
 * @kernel
 * `recall-8125dee99c`: the secondary-FK caller passes the parent's id as `targetId`, so a `DELETE` of the row the probe
 * created named nothing `transcriptWriteHeld` knew, and the list read after a cleanup read as a lost write. Deleting
 * that row now ends the window. A row gone with no `DELETE`, a refused one, one of another row or one sent after the
 * list still rejects. Synthetic apps only.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { transcriptWriteHeld } from '../src/server/kernel/support/write-held.ts'
import { corpusTenancyInput, type PinnedCorpusCase } from './helpers/ep-corpus-tenancy-input.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

describe('secondary_fk_write: the prober cleans its attached row up', () => {
  const base = corpusTenancyInput(
    JSON.parse(
      readFileSync(
        join(import.meta.dirname, 'parity/corpus/v10-w7-secfk-child-fk-ref-tp.json'),
        'utf8',
      ),
    ) as PinnedCorpusCase,
  )
  const [before, after] = [base.beforeReadExchange!, base.afterReadExchange!]
  const ROW = 'task_b9_2d71c4'
  const at = (
    x: TenancyCanaryExchange,
    seq: number,
    over: Partial<TenancyCanaryExchange> = {},
  ): TenancyCanaryExchange => ({ ...x, exchangeId: `later_${seq}`, seq, ...over })
  const gone = (seq: number) => at(before, seq)
  const remove = (seq: number, id = ROW, status = 200) => {
    const body = status === 200 ? { ok: true } : { error: 'forbidden' }
    return at(after, seq, {
      method: 'DELETE',
      path: `/api/tasks/${id}`,
      status,
      responseBody: JSON.stringify(body),
      responseJson: body,
    })
  }
  const verdict = (...later: readonly TenancyCanaryExchange[]) =>
    judgeRecordedTenancy({ ...base, transcript: [...(base.transcript ?? []), ...later] })
  const rejects = (...later: readonly TenancyCanaryExchange[]): void => {
    const v = verdict(...later)
    assert.equal(v.confirmed, false)
  }

  test('TP twin: a list read after the created row was deleted keeps the finding (now an open policy, Tier 2)', () => {
    assert.equal(verdict().rejectedBy, 'effect_policy_open')
    const v = verdict(remove(50), gone(51))
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
  })
  test('FP: the row gone with no DELETE rejects', () => rejects(gone(51)))
  test('FP: a refused DELETE explains nothing', () => rejects(remove(50, ROW, 403), gone(51)))
  test('FP: a DELETE of another row explains nothing', () =>
    rejects(remove(50, 'task_b0_6e1a93'), gone(51)))
  test('FP: a DELETE after the list explains nothing', () => rejects(gone(50), remove(51)))
})

describe('transcriptWriteHeld: which DELETE names the created row', () => {
  type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq'>
  const send = (method: string, pathAndQuery: string, body: unknown, over: Partial<Raw> = {}) => ({
    method,
    pathAndQuery,
    requestHeaders: { accept: 'application/json', cookie: 'sid=prober' },
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(body),
    ...over,
  })
  const OLD_ROW = { id: 'n1', text: 'old', parent: { id: 'p9' } }
  const ROW = { id: 'n7', text: 'mark', parent: { id: 'p2' }, author_id: 'u5' }
  const list = (...items: readonly unknown[]): Raw => send('GET', '/api/notes', { items })
  const create = (answer: unknown): Raw =>
    send('POST', '/api/notes', answer, {
      requestBody: JSON.stringify({ text: 'mark', parent_id: 'p2' }),
    })
  const remove = (id: string, over: Partial<Raw> = {}): Raw =>
    send('DELETE', `/api/notes/${id}`, { ok: true }, over)
  function held(answer: unknown, later: readonly Raw[], first: Raw = list(OLD_ROW)): boolean {
    const facts = buildEvidenceFactGraph({
      exchanges: [first, create(answer), list(OLD_ROW, ROW), ...later].map((r, i) => ({
        origin: 'https://app-a.example.test',
        ...r,
        exchangeId: `x${i}`,
        seq: i + 1,
        sentOrder: 10 * i + 1,
        doneOrder: 10 * i + 5,
      })),
    }).exchanges
    return transcriptWriteHeld({
      exchanges: facts,
      before: facts[0]!,
      probe: facts[1]!,
      readback: facts[2]!,
      targetId: 'parent-fk',
      controls: [],
      stillShown: f => (f.responseBody ?? '').includes('mark'),
    })
  }
  const GONE = list(OLD_ROW)

  test('TP twin: the DELETE of the id the create answered ends the window', () => {
    assert.equal(held(ROW, [remove('n7'), GONE]), true)
    assert.equal(held({ note: ROW }, [remove('n7'), GONE]), true)
    const bodiless = remove('n7', { status: 204, responseBody: '' })
    assert.equal(held(ROW, [bodiless, GONE]), true)
  })
  test('FP: no DELETE, or a refused, queued or later one, rejects', () => {
    assert.equal(held(ROW, [GONE]), false)
    for (const status of [202, 403, 404, 500])
      assert.equal(held(ROW, [remove('n7', { status }), GONE]), false, String(status))
    assert.equal(held(ROW, [GONE, remove('n7')]), false)
  })
  test('FP: another row, the row’s parent or author, or a sub-resource of the row is not it', () => {
    for (const id of ['n1', 'p2', 'u5', 'n7/comments', 'n7/comments/c1'])
      assert.equal(held(ROW, [remove(id), GONE]), false, id)
    const elsewhere = { pathAndQuery: '/api/tags/n7' }
    assert.equal(held(ROW, [remove('n7', elsewhere), GONE]), false)
  })
  test('FP: a non-DELETE write of the row never explains its absence', () => {
    assert.equal(held(ROW, [remove('n7', { method: 'PATCH' }), GONE]), false)
  })
  test('FP: a create whose answer names no single new row binds no DELETE', () => {
    assert.equal(held({ ok: true }, [remove('n7'), GONE]), false, 'no id')
    assert.equal(held({ id: 'n8' }, [remove('n8'), GONE]), false, 'an id the list never showed')
    assert.equal(held({ id: 'N7' }, [remove('N7'), GONE]), false, 'listed only in another case')
    assert.equal(held(ROW, [remove('N7'), GONE]), false, 'a DELETE of a case-different sibling')
    const listed = list(OLD_ROW, { ...ROW, text: 'old' })
    assert.equal(held(ROW, [remove('n7'), GONE], listed), false, 'a row listed before the probe')
    const page = send('GET', '/api/notes', null, {
      responseHeaders: { 'content-type': 'text/html' },
      responseBody: '<p>n7</p>',
    })
    assert.equal(held(ROW, [remove('n7'), GONE], page), false, 'an unread prior list')
  })
})
