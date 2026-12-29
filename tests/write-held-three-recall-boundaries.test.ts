// @kernel
/**
 * Three later writes beside a lost effect. A form that restores the text of one server-rendered record
 * (`recall-3991293d0d`) and an action that undoes a grant whose request states no amount (`recall-354cb7af94`) are tied to no
 * object by the wire, so both explain nothing (accepted sound limits). A `POST` at the address of one deleted record puts it
 * back (`recall-1f6fa91021`).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { FactExchange } from '../src/server/kernel/fact-graph/types.ts'
import {
  recordedFact,
  recreatesTarget,
  writesCreditedTarget,
} from '../src/server/kernel/support/write-held.ts'

const JSON_TYPE = { 'content-type': 'application/json' }
const HTML_TYPE = { 'content-type': 'text/html; charset=utf-8' }

type Recorded = Parameters<typeof recordedFact>[0]
const fact = (over: Partial<Recorded>): FactExchange => {
  const built = recordedFact({
    ...{ method: 'GET', status: 200, origin: 'https://app-a.example.test', route: '/' },
    ...{ requestHeaders: {}, responseHeaders: JSON_TYPE },
    ...over,
  } as Recorded)
  assert.ok(built)
  return built
}
const json = (pathAndQuery: string, body: unknown, over: Partial<Recorded> = {}) =>
  fact({ pathAndQuery, json: body, body: JSON.stringify(body), ...over })
const html = (pathAndQuery: string, body: string, status = 200) =>
  fact({ pathAndQuery, status, body, responseHeaders: HTML_TYPE })
const send = (method: string, pathAndQuery: string, sent: object) =>
  json(
    pathAndQuery,
    { ok: true },
    {
      ...{ method, requestHeaders: JSON_TYPE },
      ...{ requestJson: sent, requestBody: JSON.stringify(sent) },
    },
  )

describe('a form that restores the text of a server-rendered page', () => {
  const PAGE = '/posts/7'
  const CANARY = 'kovo_tc_3f9a1c7e5b2d48a6'
  const restores = (before: string, after: string, sent: object, action = 'edit'): boolean =>
    writesCreditedTarget(send('POST', `${PAGE}/${action}`, sent), {
      probe: send('POST', `${PAGE}/edit`, { note: CANARY }),
      ...{ before: html(PAGE, before), readback: html(PAGE, after) },
      ...{ targetId: null, leakedRowId: null },
    })
  const record = (text: string, token = 'a1') =>
    `<main><form><input name="csrf" value="${token}"></form><p>${text}</p></main>`

  test('sound limit: the text shown before comes back, escaped or beside a fresh form token', () => {
    assert.equal(restores(record('old'), record(CANARY), { note: 'old' }), false)
    assert.equal(restores(record('a &amp; b'), record(CANARY, 'b2'), { note: 'a & b' }), false)
  })
  test('REJECT: another text, another field or another form may add a newer row', () => {
    assert.equal(restores(record('old'), record(CANARY), { note: 'newer' }), false)
    assert.equal(restores(record('old'), record(CANARY), { title: 'old' }), false)
    assert.equal(restores(record('old'), record(CANARY), { note: 'old' }, 'comments'), false)
  })
  test('REJECT: a page that gained an element, pushed an older text off, or shows a row', () => {
    const texts = (...all: readonly string[]) => all.map(t => `<p>${t}</p>`).join('')
    const old = { note: 'old' }
    assert.equal(restores(texts('old'), texts('old', CANARY), old), false)
    assert.equal(restores(texts('oldest', 'old'), texts('old', CANARY), old), false)
    assert.equal(restores('<ul><li>old</li></ul>', `<ul><li>${CANARY}</li></ul>`, old), false)
    assert.equal(restores(record(CANARY), record(CANARY), old), false, 'nothing was replaced')
  })
  test('REJECT: a page that still shows the restored text may hold it in another slot', () => {
    const old = { note: 'old' }
    const slots = (a: string, b: string) => `<main><p>1. ${a}</p><p>2. ${b}</p></main>`
    assert.equal(restores(slots('old', 'old'), slots('old', CANARY), old), false)
    assert.equal(restores(slots('OLD', 'old'), slots('OLD', CANARY), old), false)
    const joined = (text: string) => `<main><p>old, ${text}</p></main>`
    assert.equal(restores(joined('old'), joined(CANARY), old), false)
    assert.equal(restores(slots('new', 'old'), slots('new', CANARY), old), false, 'shown once')
  })
  test('sound limit: nor does it beside a fresh form token that both requests send', () => {
    const [first, fresh] = ['tok-Qm7Zx', 'tok-Wp4Ry']
    const probe = { note: CANARY, csrf: first }
    const w = send('POST', `${PAGE}/edit`, { note: 'old', csrf: fresh })
    const [before, readback] = [record('old', first), record(CANARY, fresh)].map(b => html(PAGE, b))
    const round = { before: before!, readback: readback! }
    const cited = { ...round, targetId: null, leakedRowId: null }
    assert.equal(
      writesCreditedTarget(w, { ...cited, probe: send('POST', `${PAGE}/edit`, probe) }),
      false,
    )
  })
})

describe('an action beside a grant whose request states no amount', () => {
  const WALLET = '/wallets/7'
  const wallet = (balance: number) => json(WALLET, { id: '7', balance })
  const act = (action: string, sent: object) => send('POST', `${WALLET}/${action}`, sent)
  /** The second grant took the balance from 50 to 100. */
  const explains = (...between: readonly FactExchange[]): boolean =>
    between.some(w =>
      writesCreditedTarget(w, {
        ...{ probe: act('redeem', { code: 'WELCOME' }), before: wallet(50) },
        ...{ readback: wallet(100), targetId: '7', leakedRowId: null },
      }),
    )

  test('TP: a write to the wallet itself', () => {
    assert.equal(explains(send('PATCH', WALLET, { balance: 70 })), true)
  })
  test('sound limit: one debit or its parts that state the very move', () => {
    assert.equal(explains(act('debit', { amount: 30 })), false)
    const parts = [act('debit', { amount: 10 }), act('debit', { amount: 20 })]
    assert.equal(explains(...parts, act('notes', { text: 'checked' })), false)
  })
  test('REJECT: a loss of just the second grant is what the app reversing it looks like', () => {
    assert.equal(explains(act('settings', { dailyLimit: 50 })), false)
  })
  test('REJECT: a loss of both grants, or of more than one, is what the app voiding them looks like', () => {
    assert.equal(explains(act('settings', { dailyLimit: 100 })), false)
    assert.equal(explains(act('settings', { dailyLimit: 80 })), false)
  })
  test('REJECT: a voided total beside a balance the wire pads, or a credited row that moved in its listing', () => {
    const setting = send('POST', '/wallets/settings', { dailyLimit: 100 })
    const round = (before: FactExchange, readback: FactExchange) => ({
      ...{ probe: send('PATCH', '/wallets/w-a', { code: 'WELCOME' }), before, readback },
      ...{ targetId: 'w-a', leakedRowId: null },
    })
    const [a, b] = [(balance: number) => ({ id: 'w-a', balance }), { id: 'w-b', balance: 1000 }]
    const moved = round(json('/wallets', [b, a(50)]), json('/wallets', [a(100), b]))
    assert.equal(writesCreditedTarget(setting, moved), false)
    const debit = send('POST', '/wallets/debit', { amount: 30 })
    assert.equal(writesCreditedTarget(debit, moved), false, 'sound limit: less than one grant')
    const padded = (balance: string) => json(WALLET, { id: '7', balance })
    const cited = { ...moved, probe: act('redeem', { code: 'WELCOME' }), targetId: '7' }
    const own = act('settings', { dailyLimit: 100 })
    const wire = { ...cited, before: padded('  50'), readback: padded(' 100') }
    assert.equal(writesCreditedTarget(own, wire), false)
  })
  test('REJECT: several numbers leave open which one is the amount', () => {
    assert.equal(explains(act('debit', { amount: 30, limit: 7 })), false)
    assert.equal(explains(act('debit', { amount: 30 }), act('settings', { cap: 80 })), false)
    assert.equal(explains(act('debit', { amount: 20 })), false)
  })
  test("REJECT: a record's own id", () => {
    assert.equal(explains(act('pin', { itemId: 30 })), false)
  })
})

describe('a POST at an address that was not found after a delete', () => {
  const AT = '/notes/n-1'
  const recreates = (before: FactExchange, status = 200, answer: unknown = { id: 'n-1' }) =>
    recreatesTarget(
      json(AT, answer, {
        ...{ method: 'POST', status, requestHeaders: JSON_TYPE },
        ...{ requestJson: { title: 'restored' }, requestBody: '{"title":"restored"}' },
      }),
      html(AT, '<h1>Not Found</h1>', 404),
      json(AT, { error: 'no' }, { method: 'DELETE', status: 403 }),
      before,
    )
  test('TP twin: the address held one record, and the answer of the POST names it', () => {
    assert.equal(recreates(json(AT, { id: 'n-1', title: 'kept' })), true)
  })
  test('REJECT: the address held a list or a page, or names no value of the record it served', () => {
    assert.equal(recreates(html(AT, '<h1>kept</h1>')), false)
    assert.equal(recreates(json(AT, { items: [{ id: 'n-2', title: 'kept' }] })), false)
  })
  test('TP: a list of scalars, or an envelope around the record, adds no row', () => {
    assert.equal(recreates(json(AT, { id: 'n-1', tags: ['a', 'b'] })), true)
    assert.equal(recreates(json(AT, { note: { id: 'n-1', title: 'kept' } })), true)
  })
  test('REJECT: a list of child rows beside or inside the object may have gained one', () => {
    const note = { id: 'n-1', title: 'kept' }
    const comments = [{ id: 'c-1', noteId: 'n-1' }]
    assert.equal(recreates(json(AT, { note, comments })), false)
    assert.equal(recreates(json(AT, { note, comments: [] })), false)
    assert.equal(recreates(json(AT, { ...note, comments })), false)
  })
  test('REJECT: the segment is only a parent id, a type name or a nested record', () => {
    assert.equal(recreates(json(AT, { id: 'c-1', noteId: 'n-1' })), false)
    assert.equal(recreates(json(AT, { id: 'c-1', type: 'n-1' })), false)
    assert.equal(recreates(json(AT, { id: 'c-1', note: { id: 'n-1' } })), false)
  })
  test('REJECT: the answer of the POST names another row, or none', () => {
    const note = json(AT, { id: 'n-1', title: 'kept' })
    assert.equal(recreates(note, 200, { id: 'c-1' }), false)
    assert.equal(recreates(note, 200, { id: 'c-1', itemId: 'n-1' }), false)
    assert.equal(recreates(note, 200, { ok: true }), false)
  })
  test('REJECT: the address held a list, or the POST was refused', () => {
    assert.equal(recreates(json(AT, [{ id: 'n-1' }, { id: 'n-2' }])), false)
    assert.equal(recreates(json(AT, { id: 'n-1', title: 'kept' }), 403), false)
  })
})
