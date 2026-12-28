/**
 * What counts as an empty view when a foreign read has no actor baseline (rung 1, pure, `<1s`): a list of zero tallies is
 * as empty as `[]`, and a record that counts its own empty list is a label of it. Each clean twin sits beside the noisy
 * true positive it must not refuse.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { counterpartyWitnessOf } from '../src/server/verify/policy-corroboration/counterparty-witness.ts'
import type { KisFact } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { exportSnapshotOf } from './fixtures/c111-open-by-design/timestamped-export-twin.ts'

/** The witness when the owner in another tenant, then the actor, are served `body` for the same request. */
function witnessOf(path: string, query: Record<string, string>, body: object) {
  const facts = ['owner', 'actor'].map((persona, i): KisFact => ({
    exchangeId: `x${i}`,
    seq: i,
    origin: 'http://app-a.test',
    method: 'GET',
    path,
    query,
    requestHeaders: {},
    status: 200,
    responseBody: JSON.stringify(body),
    responseJson: body,
    actorPersona: persona,
    actorTenant: `tenant-of-${persona}`,
    actorRole: 'member',
    isAnonymous: false,
  }))
  return counterpartyWitnessOf(exportSnapshotOf(facts, 'x1'), facts[1]!)
}
const expectAll = (path: string, query: Record<string, string>, bodies: object[], want: unknown) =>
  bodies.forEach(body => assert.equal(witnessOf(path, query, body), want, JSON.stringify(body)))

describe('a zero-valued summary under a parent path id', () => {
  test('fixed buckets are an empty view, however they are keyed', () => {
    const buckets = [
      { id: 1, label: 'Current', count: 0 },
      { id: 2, label: 'Overdue', count: 0 },
    ]
    const report = { id: 7, name: 'Aging report' }
    expectAll(
      '/api/periods/202601/report',
      { account: 'owner' },
      [
        buckets,
        { buckets },
        { buckets: [{ id: '0-30', label: '0-30 days', count: 0 }] },
        { buckets: [{ id: '0-30', label: '0-30 days', from: 0, to: 30, amount: '0.00' }] },
        { buckets: [{ id: 1, label: 'Current', totals: { count: 0 } }] },
        { report, buckets },
        { ...report, buckets },
        { period: 202601, status: 'ready', buckets },
      ],
      null,
    )
  })

  test('child rows with data are still a witness, a zero in one of them or beside them included', () => {
    const memo = { id: 'inv_42', title: 'Globex merger memo', tags: [] }
    const booking = { id: 'inv_43', title: 'Board travel booking', discount: 0 }
    expectAll(
      '/api/users/17/invoices',
      { page: '1' },
      [
        [memo, booking],
        { invoices: [memo, booking], total: 2, offset: 0 },
        { invoices: [memo], total: 1 },
      ],
      'same_object_served',
    )
    expectAll('/api/users/17/profile', { view: 'card' }, [booking], 'same_object_served')
  })

  test('rows that each hold an ordinary zero column beside a quantity are a witness', () => {
    const memo = { id: 'inv_42', title: 'Globex merger memo', amount: 4800, discount: 0 }
    const booking = { id: 'inv_43', title: 'Board travel booking', amount: '950.00', tax: '0.00' }
    const flagged = { id: 58, title: 'Relocation invoice', customer: { ref: 9034 }, paid: 0 }
    expectAll(
      '/api/users/17/invoices',
      { page: '1' },
      [[memo, booking], [memo], [flagged], { invoices: [memo, booking, flagged], total: 3 }],
      'same_object_served',
    )
  })

  test('numbers a label or the request restates, and flags, are no quantity', () => {
    const bucket = { id: 2, label: '31-60 days', from: 31, to: 60, active: 1, count: 0 }
    expectAll(
      '/api/periods/202601/report',
      { account: 'owner', limit: '25' },
      [[bucket], { buckets: [bucket] }, { buckets: [{ ...bucket, limit: 25 }] }],
      null,
    )
  })
})

describe('a labelled record under its own path id', () => {
  test('one that counts its own empty list is an empty view', () => {
    const period = { id: 202601, name: 'January' }
    expectAll(
      '/api/reports/202601',
      { account: 'owner' },
      [
        { ...period, rows: [], total: 0 },
        { id: 202601, status: 'ready', rows: [], total: 0 },
        { ...period, rows: [], total: '0.00' },
        { ...period, page: { rows: [], total: 0 } },
        { data: { ...period, rows: [], total: 0 } },
        { ...period, buckets: [{ id: 1, label: 'Current', count: 0 }] },
      ],
      null,
    )
  })

  test('empty side fields alone, or a zero field alone, leave it a record', () => {
    const memo = { id: 42, title: 'Globex merger memo' }
    expectAll(
      '/api/records/42',
      { format: 'full' },
      [
        { ...memo, tags: [], attachments: [], metadata: {} },
        { ...memo, tags: [], replies: 3 },
        { ...memo, replies: 0 },
        { data: { ...memo, tags: [] }, total: 1, offset: 0 },
      ],
      'same_object_served',
    )
  })

  test('one that states a quantity stays a record, both marks included', () => {
    const memo = { id: 42, title: 'Globex merger memo', tags: [], replies: 0 }
    const line = { id: 7, name: 'Escrow retainer', price: 1250, discount: 0 }
    expectAll(
      '/api/records/42',
      { format: 'full' },
      [
        { ...memo, authorId: 317 },
        { ...memo, stats: { views: 56 } },
        { data: { ...memo, authorId: 317 } },
        { id: 42, title: 'Globex supply order', items: [line] },
        { id: 42, title: 'Globex supply order', items: [line], notes: [], refunded: 0 },
      ],
      'same_object_served',
    )
  })

  test('one with no quantity reads the same as a labelled empty list, so it is no witness', () => {
    const memo = { id: 42, title: 'Globex merger memo', tags: [], replies: 0 }
    const report = { id: 42, name: 'January', rows: [], total: 0, page: 1, limit: 25 }
    expectAll('/api/records/42', { format: 'full' }, [memo], null)
    expectAll('/api/records/42', { account: 'owner', limit: '25' }, [report], null)
  })

  test('without a free argument there is no selector to ignore, so both marks are no doubt', () => {
    const memo = { id: 42, title: 'Globex merger memo', tags: [], replies: 0 }
    expectAll('/api/records/42', {}, [memo], 'same_object_served')
  })
})
