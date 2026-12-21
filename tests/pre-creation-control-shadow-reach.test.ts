/**
 * P0 e698bcc361ff: the pre-creation 404 veto must stay monotone-tightening. Creation detection walks the whole JSON body
 * (c60-d2899156fe), but non-creation shadow references keep the bounded reach: a pre-control read that carries the
 * to-be-created id only past depth 5 / element 64 must never shadow the member's own later 201 creation.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { isPreCreationNonexistenceControl } from '../src/server/v8-oracle-families.ts'
import type { HydratableEntry } from '../src/server/v8-oracle-hydrate.ts'

const ORIGIN = 'https://api.example.test'
const TARGET = 'itm_70913'
const ex = (id: string, seq: number, step: Partial<HydratableEntry['step']>): HydratableEntry => ({
  exchangeId: id,
  origin: ORIGIN,
  seq,
  timestampMs: 1000 + seq,
  step: { arm: 'probe', method: 'GET', status: 200, actor: { handle: 'member_a' }, ...step },
})
const nest = (levels: number, leaf: unknown): unknown => {
  let v = leaf
  for (let i = 0; i < levels; i++) v = { data: v }
  return v
}
const rows = (targetIdx: number) =>
  Array.from({ length: 100 }, (_, i) => ({ id: i === targetIdx ? TARGET : `itm_${10000 + i}` }))
const read = (seq: number, json: unknown) =>
  ex('read', seq, { pathAndQuery: '/api/v1/activity', json })
const ctl404 = (seq: number) =>
  ex('ctl', seq, {
    arm: 'control',
    status: 404,
    pathAndQuery: `/api/v1/items/${TARGET}`,
    json: { error: 'not_found' },
  })
const bulk201 = (seq: number) =>
  ex('bulk', seq, {
    method: 'POST',
    status: 201,
    pathAndQuery: '/api/v1/items/import',
    json: nest(7, { id: TARGET }),
  })
const isPre = (entries: HydratableEntry[]) =>
  isPreCreationNonexistenceControl(
    entries.find(e => e.exchangeId === 'ctl')!,
    TARGET,
    entries,
  )

test('a deep (depth 7) pre-control read never shadows the later 201 creation: the 404 stays pre-creation', () => {
  assert.equal(isPre([read(1, nest(7, { ref: TARGET })), ctl404(2), bulk201(3)]), true)
})

test('a wide (index 70) pre-control read never shadows the later 201 creation: the 404 stays pre-creation', () => {
  assert.equal(isPre([read(1, rows(70)), ctl404(2), bulk201(3)]), true)
})

test('a pre-control read past the 64 KiB token window never shadows the later 201 creation', () => {
  const body = `${'x '.repeat(40000)} ${TARGET}`
  assert.equal(
    isPre(
      [read(1, undefined), ctl404(2), bulk201(3)].map(e =>
        e.exchangeId === 'read' ? { ...e, step: { ...e.step, json: undefined, body } } : e,
      ),
    ),
    true,
  )
})

test('pinned base behavior: a shallow pre-control reference still shadows the later creation', () => {
  assert.equal(isPre([read(1, { ref: TARGET }), ctl404(2), bulk201(3)]), false)
})

test('clean twin: the 201 creation completed before the 404 control, so the control is not pre-creation', () => {
  assert.equal(isPre([read(1, nest(7, { ref: TARGET })), bulk201(2), ctl404(3)]), false)
})

test('an earlier deep-mention 201 before the control never drops the bounded-reach veto of the later flat creation', () => {
  const job = ex('job', 1, {
    method: 'POST',
    status: 201,
    pathAndQuery: '/api/v1/import-jobs',
    actor: { handle: 'admin_a' },
    json: { id: 'job_501', plan: nest(7, { id: TARGET }) },
  })
  const flat = ex('bulk', 3, {
    method: 'POST',
    status: 201,
    pathAndQuery: '/api/v1/items/import',
    json: { id: TARGET },
  })
  assert.equal(isPre([job, ctl404(2), flat]), true)
})
