/**
 * Proof (P1 candidate 14): the pre-creation 404 veto reads creations through a JSON walk that stops at 64 array
 * elements and depth 5. A bulk-import 201 whose created id sits past those limits is unseen, so a 404 control
 * sent before that import is not flagged pre-creation and passes as a legitimate denial control.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  findEntityCreationExchange,
  isPreCreationNonexistenceControl,
} from '../src/server/v8-oracle-families.ts'
import type { HydratableEntry } from '../src/server/v8-oracle-hydrate.ts'

const ORIGIN = 'https://api.example.test'
const TARGET = 'itm_70913'
const ex = (id: string, seq: number, ts: number, step: Partial<HydratableEntry['step']>) => {
  const e: HydratableEntry = {
    exchangeId: id,
    origin: ORIGIN,
    seq,
    timestampMs: ts,
    step: { arm: 'probe', method: 'GET', status: 200, actor: { handle: 'member_a' }, ...step },
  }
  return e
}
const rows = (targetIdx: number) =>
  Array.from({ length: 100 }, (_, i) => ({
    id: i === targetIdx ? TARGET : `itm_${10000 + i}`,
    name: `row-${i}`,
  }))
const bulkImport = (seq: number, json: unknown) =>
  ex('bulk', seq, 1000 + seq, {
    method: 'POST',
    status: 201,
    pathAndQuery: '/api/v1/items/import',
    json,
  })
const ctl404 = (seq: number) =>
  ex('ctl', seq, 1000 + seq, {
    arm: 'control',
    status: 404,
    pathAndQuery: `/api/v1/items/${TARGET}`,
    json: { error: 'not_found' },
  })
const deep = (levels: number): unknown => {
  let v: unknown = { id: TARGET, name: 'deep' }
  for (let i = 0; i < levels; i++) v = { data: v }
  return v
}

test('clean twin: target at index 3 of the bulk import is seen, so the earlier 404 control is pre-creation', () => {
  const entries = [ctl404(1), bulkImport(2, rows(3))]
  assert.equal(findEntityCreationExchange(TARGET, entries)?.exchangeId, 'bulk')
  assert.equal(isPreCreationNonexistenceControl(entries[0]!, TARGET, entries), true)
})

test('clean twin: a 404 control sent after the bulk import completed is not pre-creation', () => {
  const entries = [bulkImport(1, rows(3)), ctl404(2)]
  assert.equal(isPreCreationNonexistenceControl(entries[1]!, TARGET, entries), false)
})

test('bulk import: target at index 70 of a 100-row 201 array still makes the earlier 404 control pre-creation', () => {
  const entries = [ctl404(1), bulkImport(2, rows(70))]
  assert.equal(
    findEntityCreationExchange(TARGET, entries)?.exchangeId,
    'bulk',
    'creation past array index 64 must be detected',
  )
  assert.equal(isPreCreationNonexistenceControl(entries[0]!, TARGET, entries), true)
})

test('nested import: target id 7 levels deep in the 201 body still makes the earlier 404 control pre-creation', () => {
  const entries = [ctl404(1), bulkImport(2, deep(7))]
  assert.equal(isPreCreationNonexistenceControl(entries[0]!, TARGET, entries), true)
})

const truncated = (seq: number, step: Partial<HydratableEntry['step']>) =>
  ex('trunc', seq, 1000 + seq, {
    method: 'POST',
    status: 201,
    pathAndQuery: '/api/v1/items/import',
    ...step,
  })
const cutBody = JSON.stringify(rows(70)).slice(0, 1000) // cut before row 70: the id is not on the wire

test('wire-truncated bulk import after the 404 control fails closed: the control is pre-creation', () => {
  const entries = [ctl404(1), truncated(2, { body: cutBody })]
  assert.equal(isPreCreationNonexistenceControl(entries[0]!, TARGET, entries), true)
})

test('clean twin: a wire-truncated import that completed before the 404 control does not veto it', () => {
  const entries = [truncated(1, { body: cutBody }), ctl404(2)]
  assert.equal(isPreCreationNonexistenceControl(entries[1]!, TARGET, entries), false)
})

test('clean twin: a truncated PATCH on the entity route itself is no creation, so the 404 control stands', () => {
  const entries = [
    ctl404(1),
    truncated(2, {
      method: 'PATCH',
      status: 200,
      pathAndQuery: `/api/v1/items/${TARGET}`,
      body: cutBody,
    }),
  ]
  assert.equal(isPreCreationNonexistenceControl(entries[0]!, TARGET, entries), false)
})
