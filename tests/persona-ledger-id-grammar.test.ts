/**
 * Persona ledger id-key grammar: `extractDeepEntityIds` rides the shared `baselineIdKeyKind` grammar (`pk`, `nanoid`,
 * `*Identifier` self ids; `*Uuid` / `<stem>Id` refs), the secret / correlation key veto stays FIRST, and the result is
 * the plain distinct ids at any nesting depth.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { extractDeepEntityIds } from '../src/server/engine/deep-entity-ids.ts'
const ID = '7c9e6679-7425-40de-944b-e07fc1f90ae7'

const one = (key: string) => extractDeepEntityIds({ data: { invoices: [{ [key]: ID }] } })

test('self ids (pk / nanoid / *Identifier) are admitted', () => {
  for (const key of ['pk', 'nanoid', 'invoiceIdentifier', 'invoice_identifier', 'id', '_id'])
    assert.deepEqual(one(key), [ID], key)
})

test('reference ids (*Uuid / <stem>Id / <stem>_id) are admitted', () => {
  for (const key of ['orgUuid', 'org_uuid', 'projectId', 'project_id'])
    assert.deepEqual(one(key), [ID], key)
})

test('isSecretKey vetoes id-grammar keys before classification', () => {
  for (const key of [
    'sessionId',
    'session_id',
    'requestId',
    'traceId',
    'tokenId',
    'nonceId',
    'csrfId',
  ]) {
    assert.deepEqual(one(key), [], key)
  }
})

test('ids are found through connection envelopes and relations, distinct and in first-seen order', () => {
  const relay = { data: { invoices: { edges: [{ node: { id: 'inv_991', title: 'Q1' } }] } } }
  assert.deepEqual(extractDeepEntityIds(relay), ['inv_991'])
  const related = {
    id: 'po_7Qa2x',
    author: { id: 'us_9fK2x' },
    comments: [{ postId: 'po_7Qa2x', id: 'cm_4hT8w' }],
  }
  assert.deepEqual(extractDeepEntityIds(related), ['po_7Qa2x', 'us_9fK2x', 'cm_4hT8w'])
})
