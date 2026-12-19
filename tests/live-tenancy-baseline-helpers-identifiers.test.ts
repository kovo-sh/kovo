/**
 * Baseline object-ID key generalization: `extractBaselineObjectIds` must carry server-generated identifiers named
 * `universalIdentifier` / `uid` / `resourceIdentifier` / `<noun>Id` (row primary keys), while FK references beside a
 * self-identifier, envelope scalars (`requestId` / `traceId`), repeated scope containers (`workspaceId`), and low-entropy
 * values stay excluded (0 FP).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  baselineIdKeyKind,
  extractBaselineObjectIds,
} from '../src/server/verify/inline/live-tenancy-baseline-helpers.ts'

const U1 = '3f2a9c1e-7b4d-4e8a-9c21-5d6e7f8a9b01'
const U2 = '8c7b6a5d-4e3f-4a1b-8c9d-0e1f2a3b4c5d'
const U3 = 'b1c2d3e4-f5a6-4b7c-8d9e-0f1a2b3c4d5e'
const U4 = 'd4e5f6a7-b8c9-4d0e-9f1a-2b3c4d5e6f70'
const W = 'e9f8a7b6-c5d4-4e3f-a2b1-c0d9e8f7a6b5'

test('identifier key classification: self vs prefixed ref vs non-identifier', () => {
  for (const k of [
    'id',
    'ID',
    'uuid',
    'uid',
    'guid',
    'universalIdentifier',
    'resourceIdentifier',
    'objectId',
    'record_id',
  ])
    assert.equal(baselineIdKeyKind(k), 'self', k)
  for (const k of [
    'surveyId',
    'webhook_id',
    'teamId',
    'folderUuid',
    'externalId',
    'workspaceId',
    'requestId',
  ])
    assert.equal(baselineIdKeyKind(k), 'ref', k)
  for (const k of ['paid', 'valid', 'android', 'ids', 'surveyIds', 'name', 'idempotencyKey'])
    assert.equal(baselineIdKeyKind(k), null, k)
})

test('generalized keys: universalIdentifier / uid / resourceIdentifier / surveyId / webhookId are extracted', () => {
  assert.deepEqual(
    extractBaselineObjectIds({ data: [{ id: U1, universalIdentifier: U2, name: 'App' }] }),
    [U1, U2],
  )
  assert.deepEqual(extractBaselineObjectIds([{ uid: U1 }, { resourceIdentifier: U2 }]), [U1, U2])
  assert.deepEqual(
    extractBaselineObjectIds({
      surveys: [
        { surveyId: U1, title: 'Q' },
        { surveyId: U2, title: 'R' },
      ],
    }),
    [U1, U2],
  )
  assert.deepEqual(extractBaselineObjectIds({ webhookId: U3, url: 'x' }), [U3])
})

test('tenant-container, telemetry, FK-reference keys and low-entropy values are not extracted (0 FP)', () => {
  // FK refs / scope containers beside the record's own id are not the baseline object.
  assert.deepEqual(
    extractBaselineObjectIds({
      id: U1,
      tenantId: U2,
      orgId: U3,
      workspaceId: U4,
      requestId: W,
      traceId: W,
    }),
    [U1],
  )
  // Envelope scalars wrapping a collection / nested entity are not row primary keys.
  assert.deepEqual(extractBaselineObjectIds({ requestId: U2, traceId: U3, items: [{ id: U1 }] }), [
    U1,
  ])
  assert.deepEqual(extractBaselineObjectIds({ requestId: U2, data: { surveyId: U1 } }), [U1])
  // A value repeated across sibling rows is a scope container, not a per-row entity ID.
  assert.deepEqual(
    extractBaselineObjectIds([
      { surveyId: U1, workspaceId: W },
      { surveyId: U2, workspaceId: W },
    ]),
    [U1, U2],
  )
  // Strict value validity still applies to every generalized key.
  assert.deepEqual(
    extractBaselineObjectIds([
      { uid: 'default' },
      { surveyId: '12345' },
      { universalIdentifier: 'aaaaaaaaaa' },
    ]),
    [],
  )
})
