/**
 * Tier 2 lead template dedup pins (< 1s, $0, no network): prefixed opaque IDs (`<word>(_<word>)*_<random>`) fold to
 * `:id` in the canonical lead operation key, so N literal-ID hits of ONE parameterized route admit ONE Tier 2 lead
 * (live preview e4a84aa71d minted 8 un-deduped leads on `/api/files/envelope/envelope_<rand>/envelopeItem/...`).
 * Static snake_case route words stay literal. IDs below are synthetic fills in the recorded 16-char lowercase shape.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  canonicalLeadOperationKey,
  leadOperationKeyCovers,
} from '../src/server/core/url/lead-operation-key.ts'
import { normalizeRouteTemplate } from '../src/server/core/url/route-template.ts'
import { calibrateRoleDominance } from '../src/server/verify/coding-prove/galois-rbac-calibration.ts'
import {
  createConfirmedOperationLedger,
  selectWireLeads,
  type SealedKisRow,
} from '../src/server/verify/leads/lead-admission.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'

const ORIGIN = 'http://127.0.0.1:4410/'
const RANDOM_IDS = [
  ['uewxkotkvckxethf', 'ylfvlhhyhfvvbvxd'],
  ['qzmrjtwpxkdlvbna', 'hsgcnwqyrtpzkmlf'],
  ['kxbvplqzrtmwnhds', 'wdtqzhxkrbmlpvcn'],
  ['nrfzqmxwkdtbhplc', 'cplvzrxqnwmktbhd'],
  ['tbwqkzmxhrdlnpcf', 'zkxmqwrtdvhbnlpc'],
  ['hmdzrkqwxtplvnbc', 'rqtwmzkxpdhlbncv'],
  ['plzqwkxrtmdhbnvc', 'xwqrkzmtdlhpbvnc'],
  ['wzkqmxrtdhlpbnvc', 'mtqzwxkrdhplbcvn'],
] as const
const envelopePath = ([env, item]: readonly [string, string]) =>
  `/api/files/envelope/envelope_${env}/envelopeItem/envelope_item_${item}`

test('prefixed random IDs fold: 8 literal envelope item URLs share ONE operation key', () => {
  const keys = new Set(RANDOM_IDS.map(ids => canonicalLeadOperationKey('GET', envelopePath(ids))))
  assert.deepEqual([...keys], ['GET /api/files/envelope/:id/envelopeItem/:id'])
  assert.equal(normalizeRouteTemplate('/orders/ord_export_a1b2c3d4e5f6'), '/orders/:id')
})

test('static snake_case / kebab route words are never collapsed', () => {
  for (const path of [
    '/api/user_profile',
    '/api/export_csv',
    '/api/v1/health_check',
    '/api/user-settings/notification_preferences',
    '/api/oauth2/callback',
  ])
    assert.equal(normalizeRouteTemplate(path), path, path)
  assert.equal(canonicalLeadOperationKey('POST', '/api/export_csv'), 'POST /api/export_csv')
})

const fact = (
  id: string,
  path: string,
  persona: string | null,
  status: number,
  seq: number,
): KisFact => ({
  exchangeId: id,
  seq,
  origin: ORIGIN,
  method: 'GET',
  path,
  status,
  actorPersona: persona,
  actorTenant: persona ? 'tenant-a' : null,
  actorRole: persona ? 'member' : null,
  isAnonymous: persona === null,
})

function row(id: string, path: string): SealedKisRow {
  const reasonCode = 'missing_role_restriction_premise'
  const snapshot = {
    schemaVersion: 1,
    oracle: 'intra_tenant_rbac',
    opId: null,
    outcome: 'rejected',
    reasonCode,
    failedStage: null,
    facts: [fact(`${id}-prb`, path, 'member_a', 200, 0), fact(`${id}-anon`, path, null, 401, 1)],
    personas: [],
    claims: { probe: `${id}-prb`, anonControls: [`${id}-anon`], controls: [], transcript: null },
    canaries: [],
    policyPremise: null,
    verdict: {
      confirmed: false,
      reasonCode,
      rejectedBy: reasonCode,
      reason: reasonCode,
      missingFact: 'role_restriction_premise',
    },
  } as unknown as KernelInputSnapshotV1
  return { id, snapshot }
}

test('selectWireLeads dedups 8 literal-ID hits of one parameterized route into 1 Tier 2 lead', () => {
  const rows = RANDOM_IDS.map((ids, i) => row(`kis-${i}`, envelopePath(ids)))
  const { leads, drops } = selectWireLeads({ rows, confirmed: [] })
  assert.equal(leads.length, 1)
  assert.equal(leads[0]!.operationKey, 'GET /api/files/envelope/:id/envelopeItem/:id')
  // Every distinct probed object of the one operation rides the lead as an alternate witness (never a new lead, never
  // dropped by a pre-persistence cap).
  assert.deepEqual(
    leads[0]!.alternateWitnesses.map(w => w.kisSnapshotId),
    RANDOM_IDS.slice(1).map((_, i) => `kis-${i + 1}`),
  )
  assert.deepEqual(Object.fromEntries(drops), {})
})

test('digit-bearing static words stay literal in lead keys, so a confirmed one never covers an unrelated route', () => {
  for (const word of ['search-v2', 'upload-s3', 'login-2fa'])
    assert.equal(canonicalLeadOperationKey('POST', `/api/${word}`), `POST /api/${word}`)
  // Pure-digit prefixed ids still fold.
  assert.equal(canonicalLeadOperationKey('GET', '/orgs/org-1/members'), 'GET /orgs/:id/members')
  const confirmedKey = canonicalLeadOperationKey('POST', '/api/search-v2')
  assert.ok(
    !leadOperationKeyCovers(confirmedKey, canonicalLeadOperationKey('POST', '/api/delete-account')),
  )
  assert.ok(
    !leadOperationKeyCovers(confirmedKey, canonicalLeadOperationKey('POST', '/api/login-2fa')),
  )

  const ledger = createConfirmedOperationLedger()
  ledger.observe(ORIGIN, 'GET', '/api/search-v2', undefined, null)
  const { leads } = selectWireLeads({
    rows: [row('kis-del', '/api/delete-account')],
    confirmed: ledger.operations(),
  })
  assert.deepEqual(
    leads.map(l => l.operationKey),
    ['GET /api/delete-account'],
  )
})

test('long numbered static words stay literal in lead keys, and a confirmed one keeps unrelated leads admitted', () => {
  for (const word of [
    'oauth2callback',
    'search-results-v10',
    'report2024export',
    'google-oauth2callback',
    'oauth2-callback-v2',
  ]) {
    assert.equal(canonicalLeadOperationKey('GET', `/api/${word}`), `GET /api/${word}`)
    const ledger = createConfirmedOperationLedger()
    ledger.observe(ORIGIN, 'GET', `/api/${word}`, undefined, null)
    const { leads } = selectWireLeads({
      rows: [row('kis-same', `/api/${word}`), row('kis-del', '/api/delete-account')],
      confirmed: ledger.operations(),
    })
    // The confirmed operation itself is still dropped.
    assert.deepEqual(
      leads.map(l => l.operationKey),
      ['GET /api/delete-account'],
      word,
    )
  }
})

test('real ids still fold in lead keys', () => {
  for (const id of [
    'cus_9fA2bC3dE4',
    '7b91c853-1234-4abc-8def-0123456789ab',
    '01ARZ3NDEKTSV4RRFFQ69G5FAV',
    '507f1f77bcf86cd799439011',
    '1234567890123456',
    'ckv9x2k3l0000qzrmn831i7rn',
    'V1StGXR8_Z5jdHi6B-myT',
    'job-export-a1b2c3d4e5f6',
    'order-2024-000123',
    'order-2024-0012',
    'customer-order-00042',
    'cm1234567890abcdefghijklm',
    'xk4t-9mzq-h2vw-p8dk',
    'authorization-42',
    // A separate number part is an id at any length; a static route of that shape folds with it.
    'sales-order-1042',
    'sales-order-7',
    'sales_order_1042',
    'export-report-2024',
  ])
    assert.equal(canonicalLeadOperationKey('GET', `/api/${id}`), 'GET /api/:id', id)
})

test('a confirmed numbered object covers the lead on its sibling object', () => {
  const ledger = createConfirmedOperationLedger()
  ledger.observe(ORIGIN, 'GET', '/api/orders/sales-order-1042', undefined, null)
  const { leads } = selectWireLeads({
    rows: [row('kis-sibling', '/api/orders/sales-order-1043')],
    confirmed: ledger.operations(),
  })
  assert.deepEqual(leads, [])
})

test('role calibration reads numbered objects of one route as object scoped, and a static word as unscoped', () => {
  const calibrationsOf = (refused: string, served: string) => [
    ...calibrateRoleDominance({
      probePersona: 'member',
      reads: [
        { method: 'GET', pathAndQuery: refused, persona: 'member', outcome: 'refused' },
        { method: 'GET', pathAndQuery: served, persona: 'member', outcome: 'served' },
      ],
    }).values(),
  ]
  assert.deepEqual(calibrationsOf('/api/orders/sales-order-1042', '/api/orders/sales-order-1043'), [
    {
      kind: 'object_acl_confounded',
      confound: { kind: 'probe_served_instance', path: '/api/orders/sales-order-1043' },
    },
  ])
  assert.deepEqual(calibrationsOf('/api/oauth2callback', '/api/search-results-v10'), [
    { kind: 'calibrated', basis: 'object_unscoped' },
  ])
})
