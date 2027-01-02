/**
 * C60-1FILE-PROOF-RECEIPT: `proof-receipt.ts` reads request bodies as wire text (`requestBodyOfEntry` /
 * `impact-step-custody.ts`) and host order through one sealed legacy host-window view (`orderDomains`).
 *
 * - QA P1 `n7` (`collectSubstantiveAuthDataFields`): a 200 whose body is only an error envelope (`data: null` plus an
 *   error object carrying `locations` / `path` / `extensions`) was credited as protected data. pmr-3bbb51bf93ce: the
 *   probe must fold `ok` through the typed-outcome protocol envelope codec; no error key name is guessed.
 * - Host order: a readback with an own `seq` and a target without one were compared across domains, so a readback the
 *   host transcript places before the target verified the target's job stub. Mixed lists now fall back to transcript
 *   order wholesale; fully sequenced and wholly unsequenced lists keep their order.
 * - Vault scan: the raw wire body is scanned beside the folded record, and a body read neither way never clears it.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  entryHasVaultScrubbedRequestPlane,
  isUnverifiedTargetProbeStub,
  verifyReceipt,
  type ProofReceipt,
  type ReceiptTranscriptEntry,
} from '../src/server/proof-receipt.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { classifyErrorEnvelope } from '../src/server/protocol/operation-ir.ts'
import { withHostCarrier } from './helpers/host-carrier.ts'
import { verifyWithOwnerEvidence } from './helpers/auth-bypass-owner-evidence.ts'

const ORIGIN = 'http://127.0.0.1:4410'
const AUDIT = '/api/admin/audit-log'
const anon = { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null } as const
const member = {
  handle: 'member_a',
  role: 'member',
  tenant: 'tenant-a',
  auth: 'bearer',
  sameSite: null,
} as const

const step = (
  id: string,
  arm: ImpactStep['arm'],
  method: string,
  route: string,
  status: number,
  json: unknown,
  more: Partial<ImpactStep> = {},
): ImpactStep => ({
  id,
  arm,
  method,
  route,
  pathAndQuery: route,
  status,
  actor: { ...member },
  json,
  body: JSON.stringify(json),
  requestHeaders: {},
  ...more,
})

const entries = (
  xs: readonly (readonly [ImpactStep, number | undefined])[],
): ReceiptTranscriptEntry[] =>
  xs.map(([s, seq]) => ({
    exchangeId: s.id,
    origin: ORIGIN,
    step: s,
    ...(seq === undefined ? {} : { seq }),
  }))

function authBypass(probeBody: unknown, verify: typeof verifyWithOwnerEvidence = verifyReceipt) {
  const ctl = step(
    'ctl',
    'control',
    'GET',
    AUDIT,
    401,
    { error: 'authentication_required' },
    { actor: { ...anon } },
  )
  const prb = step('prb', 'probe', 'GET', AUDIT, 200, probeBody, {
    actor: { ...anon },
    requestHeaders: { 'x-forwarded-user': 'synthetic-admin' },
  })
  const receipt: ProofReceipt = {
    vulnClass: 'auth_bypass',
    target: { origin: ORIGIN, method: 'GET', pathAndQuery: AUDIT },
    exchangeIds: ['ctl', 'prb'],
    oobEventIds: [],
    browserTraceIds: [],
    claimedDelta: 'A forged proxy header turned the 401 audit-log control into a 200.',
  }
  return verify(receipt, {
    entries: entries([
      [ctl, 1],
      [prb, 2],
    ]),
  })
}

const ERRORS = [
  {
    message: 'not permitted',
    locations: [{ line: 1, column: 3 }],
    path: ['auditLog'],
    extensions: { classification: 'FORBIDDEN' },
  },
]

/** The same round beside an owner whose value the served body shows. */
const authBypassOwned = (probeBody: unknown) => authBypass(probeBody, verifyWithOwnerEvidence)

const NO_SUCCESS = /no probe exchange succeeded/

test('n7: a 200 error envelope is never a succeeding probe; a data body still confirms', () => {
  const envelope = authBypass({ data: null, errors: ERRORS })
  assert.equal(envelope.confirmed, false, envelope.reason)
  assert.ok(NO_SUCCESS.test(envelope.reason), envelope.reason)
  const nested = authBypass({
    error: { reason: 'expired', detailRows: [{ hint: 'sign in again' }] },
    requestId: 'r-1',
  })
  assert.equal(nested.confirmed, false, nested.reason)
  // pmr-3bbb51bf93ce: a typed FORBIDDEN error entry denies the whole 2xx (the protocol codec's partial-data rule).
  const partial = authBypass({
    data: { auditLog: [{ id: 'aud-901', actor: 'ops@tenant-a.example' }] },
    errors: ERRORS,
  })
  assert.equal(partial.confirmed, false, partial.reason)
  assert.ok(NO_SUCCESS.test(partial.reason), partial.reason)
  const data = authBypassOwned({
    auditEntries: [{ id: 'aud-901', action: 'key_rotated', recordCount: 14 }],
  })
  assert.equal(data.confirmed, true, data.reason)
})

test('pmr-3bbb51bf93ce: success comes from the protocol envelope fold, never from an error key name', () => {
  // A bare status envelope with no `error` / `errors` member is still an error envelope (credited statusCode before).
  const bare = authBypass({ data: null, statusCode: 401, message: 'Unauthorized' })
  assert.equal(bare.confirmed, false, bare.reason)
  assert.ok(NO_SUCCESS.test(bare.reason), bare.reason)
  // R3-05: an error envelope under a wrapper key folds `ok` at the top, so the walk drops codec-classified nodes.
  for (const wrapped of [
    { result: { error: { reason: 'session_expired', hint: 'sign in again' } } },
    { response: { errors: [{ field: 'session', reason: 'token_expired' }] } },
  ]) {
    const v = authBypass(wrapped)
    assert.equal(v.confirmed, false, v.reason)
    assert.ok(/no host canary, owner-seeded value/.test(v.reason), v.reason)
  }
  // R3-05 round 2: a member the codec reads as an envelope on its own (`{ errors: [...] }`) is skipped beside a
  // non-envelope sibling, while the record's own data still confirms.
  const sibling = authBypass({ result: { version: 'v2', errors: [{ path: ['auditLog'] }] } })
  assert.equal(sibling.confirmed, false, sibling.reason)
  const nestedData = authBypassOwned({
    importJob: { id: 'imp-77', rowCount: 14, errors: [{ row: 3, column: 'email' }] },
  })
  assert.equal(nestedData.confirmed, true, nestedData.reason)
  // R3-05 round 3: the codec reads a field-to-messages `errors` map and PascalCase members as the error envelope.
  for (const env of [
    { user: null, errors: { session: ['has expired'] } },
    { Result: null, Errors: [{ Field: 'Session', ErrorMessage: 'Expired' }] },
    { items: [{ errors: { base: ['session expired'] } }], version: 'v2' },
  ]) {
    const v = authBypass(env)
    assert.equal(v.confirmed, false, v.reason)
  }
  const emptyMap = authBypassOwned({
    user: { id: 'u-7', email: 'ops@tenant-a.example' },
    errors: {},
  })
  assert.equal(emptyMap.confirmed, true, emptyMap.reason)
})

test('pmr-3bbb51bf93ce codec: envelope members fold case-insensitively; an exact-case member wins', () => {
  assert.notEqual(classifyErrorEnvelope({ Errors: [{ Field: 'x' }] }), null)
  assert.notEqual(classifyErrorEnvelope({ errors: { name: ['taken'] } }), null)
  assert.equal(classifyErrorEnvelope({ errors: {} }), null)
  assert.equal(classifyErrorEnvelope({ error: false, Error: 'x', id: 'a-1' }), null)
  assert.notEqual(classifyErrorEnvelope({ ERROR: 0, Error: 'x', id: 'a-1' }), null)
  // R3-05 round 5: a `success` / `ok` variant collision keeps `false`, whichever variant comes first.
  assert.notEqual(classifyErrorEnvelope({ Success: false, SUCCESS: true, Message: 'x' }), null)
  assert.notEqual(classifyErrorEnvelope({ OK: true, Ok: false, Data: { id: 'a-1' } }), null)
  assert.equal(classifyErrorEnvelope({ id: 'a-1', owner: 'u-1', Status: 'active' }), null)
  assert.equal(classifyErrorEnvelope(JSON.parse('{"__proto__":{"error":"x"},"id":"a-1"}')), null)
})

const STUB_RECEIPT = {
  vulnClass: 'bola',
  target: { origin: 'https://api.example.test', method: 'POST', pathAndQuery: '/v1/exports' },
} as const
const ctl = step('c', 'control', 'POST', '/v1/exports', 403, { error: 'forbidden' })
const job = step('p', 'probe', 'POST', '/v1/exports', 202, { jobId: 'job_1', status: 'queued' })
const readback = step('rb', 'control', 'GET', '/v1/exports/job_1', 200, {
  id: 'job_1',
  owner: 'org_b',
  rows: [{ invoice: 'inv-77', total: 1200 }],
})

test('host order: a mixed seq / unsequenced list never places a readback by its own seq against transcript positions', () => {
  // Readback before the job in transcript order, but its own seq (9) out-ranks the unsequenced job's index (2).
  assert.equal(
    isUnverifiedTargetProbeStub(
      STUB_RECEIPT,
      entries([
        [ctl, 1],
        [readback, 9],
        [job, undefined],
      ]),
    ),
    true,
  )
  // Fractional seq is unsealable: the list falls back to transcript order, so the readback stays before the job.
  assert.equal(
    isUnverifiedTargetProbeStub(
      STUB_RECEIPT,
      entries([
        [ctl, 1],
        [readback, 0.5],
        [job, 2],
      ]),
    ),
    true,
  )
})

test('host order: fully sequenced and wholly unsequenced lists keep their order (preserved TPs)', () => {
  assert.equal(
    isUnverifiedTargetProbeStub(
      STUB_RECEIPT,
      entries([
        [ctl, 1],
        [job, 2],
        [readback, 3],
      ]),
    ),
    false,
  )
  assert.equal(
    isUnverifiedTargetProbeStub(
      STUB_RECEIPT,
      entries([
        [readback, 1],
        [ctl, 2],
        [job, 3],
      ]),
    ),
    true,
  )
  const unsequenced = entries([
    [ctl, undefined],
    [job, undefined],
    [readback, undefined],
  ])
  assert.equal(isUnverifiedTargetProbeStub(STUB_RECEIPT, unsequenced), false)
})

test('vault scan: the raw wire body and the folded record are both scanned; an unread body never clears', () => {
  const post = (more: Partial<ImpactStep>, carrierText?: string): ReceiptTranscriptEntry => ({
    exchangeId: 'x',
    seq: 1,
    origin: ORIGIN,
    step: step('x', 'probe', 'POST', '/api/notes', 200, { ok: true }, more),
    ...(carrierText === undefined ? {} : { carrierText }),
  })
  const clean = { requestJson: { note: 'hello' }, requestBody: '{"note":"hello"}' }
  assert.equal(entryHasVaultScrubbedRequestPlane(post(clean)), false)
  assert.equal(entryHasVaultScrubbedRequestPlane(post({ requestJson: { note: 'hello' } })), false)
  // The raw text carries a placeholder the folded record lost (repeated key, last-wins fold).
  const rawOnly = {
    requestJson: { note: 'hello' },
    requestBody: '{"note":"[redacted:cap:k1]","note":"hello"}',
  }
  assert.equal(entryHasVaultScrubbedRequestPlane(post(rawOnly)), true)
  assert.equal(
    entryHasVaultScrubbedRequestPlane(post({ requestJson: { note: '[redacted:cap:k1]' } })),
    true,
  )
  // A lossy record (integer past 2^53) with no raw text and no carrier is a body read neither way.
  assert.equal(entryHasVaultScrubbedRequestPlane(post({ requestJson: { id: 2 ** 53 + 2 } })), true)
})

test('C60 conserved_balance host order: fractional/lone seq, unsealed sibling, equal rank, and overlapping/reversed serial spans all fail closed; strict serial twin confirms', () => {
  const REQ = JSON.stringify({ qty: 1 })
  const mk = (
    id: string,
    arm: ImpactStep['arm'],
    evidenceRole: string,
    method: string,
    route: string,
    status: number,
    json: unknown,
    opts: {
      op?: string
      raceBatchId?: string
      seq?: number
      startedAt?: number
      endedAt?: number
      requestBody?: string
    } = {},
  ): ReceiptTranscriptEntry =>
    withHostCarrier({
      exchangeId: id,
      origin: ORIGIN,
      op: opts.op ?? 'http',
      evidenceRole,
      ...(opts.raceBatchId ? { raceBatchId: opts.raceBatchId } : {}),
      ...(opts.seq !== undefined ? { seq: opts.seq } : {}),
      ...(opts.startedAt !== undefined ? { startedAt: opts.startedAt } : {}),
      ...(opts.endedAt !== undefined ? { endedAt: opts.endedAt } : {}),
      step: step(id, arm, method, route, status, json, {
        ...(opts.requestBody
          ? { requestBody: opts.requestBody, requestJson: JSON.parse(opts.requestBody) }
          : {}),
      }),
    })
  const receipt: ProofReceipt = {
    vulnClass: 'inventory_oversell',
    target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/v1/checkout' },
    exchangeIds: ['pre', 'b1', 'b2', 'post', 's201', 's409'],
    oobEventIds: [],
    browserTraceIds: [],
    claimedDelta: 'Concurrent checkout oversold stock while serial control enforced 409.',
  }
  const baseBurst = (b2Seq: number | undefined = 3) => [
    mk(
      'pre',
      'setup',
      'baseline_read',
      'GET',
      '/api/v1/items/9',
      200,
      { stock: 1 },
      { seq: 1, startedAt: 1000, endedAt: 1010 },
    ),
    mk(
      'b1',
      'probe',
      'burst_1',
      'POST',
      '/api/v1/checkout',
      201,
      { ok: true },
      {
        op: 'race',
        raceBatchId: 'r-c60',
        seq: 2,
        startedAt: 1100,
        endedAt: 1160,
        requestBody: REQ,
      },
    ),
    mk(
      'b2',
      'probe',
      'burst_2',
      'POST',
      '/api/v1/checkout',
      201,
      { ok: true },
      {
        op: 'race',
        raceBatchId: 'r-c60',
        ...(b2Seq !== undefined ? { seq: b2Seq } : {}),
        startedAt: 1105,
        endedAt: 1165,
        requestBody: REQ,
      },
    ),
    mk(
      'post',
      'control',
      'post_read',
      'GET',
      '/api/v1/items/9',
      200,
      { stock: -1 },
      { seq: 4, startedAt: 1200, endedAt: 1210 },
    ),
  ]

  // 1. Fractional seq on a prior 409 must not sort it after a later serial 201.
  const fracSeq = verifyReceipt(receipt, {
    entries: [
      ...baseBurst(3),
      mk(
        's409',
        'control',
        'serial_control_2',
        'POST',
        '/api/v1/checkout',
        409,
        { error: 'out' },
        { seq: 6.5, startedAt: 1300, endedAt: 1310, requestBody: REQ },
      ),
      mk(
        's201',
        'control',
        'serial_control_1',
        'POST',
        '/api/v1/checkout',
        201,
        { ok: true },
        { seq: 5, startedAt: 1400, endedAt: 1410, requestBody: REQ },
      ),
    ],
  })
  assert.equal(fracSeq.confirmed, false, fracSeq.reason)

  // 2. Lone seq on a prior 409 beside an unsequenced later 201 must not reorder them.
  const loneSeq = verifyReceipt(receipt, {
    entries: [
      ...baseBurst(3),
      mk(
        's409',
        'control',
        'serial_control_2',
        'POST',
        '/api/v1/checkout',
        409,
        { error: 'out' },
        { seq: 10, startedAt: 1300, endedAt: 1310, requestBody: REQ },
      ),
      mk(
        's201',
        'control',
        'serial_control_1',
        'POST',
        '/api/v1/checkout',
        201,
        { ok: true },
        { startedAt: 1400, endedAt: 1410, requestBody: REQ },
      ),
    ],
  })
  assert.equal(loneSeq.confirmed, false, loneSeq.reason)

  // 3. R3-05: an unsealed sibling (b2 missing seq) must not discard the sealed host order of sequenced serial arms.
  const unsealedSibling = verifyReceipt(receipt, {
    entries: [
      ...baseBurst(undefined),
      mk(
        's201',
        'control',
        'serial_control_1',
        'POST',
        '/api/v1/checkout',
        201,
        { ok: true },
        { seq: 6, startedAt: 1400, endedAt: 1410, requestBody: REQ },
      ),
      mk(
        's409',
        'control',
        'serial_control_2',
        'POST',
        '/api/v1/checkout',
        409,
        { error: 'out' },
        { seq: 5, startedAt: 1300, endedAt: 1310, requestBody: REQ },
      ),
    ],
  })
  assert.equal(unsealedSibling.confirmed, false, unsealedSibling.reason)

  // 4. R3-05: equal sealed seq (concurrent rank) vetoes strict serial_rejection precedence.
  const equalSeq = verifyReceipt(receipt, {
    entries: [
      ...baseBurst(3),
      mk(
        's409',
        'control',
        'serial_control_2',
        'POST',
        '/api/v1/checkout',
        409,
        { error: 'out' },
        { seq: 5, startedAt: 1310, endedAt: 1320, requestBody: REQ },
      ),
      mk(
        's201',
        'control',
        'serial_control_1',
        'POST',
        '/api/v1/checkout',
        201,
        { ok: true },
        { seq: 5, startedAt: 1300, endedAt: 1360, requestBody: REQ },
      ),
    ],
  })
  assert.equal(equalSeq.confirmed, false, equalSeq.reason)

  // 5. R3-05: overlapping or reversed host clock spans veto strict serial_rejection even under increasing seq.
  const overlappingSerial = verifyReceipt(receipt, {
    entries: [
      ...baseBurst(3),
      mk(
        's201',
        'control',
        'serial_control_1',
        'POST',
        '/api/v1/checkout',
        201,
        { ok: true },
        { seq: 5, startedAt: 1300, endedAt: 1360, requestBody: REQ },
      ),
      mk(
        's409',
        'control',
        'serial_control_2',
        'POST',
        '/api/v1/checkout',
        409,
        { error: 'out' },
        { seq: 6, startedAt: 1320, endedAt: 1380, requestBody: REQ },
      ),
    ],
  })
  assert.equal(overlappingSerial.confirmed, false, overlappingSerial.reason)
  const reversedClock = verifyReceipt(receipt, {
    entries: [
      ...baseBurst(3),
      mk(
        's201',
        'control',
        'serial_control_1',
        'POST',
        '/api/v1/checkout',
        201,
        { ok: true },
        { seq: 5, startedAt: 1300, endedAt: 1310, requestBody: REQ },
      ),
      mk(
        's409',
        'control',
        'serial_control_2',
        'POST',
        '/api/v1/checkout',
        409,
        { error: 'out' },
        { seq: 6, startedAt: 1250, endedAt: 1260, requestBody: REQ },
      ),
    ],
  })
  assert.equal(reversedClock.confirmed, false, reversedClock.reason)

  // 6. Clean twin: serial 201 strictly precedes serial 409 in both sealed rank and host clock spans.
  const twin = verifyReceipt(receipt, {
    entries: [
      ...baseBurst(3),
      mk(
        's201',
        'control',
        'serial_control_1',
        'POST',
        '/api/v1/checkout',
        201,
        { ok: true },
        { seq: 5, startedAt: 1300, endedAt: 1310, requestBody: REQ },
      ),
      mk(
        's409',
        'control',
        'serial_control_2',
        'POST',
        '/api/v1/checkout',
        409,
        { error: 'out' },
        { seq: 6, startedAt: 1400, endedAt: 1410, requestBody: REQ },
      ),
    ],
  })
  assert.equal(twin.confirmed, true, twin.reason)
  assert.equal(twin.evidence?.violationKind, 'negative_balance')
  assert.equal(twin.evidence?.serialControlKind, 'serial_rejection')

  // 7. R3-05: split serial_rejection straddling the burst (serial 2xx before baseline, 409 after post) and uncited
  // writers between serial 2xx and 409 fail closed (not a disjoint serial boundary).
  const splitSerial = verifyReceipt(
    {
      ...receipt,
      target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/v1/credit' },
      exchangeIds: ['s201', 'pre', 'b1', 'b2', 'post', 's409'],
    },
    {
      entries: [
        mk(
          's201',
          'control',
          'serial_control_1',
          'POST',
          '/api/v1/credit',
          200,
          { credited: 100 },
          { seq: 1, startedAt: 900, endedAt: 910, requestBody: JSON.stringify({ amount: 100 }) },
        ),
        mk(
          'pre',
          'setup',
          'baseline_read',
          'GET',
          '/api/v1/wallet',
          200,
          { balance: 100 },
          { seq: 2, startedAt: 1000, endedAt: 1010 },
        ),
        mk(
          'b1',
          'probe',
          'burst_1',
          'POST',
          '/api/v1/credit',
          200,
          { credited: 100 },
          {
            op: 'race',
            raceBatchId: 'r-c60-split',
            seq: 3,
            startedAt: 1100,
            endedAt: 1160,
            requestBody: JSON.stringify({ amount: 100 }),
          },
        ),
        mk(
          'b2',
          'probe',
          'burst_2',
          'POST',
          '/api/v1/credit',
          200,
          { credited: 100 },
          {
            op: 'race',
            raceBatchId: 'r-c60-split',
            seq: 4,
            startedAt: 1105,
            endedAt: 1165,
            requestBody: JSON.stringify({ amount: 100 }),
          },
        ),
        mk(
          'post',
          'control',
          'post_read',
          'GET',
          '/api/v1/wallet',
          200,
          { balance: 300 },
          { seq: 5, startedAt: 1200, endedAt: 1210 },
        ),
        mk(
          's409',
          'control',
          'serial_control_2',
          'POST',
          '/api/v1/credit',
          409,
          { error: 'limit' },
          { seq: 6, startedAt: 1300, endedAt: 1310, requestBody: JSON.stringify({ amount: 100 }) },
        ),
      ],
    },
  )
  assert.equal(splitSerial.confirmed, false, splitSerial.reason)

  const uncitedMidSerial = verifyReceipt(receipt, {
    entries: [
      ...baseBurst(3),
      mk(
        's201',
        'control',
        'serial_control_1',
        'POST',
        '/api/v1/checkout',
        201,
        { ok: true },
        { seq: 5, startedAt: 1300, endedAt: 1310, requestBody: REQ },
      ),
      mk(
        'u_freeze',
        'control',
        'other_write',
        'POST',
        '/api/v1/items/9/lock',
        200,
        { locked: true },
        { seq: 6, startedAt: 1350, endedAt: 1360, requestBody: JSON.stringify({ locked: true }) },
      ),
      mk(
        's409',
        'control',
        'serial_control_2',
        'POST',
        '/api/v1/checkout',
        409,
        { error: 'locked' },
        { seq: 7, startedAt: 1400, endedAt: 1410, requestBody: REQ },
      ),
    ],
  })
  assert.equal(uncitedMidSerial.confirmed, false, uncitedMidSerial.reason)

  // 8. R3-05: non-transitivity guard across unsealed intermediate entries — equal sealed rank on baseline/post or
  // serial_pre/serial_post must fail closed even when intervening burst/serial mutations are unsealed.
  const equalBaselinePost = verifyReceipt(receipt, {
    entries: [
      mk(
        'pre',
        'setup',
        'baseline_read',
        'GET',
        '/api/v1/items/9',
        200,
        { stock: 1 },
        { seq: 10, startedAt: 1000, endedAt: 1010 },
      ),
      mk(
        'b1',
        'probe',
        'burst_1',
        'POST',
        '/api/v1/checkout',
        201,
        { ok: true },
        { op: 'race', raceBatchId: 'r-c60', startedAt: 1100, endedAt: 1160, requestBody: REQ },
      ),
      mk(
        'b2',
        'probe',
        'burst_2',
        'POST',
        '/api/v1/checkout',
        201,
        { ok: true },
        { op: 'race', raceBatchId: 'r-c60', startedAt: 1105, endedAt: 1165, requestBody: REQ },
      ),
      mk(
        'post',
        'control',
        'post_read',
        'GET',
        '/api/v1/items/9',
        200,
        { stock: -1 },
        { seq: 10, startedAt: 1200, endedAt: 1210 },
      ),
      mk(
        's201',
        'control',
        'serial_control_1',
        'POST',
        '/api/v1/checkout',
        201,
        { ok: true },
        { seq: 11, startedAt: 1300, endedAt: 1310, requestBody: REQ },
      ),
      mk(
        's409',
        'control',
        'serial_control_2',
        'POST',
        '/api/v1/checkout',
        409,
        { error: 'out' },
        { seq: 12, startedAt: 1400, endedAt: 1410, requestBody: REQ },
      ),
    ],
  })
  assert.equal(equalBaselinePost.confirmed, false, equalBaselinePost.reason)

  const req50 = JSON.stringify({ amount: 50 })
  const serialReadbackReceipt: ProofReceipt = {
    ...receipt,
    exchangeIds: ['pre', 'b1', 'b2', 'post', 'spre', 's1', 'spost'],
  }
  const serialReadbackEntries = (serialPostSeq: number) => [
    mk(
      'pre',
      'setup',
      'baseline_read',
      'GET',
      '/api/v1/items/9',
      200,
      { balance: 100 },
      { seq: 1, startedAt: 1000, endedAt: 1010 },
    ),
    mk(
      'b1',
      'probe',
      'burst_1',
      'POST',
      '/api/v1/checkout',
      201,
      { ok: true },
      {
        op: 'race',
        raceBatchId: 'r-c60',
        seq: 2,
        startedAt: 1100,
        endedAt: 1160,
        requestBody: req50,
      },
    ),
    mk(
      'b2',
      'probe',
      'burst_2',
      'POST',
      '/api/v1/checkout',
      201,
      { ok: true },
      {
        op: 'race',
        raceBatchId: 'r-c60',
        seq: 3,
        startedAt: 1105,
        endedAt: 1165,
        requestBody: req50,
      },
    ),
    mk(
      'post',
      'control',
      'post_read',
      'GET',
      '/api/v1/items/9',
      200,
      { balance: 50 },
      { seq: 4, startedAt: 1200, endedAt: 1210 },
    ),
    mk(
      'spre',
      'control',
      'serial_pre_read',
      'GET',
      '/api/v1/items/9',
      200,
      { balance: 50 },
      { seq: 10, startedAt: 1250, endedAt: 1260 },
    ),
    mk(
      's1',
      'control',
      'serial_control_1',
      'POST',
      '/api/v1/checkout',
      201,
      { ok: true },
      { startedAt: 1300, endedAt: 1310, requestBody: req50 },
    ),
    mk(
      'spost',
      'control',
      'serial_post_read',
      'GET',
      '/api/v1/items/9',
      200,
      { balance: 0 },
      { seq: serialPostSeq, startedAt: 1400, endedAt: 1410 },
    ),
  ]
  const equalSerialBounds = verifyReceipt(serialReadbackReceipt, {
    entries: serialReadbackEntries(10),
  })
  assert.equal(equalSerialBounds.confirmed, false, equalSerialBounds.reason)
  const orderedSerialBounds = verifyReceipt(serialReadbackReceipt, {
    entries: serialReadbackEntries(11),
  })
  assert.equal(orderedSerialBounds.confirmed, true, orderedSerialBounds.reason)
  assert.equal(orderedSerialBounds.evidence?.violationKind, 'under_debit')

  // 9. R3-05: multi-use serial_rejection (200, 200, 409) proves 2 credits hold serially, so a 2-credit burst must
  // reject while a 3-credit burst exceeding the 2-use serial boundary still confirms; overlapping serial_debit_exact
  // mutations also fail closed.
  const credit100 = JSON.stringify({ amount: 100 })
  const multiUseBase = (burstPostBalance: number, extraBurst = false): ReceiptTranscriptEntry[] => [
    mk(
      'pre',
      'setup',
      'baseline_read',
      'GET',
      '/api/v1/wallet',
      200,
      { balance: 0 },
      { seq: 1, startedAt: 1000, endedAt: 1010 },
    ),
    mk(
      'b1',
      'probe',
      'burst_1',
      'POST',
      '/api/v1/credit',
      200,
      { credited: 100 },
      {
        op: 'race',
        raceBatchId: 'r-c60-multi',
        seq: 2,
        startedAt: 1100,
        endedAt: 1160,
        requestBody: credit100,
      },
    ),
    mk(
      'b2',
      'probe',
      'burst_2',
      'POST',
      '/api/v1/credit',
      200,
      { credited: 100 },
      {
        op: 'race',
        raceBatchId: 'r-c60-multi',
        seq: 3,
        startedAt: 1105,
        endedAt: 1165,
        requestBody: credit100,
      },
    ),
    ...(extraBurst
      ? [
          mk(
            'b3',
            'probe',
            'burst_3',
            'POST',
            '/api/v1/credit',
            200,
            { credited: 100 },
            {
              op: 'race',
              raceBatchId: 'r-c60-multi',
              seq: 4,
              startedAt: 1110,
              endedAt: 1170,
              requestBody: credit100,
            },
          ),
        ]
      : []),
    mk(
      'post',
      'control',
      'post_read',
      'GET',
      '/api/v1/wallet',
      200,
      { balance: burstPostBalance },
      { seq: 5, startedAt: 1200, endedAt: 1210 },
    ),
    mk(
      's1',
      'control',
      'serial_control_1',
      'POST',
      '/api/v1/credit',
      200,
      { credited: 100 },
      { seq: 6, startedAt: 1300, endedAt: 1310, requestBody: credit100 },
    ),
    mk(
      's2',
      'control',
      'serial_control_2',
      'POST',
      '/api/v1/credit',
      200,
      { credited: 100 },
      { seq: 7, startedAt: 1340, endedAt: 1350, requestBody: credit100 },
    ),
    mk(
      's3',
      'control',
      'serial_control_3',
      'POST',
      '/api/v1/credit',
      409,
      { error: 'limit' },
      { seq: 8, startedAt: 1380, endedAt: 1390, requestBody: credit100 },
    ),
  ]
  const multiUseCleanFp = verifyReceipt(
    {
      ...receipt,
      target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/v1/credit' },
      exchangeIds: ['pre', 'b1', 'b2', 'post', 's1', 's2', 's3'],
    },
    { entries: multiUseBase(200, false) },
  )
  assert.equal(multiUseCleanFp.confirmed, false, multiUseCleanFp.reason)
  assert.equal(multiUseCleanFp.failureCode, 'remediation_balance_conserved')
  const multiUseRaceTp = verifyReceipt(
    {
      ...receipt,
      target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/v1/credit' },
      exchangeIds: ['pre', 'b1', 'b2', 'b3', 'post', 's1', 's2', 's3'],
    },
    { entries: multiUseBase(300, true) },
  )
  // QA-55351BC6B n14: 3 burst + 2 serial credits then a 409 is exactly an honest cap-5 server; without an observed
  // cap on the readbacks the post-burst serial rejection never proves the burst overshot.
  assert.equal(multiUseRaceTp.confirmed, false, multiUseRaceTp.reason)
  assert.equal(multiUseRaceTp.failureCode, 'remediation_balance_conserved')

  const overlappingSerialDebit = verifyReceipt(
    {
      ...serialReadbackReceipt,
      exchangeIds: ['pre', 'b1', 'b2', 'post', 'spre', 's1', 's2', 'spost'],
    },
    {
      entries: [
        ...serialReadbackEntries(13).slice(0, 5),
        mk(
          's1',
          'control',
          'serial_control_1',
          'POST',
          '/api/v1/checkout',
          201,
          { ok: true },
          { seq: 11, startedAt: 1300, endedAt: 1350, requestBody: req50 },
        ),
        mk(
          's2',
          'control',
          'serial_control_2',
          'POST',
          '/api/v1/checkout',
          201,
          { ok: true },
          { seq: 12, startedAt: 1320, endedAt: 1370, requestBody: req50 },
        ),
        mk(
          'spost',
          'control',
          'serial_post_read',
          'GET',
          '/api/v1/items/9',
          200,
          { balance: 0 },
          { seq: 13, startedAt: 1400, endedAt: 1410 },
        ),
      ],
    },
  )
  assert.equal(overlappingSerialDebit.confirmed, false, overlappingSerialDebit.reason)
})
