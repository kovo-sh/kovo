/** WCC-04: a failure word in a Flight row's status / result / code slot is a wire failure only on a bare error envelope. */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  classifyNextActionResponse,
  decodeNextFlightPayload,
} from '../src/server/core/http/next-flight.ts'
import { isBareEnvelope, isBareFailureToken } from '../src/server/core/http/wire-failure-token.ts'

const CT = 'text/x-component'
const bodyOf = (row: unknown): string => `0:{"a":"$@1"}\n1:${JSON.stringify(row)}\n`
const classify = (row: unknown): string =>
  classifyNextActionResponse({ status: 200, headers: { 'content-type': CT }, body: bodyOf(row) })

const RECORD = { id: 'inv_1', ownerId: 'user_a', amountCents: 4200 }
const TOKEN_SLOTS = ['status', 'state', 'result', 'outcome', 'code', 'errorCode', 'error_code']
const TOKENS = [
  ...['error', 'err', 'fail', 'failed', 'failure', 'denied', 'rejected', 'refused', 'blocked'],
  ...['disallowed', 'invalid', 'not_found', 'not-found', 'notfound', 'timeout', 'aborted'],
  ...['cancelled', 'canceled'],
]
const AUTH_TOKENS = ['unauthorized', 'forbidden', 'SESSION_EXPIRED']

test('@kernel wcc04 TP: a domain record keeps its failure-word lifecycle fields as served data', () => {
  const rows: Record<string, unknown>[] = [
    { ...RECORD, status: 'failed', code: 'INV-404' },
    { id: 7, status: 'failed' },
  ]
  for (const slot of TOKEN_SLOTS)
    for (const token of TOKENS) rows.push({ ...RECORD, [slot]: token })
  for (const row of rows) {
    assert.equal(classify(row), 'success', JSON.stringify(row))
    assert.deepEqual(decodeNextFlightPayload(bodyOf(row), CT), row)
  }
})

test('@kernel wcc04 FP: a bare failure envelope is a wire failure, whatever envelope metadata sits beside it', () => {
  const beside = [
    {},
    { message: 'Could not load the invoice' },
    { message: 'Try later', request_id: 'req_1', timestamp: 1_700_000_000, retryable: true },
    { invoice: null, items: [], owner: '' },
  ]
  for (const slot of TOKEN_SLOTS)
    for (const extra of beside) {
      for (const token of TOKENS) {
        const row = { ...extra, [slot]: token }
        assert.equal(classify(row), 'rsc_error', JSON.stringify(row))
        assert.equal(decodeNextFlightPayload(bodyOf(row), CT), undefined)
      }
      for (const token of AUTH_TOKENS)
        assert.equal(classify({ ...extra, [slot]: token }), 'rsc_auth_denial')
    }
  assert.equal(classify({ error: 'not_found' }), 'rsc_error')
  assert.equal(classify({ status: 'failed', data: RECORD }), 'rsc_error')
})

test('@kernel wcc04 FP: an auth-denial code beside record members is neither served data nor a credited denial', () => {
  const reference = { id: RECORD.id, ownerId: RECORD.ownerId }
  for (const slot of TOKEN_SLOTS)
    for (const token of AUTH_TOKENS)
      for (const beside of [reference, RECORD]) {
        const row = { ...beside, [slot]: token }
        assert.equal(classify(row), 'rsc_error', JSON.stringify(row))
        assert.equal(decodeNextFlightPayload(bodyOf(row), CT), undefined)
      }
  // A denial code in a second slot is not hidden by an ordinary status, and a numeric status never hides it.
  assert.equal(classify({ ...reference, status: 'ok', code: 'FORBIDDEN' }), 'rsc_error')
  assert.equal(classify({ ...reference, status: 200, code: 'FORBIDDEN' }), 'rsc_error')
  // A record member outside the wire slots that spells a denial word stays data.
  assert.equal(classify({ ...RECORD, note: 'forbidden' }), 'success')
})

test('@kernel wcc04 FP: a second failure member never turns a served record into a credited denial', () => {
  const undeclared = [
    { state: 'forbidden', error: 'preview_failed' },
    { state: 'forbidden', message: 'sync_failed' },
    { state: 'forbidden', validationErrors: { title: ['too long'] } },
    { status: 'failed', error: 'Forbidden' },
    { reason: 'forbidden' },
  ]
  for (const own of undeclared)
    assert.equal(classify({ ...RECORD, ...own }), 'rsc_error', JSON.stringify(own))
  // A row that declares its own failure, and a bare envelope, stay denials.
  for (const declared of [{ ok: false, code: 'FORBIDDEN' }, { status: 403 }, { forbidden: true }])
    assert.equal(classify({ ...RECORD, ...declared }), 'rsc_auth_denial', JSON.stringify(declared))
  assert.equal(classify({ code: 'FORBIDDEN', error: 'Not allowed' }), 'rsc_auth_denial')
})

test('@kernel wcc04 FP: explicit failure members still reject a row that carries record fields', () => {
  for (const flag of [{ ok: false }, { success: false }, { error: 'not_found' }, { status: 404 }])
    assert.equal(classify({ ...RECORD, ...flag }), 'rsc_error', JSON.stringify(flag))
  // The code slot still names the denial kind of a row that already failed.
  assert.equal(classify({ ...RECORD, ok: false, code: 'FORBIDDEN' }), 'rsc_auth_denial')
})

test('wcc04: ordinary bare rows stay data and the shared predicates are whole-token / whole-row', () => {
  for (const row of [{ status: 'queued' }, { code: 'INV-404' }, { status: 'ok', message: 'Saved' }])
    assert.equal(classify(row), 'success', JSON.stringify(row))
  assert.equal(isBareFailureToken('The upload was invalid'), false)
  assert.equal(isBareFailureToken('notFound'), true)
  assert.equal(isBareFailureToken(404), false)
  assert.equal(isBareEnvelope({ status: 'failed', 'Request-Id': 'r1', invoice: null }), true)
  assert.equal(isBareEnvelope({ status: 'failed', ownerId: 'user_a' }), false)
})
