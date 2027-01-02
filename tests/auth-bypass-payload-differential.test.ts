/**
 * `auth_bypass` request differential on REST: a denied control and a served probe that differ in a payload the
 * JSON leaf walk cannot see (a raw url-encoded form body, a leaf past the walk depth, an array item past the walk
 * width) are two different requests. A bypass-looking header on the probe then proves operation choice, not an
 * authentication bypass. Clean twins (identical payloads, or a visible auth-parameter body change) keep confirming.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { type ProofReceipt, type ReceiptTranscriptEntry } from '../src/server/proof-receipt.ts'
import { verifyWithOwnerEvidence } from './helpers/auth-bypass-owner-evidence.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'http://127.0.0.1:4412'
const ROUTE = '/api/admin/jobs'
const DENIED = JSON.stringify({ error: 'authentication_required' })
const SERVED = JSON.stringify({
  jobs: [{ id: 'job-301', owner: 'ops@tenant-a.example', state: 'queued', records: 12 }],
})
const BYPASS = { 'x-forwarded-user': 'synthetic-admin' }

type Body = { readonly json: unknown } | { readonly form: string }

function verdict(control: Body, probe: Body, probeHeaders: Record<string, string> = BYPASS) {
  const entry = (
    id: string,
    arm: 'control' | 'probe',
    status: number,
    body: Body,
    resp: string,
    extra: Record<string, string>,
    idx: number,
  ): ReceiptTranscriptEntry => ({
    exchangeId: id,
    seq: idx + 1,
    origin: ORIGIN,
    step: {
      id,
      arm,
      method: 'POST',
      route: ROUTE,
      pathAndQuery: ROUTE,
      status,
      actor: { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null },
      json: JSON.parse(resp),
      body: resp,
      ...('json' in body
        ? { requestJson: body.json, requestBody: JSON.stringify(body.json) }
        : { requestBody: body.form }),
      requestHeaders: {
        'content-type': 'json' in body ? 'application/json' : 'application/x-www-form-urlencoded',
        ...extra,
      },
      responseHeaders: { 'content-type': 'application/json' },
    },
  })
  const entries = [
    entry('ctl', 'control', 401, control, DENIED, {}, 0),
    entry('prb', 'probe', 200, probe, SERVED, probeHeaders, 1),
  ]
  const receipt: ProofReceipt = {
    vulnClass: 'auth_bypass',
    target: { origin: ORIGIN, method: 'POST', pathAndQuery: ROUTE },
    exchangeIds: entries.map(e => e.exchangeId),
    browserTraceIds: [],
    oobEventIds: [],
    claimedDelta: 'Forged proxy identity header bypassed the anonymous 401 on the job endpoint.',
  }
  return verifyWithOwnerEvidence(receipt, { entries })
}

const deep = (action: string) => ({ job: { spec: { target: { scope: { action } } } } })
const wide = (action: string) => ({
  ops: [...Array.from({ length: 17 }, (_, i) => `noop-${i}`), action],
})

test('a raw form body that changes the operation is no auth-bypass differential', () => {
  const v = verdict({ form: 'action=purge' }, { form: 'action=list' })
  assert.equal(v.confirmed, false, v.reason)
})

test('a JSON leaf past the walk depth that changes the operation is no auth-bypass differential', () => {
  const v = verdict({ json: deep('purge') }, { json: deep('list') })
  assert.equal(v.confirmed, false, v.reason)
})

test('an array item past the walk width that changes the operation is no auth-bypass differential', () => {
  const v = verdict({ json: wide('purge') }, { json: wide('list') })
  assert.equal(v.confirmed, false, v.reason)
})

// R3-05 round 2: one visible auth-parameter leaf must not hide an invisible operation change elsewhere in the payload.
test('an auth-named leaf does not mask an operation change past the walk depth or width', () => {
  const v1 = verdict({ json: deep('purge') }, { json: { ...deep('list'), token: 'forged-qa' } }, {})
  assert.equal(v1.confirmed, false, v1.reason)
  const v2 = verdict({ json: wide('purge') }, { json: { ...wide('list'), token: 'forged-qa' } })
  assert.equal(v2.confirmed, false, v2.reason)
})

test('a raw form control never matches a JSON probe, even one carrying only auth-named leaves', () => {
  const v = verdict({ form: 'action=purge' }, { json: { token: 'forged-qa' } })
  assert.equal(v.confirmed, false, v.reason)
})

// R3-05 round 3: an auth-named key wraps a subtree (`user: {...}`) that may carry the operation past the walk.
test('an auth-named wrapper key does not hide an operation change past the walk', () => {
  const wrapped = (action: string) => ({ user: { profile: { settings: { danger: { action } } } } })
  const v = verdict({ json: wrapped('purge') }, { json: wrapped('list') })
  assert.equal(v.confirmed, false, v.reason)
  const arr = (action: string) => ({ session: { ops: [...wide(action).ops] } })
  const w = verdict({ json: arr('purge') }, { json: arr('list') })
  assert.equal(w.confirmed, false, w.reason)
})

test('clean twins: a flat auth object or a body-less control still confirm a body differential', () => {
  const flat = verdict(
    { json: { action: 'list' } },
    { json: { action: 'list', credential: { token: 'forged-qa' } } },
    {},
  )
  assert.equal(flat.confirmed, true, flat.reason)
  const bare = verdict({ form: '' }, { json: { token: 'forged-qa' } }, {})
  assert.equal(bare.confirmed, true, bare.reason)
})

test('clean twins: identical form / deep JSON payloads with only a bypass header confirm', () => {
  for (const body of [{ form: 'action=list' }, { json: deep('list') }] as const) {
    const v = verdict(body, body)
    assert.equal(v.confirmed, true, v.reason)
  }
})

test('clean twin: a visible auth-parameter body change still confirms as a body differential', () => {
  const v = verdict(
    { json: { action: 'list' } },
    { json: { action: 'list', token: 'forged-qa' } },
    {},
  )
  assert.equal(v.confirmed, true, v.reason)
})
