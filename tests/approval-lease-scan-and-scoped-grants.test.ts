/**
 * Deep Audit R2 L01 P0-1 + L11 P0-1:
 *  - the durable-lease body scan is a discriminated result and fails closed on ambiguous / unscannable bodies;
 *  - every Tier-3 grant binds `headersDigest` + `assignmentId` and the legacy wildcard bridge is gone.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  canonicalizeApprovalHeaders,
  computeApprovalHeadersDigest,
  evaluateLeaseEligibility,
} from '../src/server/approval-pattern.ts'
import { StateChangeApprovalLedger } from '../src/server/boundary/transport/approval-judge.ts'
import { scanLeaseBody } from '../src/server/core/scope/lease-body-walk.ts'
import {
  LEASE_BODY_SCAN_MAX_DEPTH,
  LEASE_BODY_SCAN_MAX_STEPS,
} from '../src/server/run-safety-budgets.ts'
import { consumeBurstInstance, registerStateChangeGrant } from '../src/server/tier3-approval.ts'
import type { BurstApprovalInstances } from '../src/server/tier3-approval.ts'

const ORIGIN = 'https://app.example.test'
const JSON_CT = { 'content-type': 'application/json' }
const RUN = { id: 'run-scoped-grants', scopeRevision: 3 }
/** Test visitor: flags only the structural marker key `flagged` so the walk contract is tested in isolation. */
const scan = (body: string, contentType = 'application/json') =>
  scanLeaseBody(body, contentType, key => (key === 'flagged' ? 'flagged key' : null))

function hostLease(body: string, headers: Record<string, string> = JSON_CT) {
  return evaluateLeaseEligibility({
    scope: 'host_nondestructive',
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/api/v1/notes/42',
    body,
    headers,
  })
}

describe('R2 L01 P0-1: lease body scan fails closed', () => {
  test('safe and destructive bodies classify as before', () => {
    assert.deepEqual(scan('{"title":"hello"}'), { kind: 'safe' })
    assert.deepEqual(scan(''), { kind: 'safe' })
    assert.equal(scan('{"a":{"flagged":1}}').kind, 'destructive')
    assert.equal(scan('flagged=1', 'application/x-www-form-urlencoded').kind, 'destructive')
  })

  test('strict-JSON rejections (duplicate / unicode-escaped keys) are ambiguous, never safe', () => {
    assert.equal(scan('{"title":"a","title":"b"}').kind, 'ambiguous')
    assert.equal(scan('{"\\u0066lagged":1}').kind, 'ambiguous')
    assert.equal(scan('[{"a":1}').kind, 'ambiguous')
  })

  test('walk-budget and depth exhaustion are unscannable, never safe', () => {
    const filler = Array.from({ length: LEASE_BODY_SCAN_MAX_STEPS + 8 }, () => ({}))
    assert.equal(scan(JSON.stringify(filler)).kind, 'unscannable')
    // A flagged key hidden past the walk budget must not be silently skipped as safe.
    assert.notEqual(scan(JSON.stringify([...filler, { flagged: 1 }])).kind, 'safe')
    let deep: unknown = { leaf: 1 }
    for (let i = 0; i < LEASE_BODY_SCAN_MAX_DEPTH + 4; i += 1) deep = { child: deep }
    assert.equal(scan(JSON.stringify(deep)).kind, 'unscannable')
  })

  test('durable host lease refuses ambiguous/unscannable bodies and accepts a clean twin', () => {
    const clean = hostLease('{"title":"hello"}')
    assert.equal(clean.eligible, true, clean.reason ?? '')
    const dup = hostLease('{"title":"a","title":"b"}')
    assert.equal(dup.eligible, false)
    assert.equal(dup.code, 'body_unscannable')
    const wide = hostLease(
      JSON.stringify(Array.from({ length: LEASE_BODY_SCAN_MAX_STEPS + 8 }, () => ({}))),
    )
    assert.equal(wide.eligible, false)
    assert.equal(wide.code, 'body_unscannable')
    assert.equal(hostLease('{"op":"purge"}').code, 'body_destructive_mutation')
  })

  const XML_DELETE = '<request><action>delete</action><role>admin</role></request>'
  const SOAP =
    '<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body/></soap:Envelope>'

  test('a body the scanner cannot read (XML, SOAP, opaque text) is unscannable, never safe', () => {
    const cases: ReadonlyArray<readonly [string, string]> = [
      [XML_DELETE, 'text/xml'],
      [XML_DELETE, ''],
      [SOAP, 'application/soap+xml; charset=utf-8'],
      [SOAP, 'text/xml'],
      [SOAP, ''],
      ['remove every account', 'text/plain'],
      ['remove every account where id = 7', ''],
      ['YWN0aW9uOmRlbGV0ZQ==', 'application/octet-stream'],
      ['remove every account', 'application/json'],
    ]
    for (const [body, type] of cases)
      assert.equal(scan(body, type).kind, 'unscannable', `${type}: ${body}`)
    for (const body of [XML_DELETE, SOAP]) {
      const refused = hostLease(body, { 'content-type': 'text/xml' })
      assert.equal(refused.eligible, false, body)
      assert.equal(refused.code, 'body_unscannable', body)
    }
  })

  test('clean twins: empty, form, multipart and JSON bodies keep their reading', () => {
    const multipart =
      '--QaB\r\nContent-Disposition: form-data; name="title"\r\n\r\nhello\r\n--QaB--\r\n'
    const form = 'application/x-www-form-urlencoded'
    const cases: ReadonlyArray<readonly [string, string]> = [
      ['', 'text/xml'],
      ['title=hello world&done', form],
      ['title', form],
      ['title=hello%20world&n=1+2', ''],
      [multipart, 'multipart/form-data; boundary=QaB'],
      [multipart, ''],
      ['[{"title":"hello"}]', ''],
      ['true', 'application/json'],
      ['"hello"', 'application/json'],
    ]
    for (const [body, type] of cases)
      assert.deepEqual(scan(body, type), { kind: 'safe' }, `${type}: ${body}`)
    // A raw GraphQL document is read; its operations are judged by the carrier classifier, which refuses a mutation.
    const graphql = 'application/graphql'
    assert.deepEqual(scan('query V {viewer{id}}', graphql), { kind: 'safe' })
    const mutation = hostLease('mutation M {archive{id}}', { 'content-type': graphql })
    assert.equal(mutation.code, 'graphql_mutation')
    assert.equal(scan('title=a&flagged=1', '').kind, 'destructive')
    assert.deepEqual(hostLease('title=hello', { 'content-type': form }), { eligible: true })
  })
})

describe('R2 L11 P0-1: Tier-3 grants are scoped to one assignment + header set', () => {
  const tenantA = { 'content-type': 'application/json', 'x-tenant-id': 'tenant-a' }
  const tenantB = { 'content-type': 'application/json', 'x-tenant-id': 'tenant-b' }
  const consumeInput = (headers: Record<string, string>, assignmentId: string) => ({
    runId: RUN.id,
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/api/items',
    scopeRevision: RUN.scopeRevision,
    personaHandle: null,
    body: '{"a":1}',
    headers,
    headersDigest: computeApprovalHeadersDigest(headers),
    assignmentId,
  })
  const grant = (ledger: StateChangeApprovalLedger, burst: BurstApprovalInstances, instances = 1) =>
    registerStateChangeGrant(ledger, burst, RUN, {
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/items',
      personaHandle: null,
      bodyPreview: '{"a":1}',
      headers: tenantA,
      headersDigest: computeApprovalHeadersDigest(tenantA),
      assignmentId: 'worker-a',
      instances,
    })

  test('another worker or another tenant header set can never consume the grant', () => {
    const ledger = new StateChangeApprovalLedger()
    grant(ledger, new Map())
    assert.equal(
      ledger.consume(consumeInput(tenantA, 'worker-b')),
      false,
      'cross-worker consumption refused',
    )
    assert.equal(
      ledger.consume(consumeInput(tenantB, 'worker-a')),
      false,
      'cross-tenant-header consumption refused',
    )
    assert.equal(
      ledger.consume(consumeInput({ 'content-type': 'application/json' }, 'worker-a')),
      false,
    )
    assert.equal(
      ledger.consume(consumeInput(tenantA, 'worker-a')),
      true,
      'exact scoped consumer is approved',
    )
    assert.equal(ledger.consume(consumeInput(tenantA, 'worker-a')), false, 'single use')
  })

  test('no legacy wildcard bridge: an unbound-looking grant never matches a header/assignment-bearing request', () => {
    const ledger = new StateChangeApprovalLedger()
    ledger.grant(
      {
        runId: RUN.id,
        origin: ORIGIN,
        method: 'POST',
        pathAndQuery: '/api/items',
        scopeRevision: RUN.scopeRevision,
        personaHandle: null,
        body: '{"a":1}',
        headersDigest: null,
        assignmentId: 'worker-a',
      },
      { expiresAt: Date.now() + 60_000 },
    )
    assert.equal(ledger.consume(consumeInput(tenantA, 'worker-a')), false)
    assert.equal(ledger.size, 1)
  })

  test('race-burst instances carry the same scoping', () => {
    const burst: BurstApprovalInstances = new Map()
    grant(new StateChangeApprovalLedger(), burst, 2)
    const raceInput = (h: Record<string, string>, a: string) => ({
      ...consumeInput(h, a),
      isRaceBurst: false,
    })
    assert.equal(consumeBurstInstance(burst, raceInput(tenantA, 'worker-b')), false)
    assert.equal(consumeBurstInstance(burst, raceInput(tenantB, 'worker-a')), false)
    assert.equal(consumeBurstInstance(burst, raceInput(tenantA, 'worker-a')), true)
    assert.equal(consumeBurstInstance(burst, raceInput(tenantA, 'worker-a')), true)
    assert.equal(consumeBurstInstance(burst, raceInput(tenantA, 'worker-a')), false)
  })

  test('HTTP/2 pseudo-headers are volatile and excluded from the digest', () => {
    assert.equal(
      computeApprovalHeadersDigest({
        ':authority': 'app.example.test',
        ':path': '/x',
        'x-tenant-id': 't1',
      }),
      computeApprovalHeadersDigest({ 'x-tenant-id': 't1' }),
    )
    assert.notEqual(
      computeApprovalHeadersDigest({ 'x-tenant-id': 't1' }),
      computeApprovalHeadersDigest({ 'x-tenant-id': 't2' }),
    )
  })
})

describe('lease carrier keys share the route-subject gate (no second key vocabulary)', () => {
  test('privilege, money-movement and callback keys refuse a host lease in every key spelling', () => {
    for (const key of [
      'role',
      'isAdmin',
      'is_admin',
      'isadmin',
      'grantRole',
      'setrole',
      'refundAmount',
      'payout_amount',
      'webhookUrl',
      'webhookurl',
      'user.permissions',
      'user[role]',
      'deleteAccount',
    ]) {
      const res = hostLease(JSON.stringify({ [key]: 'x' }))
      assert.equal(res.eligible, false, key)
      assert.equal(res.code, 'body_destructive_mutation', key)
    }
    const query = evaluateLeaseEligibility({
      scope: 'host_nondestructive',
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/v1/notes/42?isAdmin=1',
      body: '{"title":"hello"}',
      headers: JSON_CT,
    })
    assert.equal(query.code, 'body_destructive_mutation')
  })

  test('a word boundary inside a risk word never splits it out of the gate (pmr-0d997b581356)', () => {
    for (const key of [
      'webHookUrl',
      'WebHookURL',
      'isWebHookUrl',
      'web_hook_url',
      'payOutAmount',
      'pay_out_amount',
    ]) {
      const res = hostLease(JSON.stringify({ [key]: 'x' }))
      assert.equal(res.code, 'body_destructive_mutation', key)
    }
    const callbackQuery = evaluateLeaseEligibility({
      scope: 'host_nondestructive',
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/v1/notes/42?webHookUrl=https%3A%2F%2Fapp-b.test',
      body: '{"title":"hello"}',
      headers: JSON_CT,
    })
    assert.equal(callbackQuery.code, 'body_destructive_mutation')
    // Every key the removed exact lowercase key list refused stays refused when a camel capital or a separator
    // lands strictly inside its risk word (the verb or the authority subject).
    const riskWords: ReadonlyArray<readonly [string, string]> = [
      ['is', 'admin'],
      ['', 'superadmin'],
      ['grant', 'role'],
      ['set', 'role'],
      ['', 'permissions'],
      ['', 'privileges'],
      ['', 'refund', 'amount'],
      ['', 'payout', 'amount'],
      ['', 'wire', 'transfer'],
      ['', 'delete', 'account'],
      ['', 'close', 'account'],
      ['', 'cancel', 'subscription'],
      ['', 'revoke', 'token'],
      ['', 'rotate', 'key'],
      ['', 'webhook', 'url'],
    ].map(([head, word, tail = '']) => [head + word + tail, word] as const)
    for (const [flat, word] of riskWords) {
      const at = flat.indexOf(word)
      for (let i = at + 1; i < at + word.length; i++) {
        for (const key of [
          flat.slice(0, i) + flat[i].toUpperCase() + flat.slice(i + 1),
          `${flat.slice(0, i)}_${flat.slice(i)}`,
        ]) {
          assert.equal(
            hostLease(JSON.stringify({ [key]: 'x' })).code,
            'body_destructive_mutation',
            key,
          )
        }
      }
    }
  })

  test('clean twin: a verb that only prefixes one camel word stays lease-eligible', () => {
    const res = hostLease(
      '{"dropdownOptions":["a"],"createdAt":"2026-01-01","userId":7,"description":"d"}',
    )
    assert.equal(res.eligible, true, res.reason ?? '')
  })

  test('clean twin: ordinary content keys stay lease-eligible', () => {
    const clean = hostLease('{"title":"hello","body":"text","tags":["a"],"meta":{"color":"red"}}')
    assert.equal(clean.eligible, true, clean.reason ?? '')
  })

  test('sign-in and profile fields stay lease-eligible: only the route names the credential/comms surface', () => {
    const login = hostLease('{"account":"alice","password":"x","email":"a@app-a.test"}')
    assert.equal(login.eligible, true, login.reason ?? '')
  })
})

test('approval header canonicalization keeps names that collide with Object.prototype', () => {
  const headers = Object.fromEntries([
    ['__proto__', 'a'],
    ['constructor', 'b'],
    ['X-Dup', '1'],
    ['x-dup', '2'],
  ])
  assert.deepEqual(Object.entries(canonicalizeApprovalHeaders(headers)), [
    ['__proto__', 'a'],
    ['constructor', 'b'],
    ['x-dup', '1, 2'],
  ])
  assert.notEqual(
    computeApprovalHeadersDigest(headers),
    computeApprovalHeadersDigest({ ...headers, ['__proto__']: 'other' }),
    'the digest binds every header value',
  )
})
