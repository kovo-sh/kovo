// @kernel @fixes C60-S10-PROOF-RECEIPT-INVARIANTS
/**
 * C60-S10 guard suite (< 1s): six held P1 classes in `src/server/proof-receipt.ts` and `src/server/oracle-invariants.ts`.
 * Every FP case below is accepted on the pre-S10 kernel; every clean twin stays confirmed.
 *  - n10 bounded walk: a request-plane walk never truncates silently; a credit walk (control/probe diff, arm identity)
 *    past the old 16-element / depth-4 prefix sees the hidden difference, a veto walk (anti-CSRF token scan) sees the
 *    hidden token, and a body past the registered kernel walk ceiling binds nothing and vetoes;
 *  - n11 duplicate key: a repeated query / form / JSON key never collapses last-wins;
 *  - n13 control-to-probe binding: the diff binds the control to the probe's recorded wire body (`requestBody`), never a
 *    folded `requestJson` that hides a second differing field;
 *  - n4 fail-open: a cited-window anchor with no host placement never defaults the window to clean;
 *  - n5 confounder exemption: an uncited write is placed in one host-order domain (never own `seq` against transcript
 *    order), so a mixed transcript exempts no straddling write;
 *  - promoted `oracle-invariants.ts:958` catalog walk cap: the catalog walk reads every row up to the registered ceiling
 *    and reports a cut (unknown catalog: every price echo stays vetoed).
 * Defensive QA framing: pure in-memory differential verification fixtures only.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'

import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  assessBusinessLogicImpact,
  assessMassAssignmentImpact,
  checkCitedWindowCompleteness,
  collectCatalogPrices,
  type ActorIdentity,
  type ImpactStep,
} from '../src/server/oracle-invariants.ts'
import {
  diffRequestParams,
  isCrossSiteSendableCsrfRequest,
  timingArmIdentityOf,
  verifyReceipt,
  type ReceiptTranscriptEntry,
} from '../src/server/proof-receipt.ts'
import { buildAgentScriptReceipt } from './helpers/agent-script-receipt.ts'

const ORIGIN = 'https://app.example.invalid'
const member: ActorIdentity = {
  handle: 'member_a',
  role: 'member',
  tenant: 'acme',
  auth: 'cookie',
  sameSite: 'Lax',
}
const DEPTH_PAST_CEILING = 20

const step = (o: Partial<ImpactStep> & { id: string }): ImpactStep => ({
  arm: 'control',
  method: 'GET',
  route: '/api/subscription',
  pathAndQuery: '/api/subscription',
  status: 200,
  actor: member,
  ...o,
})

const entry = (
  id: string,
  pathAndQuery: string,
  body: { requestJson?: unknown; requestBody?: string } = {},
): ReceiptTranscriptEntry => ({
  exchangeId: id,
  step: { ...step({ id, method: 'POST', route: '/api/search', pathAndQuery }), ...body },
})

const nested = (depth: number, leaf: Record<string, string>): Record<string, unknown> =>
  depth === 0 ? leaf : { n: nested(depth - 1, leaf) }

/** Array of 20 zeros with `x` at index 18 (past the pre-S10 16-element prefix). */
const pastPrefix = (x: unknown): unknown[] =>
  Array.from({ length: 20 }, (_, i) => (i === 18 ? x : 0))

function csrfLog(contentType: string, rawRequestBody: string): HostFactLog {
  const log = new HostFactLog()
  const read = {
    method: 'GET',
    origin: ORIGIN,
    pathAndQuery: '/account/email',
    status: 200,
    actor: 'alice',
  }
  log.recordExchange({
    ...read,
    seq: 1,
    exchangeId: 'pre',
    requestHeaders: { cookie: 'sid=sess_s10' },
    responseHeaders: { 'set-cookie': 'sid=sess_s10; Path=/; SameSite=None; Secure' },
    rawResponseBody: '{"email":"old@acme.example"}',
    actorRoleLabel: 'member (acme)',
  })
  log.recordExchange({
    ...read,
    seq: 2,
    exchangeId: 'prb',
    method: 'POST',
    requestHeaders: {
      cookie: 'sid=sess_s10',
      origin: 'https://other-site.invalid',
      'content-type': contentType,
    },
    rawRequestBody,
    rawResponseBody: '{"email":"new@acme.example"}',
    actorRoleLabel: 'member (acme)',
  })
  log.recordExchange({
    ...read,
    seq: 3,
    exchangeId: 'post',
    requestHeaders: { cookie: 'sid=sess_s10' },
    rawResponseBody: '{"email":"new@acme.example"}',
    actorRoleLabel: 'member (acme)',
  })
  return log
}

function csrfVerdict(
  contentType: string,
  body: string,
): { sendable: boolean; reason: string; confirmed: boolean } {
  const log = csrfLog(contentType, body)
  const sendable = isCrossSiteSendableCsrfRequest(
    log.toImpactStep('prb', { arm: 'probe' })!,
    ORIGIN,
  )
  const built = buildAgentScriptReceipt({
    origin: ORIGIN,
    title: 'csrf',
    exchanges: [],
    factLog: log,
    claims: [
      {
        kind: 'impact',
        impactClass: 'csrf',
        vulnClass: 'csrf',
        beforeExchangeId: 'pre',
        probeExchangeId: 'prb',
        afterExchangeId: 'post',
      },
    ],
  })
  assert.ok(built)
  return {
    sendable: sendable.sendable,
    reason: sendable.reason ?? '',
    confirmed: verifyReceipt(built.receipt, built.transcript).confirmed,
  }
}

const FORM = 'application/x-www-form-urlencoded'

test('n10 veto walk: an anti-CSRF token past the old prefix or depth is seen; past the ceiling vetoes', () => {
  const tokenless = csrfVerdict(FORM, 'email=new%40acme.example')
  assert.equal(tokenless.confirmed, true, 'token-less form CSRF must stay confirmed')
  // JSON-in-form body (text value decoded by the kernel's body walk): the token sits at array index 18.
  const pastIndex = JSON.stringify({
    email: 'new@acme.example',
    meta: pastPrefix({ _csrf: 'tok' }),
  })
  const late = csrfVerdict('text/plain', pastIndex)
  assert.equal(late.sendable, false, late.reason)
  assert.match(late.reason, /anti-CSRF body token "_csrf"/)
  assert.equal(late.confirmed, false)
  const deep = csrfVerdict(
    'text/plain',
    JSON.stringify({ email: 'x', ...nested(6, { _csrf: 'tok' }) }),
  )
  assert.match(deep.reason, /anti-CSRF body token "_csrf"/)
  assert.equal(deep.confirmed, false)
  const pastCeiling = csrfVerdict(
    'text/plain',
    JSON.stringify(nested(DEPTH_PAST_CEILING, { email: 'x' })),
  )
  assert.equal(pastCeiling.sendable, false)
  assert.match(pastCeiling.reason, /not read whole/)
  assert.equal(pastCeiling.confirmed, false)
  const cleanTwin = csrfVerdict(
    'text/plain',
    JSON.stringify({ email: 'x', meta: pastPrefix({ note: 'n' }) }),
  )
  assert.equal(cleanTwin.sendable, true, cleanTwin.reason)
})

test('n11 duplicate key: a repeated form or JSON token key never folds last-wins into token absence', () => {
  for (const body of ['email=x&_csrf=tok&_csrf=', 'email=x&_csrf=&_csrf=tok']) {
    const v = csrfVerdict(FORM, body)
    assert.equal(v.sendable, false, body)
    assert.equal(v.confirmed, false, body)
  }
  const dupJson = csrfVerdict('text/plain', '{"email":"x","_csrf":"tok","_csrf":""}')
  assert.equal(dupJson.sendable, false)
  assert.match(dupJson.reason, /not read whole/)
  assert.equal(dupJson.confirmed, false)
})

test('n10 / n11 credit diff: a hidden second difference or repeated key never reads as one differing parameter', () => {
  const clean = diffRequestParams(
    entry('c', '/s?p=A', { requestJson: { list: pastPrefix(1) } }),
    entry('p', '/s?p=B', { requestJson: { list: pastPrefix(1) } }),
  )
  assert.deepEqual(clean.differingKeys, ['p'])
  const hidden = diffRequestParams(
    entry('c', '/s?p=A', { requestJson: { list: pastPrefix(1) } }),
    entry('p', '/s?p=B', { requestJson: { list: pastPrefix(2) } }),
  )
  assert.deepEqual(hidden.differingKeys, ['body:list[18]', 'p'])
  const deepHidden = diffRequestParams(
    entry('c', '/s?p=A', { requestJson: nested(6, { v: '1' }) }),
    entry('p', '/s?p=B', { requestJson: nested(6, { v: '2' }) }),
  )
  assert.equal(deepHidden.differingKeys.length, 2)
  // Server reads the first `q`: the probe differs from the control in `p` AND `q`.
  const dupQuery = diffRequestParams(entry('c', '/s?p=A&q=1'), entry('p', '/s?p=B&q=2&q=1'))
  assert.ok(dupQuery.differingKeys.length >= 2, dupQuery.differingKeys.join(','))
  const dupJson = diffRequestParams(
    entry('c', '/s?p=A', { requestBody: '{"q":"1"}' }),
    entry('p', '/s?p=B', { requestBody: '{"q":"2","q":"1"}' }),
  )
  assert.ok(dupJson.differingKeys.length >= 2, dupJson.differingKeys.join(','))
  const pastCeiling = diffRequestParams(
    entry('c', '/s?p=A', { requestJson: nested(DEPTH_PAST_CEILING, { v: '1' }) }),
    entry('p', '/s?p=B', { requestJson: nested(DEPTH_PAST_CEILING, { v: '1' }) }),
  )
  assert.ok(pastCeiling.differingKeys.length >= 2, 'an unreadable plane binds nothing')
  // Arm identity (timing / evaluated-expression binding) sees the hidden field too.
  const [ci, pi] = [
    timingArmIdentityOf(entry('c', '/s?p=A', { requestJson: { list: pastPrefix(1) } }), 'p'),
    timingArmIdentityOf(entry('p', '/s?p=B', { requestJson: { list: pastPrefix(2) } }), 'p'),
  ]
  assert.notEqual(ci.bodyShape, pi.bodyShape)
})

test('n13 control binding: the diff binds the recorded wire body, never a folded requestJson', () => {
  const folded = { a: '1' }
  const unbound = diffRequestParams(
    entry('c', '/s?p=A', { requestJson: folded, requestBody: 'a=1&mode=safe' }),
    entry('p', '/s?p=B', { requestJson: folded, requestBody: 'a=1&mode=unsafe' }),
  )
  assert.deepEqual(unbound.differingKeys, ['body:mode', 'p'])
  const bound = diffRequestParams(
    entry('c', '/s?p=A', { requestJson: folded, requestBody: 'a=1&mode=safe' }),
    entry('p', '/s?p=B', { requestJson: folded, requestBody: 'a=1&mode=safe' }),
  )
  assert.deepEqual(bound.differingKeys, ['p'])
})

const write = (id: string, o: Partial<ImpactStep> = {}): ImpactStep =>
  step({
    id,
    arm: 'probe',
    method: 'POST',
    route: '/api/items/1',
    pathAndQuery: '/api/items/1',
    ...o,
  })

test('n4 fail-open: an anchor with no host placement never defaults the cited window to clean', () => {
  const [b1, b2, cited] = [step({ id: 'b1' }), step({ id: 'b2' }), step({ id: 'ext' })]
  const open = checkCitedWindowCompleteness({
    citedSteps: [b1, cited],
    allTranscriptSteps: [b1, write('u'), b2],
  })
  assert.deepEqual(open, { complete: false, uncitedMutatingIds: ['u'] })
  // Clean twin: both anchors placed (transcript order) and the uncited write after the window.
  const placed = checkCitedWindowCompleteness({
    citedSteps: [b1, b2],
    allTranscriptSteps: [b1, b2, write('u')],
  })
  assert.deepEqual(placed, { complete: true, uncitedMutatingIds: [] })
})

test('n5 confounder: a mixed transcript places every step in one domain, exempting no straddling write', () => {
  const [a1, a2] = [step({ id: 'a1', seq: 100 }), step({ id: 'a2', seq: 105 })]
  const mixed = checkCitedWindowCompleteness({
    citedSteps: [a1, a2],
    allTranscriptSteps: [a1, write('u'), a2],
  })
  assert.deepEqual(mixed, { complete: false, uncitedMutatingIds: ['u'] })
  // Clean twin: fully sequenced transcript, the uncited write completed after the window closed.
  const seqd = checkCitedWindowCompleteness({
    citedSteps: [a1, a2],
    allTranscriptSteps: [a1, a2, write('u', { seq: 106 })],
  })
  assert.deepEqual(seqd, { complete: true, uncitedMutatingIds: [] })
})

test('R3-05 review: forged unread markers, empty raw body, cross-domain and copy-placed windows', () => {
  // D1: a probe that spells the control's marker keys in its own query never re-binds a not-read-whole control.
  const forged = diffRequestParams(
    entry('c', '/s?p=A&q=1&q=2'),
    entry('p', '/s?p=B&q=2&%00unread=c&%00unread%23=c'),
  )
  assert.ok(forged.differingKeys.length >= 2, forged.differingKeys.join(','))
  const proto = diffRequestParams(entry('c', '/s?p=A'), entry('p', '/s?p=B&__proto__=x'))
  assert.deepEqual(proto.differingKeys, ['__proto__', 'p'])
  // D3: an empty raw body beside a folded record carrying the token is unreadable, never token-less.
  const log = csrfLog(FORM, 'email=new%40acme.example')
  const prb = log.toImpactStep('prb', { arm: 'probe' })!
  const shadowed = { ...prb, requestBody: '', requestJson: { email: 'x', _csrf: 'tok' } }
  assert.equal(isCrossSiteSendableCsrfRequest(shadowed, ORIGIN).sendable, false)
  // D2a: own seq places x inside (1, 100) while transcript order places it after: inside either domain confounds.
  const [a1, a2] = [step({ id: 'a1', seq: 1 }), step({ id: 'a2', seq: 100 })]
  const crossDomain = checkCitedWindowCompleteness({
    citedSteps: [a1, a2],
    allTranscriptSteps: [a1, a2, write('u'), write('x', { seq: 50 })],
  })
  assert.deepEqual(crossDomain, { complete: false, uncitedMutatingIds: ['u', 'x'] })
  // D2b: a cited copy without seq is placed by its transcript copy's seq.
  const [tA, tX, tB] = [
    step({ id: 'A', seq: 1 }),
    write('X', { seq: 5 }),
    step({ id: 'B', seq: 9 }),
  ]
  const copy = checkCitedWindowCompleteness({
    citedSteps: [step({ id: 'A', startedAt: 0, endedAt: 1 }), tB],
    allTranscriptSteps: [tA, tX, tB],
  })
  assert.deepEqual(copy, { complete: false, uncitedMutatingIds: ['X'] })
  // n4: two timed anchors plus one unplaced anchor leave the window unknown; a write past the timed span is not exempt.
  const timed = checkCitedWindowCompleteness({
    citedSteps: [
      step({ id: 't1', startedAt: 0, endedAt: 1 }),
      step({ id: 't2', startedAt: 9, endedAt: 10 }),
      step({ id: 't3' }),
    ],
    allTranscriptSteps: [write('w', { startedAt: 15, endedAt: 16 })],
  })
  assert.deepEqual(timed, { complete: false, uncitedMutatingIds: ['w'] })
})

test('R3-05 review: an own-seq cited write the transcript cannot place is never the probe twin (BH73)', () => {
  const peer: ActorIdentity = { ...member, handle: 'member_c' }
  const ONE = '/api/orders/ord_11111111'
  const st = (id: string, o: Partial<ImpactStep>): ImpactStep =>
    step({ id, route: ONE, pathAndQuery: ONE, ...o })
  const [denied, before, prb, other, after] = [
    st('peer', { method: 'PATCH', actor: peer, status: 403, requestJson: { status: 'shipped' } }),
    st('before', { seq: 2, json: { id: 'ord_11111111', status: 'pending' } }),
    st('prb', { seq: 3, arm: 'probe', method: 'PATCH', requestJson: { status: 'shipped' } }),
    st('other', { seq: 4, method: 'PATCH', actor: peer, requestJson: { status: 'shipped' } }),
    st('after', { seq: 5, json: { id: 'ord_11111111', status: 'shipped' } }),
  ]
  // QA-7D9F4030B (n8): the peer minted the order, so its refusal is a boundary on a foreign object.
  const mint = st('mint', { seq: 1, arm: 'setup', method: 'POST', actor: peer, status: 201 })
  const minted = { ...mint, pathAndQuery: '/api/orders', json: { id: 'ord_11111111' } }
  const bl = (steps: ImpactStep[], allTranscriptSteps: ImpactStep[]) =>
    assessBusinessLogicImpact({
      impactClass: 'business_logic',
      steps: [minted, ...steps],
      allTranscriptSteps: [minted, ...allTranscriptSteps],
    })
  // Mixed transcript (the denied control has no seq) that omits the cited same-route peer write (a non-http op).
  const offTranscript = bl([denied, before, prb, other, after], [denied, before, prb, after])
  assert.equal(offTranscript.satisfied, false, offTranscript.reason)
  assert.match(offTranscript.reason, /confounded/)
  // Clean twin: no peer write inside the window confirms through the boundary exit.
  const clean = bl([denied, before, prb, after], [denied, before, prb, after])
  assert.equal(clean.satisfied, true, clean.reason)
})

test('promoted :958 catalog walk: every row is read; a cut walk leaves the catalog unknown (price echo vetoed)', () => {
  // 40 distinct catalog prices; the probe's price sits at row 35 (pre-S10: 24-value / 32-row prefix stopped first).
  const plans = Array.from({ length: 40 }, (_, i) => ({
    id: `p${i}`,
    price: i === 35 ? 4900 : 100 + i,
  }))
  const catalog = step({
    id: 'cat',
    route: '/api/plans',
    pathAndQuery: '/api/plans',
    json: { plans },
  })
  assert.ok(collectCatalogPrices([catalog])?.includes(4900))
  const deepCatalog = step({ id: 'deep', json: nested(DEPTH_PAST_CEILING, { price: '1' }) })
  assert.equal(collectCatalogPrices([deepCatalog]), null)
  const steps = (field: string, value: string | number, before: string | number): ImpactStep[] => [
    catalog,
    step({ id: 'before', json: { id: 'sub-1', [field]: before } }),
    write('prb', {
      method: 'PATCH',
      route: '/api/subscription',
      pathAndQuery: '/api/subscription',
      requestJson: { [field]: value },
      json: { ok: true },
    }),
    step({ id: 'after', json: { id: 'sub-1', [field]: value } }),
  ]
  const ma = (s: ImpactStep[]) =>
    assessMassAssignmentImpact({
      impactClass: 'mass_assignment',
      steps: s,
      oracleEvents: ['mass_assignment'],
    })
  const catalogEcho = ma(steps('price', 4900, 100))
  assert.equal(catalogEcho.satisfied, false, catalogEcho.reason)
  assert.deepEqual(catalogEcho.evidence.catalogSuppressed, ['price'])
  // Clean twin: a protected non-price field persists past the same full catalog walk.
  const owner = ma(steps('owner_id', 'u2', 'u1'))
  assert.equal(owner.satisfied, true, owner.reason)
})

test('C60-S10 corpus pin is a rejecting FP over both files', () => {
  const c = JSON.parse(
    readFileSync(
      new URL(
        './parity/corpus/r305-c60-s10-receipt-invariant-walk-and-control-fp.json',
        import.meta.url,
      ),
      'utf8',
    ),
  ) as { side: string; expected: { confirmed: boolean }; covers: { files: string[] } }
  assert.equal(c.side, 'fp')
  assert.equal(c.expected.confirmed, false)
  assert.deepEqual(c.covers.files, [
    'src/server/oracle-invariants.ts',
    'src/server/proof-receipt.ts',
  ])
})

test('R3-05 timingArmIdentityOf binds raw wire query/form segments and full JSON/raw body structure', () => {
  // Wire query/form segment aliasing stays distinct.
  for (const [label, cPq, pPq] of [
    ['plus vs %20', '/s?p=A&a=x+y', '/s?p=B&a=x%20y'],
    ['invalid escape U+FFFD', '/s?p=A&a=%FE', '/s?p=B&a=%FF'],
    ['double leading ?', '/s??p=A&a=1', '/s?p=B&a=1'],
    ['bare key vs =', '/s?p=A&flag', '/s?p=B&flag='],
    ['wire segment order', '/s?p=A&a=1&b=2', '/s?p=B&b=2&a=1'],
  ] as const) {
    const ci = timingArmIdentityOf(entry('c', cPq), 'p')
    const pi = timingArmIdentityOf(entry('p', pPq), 'p')
    assert.notEqual(ci.queryShape, pi.queryShape, `${label} must not alias queryShape`)
  }
  assert.equal(
    timingArmIdentityOf(entry('c', '/s?p=A&a=1'), 'p').queryShape,
    timingArmIdentityOf(entry('p', '/s?p=B&a=1'), 'p').queryShape,
  )

  // JSON and raw body structural/type aliasing stays distinct.
  for (const [label, cPq, cBody, pPq, pBody, param] of [
    [
      'extra empty object',
      '/s',
      '{"mode":"A"}',
      '/s',
      '{"mode":"B","full_export":{}}',
      'body:mode',
    ],
    ['extra null key', '/s', '{"mode":"A"}', '/s', '{"mode":"B","full_export":null}', 'body:mode'],
    ['extra empty array', '/s', '{"mode":"A"}', '/s', '{"mode":"B","filters":[]}', 'body:mode'],
    [
      'boolean vs string',
      '/s',
      '{"mode":"A","sync":false}',
      '/s',
      '{"mode":"B","sync":"false"}',
      'body:mode',
    ],
    [
      'number vs string',
      '/s',
      '{"mode":"A","limit":0}',
      '/s',
      '{"mode":"B","limit":"0"}',
      'body:mode',
    ],
    [
      'nested vs dotted key',
      '/s',
      '{"mode":"A","a":{"b":"1"}}',
      '/s',
      '{"mode":"B","a.b":"1"}',
      'body:mode',
    ],
    [
      'array vs bracket key',
      '/s',
      '{"mode":"A","a":["1"]}',
      '/s',
      '{"mode":"B","a[0]":"1"}',
      'body:mode',
    ],
    ['json vs raw text body:$', '/s?mode=A', '{"$":"fast"}', '/s?mode=B', 'fast', 'mode'],
    ['empty body vs json object', '/s?mode=A', '', '/s?mode=B', '{"full_export":{}}', 'mode'],
  ] as const) {
    const ci = timingArmIdentityOf(entry('c', cPq, { requestBody: cBody }), param)
    const pi = timingArmIdentityOf(entry('p', pPq, { requestBody: pBody }), param)
    assert.notEqual(ci.bodyShape, pi.bodyShape, `${label} must not alias bodyShape`)
  }

  // Clean TP twin: identical JSON structure & types (even with null/{}/[] and reordered keys) binds identically.
  const cClean = timingArmIdentityOf(
    entry('c', '/s', { requestBody: '{"mode":"A","limit":10,"opt":null,"extra":{},"arr":[]}' }),
    'body:mode',
  )
  const pClean = timingArmIdentityOf(
    entry('p', '/s', { requestBody: '{"arr":[],"extra":{},"limit":10,"mode":"B","opt":null}' }),
    'body:mode',
  )
  assert.equal(cClean.bodyShape, pClean.bodyShape)
})
