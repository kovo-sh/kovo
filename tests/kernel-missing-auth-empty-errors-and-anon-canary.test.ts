// @kernel
/**
 * C70-SIGNOFF a + c: `missing_authentication` (CWE-306) empty error envelopes and the 2xx canary readback (<5s, pure).
 *
 * a: an empty `errors: []` beside accepted data is not a soft denial; any non-empty error list still denies.
 * c: a 2xx anonymous probe with no distinct minted id persists when a fresh host canary only it sent is absent from a
 * pre-probe authenticated GET of its own route and returned by a strictly later one of the same target. A pre-existing,
 * reflected-only, planted, unsealed (truncated baseline), concurrent or off-namespace readback rejects fail closed.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { verifyReceipt, type ScriptProofExchange } from '../src/server/proof-receipt.ts'
import { buildAgentScriptReceipt } from './helpers/agent-script-receipt.ts'
import { withRefusedVisitorReads } from './helpers/refused-visitor-reads.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
const ORIGIN = 'https://notes.example.invalid'
const ROUTE = '/api/workspace/notes'
const SIBLING = '/api/workspace/export'
const BEARER = 'Bearer tok-alice-0123456789'
const CANARY = 'kovo_tc_5c1e9a7b3d2f48e6a0c4b8d1f7e3a9c2'
const JSON_CT = { 'content-type': 'application/json' }

type Ex = ScriptProofExchange
let seq = 0
const ex = (o: Partial<Ex> & Pick<Ex, 'exchangeId' | 'status'>): Ex => ({
  method: 'POST',
  pathAndQuery: ROUTE,
  origin: ORIGIN,
  personaHandle: null,
  actorRoleLabel: null,
  seq: ++seq,
  ...o,
})
const WIRE: NonNullable<Ex['wireCredentialProvenance']> = {
  authenticated: true,
  source: 'persona_vault',
  sources: ['persona_vault'],
  personaHandle: 'alice',
  session: null,
  headerNames: ['authorization'],
  cookieNames: [],
  vaultCookieNames: [],
  jarCookieNames: [],
  vaultHeaderNames: ['authorization'],
  callerAuthHeaderNames: [],
  authMutated: false,
}
const owner = (id: string, status: number, body: string, extra: Partial<Ex> = {}): Ex =>
  ex({
    exchangeId: id,
    status,
    body,
    personaHandle: 'alice',
    actorRoleLabel: 'owner (acme)',
    ambientAuth: 'bearer',
    requestHeaders: { ...JSON_CT, authorization: BEARER },
    responseHeaders: JSON_CT,
    ...extra,
  })
const anon = (id: string, status: number, body: string, extra: Partial<Ex> = {}): Ex =>
  ex({
    exchangeId: id,
    status,
    body,
    requestHeaders: JSON_CT,
    responseHeaders: JSON_CT,
    ...extra,
  })
const guardPair = (): Ex[] => [
  anon('ex-guard', 401, '{"error":"Unauthorized"}', { pathAndQuery: SIBLING }),
  owner('ex-guard-authed', 200, '{"url":"https://s.example.invalid/u"}', {
    pathAndQuery: SIBLING,
    wireCredentialProvenance: WIRE,
  }),
]
const read = (id: string, body: string, extra: Partial<Ex> = {}): Ex =>
  owner(id, 200, body, { method: 'GET', ...extra })

function verdict(exchanges: Ex[]) {
  const built = buildAgentScriptReceipt({
    origin: ORIGIN,
    title: 'Unauthenticated note create (CWE-306)',
    exchanges: withRefusedVisitorReads(exchanges),
    claims: [
      {
        kind: 'boundary',
        boundaryClass: 'auth',
        vulnClass: 'missing_authentication',
        controlExchangeId: 'ex-ctl',
        probeExchangeId: 'ex-prb',
        expectControlDenied: false,
      },
    ],
  })
  assert.ok(built, 'a missing_authentication boundary claim must build a ProofReceipt')
  return verifyReceipt(built.receipt, built.transcript)
}
const rejected = (v: ReturnType<typeof verdict>, code: string): void => {
  assert.equal(v.confirmed, false, v.reason)
  assert.equal(v.evidence?.rejectedBy, code, v.reason)
}

describe('C70-SIGNOFF a: empty error envelopes', () => {
  const run = (ctl: string, prb: string) =>
    verdict([...guardPair(), owner('ex-ctl', 200, ctl), anon('ex-prb', 200, prb)])

  test('{ data: { id }, errors: [] } beside accepted data confirms (REST and data envelopes)', () => {
    const v = run('{"data":{"id":"note_1"},"errors":[]}', '{"data":{"id":"note_2"},"errors":[]}')
    assert.equal(v.confirmed, true, v.reason)
    assert.equal(v.evidence?.mintedIdKey, 'data.id')
    assert.equal(run('{"id":"note_1"}', '{"id":"note_2","errors":[]}').confirmed, true)
  })

  test('{ data: null, errors: [{ message }] } and any non-empty error member still reject', () => {
    rejected(
      run('{"data":{"id":"note_1"},"errors":[]}', '{"data":null,"errors":[{"message":"denied"}]}'),
      'probe_denied',
    )
    rejected(
      run('{"id":"note_1"}', '{"id":"note_2","errors":[{"message":"denied"}]}'),
      'probe_denied',
    )
    rejected(run('{"id":"note_1"}', '{"id":"note_2","error":"denied"}'), 'probe_denied')
    rejected(run('{"id":"note_1"}', '{"id":"note_2","error":{"code":1}}'), 'probe_denied')
  })
})

describe('C70-SIGNOFF c: authenticated readback of the anonymous canary (rule 4)', () => {
  const OK = '{"ok":true}'
  const control = (): Ex => owner('ex-ctl', 200, OK, { requestBody: '{"title":"owner-note"}' })
  const probe = (body = OK, sent = `{"title":"${CANARY}"}`): Ex =>
    anon('ex-prb', 200, body, { requestBody: sent })
  const BEFORE = '{"items":[{"title":"owner-note"}]}'
  const AFTER = `{"items":[{"title":"owner-note"},{"title":"${CANARY}"}]}`

  test('fresh canary absent from the pre-probe baseline and present in the later readback confirms', () => {
    const v = verdict([
      ...guardPair(),
      read('ex-before', BEFORE),
      control(),
      probe(),
      read('ex-after', AFTER),
    ])
    assert.equal(v.confirmed, true, v.reason)
    assert.equal(v.evidence?.canaryBeforeReadExchangeId, 'ex-before')
    assert.equal(v.evidence?.canaryAfterReadExchangeId, 'ex-after')
    // R3-05: a descendant read (the route's own activity / audit log echoing a refused attempt) never counts.
    const item = { pathAndQuery: `${ROUTE}/activity` }
    rejected(
      verdict([
        ...guardPair(),
        read('ex-before', BEFORE, item),
        control(),
        probe(),
        read('ex-after', AFTER, item),
      ]),
      'no_persisted_resource',
    )
  })

  test('pre-existing canary (already returned before the probe) rejects', () => {
    rejected(
      verdict([
        ...guardPair(),
        read('ex-before', AFTER),
        control(),
        probe(),
        read('ex-after', AFTER),
      ]),
      'no_persisted_resource',
    )
  })

  test('reflected-only canary (echoed by the probe, never read back) rejects', () => {
    rejected(
      verdict([
        ...guardPair(),
        read('ex-before', BEFORE),
        control(),
        probe(`{"ok":true,"title":"${CANARY}"}`),
        read('ex-after', BEFORE),
      ]),
      'no_persisted_resource',
    )
  })

  test('no pre-probe baseline, a planted canary, or a readback of another namespace rejects', () => {
    rejected(
      verdict([...guardPair(), control(), probe(), read('ex-after', AFTER)]),
      'no_persisted_resource',
    )
    rejected(
      verdict([
        ...guardPair(),
        read('ex-before', BEFORE),
        owner('ex-ctl', 200, OK, { requestBody: `{"title":"${CANARY}"}` }),
        probe(),
        read('ex-after', AFTER),
      ]),
      'no_persisted_resource',
    )
    const audit = { pathAndQuery: '/api/audit' }
    rejected(
      verdict([
        ...guardPair(),
        read('ex-before', BEFORE, audit),
        control(),
        probe(),
        read('ex-after', AFTER, audit),
      ]),
      'no_persisted_resource',
    )
  })

  test('concurrent readback (in flight while the probe was) rejects; a strictly later one confirms', () => {
    const span = (startedAt: number, endedAt: number): Partial<Ex> => ({ startedAt, endedAt })
    const at =
      (extra: Partial<Ex>) =>
      (e: Ex): Ex => ({ ...e, ...extra })
    const run = (afterSpan: Partial<Ex>) =>
      verdict([
        ...guardPair().map(at(span(100, 110))),
        at(span(200, 210))(read('ex-before', BEFORE)),
        at(span(300, 310))(control()),
        at(span(400, 450))(probe()),
        at(afterSpan)(read('ex-after', AFTER)),
      ])
    assert.equal(run(span(500, 510)).confirmed, true)
    rejected(run(span(440, 520)), 'no_persisted_resource')
    rejected(run(span(450, 520)), 'no_persisted_resource')
  })

  // c60-967d3f645a / c60-62375a63a5: a broker-cut baseline is `unread`, so it may hold an unseen minted credential and
  // the probe-anonymity veto rejects before the absence check (still never confirms).
  test('a capture-truncated (unsealed) baseline proves no absence and rejects', () => {
    rejected(
      verdict([
        ...guardPair(),
        read('ex-before', BEFORE, { responseHeaders: { ...JSON_CT, 'x-kovo-truncated': '1' } }),
        control(),
        probe(),
        read('ex-after', AFTER),
      ]),
      'probe_not_anonymous',
    )
  })
})
