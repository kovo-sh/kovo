/**
 * `missing_authentication` (CWE-306) structural probe vetoes beside the legacy soft-denial regex (<5s, pure).
 *
 * The anonymous 2xx probe is denied (`probe_denied`, attributed by `evidence.probeDeniedBy`) when the shared protocol
 * fold reads it as a non-success, or when its collapsed response structure does not contain the control's (a soft-200
 * sign-in wall in any locale). The legacy regex stays (C70-SIGNOFF a: an empty `errors: []` is no denial). The same fold gates the
 * authenticated sibling-guard witness. Also pins the lifted zero-regex `response-skeleton.ts` leaf.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  assessSoftDenial,
  responseTemplate as oracleResponseTemplate,
  type SoftDenialSample,
} from '../src/server/kernel/oracles/intra-tenant-rbac-soft-denial.ts'
import {
  decodeResponse,
  responseTemplate,
  structureContained,
} from '../src/server/kernel/support/response-skeleton.ts'
import { verifyReceipt, type ScriptProofExchange } from '../src/server/proof-receipt.ts'
import { buildAgentScriptReceipt } from './helpers/agent-script-receipt.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
const ORIGIN = 'https://app.example.invalid'
const UPLOAD = '/api/files/upload-pdf'
const SIBLING = '/api/files/presigned-post-url'
const BEARER = 'Bearer tok-alice-0123456789'

type Ex = ScriptProofExchange
let seq = 0
const ex = (o: Partial<Ex> & Pick<Ex, 'exchangeId' | 'status'>): Ex => ({
  method: 'POST',
  pathAndQuery: UPLOAD,
  origin: ORIGIN,
  personaHandle: null,
  actorRoleLabel: null,
  seq: ++seq,
  ...o,
})
const owner = (id: string, status: number, body: string, extra: Partial<Ex> = {}): Ex =>
  ex({
    exchangeId: id,
    status,
    body,
    personaHandle: 'alice',
    actorRoleLabel: 'owner (acme)',
    ambientAuth: 'bearer',
    requestHeaders: { authorization: BEARER },
    ...extra,
  })
const anon = (id: string, status: number, body: string, extra: Partial<Ex> = {}): Ex =>
  ex({
    exchangeId: id,
    status,
    body,
    requestHeaders: { 'content-type': 'application/json' },
    ...extra,
  })
const guard = (): Ex => anon('ex-guard', 401, '{"error":"Unauthorized"}', { pathAndQuery: SIBLING })
const witness = (body = '{"url":"https://s.example.invalid/u"}'): Ex =>
  owner('ex-guard-authed', 200, body, {
    pathAndQuery: SIBLING,
    requestHeaders: { 'content-type': 'application/json', authorization: BEARER },
    wireCredentialProvenance: {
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
    },
  })

function verdict(exchanges: Ex[]) {
  const built = buildAgentScriptReceipt({
    origin: ORIGIN,
    title: 'Unauthenticated document upload (CWE-306)',
    exchanges,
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
/** Guarded namespace + witness + control, with the given anonymous probe response. */
const run = (ctlBody: string, prbStatus: number, prbBody: string, extra: Partial<Ex> = {}) =>
  verdict([
    guard(),
    witness(),
    owner('ex-ctl', 200, ctlBody, extra),
    anon('ex-prb', prbStatus, prbBody, extra),
  ])
const denied = (v: ReturnType<typeof verdict>, by: string): void => {
  assert.equal(v.confirmed, false, v.reason)
  assert.equal(v.evidence?.rejectedBy, 'probe_denied', v.reason)
  assert.equal(v.evidence?.probeDeniedBy, by, v.reason)
}

const DOC_1 = '{"id":"doc_1","type":"BYTES_64","data":"JVBERi0xLjcKJcfs"}'
const DOC_2 = '{"id":"doc_2","type":"BYTES_64","data":"JVBERi0xLjcKJcfs"}'

describe('missing_authentication structural probe vetoes', () => {
  test('a probe structure containing the control confirms; a control object the probe nulls is denied', () => {
    assert.equal(run(DOC_1, 200, DOC_2).confirmed, true)
    const richer =
      '{"id":"doc_2","type":"BYTES_64","data":"JVBERi0xLjcKJcfs","owner":null,"tags":["a","b"]}'
    const v = run(
      '{"id":"doc_1","type":"BYTES_64","data":"x","owner":{"id":"u_1"},"tags":[]}',
      200,
      richer,
    )
    assert.equal(v.confirmed, false, 'a control object collapsed to probe null is not contained')
    assert.equal(v.evidence?.probeDeniedBy, 'skeleton')
    assert.equal(run('{"id":"doc_1","type":"BYTES_64","owner":null}', 200, richer).confirmed, true)
  })

  test('localized soft-200 JSON sign-in wall minting its own id is denied by skeleton', () => {
    const wall =
      '{"id":"chl_c02e44b9","nachricht":"Anmeldelink gesendet","gueltigBis":"2026-12-13T10:15:00Z"}'
    denied(run(DOC_1, 200, wall), 'skeleton')
  })

  test('passwordless markup sign-in wall is denied by skeleton (JSON control is never contained in markup)', () => {
    denied(
      run(
        DOC_1,
        200,
        '<html><body><p>Bitte melden Sie sich an</p><a href="/x">Weiter</a></body></html>',
      ),
      'skeleton',
    )
  })

  test('top-level ok:false / success:false envelopes around a nested id are denied by the fold', () => {
    denied(
      run(
        '{"ok":true,"result":{"id":"doc_1","type":"BYTES_64"}}',
        200,
        '{"ok":false,"result":{"id":"doc_2","type":"BYTES_64"}}',
      ),
      'fold',
    )
    denied(
      run('{"success":true,"data":{"id":"doc_1"}}', 200, '{"success":false,"data":{"id":"doc_2"}}'),
      'fold',
    )
  })

  test('GraphQL partial errors beside data are denied by the fold', () => {
    const body = JSON.stringify({
      query: 'mutation C($t: String!) { create: createDocument(title: $t) { id } }',
      variables: { t: 'x' },
    })
    const gql = { pathAndQuery: '/api/files/graphql', requestBody: body }
    denied(
      run(
        '{"data":{"create":{"id":"doc_1"}}}',
        200,
        '{"data":{"create":{"id":"doc_2"}},"errors":[{"message":"no","path":["create"],"extensions":{"code":"UNAUTHENTICATED"}}]}',
        gql,
      ),
      'fold',
    )
  })

  test('status and legacy attribution are kept (C70-SIGNOFF a: only a non-empty errors list denies)', () => {
    denied(run(DOC_1, 401, '{"error":"Unauthorized"}'), 'status')
    assert.equal(
      run(DOC_1, 200, '{"id":"doc_2","type":"BYTES_64","data":"JVBERi0xLjcKJcfs","errors":[]}')
        .confirmed,
      true,
    )
    denied(
      run(DOC_1, 200, '{"id":"doc_2","type":"BYTES_64","data":"x","errors":[{"message":"no"}]}'),
      'soft_denied_legacy',
    )
  })

  test('an ok:false authenticated witness never proves the sibling guard auth-dependent', () => {
    const v = verdict([
      guard(),
      witness('{"ok":false,"url":"https://s.example.invalid/u"}'),
      owner('ex-ctl', 200, DOC_1),
      anon('ex-prb', 200, DOC_2),
    ])
    assert.equal(v.confirmed, false)
    assert.equal(v.evidence?.rejectedBy, 'missing_non_public_premise')
  })

  test('R3-05: array-wrapped localized walls and empty probe arrays are denied by skeleton (clean twin confirms)', () => {
    const arrDoc1 = `[{"id":"doc_1","type":"BYTES_64","data":"JVBERi0xLjcK"}]`
    const arrDoc2 = `[{"id":"doc_2","type":"BYTES_64","data":"JVBERi0xLjcK"}]`
    const arrWall = `[{"id":"chl_c02e44b9","nachricht":"Anmeldelink gesendet","gueltigBis":"2026-12-13T10:15:00Z"}]`
    denied(run(arrDoc1, 200, arrWall), 'skeleton')
    assert.equal(run(arrDoc1, 200, arrDoc2).confirmed, true)
    denied(run(`{"items":${arrDoc1}}`, 200, `{"items":${arrWall}}`), 'skeleton')
    denied(
      run(
        '{"id":"doc_1","files":[{"name":"contract.pdf","bytes":1024}]}',
        200,
        '{"id":"chl_1","files":[]}',
      ),
      'skeleton',
    )
  })

  test('R3-05: a soft-denied ok:false authenticated control never confirms missing_authentication', () => {
    const v = run(
      '{"ok":false,"result":{"id":"err_1","type":"BYTES_64"}}',
      200,
      '{"ok":true,"result":{"id":"doc_2","type":"BYTES_64"}}',
    )
    assert.equal(v.confirmed, false)
    assert.equal(v.evidence?.rejectedBy, 'control_not_authenticated')
  })
})

describe('response-skeleton leaf', () => {
  test('the oracle re-exports the one leaf template and JSON containment is directional', () => {
    assert.equal(oracleResponseTemplate, responseTemplate)
    assert.equal(responseTemplate('', { a: 1, b: [{ c: 'x' }] }), 'j:{"a":n,"b":[{"c":s}]}')
    const small = decodeResponse('', { id: 'a', owner: null })!,
      big = decodeResponse('', { id: 'b', owner: { id: 'u' }, extra: true })!
    assert.equal(structureContained(small, big), true)
    assert.equal(structureContained(big, small), false)
    const markup = decodeResponse('<p>hi</p>', undefined)!
    assert.equal(structureContained(small, markup), false)
    assert.equal(decodeResponse('   ', undefined), null)
    // R3-05: array element paths are checked even when collapsed collection structures match (monotonic).
    const ctlArr = decodeResponse('', { items: [{ id: '1', type: 'PDF' }] })!
    const wallArr = decodeResponse('', { items: [{ id: '2', nachricht: 'Anmelden' }] })!
    const wallArrExtra = decodeResponse('', {
      items: [{ id: '2', nachricht: 'Anmelden' }],
      extra: 1,
    })!
    const emptyArr = decodeResponse('', { items: [] })!
    assert.equal(structureContained(ctlArr, wallArr), false)
    assert.equal(structureContained(ctlArr, wallArrExtra), false)
    assert.equal(structureContained(ctlArr, emptyArr), false)
    assert.equal(structureContained(emptyArr, ctlArr), true)
  })

  test('R3-05: intra-tenant-rbac soft-denial keeps collapsed-collection fail-closed veto', () => {
    let sSeq = 0
    const mk = (who: 'owner' | 'member', path: string, res: unknown): SoftDenialSample => ({
      principal: who,
      outranks: who === 'owner',
      ok2xx: true,
      substantive: true,
      exchange: {
        exchangeId: `r305s${++sSeq}`,
        seq: sSeq,
        origin: ORIGIN,
        method: 'GET',
        pathAndQuery: path,
        status: 200,
        responseBody: JSON.stringify(res),
        responseJson: res,
      },
    })
    const first = mk('member', '/api/projects', { items: [{ code: 'PUB', label: 'A' }], total: 1 })
    const v = assessSoftDenial(first.exchange.exchangeId, [
      mk('owner', '/api/projects', { items: [{ id: 'p_9', title: 'Roadmap' }], total: 1 }),
      first,
      mk('owner', '/api/teams', { items: [{ id: 't_7', title: 'Core' }], total: 1 }),
      mk('member', '/api/teams', { items: [{ code: 'PUB', label: 'B' }], total: 1 }),
      mk('member', '/api/me', { id: 'u_m', email: 'm@example.invalid' }),
    ])
    assert.deepEqual(v, { ok: false, code: 'soft_denial_owner_structure_shared' })
  })
})
