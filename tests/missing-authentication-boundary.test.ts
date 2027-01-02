/**
 * `missing_authentication` (CWE-306) auth-state differential, class-level guard (<5s, loopback only).
 *
 * Covers the four compounding gaps that kept every CWE-306 `prove_access_boundary` proof from confirming: the
 * handler's label routing, the claim-layer boundary arm, the `boundaryPassed` aggregate, and the receipt builder /
 * verifier (`receipt_unbuildable`). It also pins the fail-closed rules: probe denial, anonymity, mutating method,
 * credential lifecycle, freshly minted persisted id, sibling-guard non-public premise, and publicness.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { assessMissingAuthenticationDifferential } from '../src/server/kernel/causal/anon-create-entitlement.ts'
import {
  receiptRuleFor,
  verifyReceipt,
  type ScriptProofExchange,
} from '../src/server/proof-receipt.ts'
import { buildAgentScriptReceipt } from './helpers/agent-script-receipt.ts'
import { anonymousCreateVerdict } from './helpers/anonymous-create-verdict.ts'
import { resolveOracleRoute } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import { asJson, repeatsJsonKey } from '../src/server/kernel/support/json-leaves.ts'
import {
  withRefusedVisitorEntries,
  withRefusedVisitorReads,
} from './helpers/refused-visitor-reads.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
/** Mirrors the host projection: a JSON response body decodes to `json` unless a key repeats (no single reading). */
const hostJson = (body: string): { json?: unknown } => {
  const json = repeatsJsonKey(body) ? undefined : asJson(body)
  return json === undefined ? {} : { json }
}
const ORIGIN = 'https://app.example.invalid'
const UPLOAD = '/api/files/upload-pdf'
const SIBLING = '/api/files/presigned-post-url'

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
    requestHeaders: { authorization: 'Bearer tok-alice-0123456789' },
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
/** Broker-observed persona-vault wire provenance (names only) on an authenticated exchange. */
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
/** Authenticated 2xx replay of a guard's exact request: the sibling denial is auth-dependent. */
const witness = (extra: Partial<Ex> = {}): Ex =>
  owner('ex-guard-authed', 200, '{"url":"https://s.example.invalid/u"}', {
    pathAndQuery: SIBLING,
    requestHeaders: {
      'content-type': 'application/json',
      authorization: 'Bearer tok-alice-0123456789',
    },
    wireCredentialProvenance: WIRE,
    ...extra,
  })
/** The witness replaying `g`'s exact request (method, path, origin) with host-attested credentials. */
const mirror = (g: Ex): Ex =>
  witness({ method: g.method, pathAndQuery: g.pathAndQuery, origin: g.origin })

const verdict = (exchanges: Ex[]) => anonymousCreateVerdict(withRefusedVisitorReads(exchanges))

/** The `auth_bypass` label still settles on the receipt rule, so its one case stays on `verifyReceipt`. */
function authBypassReceiptVerdict(exchanges: Ex[]) {
  const built = buildAgentScriptReceipt({
    origin: ORIGIN,
    title: 'Unauthenticated document upload (CWE-306)',
    exchanges: withRefusedVisitorReads(exchanges),
    claims: [
      {
        kind: 'boundary',
        boundaryClass: 'auth',
        vulnClass: 'auth_bypass',
        controlExchangeId: 'ex-ctl',
        probeExchangeId: 'ex-prb',
        expectControlDenied: false,
      },
    ],
  })
  assert.ok(built, 'an auth_bypass boundary claim must build a ProofReceipt')
  return verifyReceipt(built.receipt, built.transcript)
}

const DOC_1 = '{"id":"doc_1","type":"BYTES_64","data":"JVBERi0xLjcKJcfs"}'
const DOC_2 = '{"id":"doc_2","type":"BYTES_64","data":"JVBERi0xLjcKJcfs"}'

describe('missing_authentication receipt (CWE-306 auth-state differential)', () => {
  test('label routes to the auth rule without a denied-control requirement', () => {
    assert.equal(receiptRuleFor('missing_authentication').rule, 'auth_bypass')
    // Scans route the name to its own settlement, never to a receipt rule.
    assert.equal(resolveOracleRoute('missing_authentication')?.settlement, 'missing_authentication')
  })

  test('vulnerable twin: owner + anonymous upload both persist distinct ids under a guarded namespace -> CONFIRMED', () => {
    const v = verdict([guard(), witness(), owner('ex-ctl', 200, DOC_1), anon('ex-prb', 200, DOC_2)])
    assert.equal(v.confirmed, true, v.reason)
    assert.equal(v.evidence.oracle, 'missing_authentication')
    assert.equal(v.evidence?.mintedIdKey, 'id')
    assert.equal(v.evidence?.siblingGuardExchangeId, 'ex-guard')
    assert.equal(v.rejectedBy, null)
  })

  test('C101 M3: a PUT / PATCH / DELETE passing every create rule confirms only through the causal arm', () => {
    for (const method of ['PUT', 'PATCH', 'DELETE']) {
      const g = anon('ex-guard', 401, '{"error":"Unauthorized"}', { method, pathAndQuery: SIBLING })
      const v = verdict([
        g,
        mirror(g),
        owner('ex-ctl', 200, DOC_1, { method }),
        anon('ex-prb', 200, DOC_2, { method }),
      ])
      assert.equal(v.confirmed, false, method)
      assert.equal(v.evidence?.rejectedBy, 'existing_entity_mutation', method)
    }
  })

  test('clean twin: anonymous upload denied 401 -> REJECTED on probe denial (not a dead verifier)', () => {
    const v = verdict([
      guard(),
      owner('ex-ctl', 200, DOC_1),
      anon('ex-prb', 401, '{"error":"Unauthorized"}'),
    ])
    assert.equal(v.confirmed, false)
    assert.equal(v.evidence?.rejectedBy, 'probe_denied')
    assert.equal(v.rejectedBy, 'probe_denied')
  })

  test('2xx with an error-only envelope is a probe denial', () => {
    const v = verdict([
      guard(),
      owner('ex-ctl', 200, DOC_1),
      anon('ex-prb', 200, '{"error":"Unauthorized"}'),
    ])
    assert.equal(v.evidence?.rejectedBy, 'probe_denied')
  })

  test('public login: anonymous credential submission minting a session -> REJECTED', () => {
    const login = {
      pathAndQuery: '/api/auth/login',
      requestBody: '{"email":"a@acme.example","password":"hunter2-pass"}',
    }
    const v = verdict([
      anon('ex-guard', 401, '{"error":"Unauthorized"}', {
        pathAndQuery: '/api/auth/change-password',
      }),
      owner('ex-ctl', 200, '{"id":"usr_1","token":"eyJhbGciOiJIUzI1NiJ9.a.b"}', login),
      anon('ex-prb', 200, '{"id":"usr_2","token":"eyJhbGciOiJIUzI1NiJ9.c.d"}', login),
    ])
    assert.equal(v.confirmed, false)
    assert.equal(v.evidence?.rejectedBy, 'credential_lifecycle')
  })

  test('public contact form with minted ids but no guarded sibling namespace -> REJECTED', () => {
    const contact = { pathAndQuery: '/api/contact' }
    const v = verdict([
      owner('ex-ctl', 200, '{"id":"msg_1","status":"received"}', contact),
      anon('ex-prb', 200, '{"id":"msg_2","status":"received"}', contact),
    ])
    assert.equal(v.confirmed, false)
    assert.equal(v.evidence?.rejectedBy, 'missing_non_public_premise')
  })

  test('public GET /health -> REJECTED (non-mutating)', () => {
    const health = { method: 'GET', pathAndQuery: '/health' }
    const v = verdict([
      owner('ex-ctl', 200, '{"status":"ok"}', health),
      anon('ex-prb', 200, '{"status":"ok"}', health),
    ])
    assert.equal(v.confirmed, false)
    assert.equal(v.evidence?.rejectedBy, 'non_mutating_method')
  })

  test('static {ok:true} echo with no minted resource id -> REJECTED', () => {
    const items = { pathAndQuery: '/api/items/create' }
    const v = verdict([
      anon('ex-guard', 401, '{"error":"Unauthorized"}', { pathAndQuery: '/api/items/delete' }),
      owner('ex-ctl', 200, '{"ok":true}', items),
      anon('ex-prb', 200, '{"ok":true}', items),
    ])
    assert.equal(v.confirmed, false)
    assert.equal(v.evidence?.rejectedBy, 'no_persisted_resource')
  })

  test('minted id echoed from the anonymous request or pre-existing in the transcript -> REJECTED', () => {
    const echoed = verdict([
      guard(),
      owner('ex-ctl', 200, DOC_1),
      anon('ex-prb', 200, DOC_2, { requestBody: '{"id":"doc_2"}' }),
    ])
    assert.equal(echoed.evidence?.rejectedBy, 'no_persisted_resource')
    const preExisting = verdict([
      anon('ex-list', 200, '{"items":[{"id":"doc_2"}]}', {
        method: 'GET',
        pathAndQuery: '/api/files',
      }),
      guard(),
      owner('ex-ctl', 200, DOC_1),
      anon('ex-prb', 200, DOC_2),
    ])
    assert.equal(preExisting.evidence?.rejectedBy, 'no_persisted_resource')
  })

  test('4D-09 TP: a document-store create minting distinct bare `_id`s under a guarded namespace -> CONFIRMED', () => {
    const v = verdict([
      guard(),
      witness(),
      owner('ex-ctl', 201, '{"_id":"65a1f0c2e4b0a1b2c3d4e5f1","name":"a.pdf"}'),
      anon('ex-prb', 201, '{"_id":"65a1f0c2e4b0a1b2c3d4e5f2","name":"a.pdf"}'),
    ])
    assert.equal(v.confirmed, true, v.reason)
    assert.equal(v.evidence?.mintedIdKey, '_id')
  })

  test('4D-09 clean twins: static, null, echoed, prior-seen or unguarded `_id` mints -> REJECTED', () => {
    const doc = (id: string) => `{"_id":${JSON.stringify(id)},"name":"a.pdf"}`
    const CTL = '65a1f0c2e4b0a1b2c3d4e5f1',
      PRB = '65a1f0c2e4b0a1b2c3d4e5f2'
    const cases: [string, Ex[], string][] = [
      ['static', [guard(), owner('ex-ctl', 201, doc(PRB)), anon('ex-prb', 201, doc(PRB))], ''],
      ['zero', [guard(), owner('ex-ctl', 201, doc('0')), anon('ex-prb', 201, doc('0'))], ''],
      ['null', [guard(), owner('ex-ctl', 201, doc('null')), anon('ex-prb', 201, doc(''))], ''],
      [
        'echoed',
        [
          guard(),
          owner('ex-ctl', 201, doc(CTL)),
          anon('ex-prb', 201, doc(PRB), { requestBody: `{"_id":"${PRB}"}` }),
        ],
        '',
      ],
      [
        'prior-seen',
        [
          anon('ex-list', 200, `{"items":[{"_id":"${PRB}"}]}`, {
            method: 'GET',
            pathAndQuery: '/api/files',
          }),
          guard(),
          owner('ex-ctl', 201, doc(CTL)),
          anon('ex-prb', 201, doc(PRB)),
        ],
        '',
      ],
      [
        'unguarded',
        [
          owner('ex-ctl', 201, doc(CTL), { pathAndQuery: '/api/contact' }),
          anon('ex-prb', 201, doc(PRB), { pathAndQuery: '/api/contact' }),
        ],
        'missing_non_public_premise',
      ],
      // Non-id noise keys stay outside the vocabulary: `__id` / `_ids` / `id_` never mint.
      [
        'noise-key',
        [
          guard(),
          owner('ex-ctl', 201, `{"__id":"${CTL}","_ids":"${CTL}","id_":"${CTL}"}`),
          anon('ex-prb', 201, `{"__id":"${PRB}","_ids":"${PRB}","id_":"${PRB}"}`),
        ],
        '',
      ],
    ]
    for (const [name, exchanges, code] of cases) {
      const v = verdict(exchanges)
      assert.equal(v.confirmed, false, name)
      assert.equal(v.evidence?.rejectedBy, code || 'no_persisted_resource', name)
    }
  })

  test('probe carrying a credential header or persona -> REJECTED (not anonymous)', () => {
    const v = verdict([
      guard(),
      owner('ex-ctl', 200, DOC_1),
      anon('ex-prb', 200, DOC_2, { requestHeaders: { cookie: 'sid=abc0123456789xyz' } }),
    ])
    assert.equal(v.confirmed, false)
    assert.equal(v.evidence?.rejectedBy, 'probe_not_anonymous')
  })

  test('anonymous control (no authenticated actor) -> REJECTED', () => {
    const v = verdict([guard(), anon('ex-ctl', 200, DOC_1), anon('ex-prb', 200, DOC_2)])
    assert.equal(v.confirmed, false)
  })

  test('sibling guard on a different verb or a one-segment namespace does not establish the premise', () => {
    const deleteGuard = anon('ex-guard', 401, '{"error":"Unauthorized"}', {
      method: 'DELETE',
      pathAndQuery: SIBLING,
    })
    const otherVerb = verdict([
      deleteGuard,
      mirror(deleteGuard),
      owner('ex-ctl', 200, DOC_1),
      anon('ex-prb', 200, DOC_2),
    ])
    assert.equal(otherVerb.evidence?.rejectedBy, 'missing_non_public_premise')
    const shallow = { pathAndQuery: '/api/comments' }
    const postsGuard = anon('ex-guard', 401, '{"error":"Unauthorized"}', {
      pathAndQuery: '/api/posts',
    })
    const v = verdict([
      postsGuard,
      mirror(postsGuard),
      owner('ex-ctl', 200, '{"id":"c_1"}', shallow),
      anon('ex-prb', 200, '{"id":"c_2"}', shallow),
    ])
    assert.equal(v.evidence?.rejectedBy, 'missing_non_public_premise')
  })

  describe('nested sub-route sibling guard under the same resource namespace', () => {
    const DENIED = '{"error":"Unauthorized"}'
    const ENVELOPE_ITEM = '/api/files/envelope/env_1/envelopeItem/item_1'
    const nestedGuard = (extra: Partial<Ex> = {}): Ex =>
      anon('ex-guard', 401, DENIED, { method: 'GET', pathAndQuery: ENVELOPE_ITEM, ...extra })
    const onRoute = (route: string, guardEx: Ex, probeStatus = 200) => {
      const at = { pathAndQuery: route }
      return verdict([
        guardEx,
        mirror(guardEx),
        owner('ex-ctl', 200, '{"id":"d1"}', at),
        anon('ex-prb', probeStatus, probeStatus === 200 ? '{"id":"d2"}' : DENIED, at),
      ])
    }

    // BL-DELETE-PUBLIC-INTAKE-SEGMENTS: an anonymous upload beside a guarded nested GET is structurally the public
    // form submit beside a private entries read; without route wording only a same-verb sibling is a premise.
    test('anonymous upload + auth-dependent 401 on a nested GET sub-route -> REJECTED (no premise)', () => {
      const v = onRoute(UPLOAD, nestedGuard())
      assert.equal(v.confirmed, false, v.reason)
      assert.equal(v.evidence?.rejectedBy, 'missing_non_public_premise')
    })

    test('clean twin: anonymous upload denied 401 -> REJECTED on probe denial', () => {
      const v = onRoute(UPLOAD, nestedGuard(), 401)
      assert.equal(v.confirmed, false)
      assert.equal(v.evidence?.rejectedBy, 'probe_denied')
    })

    test('a guard on the probed route itself (public submit, private read) never establishes the premise', () => {
      const v = onRoute('/api/crm/leads', nestedGuard({ pathAndQuery: '/api/crm/leads' }))
      assert.equal(v.confirmed, false)
      assert.equal(v.evidence?.rejectedBy, 'missing_non_public_premise')
    })

    test('no route, whatever its segment names, borrows a cross-verb / nested guard', () => {
      const guardAt = (pathAndQuery: string) => nestedGuard({ pathAndQuery })
      for (const [route, guarded] of [
        ['/api/forms/submit', '/api/forms/entries/1'],
        ['/api/files/contact-upload', '/api/files/envelope/1/item/1'],
        ['/api/acme/webhooks/stripe', '/api/acme/webhooks/stripe/deliveries/1'],
        ['/api/zq/qx', '/api/zq/entries/1'],
      ] as const) {
        const v = onRoute(route, guardAt(guarded))
        assert.equal(v.confirmed, false, route)
        assert.equal(v.evidence?.rejectedBy, 'missing_non_public_premise', route)
      }
    })

    test('a version-root namespace still never confirms through a nested guard', () => {
      const v = onRoute('/api/v1/upload-pdf', nestedGuard({ pathAndQuery: '/api/v1/envelope/1' }))
      assert.equal(v.confirmed, false)
      assert.equal(v.evidence?.rejectedBy, 'missing_non_public_premise')
    })

    test('R3-05 review: a sub-route of the probed route, or a dot-segment / escaped guard path, is no premise', () => {
      for (const [route, guarded] of [
        ['/api/pastebin/pastes', '/api/pastebin/pastes/pst_0999'],
        ['/api/pastebin/pastes', '/api/pastebin/pastes/pst_0999/raw'],
        [UPLOAD, '/api/files/x/../../admin/users'],
        [UPLOAD, '/api/files/x/..%2f..%2fadmin/users'],
        [UPLOAD, '/api/files/x/..\\..\\admin/users'],
        ['/api/files/x/../upload', ENVELOPE_ITEM],
      ] as const) {
        const v = onRoute(route, nestedGuard({ pathAndQuery: guarded }))
        assert.equal(v.confirmed, false, `${route} <- ${guarded}`)
        assert.equal(v.evidence?.rejectedBy, 'missing_non_public_premise', `${route} <- ${guarded}`)
      }
    })

    test('a cross-verb guard is no premise at any depth, in or out of namespace', () => {
      const cases: Array<[string, Ex]> = [
        ['cross-verb sibling at the same depth', nestedGuard({ pathAndQuery: SIBLING })],
        ['outside the parent namespace', nestedGuard({ pathAndQuery: '/api/other/envelope/1' })],
        ['prefix-only namespace match', nestedGuard({ pathAndQuery: '/api/filesx/envelope/1' })],
        ['not an auth denial', nestedGuard({ status: 404, body: '{"error":"Not found"}' })],
        [
          'credentialed guard exchange',
          owner('ex-guard', 401, DENIED, { method: 'GET', pathAndQuery: ENVELOPE_ITEM }),
        ],
        ['different origin', nestedGuard({ origin: 'https://other.example.invalid' })],
      ]
      for (const [label, g] of cases) {
        const v = onRoute(UPLOAD, g)
        assert.equal(v.confirmed, false, label)
        assert.equal(v.evidence?.rejectedBy, 'missing_non_public_premise', label)
      }
    })
  })

  test('a second anonymous same-verb 2xx on the operation proves it public (must_be_non_public)', () => {
    const v = verdict([
      guard(),
      witness(),
      anon('ex-anon-0', 200, '{"id":"doc_0","type":"BYTES_64"}'),
      owner('ex-ctl', 200, DOC_1),
      anon('ex-prb', 200, DOC_2),
    ])
    assert.equal(v.confirmed, false)
    assert.equal(v.evidence?.rejectedBy, 'publicness')
  })

  test('public/share-link routes are anonymous by design', () => {
    const share = { pathAndQuery: '/api/share/abc/submit' }
    const v = verdict([
      anon('ex-guard', 401, '{"error":"Unauthorized"}', { pathAndQuery: '/api/share/abc/admin' }),
      owner('ex-ctl', 200, '{"id":"s_1"}', share),
      anon('ex-prb', 200, '{"id":"s_2"}', share),
    ])
    assert.equal(v.evidence?.rejectedBy, 'credential_lifecycle')
  })

  test('auth_bypass receipts keep requiring a denied control (no widening)', () => {
    const v = authBypassReceiptVerdict([
      guard(),
      owner('ex-ctl', 200, DOC_1),
      anon('ex-prb', 200, DOC_2),
    ])
    assert.equal(v.confirmed, false)
    assert.match(v.reason, /401 or 403/)
  })

  test('assessor fails closed without both arms', () => {
    const r = assessMissingAuthenticationDifferential({
      entries: [],
      controlId: '',
      probeId: '',
      hostMints: [],
    })
    assert.equal(r.confirmed, false)
    assert.equal(r.rejectedBy, 'missing_arms')
  })

  // R3-05 review: "credential-free" is structural; every out-of-band carrier on the anonymous probe rejects.
  test('out-of-band probe credential carriers and a version-only namespace never confirm', () => {
    const actor = (handle: string | null, auth: string) => ({
      handle,
      role: handle ? 'owner' : null,
      tenant: null,
      auth,
    })
    const step = (
      id: string,
      arm: string,
      status: number,
      body: string,
      extra: Record<string, unknown> = {},
    ) => ({
      exchangeId: id,
      origin: ORIGIN,
      step: {
        id,
        arm,
        method: 'POST',
        pathAndQuery: UPLOAD,
        status,
        body,
        ...hostJson(body),
        actor: actor(null, 'unknown'),
        requestHeaders: { 'content-type': 'application/json' },
        ...extra,
      },
    })
    const run = (
      probeExtra: Record<string, unknown>,
      guardPath = SIBLING,
      route = UPLOAD,
      extra: object[] = [],
    ) =>
      assessMissingAuthenticationDifferential({
        entries: withRefusedVisitorEntries([
          ...extra,
          step('g', 'setup', 401, '{"error":"no"}', { pathAndQuery: guardPath }),
          {
            ...step('gw', 'setup', 200, '{"url":"https://s.example.invalid/u"}', {
              pathAndQuery: guardPath,
              actor: actor('alice', 'bearer'),
              requestHeaders: {
                'content-type': 'application/json',
                authorization: 'Bearer tok-alice-0123456789',
              },
            }),
            wireCredentialProvenance: WIRE,
          },
          step('c', 'control', 200, '{"id":"doc_1"}', {
            pathAndQuery: route,
            actor: actor('alice', 'bearer'),
            requestHeaders: { authorization: 'Bearer tok-alice-0123456789' },
          }),
          step('p', 'probe', 200, '{"id":"doc_2"}', { pathAndQuery: route, ...probeExtra }),
        ]) as never,
        controlId: 'c',
        probeId: 'p',
        hostMints: [],
      })
    assert.equal(run({}).confirmed, true, run({}).reason)
    const login = step('l', 'setup', 200, '{"token":"minted-session-9f8e7d6c"}', {
      pathAndQuery: '/api/auth/login',
    })
    const carriers: Array<[string, Record<string, unknown>, object[]]> = [
      ['query key', { pathAndQuery: `${UPLOAD}?k=v` }, []],
      [
        'custom header',
        {
          requestHeaders: { 'content-type': 'application/json', 'x-org-key': 'opaque-value-1234' },
        },
        [],
      ],
      ['principal value in body', { requestJson: { note: 'tok-alice-0123456789' } }, []],
      ['minted session in body', { requestBody: '{"note":"minted-session-9f8e7d6c"}' }, [login]],
    ]
    for (const [name, probeExtra, extra] of carriers) {
      const r = run(probeExtra, SIBLING, UPLOAD, extra)
      assert.equal(r.confirmed, false, name)
      assert.equal(r.rejectedBy, 'probe_not_anonymous', name)
    }
    for (const requestBody of [
      'name=a.pdf&access_token=unknownvalue99',
      '--b\r\nContent-Disposition: form-data; name="password"\r\n\r\nx\r\n--b--',
    ]) {
      assert.equal(
        run({ requestBody }).rejectedBy,
        'credential_lifecycle',
        requestBody.slice(0, 12),
      )
    }
    const v1 = run({}, '/api/v1/posts', '/api/v1/contact')
    assert.equal(v1.rejectedBy, 'missing_non_public_premise', v1.reason)
  })
})
