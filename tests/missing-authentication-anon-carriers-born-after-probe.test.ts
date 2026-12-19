/**
 * `missing_authentication` (CWE-306) anon-carrier Rule 8 quiet-window anchor (post-merge R3-05 P0 fix-forward): the
 * anonymous session must be born by an issuer strictly BEFORE the probe. A cookieless probe that mints the session
 * itself, with the only anonymous issuer recorded after the guard witness, would otherwise anchor the quiet window's
 * "read sent before any anonymous session existed" set past the witness, so a method-safe GET revoke link between the
 * probe and the witness repeats itself and a revoked minted session's 401 witness confirms.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { verifyReceipt, type ScriptProofExchange } from '../src/server/proof-receipt.ts'
import { buildAgentScriptReceipt } from './helpers/agent-script-receipt.ts'

type Ex = ScriptProofExchange
const ORIGIN = 'https://app-a.example.invalid'
const UPLOAD = '/app/files/new'
const SIBLING = '/app/files/import'
const LIST = '/app/files/'
const CANARY = 'kovo_tc_5b2e9a7c1d4f48e3a6c0b9d2e7f1a3c8'
const FORM = 'application/x-www-form-urlencoded'
const MINTED = 'app_session=minted-7c1e4a9b2d6f0e3a'
const OWNER_COOKIE = 'app_session=sess-alice-0123456789abcdef'
const WIRE: NonNullable<Ex['wireCredentialProvenance']> = {
  authenticated: true,
  source: 'persona_vault',
  sources: ['persona_vault'],
  personaHandle: 'alice',
  session: null,
  headerNames: [],
  cookieNames: ['app_session'],
  vaultCookieNames: ['app_session'],
  jarCookieNames: [],
  vaultHeaderNames: [],
  callerAuthHeaderNames: [],
  authMutated: false,
}
const ex = (o: Partial<Ex> & Pick<Ex, 'exchangeId' | 'status'>): Ex => ({
  method: 'POST',
  pathAndQuery: UPLOAD,
  origin: ORIGIN,
  personaHandle: null,
  actorRoleLabel: null,
  seq: 0,
  ...o,
})
const owner = (id: string, status: number, extra: Partial<Ex> = {}): Ex =>
  ex({
    exchangeId: id,
    status,
    personaHandle: 'alice',
    actorRoleLabel: 'owner (acme)',
    ambientAuth: 'cookie',
    requestHeaders: { 'content-type': FORM, cookie: OWNER_COOKIE },
    wireCredentialProvenance: WIRE,
    ...extra,
  })
const anon = (id: string, status: number, extra: Partial<Ex> = {}): Ex =>
  ex({ exchangeId: id, status, requestHeaders: { 'content-type': FORM }, ...extra })
const read = (id: string, body: string): Ex =>
  owner(id, 200, {
    method: 'GET',
    pathAndQuery: LIST,
    requestHeaders: { cookie: OWNER_COOKIE },
    body,
    responseHeaders: { 'content-type': 'text/html' },
  })
/** Cookieless anonymous submit whose 302 mints the session cookie itself. */
const probe = anon('ex-prb', 302, {
  requestBody: `title=Ada&note=${CANARY}`,
  responseHeaders: {
    location: LIST,
    'content-type': 'text/html',
    'set-cookie': `${MINTED}; path=/`,
  },
})
/** Method-safe GET link that revokes the minted session (commits, yet repeats no pre-session request). */
const revoke = anon('ex-revoke', 200, {
  method: 'GET',
  pathAndQuery: '/app/sessions/revoke',
  requestHeaders: {},
  body: '<p>signed out everywhere</p>',
})
const witness = anon('ex-witness', 401, {
  pathAndQuery: SIBLING,
  body: 'Unauthorized',
  requestHeaders: { 'content-type': FORM, cookie: MINTED },
})
/** The first anonymous issuer (GET of the probe's own path), recorded only after the witness. */
const lateIssuer = anon('ex-form', 200, {
  method: 'GET',
  requestHeaders: {},
  body: '<form method="post"><input name="title"></form>',
  responseHeaders: {
    'content-type': 'text/html',
    'set-cookie': 'app_session=anon-late-2f9d4b6e; path=/',
  },
})

function verdict(window: Ex[]) {
  const exchanges = [
    anon('ex-guard', 401, { pathAndQuery: SIBLING, body: 'Unauthorized' }),
    owner('ex-guard-authed', 200, { pathAndQuery: SIBLING, body: '<p>import ready</p>' }),
    read('ex-before', '<ul><li>Grace owner-note</li></ul>'),
    owner('ex-ctl', 302, {
      requestBody: 'title=Grace&note=owner-note',
      responseHeaders: { location: LIST, 'content-type': 'text/html' },
    }),
    probe,
    read('ex-after', `<ul><li>Grace owner-note</li><li>Ada ${CANARY}</li></ul>`),
    ...window,
    witness,
    lateIssuer,
  ].map((x, i) => ({ ...x, seq: i + 1 }))
  const built = buildAgentScriptReceipt({
    origin: ORIGIN,
    title: 'Unauthenticated file upload (CWE-306)',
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

describe('missing_authentication anon-carrier Rule 8: the session is born before the probe', () => {
  test('cookieless minting probe, revoke GET in the window, issuer only after the witness -> REJECTED', () => {
    const v = verdict([revoke])
    assert.equal(v.confirmed, false, v.reason)
    assert.equal(v.evidence?.rejectedBy, 'probe_not_anonymous', v.reason)
  })

  test('cookieless minting probe with no window exchange and only a later issuer -> REJECTED', () => {
    const v = verdict([])
    assert.equal(v.confirmed, false, v.reason)
    assert.equal(v.evidence?.rejectedBy, 'probe_not_anonymous', v.reason)
  })
})
