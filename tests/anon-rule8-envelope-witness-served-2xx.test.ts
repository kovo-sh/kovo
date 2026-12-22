/**
 * `missing_authentication` (CWE-306) anon-carrier Rule 8 proof (P1 candidate 2, `served-2xx-credited-as-refusal`):
 * `ANON_KERNEL_PRIMITIVES.witnessOutcome` classes an exchange by the body-decoded fold kind alone. A served `2xx` whose
 * JSON body carries the record next to an `error` member folds `source: 'envelope'` to `unauthenticated` / `forbidden`,
 * so (a) a post-probe witness the server SERVED reads as the anonymous-session refusal, and (b) a committed `2xx` write
 * in the quiet window reads as `uncommitted`. Wire statuses decide the guard (401); an envelope reading must never
 * credit either. The clean twins (wire 401 witness, plain 2xx window write) pin the existing behaviour.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { verifyReceipt, type ScriptProofExchange } from '../src/server/proof-receipt.ts'
import { buildAgentScriptReceipt } from './helpers/agent-script-receipt.ts'

type Ex = ScriptProofExchange
const ORIGIN = 'https://app-a.example.invalid'
const CREATE = '/app/notes/new'
const SIBLING = '/app/notes/import'
const LIST = '/app/notes/'
const CANARY = 'kovo_tc_3e7a1c9b5d2f48a0b6c4e8f2a1d9b7c5'
const FORM = 'application/x-www-form-urlencoded'
const TOKEN = 'csrf-field-7d2a9c4e1b6f3a8e5c0d'
const ANON_CSRF = 'csrftoken=anon-csrf-6b1e9d3a7c5f2e40'
const MINTED = 'sessionid=minted-signup-4a8e2c6b1d9f3e7a'
const OWNER_COOKIE = 'csrftoken=owner-csrf-1c5e9a3b7d2f6048; sessionid=sess-alice-fedcba9876543210'
const WIRE: NonNullable<Ex['wireCredentialProvenance']> = {
  authenticated: true,
  source: 'persona_vault',
  sources: ['persona_vault'],
  personaHandle: 'alice',
  session: null,
  headerNames: [],
  cookieNames: ['csrftoken', 'sessionid'],
  vaultCookieNames: ['csrftoken', 'sessionid'],
  jarCookieNames: [],
  vaultHeaderNames: [],
  callerAuthHeaderNames: [],
  authMutated: false,
}
const JSON_HDR = { 'content-type': 'application/json' }
const ex = (o: Partial<Ex> & Pick<Ex, 'exchangeId' | 'status'>): Ex => ({
  method: 'POST',
  pathAndQuery: CREATE,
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
const anonForm = anon('ex-form', 200, {
  method: 'GET',
  requestHeaders: {},
  body: `<form method="post"><input type="hidden" name="csrfmiddlewaretoken" value="${TOKEN}"><input name="title"></form>`,
  responseHeaders: { 'content-type': 'text/html', 'set-cookie': `${ANON_CSRF}; path=/` },
})
const probe = (setCookie?: string): Ex =>
  anon('ex-prb', 302, {
    requestBody: `csrfmiddlewaretoken=${TOKEN}&title=Ada&note=${CANARY}`,
    requestHeaders: { 'content-type': FORM, cookie: ANON_CSRF },
    responseHeaders: {
      location: LIST,
      'content-type': 'text/html',
      ...(setCookie ? { 'set-cookie': `${setCookie}; path=/` } : {}),
    },
  })
/** Wire 401 refusal of the bare guard replay (the genuine anonymous-session witness). */
const witness401 = (cookie: string): Ex =>
  anon('ex-witness', 401, {
    pathAndQuery: SIBLING,
    body: 'Unauthorized',
    requestHeaders: { 'content-type': FORM, cookie },
  })
/** The bare guard replay is SERVED (200 + record) while its body also carries an UNAUTHENTICATED error member. */
const servedEnvelopeWitness = (cookie: string): Ex => {
  const json = {
    id: 'imp-1',
    status: 'import ready',
    error: { code: 'UNAUTHENTICATED', message: 'session refresh required' },
  }
  return anon('ex-witness', 200, {
    pathAndQuery: SIBLING,
    body: JSON.stringify(json),
    // The script exchange carries the decoded body only as `body` text; `json` mirrors it for readers.
    ...({ json } as unknown as Partial<Ex>),
    responseHeaders: JSON_HDR,
    requestHeaders: { 'content-type': FORM, cookie },
  })
}
/** A committed owner write in the post-probe quiet window (served 2xx), optionally with an error member. */
const windowWrite = (errorCode: string | null): Ex => {
  const json = {
    id: 'acct-1',
    plan: 'upgraded',
    ...(errorCode ? { error: { code: errorCode, message: 'partial' } } : {}),
  }
  return owner('ex-window', 200, {
    pathAndQuery: '/app/account/plan',
    requestBody: 'plan=upgraded',
    body: JSON.stringify(json),
    // The script exchange carries the decoded body only as `body` text; `json` mirrors it for readers.
    ...({ json } as unknown as Partial<Ex>),
    responseHeaders: JSON_HDR,
  })
}

function verdict(prb: Ex, w: Ex, window: readonly Ex[] = []) {
  const exchanges = [
    anon('ex-guard', 401, { pathAndQuery: SIBLING, body: 'Unauthorized' }),
    owner('ex-guard-authed', 200, { pathAndQuery: SIBLING, body: '<p>import ready</p>' }),
    read('ex-before', '<ul><li>Grace owner-note</li></ul>'),
    anonForm,
    owner('ex-ctl', 302, {
      requestBody: 'title=Grace&note=owner-note',
      responseHeaders: { location: LIST, 'content-type': 'text/html' },
    }),
    prb,
    read('ex-after', `<ul><li>Grace owner-note</li><li>Ada ${CANARY}</li></ul>`),
    ...window,
    w,
  ].map((x, i) => ({ ...x, seq: i + 1 }))
  const built = buildAgentScriptReceipt({
    origin: ORIGIN,
    title: 'Unauthenticated note create (CWE-306)',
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

describe('missing_authentication Rule 8: an envelope reading of a served 2xx never credits the anon witness', () => {
  test('clean twin: wire-401 witness after the probe -> CONFIRMED', () => {
    const v = verdict(probe(), witness401(ANON_CSRF))
    assert.equal(v.confirmed, true, v.reason)
  })

  test('probe mints a session; the bare guard replay is served 200 + UNAUTHENTICATED error member -> REJECTED', () => {
    const v = verdict(probe(MINTED), servedEnvelopeWitness(`${ANON_CSRF}; ${MINTED}`))
    assert.equal(
      v.confirmed,
      false,
      `served 2xx credited as the anonymous-session refusal: ${v.reason}`,
    )
  })

  test('clean twin: a committed plain 2xx write in the quiet window -> REJECTED', () => {
    const v = verdict(probe(), witness401(ANON_CSRF), [windowWrite(null)])
    assert.equal(v.confirmed, false, v.reason)
  })

  test('a committed 2xx write with a FORBIDDEN error member in the quiet window -> REJECTED', () => {
    const v = verdict(probe(), witness401(ANON_CSRF), [windowWrite('FORBIDDEN')])
    assert.equal(v.confirmed, false, `served 2xx window write credited as uncommitted: ${v.reason}`)
  })
})
