/**
 * `missing_authentication` (CWE-306) anon-carrier Rule 8 single-factor witness binding (post-merge R3-05 P0
 * fix-forward on ABN R6): the bare witness must differ from the wire-authenticated replay of the same request in its
 * session cookie alone. `bare` sets aside a host-mirrored anti-forgery header on the witness, so when the replay is
 * Cookie-only (no mirror) and the witness carries such a header, the witness differs in two factors (cookie values AND
 * an extra header whose name the binding stamp chose); its 401 may come from that header and says nothing about the
 * post-probe session. `cookieOnlyCarrier` must require the witness mirror header to equal the replay's admitted one
 * (both absent, or the same header copying the same cookie).
 *
 * Drives the live `verifyReceipt` entrypoint through the real `HostFactLog` projection. Placeholder digests are
 * synthetic fills.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { WireCsrfBinding } from '../src/server/core/ports/kernel-host-ports.ts'
import { HostFactLog, type HostExchangeFactInput } from '../src/server/host-fact-log.ts'
import { verifyReceipt, type ScriptProofExchange } from '../src/server/proof-receipt.ts'
import { buildAgentScriptReceipt } from './helpers/agent-script-receipt.ts'

type Ex = ScriptProofExchange & { readonly csrfWireBinding?: WireCsrfBinding }
type Wire = NonNullable<Ex['wireCredentialProvenance']>
const HOST = 'https://app-a.example.invalid'
const CREATE = '/app/notes/new'
const SIBLING = '/app/notes/import'
const LIST = '/app/notes/'
const CANARY = 'kovo_tc_3e7a1c9b5d2f4086a1c7e3b9d5f2a408'
const B = 'kovoR6wBoundary'
const MP = `multipart/form-data; boundary=${B}`
const mp = (fields: ReadonlyArray<readonly [string, string]>): string =>
  fields
    .map(([k, v]) => `--${B}\r\nContent-Disposition: form-data; name="${k}"\r\n\r\n${v}\r\n`)
    .join('') + `--${B}--\r\n`
const IMPORT = mp([['file', 'a.csv']])
const ANON_PH = `[redacted:csrf:anon-jar:csrftoken#sha256-${'d4'.repeat(32)}]`
const OWNER_PH = `[redacted:csrf:alice-jar:csrftoken#sha256-${'e5'.repeat(32)}]`
const SESSION_PH = '[redacted:persona:alice:sessionid]'
const SCRUB = '[redacted]'
const ANON_COOKIE = `csrftoken=${ANON_PH}`
const OWNER_JAR = `csrftoken=${OWNER_PH}; sessionid=${SESSION_PH}`
const BINDING: WireCsrfBinding = {
  headerName: 'x-csrftoken',
  mirroredCookie: 'csrftoken',
  bodyFields: [{ name: 'csrfmiddlewaretoken', kind: 'carrier' }],
}
const OWNER_WIRE: Wire = {
  authenticated: true,
  source: 'persona_and_jar',
  sources: ['persona_vault', 'session_jar', 'csrf_bind'],
  personaHandle: 'alice',
  session: null,
  headerNames: ['cookie', 'x-csrftoken'],
  cookieNames: ['csrftoken', 'sessionid'],
  vaultCookieNames: ['sessionid'],
  jarCookieNames: ['csrftoken'],
  vaultHeaderNames: [],
  callerAuthHeaderNames: [],
  authMutated: false,
}
const ex = (o: Partial<Ex> & Pick<Ex, 'exchangeId' | 'status'>): Ex => ({
  method: 'POST',
  pathAndQuery: CREATE,
  origin: HOST,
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
    requestHeaders: { 'content-type': MP, cookie: OWNER_JAR, 'x-csrftoken': SCRUB },
    wireCredentialProvenance: OWNER_WIRE,
    csrfWireBinding: BINDING,
    ...extra,
  })
const anon = (id: string, status: number, extra: Partial<Ex> = {}): Ex =>
  ex({ exchangeId: id, status, requestHeaders: { 'content-type': MP }, ...extra })
const read = (id: string, body: string): Ex =>
  owner(id, 200, {
    method: 'GET',
    pathAndQuery: LIST,
    requestHeaders: { cookie: OWNER_JAR },
    body,
    responseHeaders: { 'content-type': 'text/html' },
    csrfWireBinding: undefined,
  })
const ownerForm = owner('ex-owner-form', 200, {
  method: 'GET',
  requestHeaders: { cookie: `sessionid=${SESSION_PH}` },
  body: '<form method="post"></form>',
  responseHeaders: { 'content-type': 'text/html', 'set-cookie': `csrftoken=${OWNER_PH}; Path=/` },
  csrfWireBinding: undefined,
})
const anonForm = anon('ex-form', 200, {
  method: 'GET',
  requestHeaders: {},
  body: '<form method="post" enctype="multipart/form-data"><input name="title"></form>',
  responseHeaders: { 'content-type': 'text/html', 'set-cookie': `${ANON_COOKIE}; Path=/` },
})
const anonBound = { cookie: ANON_COOKIE, 'x-csrftoken': SCRUB }
const probe = anon('ex-prb', 302, {
  requestBody: mp([
    ['title', 'Ada'],
    ['note', CANARY],
  ]),
  requestHeaders: { 'content-type': MP, ...anonBound },
  responseHeaders: { location: LIST, 'content-type': 'text/html' },
  csrfWireBinding: BINDING,
})
/** The witness carries the host-mirrored `x-csrftoken` beside its anonymous jar cookie. */
const witness = anon('ex-witness', 401, {
  pathAndQuery: SIBLING,
  body: 'Unauthorized',
  requestBody: IMPORT,
  requestHeaders: { 'content-type': MP, ...anonBound },
  csrfWireBinding: BINDING,
})
const sibling = (extra: Partial<Ex> = {}): Ex =>
  owner('ex-guard-authed', 200, {
    pathAndQuery: SIBLING,
    body: '<p>import ready</p>',
    requestBody: IMPORT,
    ...extra,
  })
/** The same authenticated replay with only its mirror header removed: Cookie-only on the request and the wire. */
const cookieOnlySibling = sibling({
  requestHeaders: { 'content-type': MP, cookie: OWNER_JAR },
  wireCredentialProvenance: { ...OWNER_WIRE, headerNames: ['cookie'] },
})

function factLogOf(exchanges: readonly Ex[]): HostFactLog {
  const log = new HostFactLog()
  for (const x of exchanges) {
    const input = {
      seq: x.seq,
      exchangeId: x.exchangeId,
      method: x.method,
      origin: x.origin,
      pathAndQuery: x.pathAndQuery,
      status: x.status,
      requestHeaders: x.requestHeaders ?? null,
      rawRequestBody: x.requestBody ?? null,
      responseHeaders: x.responseHeaders ?? null,
      rawResponseBody: x.body ?? null,
      actor: x.personaHandle ?? null,
      actorRoleLabel: x.actorRoleLabel ?? null,
      ambientAuth: x.ambientAuth,
      durationMs: 0,
      wireCredentialProvenance: x.wireCredentialProvenance,
      csrfWireBinding: x.csrfWireBinding,
    }
    log.recordExchange(
      Object.fromEntries(
        Object.entries(input).filter(([, v]) => v !== undefined),
      ) as unknown as HostExchangeFactInput,
    )
  }
  return log
}

function verdict(a: Ex) {
  const exchanges = [
    ownerForm,
    anon('ex-guard', 401, { pathAndQuery: SIBLING, body: 'Unauthorized', requestBody: IMPORT }),
    a,
    read('ex-before', '<ul><li>Grace owner-note</li></ul>'),
    anonForm,
    owner('ex-ctl', 302, {
      requestBody: mp([
        ['title', 'Grace'],
        ['note', 'owner-note'],
      ]),
      responseHeaders: { location: LIST, 'content-type': 'text/html' },
    }),
    probe,
    read('ex-after', `<ul><li>Grace owner-note</li><li>Ada ${CANARY}</li></ul>`),
    witness,
  ].map((x, i) => ({ ...x, seq: i + 1 }))
  const built = buildAgentScriptReceipt({
    origin: HOST,
    title: 'Unauthenticated note create (CWE-306)',
    exchanges,
    factLog: factLogOf(exchanges),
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

describe('ABN R6 Rule 8: the witness may carry a host mirror only when the replay carries the same one', () => {
  test('control: replay and witness both carry the same host mirror -> CONFIRMED', () => {
    const v = verdict(sibling())
    assert.equal(v.confirmed, true, v.reason)
  })

  test('two-factor witness: Cookie-only replay, mirror-carrying witness -> REJECTED', () => {
    const v = verdict(cookieOnlySibling)
    assert.equal(v.confirmed, false, v.reason)
  })

  test('two-factor witness: replay binding stamps no mirror, witness mirrors -> REJECTED', () => {
    const unbound = { ...BINDING, headerName: null, mirroredCookie: null }
    const v = verdict({ ...cookieOnlySibling, csrfWireBinding: unbound })
    assert.equal(v.confirmed, false, v.reason)
  })
})
