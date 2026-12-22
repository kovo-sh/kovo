/**
 * EXP134-S2A: live `SameSite` login custody, the shared H1/H2 CSRF carrier binder, `HostFactLog` omitted-`SameSite`
 * attestation and `missing_authentication` anonymous-session carriers (ported from EXP-B3A / EXP-UC-G1 / EXP-S2 D4 /
 * EXP-S4; <5s, loopback only).
 *
 * 1. Persona custody attests a login `Set-Cookie`'s issued `SameSite` (`'omitted'` when absent), the broker binds it
 *    to the exact vault value it transmitted (`vaultCookieSameSite`) and every round's fresh prove fact log reads it;
 *    unattested static cookies, jar-supplied cookies and a re-issue on the probe's own response stay unattested.
 * 2. `HostFactLog.resolveSameSite` keeps a bound attribute-less `Set-Cookie` `'omitted'`, distinct from unattested.
 * 3. `missing_authentication` admits anonymous-session cookies / form synchronizers by host-recorded value
 *    provenance only; every clean twin rejects fail closed.
 * 4. ONE CSRF carrier binder (`bindCsrfCarrier`) serves H1 and H2 alike (real 127.0.0.1 HTTP/1.1 and h2c servers).
 */
import assert from 'node:assert/strict'
import { randomBytes, randomUUID } from 'node:crypto'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import {
  createServer as createH2Server,
  type Http2Server,
  type Http2ServerRequest,
  type Http2ServerResponse,
  type ServerHttp2Session,
} from 'node:http2'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, describe, it, test, type TestContext } from 'node:test'
import { createPersona } from '../src/domain.ts'
import { cookieCodec } from '../src/server/boundary/auth/auth-credential-codec.ts'
import { normalizePersonaBundle } from '../src/server/boundary/custody/vault-bundle.ts'
import {
  createProjectPersona,
  resolveRunPersonas,
  writePersonaSessionFile,
} from '../src/server/boundary/custody/vault.ts'
import type { Grant, PublicAddress } from '../src/server/boundary/transport/broker.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type {
  BrokerExchangeResult,
  BrokerHttpRequest,
} from '../src/server/boundary/transport/broker-types.ts'
import {
  attestedCsrfDigestOf,
  csrfCarrierSecretEntries,
  csrfTokenDigest,
} from '../src/server/boundary/transport/broker-csrf-attestation.ts'
import {
  attestVaultCookieSameSite,
  VaultCookieReissueLedger,
} from '../src/server/broker-session-isolation.ts'
import type { WireCredentialProvenance } from '../src/server/core/ports/kernel-host-ports.ts'
import { extractSameSiteFromHeaders, HostFactLog } from '../src/server/host-fact-log.ts'
import { verifyReceipt, type ScriptProofExchange } from '../src/server/proof-receipt.ts'
import { Store } from '../src/server/store.ts'
import { createProveHostFactLog } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { buildAgentScriptReceipt } from './helpers/agent-script-receipt.ts'
import { withEnv } from './helpers/with-env.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

// ===== 1. Live SameSite login custody (EXP-B3A) =====

const ORIGIN = 'https://app.b3a.example'
const PUBLIC_ADDR: PublicAddress = { address: '93.184.216.34', family: 4 }
const LOGIN_URL = new URL(`${ORIGIN}/api/login`)

describe('persona custody attests the issued SameSite', () => {
  it('the login jar attests the raw attribute, omitted when absent; static cookies stay unattested', () => {
    assert.equal(
      cookieCodec.parseSetCookieRecord('sid=s1; Path=/; Secure; HttpOnly', LOGIN_URL)
        ?.issuedSameSite,
      'omitted',
    )
    assert.equal(
      cookieCodec.parseSetCookieRecord('sid=s1; Path=/; SameSite=Strict', LOGIN_URL)
        ?.issuedSameSite,
      'Strict',
    )
    assert.equal(
      cookieCodec.parseSetCookieRecord('sid=s1; Path=/; SameSite=none; Secure', LOGIN_URL)
        ?.issuedSameSite,
      'None',
    )
    // Browsers reject `SameSite=None` without `Secure`: never attested.
    assert.equal(
      cookieCodec.parseSetCookieRecord('sid=s1; Path=/; SameSite=None', LOGIN_URL)?.issuedSameSite,
      undefined,
    )
    for (const record of cookieCodec.parseCookieHeader('sid=static-session-value', ORIGIN))
      assert.equal(record.issuedSameSite, undefined)
  })

  it('the vault bundle normalizer keeps a valid attestation and drops anything else', () => {
    const bundle = normalizePersonaBundle({
      v: 2,
      cookies: [
        {
          name: 'sid',
          value: 'v1',
          domain: 'app.b3a.example',
          path: '/',
          issuedSameSite: 'omitted',
        },
        { name: 'pref', value: 'v2', domain: 'app.b3a.example', path: '/', issuedSameSite: 'lax' },
      ],
    })
    assert.equal(bundle?.cookies?.[0]?.issuedSameSite, 'omitted')
    assert.equal(bundle?.cookies?.[1]?.issuedSameSite, undefined)
  })
})

describe('broker binds the attestation to the transmitted vault value', () => {
  const records = [
    {
      name: 'sid',
      value: 'login-value',
      domain: 'app.b3a.example',
      path: '/',
      issuedSameSite: 'omitted' as const,
    },
    { name: 'pref', value: 'p', domain: 'app.b3a.example', path: '/' },
  ]
  const attest = (
    vaultCookies: Record<string, string>,
    jarCookies: { name: string; sameSite: string | null }[] = [],
    reissued: ReadonlySet<string> = new Set(),
  ) =>
    attestVaultCookieSameSite({
      vaultCookieNames: Object.keys(vaultCookies),
      vaultCookies: new Map(Object.entries(vaultCookies)),
      records,
      jarCookies,
      reissued,
    })

  it('attests only an exact name + value match with one observed attribute', () => {
    assert.deepEqual(attest({ sid: 'login-value', pref: 'p' }), { sid: 'omitted' })
    assert.equal(attest({ sid: 'isolated-minted-value' }), null)
    assert.equal(attest({ pref: 'p' }), null)
  })

  it('a session-jar re-issue with a different attribute drops it; an agreeing one keeps it', () => {
    assert.equal(attest({ sid: 'login-value' }, [{ name: 'sid', sameSite: 'Strict' }]), null)
    assert.deepEqual(attest({ sid: 'login-value' }, [{ name: 'sid', sameSite: null }]), {
      sid: 'omitted',
    })
  })

  it('a run-wide diverging re-issue of the name drops it', () => {
    assert.equal(attest({ sid: 'login-value' }, [], new Set(['sid'])), null)
  })

  it('the run ledger marks only diverging re-issues of attested names and disposes per run', () => {
    const ledger = new VaultCookieReissueLedger()
    ledger.note('run-a', 'member', records, [
      { name: 'sid', value: 'login-value', sameSite: null },
      { name: 'pref', value: 'other', sameSite: 'Strict' },
      { name: 'unrelated', value: 'x', sameSite: 'Strict' },
    ])
    assert.deepEqual([...ledger.reissued('run-a', 'member')], [])
    ledger.note('run-a', 'member', records, [{ name: 'SID', value: 'login-value', sameSite: null }])
    ledger.note('run-a', 'member', records, [{ name: 'sid', value: '', sameSite: null }])
    assert.deepEqual([...ledger.reissued('run-a', 'member')], ['sid'])
    assert.deepEqual([...ledger.reissued('run-a', 'other')], [])
    assert.deepEqual([...ledger.reissued('run-b', 'member')], [])
    ledger.disposeRun('run-a')
    assert.deepEqual([...ledger.reissued('run-a', 'member')], [])
  })

  it('records holding the same value with conflicting attributes fail closed', () => {
    const conflicting = attestVaultCookieSameSite({
      vaultCookieNames: ['sid'],
      vaultCookies: new Map([['sid', 'login-value']]),
      records: [
        ...records,
        { ...records[0]!, domain: 'b3a.example', issuedSameSite: 'Strict' as const },
      ],
      jarCookies: undefined,
      reissued: new Set(),
    })
    assert.equal(conflicting, null)
  })
})

function makeGrant(personas: Grant['personas']): Grant {
  return {
    origin: ORIGIN,
    tier: 3,
    allowLocalLab: false,
    maxRpsPerOrigin: 50,
    canRead: o => o === ORIGIN,
    audit: () => {},
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    personas,
  }
}

function openStore(t: TestContext): { storage: Store; projectId: string } {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-b3a-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const storage = new Store(dir)
  t.after(() => storage.close())
  const { id: projectId } = storage.createProject({
    requestId: randomUUID(),
    name: 'B3a',
    seeds: [ORIGIN],
    environment: 'local-lab',
  })
  return { storage, projectId }
}

/** A login persona whose session bundle is exactly what the JSON login read from `loginSetCookie`. */
function loginPersonas(t: TestContext, loginSetCookie: string): Grant['personas'] {
  const { storage, projectId } = openStore(t)
  const { id } = createProjectPersona(
    storage,
    createPersona.parse({
      requestId: randomUUID(),
      projectId,
      handle: 'member',
      roleLabel: 'Member',
      originAllowlist: [ORIGIN],
      authKind: 'login',
      secret: 'unused',
      loginConfig: { adapter: 'json', loginUrl: LOGIN_URL.href, email: 'member@example.test' },
    }),
  )
  const cookies = cookieCodec.readSetCookie(
    new Headers([['set-cookie', loginSetCookie]]),
    LOGIN_URL,
  )
  const sessionPath = resolveRunPersonas(storage, projectId, [id]).get('member')!.sessionPath!
  writePersonaSessionFile(sessionPath, {
    headerType: 'cookie',
    value: 'sid=login-session-value-0001',
    adapterUsed: 'json',
    bundle: { v: 2, cookies },
  })
  assert.equal(
    JSON.parse(readFileSync(sessionPath, 'utf8')).bundle.cookies[0].issuedSameSite !== undefined,
    true,
  )
  return resolveRunPersonas(storage, projectId, [id])
}

function staticPersonas(t: TestContext): Grant['personas'] {
  const { storage, projectId } = openStore(t)
  const { id } = createProjectPersona(storage, {
    requestId: randomUUID(),
    projectId,
    handle: 'member',
    roleLabel: 'Member',
    originAllowlist: [ORIGIN],
    authKind: 'cookie',
    secret: 'sid=static-session-value-0001',
    canaryMarkers: [],
  })
  return resolveRunPersonas(storage, projectId, [id])
}

/** Broker over a stub wire; `reissue` paths answer with that `Set-Cookie`. */
function newBroker(t: TestContext, reissue: Record<string, string> = {}): RequestBroker {
  const broker = new RequestBroker({
    resolve: async () => [PUBLIC_ADDR],
    transport: async url => ({
      status: 200,
      headers: {
        'content-type': 'application/json',
        ...(reissue[url.pathname] ? { 'set-cookie': [reissue[url.pathname]!] } : {}),
      },
      body: '{"ok":true}',
    }),
  })
  t.after(() => broker.closeTransport())
  return broker
}

/** One broker hop recorded the way live egress records it, into `log`; returns the host-resolved SameSite. */
async function hopSameSite(
  broker: RequestBroker,
  grant: Grant,
  log: HostFactLog,
  hop: { exchangeId: string; session?: string; pathAndQuery?: string; runId?: string },
): Promise<{ sameSite: string | null; prov: WireCredentialProvenance | undefined }> {
  let rawHeaders: Record<string, string> = {}
  const res = await broker.executeHttp(
    {
      hopCustody: 'host_choreography',
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: hop.pathAndQuery ?? '/api/v1/registries/r-7',
      persona: 'member',
      ...(hop.session ? { session: hop.session } : {}),
      ...(hop.runId ? { runId: hop.runId } : {}),
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: 'name=x',
      // Live egress records the raw (pre-redaction) response headers into the fact log.
      onRawResponse: raw => {
        rawHeaders = raw.headers
      },
    },
    grant,
    AbortSignal.timeout(5_000),
  )
  log.recordExchange({
    exchangeId: hop.exchangeId,
    origin: res.origin,
    method: res.method,
    pathAndQuery: res.pathAndQuery,
    status: res.status,
    requestHeaders: { ...res.reqHeaders },
    responseHeaders: rawHeaders,
    rawResponseBody: res.body,
    actor: 'member',
    ...(res.wireCredentialProvenance
      ? { wireCredentialProvenance: res.wireCredentialProvenance }
      : {}),
  })
  return { sameSite: log.resolveSameSite(hop.exchangeId), prov: res.wireCredentialProvenance }
}

describe('login custody SameSite reaches HostFactLog across rounds', () => {
  it('an attribute-less login Set-Cookie is omitted in every round fresh prove fact log', async t => {
    const grant = makeGrant(
      loginPersonas(t, 'sid=login-session-value-0001; Path=/; Secure; HttpOnly'),
    )
    const broker = newBroker(t)
    for (const session of ['r1-1', 'r2-1']) {
      const hop = await hopSameSite(broker, grant, createProveHostFactLog(), {
        exchangeId: `probe-${session}`,
        session,
      })
      assert.deepEqual(hop.prov?.vaultCookieSameSite, { sid: 'omitted' }, session)
      assert.equal(hop.sameSite, 'omitted', session)
    }
  })

  it('an explicit login attribute is carried verbatim', async t => {
    const grant = makeGrant(
      loginPersonas(t, 'sid=login-session-value-0001; Path=/; Secure; SameSite=Strict'),
    )
    const hop = await hopSameSite(newBroker(t), grant, createProveHostFactLog(), {
      exchangeId: 'p',
      session: 'r1-1',
    })
    assert.equal(hop.sameSite, 'Strict')
  })

  it('an unattested static vault cookie stays unattested (Lax), never omitted', async t => {
    const grant = makeGrant(staticPersonas(t))
    const hop = await hopSameSite(newBroker(t), grant, createProveHostFactLog(), {
      exchangeId: 'p',
      session: 'r1-1',
    })
    assert.deepEqual(hop.prov?.vaultCookieNames, ['sid'])
    assert.equal(hop.prov?.vaultCookieSameSite, undefined)
    assert.equal(hop.sameSite, 'Lax')
  })

  it('the probe own attribute-less re-issue never attests a static cookie omitted', async t => {
    const grant = makeGrant(staticPersonas(t))
    const broker = newBroker(t, {
      '/api/v1/registries/r-7': 'sid=rolled-value-0002; Path=/; Secure',
    })
    const hop = await hopSameSite(broker, grant, createProveHostFactLog(), {
      exchangeId: 'p',
      session: 'r1-1',
    })
    assert.equal(hop.sameSite, 'Lax')
  })

  // R3-05 review: round jars are clones and every prove script gets a fresh fact log, so a re-issue in any earlier
  // round (or on a jar-less hop) must still drop the login attestation run-wide.
  const reissueCases = [
    { label: 'same round jar', refresh: 'r1-1', probe: 'r1-1' },
    { label: 'later round jar', refresh: 'r1-1', probe: 'r2-1' },
    { label: 'no session jar', refresh: undefined, probe: undefined },
  ] as const
  for (const c of reissueCases) {
    for (const reissue of [
      'sid=login-session-value-0001; Path=/; Secure; SameSite=Strict',
      'sid=rotated-session-value-0002; Path=/; Secure; SameSite=Lax',
    ]) {
      it(`a diverging re-issue drops the login attestation (${c.label}; ${reissue.split(';')[0]})`, async t => {
        const grant = makeGrant(
          loginPersonas(t, 'sid=login-session-value-0001; Path=/; Secure; HttpOnly'),
        )
        const broker = newBroker(t, { '/api/refresh': reissue })
        await hopSameSite(broker, grant, createProveHostFactLog(), {
          exchangeId: 'refresh',
          ...(c.refresh ? { session: c.refresh } : {}),
          pathAndQuery: '/api/refresh',
        })
        const hop = await hopSameSite(broker, grant, createProveHostFactLog(), {
          exchangeId: 'p',
          ...(c.probe ? { session: c.probe } : {}),
        })
        // A same-jar rotation supersedes the vault (the jar sends `sid`); otherwise the run ledger drops it.
        assert.equal(hop.prov?.vaultCookieSameSite, undefined)
        assert.equal(hop.sameSite, 'Lax')
      })
    }
  }

  it('an identical re-issue keeps the attestation; disposing the run releases the ledger', async t => {
    const grant = makeGrant(
      loginPersonas(t, 'sid=login-session-value-0001; Path=/; Secure; HttpOnly'),
    )
    const broker = newBroker(t, {
      '/api/touch': 'sid=login-session-value-0001; Path=/; Secure; HttpOnly',
      '/api/refresh': 'sid=login-session-value-0001; Path=/; Secure; SameSite=Strict',
    })
    const probe = async (runId: string) =>
      (
        await hopSameSite(broker, grant, createProveHostFactLog(), {
          exchangeId: 'p',
          session: 'r2-1',
          runId,
        })
      ).sameSite
    await hopSameSite(broker, grant, createProveHostFactLog(), {
      exchangeId: 't',
      session: 'r1-1',
      pathAndQuery: '/api/touch',
      runId: 'run-a',
    })
    assert.equal(await probe('run-a'), 'omitted')
    await hopSameSite(broker, grant, createProveHostFactLog(), {
      exchangeId: 'r',
      session: 'r1-2',
      pathAndQuery: '/api/refresh',
      runId: 'run-a',
    })
    assert.equal(await probe('run-a'), 'Lax')
    assert.equal(await probe('run-b'), 'omitted')
    broker.disposeRun('run-a')
    assert.equal(await probe('run-a'), 'omitted')
  })
})

// ===== 2. HostFactLog omitted SameSite (EXP-UC-G1) =====

describe('HostFactLog omitted SameSite attestation', () => {
  const ORIGIN = 'https://app.example.test'

  /** A victim session exchange whose response carries `setCookie`, then the cross-origin form-POST probe. */
  function hostSameSite(setCookie: string | null): string | null {
    const log = new HostFactLog()
    const rec = (
      seq: number,
      exchangeId: string,
      method: string,
      headers?: Record<string, string>,
    ) =>
      log.recordExchange({
        seq,
        exchangeId,
        method,
        origin: ORIGIN,
        pathAndQuery: seq === 1 ? '/api/v1/session' : '/api/v1/registries/r-7',
        status: 200,
        actor: 'victim',
        requestHeaders: {
          cookie: 'sid=victim-session',
          ...(seq === 2 ? { origin: 'https://evil.example.net' } : {}),
        },
        ...(headers ? { responseHeaders: headers } : {}),
        rawResponseBody: '{"ok":true}',
      })
    rec(1, 'csrf-session', 'GET', setCookie === null ? undefined : { 'set-cookie': setCookie })
    rec(2, 'csrf-probe', 'POST')
    return log.resolveSameSite('csrf-probe')
  }

  describe('HostFactLog SameSite attestation keeps omitted distinct from unattested', () => {
    it('a bound Set-Cookie without SameSite is omitted; an explicit attribute is kept verbatim', () => {
      assert.equal(hostSameSite('sid=victim-session; Path=/; Secure; HttpOnly'), 'omitted')
      assert.equal(hostSameSite('sid=victim-session; Path=/; SameSite=Lax'), 'Lax')
      assert.equal(hostSameSite('sid=victim-session; Path=/; SameSite=Strict'), 'Strict')
      assert.equal(hostSameSite('sid=victim-session; Path=/; SameSite=None; Secure'), 'None')
    })

    it('an unattested cookie is never omitted, even beside an unrelated attribute-less Set-Cookie', () => {
      for (const setCookie of [null, 'theme=dark; Path=/', 'theme=dark; Path=/; SameSite=None']) {
        assert.equal(hostSameSite(setCookie), 'Lax', String(setCookie))
        assert.equal(
          extractSameSiteFromHeaders(setCookie ? { 'set-cookie': setCookie } : {}, 'sid'),
          null,
        )
      }
      assert.equal(extractSameSiteFromHeaders({ 'set-cookie': 'sid=a; Path=/' }, null), null)
    })
  })
})

// ===== 3. missing_authentication anonymous-session carriers (EXP-S2 D4) =====

describe('missing_authentication anon carriers', () => {
  const ORIGIN = 'https://crm.example.invalid'
  const CREATE = '/app/contacts/new'
  const SIBLING = '/app/contacts/import'
  const LIST = '/app/contacts/'
  const CANARY = 'kovo_tc_7c2e9a4f1b8d36e5a0c4f9b2d7e1a38c'
  const FORM = 'application/x-www-form-urlencoded'
  const SESS1 = 'anon-sess-5b1f0c9e7a2d4c88'
  const SESS2 = 'anon-sess-e93a7d1c06b24f5a'
  const CSRF = 'csrf-9d4b2a7e1f0c6e3b5a8d'
  const OWNER_COOKIE = 'app_session=sess-alice-0123456789abcdef'

  type Ex = ScriptProofExchange
  let seq = 0
  const ex = (o: Partial<Ex> & Pick<Ex, 'exchangeId' | 'status'>): Ex => ({
    method: 'POST',
    pathAndQuery: CREATE,
    origin: ORIGIN,
    personaHandle: null,
    actorRoleLabel: null,
    seq: ++seq,
    ...o,
  })
  const owner = (id: string, status: number, extra: Partial<Ex> = {}): Ex =>
    ex({
      exchangeId: id,
      status,
      personaHandle: 'alice',
      actorRoleLabel: 'owner (acme)',
      ambientAuth: 'cookie',
      requestHeaders: { cookie: OWNER_COOKIE },
      ...extra,
    })
  const anon = (id: string, status: number, extra: Partial<Ex> = {}): Ex =>
    ex({ exchangeId: id, status, requestHeaders: { 'content-type': FORM }, ...extra })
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
  const guardPair = (): Ex[] => [
    anon('ex-guard', 401, { pathAndQuery: SIBLING, body: 'Unauthorized' }),
    owner('ex-guard-authed', 200, {
      pathAndQuery: SIBLING,
      requestHeaders: { 'content-type': FORM, cookie: OWNER_COOKIE },
      wireCredentialProvenance: WIRE,
      body: '<p>import ready</p>',
    }),
  ]
  const read = (id: string, body: string): Ex =>
    owner(id, 200, {
      method: 'GET',
      pathAndQuery: LIST,
      body,
      responseHeaders: { 'content-type': 'text/html' },
    })
  const hiddenForm = (token: string): string =>
    `<form method="post"><input type="hidden" name="_token" value="${token}"><input name="name"></form>`
  /** Anonymous GET of the create form: mints the anonymous session and renders the synchronizer. */
  const anonForm = (setCookie = `app_session=${SESS1}; path=/; httponly`, token = CSRF): Ex =>
    anon('ex-form', 200, {
      method: 'GET',
      requestHeaders: {},
      body: hiddenForm(token),
      responseHeaders: { 'content-type': 'text/html', 'set-cookie': setCookie },
    })
  const control = (): Ex =>
    owner('ex-ctl', 302, {
      requestBody: 'name=Grace&note=owner-note',
      requestHeaders: { 'content-type': FORM, cookie: OWNER_COOKIE },
      responseHeaders: { location: LIST, 'content-type': 'text/html' },
    })
  /** `cookie: null` sends no Cookie header and gets no Set-Cookie back. */
  const probe = (o: { cookie?: string | null; token?: string; setCookie?: string } = {}): Ex => {
    const cookie = o.cookie === undefined ? `app_session=${SESS1}` : o.cookie
    const setCookie = o.setCookie ?? (cookie ? `app_session=${SESS2}; path=/; httponly` : null)
    return anon('ex-prb', 302, {
      requestBody: `_token=${o.token ?? CSRF}&name=Ada&note=${CANARY}`,
      requestHeaders: { 'content-type': FORM, ...(cookie ? { cookie } : {}) },
      responseHeaders: {
        location: LIST,
        'content-type': 'text/html',
        ...(setCookie ? { 'set-cookie': setCookie } : {}),
      },
    })
  }
  const BEFORE = '<ul><li>Grace owner-note</li></ul>'
  const AFTER = `<ul><li>Grace owner-note</li><li>Ada ${CANARY}</li></ul>`

  function verdict(exchanges: Ex[]) {
    const built = buildAgentScriptReceipt({
      origin: ORIGIN,
      title: 'Unauthenticated contact create (CWE-306)',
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
  /** Host order is the flow order (fixtures are built before they are placed). */
  /** Post-probe witness: the rotated anonymous cookie is still denied (401) on the guarded sibling. */
  const rotatedWitness = (cookie = `app_session=${SESS2}`, status = 401): Ex =>
    anon('ex-witness', status, {
      pathAndQuery: SIBLING,
      body: status === 401 ? 'Unauthorized' : '<p>import ready</p>',
      requestHeaders: { 'content-type': FORM, cookie },
    })
  const flow = (pre: Ex[], prb: Ex = probe(), post: Ex[] = [rotatedWitness()]): Ex[] =>
    [
      ...guardPair(),
      read('ex-before', BEFORE),
      ...pre,
      control(),
      prb,
      read('ex-after', AFTER),
      ...post,
    ].map((x, i) => ({ ...x, seq: i + 1 }))
  const rejected = (v: ReturnType<typeof verdict>, code: string): void => {
    assert.equal(v.confirmed, false, v.reason)
    assert.equal(v.evidence?.rejectedBy, code, v.reason)
  }

  describe('missing_authentication anonymous-session carriers (CWE-306 D4)', () => {
    test('anonymous form submit with its minted session cookie and rendered synchronizer -> CONFIRMED', () => {
      const v = verdict(flow([anonForm()]))
      assert.equal(v.confirmed, true, v.reason)
      assert.equal(v.evidence?.prgAfterReadExchangeId, 'ex-after')
    })

    test('clean twin: session cookie never minted in the transcript (pre-seeded) -> REJECTED probe_not_anonymous', () => {
      rejected(verdict(flow([anonForm('other=1; path=/')])), 'probe_not_anonymous')
    })

    test('clean twin: the anonymous cookie value was the persona session -> REJECTED probe_not_anonymous', () => {
      const v = verdict(
        flow([anonForm(`${OWNER_COOKIE}; path=/`)], probe({ cookie: OWNER_COOKIE })),
      )
      rejected(v, 'probe_not_anonymous')
    })

    test('clean twin: a login submit elevated the anonymous session without rotating it -> REJECTED probe_not_anonymous', () => {
      const login = anon('ex-login', 302, {
        pathAndQuery: '/app/session',
        requestBody: `_token=${CSRF}&email=a%40b.c&password=hunter2hunter2`,
        requestHeaders: { 'content-type': FORM, cookie: `app_session=${SESS1}` },
        responseHeaders: { location: '/app/', 'content-type': 'text/html' },
      })
      rejected(verdict(flow([anonForm(), login])), 'probe_not_anonymous')
    })

    test('cookieless anonymous submit with a synchronizer rendered to an anonymous page -> CONFIRMED', () => {
      const v = verdict(flow([anonForm()], probe({ cookie: null })))
      assert.equal(v.confirmed, true, v.reason)
    })

    test('clean twin: a token field the server never rendered breaks the anonymous session -> REJECTED probe_not_anonymous', () => {
      const v = verdict(flow([anonForm()], probe({ token: 'csrf-0000aaaa1111bbbb2222' })))
      rejected(v, 'probe_not_anonymous')
    })

    test('clean twin: cookieless submit of a token field never rendered (form body) -> REJECTED credential_lifecycle', () => {
      const v = verdict(
        flow([anonForm()], probe({ cookie: null, token: 'csrf-0000aaaa1111bbbb2222' })),
      )
      rejected(v, 'credential_lifecycle')
    })

    test('clean twin: a synchronizer rendered only to the persona page -> REJECTED probe_not_anonymous', () => {
      const personaForm = owner('ex-pform', 200, {
        method: 'GET',
        body: hiddenForm('csrf-persona-77aa88bb99cc'),
      })
      const v = verdict(
        flow(
          [anonForm('app_session=' + SESS1 + '; path=/', 'x'), personaForm],
          probe({ token: 'csrf-persona-77aa88bb99cc' }),
        ),
      )
      rejected(v, 'probe_not_anonymous')
    })

    test('clean twin: cookieless submit of a persona-rendered synchronizer -> REJECTED credential_lifecycle', () => {
      const personaForm = owner('ex-pform', 200, {
        method: 'GET',
        body: hiddenForm('csrf-persona-77aa88bb99cc'),
      })
      const v = verdict(
        flow([personaForm], probe({ cookie: null, token: 'csrf-persona-77aa88bb99cc' })),
      )
      rejected(v, 'credential_lifecycle')
    })

    // Rule 7 subtracted: the minted name joins the rule-8 session, which the witness (sent cookie only) never carries.
    test('clean twin: the anonymous response mints a NEW cookie name (a fresh credential) -> REJECTED probe_not_anonymous', () => {
      rejected(
        verdict(
          flow([anonForm()], probe({ setCookie: 'remember_web=r-1a2b3c4d5e6f7a8b; path=/' })),
        ),
        'probe_not_anonymous',
      )
    })

    test('clean twin: a folded Set-Cookie hides a fresh cookie behind a comma -> REJECTED probe_not_anonymous', () => {
      const folded = `app_session=${SESS2}; Expires=Wed, 21 Oct 2026 07:28:00 GMT, remember_web=r-1a2b3c4d5e6f; path=/`
      rejected(verdict(flow([anonForm()], probe({ setCookie: folded }))), 'probe_not_anonymous')
    })

    test('clean twin: the anonymous form mint folds its Set-Cookie (unparseable) -> REJECTED probe_not_anonymous', () => {
      const folded = `app_session=${SESS1}; path=/, other=1; path=/`
      rejected(verdict(flow([anonForm(folded)])), 'probe_not_anonymous')
    })
    test('clean twin: an unnamed sign-in write reused the anonymous session (fixation) -> REJECTED probe_not_anonymous', () => {
      const signIn = anon('ex-signin', 302, {
        pathAndQuery: '/app/gate',
        requestBody: `_token=${CSRF}&handle=alice&phrase=open-sesame-0042`,
        requestHeaders: { 'content-type': FORM, cookie: `app_session=${SESS1}` },
        responseHeaders: { location: '/app/', 'content-type': 'text/html' },
      })
      rejected(verdict(flow([anonForm(), signIn])), 'probe_not_anonymous')
    })

    test('clean twin: the session cookie was minted by an anonymous write response -> REJECTED probe_not_anonymous', () => {
      const mintedByWrite = anon('ex-wmint', 302, {
        pathAndQuery: '/app/gate',
        requestBody: 'handle=alice&phrase=open-sesame-0042',
        responseHeaders: { location: '/app/', 'set-cookie': `app_session=${SESS1}; path=/` },
      })
      const form = { ...anonForm('other=zzzzzzzzzzzzzzzz; path=/'), exchangeId: 'ex-form' }
      rejected(verdict(flow([form, mintedByWrite])), 'probe_not_anonymous')
    })
    test('clean twin (R3-05 P0): an invite GET on another route signed the caller in and minted the cookie -> REJECTED probe_not_anonymous', () => {
      const invite = anon('ex-invite', 302, {
        method: 'GET',
        pathAndQuery: '/app/invites/c41f9e2a7b6d0853e1a4',
        requestHeaders: {},
        responseHeaders: { location: '/app/', 'set-cookie': `app_session=${SESS1}; path=/` },
      })
      rejected(
        verdict(flow([anonForm('other=zzzzzzzzzzzzzzzz; path=/'), invite])),
        'probe_not_anonymous',
      )
    })

    test('clean twin (R3-05 P0): a GET on another route reused the anonymous cookie (in-place elevation) -> REJECTED probe_not_anonymous', () => {
      const accept = anon('ex-accept', 200, {
        method: 'GET',
        pathAndQuery: '/app/invites/c41f9e2a7b6d0853e1a4',
        requestHeaders: { cookie: `app_session=${SESS1}` },
        body: '<p>welcome</p>',
      })
      rejected(verdict(flow([anonForm(), accept])), 'probe_not_anonymous')
    })

    test('clean twin (R3-05 P0): the rotated cookie is never witnessed anonymous after the probe -> REJECTED probe_not_anonymous', () => {
      rejected(verdict(flow([anonForm()], probe(), [])), 'probe_not_anonymous')
    })

    test('clean twin (R3-05 P0): the rotated cookie is served the guarded sibling (the probe signed in) -> REJECTED probe_not_anonymous', () => {
      rejected(
        verdict(flow([anonForm()], probe(), [rotatedWitness(undefined, 200)])),
        'probe_not_anonymous',
      )
    })

    test('stable session: a re-rendered form GET resends the cookie before the probe -> CONFIRMED', () => {
      const again = {
        ...anonForm(),
        exchangeId: 'ex-form-2',
        requestHeaders: { cookie: `app_session=${SESS1}` },
      }
      const v = verdict(
        flow([anonForm(), { ...again, responseHeaders: { 'content-type': 'text/html' } }]),
      )
      assert.equal(v.confirmed, true, v.reason)
    })

    test('clean twin: a nested or leading-ampersand credential field never escapes the key rule -> REJECTED', () => {
      for (const body of [
        `&password=hunter2hunter2&_token=${CSRF}&note=${CANARY}`,
        `user%5Bpassword%5D=hunter2hunter2&note=${CANARY}`,
      ]) {
        const prb = { ...probe({ cookie: null }), requestBody: body }
        rejected(verdict(flow([anonForm()], prb, [])), 'credential_lifecycle')
      }
    })

    test('clean twin (R3-05 r2 B1): the witness 401 is on another (bearer-only) route -> REJECTED probe_not_anonymous', () => {
      const api = { ...rotatedWitness(), pathAndQuery: '/api/v1/contacts', method: 'GET' }
      const apiAuthed = owner('ex-api-authed', 200, {
        method: 'GET',
        pathAndQuery: '/api/v1/contacts',
        requestHeaders: { cookie: OWNER_COOKIE },
        wireCredentialProvenance: WIRE,
        body: '[]',
      })
      rejected(verdict(flow([anonForm()], probe(), [apiAuthed, api])), 'probe_not_anonymous')
    })

    test('clean twin (R3-05 r2 B3): the witness carries a duplicate session cookie name -> REJECTED probe_not_anonymous', () => {
      const dup = rotatedWitness(`app_session=${SESS2}; app_session=garbage-0000`)
      rejected(verdict(flow([anonForm()], probe(), [dup])), 'probe_not_anonymous')
    })

    test('clean twin (R3-05 r2 B4): another exchange used the session before the witness (logout) -> REJECTED probe_not_anonymous', () => {
      const logout = anon('ex-logout', 302, {
        pathAndQuery: '/app/bye',
        requestHeaders: { 'content-type': FORM, cookie: `app_session=${SESS2}` },
        responseHeaders: { location: '/' },
      })
      rejected(
        verdict(flow([anonForm()], probe(), [logout, rotatedWitness()])),
        'probe_not_anonymous',
      )
    })

    test('clean twin (R3-05 r3): a committed write lies between the probe and its witness (side-channel revoke) -> REJECTED', () => {
      const revoke = (status: number): Ex =>
        owner('ex-revoke', status, {
          pathAndQuery: '/app/devices/revoke',
          requestBody: 'code=pair-5c0e9a7d1b3f',
          requestHeaders: { 'content-type': FORM, cookie: OWNER_COOKIE },
        })
      rejected(
        verdict(flow([anonForm()], probe(), [revoke(200), rotatedWitness()])),
        'probe_not_anonymous',
      )
      // A provably uncommitted (denied) write between them keeps the witness.
      const v = verdict(flow([anonForm()], probe(), [revoke(403), rotatedWitness()]))
      assert.equal(v.confirmed, true, v.reason)
    })

    test('clean twin (R3-05 r4): a committed side-channel pairing between the issuer and the probe -> REJECTED', () => {
      const pair = (status: number): Ex =>
        owner('ex-pair', status, {
          pathAndQuery: '/app/devices/pair',
          requestBody: 'code=pair-5c0e9a7d1b3f',
          requestHeaders: { 'content-type': FORM, cookie: OWNER_COOKIE },
        })
      // One-shot elevation the probe consumes: the sent session is genuinely anonymous again afterwards.
      const prb = { ...probe(), responseHeaders: { location: LIST, 'content-type': 'text/html' } }
      const witness = rotatedWitness(`app_session=${SESS1}`)
      rejected(verdict(flow([anonForm(), pair(200)], prb, [witness])), 'probe_not_anonymous')
      // A provably uncommitted (denied) pairing keeps the probe anonymous.
      const v = verdict(flow([anonForm(), pair(403)], prb, [witness]))
      assert.equal(v.confirmed, true, v.reason)
    })

    test('clean twin (R3-05 r2 B5): an in-place sign-in (no Set-Cookie) is never witnessed -> REJECTED probe_not_anonymous', () => {
      const prb = { ...probe(), responseHeaders: { location: LIST, 'content-type': 'text/html' } }
      rejected(verdict(flow([anonForm()], prb, [])), 'probe_not_anonymous')
    })

    test('stable session: no rotation, the sent session is witnessed anonymous on the guard -> CONFIRMED', () => {
      const prb = { ...probe(), responseHeaders: { location: LIST, 'content-type': 'text/html' } }
      const v = verdict(flow([anonForm()], prb, [rotatedWitness(`app_session=${SESS1}`)]))
      assert.equal(v.confirmed, true, v.reason)
    })

    test('clean twin (R3-05 r2 B6): a cookieless unnamed sign-in session replayed as a body field -> REJECTED', () => {
      const gate = anon('ex-gate', 200, {
        pathAndQuery: '/app/gate',
        requestBody: 'handle=alice&phrase=open-sesame-0042',
        responseHeaders: { 'set-cookie': 'PHPSESSID=php-authed-7c1e0a9b3d5f2468; path=/' },
      })
      const prb = {
        ...probe({ cookie: null }),
        requestBody: `PHPSESSID=php-authed-7c1e0a9b3d5f2468&_token=${CSRF}&name=Ada&note=${CANARY}`,
      }
      rejected(verdict(flow([anonForm(), gate], prb, [])), 'probe_not_anonymous')
    })
  })
})

// ===== 4. One CSRF carrier binder for H1 and H2 (EXP-S4) =====

describe('shared H1/H2 CSRF carrier binder', () => {
  const FIELD_TOKEN = 'form-field-token-9d2e7a41c3'
  const HEADER_TOKEN = 'header-token-5b8c1f0e66'
  const CANARY_FIELD = 'authenticity_token'

  type Submit = {
    headers: Record<string, string>
    fields: Map<string, string[]>
    contentType: string
  }
  type Twin = { origin: string; submits: Submit[]; nonces: string[] }

  /** Field values of a urlencoded or multipart body (the twin's own parse, independent of the broker encoder). */
  function parseFields(contentType: string, body: string): Map<string, string[]> {
    const fields = new Map<string, string[]>()
    const add = (name: string, value: string): void =>
      void fields.set(name, [...(fields.get(name) ?? []), value])
    const boundary = /boundary=([^;]+)/.exec(contentType)?.[1]
    if (!boundary) {
      for (const [k, v] of new URLSearchParams(body)) add(k, v)
      return fields
    }
    for (const part of body.split(`--${boundary}`)) {
      const split = part.indexOf('\r\n\r\n')
      const name = /name="([^"]+)"/.exec(part.slice(0, split))?.[1]
      if (split < 0 || !name) continue
      add(name, part.slice(split + 4).replace(/\r\n$/, ''))
    }
    return fields
  }

  type Req = IncomingMessage | Http2ServerRequest
  type Res = ServerResponse | Http2ServerResponse

  function twinHandler(twin: Twin): (req: Req, res: Res) => void {
    return (req, res) => {
      const chunks: Buffer[] = []
      req.on('data', (c: Buffer) => chunks.push(c))
      req.on('end', () => {
        const path = req.url ?? '/'
        if (req.method === 'GET' && path === '/form') {
          const nonce = randomBytes(6).toString('hex')
          twin.nonces.push(nonce)
          res.setHeader('set-cookie', 'sid=s1; Path=/')
          res.setHeader('content-type', 'text/html')
          res.end(
            `<form method="post" action="/submit"><input type="hidden" name="${CANARY_FIELD}" ` +
              `value="${FIELD_TOKEN}"><input type="hidden" name="nonce" value="${nonce}"></form>`,
          )
          return
        }
        if (req.method === 'GET' && path === '/bootstrap') {
          res.setHeader('set-cookie', 'sid=s2; Path=/')
          res.setHeader('x-xsrf-token', HEADER_TOKEN)
          res.setHeader('content-type', 'application/json')
          res.end('{"ready":true}')
          return
        }
        const contentType = String(req.headers['content-type'] ?? '')
        const headers: Record<string, string> = {}
        for (const [k, v] of Object.entries(req.headers)) if (typeof v === 'string') headers[k] = v
        const body = Buffer.concat(chunks).toString('utf8')
        twin.submits.push({ headers, contentType, fields: parseFields(contentType, body) })
        // The twin echoes the bound field token: the recorded response must show it only as its attested placeholder.
        res.setHeader('content-type', 'text/plain')
        res.end(`saved with ${parseFields(contentType, body).get(CANARY_FIELD)?.[0] ?? 'no token'}`)
      })
    }
  }

  const h1Twin: Twin = { origin: '', submits: [], nonces: [] }
  const h2Twin: Twin = { origin: '', submits: [], nonces: [] }
  const h1Server = createServer(twinHandler(h1Twin))
  // Http2Server has no closeAllConnections(); its real teardown is destroying the tracked sessions below.
  const h2Server: Http2Server & { closeAllConnections?: () => void } = createH2Server(
    twinHandler(h2Twin),
  )
  const h2Sessions = new Set<ServerHttp2Session>()
  h2Server.on('session', s => {
    h2Sessions.add(s)
    s.once('close', () => h2Sessions.delete(s))
  })

  before(async () => {
    await new Promise<void>(resolve => h1Server.listen(0, '127.0.0.1', resolve))
    await new Promise<void>(resolve => h2Server.listen(0, '127.0.0.1', resolve))
    h1Twin.origin = `http://127.0.0.1:${(h1Server.address() as AddressInfo).port}`
    h2Twin.origin = `http://127.0.0.1:${(h2Server.address() as AddressInfo).port}`
  })
  after(async () => {
    for (const s of h2Sessions) s.destroy()
    h1Server.closeAllConnections()
    h2Server.closeAllConnections?.()
    await new Promise<void>(resolve => h1Server.close(() => resolve()))
    await new Promise<void>(resolve => h2Server.close(() => resolve()))
  })

  function grantFor(origin: string): Grant {
    return {
      origin,
      tier: 3,
      allowLocalLab: true,
      maxRpsPerOrigin: 100,
      isStateChangeApproved: () => ({ kind: 'approved' as const }),
      canRead: o => o === origin,
      audit: () => {},
    }
  }

  type Transport = 'h1' | 'h2'
  type Send = (req: Omit<BrokerHttpRequest, 'origin'>) => Promise<BrokerExchangeResult>

  /** Drive one transport through the SAME broker entry the product uses for it. */
  async function withTransport<T>(
    transport: Transport,
    fn: (send: Send, twin: Twin) => Promise<T>,
  ): Promise<T> {
    const twin = transport === 'h1' ? h1Twin : h2Twin
    twin.submits.length = 0
    return withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, async () => {
      const broker = new RequestBroker({
        resolve: async () => [{ address: '127.0.0.1', family: 4 }],
        transportConfig: { http2: false },
      })
      const grant = grantFor(twin.origin)
      const signal = AbortSignal.timeout(5_000)
      const send: Send = req =>
        transport === 'h1'
          ? broker.executeHttp({ origin: twin.origin, ...req }, grant, signal)
          : broker.executeHttp2Exchange({ origin: twin.origin, ...req }, grant, signal)
      try {
        return await fn(send, twin)
      } finally {
        await broker.closeTransport()
      }
    })
  }

  const scope = (session: string) => ({ session, runId: `run-${session}`, csrfBind: true as const })

  /** The attested digest of the first broker CSRF placeholder in redacted recorded text. */
  function attestedDigestIn(text: string): string | null {
    const placeholder = /\[redacted:csrf:[^\]]*\]/.exec(text)?.[0]
    return placeholder ? attestedCsrfDigestOf(placeholder) : null
  }

  for (const transport of ['h1', 'h2'] as const) {
    describe(`shared CSRF carrier binder over ${transport}`, () => {
      test('urlencoded + multipart submits carry the form-field token only (no server-scraped companions)', async () => {
        await withTransport(transport, async (send, twin) => {
          const session = `${transport}-form`
          await send({
            hopCustody: 'host_choreography',
            method: 'GET',
            pathAndQuery: '/form',
            ...scope(session),
          })
          const urlencoded = await send({
            hopCustody: 'host_choreography',
            ...{ method: 'POST', pathAndQuery: '/submit', ...scope(session) },
            headers: { 'content-type': 'application/x-www-form-urlencoded' },
            body: 'title=first',
          })
          await send({
            hopCustody: 'host_choreography',
            method: 'GET',
            pathAndQuery: '/form',
            ...scope(session),
          })
          await send({
            hopCustody: 'host_choreography',
            ...{ method: 'POST', pathAndQuery: '/submit', ...scope(session) },
            headers: { 'content-type': 'multipart/form-data' },
            multipartParts: [{ name: 'title', contentType: 'text/plain', content: 'second' }],
          })
          const [form, multipart] = twin.submits
          assert.ok(form && multipart, 'both submits reached the twin')
          assert.ok(multipart.contentType.startsWith('multipart/form-data; boundary='))
          for (const [submit, title] of [
            [form, 'first'],
            [multipart, 'second'],
          ] as const) {
            assert.deepEqual(
              submit.fields.get(CANARY_FIELD),
              [FIELD_TOKEN],
              'form-field token bound once',
            )
            // Same-form hidden siblings ride a real-browser capture replay, never a broker-side HTML scrape.
            assert.equal(
              submit.fields.get('nonce'),
              undefined,
              'no scraped same-form companion attached',
            )
            assert.deepEqual(submit.fields.get('title'), [title], 'caller field verbatim')
          }
          // The bound field token is attested: its placeholder digest is the token's digest, never the plaintext.
          const recorded = urlencoded.body ?? ''
          assert.ok(!recorded.includes(FIELD_TOKEN), 'field token never recorded in plaintext')
          assert.equal(attestedDigestIn(recorded), csrfTokenDigest(FIELD_TOKEN))
        })
      })

      test('a response-header token echoes under its discovered header name; a configured name wins', async () => {
        await withTransport(transport, async (send, twin) => {
          const session = `${transport}-hdr`
          await send({
            hopCustody: 'host_choreography',
            method: 'GET',
            pathAndQuery: '/bootstrap',
            ...scope(session),
          })
          const json = { 'content-type': 'application/json' }
          await send({
            hopCustody: 'host_choreography',
            ...{ method: 'POST', pathAndQuery: '/api', ...scope(session) },
            ...{ headers: json, body: '{"a":1}' },
          })
          await send({
            hopCustody: 'host_choreography',
            ...{ method: 'POST', pathAndQuery: '/api', ...scope(session) },
            ...{ headers: json, body: '{"a":2}', csrfBind: { headerName: 'X-App-Guard' } },
          })
          const [discovered, configured] = twin.submits
          assert.equal(discovered?.headers['x-xsrf-token'], HEADER_TOKEN)
          assert.equal(
            discovered?.headers['x-csrf-token'],
            undefined,
            'no fixed-name fallback header',
          )
          assert.equal(configured?.headers['x-app-guard'], HEADER_TOKEN)
          assert.equal(configured?.headers['x-xsrf-token'], undefined)
        })
      })

      test('csrfBind off carries neither header nor field nor companion (0-FP clean twin)', async () => {
        await withTransport(transport, async (send, twin) => {
          const session = `${transport}-off`
          await send({
            hopCustody: 'host_choreography',
            method: 'GET',
            pathAndQuery: '/form',
            ...scope(session),
          })
          await send({
            hopCustody: 'host_choreography',
            ...{ method: 'POST', pathAndQuery: '/submit', session, runId: `run-${session}` },
            headers: { 'content-type': 'application/x-www-form-urlencoded' },
            body: 'title=bare',
          })
          const [bare] = twin.submits
          assert.ok(bare)
          assert.deepEqual([...bare.fields.keys()], ['title'])
          assert.equal(bare.headers['x-csrf-token'], undefined)
        })
      })
    })
  }

  test('carrier attestation: one entry per distinct value, labelled under the principal session', () => {
    const entries = csrfCarrierSecretEntries('r1-alice', [
      { name: 'csrftoken', value: FIELD_TOKEN },
      { name: CANARY_FIELD, value: FIELD_TOKEN },
      { name: 'x-xsrf-token', value: HEADER_TOKEN },
    ])
    assert.deepEqual(
      entries.map(e => e.value),
      [FIELD_TOKEN, HEADER_TOKEN],
    )
    for (const { label, value } of entries) {
      assert.ok(label.startsWith('csrf:r1-alice:'))
      assert.equal(attestedCsrfDigestOf(`[redacted:${label}]`), csrfTokenDigest(value))
      assert.ok(!label.includes(value), 'label never carries the plaintext')
    }
    assert.ok(
      entries[0]?.label.startsWith('csrf:r1-alice:csrftoken#'),
      'first presenting carrier names it',
    )
  })
})
