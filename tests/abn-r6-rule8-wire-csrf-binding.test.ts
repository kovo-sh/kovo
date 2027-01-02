/**
 * `missing_authentication` (CWE-306) anon-carrier Rule 8 (ABN R6): the sealed, non-secret `WireCsrfBinding` the broker's
 * CSRF binder stamps BEFORE outbound redaction lets a CSRF-bound flow confirm after the wire plane reads
 * `x-csrftoken: [redacted]` / `csrftoken=[redacted:csrf:...]`, where the ABN R5 plaintext header == cookie test can no
 * longer see a copy. Wordlist-free: the binding names the header the binder injected and the one non-vault,
 * non-`HttpOnly` jar cookie it copied; the kernel re-checks uniqueness, issuance, vault custody and (when both are
 * unredacted) plaintext equality, and Rule 8 refuses binder-attached companion fields or carriers the witness lacks.
 *
 * Part 1 drives the real binder (`bindCsrfCarrier` / `stampWireCsrfBinding`); part 2 drives the kernel through the real
 * `HostFactLog` projection (fact -> receipt transcript entry). Placeholder digests in part 2 are synthetic fills.
 */
import assert from 'node:assert/strict'
import { custodyCookieOfRecord } from '../src/server/boundary/custody/session-snapshot-codec.ts'
import { createHash } from 'node:crypto'
import { describe, test } from 'node:test'
import type { SessionJar } from '../src/server/boundary/transport/broker-jar.ts'
import {
  bindCsrfCarrier,
  type CsrfCarrierHop,
} from '../src/server/boundary/transport/broker-jar-csrf.ts'
import { stampWireCsrfBinding } from '../src/server/boundary/transport/broker-csrf-wire-stamp.ts'
import type {
  HostWireAuthCustody,
  WireBindingHmac,
  WireCsrfBinding,
} from '../src/server/core/ports/kernel-host-ports.ts'
import {
  buildWireCredentialProvenance,
  stageOutboundHeaders,
} from '../src/server/boundary/transport/broker-types.ts'
import { HostFactLog, type HostExchangeFactInput } from '../src/server/host-fact-log.ts'
import { verifyReceipt, type ScriptProofExchange } from '../src/server/proof-receipt.ts'
import { buildAgentScriptReceipt } from './helpers/agent-script-receipt.ts'
import { withRefusedVisitorReads } from './helpers/refused-visitor-reads.ts'

// ---------------------------------------------------------------------------------------------------------------------
// Part 1: the host binder stamp.
// ---------------------------------------------------------------------------------------------------------------------
const HOST = 'https://app-a.example.invalid'

function jarWith(
  cookies: ReadonlyArray<{ name: string; value: string; httpOnly?: boolean }>,
): SessionJar {
  const jar: SessionJar = {
    ...{ jarKey: 'jk', assignmentKey: 'ak', runId: 'default', assignmentId: 'a1', role: 'probe' },
    ...{
      session: 's1',
      scopeRevision: 0,
      cookies: new Map(),
      cleared: new Map(),
      csrfTokens: new Map(),
    },
    ...{ csrfWorkers: null, csrfWorker: null, roundBaseKey: null },
    ...{ browserEchoedCsrfValues: new Map(), secretSlots: new Map(), lineage: { value: 0 } },
    ...{ lifecycle: { kind: 'live' }, vaultRefreshedAt: 0, lastUsedAt: Date.now() },
  }
  for (const c of cookies)
    jar.cookies.set(`app-a.example.invalid\0/\0${c.name}`, {
      ...{
        key: c.name,
        origin: HOST,
        setAt: Date.now(),
        heldSince: Date.now(),
        rotatedFromResponse: false,
        vaultWrite: { kind: 'none' },
        liveSeeded: false,
      },
      writeCount: 1,
      cookie: custodyCookieOfRecord({
        ...{ name: c.name, value: c.value, domain: 'app-a.example.invalid', path: '/' },
        ...{ secure: true, httpOnly: c.httpOnly === true, issuedSameSite: 'Lax' },
      }),
    })
  return jar
}

function hop(jar: SessionJar, over: Partial<CsrfCarrierHop> = {}): CsrfCarrierHop {
  return {
    ...{
      jar,
      url: new URL(`${HOST}/app/notes/new`),
      method: 'POST',
      bind: true,
      crossOrigin: false,
    },
    callerHeaders: {},
    outboundHeaders: stageOutboundHeaders({ 'content-type': 'application/x-www-form-urlencoded' }),
    ...{ vaultHeaderNames: [], vaultCookies: new Map(), outgoingCookies: new Map() },
    ...{ body: 'title=Ada', multipartParts: undefined },
    ...over,
  }
}
const ports = {
  decodeToken: (raw: string) => raw,
  registerSecret: () => undefined,
}
const ANON_TOK = 'anon-csrf-4e1b7a9c3d5f2e80'

describe('ABN R6 host binder: sealed pre-redaction WireCsrfBinding', () => {
  test('a jar double-submit cookie the binder copies into its own header is stamped with its body carrier', () => {
    const jar = jarWith([{ name: 'csrftoken', value: ANON_TOK }])
    const h = hop(jar, { outgoingCookies: new Map([['csrftoken', ANON_TOK]]) })
    const bound = bindCsrfCarrier(h, ports)
    assert.equal(
      h.outboundHeaders['x-csrftoken'],
      ANON_TOK,
      'the binder injected the header itself',
    )
    assert.deepEqual(bound.wireBinding, {
      headerName: 'x-csrftoken',
      mirroredCookie: 'csrftoken',
      bodyFields: [{ name: 'csrftoken', kind: 'carrier' }],
    })
  })

  test('a caller-supplied header value is never stamped as host-bound', () => {
    const jar = jarWith([{ name: 'csrftoken', value: ANON_TOK }])
    const h = hop(jar, {
      outgoingCookies: new Map([['csrftoken', ANON_TOK]]),
      callerHeaders: { 'X-CSRFToken': ANON_TOK },
      outboundHeaders: stageOutboundHeaders({
        'content-type': 'application/x-www-form-urlencoded',
        'X-CSRFToken': ANON_TOK,
      }),
    })
    const b = bindCsrfCarrier(h, ports).wireBinding
    assert.equal(b?.headerName ?? null, null)
    assert.equal(b?.mirroredCookie ?? null, null)
  })

  test('the stamp never names a vault, HttpOnly, value-ambiguous or non-cookie mirror', () => {
    const base = {
      jar: jarWith([{ name: 'csrftoken', value: ANON_TOK }]),
      token: {
        value: ANON_TOK,
        sourceKind: 'cookie' as const,
        detectedName: 'csrftoken',
        updatedAt: 0,
      },
      injectedHeaderName: 'x-csrftoken',
      headerValue: ANON_TOK,
      decodeToken: ports.decodeToken,
      outgoingCookies: new Map([['csrftoken', ANON_TOK]]),
      vaultCookies: new Map<string, string>(),
      carrierField: 'csrfmiddlewaretoken',
      literalPlaceholderCarriers: [],
      before: {
        body: 'title=Ada',
        multipartParts: undefined,
        contentType: 'application/x-www-form-urlencoded',
      },
      after: {
        body: 'title=Ada',
        multipartParts: undefined,
        contentType: 'application/x-www-form-urlencoded',
      },
    }
    assert.equal(
      stampWireCsrfBinding(base)?.mirroredCookie,
      'csrftoken',
      'control: the clean stamp mirrors',
    )
    const vault = new Map([['csrftoken', ANON_TOK]])
    assert.equal(stampWireCsrfBinding({ ...base, vaultCookies: vault })?.mirroredCookie, null)
    const httpOnly = jarWith([{ name: 'csrftoken', value: ANON_TOK, httpOnly: true }])
    assert.equal(stampWireCsrfBinding({ ...base, jar: httpOnly })?.mirroredCookie, null)
    const shared = new Map([
      ['csrftoken', ANON_TOK],
      ['sessionid', ANON_TOK],
    ])
    assert.equal(stampWireCsrfBinding({ ...base, outgoingCookies: shared })?.mirroredCookie, null)
    const meta = { ...base.token, sourceKind: 'meta' as const }
    assert.equal(stampWireCsrfBinding({ ...base, token: meta })?.mirroredCookie, null)
    assert.equal(
      stampWireCsrfBinding({ ...base, injectedHeaderName: null }),
      null,
      'nothing bound: no stamp',
    )
  })

  test('attached body fields split into the binder carrier and same-form companions (multipart)', () => {
    const ct = 'multipart/form-data; boundary=kovoR6'
    const part = (k: string, v: string): string =>
      `--kovoR6\r\nContent-Disposition: form-data; name="${k}"\r\n\r\n${v}\r\n`
    const b = stampWireCsrfBinding({
      jar: jarWith([]),
      token: {
        value: ANON_TOK,
        sourceKind: 'hidden_input',
        detectedName: 'csrfmiddlewaretoken',
        updatedAt: 0,
      },
      injectedHeaderName: null,
      headerValue: ANON_TOK,
      decodeToken: ports.decodeToken,
      outgoingCookies: new Map(),
      vaultCookies: new Map(),
      carrierField: 'csrfmiddlewaretoken',
      literalPlaceholderCarriers: [],
      before: {
        body: `${part('title', 'Ada')}--kovoR6--\r\n`,
        multipartParts: undefined,
        contentType: ct,
      },
      after: {
        body: `${part('title', 'Ada')}${part('csrfmiddlewaretoken', ANON_TOK)}${part('form_nonce', 'n1')}--kovoR6--\r\n`,
        multipartParts: undefined,
        contentType: ct,
      },
    })
    assert.deepEqual(b, {
      headerName: null,
      mirroredCookie: null,
      bodyFields: [
        { name: 'csrfmiddlewaretoken', kind: 'carrier' },
        { name: 'form_nonce', kind: 'companion' },
      ],
    })
  })
})

// ---------------------------------------------------------------------------------------------------------------------
// Part 2: the kernel (Rule 8 / bare / out-of-band credential) over the real HostFactLog projection.
// ---------------------------------------------------------------------------------------------------------------------
type Ex = ScriptProofExchange & {
  readonly csrfWireBinding?: WireCsrfBinding
  readonly wireAuthCustody?: HostWireAuthCustody
}
type Wire = NonNullable<Ex['wireCredentialProvenance']>
const CREATE = '/app/notes/new'
const SIBLING = '/app/notes/import'
const LIST = '/app/notes/'
const CANARY = 'kovo_tc_8b1d4e7a2c5f3096b8e1d4a7c2f5e3b9'
const B = 'kovoR6Boundary'
const MP = `multipart/form-data; boundary=${B}`
const mp = (fields: ReadonlyArray<readonly [string, string]>): string =>
  fields
    .map(([k, v]) => `--${B}\r\nContent-Disposition: form-data; name="${k}"\r\n\r\n${v}\r\n`)
    .join('') + `--${B}--\r\n`
const IMPORT = mp([['file', 'a.csv']])
/** Synthetic host scrub placeholders (`broker-csrf-attestation.ts` form; digests are fills). */
const ANON_PH = `[redacted:csrf:anon-jar:csrftoken#sha256-${'a1'.repeat(32)}]`
const OWNER_PH = `[redacted:csrf:alice-jar:csrftoken#sha256-${'b2'.repeat(32)}]`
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
const hmac = (s: string): WireBindingHmac => s.padEnd(64, '0') as WireBindingHmac
const custody = (names: readonly string[]): HostWireAuthCustody => ({
  wireCredentialAtoms: names.map((name, i) => ({
    carrier: 'cookie',
    name,
    valueHmac: hmac(`c${i}`),
  })),
  setCookieTransitions: [],
  livenessAblatedAtomHmac: null,
  hostPersonaBinding: { kind: 'unbound' },
})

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
/** The persona's own form render: its jar's `csrftoken` is issued here (script-readable, never `HttpOnly`). */
const ownerForm = (attrs = ''): Ex =>
  owner('ex-owner-form', 200, {
    method: 'GET',
    requestHeaders: { cookie: `sessionid=${SESSION_PH}` },
    body: '<form method="post"></form>',
    responseHeaders: {
      'content-type': 'text/html',
      'set-cookie': `csrftoken=${OWNER_PH}; Path=/${attrs}`,
    },
    csrfWireBinding: undefined,
  })
const anonForm = anon('ex-form', 200, {
  method: 'GET',
  requestHeaders: {},
  body: '<form method="post" enctype="multipart/form-data"><input name="title"></form>',
  responseHeaders: { 'content-type': 'text/html', 'set-cookie': `${ANON_COOKIE}; Path=/` },
})
const anonBound = { cookie: ANON_COOKIE, 'x-csrftoken': SCRUB }
/** The anonymous PRG multipart create: cookie + binder header redacted, the binder's CSRF field only on the wire. */
const probe = (extra: Partial<Ex> = {}): Ex =>
  anon('ex-prb', 302, {
    requestBody: mp([
      ['title', 'Ada'],
      ['note', CANARY],
    ]),
    requestHeaders: { 'content-type': MP, ...anonBound },
    responseHeaders: { location: LIST, 'content-type': 'text/html' },
    csrfWireBinding: BINDING,
    ...extra,
  })
const witness = (extra: Partial<Ex> = {}): Ex =>
  anon('ex-witness', 401, {
    pathAndQuery: SIBLING,
    body: 'Unauthorized',
    requestBody: IMPORT,
    requestHeaders: { 'content-type': MP, ...anonBound },
    csrfWireBinding: BINDING,
    ...extra,
  })
/** The cookie-only authenticated sibling replay `a`. */
const sibling = (extra: Partial<Ex> = {}): Ex =>
  owner('ex-guard-authed', 200, {
    pathAndQuery: SIBLING,
    body: '<p>import ready</p>',
    requestBody: IMPORT,
    ...extra,
  })

/** `factLogFromScriptExchanges` plus the two ABN R6 host-fact fields (`HostExchangeFactInput`). */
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
      wireAuthCustody: x.wireAuthCustody,
    }
    log.recordExchange(
      Object.fromEntries(
        Object.entries(input).filter(([, v]) => v !== undefined),
      ) as unknown as HostExchangeFactInput,
    )
  }
  return log
}

/**
 * ABN R8 retest seam: every hop recorded through the REAL `recordBrokerExchange` (the Verify-Fix retest / Gate-6 tail,
 * `broker-prove-hop.ts`). An anonymous hop carries what the real broker builder stamps on an anonymous `session_jar` hop
 * (`buildWireCredentialProvenance`: `authenticated: true`, `cookie` + the binder header on its wire names); the fact log,
 * like the live seam, must keep only a persona hop's provenance.
 */
function retestFactLogOf(exchanges: readonly Ex[]): HostFactLog {
  const log = new HostFactLog()
  for (const x of exchanges) {
    const persona = x.personaHandle ?? null
    const jarNames = Object.entries(x.requestHeaders ?? {})
      .filter(([k]) => k.toLowerCase() === 'cookie')
      .flatMap(([, v]) => v.split(';').map(p => firstPair(p)[0]))
      .filter(Boolean)
    const wire =
      x.wireCredentialProvenance ??
      buildWireCredentialProvenance({
        outboundHeaders: { ...(x.requestHeaders ?? {}) },
        ...{ vaultHeaderNames: [], vaultCookieNames: [], jarCookieNames: jarNames },
        mergedCookieNames: jarNames,
        injectedCsrfHeaderName: x.csrfWireBinding?.headerName ?? undefined,
        ...{ personaHandle: null, session: 'anon-jar', authMutated: false },
      })
    const at = { origin: x.origin ?? HOST, method: x.method, pathAndQuery: x.pathAndQuery }
    log.recordBrokerExchange(
      x.exchangeId,
      {
        ...at,
        headers: { ...(x.requestHeaders ?? {}) },
        ...(typeof x.requestBody === 'string' ? { body: x.requestBody } : {}),
        ...(persona ? { persona } : {}),
      },
      {
        ...at,
        ...{ personaHandle: persona, status: x.status ?? 0, reqHeaders: {}, durationMs: 0 },
        ...{ respHeaders: x.responseHeaders ?? {}, body: x.body ?? '', bodyTruncated: false },
        wireCredentialProvenance: wire,
      },
      {
        actorRoleLabel: x.actorRoleLabel ?? null,
        ...(x.csrfWireBinding ? { csrfWireBinding: x.csrfWireBinding } : {}),
        ...(x.wireAuthCustody ? { wireAuthCustody: x.wireAuthCustody } : {}),
      },
    )
  }
  return log
}

/** Synthetic run-scoped broker HMAC (`WireBindingHmac`): equal values bind to equal atoms within the run. */
const atomHmac = (v: string): WireBindingHmac =>
  createHash('sha256').update(`run-r7\0${v}`).digest('hex') as WireBindingHmac
const firstPair = (raw: string): readonly [string, string] => {
  const eq = raw.indexOf('=')
  return [raw.slice(0, eq).trim(), raw.slice(eq + 1).trim()]
}
/** Broker custody of one hop: one cookie atom per pre-redaction `Cookie` pair, one transition per `Set-Cookie`. */
function custodyOf(x: Ex): HostWireAuthCustody {
  const cookies = Object.entries(x.requestHeaders ?? {})
    .filter(([k]) => k.toLowerCase() === 'cookie')
    .flatMap(([, v]) => v.split(';'))
    .filter(p => p.trim())
  const lines = String(x.responseHeaders?.['set-cookie'] ?? '')
    .split('\n')
    .filter(l => l.trim())
  return {
    wireCredentialAtoms: cookies.map(raw => {
      const [name, v] = firstPair(raw)
      return { carrier: 'cookie', name, valueHmac: atomHmac(v) }
    }),
    setCookieTransitions: lines.map(l => {
      const [name, v] = firstPair(l.split(';', 1)[0]!)
      return { kind: 'minted', name, valueHmac: atomHmac(v) }
    }),
    livenessAblatedAtomHmac: null,
    hostPersonaBinding: { kind: 'unbound' },
  }
}
/**
 * ABN R7 live seam (`live-egress.ts` records only the caller's own headers): the broker-injected `Cookie` and binder
 * `x-csrftoken` are absent from `requestHeaders`; the hop's cookies ride on its broker custody atoms instead (an explicit
 * `wireAuthCustody` override wins), while persona hops keep their wire provenance and every bound hop its binding.
 */
function liveSeam(x: Ex): Ex {
  const headers = Object.fromEntries(
    Object.entries(x.requestHeaders ?? {}).filter(
      ([k]) => !['cookie', 'x-csrftoken'].includes(k.toLowerCase()),
    ),
  )
  return { ...x, requestHeaders: headers, wireAuthCustody: x.wireAuthCustody ?? custodyOf(x) }
}

interface Flow {
  readonly prb?: Ex
  readonly w?: Ex
  readonly a?: Ex
  readonly form?: Ex | null
  /** The anonymous form render (the rule-2 issuer). */
  readonly issuer?: Ex
  /** ABN R7: project every exchange onto the live-egress seam (`liveSeam`). */
  readonly live?: boolean
}
function verdict(f: Flow = {}) {
  const exchanges = [
    ...(f.form === null ? [] : [f.form ?? ownerForm()]),
    anon('ex-guard', 401, { pathAndQuery: SIBLING, body: 'Unauthorized', requestBody: IMPORT }),
    f.a ?? sibling(),
    read('ex-before', '<ul><li>Grace owner-note</li></ul>'),
    f.issuer ?? anonForm,
    owner('ex-ctl', 302, {
      requestBody: mp([
        ['title', 'Grace'],
        ['note', 'owner-note'],
      ]),
      responseHeaders: { location: LIST, 'content-type': 'text/html' },
    }),
    f.prb ?? probe(),
    read('ex-after', `<ul><li>Grace owner-note</li><li>Ada ${CANARY}</li></ul>`),
    f.w ?? witness(),
  ].map((x, i) => ({ ...(f.live ? liveSeam(x) : x), seq: i + 1 }))
  const built = buildAgentScriptReceipt({
    origin: HOST,
    title: 'Unauthenticated note create (CWE-306)',
    exchanges,
    // ABN R8: the live seam records through `factActorWitnessOf` (the stripped-Cookie projection); the retest seam
    // through the real `recordBrokerExchange`.
    factLog: f.live ? factLogOf(exchanges) : retestFactLogOf(exchanges),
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
type V = ReturnType<typeof verdict>
const confirmed = (v: V): void => assert.equal(v.confirmed, true, v.reason)
const rejected = (v: V): void => assert.equal(v.confirmed, false, v.reason)

describe('ABN R6 kernel: Rule 8 over a sealed WireCsrfBinding after outbound CSRF redaction', () => {
  test('the host fact log projects csrfWireBinding + wireAuthCustody onto receipt transcript entries', () => {
    const log = factLogOf([{ ...probe(), seq: 1, wireAuthCustody: custody(['csrftoken']) }])
    const [entry] = log.toReceiptTranscript().entries as unknown as Array<Record<string, unknown>>
    assert.deepEqual(entry!.csrfWireBinding, BINDING)
    assert.deepEqual(entry!.wireAuthCustody, custody(['csrftoken']))
    assert.ok(Object.isFrozen(entry!.csrfWireBinding), 'the host fact copy is frozen')
  })

  test('positive: PRG + multipart + [redacted:csrf:...] live-like flow -> CONFIRMED', () => {
    confirmed(verdict())
  })

  test('mixed planes (Verdict-flip, ABN R7): a stripped sibling Cookie before a plaintext probe -> REJECTED', () => {
    // The sibling's cookies ride only on custody HMAC atoms while the anonymous session reads in plaintext: no rule-3
    // freshness or rule-5 taint check can compare the two, so the anonymous session fails closed.
    const headers = { 'content-type': MP, 'x-csrftoken': SCRUB }
    rejected(
      verdict({
        a: sibling({
          requestHeaders: headers,
          wireAuthCustody: custody(['csrftoken', 'sessionid']),
        }),
      }),
    )
  })

  test('clean twin: an Authorization header the binding names is never a mirror -> REJECTED', () => {
    const auth = { ...BINDING, headerName: 'authorization' }
    const wire = { ...OWNER_WIRE, headerNames: ['authorization', 'cookie'] }
    const headers = { 'content-type': MP, cookie: OWNER_JAR, authorization: SCRUB }
    rejected(
      verdict({
        a: sibling({
          csrfWireBinding: auth,
          wireCredentialProvenance: wire,
          requestHeaders: headers,
        }),
      }),
    )
  })

  test('clean twin: an unattested caller-supplied header (no binding) -> REJECTED', () => {
    rejected(verdict({ prb: probe({ csrfWireBinding: undefined }) }))
    rejected(verdict({ w: witness({ csrfWireBinding: undefined }) }))
    rejected(verdict({ a: sibling({ csrfWireBinding: undefined }) }))
  })

  test('clean twin (R3-05 single factor): the sibling mirrors but the witness does not carry that header -> REJECTED', () => {
    // The witness sends only its cookie: control and witness would differ in two factors (cookie values + header).
    const bareW = witness({ requestHeaders: { 'content-type': MP, cookie: ANON_COOKIE } })
    rejected(
      verdict({
        w: { ...bareW, csrfWireBinding: { ...BINDING, headerName: null, mirroredCookie: null } },
      }),
    )
    // The witness mirrors the same cookie under another header name.
    const other = { ...BINDING, headerName: 'x-xsrf-token' }
    const otherW = witness({
      requestHeaders: { 'content-type': MP, cookie: ANON_COOKIE, 'x-xsrf-token': SCRUB },
    })
    rejected(verdict({ w: { ...otherW, csrfWireBinding: other } }))
  })

  test('clean twin: mirroredCookie null -> REJECTED', () => {
    const unmirrored = { ...BINDING, mirroredCookie: null }
    rejected(verdict({ prb: probe({ csrfWireBinding: unmirrored }) }))
    rejected(verdict({ a: sibling({ csrfWireBinding: unmirrored }) }))
  })

  test('clean twin: an HttpOnly-issued or vault-custody mirror -> REJECTED', () => {
    rejected(verdict({ form: ownerForm('; HttpOnly') }))
    const vault = {
      ...OWNER_WIRE,
      vaultCookieNames: ['csrftoken', 'sessionid'],
      jarCookieNames: [],
    }
    rejected(verdict({ a: sibling({ wireCredentialProvenance: vault }) }))
  })

  test('clean twin: duplicate cookie name -> REJECTED', () => {
    const dup = `csrftoken=${OWNER_PH}; csrftoken=${OWNER_PH}; sessionid=${SESSION_PH}`
    rejected(
      verdict({
        a: sibling({ requestHeaders: { 'content-type': MP, cookie: dup, 'x-csrftoken': SCRUB } }),
      }),
    )
  })

  test('clean twin: unredacted header and cookie values that differ -> REJECTED', () => {
    const plain = `csrftoken=owner-csrf-1c7e3a9b5d2f4068; sessionid=${SESSION_PH}`
    const headers = (h: string) => ({ 'content-type': MP, cookie: plain, 'x-csrftoken': h })
    const form = ownerForm()
    const plainForm = {
      ...form,
      responseHeaders: {
        ...form.responseHeaders,
        'set-cookie': 'csrftoken=owner-csrf-1c7e3a9b5d2f4068; Path=/',
      },
    }
    // Control: equal plaintext confirms; a differing value is no copy of the cookie.
    confirmed(
      verdict({
        form: plainForm,
        a: sibling({ requestHeaders: headers('owner-csrf-1c7e3a9b5d2f4068') }),
      }),
    )
    rejected(
      verdict({
        form: plainForm,
        a: sibling({ requestHeaders: headers('pat-alice-5d2e8c1b9a7f3e60') }),
      }),
    )
  })

  test('clean twin: a mirrored cookie no earlier response issued -> REJECTED', () => {
    rejected(verdict({ form: null }))
  })

  test('clean twin: differing sibling body -> REJECTED', () => {
    rejected(verdict({ a: sibling({ requestBody: mp([['file', 'b.csv']]) }) }))
  })

  test('clean twin: a binder companion, or a carrier the witness lacks, on the sibling -> REJECTED', () => {
    const companion = {
      ...BINDING,
      bodyFields: [...BINDING.bodyFields, { name: 'form_nonce', kind: 'companion' as const }],
    }
    rejected(verdict({ a: sibling({ csrfWireBinding: companion }) }))
    const extra = {
      ...BINDING,
      bodyFields: [...BINDING.bodyFields, { name: 'second_token', kind: 'carrier' as const }],
    }
    rejected(verdict({ a: sibling({ csrfWireBinding: extra }) }))
  })

  test('clean twin: the probe re-sets the mirrored cookie -> REJECTED', () => {
    const rotated = `[redacted:csrf:anon-jar:csrftoken#sha256-${'c3'.repeat(32)}]`
    const prb = probe({
      responseHeaders: {
        location: LIST,
        'content-type': 'text/html',
        'set-cookie': `csrftoken=${rotated}; Path=/`,
      },
    })
    const w = witness({
      requestHeaders: { 'content-type': MP, cookie: `csrftoken=${rotated}`, 'x-csrftoken': SCRUB },
    })
    rejected(verdict({ prb, w }))
  })

  test('clean twin: a single-cookie sibling jar (only the mirrored cookie) -> REJECTED', () => {
    const single = { ...OWNER_WIRE, cookieNames: ['csrftoken'], vaultCookieNames: [] }
    const headers = { 'content-type': MP, cookie: `csrftoken=${OWNER_PH}`, 'x-csrftoken': SCRUB }
    rejected(verdict({ a: sibling({ requestHeaders: headers, wireCredentialProvenance: single }) }))
  })
})

// ---------------------------------------------------------------------------------------------------------------------
// Part 3 (ABN R7): the probe starts an anonymous session (`Set-Cookie: sessionid`), so Rule 8 judges the post-probe
// session {anonymous csrftoken, probe-minted sessionid} on the sibling guard, on BOTH host seams: the retest seam
// (recorded `Cookie` + `x-csrftoken: [redacted]`) and the live seam (`liveSeam`: both stripped, custody HMAC atoms).
// ---------------------------------------------------------------------------------------------------------------------
const ANON_SESS = 'anon-sess-7c1e9a3b5d2f4068'
const SESSION_FLOW = {
  prb: probe({
    responseHeaders: {
      location: LIST,
      'content-type': 'text/html',
      'set-cookie': `sessionid=${ANON_SESS}; Path=/; HttpOnly`,
    },
  }),
  w: witness({
    requestHeaders: {
      'content-type': MP,
      cookie: `${ANON_COOKIE}; sessionid=${ANON_SESS}`,
      'x-csrftoken': SCRUB,
    },
  }),
} satisfies Flow
const sessionFlow = (over: Flow = {}, live = true) => verdict({ ...SESSION_FLOW, live, ...over })
/** A live-seam custody whose cookie atoms are exactly `pairs` (name, plaintext the broker HMACs). */
const atoms = (pairs: ReadonlyArray<readonly [string, string]>): HostWireAuthCustody => ({
  ...custody([]),
  wireCredentialAtoms: pairs.map(([name, v]) => ({
    carrier: 'cookie',
    name,
    valueHmac: atomHmac(v),
  })),
})
const OWNER_ATOMS: ReadonlyArray<readonly [string, string]> = [
  ['csrftoken', OWNER_PH],
  ['sessionid', SESSION_PH],
]
const W_ATOMS: ReadonlyArray<readonly [string, string]> = [
  ['csrftoken', ANON_PH],
  ['sessionid', ANON_SESS],
]

describe('ABN R7 kernel: Rule 8 on the live seam (stripped Cookie, absent x-csrftoken, custody HMAC atoms)', () => {
  test('positive: live-seam anonymous-session flow -> CONFIRMED', () => {
    confirmed(sessionFlow())
  })

  test('positive control: the same flow on the retest seam -> CONFIRMED', () => {
    confirmed(sessionFlow({}, false))
  })

  test('clean twin: duplicate mirrored cookie name on the witness (custody atoms) -> REJECTED', () => {
    const w = witness({ wireAuthCustody: atoms([['csrftoken', ANON_PH], ...W_ATOMS]) })
    rejected(sessionFlow({ w }))
  })

  test('clean twin: duplicate NON-mirrored cookie name on the sibling (custody atoms) -> REJECTED', () => {
    const a = sibling({ wireAuthCustody: atoms([...OWNER_ATOMS, ['sessionid', SESSION_PH]]) })
    rejected(sessionFlow({ a }))
  })

  test('clean twin: the witness carries a session value the probe never held -> REJECTED', () => {
    const w = witness({
      wireAuthCustody: atoms([
        ['csrftoken', ANON_PH],
        ['sessionid', 'anon-sess-other-2b4d6f8a0c1e3579'],
      ]),
    })
    rejected(sessionFlow({ w }))
  })

  test('clean twin: the probe response clears a cookie (custody `cleared` transition) -> REJECTED', () => {
    const prb = liveSeam(SESSION_FLOW.prb)
    const c = prb.wireAuthCustody!
    rejected(
      sessionFlow({
        prb: {
          ...prb,
          wireAuthCustody: {
            ...c,
            setCookieTransitions: [
              ...c.setCookieTransitions,
              { kind: 'cleared', name: 'csrftoken' },
            ],
          },
        },
      }),
    )
  })

  test('clean twin (rule 3): an anonymous cookie no issuer minted on the custody plane -> REJECTED', () => {
    // The issuer's custody records no mint: its plaintext Set-Cookie never vouches for an HMAC atom.
    rejected(sessionFlow({ issuer: { ...anonForm, wireAuthCustody: custody([]) } }))
  })

  test('clean twin (rule 3): an earlier non-issuer hop already sent the anonymous cookie value -> REJECTED', () => {
    // A sign-in that elevates the anonymous session in place carries its cookie (seen only as an HMAC atom).
    const a = sibling({
      wireAuthCustody: atoms([...OWNER_ATOMS, ['anon_csrf', ANON_PH]]),
    })
    rejected(sessionFlow({ a }))
  })

  test('clean twin: the sibling header is a vault header or a custody credential atom -> REJECTED', () => {
    const vault = { ...OWNER_WIRE, vaultHeaderNames: ['x-csrftoken'] }
    rejected(sessionFlow({ a: sibling({ wireCredentialProvenance: vault }) }))
    const c = atoms(OWNER_ATOMS)
    const headerAtom = {
      ...c,
      wireCredentialAtoms: [
        ...c.wireCredentialAtoms,
        { carrier: 'header' as const, name: 'x-csrftoken', valueHmac: atomHmac(OWNER_PH) },
      ],
    }
    rejected(sessionFlow({ a: sibling({ wireAuthCustody: headerAtom }) }))
  })

  test('clean twin: the sibling wire provenance never names the absent header -> REJECTED', () => {
    // Without the header on the wire names, the binding alone proves no mirror on a persona hop.
    const wire = { ...OWNER_WIRE, headerNames: ['cookie', 'x-xsrf-token'] }
    rejected(sessionFlow({ a: sibling({ wireCredentialProvenance: wire }) }))
  })

  test('clean twin: a provenance-less hop whose binder header is absent beside a recorded Cookie -> REJECTED', () => {
    // The witness's Cookie is recorded (retest plane) but its binder header is not: no seam explains the absence.
    const w = witness({
      requestHeaders: { 'content-type': MP, cookie: `${ANON_COOKIE}; sessionid=${ANON_SESS}` },
    })
    rejected(sessionFlow({ w }, false))
  })
})

describe('ABN R7 kernel: all-unique cookie names on the retest seam', () => {
  test('clean twin: duplicate NON-mirrored cookie name on the sibling Cookie -> REJECTED', () => {
    const dup = `csrftoken=${OWNER_PH}; sessionid=${SESSION_PH}; sessionid=${SESSION_PH}`
    const headers = { 'content-type': MP, cookie: dup, 'x-csrftoken': SCRUB }
    rejected(sessionFlow({ a: sibling({ requestHeaders: headers }) }, false))
    rejected(verdict({ a: sibling({ requestHeaders: headers }) }))
  })

  test('clean twin: duplicate mirrored cookie name on the witness Cookie -> REJECTED', () => {
    const cookie = `${ANON_COOKIE}; ${ANON_COOKIE}; sessionid=${ANON_SESS}`
    const w = witness({ requestHeaders: { 'content-type': MP, cookie, 'x-csrftoken': SCRUB } })
    rejected(sessionFlow({ w }, false))
  })
})

// ---------------------------------------------------------------------------------------------------------------------
// Part 4 (ABN R8): a live-seam JSON 201 create whose anonymous cookie rides ONLY on custody atoms (no recorded `Cookie`,
// no wire provenance, no `Set-Cookie`). The custody cookie is credential-free only as a proven anonymous session
// (rules 1-5), and Rule 8 witnesses it on the custody plane.
// ---------------------------------------------------------------------------------------------------------------------
const JSON_CT = 'application/json'
const INVITE_SESS = 'invite-sess-c41f9e2a7b6d0853e1a4'
const OWNER_SESSION_WIRE: Wire = {
  ...OWNER_WIRE,
  sources: ['persona_vault'],
  source: 'persona_vault',
  headerNames: ['cookie'],
  cookieNames: ['sessionid'],
  jarCookieNames: [],
}
const jsonOwner = (id: string, status: number, extra: Partial<Ex> = {}): Ex =>
  owner(id, status, {
    requestHeaders: { 'content-type': JSON_CT, cookie: `sessionid=${SESSION_PH}` },
    wireCredentialProvenance: OWNER_SESSION_WIRE,
    csrfWireBinding: undefined,
    ...extra,
  })
const jsonAnon = (id: string, status: number, extra: Partial<Ex> = {}): Ex =>
  anon(id, status, { requestHeaders: { 'content-type': JSON_CT }, ...extra })
/** An anonymous GET minting `sessionid=value` (the form render on the probe's own path, or another route). */
const minter = (id: string, path: string, value: string, status = 200): Ex =>
  jsonAnon(id, status, {
    method: 'GET',
    pathAndQuery: path,
    requestHeaders: {},
    body: status === 200 ? '<form method="post"></form>' : '',
    responseHeaders: {
      'content-type': 'text/html',
      'set-cookie': `sessionid=${value}; Path=/; HttpOnly`,
      ...(status === 302 ? { location: '/app/' } : {}),
    },
  })
const jsonProbe = (cookie: string): Ex =>
  jsonAnon('ex-prb', 201, {
    requestBody: JSON.stringify({ title: 'Ada', note: CANARY }),
    requestHeaders: { 'content-type': JSON_CT, cookie: `sessionid=${cookie}` },
    body: JSON.stringify({ id: 'note-2b7d4f9a1c3e5068' }),
    responseHeaders: { 'content-type': JSON_CT },
  })
const jsonWitness = (cookie: string): Ex =>
  jsonAnon('ex-witness', 401, {
    pathAndQuery: SIBLING,
    body: 'Unauthorized',
    requestBody: IMPORT,
    requestHeaders: { 'content-type': MP, cookie: `sessionid=${cookie}` },
  })
function jsonVerdict(f: { readonly minted: Ex; readonly prb: Ex; readonly w: Ex | null }) {
  const exchanges = withRefusedVisitorReads([
    jsonAnon('ex-guard', 401, {
      pathAndQuery: SIBLING,
      body: 'Unauthorized',
      requestBody: IMPORT,
      requestHeaders: { 'content-type': MP },
    }),
    jsonOwner('ex-guard-authed', 200, {
      pathAndQuery: SIBLING,
      body: '<p>import ready</p>',
      requestBody: IMPORT,
      requestHeaders: { 'content-type': MP, cookie: `sessionid=${SESSION_PH}` },
    }),
    f.minted,
    jsonOwner('ex-ctl', 201, {
      requestBody: JSON.stringify({ title: 'Grace', note: 'owner-note' }),
      body: JSON.stringify({ id: 'note-9e1c3a5b7d2f4086' }),
      responseHeaders: { 'content-type': JSON_CT },
    }),
    f.prb,
    ...(f.w ? [f.w] : []),
  ]).map((x, i) => ({ ...liveSeam(x), seq: i + 1 }))
  const built = buildAgentScriptReceipt({
    origin: HOST,
    title: 'Unauthenticated JSON note create (CWE-306)',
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

describe('ABN R8 kernel: live-seam custody-atoms-only anonymous cookie (no Cookie header, no Set-Cookie)', () => {
  test('positive control: an anonymous form-render cookie witnessed still anonymous on the custody plane -> CONFIRMED', () => {
    const v = jsonVerdict({
      minted: minter('ex-form', CREATE, ANON_SESS),
      prb: jsonProbe(ANON_SESS),
      w: jsonWitness(ANON_SESS),
    })
    confirmed(v)
  })

  test('clean twin (P0): an invite GET on another route signed the caller in (custody cookie) -> REJECTED probe_not_anonymous', () => {
    for (const w of [null, jsonWitness(INVITE_SESS)]) {
      const v = jsonVerdict({
        minted: minter('ex-invite', '/app/invites/c41f9e2a7b6d0853e1a4', INVITE_SESS, 302),
        prb: jsonProbe(INVITE_SESS),
        w,
      })
      rejected(v)
      assert.equal(v.evidence?.rejectedBy, 'probe_not_anonymous', v.reason)
      assert.match(v.reason, /the probe carried an actor, session or credential header/)
    }
  })

  test('clean twin (P0, Rule 8): an anonymous custody cookie never witnessed after the probe -> REJECTED probe_not_anonymous', () => {
    const v = jsonVerdict({
      minted: minter('ex-form', CREATE, ANON_SESS),
      prb: jsonProbe(ANON_SESS),
      w: null,
    })
    rejected(v)
    assert.equal(v.evidence?.rejectedBy, 'probe_not_anonymous', v.reason)
    assert.match(v.reason, /no later bare replay of the sibling guard request/)
  })
})
