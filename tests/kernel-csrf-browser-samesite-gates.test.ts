// @kernel
/**
 * Rung-1 (<5s, $0) `csrf_bypass` browser-delivery gates (EXP134 S2b, ported from the EXP-UNIVERSAL-S8 / EXP-UC-G1
 * bundle) and token-less carrier custody, in three scoped sections:
 *   1. CORS simple request / credentialed preflight + SameSite gates and the PATCH+JSON+Strict corpus pin;
 *   2. the SameSite the kernel reads is the request-time jar state (the probe's own response never attests it);
 *   3. an omitted-SameSite session cookie rides only a top-level cross-site form-enctype POST.
 *
 * Rung-1 (<5s, $0) EXP-UNIVERSAL-S8 `csrf_bypass` browser-delivery gates (@kernel) and token-less carrier custody.
 *
 * A cross-site page reaches victim state only when the browser attaches the session cookie (host-attested
 * `SameSite=None`) and sends the probe without a CORS preflight (`POST` + safelisted headers + safelisted
 * `Content-Type`), or a host-recorded credential-free preflight allows it with credentials. A `PATCH` +
 * `application/json` probe riding a `SameSite=Strict` cookie (the Loop 2 false positives) never confirms; the
 * form-POST `SameSite=None` twin does. A token-less app's host-bound control never attests a valid token.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'

import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  evaluateCsrfBypass,
  evaluateProtocolStateOracle,
  type CsrfBypassInput,
  type ProtocolReadArm,
} from '../src/server/kernel/oracles/protocol-state.ts'
import { csrfTokenStateOf } from '../src/server/verify/coding-prove/prove-csrf-token-carrier.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { PRE_W1_ARM_IDENTITY } from './helpers/pre-w1-arm-identity.ts'

const ORIGIN = 'https://app.example.test'
const CROSS = 'https://evil.example.net'
const CANARY = 'kovo-csrf-canary-9d3b6e1f40'
const PATH = '/api/v1/registries/r-1'
const FORM = { 'content-type': 'application/x-www-form-urlencoded' }
const JSON_CT = { 'content-type': 'application/json' }

type Arm = { -readonly [K in keyof ProtocolReadArm]: ProtocolReadArm[K] }
const ex = (id: string, seq: number, method: string, status: number, o: Partial<Arm>): Arm => ({
  ...{ exchangeId: id, seq, origin: ORIGIN, method, pathAndQuery: PATH, status },
  armIdentity: PRE_W1_ARM_IDENTITY,
  ...o,
})
const victim = { principalId: 'victim', credentialFingerprint: 'fp-victim' }

/** A complete custody chain whose probe uses `method` + `headers`; only the browser context varies. */
function csrf(o: {
  readonly method?: string
  readonly headers?: Readonly<Record<string, string>>
  readonly sameSite?: string | null
  readonly preflight?: Partial<Arm>
}): CsrfBypassInput {
  const method = o.method ?? 'POST'
  const pre = o.preflight && ex('csrf-pre', 3, 'OPTIONS', 204, o.preflight)
  // COUNCIL-ARM-IDENTITY W1-KERNEL: host controls re-carry every probe selector / negotiation line (no control drop).
  const selectors = controlSelectors(o.headers ?? FORM)
  return {
    canary: CANARY,
    validCsrfControl: ex('csrf-valid', 1, method, 200, {
      ...{ ...victim, csrfToken: 'valid', requestOrigin: ORIGIN, requestHeaders: selectors },
      ...{ requestJson: { name: 'ctl' }, responseJson: { ok: true } },
    }),
    unauthControl: ex('csrf-unauth', 2, method, 401, {
      ...{ csrfToken: 'missing', requestOrigin: CROSS, requestJson: { name: 'anon' } },
      requestHeaders: selectors,
      responseJson: { error: 'login_required' },
    }),
    beforeReadback: ex('csrf-before', 4, 'GET', 200, {
      ...{ principalId: 'victim', responseJson: { id: 'r-1', name: 'ctl' } },
    }),
    crossOriginProbe: ex('csrf-probe', 5, method, 200, {
      ...{ ...victim, credentialCarrier: 'cookie', csrfToken: 'missing', requestOrigin: CROSS },
      ...{
        requestHeaders: { origin: CROSS, 'sec-fetch-site': 'cross-site', ...(o.headers ?? FORM) },
      },
      ...{ requestJson: { name: CANARY }, responseJson: { ok: true } },
    }),
    afterReadback: ex('csrf-after', 6, 'GET', 200, {
      ...{ principalId: 'victim', responseJson: { id: 'r-1', name: CANARY } },
    }),
    transcript: pre ? [pre] : [],
    sessionCookieSameSite: o.sameSite === undefined ? 'None' : o.sameSite,
  }
}

/** The probe's non-credential headers a host control re-carries: all but credentials, body framing and initiator framing. */
const NOT_SELECTOR = new Set(['origin', 'referer', 'cookie', 'authorization', 'content-type'])
const controlSelectors = (h: Readonly<Record<string, string>>): Record<string, string> =>
  Object.fromEntries(Object.entries(h).filter(([k]) => !NOT_SELECTOR.has(k.toLowerCase())))

/** A credential-free preflight from `CROSS` that allows `method` + `content-type` with credentials. */
const preflight = (method: string, res: Record<string, string> = {}, req = {}): Partial<Arm> => ({
  requestHeaders: {
    ...{ origin: CROSS, 'access-control-request-method': method },
    ...{ 'access-control-request-headers': 'content-type', ...req },
  },
  responseHeaders: {
    ...{ 'access-control-allow-origin': CROSS, 'access-control-allow-credentials': 'true' },
    ...{
      'access-control-allow-methods': `GET, ${method}`,
      'access-control-allow-headers': 'Content-Type',
    },
    ...res,
  },
})

const rejects = (i: CsrfBypassInput, code: string) => {
  const v = evaluateCsrfBypass(i)
  assert.equal(v.confirmed, false, `${code}: ${JSON.stringify(v)}`)
  assert.equal(v.rejectedBy, `csrf_bypass_${code}`, v.reason)
}
const confirms = (i: CsrfBypassInput) => {
  const v = evaluateCsrfBypass(i)
  assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
}
const SAMESITE = 'csrf_cookie_samesite_blocks_cross_site'
const PREFLIGHT = 'csrf_probe_requires_cors_preflight'

describe('csrf_bypass browser-delivery gates (@kernel)', () => {
  it('(a) PATCH + application/json + SameSite=Strict never confirms (Loop 2 FP)', () => {
    rejects(csrf({ method: 'PATCH', headers: JSON_CT, sameSite: 'Strict' }), SAMESITE)
    rejects(csrf({ method: 'PATCH', headers: JSON_CT }), PREFLIGHT)
    rejects(csrf({ method: 'PUT', headers: FORM }), PREFLIGHT)
    rejects(csrf({ method: 'DELETE', headers: FORM }), PREFLIGHT)
  })

  it('(b) POST form with an explicit Lax / Strict or unattested SameSite never confirms', () => {
    for (const sameSite of ['Lax', 'Strict', 'lax', null, '', 'NoneX'])
      rejects(csrf({ sameSite }), SAMESITE)
  })

  it('(c) positive twin: POST form + SameSite=None confirms; text/plain and multipart too', () => {
    confirms(csrf({}))
    confirms(csrf({ sameSite: 'none' }))
    confirms(csrf({ headers: { 'content-type': 'text/plain;charset=UTF-8' } }))
    confirms(
      csrf({ headers: { 'content-type': 'multipart/form-data; boundary=x', accept: '*/*' } }),
    )
    confirms(csrf({ headers: { ...FORM, cookie: 'sid=[redacted]', referer: `${CROSS}/` } }))
    confirms(csrf({ headers: {} }))
  })

  it('a POST that is not CORS simple needs a credentialed preflight', () => {
    rejects(csrf({ headers: JSON_CT }), PREFLIGHT)
    rejects(csrf({ headers: { ...FORM, 'x-requested-with': 'XMLHttpRequest' } }), PREFLIGHT)
    rejects(csrf({ headers: { ...FORM, authorization: 'Bearer x' } }), PREFLIGHT)
    rejects(csrf({ headers: { 'content-type': `text/plain; x=${'a'.repeat(130)}` } }), PREFLIGHT)
    rejects(csrf({ headers: { ...FORM, accept: 'text/html(' } }), PREFLIGHT)
    const noHeaders = csrf({})
    delete (noHeaders.crossOriginProbe as Arm).requestHeaders
    // c60-cd586bcd7f: an unrecorded probe header plane is unobserved (`null`), so no control pairs with it.
    rejects(noHeaders, 'target_mismatch')
  })

  it('(d) PATCH + JSON + SameSite=None + host-attested credentialed preflight confirms', () => {
    confirms(csrf({ method: 'PATCH', headers: JSON_CT, preflight: preflight('PATCH') }))
    confirms(csrf({ headers: JSON_CT, preflight: preflight('POST') }))
  })

  it('a preflight that does not allow the credentialed cross-site request never confirms', () => {
    const patch = (p: Partial<Arm>) => csrf({ method: 'PATCH', headers: JSON_CT, preflight: p })
    const acao = 'access-control-allow-origin'
    const variants: Record<string, string>[] = [
      { [acao]: '*' },
      { [acao]: ORIGIN },
      { [acao]: 'https://EVIL.example.net' },
      { 'access-control-allow-credentials': 'True' },
      { 'access-control-allow-credentials': '' },
      { 'access-control-allow-methods': '*' },
      { 'access-control-allow-methods': 'GET, POST' },
      { 'access-control-allow-headers': '*' },
      { 'access-control-allow-headers': 'x-other' },
    ]
    for (const res of variants) rejects(patch(preflight('PATCH', res)), PREFLIGHT)
    rejects(patch({ ...preflight('PATCH'), status: 403 }), PREFLIGHT)
    rejects(patch({ ...preflight('PATCH'), seq: 7 }), PREFLIGHT)
    rejects(patch({ ...preflight('PATCH'), pathAndQuery: '/api/v1/registries/r-2' }), PREFLIGHT)
    rejects(patch({ ...preflight('PATCH'), ...victim }), PREFLIGHT)
    rejects(patch({ ...preflight('PATCH'), method: 'GET' }), PREFLIGHT)
    rejects(patch(preflight('PATCH', {}, { origin: ORIGIN })), PREFLIGHT)
    rejects(patch(preflight('PUT')), PREFLIGHT)
    const dup = preflight('PATCH')
    dup.responseHeaders = { ...dup.responseHeaders, 'Access-Control-Allow-Origin': '*' }
    rejects(patch(dup), PREFLIGHT)
  })

  it('R3-05 review: preflight must request every unsafe header and carry no wire credentials; probe provenance and duplicate headers fail closed', () => {
    const patch = (headers: Record<string, string>, p: Partial<Arm>) =>
      csrf({ method: 'PATCH', headers, preflight: p })
    // Preflight omits Access-Control-Request-Headers or omits one unsafe probe header even when ACAH is permissive.
    rejects(
      patch(
        { ...JSON_CT, 'x-custom-action': '1' },
        preflight('PATCH', { 'access-control-allow-headers': 'content-type, x-custom-action' }),
      ),
      PREFLIGHT,
    )
    const noAcrh = {
      ...preflight('PATCH'),
      requestHeaders: { origin: CROSS, 'access-control-request-method': 'PATCH' },
    }
    rejects(patch(JSON_CT, noAcrh), PREFLIGHT)
    confirms(
      patch(
        { ...JSON_CT, 'x-custom-action': '1' },
        preflight(
          'PATCH',
          { 'access-control-allow-headers': 'content-type, x-custom-action' },
          { 'access-control-request-headers': 'content-type, x-custom-action' },
        ),
      ),
    )
    // A method-only preflight (no unsafe headers, e.g. DELETE) still confirms without ACRH.
    const delPre = {
      ...preflight('DELETE', { 'access-control-allow-methods': 'DELETE' }),
      requestHeaders: { origin: CROSS, 'access-control-request-method': 'DELETE' },
    }
    confirms(csrf({ method: 'DELETE', headers: {}, preflight: delPre }))
    // Wire cookie / authorization or non-cross-site sec-fetch-site on an OPTIONS preflight fails closed.
    rejects(patch(JSON_CT, preflight('PATCH', {}, { cookie: 'sid=victim' })), PREFLIGHT)
    rejects(patch(JSON_CT, preflight('PATCH', {}, { authorization: 'Bearer x' })), PREFLIGHT)
    rejects(patch(JSON_CT, preflight('PATCH', {}, { 'sec-fetch-site': 'same-origin' })), PREFLIGHT)
    // Duplicate case-variant Content-Type or combined >128B Accept triggers preflight per Fetch.
    rejects(
      csrf({ headers: { 'content-type': 'text/plain', 'Content-Type': 'text/plain' } }),
      PREFLIGHT,
    )
    rejects(
      csrf({
        headers: {
          'content-type': 'text/plain; charset=utf-8',
          'Content-Type': 'application/json',
        },
      }),
      PREFLIGHT,
    )
    // A repeated `Accept` has two readings, so no control binds it (COUNCIL-ARM-IDENTITY `negotiationPlanesBind`
    // raw repeats first) before the Fetch preflight gate reads it.
    rejects(
      csrf({ headers: { accept: 'a'.repeat(100), Accept: 'b'.repeat(100) } }),
      'target_mismatch',
    )
    // Custom Sec-* / Proxy-* guard headers are not browser-automatic headers.
    rejects(csrf({ headers: { ...FORM, 'sec-csrf-token': '1' } }), PREFLIGHT)
    rejects(csrf({ headers: { ...FORM, 'proxy-authorization': 'Basic x' } }), PREFLIGHT)
    // Cross-site provenance on probe wire headers never contradicts a cross-site request.
    rejects(
      csrf({ headers: { ...FORM, 'sec-fetch-site': 'same-origin' } }),
      'probe_not_cross_origin',
    )
    rejects(csrf({ headers: { ...FORM, 'sec-fetch-site': 'same-site' } }), 'probe_not_cross_origin')
    rejects(csrf({ headers: { ...FORM, referer: `${ORIGIN}/settings` } }), 'probe_not_cross_origin')
    rejects(csrf({ headers: { ...FORM, origin: ORIGIN } }), 'probe_not_cross_origin')
    confirms(csrf({ headers: { ...FORM, 'sec-fetch-site': 'cross-site', referer: `${CROSS}/p` } }))
    // Omitted-SameSite form POST rejects non-navigate Sec-Fetch-Mode and accepts navigate.
    rejects(csrf({ sameSite: 'omitted', headers: { ...FORM, 'sec-fetch-mode': 'cors' } }), SAMESITE)
    confirms(csrf({ sameSite: 'omitted', headers: { ...FORM, 'sec-fetch-mode': 'navigate' } }))
  })
})

interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly oracle: string
  readonly expectedRejectedBy?: string
}
const PIN_CASE = 'r305-csrf-patch-json-samesite-strict-fp'
const corpus = JSON.parse(
  readFileSync(new URL(`./parity/corpus/${PIN_CASE}.json`, import.meta.url), 'utf8'),
) as { readonly id: string; readonly side: string; readonly c13Pins: readonly Pin[] }

describe('R3-05 corpus pin: PATCH + JSON + SameSite=Strict rejects, the form-POST SameSite=None twin confirms', () => {
  it('pins a top-level FP case with >= 1 rejecting variant and a confirming twin', () => {
    assert.equal(corpus.id, PIN_CASE)
    assert.equal(corpus.side, 'fp')
    assert.ok(corpus.c13Pins.some(p => p.id === PIN_CASE && p.side === 'fp'))
    assert.ok(corpus.c13Pins.some(p => p.side === 'tp'))
  })
  for (const p of corpus.c13Pins)
    it(`${p.side} ${p.id}`, () => {
      const v = evaluateProtocolStateOracle(p as never)
      if (p.side === 'tp') assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
      else assert.equal(v.rejectedBy, p.expectedRejectedBy, v.reason)
    })
})

// ===== (e) token-less carrier custody: a host-bound control on an empty jar presents no token =====

const rx = (
  seq: number,
  o: { method?: string; host?: string[]; body?: unknown; csrf?: string },
) => ({
  ...{ exchangeId: `x-${seq}`, seq, method: o.method ?? 'PATCH', pathAndQuery: PATH, query: {} },
  ...{ requestHeaders: { 'content-type': 'application/json' }, requestJson: o.body, status: 200 },
  ...{
    responseHeaders: {},
    responseBody: '{}',
    responseJson: { id: 'r-1' },
    actorPersona: 'admin',
  },
  wireRequest: {
    hostAddedHeaders: o.host ?? ['cookie', 'origin', 'referer'],
    csrf: o.csrf ?? 'host_bound',
  },
})

function tokenState(controlHost: string[], csrf = 'host_bound') {
  const control = rx(2, { host: controlHost, body: { name: 'benign' }, csrf })
  const before = rx(3, { method: 'GET' })
  const probe = rx(4, { body: { name: CANARY }, csrf: 'not_bound', host: ['cookie'] })
  const after = rx(5, { method: 'GET' })
  return csrfTokenStateOf({
    armOf: ex => ex as never,
    state: { exchanges: [rx(1, { method: 'POST' }), control, before, probe, after] } as never,
    ...{ control: control as never, probe: probe as never, canary: CANARY },
    resourceData: [before, after] as never,
  })
}

describe('csrfTokenStateOf on a token-less app (app-a-shaped trace)', () => {
  it('(e) a bind the broker attests put no token (empty jar) is never a valid-token control', () => {
    // c111 W0-A: an empty-jar bind projects `bind_no_token`; a bind without a broker record `bind_unattested`.
    assert.equal(tokenState(['cookie', 'origin', 'referer'], 'bind_no_token'), null)
    assert.equal(tokenState(['cookie', 'persona-vault'], 'bind_no_token'), null)
    assert.equal(tokenState(['accept', 'cookie'], 'bind_no_token'), null)
    assert.equal(tokenState([], 'bind_unattested'), null)
  })

  it('a host-bound control the broker put an anti-forgery header on still labels the token-less probe', () => {
    assert.equal(tokenState(['cookie', 'origin', 'referer', 'x-csrf-token']), 'missing')
  })
})

// ===== Real seam: the host attests the session cookie SameSite from the fact log =====

type Variant = 'strict' | 'none' | 'unset' | 'tokenless'
const SID = 'victim-session-8c1f5e0a3d7b9246'
const TOKEN = 'issued-token-6a2d9f0c4e1b7385'
const names = new Map<string, string>()

function route(v: Variant, req: IncomingMessage, path: string, body: string, res: ServerResponse) {
  const send = (status: number, json: unknown) => {
    res.writeHead(status, { 'content-type': 'application/json' })
    res.end(JSON.stringify(json))
  }
  const authed = (req.headers.cookie ?? '').includes(`sid=${SID}`)
  if (!authed) return send(401, { error: 'login_required' })
  if (path === '/csrf') {
    const attr = v === 'strict' ? '; SameSite=Strict' : v === 'unset' ? '' : '; SameSite=None'
    res.setHeader('set-cookie', `sid=${SID}; Path=/; Secure${attr}`)
    return send(200, v === 'tokenless' ? {} : { token: TOKEN })
  }
  if (req.method === 'GET') return send(200, { id: 'r-1', name: names.get(v) ?? 'initial' })
  // Vulnerable everywhere: the token is checked only when presented (a token-less app never checks one).
  const token = req.headers['x-csrf-token']
  if (token !== undefined && token !== TOKEN) return send(403, { error: 'csrf' })
  names.set(v, String(new URLSearchParams(body).get('name') ?? JSON.parse(body || '{}').name))
  return send(200, { ok: true })
}

async function runtimeFor(t: TestContext) {
  const app = await listenDisposable(t, (req, res) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const url = new URL(req.url ?? '/', 'http://loopback')
      const v = url.pathname.split('/')[1] as Variant
      route(v, req, url.pathname.slice(v.length + 1), raw, res)
    })
  })
  const rt = await createSeamScanRuntime({
    target: app.origin,
    personas: { victim: { tenant: 't1', role: 'member', cookies: { sid: SID } } },
  })
  t.after(() => rt.dispose())
  return (v: Variant, probe: string) =>
    rt.kernel.runProofScript({
      oracle: 'csrf_bypass',
      script: script(probe),
      args: { base: `/${v}` },
    }) as Promise<ProofScriptOutcome>
}

// The controls share the probe's body encoding (c60-8c7ee98750: mixed JSON / urlencoded bodies never bind).
const script = (probe: string): string => `
  const c = kovo.mint('mutationCanary')
  const url = kovo.args.base + '/item'
  const token = (await (await kovo.user('victim').fetch(kovo.args.base + '/csrf')).json()).token
  const ctl = token ? { 'x-csrf-token': token } : {}
  const enc = ${probe.startsWith('json') ? "'json'" : "'form'"}
  await kovo.control(() => kovo.user('victim').fetch(url, { method: 'POST', headers: ctl, [enc]: { name: 'ctl-name-1' } }))
  await kovo.control('unauthControl', () => kovo.users.anon.fetch(url, { method: 'POST', [enc]: { name: 'anon-name-1' } }))
  const headers = { origin: 'https://fixture-s8.invalid', 'sec-fetch-site': 'cross-site', 'sec-fetch-mode': 'navigate' }
  await kovo.probe(
    () => kovo.user('victim').fetch(url, { method: 'POST', headers, ${probe}, csrf: 'omit' }),
    { observe: () => kovo.user('victim').fetch(url) },
  )`
const FORM_PROBE = 'form: { name: c }'
const JSON_PROBE = 'json: { name: c }'

describe('csrf_bypass browser gates through the prove host (real seam)', () => {
  it('SameSite=None and omitted-SameSite form-POST twins confirm; Strict and JSON probes reject', async t => {
    const prove = await runtimeFor(t)
    const brief = (o: ProofScriptOutcome) => JSON.stringify({ c: o.confirmed, rc: o.reasonCode })
    // EXP-UC-G1: the host attests a bound `Set-Cookie` with no `SameSite` as `omitted` (never folded into `Lax`).
    for (const v of ['none', 'unset'] as const) {
      const out = await prove(v, FORM_PROBE)
      assert.equal(out.confirmed, true, `${v}: ${brief(out)}`)
    }
    const strict = await prove('strict', FORM_PROBE)
    assert.equal(strict.confirmed, false, brief(strict))
    assert.match(String(strict.reasonCode), new RegExp(SAMESITE), brief(strict))
    const json = await prove('none', JSON_PROBE)
    assert.equal(json.confirmed, false, brief(json))
    assert.match(String(json.reasonCode), new RegExp(PREFLIGHT), brief(json))
    const omittedJson = await prove('unset', JSON_PROBE)
    assert.equal(omittedJson.confirmed, false, brief(omittedJson))
  })

  it('(e) a token-less app never attests a valid-token control, even with SameSite=None', async t => {
    const prove = await runtimeFor(t)
    const out = await prove('tokenless', FORM_PROBE)
    assert.equal(out.confirmed, false, JSON.stringify(out.reasonCode))
    assert.match(String(out.reasonCode), /missing_protocol_state_custody/)
  })
})

/**
 * csrf_bypass SameSite custody: the host-attested `SameSite` of the probe's session cookie is the jar state the probe
 * REQUEST carried (the latest bound `Set-Cookie` strictly before it), never the probe's own response. A session issued
 * `Strict` that only the cross-origin probe's response re-issues as `None` was never attached by a real browser to that
 * cross-site POST: `HostFactLog.resolveSameSite` resolves `Strict` and the kernel browser gate rejects. Corpus pin:
 * `tests/parity/corpus/c13-fp-protocol-r305-s8-csrf-own-response-samesite-reissue.json`.
 */
{
  const CASE_ID = 'c13-fp-protocol-r305-s8-csrf-own-response-samesite-reissue'
  const corpus = JSON.parse(
    readFileSync(new URL(`./parity/corpus/${CASE_ID}.json`, import.meta.url), 'utf8'),
  ) as { c13Pins: { id: string; side: string; input: Record<string, unknown> }[] }
  const twin = corpus.c13Pins.find(p => p.side === 'tp')!

  const ORIGIN = 'https://app.example.test'
  const cookie = (sameSite: string) =>
    `sid=victim-session; Path=/; Secure; HttpOnly; SameSite=${sameSite}`

  /** Session issued with `before`, then the cross-origin probe whose own response re-issues it with `own`. */
  function hostSameSite(before: string | null, own: string | null): string | null {
    const log = new HostFactLog()
    const rec = (seq: number, exchangeId: string, method: string, setCookie: string | null) =>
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
        ...(setCookie ? { responseHeaders: { 'set-cookie': setCookie } } : {}),
        rawResponseBody: '{"ok":true}',
      })
    rec(1, 'csrf-session', 'GET', before === null ? null : cookie(before))
    rec(2, 'csrf-probe', 'POST', own === null ? null : cookie(own))
    return log.resolveSameSite('csrf-probe')
  }

  const verdict = (sameSite: string | null) =>
    evaluateProtocolStateOracle({
      ...twin,
      input: { ...twin.input, sessionCookieSameSite: sameSite },
    } as never)

  describe('csrf_bypass SameSite is the request-time jar state (@kernel)', () => {
    it('a Strict session re-issued as None only on the probe response resolves Strict and rejects', () => {
      const s = hostSameSite('Strict', 'None')
      assert.equal(s, 'Strict')
      const v = verdict(s)
      assert.equal(v.confirmed, false)
      assert.equal(v.rejectedBy, 'csrf_bypass_csrf_cookie_samesite_blocks_cross_site')
      assert.equal(hostSameSite('Lax', 'None'), 'Lax')
    })

    it('the latest bound Set-Cookie before the probe wins over its own response either way', () => {
      assert.equal(hostSameSite('None', 'Strict'), 'None')
      assert.equal(verdict(hostSameSite('None', 'Strict')).confirmed, true)
      assert.equal(verdict(hostSameSite('None', null)).confirmed, true)
    })
  })
}

/**
 * csrf_bypass omitted-`SameSite` custody (EXP-UC-G1): the host-attested session-cookie `SameSite` is explicit
 * `Strict` / `Lax` / `None` or a distinct `omitted` (the `Set-Cookie` carried no attribute), never folded into `Lax`.
 * An omitted-attribute cookie rides only a top-level cross-site form navigation: a CORS simple `POST` with a form
 * enctype confirms, while explicit `Strict` / `Lax`, a non-form `Content-Type`, and a preflighted JSON `PATCH` (even one
 * a host-recorded credentialed preflight allows) reject. The preflight arm's host order is the sealed `EvidenceView`
 * order. Corpus pin: `tests/parity/corpus/r305-exp-uc-g1-explicit-samesite-lax-post-fp.json`.
 */
{
  interface Pin {
    readonly id: string
    readonly side: 'fp' | 'tp'
    readonly oracle: string
    readonly expectedRejectedBy?: string
    readonly input: Record<string, unknown>
  }
  const CASE_ID = 'r305-exp-uc-g1-explicit-samesite-lax-post-fp'
  const corpus = JSON.parse(
    readFileSync(new URL(`./parity/corpus/${CASE_ID}.json`, import.meta.url), 'utf8'),
  ) as { readonly id: string; readonly side: string; readonly c13Pins: readonly Pin[] }
  const pin = (id: string): Pin => {
    const p = corpus.c13Pins.find(x => x.id === id)
    assert.ok(p, `missing pin ${id}`)
    return structuredClone(p)
  }
  const TWIN = 'r305-exp-uc-g1-omitted-samesite-form-post-clean-twin'
  const PATCH = 'r305-exp-uc-g1-omitted-samesite-preflighted-json-patch-fp'
  const SAMESITE = 'csrf_bypass_csrf_cookie_samesite_blocks_cross_site'
  const run = (p: Pin, sameSite?: string | null) =>
    evaluateProtocolStateOracle({
      ...p,
      input: sameSite === undefined ? p.input : { ...p.input, sessionCookieSameSite: sameSite },
    } as never)

  describe('csrf_bypass omitted SameSite (@kernel)', () => {
    it('TP: a CORS-simple cross-site form POST with an omitted-SameSite session cookie confirms', () => {
      const v = run(pin(TWIN))
      assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
      for (const ct of ['multipart/form-data; boundary=x', 'text/plain;charset=UTF-8']) {
        const p = pin(TWIN)
        const probe = p.input.crossOriginProbe as { requestHeaders: Record<string, string> }
        probe.requestHeaders['content-type'] = ct
        assert.equal(run(p).confirmed, true, ct)
      }
    })

    it('rejecting FP 1: an explicit SameSite=Strict session cookie still rejects', () => {
      for (const s of ['Strict', 'strict']) assert.equal(run(pin(TWIN), s).rejectedBy, SAMESITE)
    })

    it('rejecting FP 2: an explicit SameSite=Lax session cookie on a cross-site POST still rejects', () => {
      for (const s of ['Lax', 'lax']) assert.equal(run(pin(TWIN), s).rejectedBy, SAMESITE)
    })

    it('rejecting FP 3: a preflighted JSON PATCH rejects with omitted SameSite (None + the same preflight confirms)', () => {
      assert.equal(run(pin(PATCH)).rejectedBy, SAMESITE)
      assert.equal(run(pin(PATCH), 'None').confirmed, true)
      for (const s of ['Strict', 'Lax']) assert.equal(run(pin(PATCH), s).rejectedBy, SAMESITE)
    })

    it('omitted never admits a POST without a form Content-Type; unattested values fail closed', () => {
      const p = pin(TWIN)
      const probe = p.input.crossOriginProbe as { requestHeaders: Record<string, string> }
      delete probe.requestHeaders['content-type']
      assert.equal(run(p).rejectedBy, SAMESITE)
      assert.equal(run(p, 'None').confirmed, true)
      for (const s of [null, '', 'omittedx', 'Default', 'unspecified'])
        assert.equal(run(pin(TWIN), s).rejectedBy, SAMESITE, String(s))
    })

    it('a preflight host-ordered after the probe never allows it (sealed EvidenceView order)', () => {
      const p = pin(PATCH)
      const pre = (p.input.transcript as Record<string, unknown>[]).find(
        x => x.exchangeId === 'csrf-pre',
      )!
      pre.seq = 7
      assert.equal(run(p, 'None').rejectedBy, 'csrf_bypass_csrf_probe_requires_cors_preflight')
    })
  })

  describe('R3-05 corpus pin: explicit SameSite=Lax form POST rejects, the omitted-SameSite twin confirms', () => {
    it('pins a top-level FP case with >= 1 rejecting variant and a confirming twin', () => {
      assert.equal(corpus.id, CASE_ID)
      assert.equal(corpus.side, 'fp')
      assert.ok(corpus.c13Pins.some(p => p.id === CASE_ID && p.side === 'fp'))
      assert.ok(corpus.c13Pins.some(p => p.side === 'tp'))
    })
    for (const p of corpus.c13Pins)
      it(`${p.side} ${p.id}`, () => {
        const v = run(p)
        if (p.side === 'tp') assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
        else assert.equal(v.rejectedBy, p.expectedRejectedBy, v.reason)
      })
  })
}
