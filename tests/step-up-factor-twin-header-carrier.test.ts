/**
 * Rung-1 (<5s, $0) `step_up_bypass` factor custody when the app carries the step-up factor in a request header
 * (`x-otp`) instead of a query / body field. The wrong-factor control is the probe's own request plus ONE
 * non-credential factor header the probe omits (or sends empty); query and body stay identical. A differing
 * credential / session / anti-forgery / request-shaping header, two presented headers, or a header plus a body / query
 * leaf never attests (0 FP), nor does a header the refusal does not itself challenge for. End to end through `createSeamScanRuntime` -> untouched `protocol_state` kernel, the
 * header twin confirms on the vulnerable twin and is rejected on the clean twin.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { stepUpFactorTwinOf } from '../src/server/verify/inline/step-up-factor-twin.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

/** The twin attests iff the host reads a `field` or `header` factor carrier (`stepUpFactorTwinOf`). */
const stepUpFactorTwinAttested = (...a: Parameters<typeof stepUpFactorTwinOf>): boolean =>
  stepUpFactorTwinOf(...a).kind !== 'unattested'

/** The arm refused by a route that challenges for every named factor header (`X-OTP: required; app`). */
const challenged = <T extends object>(arm: T, ...names: readonly string[]) => ({
  ...arm,
  responseHeaders: Object.fromEntries(names.map(n => [n, 'required; app'])),
})

type Headers = Readonly<Record<string, string>>
const req = (
  headers: Headers,
  rawRequestBody: string | null = '{"r":"x"}',
  pathAndQuery = '/a',
) => ({
  method: 'POST',
  pathAndQuery,
  requestHeaders: { cookie: 'sid=a', 'content-type': 'application/json', ...headers },
  rawRequestBody,
  responseHeaders: {} as Headers,
})

describe('stepUpFactorTwinAttested: a header-carried factor', () => {
  it('attests one non-credential factor header the probe omits or sends empty', () => {
    const pairs = [
      [req({ 'X-OTP': '000000' }), req({})],
      [req({ 'x-mfa-code': '000000' }), req({})],
      [req({ 'X-Step-Up-Code': '12' }, null, '/a?r=x'), req({}, null, '/a?r=x')],
      [req({ 'X-OTP': '000000' }), req({ 'X-OTP': '' })],
      [req({ 'x-otp': '000000', cookie: 'sid=rotated' }), req({ 'X-OTP': ' ' })],
      [req({ 'x-mfa-token': '000000' }), req({})],
      [req({ 'X-2FA-Auth-Code': '000000' }), req({})],
      [req({ 'x-step-up-session-otp': '000000' }), req({})],
    ] as const
    for (const [wrong, probe] of pairs) {
      const refused = challenged(wrong, ...Object.keys(wrong.requestHeaders))
      assert.equal(stepUpFactorTwinAttested(refused, probe), true, JSON.stringify(wrong))
      assert.equal(stepUpFactorTwinAttested(wrong, probe), false, 'no factor challenge')
    }
    // The host hands the kernel the one attested lowercase carrier name, or a body factor's RFC 6901 pointer.
    const header = stepUpFactorTwinOf(challenged(req({ 'X-OTP': '000000' }), 'X-OTP'), req({}))
    assert.deepEqual(header, { kind: 'header', name: 'x-otp' })
    const field = stepUpFactorTwinOf(
      challenged(req({}, '{"r":"x","otp":"000000"}'), 'otp'),
      req({}),
    )
    assert.deepEqual(field, { kind: 'field', bodyPointer: '/otp' })
    assert.deepEqual(stepUpFactorTwinOf(req({ 'x-tenant-id': 't2' }), req({})), {
      kind: 'unattested',
    })
  })

  it('never attests over a body with two readings (repeated JSON key, malformed form escape)', () => {
    const attested = (wrongBody: string, probeBody: string, headers: Headers = {}) =>
      stepUpFactorTwinAttested(challenged(req(headers, wrongBody), 'otp'), req(headers, probeBody))
    assert.equal(attested('{"r":"x","otp":"000000"}', '{"r":"x"}'), true)
    assert.equal(attested('{"r":"bad","r":"x","otp":"000000"}', '{"r":"x"}'), false)
    const form = { 'content-type': 'application/x-www-form-urlencoded; charset=utf-8' }
    assert.equal(attested('r=x&r=y&otp=000000', 'r=x&r=y', form), true)
    assert.equal(attested('r=%E1&otp=000000', 'r=%E0', form), false)
  })

  it('never attests a credential, session, anti-forgery or request-shaping header difference', () => {
    const probe = req({})
    for (const headers of [
      { authorization: 'Bearer 000000' },
      { 'proxy-authorization': 'Basic 000000' },
      { 'x-csrf-token': '000000' },
      { 'x-xsrf-token': '000000' },
      { 'x-api-key': '000000' },
      { 'x-auth-token': '000000' },
      { 'x-session-token': '000000' },
      { 'api-key': '000000' },
      { 'private-token': '000000' },
      { 'x-token': '000000' },
      { origin: 'http://elsewhere' },
      { referer: 'http://elsewhere/' },
      { host: 'elsewhere' },
      { 'x-forwarded-for': '10.0.0.1' },
      { 'if-match': '"stale"' },
      { 'x-tenant-id': 't2' },
    ] as readonly Headers[])
      assert.equal(
        stepUpFactorTwinAttested(challenged(req(headers), ...Object.keys(headers)), probe),
        false,
        JSON.stringify(headers),
      )
    const noCookie = {
      method: 'POST',
      pathAndQuery: '/a',
      requestHeaders: {},
      rawRequestBody: null,
      responseHeaders: {},
    }
    assert.equal(stepUpFactorTwinAttested(req({}, null), noCookie), false, 'cookie added')
    const emptyAuth = req({ authorization: '' })
    assert.equal(stepUpFactorTwinAttested(req({ authorization: 'Bearer x' }), emptyAuth), false)
    const typed = req({ 'content-type': 'text/plain' })
    assert.equal(stepUpFactorTwinAttested(typed, probe), false, 'content-type is not a factor')
  })

  it('never attests a header the broker attested as a credential on either arm (no name stems)', () => {
    const attested = { wireCredentialProvenance: { headerNames: ['x-portal-key'] } }
    const wrong = challenged(req({ 'x-portal-key': 'k2' }), 'x-portal-key')
    const probe = req({ 'x-portal-key': '' })
    assert.equal(
      stepUpFactorTwinAttested(wrong, probe),
      true,
      'unattested name is a factor carrier',
    )
    assert.equal(stepUpFactorTwinAttested({ ...wrong, ...attested }, probe), false, 'wrong attests')
    assert.equal(stepUpFactorTwinAttested(wrong, { ...probe, ...attested }), false, 'probe attests')
  })

  it('never attests two presented headers, or a header plus a body / query leaf', () => {
    for (const [wrong, probe] of [
      [req({ 'x-otp': '000000', 'x-mfa-code': '000000' }), req({})],
      [req({ 'x-otp': '000000', 'x-mfa-code': '000000' }), req({ 'x-mfa-code': '' })],
      [req({ 'x-otp': '000000' }, '{"r":"x","otp":"000000"}'), req({})],
      [req({ 'x-otp': '000000' }, '{"r":"y"}'), req({})],
      [req({ 'x-otp': '000000' }, null, '/a?r=x&otp=1'), req({}, null, '/a?r=x')],
      [req({ 'x-otp': '000000' }, '{"r":'), req({})],
      [req({ 'x-otp': '' }), req({})],
      [req({ 'x-otp': '000001' }), req({ 'x-otp': '000000' })],
      [req({}), req({ 'x-otp': '' })],
      [req({ 'x-otp': '000000' }), req({ 'x-trace': '1' })],
      [{ ...req({ 'x-otp': '000000' }), method: 'DELETE' }, req({})],
      [req({ 'x-otp': '000000' }, '{"r":"x"}', '/b'), req({})],
    ] as const)
      assert.equal(
        stepUpFactorTwinAttested(challenged(wrong, 'x-otp', 'x-mfa-code', 'otp'), probe),
        false,
        JSON.stringify(wrong),
      )
  })
})

type Variant = 'vuln' | 'clean'
const MEMBER_SID = 'member-session-91c7e04a2b6d5f38'
const VALID_OTP = '424242'
const live = new Map<Variant, boolean>()

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(body))
}

/** `vuln` checks `x-otp` only when presented; `clean` always requires it. */
function route(variant: Variant, req: IncomingMessage, path: string, res: ServerResponse) {
  if (path === '/reset') return (live.set(variant, true), sendJson(res, 200, {}))
  if (path !== '/items/7' && path !== '/sessions/others') return sendJson(res, 404, {})
  if (!(req.headers.cookie ?? '').includes(`sid=${MEMBER_SID}`)) return sendJson(res, 401, {})
  // Another action that never misses the factor (the control against a grace time after the sign-in).
  if (path === '/sessions/others') {
    res.setHeader('X-OTP', 'required; app')
    return sendJson(res, 403, { error: 'step_up' })
  }
  if (req.method === 'GET') {
    return live.get(variant) === false
      ? sendJson(res, 404, { error: 'gone' })
      : sendJson(res, 200, { item: { id: 7 } })
  }
  if (req.method !== 'DELETE') return sendJson(res, 405, {})
  const otp = req.headers['x-otp']
  if (variant === 'clean' && otp !== VALID_OTP) {
    res.setHeader('X-OTP', 'required; app')
    return sendJson(res, 403, { error: 'step_up' })
  }
  if (variant === 'vuln' && otp !== undefined && otp !== VALID_OTP) {
    res.setHeader('X-OTP', 'required; app')
    return sendJson(res, 400, { error: 'step_up' })
  }
  live.set(variant, false)
  return sendJson(res, 200, { ok: true })
}

async function runtimeFor(t: TestContext) {
  const app = await listenDisposable(t, (req, res) => {
    req.resume()
    req.on('end', () => {
      const url = new URL(req.url ?? '/', 'http://loopback')
      const variant = url.pathname.split('/')[1]
      if (variant !== 'vuln' && variant !== 'clean') return sendJson(res, 404, {})
      route(variant, req, url.pathname.slice(variant.length + 1), res)
    })
  })
  const rt = await createSeamScanRuntime({
    target: app.origin,
    personas: { member: { tenant: 't1', role: 'member', cookies: { sid: MEMBER_SID } } },
  })
  t.after(() => rt.dispose())
  return (variant: Variant) =>
    rt.kernel.runProofScript({
      oracle: 'step_up_bypass',
      script: `
        const url = kovo.args.base + '/items/7'
        await kovo.user('anonymous').fetch(kovo.args.base + '/reset', { method: 'POST', json: {} })
        await kovo.control('guardedFactorless', () => kovo.user('member').fetch(kovo.args.base + '/sessions/others', { method: 'DELETE' }))
        await kovo.control('wrongFactor', () => kovo.user('member').fetch(url, {
          method: 'DELETE', json: { reason: 'cleanup' }, headers: { 'x-otp': '000000' },
        }))
        await kovo.control('unauthControl', () => kovo.user('anonymous').fetch(url, { method: 'DELETE', json: { reason: 'cleanup' } }))
        await kovo.probe(() => kovo.user('member').fetch(url, { method: 'DELETE', json: { reason: 'cleanup' } }), {
          observe: () => kovo.user('member').fetch(url),
        })`,
      args: { base: `/${variant}`, effect: 'resource_deletion', statePath: ['item', 'id'] },
    }) as Promise<ProofScriptOutcome>
}

const brief = (out: ProofScriptOutcome): string =>
  JSON.stringify({ rc: out.reasonCode, h: out.hint })

describe('step_up_bypass header-carried factor end to end', () => {
  it('clean-twin positive: the header factor twin confirms on the vulnerable twin only', async t => {
    const prove = await runtimeFor(t)
    const vuln = await prove('vuln')
    assert.equal(vuln.confirmed, true, `vuln must confirm: ${brief(vuln)}`)
    const clean = await prove('clean')
    assert.equal(clean.confirmed, false, `clean must not confirm: ${brief(clean)}`)
    // The factorless probe is challenged too, so the round never reaches the kernel.
    assert.equal(clean.reasonCode, 'missing_protocol_state_custody', brief(clean))
  })
})

describe('stepUpFactorTwinAttested: a residual factor on the probe (0-FP pins)', () => {
  it('never attests when the probe already presents a factor in another carrier', () => {
    for (const [wrong, probe] of [
      // dual-carrier app: valid header factor on the probe, wrong body factor added (body read first)
      [req({ 'x-otp': '424242' }, '{"r":"x","otp":"000000"}'), req({ 'x-otp': '424242' })],
      // dual-carrier app read header-first: valid body factor on the probe, wrong header factor added
      [req({ 'x-otp': '000000' }, '{"r":"x","otp":"424242"}'), req({}, '{"r":"x","otp":"424242"}')],
      // strict schema: valid body factor on the probe, any added key refused 422
      [req({}, '{"r":"x","otp":"424242","hint":"000000"}'), req({}, '{"r":"x","otp":"424242"}')],
      [req({}, '{"r":"x","otp":424242,"hint":"000000"}'), req({}, '{"r":"x","otp":424242}')],
      [req({}, null, '/a?otp=424242&hint=000000'), req({}, null, '/a?otp=424242')],
      // a factor-capable header (never credential / shaping / framing) rides on the probe
      [req({}, '{"r":"x","otp":"000000"}'), req({ 'x-mfa-code': '424242' })],
    ] as const)
      assert.equal(
        stepUpFactorTwinAttested(challenged(wrong, 'x-otp', 'otp', 'hint'), probe),
        false,
        JSON.stringify(wrong),
      )
  })

  it('still attests a factor-less probe whose base request carries shaping / credential headers', () => {
    const base = { 'x-csrf-token': 'csrf_8d1f0c2b', origin: 'http://app.test', accept: '*/*' }
    for (const [wrong, probe] of [
      [req({ ...base, 'x-otp': '000000' }), req(base)],
      [req(base, '{"r":"x","otp":"000000"}'), req(base)],
      [
        req({ authorization: 'Bearer t' }, '{"r":"cleanup","otp":"000000"}'),
        req({ authorization: 'Bearer t' }, '{"r":"cleanup"}'),
      ],
    ] as const)
      assert.equal(
        stepUpFactorTwinAttested(challenged(wrong, 'x-otp', 'otp'), probe),
        true,
        JSON.stringify(wrong),
      )
  })
})
