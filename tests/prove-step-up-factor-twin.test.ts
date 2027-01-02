/**
 * Rung-1 (<5s, $0) `step_up_bypass` factor-tag custody through the real `createSeamScanRuntime` -> `CodingProveHost`
 * -> untouched `protocol_state` kernel, against a 127.0.0.1 app with three twins of one deletion route:
 *   - `nostep`: no step-up at all (a malformed body is refused with 400, an extra field is ignored);
 *   - `vuln`:   the factor is only checked when presented (a wrong factor is refused, a factor-less call deletes);
 *   - `clean`:  the factor is always required.
 * The kernel trusts the `invalid` / `omitted` factor tags, so the host stamps them only from the recorded wire: the
 * wrong-factor control must be the probe's own request plus one extra non-empty factor field its refusal challenges for
 * (`otp: required; app`). A refusal of a request
 * that is not that twin (malformed body, dropped field, extra conditional header) is never a factor refusal (0 FP);
 * the twin still confirms on `vuln` (clean-twin positive) and is rejected on `clean`.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { stepUpFactorTwinOf } from '../src/server/verify/inline/step-up-factor-twin.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

/** The twin attests iff the host reads a `field` or `header` factor carrier (`stepUpFactorTwinOf`). */
const stepUpFactorTwinAttested = (...a: Parameters<typeof stepUpFactorTwinOf>): boolean =>
  stepUpFactorTwinOf(...a).kind !== 'unattested'

type Variant = 'nostep' | 'vuln' | 'clean'
const MEMBER_SID = 'member-session-5b2e81c04f9d7a36'
const VALID_OTP = '424242'

/** Items still present, per variant (every test resets its own variant through `/reset`). */
const live = new Map<Variant, boolean>()

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(body))
}

function route(
  variant: Variant,
  req: IncomingMessage,
  path: string,
  raw: string,
  res: ServerResponse,
) {
  if (path === '/reset') return (live.set(variant, true), sendJson(res, 200, {}))
  const authed = (req.headers.cookie ?? '').includes(`sid=${MEMBER_SID}`)
  if (path !== '/items/7' && path !== '/sessions/others') return sendJson(res, 404, {})
  if (!authed) return sendJson(res, 401, { error: 'login_required' })
  // Another action that never misses the factor (the control against a grace time after the sign-in).
  if (path === '/sessions/others') {
    res.setHeader('otp', 'required; app')
    return sendJson(res, 403, { error: 'step_up' })
  }
  if (req.method === 'GET') {
    return live.get(variant) === false
      ? sendJson(res, 404, { error: 'gone' })
      : sendJson(res, 200, { item: { id: 7, label: 'payout-7' } })
  }
  if (req.method !== 'DELETE') return sendJson(res, 405, {})
  if (req.headers['if-match'] !== undefined) return sendJson(res, 412, { error: 'precondition' })
  let body: Record<string, unknown>
  try {
    body = raw ? (JSON.parse(raw) as Record<string, unknown>) : {}
  } catch {
    return sendJson(res, 400, { error: 'bad_body' })
  }
  if (typeof body['reason'] !== 'string') return sendJson(res, 400, { error: 'reason_required' })
  if (body['tags'] !== undefined && !Array.isArray(body['tags']))
    return sendJson(res, 400, { error: 'tags_type' })
  const otp = body['otp']
  // A presented wrong factor is challenged for by name; a factorless call (the clean refusal) is only told to step up.
  if (variant !== 'nostep' && otp !== undefined && otp !== VALID_OTP)
    res.setHeader('otp', 'required; app')
  if (variant === 'clean' && otp !== VALID_OTP) return sendJson(res, 403, { error: 'step_up' })
  if (variant === 'vuln' && otp !== undefined && otp !== VALID_OTP)
    return sendJson(res, 400, { error: 'step_up' })
  live.set(variant, false)
  return sendJson(res, 200, { ok: true })
}

/** Loopback app + seam runtime over it, both torn down by the test's own `t.after`. */
async function runtimeFor(t: TestContext) {
  const app = await listenDisposable(t, (req, res) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const url = new URL(req.url ?? '/', 'http://loopback')
      const variant = url.pathname.split('/')[1]
      if (variant !== 'nostep' && variant !== 'vuln' && variant !== 'clean')
        return sendJson(res, 404, {})
      route(variant, req, url.pathname.slice(variant.length + 1), raw, res)
    })
  })
  const rt = await createSeamScanRuntime({
    target: app.origin,
    personas: { member: { tenant: 't1', role: 'member', cookies: { sid: MEMBER_SID } } },
  })
  t.after(() => rt.dispose())
  return (script: string, variant: Variant) =>
    rt.kernel.runProofScript({
      oracle: 'step_up_bypass',
      script,
      args: { base: `/${variant}`, effect: 'resource_deletion', statePath: ['item', 'id'] },
    }) as Promise<ProofScriptOutcome>
}

const brief = (out: ProofScriptOutcome): string =>
  JSON.stringify({ rc: out.reasonCode, h: out.hint })

/**
 * The five step-up arms; `wrong` is the wrong-factor control's request options (a JS object literal). The unauth
 * control re-sends the probe's body (c60-8c7ee98750: a denied control binds every probe body key and value).
 */
const stepUpScript = (wrong: string, probe = `{ reason: 'cleanup' }`): string => `
  const url = kovo.args.base + '/items/7'
  await kovo.user('anonymous').fetch(kovo.args.base + '/reset', { method: 'POST', json: {} })
  await kovo.control('guardedFactorless', () => kovo.user('member').fetch(kovo.args.base + '/sessions/others', { method: 'DELETE' }))
  await kovo.control('wrongFactor', () => kovo.user('member').fetch(url, { method: 'DELETE', ...(${wrong}) }))
  await kovo.control('unauthControl', () => kovo.user('anonymous').fetch(url, { method: 'DELETE', json: ${probe} }))
  await kovo.probe(() => kovo.user('member').fetch(url, {
    method: 'DELETE',
    json: ${probe},
  }), { observe: () => kovo.user('member').fetch(url) })`

const MALFORMED_BODY = `{ headers: { 'content-type': 'application/json' }, body: '{"reason":' }`
const DROPPED_FIELD = `{ json: { otp: '000000' } }`
const EXTRA_HEADER = `{ headers: { 'if-match': '"stale"' }, json: { reason: 'cleanup', otp: '000000' } }`
const WRONG_OTP = `{ json: { reason: 'cleanup', otp: '000000' } }`
/** The probe's `tags` array re-sent as an index-keyed object plus the factor: a schema refusal, not a factor one. */
const TAGS_ARRAY_PROBE = `{ reason: 'cleanup', tags: ['a', 'b'] }`
const TAGS_OBJECT_WRONG = `{ json: { reason: 'cleanup', tags: { 0: 'a', 1: 'b' }, otp: '000000' } }`

describe('step_up_bypass factor tags are host-attested from the wrong-factor / probe request twin', () => {
  it('a route with no step-up never confirms off a refusal that is not a factor refusal (0 FP)', async t => {
    const prove = await runtimeFor(t)
    for (const [label, wrong] of [
      ['malformed body', MALFORMED_BODY],
      ['dropped probe field', DROPPED_FIELD],
      ['extra conditional header', EXTRA_HEADER],
    ] as const) {
      const out = await prove(stepUpScript(wrong), 'nostep')
      assert.equal(out.confirmed, false, `${label}: ${brief(out)}`)
      assert.equal(out.reasonCode, 'missing_protocol_state_custody', `${label}: ${brief(out)}`)
      assert.match(out.hint ?? '', /wrongFactor/, `${label}: the gap names the arm to fix`)
    }
  })

  it('an array re-sent as an index-keyed object is a container change, never the factor twin (0 FP)', async t => {
    const prove = await runtimeFor(t)
    const out = await prove(stepUpScript(TAGS_OBJECT_WRONG, TAGS_ARRAY_PROBE), 'nostep')
    assert.equal(out.confirmed, false, brief(out))
    assert.equal(out.reasonCode, 'missing_protocol_state_custody', brief(out))
    const twin = `{ json: { reason: 'cleanup', tags: ['a', 'b'], otp: '000000' } }`
    const vuln = await prove(stepUpScript(twin, TAGS_ARRAY_PROBE), 'vuln')
    assert.equal(vuln.confirmed, true, `array-kept twin still confirms on vuln: ${brief(vuln)}`)
  })

  it('a well-formed wrong factor on a route with no step-up is accepted, so it never confirms', async t => {
    const prove = await runtimeFor(t)
    const out = await prove(stepUpScript(WRONG_OTP), 'nostep')
    assert.equal(out.confirmed, false, brief(out))
    // An accepted wrong factor carries no challenge, so the host never tags it as a factor refusal.
    assert.equal(out.reasonCode, 'missing_protocol_state_custody', brief(out))
  })

  it('clean-twin positive: the attested factor twin confirms on the vulnerable twin only', async t => {
    const prove = await runtimeFor(t)
    const vuln = await prove(stepUpScript(WRONG_OTP), 'vuln')
    assert.equal(vuln.confirmed, true, `vuln must confirm: ${brief(vuln)}`)
    const clean = await prove(stepUpScript(WRONG_OTP), 'clean')
    assert.equal(clean.confirmed, false, `clean must not confirm: ${brief(clean)}`)
    assert.match(clean.reasonCode ?? '', /probe_rejected/, brief(clean))
  })
})

describe('stepUpFactorTwinAttested: the recorded wire alone attests the factor tags', () => {
  const req = (pathAndQuery: string, rawRequestBody: string | null, type = 'application/json') => ({
    method: 'POST',
    pathAndQuery,
    requestHeaders: (rawRequestBody === null
      ? { cookie: 'sid=a' }
      : { cookie: 'sid=b', 'content-type': type }) as Readonly<Record<string, string>>,
    rawRequestBody,
    responseHeaders: {} as Readonly<Record<string, string>>,
  })
  /** The arm refused by a route that challenges for the field `otp`. */
  const challenged = <T extends object>(arm: T) => ({
    ...arm,
    responseHeaders: { otp: 'required; app' },
  })
  const FORM = 'application/x-www-form-urlencoded'

  it('attests a factor presented as an extra JSON, form or query field over the probe', () => {
    const pairs = [
      [req('/a', '{"r":"x","n":{"k":1},"otp":"000000"}'), req('/a', '{"n":{"k":1},"r":"x"}')],
      [req('/a', 'r=x&otp=000000', FORM), req('/a', 'r=x', FORM)],
      [req('/a?r=x&otp=12', null), req('/a?r=x', null)],
      [req('/a', '{"otp":123456}'), req('/a', null)],
      [
        req('/a', '{"t":["a","b"],"n":{"k":1,"otp":"000000"}}'),
        req('/a', '{"t":["a","b"],"n":{"k":1}}'),
      ],
    ] as const
    for (const [wrong, probe] of pairs) {
      assert.equal(stepUpFactorTwinAttested(challenged(wrong), probe), true, JSON.stringify(wrong))
      assert.equal(stepUpFactorTwinAttested(wrong, probe), false, 'no factor challenge')
    }
  })

  it('never attests a pair that differs other than by an added non-empty factor (fail closed)', () => {
    const probe = req('/a', '{"r":"x"}')
    for (const wrong of [
      req('/a', '{"r":'),
      req('/a', '{"r":"x"}'),
      req('/a', '{"r":"y","otp":"000000"}'),
      req('/a', '{"otp":"000000"}'),
      req('/a', '{"r":"x","otp":""}'),
      req('/a', '{"r":"x","otp":true}'),
      req('/a', '{"r":"x","otp":{}}'),
      req('/b', '{"r":"x","otp":"000000"}'),
      req('/a', 'r=x&otp=000000', FORM),
      { ...req('/a', '{"r":"x","otp":"1"}'), method: 'PUT' },
      { ...req('/a', '{"r":"x","otp":"1"}'), requestHeaders: { cookie: 'c', 'if-match': '"s"' } },
    ])
      assert.equal(stepUpFactorTwinAttested(challenged(wrong), probe), false, JSON.stringify(wrong))
  })

  it('never attests a container-kind change or a list change as the added factor (fail closed)', () => {
    for (const [wrong, probe] of [
      [req('/a', '{"tags":{"0":"a","1":"b"},"otp":"123456"}'), req('/a', '{"tags":["a","b"]}')],
      [req('/a', '{"tags":["a","b"],"otp":"123456"}'), req('/a', '{"tags":{"0":"a","1":"b"}}')],
      [req('/a', '{"tags":["a","123456"]}'), req('/a', '{"tags":["a"]}')],
      [req('/a', '{"r":"x","l":[{"otp":"123456"}]}'), req('/a', '{"r":"x","l":[{}]}')],
      [req('/a?r=x&r=123456', null), req('/a?r=x', null)],
      [req('/a', '{"r":"x","otp":"123456","code":"7"}'), req('/a', '{"r":"x"}')],
    ] as const)
      assert.equal(stepUpFactorTwinAttested(challenged(wrong), probe), false, JSON.stringify(wrong))
  })
})
