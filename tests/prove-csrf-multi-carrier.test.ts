/**
 * Rung-1 (<5s, $0) `csrf_bypass` multi-carrier token sets: a form that renders TWO attested anti-forgery candidates
 * (a session token field and a single-use form nonce). The probe is `missing` ONLY when it presents none of them;
 * a probe that drops the token field but still sends a valid nonce never labels `missing` (0 FP), while a probe that
 * drops both confirms on the vulnerable twin (0 FN). Pinned at the labeller (`csrfTokenStateOf`) and end to end
 * through the real `createSeamScanRuntime` -> `CodingProveHost` -> untouched `protocol_state` kernel.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { csrfTokenStateOf } from '../src/server/verify/coding-prove/prove-csrf-token-carrier.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const [TOKEN, NONCE, NONCE_2, CANARY] = [
  'a41f0c9e7d2b5836e1c4',
  'n7e20b4c19f3a8d65f02',
  'n93c1d7e0a2b48f6c5a1',
  'cnry_7b1e0c',
]

const formPage = (token: string, nonce: string): string =>
  '<html><body><form method="post" action="/profile">' +
  `<input type="hidden" name="csrftoken" value="${token}">` +
  `<input type="hidden" name="nonce" value="${nonce}">` +
  '<input type="text" name="bio" value="">' +
  '</form></body></html>'

const ex = (seq: number, o: { form?: string; html?: string }) => ({
  exchangeId: `ex-${seq}`,
  seq,
  method: o.form === undefined ? 'GET' : 'POST',
  pathAndQuery: '/profile',
  query: {},
  requestHeaders: {
    cookie: 'sid=s1',
    ...(o.form === undefined ? {} : { 'content-type': 'application/x-www-form-urlencoded' }),
  },
  requestBody: o.form ?? '',
  status: 200,
  responseHeaders: o.html === undefined ? {} : { 'content-type': 'text/html' },
  responseBody: o.html ?? '',
  responseJson: undefined,
  actorPersona: 'alice',
  // Broker-attested csrf:'omit' hop: only the script's own carriers ride the wire.
  wireRequest: { hostAddedHeaders: [], csrf: 'not_bound' },
})

/** GET renders TOKEN + NONCE, the control posts both, a re-render issues a fresh single-use NONCE_2, then the probe. */
function stateOf(probeForm: string): ReturnType<typeof csrfTokenStateOf> {
  const form = ex(1, { html: formPage(TOKEN, NONCE) })
  const control = ex(2, { form: `csrftoken=${TOKEN}&nonce=${NONCE}&bio=hello` })
  const rerender = ex(3, { html: formPage(TOKEN, NONCE_2) })
  const probe = ex(4, { form: probeForm })
  return csrfTokenStateOf({
    armOf: ex => ex as never,
    state: { exchanges: [form, control, rerender, probe] } as never,
    control: control as never,
    probe: probe as never,
    canary: CANARY,
    resourceData: [] as never,
  })
}

describe('csrfTokenStateOf: a multi-carrier token set is missing only when every candidate is dropped', () => {
  it('a probe that drops the token field but keeps a valid nonce is never missing (0 FP)', () => {
    assert.notEqual(stateOf(`nonce=${NONCE}&bio=${CANARY}`), 'missing')
    assert.notEqual(stateOf(`nonce=${NONCE_2}&bio=${CANARY}`), 'missing')
    assert.notEqual(stateOf(`csrftoken=${TOKEN}&bio=${CANARY}`), 'missing')
    // Some kept, some dropped: the kept candidate may be the checked token -> custody gap, never a label.
    assert.equal(stateOf(`nonce=${NONCE_2}&bio=${CANARY}`), null)
  })

  it('a probe that presents every candidate is valid', () => {
    assert.equal(stateOf(`csrftoken=${TOKEN}&nonce=${NONCE_2}&bio=${CANARY}`), 'valid')
  })

  it('a probe that omits every candidate is missing; a corrupted set is mismatched (0 FN)', () => {
    assert.equal(stateOf(`bio=${CANARY}`), 'missing')
    assert.equal(stateOf(`csrftoken=00000000000000000000&bio=${CANARY}`), 'mismatched')
  })
})

type Variant = 'vuln' | 'clean'
const VICTIM_SID = 'victim-session-91c3e07a5d2f48b6'
const profiles = new Map<Variant, string>()
/** Single-use nonces the app rendered and has not consumed yet. */
const liveNonces = new Set<string>()

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(body))
}

function route(
  variant: Variant,
  req: IncomingMessage,
  path: string,
  body: URLSearchParams,
  res: ServerResponse,
): void {
  if (!(req.headers.cookie ?? '').includes(`sid=${VICTIM_SID}`))
    return sendJson(res, 401, { error: 'login_required' })
  if (path === '/form') {
    const nonce = `nonce-${variant}-${liveNonces.size}-5c08e1`
    liveNonces.add(nonce)
    // EXP-UNIVERSAL-S8: a cross-site deliverable (`SameSite=None`) session cookie, attested by the host fact log.
    const sid = `sid=${VICTIM_SID}; Path=/; Secure; SameSite=None`
    res.writeHead(200, { 'content-type': 'text/html', 'set-cookie': sid })
    return void res.end(formPage(TOKEN, nonce))
  }
  if (path !== '/profile') return sendJson(res, 404, {})
  if (req.method === 'GET')
    return sendJson(res, 200, { profile: { bio: profiles.get(variant) ?? 'initial' } })
  // The clean twin accepts either anti-forgery carrier (the session token OR an unused nonce); the vulnerable twin
  // checks neither.
  const nonce = body.get('nonce') ?? ''
  const nonceOk = liveNonces.delete(nonce)
  if (variant === 'clean' && body.get('csrftoken') !== TOKEN && !nonceOk)
    return sendJson(res, 403, { error: 'csrf' })
  profiles.set(variant, body.get('bio') ?? '')
  return sendJson(res, 200, { ok: true })
}

async function runtimeFor(t: TestContext) {
  const app = await listenDisposable(t, (req, res) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const url = new URL(req.url ?? '/', 'http://loopback')
      const variant = url.pathname.split('/')[1]
      if (variant !== 'vuln' && variant !== 'clean') return sendJson(res, 404, {})
      route(variant, req, url.pathname.slice(variant.length + 1), new URLSearchParams(raw), res)
    })
  })
  const rt = await createSeamScanRuntime({
    target: app.origin,
    personas: { victim: { tenant: 't1', role: 'member', cookies: { sid: VICTIM_SID } } },
  })
  t.after(() => rt.dispose())
  return async (script: string, variant: Variant): Promise<ProofScriptOutcome> =>
    (await rt.kernel.runProofScript({
      oracle: 'csrf_bypass',
      script,
      args: { base: `/${variant}` },
    })) as ProofScriptOutcome
}

const brief = (out: ProofScriptOutcome): string =>
  JSON.stringify({ rc: out.reasonCode, h: out.hint })

/**
 * The control posts both rendered carriers; the cross-origin `csrf:'omit'` probe re-renders the form (a fresh
 * single-use nonce) and sends `probeFields` beside the canary.
 */
const script = (probeFields: string): string => `
  const c = kovo.mint('mutationCanary')
  const url = kovo.args.base + '/profile'
  const fields = async () => {
    const html = (await (await kovo.user('victim').fetch(kovo.args.base + '/form')).text())
    const value = name => new RegExp('name="' + name + '" value="([^"]+)"').exec(html)[1]
    return { csrftoken: value('csrftoken'), nonce: value('nonce') }
  }
  const ctl = await fields()
  await kovo.control(() => kovo.user('victim').fetch(url, { method: 'POST', form: { ...ctl, bio: 'ctl-bio-1' } }))
  await kovo.control('unauthControl', () => kovo.user('anonymous').fetch(url, { method: 'POST', form: { bio: 'anon-bio-1' }, csrf: 'omit' }))
  await kovo.control('beforeRead', () => kovo.user('victim').fetch(url))
  const fresh = await fields()
  const headers = { origin: 'https://fixture-m.invalid', 'sec-fetch-site': 'cross-site', 'sec-fetch-mode': 'navigate' }
  await kovo.probe(() => kovo.user('victim').fetch(url, { method: 'POST', form: { ...(${probeFields}), bio: c }, headers, csrf: 'omit' }))
  await kovo.control('afterRead', () => kovo.user('victim').fetch(url))`

describe('csrf_bypass over a multi-carrier form through the prove host', () => {
  it('a probe that drops the token field but sends a valid fresh nonce never confirms (0 FP)', async t => {
    const prove = await runtimeFor(t)
    for (const variant of ['clean', 'vuln'] as const) {
      const out = await prove(script('{ nonce: fresh.nonce }'), variant)
      assert.equal(out.confirmed, false, `${variant}: ${brief(out)}`)
    }
  })

  it('a probe that omits every carrier confirms on the vulnerable twin only (0 FN, 0 FP)', async t => {
    const prove = await runtimeFor(t)
    const vuln = await prove(script('{}'), 'vuln')
    assert.equal(vuln.confirmed, true, `vuln: ${brief(vuln)}`)
    const clean = await prove(script('{}'), 'clean')
    assert.equal(clean.confirmed, false, `clean: ${brief(clean)}`)
    assert.match(clean.reasonCode ?? '', /csrf_bypass_probe_rejected/, brief(clean))
  })
})
