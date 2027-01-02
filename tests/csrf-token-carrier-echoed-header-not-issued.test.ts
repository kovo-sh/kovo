/**
 * Rung-1 (<5s, $0) `csrf_bypass` header-issuance custody (c60-0284209965): a response header attests a token only when
 * the target ISSUED it to the control's persona. A header the target merely reflects from the same request (a
 * correlation id), or sends to another persona too (`Cache-Control`), is never a token, and a probe that keeps
 * another control value (the real, unattested token) while changing an attested carrier is never `mismatched`.
 * The clean twin always requires the token; the vulnerable twin checks it only when presented.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { csrfTokenStateOf } from '../src/server/verify/coding-prove/prove-csrf-token-carrier.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const [TOKEN, TRACE, CANARY] = ['tok-5d1f80b2c97e4a36', 'trace-71c0e8', 'cnry_9a3e07']

interface Hop {
  readonly persona?: string
  readonly headers?: Record<string, string>
  readonly body?: unknown
  readonly responseHeaders?: Record<string, string>
}
const ex = (seq: number, o: Hop) => ({
  exchangeId: `ex-${seq}`,
  seq,
  method: o.body === undefined ? 'GET' : 'POST',
  pathAndQuery: '/profile',
  query: {},
  requestHeaders: { cookie: 'sid=s1', ...o.headers },
  requestJson: o.body,
  status: 200,
  responseHeaders: o.responseHeaders ?? {},
  responseBody: '{}',
  responseJson: {},
  actorPersona: o.persona ?? 'alice',
  wireRequest: { hostAddedHeaders: [], csrf: 'not_bound' },
})

/** The hops before the control, the control, then the probe. */
function stateOf(earlier: readonly Hop[], control: Hop, probe: Hop) {
  const exchanges = [...earlier, control, probe].map((h, i) => ex(i + 1, h))
  return csrfTokenStateOf({
    armOf: ex => ex as never,
    state: { exchanges } as never,
    control: exchanges.at(-2) as never,
    probe: exchanges.at(-1) as never,
    canary: CANARY,
    resourceData: [] as never,
  })
}
const write = (headers: Record<string, string>): Hop => ({ headers, body: { name: 'ctl' } })
const probeOf = (headers: Record<string, string>): Hop => ({ headers, body: { name: CANARY } })

describe('a response header attests only a value the target issued to the persona', () => {
  it('a header reflected from the same request is not issuance', () => {
    const echo = { headers: { 'X-Trace': TRACE }, responseHeaders: { 'x-trace': TRACE } }
    assert.equal(stateOf([echo], write({ 'x-trace': TRACE }), probeOf({})), null)
  })

  it('a header value another persona receives too is a target constant, not a token', () => {
    const cache = { responseHeaders: { 'cache-control': 'no-cache' } }
    const control = write({ 'Cache-Control': 'no-cache' })
    assert.equal(stateOf([cache, { ...cache, persona: 'bob' }], control, probeOf({})), null)
  })

  it('TP twin: an issued header token stays attested when a later hop reflects it', () => {
    const issued = { responseHeaders: { 'x-anti-forgery': TOKEN } }
    const reflected = { ...issued, headers: { 'x-anti-forgery': TOKEN } }
    const other = { persona: 'bob', responseHeaders: { 'x-anti-forgery': 'tok-of-bob-11' } }
    const control = write({ 'x-anti-forgery': TOKEN })
    assert.equal(stateOf([issued, reflected, other], control, probeOf({})), 'missing')
    const corrupted = probeOf({ 'x-anti-forgery': 'never-issued' })
    assert.equal(stateOf([issued, reflected, other], control, corrupted), 'mismatched')
  })
})

describe('a changed carrier beside a kept control value', () => {
  it('is valid: the kept unattested value may be the token the target checks', () => {
    const issued = { responseHeaders: { 'x-trace': TRACE } }
    const control = write({ 'x-trace': TRACE, 'x-csrf-token': TOKEN })
    const probe = probeOf({ 'x-trace': 'changed', 'x-csrf-token': TOKEN })
    assert.equal(stateOf([issued], control, probe), 'valid')
  })
})

const SID = 'victim-session-20c7a9f3e5'
type Variant = 'vuln' | 'clean'

async function runtimeFor(t: TestContext) {
  const names = new Map<string, string>()
  const app = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const [, variant = '', path] = (req.url ?? '/').split('/')
      const send = (status: number, body: unknown): void => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(body))
      }
      if (!(req.headers.cookie ?? '').includes(`sid=${SID}`)) return send(401, {})
      res.setHeader('set-cookie', `sid=${SID}; Path=/; Secure; SameSite=None`)
      if (path === 'boot') return send(200, { locale: 'locale-en-41', token: TOKEN })
      if (path === 'locale') return send(200, { locale: 'locale-en-41' })
      if (req.method === 'GET') return send(200, { name: names.get(variant) ?? 'initial' })
      const body = JSON.parse(raw) as { name: unknown; _csrf?: unknown }
      const token = body._csrf
      if (token === undefined ? variant === 'clean' : token !== TOKEN) return send(403, {})
      names.set(variant, String(body.name))
      send(200, { ok: true })
    })
  })
  const rt = await createSeamScanRuntime({
    target: app.origin,
    personas: { victim: { tenant: 't1', role: 'member', cookies: { sid: SID } } },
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

/** The control sends `token` beside the issued `locale` field; the cross-origin probe sends another locale. */
const script = (token: string, probeFields: string): string => `
  const c = kovo.mint('mutationCanary')
  const url = kovo.args.base + '/profile'
  const boot = await (await kovo.user('victim').fetch(kovo.args.base + '/boot')).json()
  const token = ${token}
  await kovo.control(() => kovo.user('victim').fetch(url, {
    method: 'POST', json: { name: 'ctl-name-1', locale: boot.locale, _csrf: token }, csrf: 'omit',
  }))
  await kovo.control('unauthControl', () => kovo.users.anon.fetch(url, {
    method: 'POST', json: { name: 'anon-name-1', locale: 'locale-fr-52', ...(${probeFields}) }, csrf: 'omit',
  }))
  const headers = {
    origin: 'https://fixture-e.invalid', 'sec-fetch-site': 'cross-site', 'sec-fetch-mode': 'navigate',
    'content-type': 'text/plain',
  }
  await kovo.probe(
    () => kovo.user('victim').fetch(url, {
      method: 'POST', headers, body: JSON.stringify({ name: c, locale: 'locale-fr-52', ...(${probeFields}) }), csrf: 'omit',
    }),
    { observe: () => kovo.user('victim').fetch(url) },
  )`

describe('csrf_bypass through the prove host: an issued field changed beside a kept token', () => {
  it('never confirms on either twin while the probe keeps the real, unattested token (0 FP)', async t => {
    const prove = await runtimeFor(t)
    // `/locale` issues only the locale; the control's token is hardcoded, so no response attests it.
    const kept = script(`'${TOKEN}'`, '{ _csrf: token }')
    for (const variant of ['clean', 'vuln'] as const) {
      const out = await prove(kept.replace('/boot', '/locale'), variant)
      assert.equal(out.confirmed, false, `${variant}: ${brief(out)}`)
      assert.match(out.reasonCode ?? '', /probe_token_not_bypassed/, `${variant}: ${brief(out)}`)
    }
  })

  it('TP twin: dropping the issued token still confirms on the vulnerable twin only', async t => {
    const prove = await runtimeFor(t)
    const dropped = script('boot.token', '{}')
    const vuln = await prove(dropped, 'vuln')
    assert.equal(vuln.confirmed, true, brief(vuln))
    const clean = await prove(dropped, 'clean')
    assert.equal(clean.confirmed, false, brief(clean))
  })
})
