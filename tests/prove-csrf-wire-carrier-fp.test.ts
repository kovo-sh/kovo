/**
 * Rung-1 (<5s, $0) `csrf_bypass` wire-carrier custody through the real `createSeamScanRuntime` -> live egress ->
 * broker -> `CodingProveHost` -> untouched `protocol_state` kernel, against a 127.0.0.1 cookie-session app whose page
 * renders a `<meta name="csrf-token">` the broker jar harvests. The clean twin validates the `X-CSRF-Token` header and
 * ignores `Origin`; the vulnerable twin validates nothing. A probe the broker CSRF-bound (default `csrf: 'auto'`)
 * carried the victim's valid token on the wire even though the script wrote none, so it is `valid` and never
 * confirms (0 FP); `csrf: 'omit'` sends the probe exactly as written: the clean twin answers 403, the vulnerable twin
 * confirms (0 FN). The round trace names the headers the host added (`host:[...]`) without their values.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

type Variant = 'vuln' | 'clean'
const VICTIM_SID = 'victim-session-5b2e90c7d41a83f6'
const CSRF_TOKEN = 'meta-token-3c8e1f07a92d5b64'

/** Per variant: the profile value and whether each accepted-or-refused POST carried an `X-CSRF-Token` header. */
const profiles = new Map<Variant, string>()
const posts = new Map<Variant, boolean[]>()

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
): void {
  const authed = (req.headers.cookie ?? '').includes(`sid=${VICTIM_SID}`)
  if (path === '/page') {
    // EXP-UNIVERSAL-S8: a cross-site deliverable (`SameSite=None`) session cookie, attested by the host fact log.
    const sid = `sid=${VICTIM_SID}; Path=/; Secure; SameSite=None`
    res.writeHead(200, { 'content-type': 'text/html', ...(authed ? { 'set-cookie': sid } : {}) })
    return void res.end(
      `<html><head><meta name="csrf-token" content="${CSRF_TOKEN}"></head></html>`,
    )
  }
  if (path !== '/profile') return sendJson(res, 404, {})
  if (!authed) return sendJson(res, 401, { error: 'login_required' })
  if (req.method === 'GET')
    return sendJson(res, 200, { profile: { displayName: profiles.get(variant) ?? 'initial' } })
  const header = req.headers['x-csrf-token']
  posts.set(variant, [...(posts.get(variant) ?? []), header !== undefined])
  // The clean twin validates the token header only; `Origin` is never checked.
  if (variant === 'clean' && header !== CSRF_TOKEN) return sendJson(res, 403, { error: 'csrf' })
  const body = JSON.parse(raw || '{}') as Record<string, unknown>
  profiles.set(variant, String(body['displayName']))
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
      route(variant, req, url.pathname.slice(variant.length + 1), raw, res)
    })
  })
  const rt = await createSeamScanRuntime({
    target: app.origin,
    personas: { victim: { tenant: 't1', role: 'member', cookies: { sid: VICTIM_SID } } },
  })
  t.after(() => rt.dispose())
  return async (script: string, variant: Variant): Promise<ProofScriptOutcome> => {
    posts.set(variant, [])
    return (await rt.kernel.runProofScript({
      oracle: 'csrf_bypass',
      script,
      args: { base: `/${variant}` },
    })) as ProofScriptOutcome
  }
}

const brief = (out: ProofScriptOutcome): string =>
  JSON.stringify({ rc: out.reasonCode, trace: out.trace })

/**
 * The victim loads the page (the broker jar harvests its meta token); `control` is the valid same-origin write
 * (`controlToken`: the script presents the page's token itself, else the host binds it); the cross-origin probe writes
 * the canary with no token in the script and the given `probeCsrf` option.
 */
const script = (o: { readonly controlToken: boolean; readonly probeCsrf: string }): string => `
  const c = kovo.mint('mutationCanary')
  const url = kovo.args.base + '/profile'
  const page = (await (await kovo.user('victim').fetch(kovo.args.base + '/page')).text())
  const token = /content="([^"]+)"/.exec(page)[1]
  const ctl = ${o.controlToken ? `{ 'x-csrf-token': token }` : '{}'}
  await kovo.control(() => kovo.user('victim').fetch(url, { method: 'POST', headers: ctl, json: { displayName: 'ctl-name-1' } }))
  await kovo.control('unauthControl', () => kovo.user('anonymous').fetch(url, {
    method: 'POST',
    json: { displayName: 'anon-name-1' },
    csrf: 'omit',
  }))
  // A CORS simple cross-site POST: a text/plain body the app parses as JSON (no preflight).
  const headers = {
    origin: 'https://fixture-e.invalid', 'sec-fetch-site': 'cross-site', 'sec-fetch-mode': 'navigate',
    'content-type': 'text/plain',
  }
  const body = JSON.stringify({ displayName: c })
  await kovo.probe(() => kovo.user('victim').fetch(url, {
    method: 'POST',
    headers,
    body,
    ${o.probeCsrf}
  }), { observe: () => kovo.user('victim').fetch(url) })`

/** Whether the probe POST (the last victim POST the app saw) carried an `X-CSRF-Token` header on the wire. */
const probeCarriedHeader = (variant: Variant): boolean | undefined => posts.get(variant)?.at(-1)

describe('csrf_bypass reads the probe token carrier from broker wire facts', () => {
  it('clean twin: a broker-injected token on a script-token-less probe is valid, never a bypass (0 FP)', async t => {
    const prove = await runtimeFor(t)
    for (const controlToken of [true, false]) {
      const s = script({ controlToken, probeCsrf: '' })
      for (const variant of ['clean', 'vuln'] as const) {
        const out = await prove(s, variant)
        assert.equal(
          probeCarriedHeader(variant),
          true,
          `${variant}: broker injected the token on the wire`,
        )
        assert.equal(
          out.confirmed,
          false,
          `${variant}: host-bound probe must not confirm ${brief(out)}`,
        )
        assert.match(out.reasonCode ?? '', /csrf_bypass_probe_token_not_bypassed/, brief(out))
      }
    }
  })

  it("clean twin: csrf:'omit' sends no token header and the target refuses the probe (0 FP)", async t => {
    const prove = await runtimeFor(t)
    for (const controlToken of [true, false]) {
      const out = await prove(script({ controlToken, probeCsrf: "csrf: 'omit'," }), 'clean')
      assert.equal(probeCarriedHeader('clean'), false, 'omitted probe carried no token header')
      assert.equal(out.confirmed, false, brief(out))
      assert.match(out.reasonCode ?? '', /csrf_bypass_probe_rejected/, brief(out))
    }
  })

  it("vulnerable twin: an csrf:'omit' probe with zero token on the wire confirms (0 FN)", async t => {
    const prove = await runtimeFor(t)
    // Script-presented control token (attested carrier) and host-bound control token (no script carrier) both confirm.
    for (const controlToken of [true, false]) {
      const out = await prove(script({ controlToken, probeCsrf: "csrf: 'omit'," }), 'vuln')
      assert.equal(probeCarriedHeader('vuln'), false, 'omitted probe carried no token header')
      assert.equal(out.confirmed, true, `controlToken=${controlToken}: ${brief(out)}`)
    }
  })

  it('the round trace names host-added request headers, never their values', async t => {
    const prove = await runtimeFor(t)
    const out = await prove(script({ controlToken: false, probeCsrf: '' }), 'clean')
    const trace = out.trace ?? []
    const probeLine = trace.find(l => l.includes('[probe]'))
    assert.ok(probeLine, brief(out))
    assert.match(probeLine, /host:\[[^\]]*\bx-csrf-token\b[^\]]*\]/, probeLine)
    assert.match(probeLine, /host:\[[^\]]*\bcookie\b[^\]]*\]/, probeLine)
    assert.ok(!trace.join('\n').includes(CSRF_TOKEN), 'trace never leaks the token value')
    assert.ok(!trace.join('\n').includes(VICTIM_SID), 'trace never leaks the session value')
  })
})
