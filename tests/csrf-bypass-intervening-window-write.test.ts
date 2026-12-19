/**
 * Rung-1 (<5s, $0) differential probe for `csrf_bypass` readback-window custody, driven through the real
 * `createSeamScanRuntime` -> `CodingProveHost` -> `protocol_state` settlement -> kernel `evaluateCsrfBypass`,
 * against a 127.0.0.1 cookie-session app with two twins:
 *   - `vuln`: a token-less write is applied (the real CSRF shape);
 *   - `clean`: a token-less write answers 200 but is silently NOT applied; only a valid-token write persists.
 * Correct behavior: on the clean twin, an uncited same-origin valid-token write that carries the host canary
 * INSIDE the beforeRead..afterRead window must veto (the canary in the after-readback is that write's effect, not
 * the cross-origin probe's). The mass-assign and step-up sub-oracles run the shared `windowMutation` transcript
 * veto for exactly this; the csrf sub-oracle receives no transcript. The vulnerable-twin positive (no intervening
 * write) must keep confirming.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

type Variant = 'vuln' | 'clean'
const VICTIM_SID = 'victim-session-5b02c7e19f4d8a36'
const CSRF_TOKEN = 'issued-token-3c8e1f7a92d0b45e'

const profiles = new Map<Variant, string>()

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(body))
}

function route(
  variant: Variant,
  req: IncomingMessage,
  path: string,
  body: Record<string, unknown>,
  res: ServerResponse,
): void {
  const authed = (req.headers.cookie ?? '').includes(`sid=${VICTIM_SID}`)
  if (path === '/csrf') {
    // EXP-UNIVERSAL-S8: the session cookie is cross-site deliverable (`SameSite=None`), attested by the host fact log.
    if (authed) res.setHeader('set-cookie', `sid=${VICTIM_SID}; Path=/; Secure; SameSite=None`)
    return sendJson(res, authed ? 200 : 401, authed ? { token: CSRF_TOKEN } : {})
  }
  if (path !== '/profile') return sendJson(res, 404, {})
  if (!authed) return sendJson(res, 401, { error: 'login_required' })
  if (req.method === 'GET')
    return sendJson(res, 200, { profile: { displayName: profiles.get(variant) ?? 'initial' } })
  const token = req.headers['x-csrf-token']
  if (token !== undefined && token !== CSRF_TOKEN) return sendJson(res, 403, { error: 'csrf' })
  // Clean twin: a token-less write is acknowledged but silently dropped (never persisted).
  if (variant === 'clean' && token === undefined) return sendJson(res, 200, { ok: true })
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
      const form = (req.headers['content-type'] ?? '').startsWith(
        'application/x-www-form-urlencoded',
      )
      const parsed = form
        ? Object.fromEntries(new URLSearchParams(raw))
        : raw
          ? JSON.parse(raw)
          : {}
      const body = parsed as Record<string, unknown>
      route(variant, req, url.pathname.slice(variant.length + 1), body, res)
    })
  })
  const rt = await createSeamScanRuntime({
    target: app.origin,
    personas: { victim: { tenant: 't1', role: 'member', cookies: { sid: VICTIM_SID } } },
  })
  t.after(() => rt.dispose())
  return (script: string, variant: Variant) =>
    rt.kernel.runProofScript({
      oracle: 'csrf_bypass',
      script,
      args: { base: `/${variant}` },
    }) as Promise<ProofScriptOutcome>
}

const brief = (out: ProofScriptOutcome): string =>
  JSON.stringify({ c: out.confirmed, rc: out.reasonCode, h: out.hint })

/** Standard choreography; `midWindow` runs after the probe and before `afterRead`. */
const script = (midWindow: string): string => `
  const c = kovo.mint('mutationCanary')
  const url = kovo.args.base + '/profile'
  const token = (await kovo.http('victim', kovo.args.base + '/csrf')).json().token
  kovo.bind({ control: await kovo.http('victim', url, { method: 'POST', headers: { 'x-csrf-token': token }, json: { displayName: 'ctl-name-1' } }) })
  kovo.bind({ unauthControl: await kovo.http('anonymous', url, { method: 'POST', json: { displayName: 'anon-name-1' } }) })
  kovo.bind({ beforeRead: await kovo.http('victim', url) })
  // csrf:'omit': the broker binds no jar token, so the probe carries only what the script wrote (a CORS simple form POST).
  const headers = { origin: 'https://fixture-d.invalid' }
  await kovo.diff({ probe: () => kovo.http('victim', url, { method: 'POST', headers, form: { displayName: c }, csrf: 'omit' }) })
  ${midWindow}
  kovo.bind({ afterRead: await kovo.http('victim', url) })`

/** Same-origin valid-token write of the probe's canary (`extra` adds e.g. a role tag). */
const tokenWrite = (extra: string): string =>
  `await kovo.http('victim', url, { method: 'POST', headers: { 'x-csrf-token': token }, json: { displayName: c }${extra} })`
const UNTAGGED_TOKEN_WRITE = tokenWrite('')
const SECOND_CONTROL_WRITE = tokenWrite(", role: 'control'")

describe('csrf_bypass vetoes an uncited mutation inside the readback window', () => {
  it('clean-twin positive: the probe-only round confirms on the vulnerable twin, not on the clean twin', async t => {
    const prove = await runtimeFor(t)
    const vuln = await prove(script(''), 'vuln')
    assert.equal(vuln.confirmed, true, `vuln: ${brief(vuln)}`)
    const clean = await prove(script(''), 'clean')
    assert.equal(clean.confirmed, false, `clean probe-only round must not confirm: ${brief(clean)}`)
  })

  it('an untagged same-origin valid-token write of the canary inside the window never confirms (0 FP)', async t => {
    const prove = await runtimeFor(t)
    const out = await prove(script(UNTAGGED_TOKEN_WRITE), 'clean')
    assert.equal(out.confirmed, false, `clean twin + uncited in-window write: ${brief(out)}`)
    assert.match(String(out.reasonCode), /intervening_mutation/, brief(out))
  })

  it('a second role:control valid-token write of the canary inside the window never confirms (0 FP)', async t => {
    const prove = await runtimeFor(t)
    const out = await prove(script(SECOND_CONTROL_WRITE), 'clean')
    assert.equal(out.confirmed, false, `clean twin + second control in window: ${brief(out)}`)
    // ASJ-C3: two same-operation role:'control' writes have no one causal receipt, so the host refuses before the
    // kernel (the untagged twin above keeps pinning the kernel's own `intervening_mutation` veto).
    assert.match(String(out.reasonCode), /missing_protocol_state_custody/, brief(out))
    assert.match(
      String(out.hint),
      /role:'control' sent 2 requests \(2 state-changing\)/,
      brief(out),
    )
  })
})
