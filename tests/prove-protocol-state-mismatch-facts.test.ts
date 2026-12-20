/**
 * Rung-1 (<5s, $0) `protocol_state` mismatch diagnostics through the real `createSeamScanRuntime` -> `CodingProveHost`
 * -> untouched protocol-state kernel against a 127.0.0.1 cookie-session app. A `target_mismatch` rejection echoes each
 * cited arm as `<slot> METHOD /path` (no `role:` tag ritual), and a `missing_protocol_state_custody` rejection names the
 * sibling sub-oracle whose required slots the round's arms already fill; both stay rejected and secret-free.
 */
import assert from 'node:assert/strict'
import type { ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const SESSION_ID = 'session-value-5b19e7c2a04d83f6'
const ISSUED_TOKEN = 'issued-token-c8a3e15f72d09b46'
const QUERY_SECRET = 'query-secret-91d4f0a7e3c6b258'

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(body))
}

/** Loopback app: `/csrf` issues a token, `/api/a` and `/api/b` accept session writes, `GET /api/b` reads back. */
async function runtimeFor(t: TestContext) {
  let saved = 'initial'
  const app = await listenDisposable(t, (req, res) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const path = new URL(req.url ?? '/', 'http://loopback').pathname
      if (!(req.headers.cookie ?? '').includes(`sid=${SESSION_ID}`))
        return sendJson(res, 401, { error: 'login_required' })
      if (path === '/csrf') return sendJson(res, 200, { token: ISSUED_TOKEN })
      if (path !== '/api/a' && path !== '/api/b') return sendJson(res, 404, {})
      if (req.method === 'GET') return sendJson(res, 200, { item: { name: saved } })
      saved = String((JSON.parse(raw || '{}') as Record<string, unknown>)['name'])
      return sendJson(res, 200, { ok: true })
    })
  })
  const rt = await createSeamScanRuntime({
    target: app.origin,
    personas: { victim: { tenant: 't1', role: 'member', cookies: { sid: SESSION_ID } } },
  })
  t.after(() => rt.dispose())
  return (oracle: string, script: string) =>
    rt.kernel.runProofScript({ oracle, script, args: {} }) as Promise<ProofScriptOutcome>
}

const brief = (out: ProofScriptOutcome): string =>
  JSON.stringify({ rc: out.reasonCode, h: out.hint })

const assertSecretFree = (hint: string): void => {
  for (const secret of [SESSION_ID, ISSUED_TOKEN, QUERY_SECRET])
    assert.equal(hint.includes(secret), false, `diagnostic leaks ${secret}: ${hint}`)
}

describe('protocol_state mismatch diagnostics surface cited targets and sibling roles', () => {
  it('a target_mismatch rejection echoes every cited role: METHOD /path and still rejects', async t => {
    const prove = await runtimeFor(t)
    const out = await prove(
      'csrf_bypass',
      `
      const c = kovo.mint('mutationCanary')
      const token = (await (await kovo.http('victim', '/csrf')).json()).token
      kovo.bind({ control: await kovo.http('victim', '/api/a', { method: 'POST', headers: { 'x-csrf-token': token }, json: { name: 'ctl' } }) })
      kovo.bind({ unauthControl: await kovo.http('anonymous', '/api/b', { method: 'POST', json: { name: 'anon' } }) })
      kovo.bind({ beforeRead: await kovo.http('victim', '/api/b') })
      const headers = { origin: 'https://fixture-x.invalid' }
      await kovo.diff({ probe: () => kovo.http('victim', '/api/b?access_token=${QUERY_SECRET}', { method: 'POST', headers, json: { name: c } }) })
      kovo.bind({ afterRead: await kovo.http('victim', '/api/b') })`,
    )
    assert.equal(out.confirmed, false, brief(out))
    assert.match(out.reasonCode ?? '', /target_mismatch/, brief(out))
    const hint = out.hint ?? ''
    assert.ok(hint.includes('Cited arms: '), brief(out))
    assert.ok(hint.includes('control POST /api/a'), brief(out))
    assert.ok(hint.includes('probe POST /api/b'), brief(out))
    assert.ok(hint.includes('unauthControl POST /api/b'), brief(out))
    assert.ok(!/Cited arms: [^.]*role:'/.test(hint), brief(out))
    assertSecretFree(hint)
  })

  it('a missing_protocol_state_custody rejection names the sibling class the role shape fits', async t => {
    const prove = await runtimeFor(t)
    // csrf_bypass-shaped arms submitted under credential_redemption: no `leakWrite` arm, so custody is unavailable.
    // (Under step_up_bypass the `control` arm IS its wrong-factor control: the registry `wrongFactor <- control` synonym.)
    const out = await prove(
      'credential_redemption',
      `
      const c = kovo.mint('mutationCanary')
      const token = (await (await kovo.http('victim', '/csrf')).json()).token
      kovo.bind({ control: await kovo.http('victim', '/api/b', { method: 'POST', headers: { 'x-csrf-token': token }, json: { name: 'ctl' } }) })
      kovo.bind({ unauthControl: await kovo.http('anonymous', '/api/b', { method: 'POST', json: { name: 'anon' } }) })
      kovo.bind({ beforeRead: await kovo.http('victim', '/api/b') })
      await kovo.diff({ probe: () => kovo.http('victim', '/api/b?access_token=${QUERY_SECRET}', { method: 'POST', json: { name: c } }) })
      kovo.bind({ afterRead: await kovo.http('victim', '/api/b') })`,
    )
    assert.equal(out.confirmed, false, brief(out))
    assert.match(out.reasonCode ?? '', /missing_protocol_state_custody/, brief(out))
    const hint = out.hint ?? ''
    assert.ok(
      hint.includes('kovo.bind({ leakWrite: await user.fetch(url, init) })'),
      brief(out),
    )
    assert.ok(
      hint.includes("The round's slots satisfy csrf_bypass; name oracle 'csrf_bypass'"),
      brief(out),
    )
    assert.match(hint, /Sibling protocol_state oracles: .*csrf_bypass needs control, /, brief(out))
    assert.ok(hint.includes('probe POST /api/b'), brief(out))
    assert.ok(hint.includes('credential_redemption: kovo.bind slots actorBaselineDenied'), brief(out))
    assertSecretFree(hint)
  })
})
