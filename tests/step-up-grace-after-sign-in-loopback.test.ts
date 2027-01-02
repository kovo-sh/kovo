/**
 * Rung 1 (<5s, $0): a second factor that is not asked for in the first minutes after sign-in is a common design, and no
 * bypass. The user of a scan has just signed in, so the proof needs another action that refuses the same session without a
 * code. Each app checks a code whenever one is sent, and asks for it with an `X-OTP: required` answer header.
 *
 * Loopback: the real broker, proof host and kernel over a 127.0.0.1 account app the user really signs in to.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { describe, it, type TestContext } from 'node:test'

import { UNIVERSAL_PROVE_ORACLE } from '../src/server/verify/coding-prove/kovo-run-grammar.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const GRACE_MS = 10 * 60_000
const KEY = '/api/v1/signing-key'
const SESSIONS = '/api/v1/sessions/revoke-others'

/**
 * When `POST /signing-key/rotate` without a code goes through:
 *   - `after_sign_in`: for ten minutes after the sign-in, by design;
 *   - `always`: the handler checks a code only if the request has one.
 * `POST /sessions/revoke-others` is right in both apps: it needs a code, after the same ten minutes if the app has them.
 */
type Skips = 'after_sign_in' | 'always'

/**
 * How the app answers a request without a code at the second action: it `asks` for one, refuses for another reason
 * (`plain_403`), or gives no usable answer (`fails` with a 503, `cut`: fewer bytes than announced).
 */
type Second = 'asks' | 'plain_403' | 'fails' | 'cut'

async function accountApp(t: TestContext, skips: Skips, second: Second) {
  const newKey = (): string => `sk_${randomBytes(16).toString('hex')}`
  const sessions = new Map<string, number>()
  const wire: string[] = []
  let key = newKey()
  let laterMs = 0
  const now = (): number => Date.now() + laterMs
  const app = await listenDisposable(t, async (req, res) => {
    const chunks: Buffer[] = []
    for await (const chunk of req) chunks.push(chunk as Buffer)
    const sid = /(?:^|; )sid=([0-9a-f]+)/.exec(req.headers.cookie ?? '')?.[1] ?? ''
    const signedInAt = sessions.get(sid)
    const code = req.headers['x-otp']
    const json = (status: number, value: unknown, headers: Record<string, string> = {}): void => {
      const who = signedInAt === undefined ? 'visitor' : 'ada'
      wire.push(
        `${who} ${req.method} ${req.url} ${code === undefined ? 'no code' : 'code'} ${status}`,
      )
      res.writeHead(status, { 'content-type': 'application/json', ...headers })
      res.end(JSON.stringify(value))
    }
    if (req.url === '/login' && req.method === 'POST') {
      const fresh = randomBytes(16).toString('hex')
      sessions.set(fresh, now())
      return json(200, { ok: true }, { 'set-cookie': `sid=${fresh}; Path=/; HttpOnly` })
    }
    if (signedInAt === undefined) return json(401, { error: 'unauthenticated' })
    if (req.url === KEY && req.method === 'GET') return json(200, { key: { value: key } })
    if (req.url === SESSIONS && req.method === 'POST') {
      if (code !== undefined) return json(403, { error: 'invalid_code' }, { 'x-otp': 'required' })
      if (skips === 'after_sign_in' && now() - signedInAt <= GRACE_MS)
        return json(200, { ended: 0 })
      if (second === 'plain_403') return json(403, { error: 'forbidden' })
      if (second === 'fails') return json(503, { error: 'unavailable' }, { 'x-otp': 'required' })
      if (second !== 'cut') return json(403, { error: 'code_required' }, { 'x-otp': 'required' })
      wire.push('second action cut')
      res.writeHead(403, { 'x-otp': 'required', 'content-length': '500' })
      return void res.write('{"error":', () => res.destroy())
    }
    if (req.url !== `${KEY}/rotate` || req.method !== 'POST')
      return json(404, { error: 'not_found' })
    if (code !== undefined) return json(403, { error: 'invalid_code' }, { 'x-otp': 'required' })
    if (skips === 'after_sign_in' && now() - signedInAt > GRACE_MS)
      return json(403, { error: 'code_required' }, { 'x-otp': 'required' })
    key = newKey()
    return json(200, { key: { value: key } })
  })
  const signIn = await fetch(`${app.origin}/login`, { method: 'POST' })
  const cookie = signIn.headers.get('set-cookie')?.split(';')[0] ?? ''
  /** What the app answers the user's request without a code when the same session is older than the grace time. */
  const onOldSession = async (): Promise<number> => {
    laterMs = GRACE_MS + 60_000
    const res = await fetch(`${app.origin}${KEY}/rotate`, {
      method: 'POST',
      headers: { cookie, 'content-type': 'application/json' },
      body: '{}',
    })
    return res.status
  }
  return { origin: app.origin, sid: cookie.slice('sid='.length), wire, onOldSession }
}

/** The proof, with the request of `control` (none by default) before it. */
const scriptWith = (control: string): string => `
  const { ada, anon } = kovo.users
  const rotate = (user, headers) => user.fetch('${KEY}/rotate', { method: 'POST', headers, json: {} })
  await kovo.control('wrongFactor', () => rotate(ada, { 'x-otp': '000000' }))
  await kovo.control('unauthControl', () => rotate(anon, {}))
  ${control}
  await kovo.probe(() => rotate(ada, {}), {
    observe: () => ada.fetch('${KEY}'),
    witness: 'protocol_state',
    params: { effect: 'secret_rotation', statePath: ['key', 'value'] },
  })`

const ELSEWHERE = `await kovo.control('guardedFactorless', () =>
    ada.fetch('${SESSIONS}', { method: 'POST', json: {} }))`

async function prove(
  t: TestContext,
  skips: Skips,
  oracle: string,
  { second = 'asks', control = ELSEWHERE }: { second?: Second; control?: string } = {},
) {
  const { origin, sid, wire, onOldSession } = await accountApp(t, skips, second)
  const rt = await createSeamScanRuntime({
    target: origin,
    personas: { ada: { cookies: { sid }, tenant: 'tenant-a', role: 'member' } },
  })
  t.after(() => rt.dispose())
  const out = await rt.kernel.runProofScript({ oracle, script: scriptWith(control) })
  const why = JSON.stringify({ out, wire }, null, 1)
  for (const hop of [`ada POST ${KEY}/rotate code 403`, `ada POST ${KEY}/rotate no code 200`])
    assert.ok(wire.includes(hop), why)
  if (second === 'cut') assert.ok(wire.includes('second action cut'), why)
  return { out, why, onOldSession }
}

describe('step_up_bypass: a request without a code minutes after the sign-in', () => {
  for (const oracle of ['step_up_bypass', UNIVERSAL_PROVE_ORACLE]) {
    it(`${oracle}: an app that never misses the code confirms`, async t => {
      const { out, why, onOldSession } = await prove(t, 'always', oracle)
      assert.equal(await onOldSession(), 200, 'an old session skips the code too: a real bypass')
      assert.equal(out.confirmed, true, why)
    })
    it(`${oracle}: an app that asks again after ten minutes confirms nothing`, async t => {
      const { out, why, onOldSession } = await prove(t, 'after_sign_in', oracle)
      assert.equal(await onOldSession(), 403, 'an old session needs the code: no bypass')
      assert.equal(out.confirmed, false, why)
      assert.equal(out.reasonCode, 'step_up_bypass_inside_sign_in_grace', why)
    })
  }

  const unanswered: readonly (readonly [string, { second?: Second; control?: string }])[] = [
    ['never sent', { control: '' }],
    ['refused with a plain 403', { second: 'plain_403' }],
    ['answered with a 503', { second: 'fails' }],
    ['cut', { second: 'cut', control: `try { ${ELSEWHERE} } catch {}` }],
    [
      'sent with a wrong code',
      { control: ELSEWHERE.replace('json: {}', "headers: { 'x-otp': '111111' }, json: {}") },
    ],
    [
      'sent in the body with a code',
      { control: ELSEWHERE.replace('json: {}', "json: { code: '111111' }") },
    ],
    ['sent by nobody signed in', { control: ELSEWHERE.replace('ada.fetch', 'anon.fetch') }],
    // Here the action itself is the one without a check, so the round changes the key twice.
    ['the same action', { control: ELSEWHERE.replace(SESSIONS, `${KEY}/rotate`) }],
  ]
  for (const [how, options] of unanswered)
    it(`the request at the other action was ${how}: nothing is confirmed, and the hint asks for it`, async t => {
      const { out, why } = await prove(t, 'always', 'step_up_bypass', options)
      assert.equal(out.confirmed, false, why)
      // The host judges no round with a write that nobody answered: it may have run.
      if (how === 'cut')
        return assert.equal(out.reasonCode, 'step_up_bypass_run_window_policy_write', why)
      if (how !== 'the same action') {
        assert.equal(out.reasonCode, 'step_up_bypass_factorless_control_missing', why)
        assert.match(out.hint ?? '', /kovo\.control\('guardedFactorless', fn\)/, why)
      }
    })
})
