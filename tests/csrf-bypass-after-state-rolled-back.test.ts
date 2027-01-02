/**
 * @kernel
 * c60-b245ce600a: `csrf_bypass` credited a cross-site write from one readback and ignored a later victim read, with no
 * write between, that had lost the canary. A clean app that serves the value once and then rolls it back confirmed. The
 * effect now credits only while it holds (`protocolStateWriteHeld`); no later read, a later read that still shows the
 * canary, and a later accepted write that explains the change keep the finding. Kernel arms, then the real prove host over
 * a 127.0.0.1 cookie-session app. Synthetic apps only.
 */
import assert from 'node:assert/strict'
import type { ServerResponse } from 'node:http'
import { describe, it } from 'node:test'
import {
  evaluateCsrfBypass,
  type CsrfBypassInput,
} from '../src/server/kernel/oracles/protocol-state.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { PRE_W1_ARM_IDENTITY } from './helpers/pre-w1-arm-identity.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const ORIGIN = 'https://app-a.example.test'
const CROSS = 'https://other.example.net'
const CANARY = 'kovo-csrf-canary-5c2e8b0d47'
const PATH = '/api/v1/profile'
const DROPPED = 'csrf_bypass_state_not_persisted'
const JSON_HDR = { 'content-type': 'application/json' }
const FORM = { 'content-type': 'application/x-www-form-urlencoded' }
const VICTIM = { principalId: 'victim', credentialFingerprint: 'fp-victim' }
type Extra = Readonly<Record<string, unknown>>

const arm = (seq: number, method: string, body: unknown, extra: Extra = {}) => ({
  exchangeId: `x${seq}`,
  seq,
  origin: ORIGIN,
  method,
  pathAndQuery: PATH,
  status: 200,
  requestHeaders: { cookie: 'sid=victim' },
  responseHeaders: JSON_HDR,
  responseBody: JSON.stringify(method === 'GET' ? body : { ok: true }),
  ...(method === 'GET' ? {} : { requestJson: body }),
  startedAtMs: seq * 10,
  endedAtMs: seq * 10 + 5,
  armIdentity: PRE_W1_ARM_IDENTITY,
  ...VICTIM,
  ...extra,
})
type Arm = ReturnType<typeof arm>
const profile = (bio: string) => ({ displayName: 'Victim', bio })
const posts = (...texts: readonly string[]) => texts.map((bio, i) => ({ id: `p-${i + 1}`, bio }))

/** The confirming round (the cross-site write is seq 4, its readback seq 5), then `later`. */
function judge(later: readonly Arm[], shape: (canary: string | null) => unknown): string | null {
  const token = { credentialCarrier: 'cookie' }
  const valid = arm(1, 'POST', { bio: 'control-bio' }, { ...token, requestOrigin: ORIGIN })
  const unauth = arm(
    2,
    'POST',
    { bio: 'unauth-bio' },
    {
      requestHeaders: {},
      principalId: null,
      credentialFingerprint: null,
      requestOrigin: CROSS,
      status: 401,
      responseBody: '{"error":"login_required"}',
    },
  )
  const headers = { cookie: 'sid=victim', origin: CROSS, 'sec-fetch-site': 'cross-site', ...FORM }
  const probe = arm(
    4,
    'POST',
    { bio: CANARY },
    { ...token, requestOrigin: CROSS, requestHeaders: headers },
  )
  const [before, after] = [arm(3, 'GET', shape(null)), arm(5, 'GET', shape(CANARY))]
  // The transcript copies lack the token labels only the cited arms carry, as the host builds them.
  const input = {
    canary: CANARY,
    validCsrfControl: { ...valid, csrfToken: 'valid' },
    unauthControl: { ...unauth, csrfToken: 'missing' },
    crossOriginProbe: { ...probe, csrfToken: 'missing' },
    beforeReadback: before,
    afterReadback: after,
    transcript: [valid, unauth, before, probe, after, ...later],
    sessionCookieSameSite: 'None',
  } as unknown as CsrfBypassInput
  const v = evaluateCsrfBypass(input)
  return v.confirmed ? 'confirmed' : v.rejectedBy
}
const single = (later: readonly Arm[]) => judge(later, c => profile(c ?? 'control-bio'))
const listed = (later: readonly Arm[]) =>
  judge(later, c => (c === null ? posts('first') : posts('first', c)))
const lost = (seq: number, extra: Extra = {}) => arm(seq, 'GET', profile('control-bio'), extra)
const lostRow = arm(7, 'GET', posts('first'))

describe('csrf_bypass credits a cross-site write only while it holds (@kernel)', () => {
  it('TP: no later read, or a later read that still shows the canary, confirms', () => {
    for (const judged of [single([]), single([arm(6, 'GET', profile(CANARY))]), listed([])])
      assert.equal(judged, 'confirmed')
  })
  it('TP: another object, another reader or a credential-free read says nothing of the write', () => {
    assert.equal(single([lost(6, { pathAndQuery: '/api/v1/other' })]), 'confirmed')
    const peer = { principalId: 'peer', credentialFingerprint: 'fp-peer' }
    assert.equal(
      single([lost(6, { ...peer, requestHeaders: { cookie: 'sid=peer' } })]),
      'confirmed',
    )
    const anon = { principalId: null, credentialFingerprint: null, requestHeaders: {}, status: 401 }
    assert.equal(single([lost(6, anon)]), 'confirmed')
  })
  it('TP: a later accepted write to the object explains the change', () => {
    assert.equal(single([arm(6, 'POST', { bio: 'control-bio' }), lost(7)]), 'confirmed')
    assert.equal(single([arm(6, 'PATCH', { bio: 'control-bio' }), lost(7)]), 'confirmed')
    const cleanup = arm(6, 'DELETE', {}, { pathAndQuery: `${PATH}/p-2` })
    assert.equal(listed([cleanup, lostRow]), 'confirmed')
  })
  it('FP: a later victim read that lost the canary rejects', () => {
    assert.equal(single([lost(6)]), DROPPED)
    assert.equal(single([arm(6, 'GET', profile(CANARY)), lost(7)]), DROPPED)
    assert.equal(listed([lostRow]), DROPPED)
  })
  it('FP: a refused or sibling write, or one more row in the list, explains nothing', () => {
    const revert = (extra: Extra) => arm(6, 'POST', { bio: 'control-bio' }, extra)
    assert.equal(single([revert({ status: 403 }), lost(7)]), DROPPED)
    assert.equal(single([revert({ pathAndQuery: `${PATH}?team=b` }), lost(7)]), DROPPED)
    const other = { cookie: 'sid=victim', 'x-env': 'staging' }
    assert.equal(single([revert({ requestHeaders: other }), lost(7)]), DROPPED)
    assert.equal(listed([revert({}), lostRow]), DROPPED)
    const sibling = arm(6, 'DELETE', {}, { pathAndQuery: `${PATH}/p-1` })
    assert.equal(listed([sibling, lostRow]), DROPPED)
  })
  it('a later victim read that is refused or cut, or an unanswered entry, fails closed', () => {
    assert.equal(single([lost(6, { status: 403, responseBody: '{"error":"no"}' })]), DROPPED)
    const cut = { ...JSON_HDR, 'content-length': '900' }
    assert.equal(single([arm(6, 'GET', profile(CANARY), { responseHeaders: cut })]), DROPPED)
    assert.equal(single([arm(6, 'GET', profile(CANARY), { status: null })]), DROPPED)
  })
})

describe('csrf_bypass through the real prove host (loopback)', () => {
  const SID = 'victim-session-5b02c7e19f4d8a36'
  const TOKEN = 'issued-token-3c8e1f7a92d0b45e'
  const send = (res: ServerResponse, status: number, body: unknown) => {
    res.writeHead(status, JSON_HDR)
    res.end(JSON.stringify(body))
  }

  it('confirms the app that keeps the write, and never the one that rolls it back', async t => {
    const stored = new Map<string, string>()
    const flash = new Map<string, string>()
    const app = await listenDisposable(t, (req, res) => {
      let raw = ''
      req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
      req.on('end', () => {
        const [, v = '', leaf] = (req.url ?? '/').split('/')
        const authed = (req.headers.cookie ?? '').includes(`sid=${SID}`)
        if (!authed) return send(res, 401, { error: 'login_required' })
        if (leaf === 'csrf') {
          res.setHeader('set-cookie', `sid=${SID}; Path=/; Secure; SameSite=None`)
          return send(res, 200, { token: TOKEN })
        }
        if (req.method === 'GET') {
          const displayName = flash.get(v) ?? stored.get(v) ?? 'initial'
          flash.delete(v)
          return send(res, 200, { profile: { displayName } })
        }
        const name = new URLSearchParams(raw).get('displayName') ?? ''
        // The clean app drops a token-less write, but one read is served from the write-through cache.
        if (v === 'vuln' || req.headers['x-csrf-token'] === TOKEN) stored.set(v, name)
        else flash.set(v, name)
        return send(res, 200, { ok: true })
      })
    })
    const rt = await createSeamScanRuntime({
      target: app.origin,
      personas: { victim: { tenant: 't1', role: 'member', cookies: { sid: SID } } },
    })
    t.after(() => rt.dispose())
    const script = `
      const c = kovo.mint('mutationCanary')
      const url = kovo.args.base + '/profile'
      const victim = kovo.user('victim')
      const token = (await (await victim.fetch(kovo.args.base + '/csrf')).json()).token
      const write = (displayName, headers) => ({ method: 'POST', headers, form: { displayName } })
      await kovo.control(() => victim.fetch(url, write('ctl-name-1', { 'x-csrf-token': token })))
      await kovo.control('unauthControl', () => kovo.users.anon.fetch(url, { method: 'POST', form: { displayName: 'anon-name-1' } }))
      await kovo.control('beforeRead', () => victim.fetch(url))
      await kovo.probe(() => victim.fetch(url, { ...write(c, {
        origin: 'https://fixture-d.invalid', 'sec-fetch-site': 'cross-site', 'sec-fetch-mode': 'navigate',
      }), csrf: 'omit' }))
      await kovo.control('afterRead', () => victim.fetch(url))
      await victim.fetch(url)`
    const prove = (v: string) =>
      rt.kernel.runProofScript({ oracle: 'csrf_bypass', script, args: { base: `/${v}` } })
    const vuln = await prove('vuln')
    assert.equal(vuln.confirmed, true, JSON.stringify([vuln.reasonCode, vuln.hint]))
    const clean = await prove('flash')
    assert.equal(clean.confirmed, false)
    assert.equal(clean.reasonCode, DROPPED, clean.hint ?? '')
  })
})
