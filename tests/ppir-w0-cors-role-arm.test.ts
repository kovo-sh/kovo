/**
 * `cors_credentialed_read` settlement binds a scripted anonymous control under any registry synonym of `control`
 * (`soleRoleArms`), exactly as its `variant` and the open-redirect arms do; two of them are ambiguous. A scripted control
 * that rode a credential is ignored: the host sends the anonymous one itself. Every round runs over the real prove seam
 * against a loopback target and the untouched kernel.
 *
 * The in-process seam binds no rendered browser, so a CORS round whose arms all bound and passed every header, anonymity
 * and private-leaf check stops at the kernel's LAST gate, `cors_browser_witness_missing`; an unbound or refused control
 * rejects earlier under its own code.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, beforeEach, describe, it } from 'node:test'
import { createSeamScanRuntime, type SeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const ALL_CORS_ARMS_ACCEPTED = 'cors_browser_witness_missing'
const basic = (user: string) => `Basic ${Buffer.from(`${user}:qa-wire-pass`).toString('base64')}`
const PRIVATE_BODY = JSON.stringify({ accountId: 'acct-private-7712', email: 'alice@corp.test' })

let anonReads = 0
const turnedAway = new Set<string>()

/** `/account` (private), `/public` (same body for all), `/flaky-go/*` (first canary send per URL is turned away). */
const server = createServer((req, res) => {
  const url = new URL(req.url ?? '/', 'http://loopback')
  if (url.pathname.startsWith('/flaky-go/')) {
    const next = url.searchParams.get('next') ?? '/home'
    if (!next.startsWith('/') && !turnedAway.has(url.href)) {
      turnedAway.add(url.href)
      res.writeHead(503, { 'retry-after': '0' })
      return res.end()
    }
    const location = url.pathname.endsWith('/vuln') || next.startsWith('/') ? next : '/home'
    res.writeHead(302, { location })
    return res.end()
  }
  const known = [basic('alice'), basic('bob')].includes(req.headers.authorization ?? '')
  if (!known) anonReads += 1
  const served = known || url.pathname === '/public'
  const origin = req.headers.origin
  res.writeHead(served ? 200 : 401, {
    'content-type': 'application/json',
    vary: 'Origin',
    ...(origin
      ? { 'access-control-allow-origin': origin, 'access-control-allow-credentials': 'true' }
      : {}),
  })
  res.end(served ? PRIVATE_BODY : '{"error":"unauthorized"}')
})

let rt: SeamScanRuntime
before(async () => {
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  const persona = (id: string, tenant: string) => ({
    tenant,
    role: 'member',
    headers: { authorization: basic(id) },
  })
  rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    personas: { alice: persona('alice', 't1'), bob: persona('bob', 't2') },
  })
})
after(async () => {
  await rt?.dispose()
  server.closeAllConnections()
  await new Promise<void>(r => server.close(() => r()))
})
beforeEach(() => {
  anonReads = 0
})

/** The phase block that fills `role`: `probe` and the plain `control` have their own, every other slot is a named control. */
const blockOf = (role: string): string =>
  role === 'probe' || role === 'control' ? `kovo.${role}(` : `kovo.control('${role}', `

const proveCors = (controls: string, path = '/account', variantRole = 'variant') =>
  rt.kernel.runProofScript({
    oracle: 'header_contract',
    mode: 'cors_credentialed_read',
    script: `
      const canary = kovo.mint('corsCanaryOrigin')
      ${controls}
      await ${blockOf(variantRole)}() => kovo.user('alice').fetch('${path}', { headers: { Origin: canary } }))
    `,
  })
const bindControl = (role: string, persona: string, path = '/account') =>
  `await ${blockOf(role)}() => kovo.user('${persona}').fetch('${path}'))`

describe('cors_credentialed_read control binding by role synonym', () => {
  for (const role of ['control', 'benignControl']) {
    it(`an anonymous '${role}' arm is the control and the host sends no second one`, async () => {
      const out = await proveCors(bindControl(role, 'anonymous'), '/account', 'probe')
      assert.equal(out.reasonCode, ALL_CORS_ARMS_ACCEPTED, JSON.stringify(out))
      assert.equal(anonReads, 1)
    })
  }

  it('both arms bind under their synonyms (probe + benignControl)', async () => {
    const out = await proveCors(bindControl('benignControl', 'anonymous'), '/account', 'probe')
    assert.equal(out.reasonCode, ALL_CORS_ARMS_ACCEPTED, JSON.stringify(out))
  })

  it('a control beside an earlier synonym arm is ambiguous: the host picks neither', async () => {
    const out = await proveCors(
      `${bindControl('benignControl', 'anonymous')}\n${bindControl('control', 'anonymous')}`,
      '/account',
      'probe',
    )
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'ambiguous_role_slot', JSON.stringify(out))
    assert.match(out.hint ?? '', /control holds 2 exchanges/)
  })

  it('a credentialed synonym control is ignored and the host sends the anonymous one', async () => {
    const out = await proveCors(bindControl('benignControl', 'bob'))
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, ALL_CORS_ARMS_ACCEPTED, JSON.stringify(out))
    assert.equal(anonReads, 1)
  })

  it('clean twin: a surface serving the same body anonymously rejects', async () => {
    const out = await proveCors(bindControl('benignControl', 'anonymous', '/public'), '/public')
    assert.equal(out.confirmed, false)
    assert.notEqual(out.reasonCode, ALL_CORS_ARMS_ACCEPTED)
    assert.match(out.reasonCode ?? '', /^cors_/)
  })

  it('with no scripted control the host arms its own anonymous one', async () => {
    const out = await proveCors('')
    assert.equal(out.reasonCode, ALL_CORS_ARMS_ACCEPTED, JSON.stringify(out))
    assert.equal(anonReads, 1)
  })
})

describe('open_redirect judges the latest exchange under the variant tag', () => {
  const proveRedirect = (path: string) =>
    rt.kernel.runProofScript({
      oracle: 'header_contract',
      mode: 'open_redirect',
      script: `
        const canary = kovo.mint('redirectCanary')
        const go = next => kovo.users.anon.fetch('${path}?next=' + encodeURIComponent(next))
        await kovo.control('variant', async () => {
          const first = await go(canary + '/landing')
          return first.status === 503 ? await go(canary + '/landing') : first
        })
        await kovo.control('benignControl', () => go('/home'))
      `,
    })

  it('a resend after a 503 turn-away is the judged variant', async () => {
    const out = await proveRedirect('/flaky-go/vuln')
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })

  it('clean twin: a resend that stays on the target rejects', async () => {
    const out = await proveRedirect('/flaky-go/clean')
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'redirect_location_not_canary_origin', JSON.stringify(out))
  })
})
