/**
 * Secure-cookie trustworthiness parity on a plaintext loopback lab origin.
 *
 * Vault replay and browser seeding treat `http://127.0.0.1` / `localhost` as a potentially trustworthy origin
 * (`isTrustworthyCookieOrigin`, W3C Secure Contexts), so a `Secure` cookie the lab issues is attached in browser mode.
 * The broker's HTTP jar must attach the same cookie on the next hop, and `sessionCookiesForBrowser` must mirror it,
 * otherwise HTTP mode replays a stale session / omits the CSRF cookie while Chromium sends the rotated one.
 *
 * Drives a REAL `RequestBroker` against a `node:http` loopback twin:
 *   - `/login` rotates `sid=rotated; Secure` (plus a non-Secure `plain` control cookie);
 *   - `/echo` reports the Cookie header the hop carried.
 * Control: the non-Secure cookie rides on the same hop (proves the jar is wired, so only the Secure filter differs).
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import test from 'node:test'
import { isTrustworthyCookieOrigin } from '../src/server/boundary/custody/vault-bundle.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import {
  jarCookieRidesToOrigin,
  selectEligibleJarCookies,
} from '../src/server/broker-session-isolation.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const cookieValue = (raw: string, name: string): string | undefined =>
  raw
    .split(';')
    .map(p => p.trim())
    .find(p => p.startsWith(`${name}=`))
    ?.slice(name.length + 1)

async function loopbackRig(t: { after: (fn: () => void | Promise<void>) => void }, runId: string) {
  const seenCookies: string[] = []
  const server = createServer((req, res) => {
    req.resume()
    req.on('end', () => {
      seenCookies.push(String(req.headers.cookie ?? ''))
      const path = new URL(req.url ?? '/', 'http://twin.local').pathname
      if (path === '/login') {
        res.writeHead(200, {
          'content-type': 'application/json',
          'set-cookie': [
            'sid=rotated; Path=/; Secure; SameSite=Lax',
            'plain=p1; Path=/; SameSite=Lax',
          ],
        })
        res.end('{}')
        return
      }
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ cookie: req.headers.cookie ?? '' }))
    })
  })
  t.after(
    () =>
      new Promise<void>(resolve => {
        server.closeAllConnections()
        server.close(() => resolve())
      }),
  )
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`

  // Precondition: the shared vault/browser predicate treats this origin as trustworthy for Secure cookies.
  assert.equal(isTrustworthyCookieOrigin(new URL(origin)), true)

  const persona = {
    id: 'p_web_user',
    handle: 'web_user',
    roleLabel: 'web_user',
    tenantRef: 'org-a',
    privilege: 'owner',
    originAllowlist: [origin],
    canaryMarkers: [],
    authKind: 'cookie',
    headerName: 'Cookie',
    secret: 'vaultonly=v1',
  } as unknown as ResolvedPersona
  const grant = makeLabGrant(origin, { tier: 3, personas: new Map([[persona.handle, persona]]) })
  const broker = new RequestBroker({ rejectUnauthorized: false })
  const signal = new AbortController().signal
  const get = (path: string) =>
    broker.executeHttp(
      {
        ...{ origin, method: 'GET', pathAndQuery: path, headers: {}, persona: persona.handle },
        ...{ runId, assignmentId: `${runId}-a0`, scopeRevision: 1, csrfBind: true },
      },
      grant,
      signal,
    )

  assert.equal((await get('/login')).status, 200)
  return { origin, persona, broker, get, seenCookies }
}

test('loopback lab: a Secure rotated cookie rides the next broker hop (HTTP/vault parity)', async t => {
  const { get, seenCookies } = await loopbackRig(t, 'run-loopback-secure-cookie-http')
  assert.equal((await get('/echo')).status, 200)
  const hop2 = seenCookies.at(-1)!

  // Control: the jar is live on this hop (non-Secure rotated cookie + vault cookie both ride).
  assert.equal(
    cookieValue(hop2, 'plain'),
    'p1',
    `jar control cookie missing; hop 2 Cookie: ${hop2}`,
  )
  assert.equal(cookieValue(hop2, 'vaultonly'), 'v1', `vault cookie missing; hop 2 Cookie: ${hop2}`)

  // Parity: the Secure cookie Chromium would send to this trustworthy loopback origin must ride the HTTP hop too.
  assert.equal(
    cookieValue(hop2, 'sid'),
    'rotated',
    `Secure jar cookie dropped on trustworthy loopback origin; hop 2 Cookie: ${hop2}`,
  )
})

test('loopback lab: the browser mirror offers the Secure jar cookie for the loopback origin', async t => {
  const runId = 'run-loopback-secure-cookie-mirror'
  const { origin, persona, broker } = await loopbackRig(t, runId)
  const mirrored = broker.sessionCookiesForBrowser(
    { persona: persona.handle, runId, assignmentId: `${runId}-a0` },
    origin,
  )
  assert.ok(
    mirrored.some(c => c.name === 'plain'),
    'control: non-Secure jar cookie is mirrored',
  )
  assert.ok(
    mirrored.some(c => c.name === 'sid' && c.value === 'rotated' && c.secure),
    `Secure jar cookie not mirrored for trustworthy loopback origin; got ${mirrored.map(c => c.name).join(',')}`,
  )
})

test('rejecting twin: a Secure jar cookie never rides plain HTTP off loopback', () => {
  const jar = (origin: string) =>
    [
      { name: 'sid', secure: true, path: '/' },
      { name: 'plain', secure: false, path: '/' },
    ].map(c => ({ ...c, hostOnly: true, origin, domain: new URL(origin).hostname }))
  const eligible = (origin: string) =>
    [
      ...selectEligibleJarCookies({
        cookies: jar(origin),
        url: new URL('/x', origin),
        isCrossOriginHop: false,
        activeMethod: 'GET',
      }).keys(),
    ].sort()
  for (const origin of [
    'http://10.0.0.5:3000',
    'http://app.internal.test',
    'http://127.0.0.1.nip.io',
  ]) {
    assert.equal(isTrustworthyCookieOrigin(new URL(origin)), false, origin)
    assert.equal(jarCookieRidesToOrigin({ secure: true }, new URL(origin)), false, origin)
    assert.deepEqual(eligible(origin), ['plain'], origin)
  }
  for (const origin of [
    'https://app.example.test',
    'http://127.0.0.1:3000',
    'http://localhost:8080',
  ]) {
    assert.deepEqual(eligible(origin), ['plain', 'sid'], origin)
  }
})
