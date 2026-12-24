/**
 * Two things a real app does with the lab's fakes (in-process, no listener):
 *   - Google's userinfo takes the access token as `?access_token=` too, through the same check as the bearer header;
 *   - the links of a captured email are the ones its reader could open, not every URI in its markup.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  LAB_IDP_FIELDS,
  LAB_IDP_SIGN_IN_PATH,
  labIdpProof,
} from '../src/server/core/auth/lab-idp-challenge.ts'
import type { ExtHttpReply } from '../src/server/runtime/lab/ext-mock-http.ts'
import { MockOidcProvider } from '../src/server/runtime/lab/ext-mock-oidc.ts'
import { MockSmtpInbox } from '../src/server/runtime/lab/ext-mock-smtp.ts'
import { labIdpConfigSchema } from '../src/server/runtime/lab/lab-idp-config.ts'
import { LabIdp } from '../src/server/runtime/lab/lab-idp.ts'
import {
  LabPhysicalSensorJournal,
  processHostOrderClock,
} from '../src/server/runtime/lab/physical-sensor-envelope.ts'

const BUDGET = 256 * 1024
const CALLBACK = 'http://app-a-web:3000/auth/callback'
const ADA = { email: 'ada@app-a.test', password: 'lab-ada-1' }
const TENANT = '5e1f3c1a-0b1d-4f5e-9a55-2f6f7b1c9d10'
const GOOGLE_USERINFO = [
  'https://www.googleapis.com/oauth2/v1/userinfo',
  'https://www.googleapis.com/oauth2/v2/userinfo',
  'https://www.googleapis.com/oauth2/v3/userinfo',
  'https://www.googleapis.com/userinfo/v2/me',
  'https://openidconnect.googleapis.com/v1/userinfo',
]

function signInLab() {
  let now = 1_800_000_000_000
  const nowMs = () => now
  const client = { clientId: 'app-a', clientSecret: 's3cret', redirectUris: [CALLBACK] }
  const config = labIdpConfigSchema.parse({
    providers: [
      { kind: 'google', client },
      { kind: 'microsoft', client, tenantId: TENANT },
    ],
    accounts: [{ ...ADA, name: 'Ada A', roles: [], groups: [], hd: null }],
    claimNames: { roles: 'roles', groups: 'groups' },
  })
  const primary = MockOidcProvider.create(
    { issuer: 'http://mock-idp:8080', tokenLifetimeSec: 3600, grantBudgetBytes: BUDGET },
    nowMs,
  )
  const idp = LabIdp.configure(config, null, { primary, grantBudgetBytes: BUDGET, nowMs })
  const ask = (
    href: string,
    headers: Array<[string, string]> = [],
    form: Record<string, string> | null = null,
  ): ExtHttpReply => {
    const url = new URL(href)
    return idp.handle(url.hostname, {
      method: form === null ? 'GET' : 'POST',
      path: url.pathname + url.search,
      headers,
      body: Buffer.from(form === null ? '' : new URLSearchParams(form).toString()),
    })
  }
  const locationOf = (reply: ExtHttpReply, base: string): URL => {
    const location = reply.headers.find(([name]) => name === 'location')?.[1]
    assert.ok(location !== undefined, `${reply.status} ${reply.body}`)
    return new URL(location, base)
  }
  const accessToken = (authorize: string, token: string): string => {
    const query = new URLSearchParams({
      client_id: client.clientId,
      redirect_uri: CALLBACK,
      response_type: 'code',
      scope: 'openid email',
    })
    const page = locationOf(ask(`${authorize}?${query}`), authorize)
    assert.equal(page.pathname, LAB_IDP_SIGN_IN_PATH)
    const request = page.searchParams.get('request') ?? ''
    const back = ask(page.href, [], {
      [LAB_IDP_FIELDS.account]: ADA.email,
      [LAB_IDP_FIELDS.proof]: labIdpProof(ADA.password, request, ADA.email),
    })
    const answer = ask(token, [], {
      grant_type: 'authorization_code',
      code: locationOf(back, authorize).searchParams.get('code') ?? '',
      redirect_uri: CALLBACK,
      client_id: client.clientId,
      client_secret: client.clientSecret,
    })
    assert.equal(answer.status, 200, answer.body)
    return String(JSON.parse(answer.body)['access_token'])
  }
  const login = `https://login.microsoftonline.com/${TENANT}/oauth2/v2.0`
  return {
    ask,
    advance: (ms: number) => (now += ms),
    google: () =>
      accessToken(
        'https://accounts.google.com/o/oauth2/v2/auth',
        'https://oauth2.googleapis.com/token',
      ),
    microsoft: () => accessToken(`${login}/authorize`, `${login}/token`),
  }
}

const withQuery = (endpoint: string, token: string) =>
  `${endpoint}?${new URLSearchParams({ alt: 'json', prettyPrint: 'false', access_token: token })}`
const bearer = (token: string): Array<[string, string]> => [['Authorization', `Bearer ${token}`]]

/** `token` with its payload changed and its signature kept. */
function altered(token: string, change: Record<string, unknown>): string {
  const [head, payload = '', signature] = token.split('.')
  const claims = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'))
  const other = Buffer.from(JSON.stringify({ ...claims, ...change })).toString('base64url')
  return `${head}.${other}.${signature}`
}

test("Google's userinfo gives a query token the same answer as a bearer header", () => {
  const lab = signInLab()
  const token = lab.google()
  for (const endpoint of GOOGLE_USERINFO) {
    const header = lab.ask(endpoint, bearer(token))
    assert.equal(header.status, 200, `${endpoint}: ${header.body}`)
    assert.equal(JSON.parse(header.body)['email'], ADA.email)
    assert.deepEqual(lab.ask(withQuery(endpoint, token)), header, endpoint)
  }
})

test("Google's userinfo refuses the same tokens in the query as in the header", () => {
  const lab = signInLab()
  const token = lab.google()
  const refused = (bad: string, why: string) => {
    for (const endpoint of GOOGLE_USERINFO) {
      const header = lab.ask(endpoint, bearer(bad))
      assert.equal(header.status, 401, `${why} at ${endpoint}`)
      assert.deepEqual(lab.ask(withQuery(endpoint, bad)), header, `${why} at ${endpoint}`)
    }
  }
  refused('ya29.made-up', 'unknown')
  refused('', 'empty')
  refused(altered(token, { sub: 'kovo-bogus' }), 'forged subject')
  refused(altered(token, { aud: 'app-b' }), 'forged audience')
  refused(lab.microsoft(), "another provider's token")
  for (const endpoint of GOOGLE_USERINFO) assert.equal(lab.ask(endpoint).status, 401, 'no token')
  lab.advance(2 * 3600_000)
  refused(token, 'expired')
})

test("Google's userinfo refuses more than one token, and Microsoft's takes none in the query", () => {
  const lab = signInLab()
  const token = lab.google()
  for (const endpoint of GOOGLE_USERINFO) {
    const both = lab.ask(withQuery(endpoint, token), bearer(token))
    assert.equal(both.status, 400)
    assert.equal(JSON.parse(both.body)['error'], 'invalid_request')
    assert.equal(lab.ask(withQuery(endpoint, 'made-up'), bearer(token)).status, 400)
    assert.equal(lab.ask(`${withQuery(endpoint, token)}&access_token=made-up`).status, 400)
  }
  const graph = 'https://graph.microsoft.com/oidc/userinfo'
  const other = lab.microsoft()
  assert.equal(lab.ask(graph, bearer(other)).status, 200)
  assert.equal(lab.ask(withQuery(graph, other)).status, 401)
})

const RESET = 'https://app-a.test/password/update?c=Zm9v&id=7'
const RESET_HTML = `<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Transitional//EN"
 "http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd">
<html xmlns="http://www.w3.org/1999/xhtml"><head>
<link href="https://fonts.example.test/css?family=Inter" rel="stylesheet">
<style>@import url(https://fonts.example.test/more.css);</style></head>
<body><!-- <a href="https://app-a.test/commented-out">old</a> -->
<img src="https://cdn.example.test/logo.png">
<A CLASS="button" HREF=" ${RESET.replace('&', '&amp;')} ">Reset password</A>
<a href="mailto:help@app-a.test">Help</a> <a href="#top">Top</a> <a>Nothing</a>
</body></html>`

function linksOf(message: string): string[] {
  const nowMs = () => 1_800_000_000_000
  const sensors = new LabPhysicalSensorJournal(BUDGET, nowMs, processHostOrderClock())
  const inbox = MockSmtpInbox.create(BUDGET, nowMs, sensors)
  const session = inbox.openSession('mock-smtp', { kind: 'loopback_tcp', peerIp: '127.0.0.1' })
  const data = message.replace(/\r?\n/g, '\r\n')
  session.feed(
    Buffer.from(
      `EHLO app\r\nMAIL FROM:<app@app-a.test>\r\nRCPT TO:<${ADA.email}>\r\nDATA\r\n${data}\r\n.\r\n`,
    ),
  )
  const [mail] = inbox.list({ to: ADA.email })
  assert.ok(mail !== undefined, 'the mail was captured')
  return inbox.extractLinks(mail.seq)
}

test('an HTML reset email has only its anchor link', () => {
  assert.deepEqual(linksOf(`Subject: Reset\nContent-Type: text/html\n\n${RESET_HTML}`), [RESET])
  const encoded = Buffer.from(RESET_HTML).toString('base64')
  const headers = 'Content-Type: text/html; charset=utf-8\nContent-Transfer-Encoding: base64'
  assert.deepEqual(linksOf(`Subject: Reset\n${headers}\n\n${encoded}`), [RESET])
})

test('a plain-text part lists the URLs written in it, once across parts', () => {
  assert.deepEqual(linksOf(`Subject: Reset\n\nOpen ${RESET}.\n(or https://app-a.test/help)`), [
    RESET,
    'https://app-a.test/help',
  ])
  const part = (type: string, body: string) => `--b1\nContent-Type: ${type}\n\n${body}\n`
  const parts =
    part('text/plain', `Open ${RESET}`) +
    part('text/html', RESET_HTML) +
    part('text/css', '@import "https://fonts.example.test/part.css";')
  const mixed = `Subject: Reset\nContent-Type: multipart/mixed; boundary="b1"\n\n${parts}--b1--`
  assert.deepEqual(linksOf(mixed), [RESET])
})

test('a bracket around a plain-text URL is dropped, a balanced one inside it stays', () => {
  const balanced = ['http://[::1]', 'http://[::1]:3000/verify', 'https://app-a.test/x?a[0]=1&b[]']
  assert.deepEqual(linksOf(`Subject: Links\n\n${balanced.join('\n')}`), balanced)
  const wrapped = balanced.map(url => `[${url}].`).join('\n')
  assert.deepEqual(linksOf(`Subject: Links\n\n${wrapped}`), balanced)
})
