/**
 * The cross-site request of a `csrf_bypass` proof carries the user's cookies and none of the headers the host adds for the
 * user's sign-in: a page on another site can send the first and not the second. Each round runs through the real proof
 * host, broker and kernel against a small app on 127.0.0.1, which records what it was sent.
 *
 * The harmless app insists on `x-tenant-id`, so the real request would be refused (recorded case
 * `r305-dj-zsw-c4-http-dedup-and-shaping-v3-28e7d76b3957-fp`). Beside it: the same user on an app that ignores the header,
 * which has the real bug, a user without extra headers, and the other checks, which keep the header.
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingHttpHeaders, type Server } from 'node:http'
import { after, before, describe, it } from 'node:test'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { createSeamScanRuntime, type SeamScanPersonaWire } from './helpers/seam-scan-runtime.ts'

const TENANT = { 'x-tenant-id': 't1' }
const TOKEN = 'issued-token-3c8e1f7a92d0b45e'
const API_KEY = 'key-7d10c5e2a94b3f68'
const sidOf = (user: string) => `session-5b02c7e19f4d8a36-${user}`

const USERS = {
  tenant: { cookies: { sid: sidOf('tenant') }, headers: TENANT },
  /** A bearer token beside the cookie. */
  token: {
    cookies: { sid: sidOf('token') },
    headers: { authorization: `Bearer jwt-${sidOf('token')}` },
  },
  plain: { cookies: { sid: sidOf('plain') } },
  /** No cookie: the header is the one proof of who the user is. */
  keyed: { headers: { 'x-api-key': API_KEY } },
} satisfies Record<string, SeamScanPersonaWire>
type User = keyof typeof USERS

/** `insists`: the app refuses a write without `x-tenant-id` (403), or takes its sender for signed out (401). */
type App = 'ignores' | 'insists' | 'insists401'

interface Seen {
  readonly method: string
  readonly headers: IncomingHttpHeaders
}

/** The probe names another site as its sender. `options`: what else the script declares of it. */
const scriptOf = (options = '') => `
  const { path, who } = kovo.args
  const canary = kovo.mint('mutationCanary')
  const user = kovo.user(who)
  const { token } = await (await user.fetch(path + '/csrf')).json()
  const save = (by, name, headers, more) => by.fetch(path + '/profile', {
    method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded', ...headers },
    body: 'displayName=' + name, ...more,
  })
  await kovo.control(() => save(user, 'ctl-name-1', { 'x-csrf-token': token }))
  await kovo.control('unauthControl', () => save(kovo.users.anon, 'anon-name-1', {}))
  const elsewhere = {
    origin: 'https://fixture-d.invalid', 'sec-fetch-site': 'cross-site', 'sec-fetch-mode': 'navigate',
  }
  await kovo.probe(() => save(user, canary, elsewhere, { csrf: 'omit' }), {
    observe: () => user.fetch(path + '/profile'), ${options}
  })
`

describe('csrf_bypass: the headers the host adds for a user', () => {
  const names = new Map<string, string>()
  const seen = new Map<string, Seen[]>()
  let server: Server
  let rt: Awaited<ReturnType<typeof createSeamScanRuntime>>
  let logins = 0

  before(async () => {
    server = createServer((req, res) => {
      let body = ''
      req.setEncoding('utf8').on('data', (c: string) => (body += c))
      req.on('end', () => {
        const [, app, user, page] = (req.url ?? '').split('/') as [string, App, User, string]
        const key = `${app}/${user}`
        const { headers, method = '' } = req
        seen.set(key, [...(seen.get(key) ?? []), { method, headers }])
        const reply = (status: number, value: unknown, cookie?: string) => {
          if (cookie !== undefined) res.setHeader('set-cookie', cookie)
          res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(value))
        }
        const signedIn =
          user === 'keyed'
            ? headers['x-api-key'] === API_KEY
            : (headers.cookie ?? '').includes(sidOf(user))
        if (!signedIn) return reply(401, { error: 'login_required' })
        const session = `sid=${sidOf(user)}; Path=/; Secure; HttpOnly; SameSite=None`
        if (page === 'csrf')
          return reply(200, { token: TOKEN }, user === 'keyed' ? undefined : session)
        if (method === 'GET') return reply(200, { displayName: names.get(key) ?? 'initial' })
        if (app !== 'ignores' && headers['x-tenant-id'] === undefined)
          return reply(app === 'insists' ? 403 : 401, { error: 'tenant_required' })
        names.set(key, new URLSearchParams(body).get('displayName') ?? '')
        return reply(200, { ok: true })
      })
    })
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
    const address = server.address()
    assert.ok(address && typeof address !== 'string')
    const mint = async () => {
      logins += 1
      throw new Error('this app gives out no new session')
    }
    rt = await createSeamScanRuntime({
      target: `http://127.0.0.1:${address.port}`,
      personas: Object.fromEntries(
        Object.entries(USERS).map(([id, wire]) => [
          id,
          { tenant: 't1', role: 'member', ...wire, ...(id === 'tenant' ? { mint } : {}) },
        ]),
      ),
    })
  })
  after(async () => {
    await rt?.dispose()
    server.closeAllConnections()
    await new Promise<void>(resolve => server.close(() => resolve()))
  })

  /** One proof, and the writes of its user as the app saw them: every valid one, and every one from another site. */
  async function prove(app: App, who: User, oracle = 'csrf_bypass', options = '') {
    const key = `${app}/${who}`
    seen.delete(key)
    const out = (await rt.kernel.runProofScript({
      ...{ oracle, script: scriptOf(options) },
      args: { path: `/${key}`, who },
    })) as ProofScriptOutcome
    // The host's own anonymous copies of a request are nobody's.
    const isTheirs = ({ headers }: Seen) =>
      headers.cookie !== undefined || headers['x-api-key'] !== undefined
    const all = (seen.get(key) ?? []).filter(isTheirs)
    const isForged = (r: Seen) => r.headers.origin === 'https://fixture-d.invalid'
    const own = all.filter(r => !isForged(r) && (r.headers['x-csrf-token'] || r.method === 'GET'))
    const forged = all.filter(isForged)
    assert.ok(forged.length > 0 && own.length > 0, 'the app saw both')
    const text = JSON.stringify([out.confirmed, out.reasonCode, out.hint])
    return { out, text, own, forged }
  }
  const carry = (requests: readonly Seen[], name: string) =>
    new Set(requests.map(r => r.headers[name] !== undefined))
  const [ALL, NONE] = [new Set([true]), new Set([false])]

  /** How a round claims `csrf_bypass`: by its name, or by what it declares of its probe. */
  const CLAIMS = [
    ['csrf_bypass', ''],
    ['universal', "witness: 'protocol_state'"],
  ] as const

  for (const [oracle, options] of CLAIMS) {
    it(`harmless (${oracle}): the app insists on the header, which no other site can add`, async () => {
      const { out, text, own, forged } = await prove('insists', 'tenant', oracle, options)
      assert.equal(out.confirmed, false, text)
      assert.match(text, /csrf_bypass_probe_rejected/)
      assert.deepEqual(carry(own, 'x-tenant-id'), ALL, "the user's own requests carry the header")
      assert.deepEqual(carry(forged, 'x-tenant-id'), NONE)
      assert.deepEqual(carry(forged, 'cookie'), ALL)
    })

    it(`genuine (${oracle}): the app ignores the header, and another site can change the account`, async () => {
      const { out, text, own, forged } = await prove('ignores', 'tenant', oracle, options)
      assert.equal(out.confirmed, true, text)
      assert.deepEqual(carry(own, 'x-tenant-id'), ALL)
      assert.deepEqual(carry(forged, 'x-tenant-id'), NONE)
    })
  }

  it('a user who also holds a bearer token: the probe leaves it out, and the refusal says so', async () => {
    const { out, text, own, forged } = await prove('ignores', 'token')
    assert.equal(out.confirmed, false, 'the kernel compares the credentials of control and probe')
    assert.match(
      text,
      /with a cookie and with authorization\. A page on another site cannot add that/,
    )
    assert.deepEqual(carry(own, 'authorization'), ALL)
    assert.deepEqual(carry(forged, 'authorization'), NONE)
    assert.deepEqual(carry(forged, 'cookie'), ALL)
  })

  it('a refusal for the missing header does not end the session of the user', async () => {
    const { out, text } = await prove('insists401', 'tenant')
    assert.equal(out.confirmed, false, text)
    assert.equal(logins, 0, 'nobody signs in again')
    const again = await prove('ignores', 'tenant')
    assert.equal(again.out.confirmed, true, again.text)
  })

  it('a user without extra headers: the real bug still confirms', async () => {
    const { out, text, forged } = await prove('ignores', 'plain')
    assert.equal(out.confirmed, true, text)
    assert.deepEqual(carry(forged, 'cookie'), ALL)
  })

  it('a header that is the one proof of who the user is stays, and the check ends as before', async () => {
    const { out, text, forged } = await prove('ignores', 'keyed')
    assert.equal(out.reasonCode, 'csrf_bypass_credential_not_ambient', text)
    assert.deepEqual(carry(forged, 'x-api-key'), ALL)
  })

  for (const [oracle, options] of [
    ['universal', ''],
    ['universal', "witness: 'protocol_state', params: { effect: 'factor_removed' }"],
    ['intra_tenant_rbac', ''],
  ] as const)
    it(`another check (${oracle} ${options}) sends the same request with the header`, async () => {
      const { forged } = await prove('insists', 'tenant', oracle, options)
      assert.deepEqual(carry(forged, 'x-tenant-id'), ALL)
    })
})
