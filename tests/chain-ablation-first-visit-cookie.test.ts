/**
 * The ablation decoy of a chain is answered before the last read is asked again, and its answer may set a cookie. Were the read to
 * ride that cookie, the two would differ in more than the chain value. The app here never reads the `ref`: it answers 403 with a first-visit cookie to whoever
 * comes without one, and serves every signed-in caller who has it. Nothing about it is a flaw, so nothing may confirm.
 * Real prove host, `RequestBroker` and kernel over a loopback app. The positive twin: an app that does require the `ref`.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { describe, it, type TestContext } from 'node:test'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const ALICE = 'alice-vault-credential-7f3a'

interface ReportHit {
  readonly ref: string | null
  readonly authorization: string | undefined
  readonly cookie: string | undefined
  /** The cookie pair this answer set. */
  readonly issued: string | undefined
  readonly status: number
}

interface LoginHit {
  readonly csrf: string | undefined
  readonly password: string | undefined
  readonly status: number
}

/** `ignored`: a signed-in caller reads the report whatever `ref` says. `required`: only an issued `ref` opens it. */
async function startApp(t: TestContext, ref: 'ignored' | 'required', gated: boolean) {
  const hits: ReportHit[] = []
  const logins: LoginHit[] = []
  const issued = new Set<string>()
  const live = new Set<string>([ALICE])
  const { origin } = await listenDisposable(t, (req, res) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const url = new URL(req.url ?? '/', 'http://127.0.0.1')
      const { authorization } = req.headers
      const send = (status: number, body: unknown): void => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(body))
      }
      const mint = (into: Set<string>): string => {
        const value = randomBytes(16).toString('hex')
        into.add(value)
        return value
      }
      if (url.pathname === '/api/login') {
        const { password, csrf } = JSON.parse(raw) as { password?: string; csrf?: string }
        const accepted = ref === 'ignored' || csrf === undefined || issued.has(csrf)
        const status = password !== ALICE ? 401 : accepted ? 200 : 403
        logins.push({ csrf, password, status })
        return send(status, status === 200 ? { access_token: mint(live) } : { error: 'login' })
      }
      if (url.pathname === '/api/ref') return send(200, { ref: mint(issued) })
      if (url.pathname === '/api/report') {
        const sent = url.searchParams.get('token')
        const signedIn = live.has(authorization?.replace(/^Bearer /, '') ?? '')
        const opened = ref === 'ignored' || issued.has(sent ?? '')
        const visited = (req.headers.cookie ?? '').includes('visit=')
        const visitCookie = visited ? undefined : `visit=${randomBytes(16).toString('hex')}`
        if (visitCookie) res.setHeader('set-cookie', `${visitCookie}; Path=/; HttpOnly`)
        const status = !signedIn ? 401 : opened && (visited || !gated) ? 200 : 403
        hits.push({
          ref: sent,
          authorization,
          cookie: req.headers.cookie,
          issued: visitCookie,
          status,
        })
        return send(
          status,
          status === 200
            ? { done: true, action: 'rotate-keys', tenant_id: 't-b' }
            : { error: 'denied' },
        )
      }
      return send(404, { error: 'not_found' })
    })
  })
  return { origin, hits, logins }
}

/** `consumer` signs in (when it must) and is the expression whose `fetch` sends the second request. */
const chainScript = (signIn: string, consumer: string): string => `
${signIn}
const source = await kovo.users.anon.fetch('/api/ref')
const ref = (await source.json()).ref
await ${consumer}.fetch('/api/report?token=' + ref)`

const JAR_CHAIN = chainScript(
  `const alice = kovo.users.all.find(u => u.id === 'alice')
const jar = kovo.jar({ bearer: '/access_token' })
await jar.fetch('/api/login', { method: 'POST', json: { password: alice.secret('secret') } })`,
  'jar',
)
/** Alice has been there before, so the script's own read is served and the host has something to ask again. */
const PERSONA_CHAIN = chainScript(
  "await kovo.user('alice').fetch('/api/report')",
  "kovo.user('alice')",
)

async function prove(t: TestContext, ref: 'ignored' | 'required', script: string, gated = true) {
  const app = await startApp(t, ref, gated)
  const rt = await createSeamScanRuntime({
    target: app.origin,
    personas: {
      alice: {
        headers: { authorization: `Bearer ${ALICE}` },
        tenant: 't-a',
        privilegeTier: 'low',
      },
    },
  })
  t.after(() => rt.dispose())
  const out = await rt.kernel.runProofScript({ oracle: 'bfla', script })
  return { out, hits: app.hits, logins: app.logins }
}

describe('a chain ablation decoy whose answer sets a cookie', () => {
  it('clean: an app that only asks for its first-visit cookie never confirms', async t => {
    const { out, hits } = await prove(t, 'ignored', PERSONA_CHAIN)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.ok(hits.length >= 2)
  })

  it('the decoy and the read asked again carry the cookies of the script', async t => {
    const ungated = chainScript('', "kovo.user('alice')")
    const { hits } = await prove(t, 'ignored', ungated, false)
    const [first, decoy, again, ...rest] = hits
    assert.deepEqual(rest, [], 'the script, the decoy, then the read again')
    assert.notEqual(decoy!.ref, first!.ref)
    assert.equal(decoy!.cookie, first!.issued)
    assert.equal(again!.cookie, decoy!.cookie)
  })

  it('a kovo.jar() read is never asked again: its sign-in lives in the script alone', async t => {
    const { hits, out } = await prove(t, 'required', JAR_CHAIN, false)
    assert.equal(hits.length, 1)
    assert.equal(out.confirmed, false)
  })

  it('TP twin: an app that requires the ref, and sets a cookie nobody needs, confirms', async t => {
    const { out } = await prove(t, 'required', PERSONA_CHAIN, false)
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })
})
