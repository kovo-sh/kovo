/**
 * The ablation decoy of a chain hop is answered first, and its answer may set a cookie. The real hop then rides that cookie, so the
 * two differ in more than the chain value. The app here never reads the `ref`: it answers 403 with a first-visit cookie to whoever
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
          status === 200 ? { done: true, action: 'rotate-keys' } : { error: 'denied' },
        )
      }
      return send(404, { error: 'not_found' })
    })
  })
  return { origin, hits, logins }
}

/** `consumer` signs in (when it must) and is the expression whose `fetch` sends the chain's second hop. */
const chainScript = (signIn: string, consumer: string): string => `
${signIn}
kovo.chain()
const source = await kovo.users.anon.fetch('/api/ref')
kovo.hop(source)
const ref = kovo.bindFromHop(source, '/ref')
kovo.hop(await ${consumer}.fetch('/api/report?token=' + ref))`

const JAR_CHAIN = chainScript(
  `const alice = kovo.users.all.find(u => u.id === 'alice')
const jar = kovo.jar({ bearer: '/access_token' })
await jar.fetch('/api/login', { method: 'POST', json: { password: alice.secret('secret') } })`,
  'jar',
)
const PERSONA_CHAIN = chainScript('', "kovo.user('alice')")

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

  it('the real hop carries the cookies its decoy carried', async t => {
    for (const script of [PERSONA_CHAIN, JAR_CHAIN]) {
      const { hits } = await prove(t, 'ignored', script)
      for (let i = 0; i + 1 < hits.length; i += 2)
        assert.equal(hits[i + 1]!.cookie, hits[i]!.cookie)
    }
  })

  it("a later hop rides the cookie the real hop was set, never its decoy's", async t => {
    const twoReports = `${PERSONA_CHAIN}
kovo.hop(await kovo.user('alice').fetch('/api/report?token=' + ref))`
    const run = await prove(t, 'required', twoReports, false)
    // Between two hops the host asks the report as a made-up account, whose token is nobody's.
    const hits = run.hits.filter(h => h.authorization === `Bearer ${ALICE}`)
    assert.ok(hits.length >= 4)
    const [decoy, hop, laterDecoy, later] = hits
    assert.equal(decoy!.cookie, undefined)
    assert.equal(hop!.cookie, undefined)
    assert.equal(later!.cookie, hop!.issued)
    assert.equal(laterDecoy!.cookie, later!.cookie)
  })

  it('TP twin: an app that requires the ref, and sets a cookie nobody needs, confirms', async t => {
    const { out } = await prove(t, 'required', PERSONA_CHAIN, false)
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })
})
