/**
 * The ablation decoy of a `kovo.jar({ bearer })` chain hop must differ from its real hop in the chain value ONLY.
 * Real prove host, `RequestBroker` and kernel over a loopback app: an anonymous read serves a `ref`, a jar signs in, and
 * the jar's `GET /api/report?token=<ref>` consumes it. A decoy sent without the jar's bearer is refused for its missing
 * sign-in, so a `ref` the app never reads looks load-bearing. The twins send the same hop as a persona, whose decoy keeps
 * its sign-in. A jar login that itself consumes the `ref` keeps the vault password the host substitutes on its decoy.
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
  readonly status: number
}

interface LoginHit {
  readonly csrf: string | undefined
  readonly password: string | undefined
  readonly status: number
}

/** `ignored`: a signed-in caller reads the report whatever `ref` says. `required`: only an issued `ref` opens it. */
async function startApp(t: TestContext, ref: 'ignored' | 'required') {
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
        const status = !signedIn ? 401 : opened ? 200 : 403
        hits.push({ ref: sent, authorization, status })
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
/** The jar's own login consumes the chain value, beside the vault password the host substitutes. */
const JAR_LOGIN_CHAIN = `
const alice = kovo.users.all.find(u => u.id === 'alice')
const jar = kovo.jar({ bearer: '/access_token' })
kovo.chain()
const source = await kovo.users.anon.fetch('/api/ref')
kovo.hop(source)
const csrf = kovo.bindFromHop(source, '/ref')
const password = alice.secret('secret')
kovo.hop(await jar.fetch('/api/login', { method: 'POST', json: { password, csrf } }))`
const PERSONA_CHAIN = chainScript('', "kovo.user('alice')")

async function prove(t: TestContext, ref: 'ignored' | 'required', script: string) {
  const app = await startApp(t, ref)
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

/** The report requests in wire order are decoy, real hop (per round): each pair must share its sign-in. */
function assertDecoysKeepSignIn(hits: readonly ReportHit[]): void {
  for (let i = 0; i + 1 < hits.length; i += 2) {
    const [decoy, hop] = [hits[i]!, hits[i + 1]!]
    assert.notEqual(decoy.ref, hop.ref, 'the decoy ablates the chain value')
    assert.equal(hop.status, 200)
    assert.equal(
      decoy.authorization,
      hop.authorization,
      `the decoy differs from its hop in authentication too (decoy ${decoy.status}, hop ${hop.status})`,
    )
  }
}

describe('sign-in of a chain ablation decoy', () => {
  // A host that refuses this mix before the wire sends no pair, which is sound too.
  it('a kovo.jar({ bearer }) hop: its decoy carries the bearer the hop rides', async t => {
    const { out, hits } = await prove(t, 'ignored', JAR_CHAIN)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assertDecoysKeepSignIn(hits)
  })

  it('clean twin: a persona hop whose ref is ignored has a served decoy and never confirms', async t => {
    const { out, hits } = await prove(t, 'ignored', PERSONA_CHAIN)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.deepEqual(
      hits.map(h => h.status),
      [200, 200],
    )
    assertDecoysKeepSignIn(hits)
  })

  it('TP twin: a persona hop whose ref is required confirms in both rounds', async t => {
    const { out, hits: all } = await prove(t, 'required', PERSONA_CHAIN)
    // Between two rounds the host asks the report as a made-up account, whose token is nobody's.
    const hits = all.filter(h => h.authorization === `Bearer ${ALICE}`)
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.deepEqual(
      hits.map(h => h.status),
      [403, 200, 403, 200],
    )
    assertDecoysKeepSignIn(hits)
  })

  it('a kovo.jar login that ignores the chain value: its decoy signs in with the same vault password', async t => {
    const { out, logins } = await prove(t, 'ignored', JAR_LOGIN_CHAIN)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.deepEqual(
      logins.map(l => [l.password, l.status]),
      [
        [ALICE, 200],
        [ALICE, 200],
      ],
    )
    assert.notEqual(logins[0]!.csrf, logins[1]!.csrf)
    assert.ok(!JSON.stringify(out).includes(ALICE), 'the vault value never leaves the host')
  })

  it('a kovo.jar login that requires the chain value: its decoy is refused for that value alone', async t => {
    const { logins } = await prove(t, 'required', JAR_LOGIN_CHAIN)
    assert.ok(logins.length >= 2)
    for (const [i, login] of logins.entries())
      assert.deepEqual([login.password, login.status], [ALICE, i % 2 === 0 ? 403 : 200])
  })

  it('a kovo.jar({ bearer }) hop whose ref is required: the decoy is refused signed in, for its ref alone', async t => {
    const { hits } = await prove(t, 'required', JAR_CHAIN)
    assert.ok(hits.length >= 2)
    for (const [i, hit] of hits.entries()) assert.equal(hit.status, i % 2 === 0 ? 403 : 200)
    assertDecoysKeepSignIn(hits)
  })
})
