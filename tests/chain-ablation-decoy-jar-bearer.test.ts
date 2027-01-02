/**
 * The ablation decoy of a chain must differ from the read asked again in the chain value ONLY. Real prove host,
 * `RequestBroker` and kernel over a loopback app: an anonymous read serves a `ref`, and a signed-in
 * `GET /api/report?token=<ref>` consumes it. A decoy refused for a missing sign-in would make a `ref` the app never reads
 * look load-bearing: a persona's decoy keeps its sign-in, and a `kovo.jar()` read, whose sign-in the host cannot repeat,
 * gets none.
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

/** `consumer` signs in (when it must) and is the expression whose `fetch` sends the chain's second hop. */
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
/** The jar's own login consumes the chain value, beside the vault password the host substitutes. */
const JAR_LOGIN_CHAIN = `
const alice = kovo.users.all.find(u => u.id === 'alice')
const jar = kovo.jar({ bearer: '/access_token' })
const source = await kovo.users.anon.fetch('/api/ref')
const csrf = (await source.json()).ref
const password = alice.secret('secret')
await jar.fetch('/api/login', { method: 'POST', json: { password, csrf } })`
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

/** Alice's report requests of one round in wire order: the script's, the decoy, the read asked again. */
function assertDecoyKeepsSignIn(hits: readonly ReportHit[]): void {
  assert.equal(hits.length % 3, 0, `${hits.length} requests`)
  for (let i = 0; i < hits.length; i += 3) {
    const [script, decoy, again] = [hits[i]!, hits[i + 1]!, hits[i + 2]!]
    assert.notEqual(decoy.ref, again.ref, 'the decoy ablates the chain value')
    assert.notEqual(again.ref, script.ref, 'the read is asked with a value issued afresh')
    assert.equal(again.status, 200)
    for (const hit of [decoy, again])
      assert.equal(hit.authorization, script.authorization, 'it differs in authentication too')
  }
}

describe('sign-in of a chain ablation decoy', () => {
  it('a kovo.jar({ bearer }) read gets no decoy: the host could not sign it in as the script did', async t => {
    for (const ref of ['ignored', 'required'] as const) {
      const { out, hits } = await prove(t, ref, JAR_CHAIN)
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.deepEqual(
        hits.map(h => h.status),
        [200],
      )
    }
  })

  it('clean twin: a persona read whose ref is ignored has a served decoy and never confirms', async t => {
    const { out, hits } = await prove(t, 'ignored', PERSONA_CHAIN)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.deepEqual(
      hits.map(h => h.status),
      [200, 200, 200],
    )
    assertDecoyKeepsSignIn(hits)
  })

  it('TP twin: a persona read whose ref is required confirms in both rounds', async t => {
    const { out, hits: all } = await prove(t, 'required', PERSONA_CHAIN)
    // Between two rounds the host asks the report as a made-up account, whose token is nobody's.
    const hits = all.filter(h => h.authorization === `Bearer ${ALICE}`)
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.deepEqual(
      hits.map(h => h.status),
      [200, 403, 200, 200, 403, 200],
    )
    assertDecoyKeepsSignIn(hits)
  })

  it('a kovo.jar login that carries the chain value signs in once, and the password never leaves the host', async t => {
    for (const ref of ['ignored', 'required'] as const) {
      const { out, logins } = await prove(t, ref, JAR_LOGIN_CHAIN)
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.deepEqual(
        logins.map(l => [l.password, l.status]),
        [[ALICE, 200]],
      )
      assert.ok(!JSON.stringify(out).includes(ALICE), 'the vault value never leaves the host')
    }
  })
})
