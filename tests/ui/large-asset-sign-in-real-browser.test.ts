/**
 * UI tier (real Chromium): Kovo's browsers load a page whose script is larger than anything Kovo records. The script
 * renders the page only in its last bytes, so a cut delivery can never pass:
 *   - the sign-in browser (`runSignInPair` behind the form-login egress proxy) signs in on such a page;
 *   - the scan browser (`ScopedBrowser.visitPage` behind the request broker) renders it, while the recorded exchange is a
 *     cut capture (`bodyTruncated`), never whole evidence;
 *   - a script Kovo's own proxy refuses is named in the sign-in observation and said first.
 *
 * Defensive QA verification only: loopback-only benign sign-in lab.
 */
import { ASKED_BY_HOST } from '../../src/server/boundary/auth/sign-in-marks.ts'
import assert from 'node:assert/strict'
import { existsSync } from 'node:fs'
import type { TestContext } from 'node:test'
import { after, before, test } from 'node:test'
import { chromium } from 'playwright-core'
import { runSignInPair } from '../../src/server/boundary/auth/sign-in-pair.ts'
import { OUTSIDE_SCAN } from '../../src/server/boundary/egress/lab-firestore-turns.ts'
import { PersonaAuthManager } from '../../src/server/boundary/auth/persona-auth.ts'
import { CLOSE_AFTER_SIGN_IN } from '../../src/server/boundary/auth/persona-auth-types.ts'
import { ScopedBrowser } from '../../src/server/boundary/browser/scoped-browser.ts'
import { CANONICAL_LOGIN } from '../../src/server/broker-session-isolation.ts'
import { UNGUARDED_REQUESTS } from '../helpers/unguarded-requests.ts'
import type { PersonaSignIn } from '../../src/server/boundary/custody/lab-sign-in-providers.ts'
import type { ResolvedPersona } from '../../src/server/boundary/custody/vault.ts'
import type { BrokerExchangeResult, Grant } from '../../src/server/boundary/transport/broker.ts'
import { BROKER_RESPONSE_BODY_HARD_MAX_BYTES } from '../../src/server/run-safety-budgets.ts'
import { listenDisposable, type DisposableListener } from '../helpers/disposable.ts'
import { withEnv } from '../helpers/with-env.ts'
import { SealedRunBroker } from '../helpers/sealed-run-broker.ts'
import { SignInFailed, succeeded } from '../helpers/sign-in-result.ts'

const EMAIL = 'ada@app-a.test'
const PASSWORD = 'large-asset-pass-41be'
const SESSION = 'sid=large_asset_session_0123456789abcdef; Path=/'
const FORM =
  '<form method="post" action="/login"><input type="email" name="email">' +
  '<input type="password" name="password"><button type="submit">Go</button></form>'
/** Five times what Kovo records of one body; the form is rendered by the last statement. */
const LARGE_SCRIPT = Buffer.concat([
  Buffer.from('/*'),
  Buffer.alloc(BROKER_RESPONSE_BODY_HARD_MAX_BYTES * 5, 'a'),
  Buffer.from(`*/document.getElementById('app').innerHTML = ${JSON.stringify(FORM)}`),
])
const NO_VENDOR: PersonaSignIn = {
  idpOrigins: [],
  assetOrigins: [],
  listedOrigins: [],
  emailCode: { kind: 'none' },
  vendorRoutes: { kind: 'none' },
  publicHeaders: [],
  gateway: { kind: 'none' },
}

/** Closed in this file's own `after`, so a listener outlives the hook that opened it. */
const hook: Pick<TestContext, 'after'> = { after: () => undefined }
const listeners: DisposableListener[] = []
const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
let origin = ''
let outOfScope = ''

before(async () => {
  const executable = chromium.executablePath()
  assert.ok(existsSync(executable), `Playwright chromium not installed at ${executable}`)
  const other = await listenDisposable(hook, (_req, res) => void res.end(''), { host: '127.0.0.1' })
  outOfScope = other.origin
  const app = await listenDisposable(
    hook,
    (req, res) => {
      const path = new URL(req.url ?? '/', 'http://lab').pathname
      const page = (script: string) => {
        res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
        res.end(
          `<!doctype html><div id="app"></div><script type="module" src="${script}"></script>`,
        )
      }
      if (req.method === 'POST') {
        let raw = ''
        req.on('data', chunk => (raw += String(chunk)))
        req.on('end', () => {
          const body = new URLSearchParams(raw)
          const ok = body.get('email') === EMAIL && body.get('password') === PASSWORD
          const session = ok ? { 'set-cookie': SESSION } : {}
          res.writeHead(303, { location: ok ? '/home' : '/', ...session }).end()
        })
        return
      }
      if (path === '/') return page('/assets/app.js')
      if (path === '/moved') return page('/assets/moved.js')
      if (path === '/home') return void res.end('<!doctype html><p>signed in</p>')
      if (path === '/assets/app.js') {
        res.writeHead(200, {
          'content-type': 'text/javascript',
          'content-length': String(LARGE_SCRIPT.byteLength),
        })
        return void res.end(LARGE_SCRIPT)
      }
      if (path === '/assets/moved.js') {
        return void res.writeHead(302, { location: `${outOfScope}/app.js?v=1` }).end()
      }
      res.writeHead(404).end()
    },
    { host: '127.0.0.1' },
  )
  origin = app.origin
  listeners.push(other, app)
})

after(async () => {
  for (const listener of listeners) await listener.close()
  env[Symbol.dispose]()
})

/** The production manager's strategy dependencies (launcher, egress proxy, credential-target checks). */
class LabManager extends PersonaAuthManager {
  deps() {
    return this.strategyDepsFor(ASKED_BY_HOST)
  }
}

async function signIn(path: string, timeoutMs: number) {
  const manager = new LabManager({ resolveHost: async () => ['127.0.0.1'], timeoutMs })
  const persona = {
    id: 'persona-ada',
    handle: 'ada',
    roleLabel: 'User A',
    originAllowlist: [origin],
    authKind: 'login',
    headerName: null,
    secret: PASSWORD,
    canaryMarkers: [],
  } as unknown as ResolvedPersona
  return succeeded(
    await runSignInPair(
      manager.deps(),
      {
        persona,
        config: { adapter: 'browser_session', email: EMAIL, loginUrl: `${origin}${path}` },
        email: EMAIL,
        password: PASSWORD,
        targetOrigin: origin,
        plaintext: 'local_lab',
        signIn: NO_VENDOR,
        afterSignIn: CLOSE_AFTER_SIGN_IN,
        changeTurns: OUTSIDE_SCAN,
        signal: undefined,
        tenantId: null,
        persist: false,
        peerCredentials: () => new Set(),
      },
      { kind: 'no_run' },
      () => {},
    ),
  )
}

test('the sign-in browser signs in on a page whose script is larger than what Kovo records', async () => {
  const result = await signIn('/', 15_000)
  assert.equal(result.headerType, 'cookie')
  assert.match(result.session?.value ?? '', /sid=large_asset_session_0123456789abcdef/)
})

test('a script the proxy refused is recorded and said before the missing form', async () => {
  const error = await signIn('/moved', 3_000).then(
    () => assert.fail('a page without its script must not sign in'),
    (e: unknown) => e,
  )
  assert.ok(error instanceof SignInFailed)
  assert.equal(error.kind, 'not_completed')
  assert.match(
    error.message,
    /^Kovo blocked a script the sign-in page needs, \/app\.js \(.+\)\. This is a Kovo problem, not your URL\. Could not locate/,
  )
  const blocked = error.observation?.blockedRequests ?? []
  assert.deepEqual(
    blocked.map(b => [b.resourceType, b.url, b.code]),
    [['script', `${outOfScope}/app.js`, 'scope_denied']],
  )
})

test('the scan browser renders the page and records the script as a cut capture', async () => {
  const exchanges: BrokerExchangeResult[] = []
  const grant: Grant = {
    origin,
    tier: 2,
    maxRpsPerOrigin: 1000,
    allowLocalLab: true,
    canRead: o => o === origin,
    audit: () => undefined,
  }
  const browser = new ScopedBrowser(new SealedRunBroker({ rejectUnauthorized: false }))
  try {
    const visit = await browser.visitPage(
      {
        runId: null,
        universe: CANONICAL_LOGIN,
        requestGuard: UNGUARDED_REQUESTS,
        origin,
        pathAndQuery: '/',
        waitAfterLoadMs: 500,
        timeoutMs: 20_000,
        onExchange: exchange => {
          exchanges.push(exchange)
          return `ex-${exchanges.length}`
        },
      },
      grant,
      AbortSignal.timeout(25_000),
    )
    assert.match(
      JSON.stringify(visit),
      /type=\\*"password\\*"/,
      'the last statement of the script ran',
    )
    const script = exchanges.find(x => x.pathAndQuery === '/assets/app.js')
    assert.ok(script, 'the script is a recorded exchange')
    assert.equal(script.bodyTruncated, true)
    assert.equal(script.bodyBytes, BROKER_RESPONSE_BODY_HARD_MAX_BYTES)
    assert.equal(exchanges.find(x => x.pathAndQuery === '/')?.bodyTruncated, false)
  } finally {
    await browser.close()
  }
})
