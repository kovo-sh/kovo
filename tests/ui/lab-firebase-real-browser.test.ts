/**
 * The lab's Firebase sign-in service on a real engine (`packages/cli/src/lab-firebase.mjs`), without the Kovo server: a small app
 * on the sealed lab network, behind the real egress gate. Its page runs the unchanged `firebase` library in a real browser, its
 * server the unchanged `firebase-admin`; neither knows of the lab.
 *
 * - someone signs up and in, the app's server checks the tokens, with the claims the lab file gives an account;
 * - a password is reset and a sign-in finished by the links in the mail, through the page behind them;
 * - the boot's own check passes, leaves no account behind, and the app's server refuses the same bad tokens;
 * - after a stop and a start accounts, passwords and sessions are still there;
 * - every version of `firebase-admin` that apps use, from 11 on, manages accounts there, and a plain JWT library checks tokens;
 * - Google's shared hosts answer for both services; the app sees the service account key and nothing else of the service.
 *
 * Runs only under `KOVO_REQUIRE_DOCKER_TESTS=1`, and then fails when there is no engine or no browser. It builds a small image with
 * pinned npm packages.
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { createPrivateKey, randomBytes } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { pathToFileURL } from 'node:url'
import { promisify } from 'node:util'
import { chromium } from 'playwright'
import {
  listenDisposableStream,
  spawnDisposable,
} from '../../src/server/runtime/disposable-handles.ts'
import { fromTest } from '../helpers/disposable.ts'
import { idleSandbox } from '../helpers/idle-sandbox.ts'

const SRC = resolve(import.meta.dirname, '..', '..', 'packages', 'cli', 'src')
const cli = (file: string) => import(pathToFileURL(join(SRC, file)).href)
// The table first: its entry alone cannot be loaded before it.
const services: any = await cli('lab-sign-in-services.mjs')
const { FIREBASE: ENTRY }: any = await cli('lab-firebase.mjs')
const { readLabFirebase }: any = await cli('lab-firebase-config.mjs')
const { probeSignInService }: any = await cli('lab-sign-in-checks.mjs')
const { signInRoutes }: any = await cli('lab-idp.mjs')
const egress: any = await cli('lab-egress.mjs')
const { planTransparentMode }: any = await cli('lab-ca.mjs')
const { LAB_UP_ARGS, labDown }: any = await cli('lab-boot.mjs')
const { jwtOf, OTHER_KEY, partsOf }: any = await import('../helpers/lab-firebase-rig.mjs' as string)

const REQUIRE_DOCKER = process.env['KOVO_REQUIRE_DOCKER_TESTS'] === '1'
const FIREBASE = '13.5.1'
const FIREBASE_ADMIN = '14.7.0'
/** Each asks for its access token, and signs a custom token, in a way of its own (`administrator.mjs`). */
const ADMINS = {
  v11: '11.11.1',
  v12: '12.7.0',
  v13old: '13.6.1',
  v13: '13.10.0',
  v14: FIREBASE_ADMIN,
}
const JOSE = '6.3.1'
const WEB_KEY = `AIza${'Ab1_-'.repeat(7)}`
const ADA = { email: 'ada@app-a.test', password: 'lab-$ada', id: 'ada', claims: { role: 'admin' } }
const BOB = { email: 'bob@app-a.test', password: 'bob-made-this' }
const GOOGLE = { kind: 'on', providers: [{ kind: 'google' }], accounts: [] }

const execFileAsync = promisify(execFile)
/** One docker command run to its end, whatever its exit code. */
function run(args: string[], { input }: { input?: Buffer } = {}) {
  const running = execFileAsync('docker', args, { maxBuffer: Infinity })
  running.child.stdin?.end(input)
  return running.then(
    ({ stdout, stderr }) => ({ code: 0, stdout, stderr }),
    error => ({
      code: Number(error.code) || 1,
      stdout: String(error.stdout),
      stderr: String(error.stderr),
    }),
  )
}

const DOCKERFILE = `FROM ${egress.GATE_IMAGE}
WORKDIR /app
RUN npm install --ignore-scripts --no-audit --no-fund firebase@${FIREBASE} firebase-admin@${FIREBASE_ADMIN} jose@${JOSE} \\
  ${Object.entries(ADMINS)
    .map(([name, version]) => `${name}@npm:firebase-admin@${version}`)
    .join(' ')}
COPY --chmod=0644 server.mjs page.html ./
USER node
CMD ["node", "server.mjs"]
`
const CDN = `https://www.gstatic.com/firebasejs/${FIREBASE}`
/** The library's own browser files, from this app instead of Google's CDN. */
const PAGE = `<!DOCTYPE html><title>App A</title>
<script type="importmap">{"imports":{"${CDN}/firebase-app.js":"/lib/firebase-app.js"}}</script>
<script type="module">
import { initializeApp } from '/lib/firebase-app.js'
import * as lib from '/lib/firebase-auth.js'
initializeApp({ apiKey: '${WEB_KEY}', authDomain: 'app-a.firebaseapp.com', projectId: 'app-a' })
window.lib = lib
const auth = lib.getAuth()
await auth.authStateReady()
window.auth = auth
</script>
`
const SERVER = `import { readFileSync } from 'node:fs'
import http from 'node:http'
import { applicationDefault, initializeApp } from 'firebase-admin/app'
import { getAuth } from 'firebase-admin/auth'
initializeApp({ credential: applicationDefault() })
const page = readFileSync('page.html')
http.createServer(async (req, res) => {
  const token = String(req.headers.authorization).replace('Bearer ', '')
  const json = (status, body) => res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
  try {
    const [, file] = /^\\/lib\\/(firebase-(?:app|auth)\\.js)$/.exec(req.url) ?? []
    if (file) return res.writeHead(200, { 'content-type': 'text/javascript' }).end(readFileSync('node_modules/firebase/' + file))
    if (req.url === '/me') return json(200, await getAuth().verifyIdToken(token, true))
    if (req.url === '/end-sessions') {
      const { sub } = await getAuth().verifyIdToken(token)
      await getAuth().revokeRefreshTokens(sub)
      return json(200, {})
    }
    res.writeHead(200, { 'content-type': 'text/html' }).end(page)
  } catch (error) {
    json(401, { code: error.code ?? String(error) })
  }
}).listen(3000)
`
/** In place of \`kovo-ext\`, whose image is the Kovo server's: a mail catcher that prints what it gets, and a Google that answers. */
const KOVO_EXT = `
const net = process.getBuiltinModule('node:net')
net.createServer(socket => {
  let text = ''
  let data = false
  socket.on('error', () => {})
  socket.write('220 mail\\r\\n')
  socket.on('data', chunk => {
    text += chunk
    for (;;) {
      const end = data ? '\\r\\n.\\r\\n' : '\\r\\n'
      const at = text.indexOf(end)
      if (at < 0) return
      const part = text.slice(0, at)
      text = text.slice(at + end.length)
      if (data) console.log(JSON.stringify({ mail: Buffer.from(part.split('\\r\\n\\r\\n')[1], 'base64').toString() }))
      data = !data && part === 'DATA'
      socket.write(data ? '354 go on\\r\\n' : part === 'QUIT' ? '221 bye\\r\\n' : '250 ok\\r\\n')
    }
  })
}).listen(2525)
process.getBuiltinModule('node:http')
  .createServer((req, res) => res.writeHead(403).end('Google: ' + req.headers.host + req.url)).listen(8080)
`

/** What an app's server asks for, by each version of the library: it prints, by version and call, what came back. */
const SERVER_CALLS = `
import { createRemoteJWKSet, jwtVerify } from 'jose'
const project = 'app-a'
const pause = ms => new Promise(resolve => setTimeout(resolve, ms))
async function callsOf(name) {
  const { applicationDefault, initializeApp } = await import(name + '/app')
  const { getAuth } = await import(name + '/auth')
  const auth = getAuth(initializeApp({ credential: applicationDefault() }))
  const said = {}
  const call = async (what, run) => {
    try { said[what] = await run() } catch (error) { said[what] = String(error.code ?? error) }
  }
  const uid = 'made-by-' + name
  const email = uid + '@app-a.test'
  let token, cookie
  await call('createUser', async () => (await auth.createUser({ uid, email, password: 'made-this', displayName: name })).email === email)
  await call('createCustomToken', async () => {
    const custom = await auth.createCustomToken(uid)
    const to = 'https://identitytoolkit.googleapis.com/v1/accounts:signInWithCustomToken?key=${WEB_KEY}'
    const res = await fetch(to, { method: 'POST', body: JSON.stringify({ token: custom, returnSecureToken: true }) })
    token = (await res.json()).idToken
    return res.ok
  })
  await call('verifyIdToken', async () => (await auth.verifyIdToken(token, true)).uid === uid)
  await call('sessionCookie', async () => {
    cookie = await auth.createSessionCookie(token, { expiresIn: 600_000 })
    return (await auth.verifySessionCookie(cookie, true)).uid === uid
  })
  await call('getUser', async () => (await auth.getUser(uid)).displayName === name)
  await call('listUsers', async () => (await auth.listUsers()).users.some(user => user.uid === uid))
  await call('updateUser', async () => {
    const changes = { displayName: 'Other', emailVerified: true, disabled: false }
    const { displayName, emailVerified, disabled } = await auth.updateUser(uid, changes)
    return displayName === 'Other' && emailVerified && !disabled
  })
  await call('setCustomUserClaims', async () => {
    await auth.setCustomUserClaims(uid, { role: 'admin' })
    return (await auth.getUser(uid)).customClaims.role === 'admin'
  })
  await pause(1100) // sessions end by whole seconds
  await call('revokeRefreshTokens', async () => {
    await auth.revokeRefreshTokens(uid)
    return auth.verifyIdToken(token, true).then(() => 'still taken', error => error.code === 'auth/id-token-revoked')
  })
  const issuer = 'https://securetoken.google.com/' + project
  const { jwks_uri } = await (await fetch(issuer + '/.well-known/openid-configuration')).json()
  for (const [what, address] of Object.entries({
    'jose, key set': 'https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com',
    'jose, issuer': jwks_uri,
  }))
    await call(what, async () => {
      const keys = createRemoteJWKSet(new URL(address))
      const check = jwt => jwtVerify(jwt, keys, { issuer, audience: project }).then(() => 'taken', error => error.code)
      const [head, claims] = token.split('.')
      const other = [head, claims, cookie.split('.')[2]].join('.')
      return (await check(token)) === 'taken' && (await check(other)) === 'ERR_JWS_SIGNATURE_VERIFICATION_FAILED'
    })
  await call('deleteUser', async () => (await auth.deleteUser(uid)) === undefined)
  return [name, said]
}
const all = await Promise.all(${JSON.stringify(Object.keys(ADMINS))}.map(callsOf))
console.log(JSON.stringify(Object.fromEntries(all)))
`

async function startLab(t: TestContext) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-firebase-'))
  const home = join(repo, 'home')
  const tag = randomBytes(4).toString('hex')
  const project = `kovo-lab-firebase-${tag}`
  const alias = `app-a-${tag}-web`
  const app = `http://${alias}:3000`
  const block = {
    projectId: 'app-a',
    webKey: WEB_KEY,
    signInMethods: ['password', 'emailLink'],
    accounts: [ADA],
  }
  const web = {
    build: { context: '.' },
    cap_drop: ['ALL'],
    networks: { default: { aliases: [alias] } },
    environment: { GOOGLE_APPLICATION_CREDENTIALS: '/etc/kovo-firebase/service-account.json' },
  }
  mkdirSync(join(repo, '.kovo'))
  for (const [name, text] of Object.entries({
    Dockerfile: DOCKERFILE,
    'server.mjs': SERVER,
    'page.html': PAGE,
    'lab.json': JSON.stringify({ firebase: block }),
    'lab.compose.yml': JSON.stringify({ services: { web } }),
  }))
    writeFileSync(join(repo, '.kovo', name), text)

  const lab = (args: string[], input?: string) =>
    run(
      ['compose', '-p', project, '-f', join(repo, '.kovo', 'lab.compose.yml'), ...args],
      input === undefined ? {} : { input: Buffer.from(input) },
    )
  const engine = {
    // No such compose project: this test has no Kovo server.
    kovoProject: `kovo-none-${tag}`,
    sandbox: idleSandbox(home),
    docker: run,
    compose: (args: string[], options?: { input?: Buffer }) => run(['compose', ...args], options),
  }
  t.after(async () => {
    const down = await labDown(engine, home, project, 'remove')
    await run(['image', 'rm', '--force', `${project}-web`])
    rmSync(repo, { recursive: true, force: true })
    assert.equal(down.kind, 'down', JSON.stringify(down))
    const left = await run(['volume', 'ls', '-q', '--filter', `name=${project}`])
    assert.equal(left.stdout, '', 'no volume of the lab is left')
  })

  const firebase = readLabFirebase(repo)
  assert.equal(firebase.kind, 'on', JSON.stringify(firebase))
  const normalized = await lab(['config', '--format', 'json'])
  assert.equal(normalized.code, 0, normalized.stderr)
  const model = JSON.parse(normalized.stdout)
  const on = [{ entry: ENTRY, on: firebase }]
  const routes = services.withServiceRoutes(on, signInRoutes(GOOGLE))
  const transparent = services.withServiceFiles(
    planTransparentMode(home, project, routes, Date.now()),
    on,
    { appHosts: [alias], signIn: GOOGLE },
  )
  const ext = {
    image: egress.GATE_IMAGE,
    init: true,
    entrypoint: ['node', '-e', egress.composeLiteral(KOVO_EXT)],
  }
  const aliases = services.withSignInServices(
    JSON.stringify({ services: { 'kovo-ext': ext } }),
    model,
    on,
    transparent,
    (name: string) => `${project}-${name}`,
  )
  const slot = `10.214.${randomBytes(1)[0]}`
  const subnet = {
    subnet: `${slot}.0/24`,
    gateway: `${slot}.1`,
    gate: `${slot}.2`,
    ipRange: `${slot}.128/25`,
  }
  const override = egress.egressOverride(aliases, model, [], { default: subnet }, transparent)
  const built = await lab(['build'])
  assert.equal(built.code, 0, built.stderr)
  const up = async () => {
    const started = await lab(['-f', '-', ...LAB_UP_ARGS], override)
    const logs = await lab(['-f', '-', 'logs', '--no-color', '--tail', '60'], override)
    assert.equal(started.code, 0, `${started.stderr}\n${logs.stdout}`)
  }
  await up()
  const idOf = async (service: string) =>
    (await lab(['-f', '-', 'ps', '-q', service], override)).stdout.trim()
  const logs = async (service: string) =>
    (await lab(['-f', '-', 'logs', '--no-color', '--no-log-prefix', service], override)).stdout
  /** A program in the app's container. */
  const inApp = async (program: string) => {
    const res = await run(['exec', '-i', await idOf('web'), 'node', '--input-type=module', '-'], {
      input: Buffer.from(program),
    })
    assert.equal(res.code, 0, res.stderr)
    return res.stdout.trim()
  }
  return {
    app,
    up,
    stop: () => lab(['-f', '-', 'stop'], override),
    idOf,
    logs,
    inApp,
    prove: () =>
      probeSignInService({ now: Date.now, sleep: delay }, engine, ENTRY, {
        project,
        deadline: Date.now() + 30_000,
      }),
  }
}
type Lab = Awaited<ReturnType<typeof startLab>>

/** A browser on this computer that reaches the lab as Kovo's do: through the gate's proxy, here over `docker exec`. */
async function openBrowser(t: TestContext, lab: Lab) {
  const pipe =
    "const s=process.getBuiltinModule('node:net').connect(3128,'kovo-egress');process.stdin.pipe(s).pipe(process.stdout)"
  const host = fromTest(t)
  const tunnel = await listenDisposableStream(
    host,
    async socket => {
      socket.on('error', () => {})
      socket.pause()
      const args = ['exec', '-i', await lab.idOf('web'), 'node', '-e', pipe]
      const way = spawnDisposable(host, 'docker', args, { stdio: ['pipe', 'pipe', 'ignore'] })
      const { stdin, stdout } = way.child
      assert.ok(stdin && stdout)
      stdin.on('error', () => {})
      socket.on('close', () => void way.killGroup())
      socket.pipe(stdin)
      stdout.pipe(socket)
    },
    { host: '127.0.0.1' },
  )
  assert.equal(tunnel.kind, 'tcp')
  const { port } = tunnel as { port: number }
  const browser = await chromium.launch({ proxy: { server: `http://127.0.0.1:${port}` } })
  const context = await browser.newContext({ ignoreHTTPSErrors: true })
  t.after(async () => {
    await context.unrouteAll({ behavior: 'ignoreErrors' })
    await browser.close()
  })
  // Chromium drops what is under way when a network interface of this computer comes or goes, as when any container starts
  // (`net::ERR_NETWORK_CHANGED`). Playwright's own client does not, so it carries every request, through the same proxy, once.
  await context.route('**/*', async route => {
    const answer = await route.fetch({ maxRedirects: 0 })
    const to = answer.headers()['location']
    // Where a redirect leads, Chromium would ask by itself. As a new page it comes through here too.
    if (to === undefined) await route.fulfill({ response: answer })
    else await route.fulfill({ status: 200, headers: { refresh: `0;url=${to}` }, body: '' })
  })
  const page = await context.newPage()
  /** Run code of the app's page, with the library's functions. */
  const inPage = async <T>(code: string, arg: object = {}): Promise<T> => {
    const body = `(async ({ lib, auth, arg }) => { ${code} })({ lib, auth, arg: ${JSON.stringify(arg)} })`
    return page.evaluate(body) as Promise<T>
  }
  const home = async (path = '/') => {
    await page.goto(lab.app + path)
    await page.waitForFunction('window.auth !== undefined')
  }
  return { page, inPage, home }
}

test(
  'an unchanged Firebase app signs people up and in, resets a password by mail, and keeps its users over a restart',
  {
    skip: REQUIRE_DOCKER ? false : 'live Docker contract: set KOVO_REQUIRE_DOCKER_TESTS=1 to run',
  },
  async t => {
    const lab = await startLab(t)
    const { page, inPage, home } = await openBrowser(t, lab)
    /** What the app's server says of the one who is signed in, or of a token. */
    const me = (token?: string) =>
      inPage<{ status: number; body: any }>(
        `const token = arg.token ?? (await auth.currentUser.getIdToken())
         const res = await fetch('/me', { headers: { authorization: 'Bearer ' + token } })
         return { status: res.status, body: await res.json() }`,
        { token },
      )
    const signIn = (who: { email: string; password: string }) =>
      inPage<string>(
        `try { return (await lib.signInWithEmailAndPassword(auth, arg.email, arg.password)).user.uid }
         catch (error) { return error.code }`,
        who,
      )
    /** The link of the newest mail. */
    const mailed = async (earlier: number) => {
      for (;;) {
        const mails = (await lab.logs('kovo-ext')).split('\n').filter(l => l.startsWith('{"mail"'))
        if (mails.length > earlier) {
          const [link] = /https:\S+/.exec(JSON.parse(String(mails.at(-1))).mail) ?? []
          return { link: String(link), count: mails.length }
        }
        await delay(100)
      }
    }

    /** One of the service's own files, which nothing else in the lab can read. */
    const ofService = async (name: string) => {
      const read = ['node', '-e', "console.log(require('fs').readFileSync(process.argv[1],'utf8'))"]
      const file = `/home/node/projects/app-a/${name}`
      return JSON.parse(
        (await run(['exec', await lab.idOf('kovo-firebase'), ...read, file])).stdout,
      )
    }

    await home()
    // Sign up; the app's server takes the token.
    const uid = await inPage<string>(
      'return (await lib.createUserWithEmailAndPassword(auth, arg.email, arg.password)).user.uid',
      BOB,
    )
    const bob = await me()
    assert.deepEqual([bob.status, bob.body.uid, bob.body.email], [200, uid, BOB.email])
    assert.equal(await signIn({ ...BOB, password: 'wrong-password' }), 'auth/invalid-credential')
    // The account of the lab file, with its claims.
    assert.equal(await signIn(ADA), 'ada')
    const ada = await me()
    assert.deepEqual([ada.status, ada.body.role, ada.body.email_verified], [200, 'admin', true])

    // Bad tokens at the app's own server.
    const token = await inPage<string>('return auth.currentUser.getIdToken()')
    const [head, claims, signature] = token.split('.')
    const { header, claims: said } = partsOf(token)
    const encoded = (value: object) => Buffer.from(JSON.stringify(value)).toString('base64url')
    const past = Math.floor(Date.now() / 1000) - 7200
    const labKey = createPrivateKey((await ofService('keys.json')).idTokenKey)
    for (const [what, bad] of Object.entries({
      altered: `${head}.${encoded({ ...said, role: 'owner' })}.${signature}`,
      unsigned: `${encoded({ alg: 'none', typ: 'JWT' })}.${claims}.`,
      'signed with a foreign key': jwtOf(header, said, OTHER_KEY),
      expired: jwtOf(header, { ...said, iat: past - 3600, exp: past }, labKey),
      owner: 'owner',
    })) {
      const answer = await me(bad)
      assert.equal(answer.status, 401, `${what}: ${JSON.stringify(answer)}`)
    }
    assert.equal((await me(jwtOf(header, said, labKey))).status, 200, 'the key was right')

    // A reset by the link in the mail.
    await inPage('await lib.sendPasswordResetEmail(auth, arg.email, { url: arg.url })', {
      email: BOB.email,
      url: `${lab.app}/welcome`,
    })
    const reset = await mailed(0)
    assert.equal(new URL(reset.link).hostname, 'app-a.firebaseapp.com')
    await page.goto(reset.link)
    await page.getByLabel('New password').fill('bob-made-another')
    await page.getByRole('button', { name: 'Save' }).click()
    await page.waitForURL(`${lab.app}/welcome`)
    await home()
    assert.equal(await signIn(BOB), 'auth/invalid-credential', 'the old password')
    assert.equal(await signIn({ ...BOB, password: 'bob-made-another' }), uid)

    // A sign-in by a mailed link, finished by the app's own page.
    await inPage(
      'await lib.sendSignInLinkToEmail(auth, arg.email, { url: arg.url, handleCodeInApp: true })',
      { email: 'cleo@app-a.test', url: `${lab.app}/finish` },
    )
    const entry = await mailed(reset.count)
    await page.goto(entry.link)
    await page.waitForURL(url => url.pathname === '/finish')
    await page.waitForFunction('window.auth !== undefined')
    const cleo = await inPage<{ is: boolean; email: string }>(
      `const is = lib.isSignInWithEmailLink(auth, location.href)
       return { is, email: (await lib.signInWithEmailLink(auth, 'cleo@app-a.test', location.href)).user.email }`,
    )
    assert.deepEqual(cleo, { is: true, email: 'cleo@app-a.test' })

    // The administrator, here the app's own server, ends the sessions.
    const kept = await inPage<string>('return auth.currentUser.getIdToken()')
    await delay(1100) // sessions end by whole seconds
    const ended = await inPage<number>(
      "return (await fetch('/end-sessions', { headers: { authorization: 'Bearer ' + arg.kept } })).status",
      { kept },
    )
    assert.equal(ended, 200)
    assert.deepEqual((await me(kept)).body.code, 'auth/id-token-revoked')

    // The app's server on every version of the library, unchanged.
    const calls = JSON.parse(await lab.inApp(SERVER_CALLS))
    t.diagnostic(`server calls by version: ${JSON.stringify(calls)}`)
    assert.deepEqual(Object.keys(calls), Object.keys(ADMINS))
    for (const [version, said] of Object.entries<object>(calls)) {
      assert.equal(Object.keys(said).length, 12, version)
      for (const [call, result] of Object.entries(said))
        assert.equal(result, true, `${version} ${call}`)
    }

    // The boot's own check, now and after a restart.
    const accounts = async () => (await ofService('users.json')).users.map((u: any) => u.email)
    const everyone = [ADA.email, BOB.email, 'cleo@app-a.test']
    const passes = async () => {
      const proof = await lab.prove()
      assert.equal(proof.kind, 'proven', JSON.stringify(proof, null, 2))
      assert.ok(proof.checks.every((c: any) => c.result === 'refused'))
      assert.deepEqual(await accounts(), everyone)
    }
    await passes()
    assert.equal(await signIn({ ...BOB, password: 'bob-made-another' }), uid)
    assert.equal((await lab.stop()).code, 0)
    await lab.up()
    await passes()
    await home()
    assert.equal((await me()).body.uid, uid, 'still signed in')
    const renewed = await inPage<boolean>(
      'return (await auth.currentUser.getIdToken(true)).length > 0',
    )
    assert.equal(renewed, true)
    assert.equal(await signIn({ ...BOB, password: 'bob-made-another' }), uid)
    assert.equal(await signIn(ADA), 'ada')

    // The shared hosts, as the app's server sees them, and what it sees of the service.
    const seen = await lab.inApp(`
      import { readdirSync } from 'node:fs'
      const ask = async (url, init) => { const res = await fetch(url, init); return [res.status, (await res.text()).slice(0, 60)] }
      console.log(JSON.stringify({
        files: readdirSync('/etc/kovo-firebase'),
        certs: await ask('https://www.googleapis.com/oauth2/v3/certs'),
        token: await ask('https://oauth2.googleapis.com/token', { method: 'POST', body: new URLSearchParams({ code: 'x' }) }),
        own: (await ask('https://www.googleapis.com/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com'))[0],
      }))`)
    assert.deepEqual(JSON.parse(seen), {
      files: ['service-account.json'],
      certs: [403, 'Google: www.googleapis.com/oauth2/v3/certs'],
      token: [403, 'Google: oauth2.googleapis.com/token'],
      own: 200,
    })
    const told = await lab.logs('kovo-firebase')
    for (const secret of [WEB_KEY, BOB.password, ADA.password, 'bob-made-another', 'oobCode', head])
      assert.ok(!told.includes(String(secret)), 'the log holds no key, password, code or token')
  },
)
