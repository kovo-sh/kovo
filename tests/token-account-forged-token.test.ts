/**
 * A test account counts only when the app checks its credential (loopback apps, a fake server function table for the CLI):
 *   - an app that answers a made-up credential like the account's proves nobody, whether the credential is in a header or in
 *     a cookie, was given to Kovo or issued by a sign-in;
 *   - an app that refuses the made-up one, or takes it for nobody, passes as before;
 *   - an app that answers 200 to all is told by its steady answers to nobody, never by a page that changes by itself;
 *   - the made-up one keeps the outer form, names nobody, is the same read, sent only to the account's app, and once when
 *     the app refuses it; when only the pages differ, six of them, each another one, must be told from the account
 *     (`made-up-credential-rule-simulated.test.ts` has the whole rule);
 *   - a refusal by an app that limits attempts proves nothing;
 *   - two accounts the app takes for one user are still one account.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import type { IncomingMessage } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { testPersonaAuth } from '../src/server/boundary/auth/persona-auth-probe.ts'
import { createProjectPersona, listProjectPersonas } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { Store } from '../src/server/store.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { scriptedSignInBrowser } from './helpers/scripted-sign-in-browser.ts'
import { withEnv } from './helpers/with-env.ts'

const load = (file: string) =>
  import(pathToFileURL(join(import.meta.dirname, '..', 'packages', 'cli', 'src', file)).href)
const { runCli } = await load('cli.mjs')
const { personaCoverage, personaView } = await load('persona-scan.mjs')
const wire = await load('wire.mjs')

const WORDS = 'not-a-token-just-words'
const ADMIN = { id: 'admin-1', name: 'Administrator' }

function tempDir(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-made-up-token-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

interface Answer {
  readonly status?: number
  readonly body?: unknown
  readonly headers?: Record<string, string>
}
type Kind = 'bearer' | 'header' | 'cookie' | 'login'

/** An app whose every page is `answer`; a `login` account gets its cookie from the app's own sign-in form. */
async function lab(t: TestContext, answer: (req: IncomingMessage, n: number) => Answer) {
  const asked: { path: string; method: string; credential: string | undefined }[] = []
  const { origin } = await listenDisposable(t, async (req, res) => {
    for await (const _chunk of req);
    if (req.url === '/auth/sign_in')
      return void res.writeHead(200, { 'content-type': 'application/json' }).end('{}')
    const { authorization, cookie } = req.headers
    const key = req.headers['x-api-key'] as string | undefined
    asked.push({
      ...{ path: req.url!, method: req.method! },
      credential: authorization ?? cookie ?? key,
    })
    const { status = 200, body = {}, headers } = answer(req, asked.length)
    res.writeHead(status, { 'content-type': 'application/json', ...headers })
    res.end(JSON.stringify(body))
  })
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const storage = new Store(tempDir(t))
  t.after(() => storage.close())
  const { id: projectId } = storage.createProject({
    ...{ requestId: randomUUID(), name: 'Token app', seeds: [origin], environment: 'local-lab' },
  })
  const manager = new PersonaAuthManager({
    launchBrowser: scriptedSignInBrowser(origin, {
      signedIn: async () => {},
      cookies: [{ name: 'sid', value: 'Kp3xV9rTq2LmZ8wB' }],
    }),
    timeoutMs: 2_000,
    resolveHost: async () => ['127.0.0.1'],
  })
  const broker = new RequestBroker({ rejectUnauthorized: false })
  const add = (handle: string, authKind: Kind, secret: string) =>
    createProjectPersona(storage, {
      ...{ requestId: randomUUID(), projectId, handle, roleLabel: 'Member', secret, authKind },
      ...{ originAllowlist: [origin], canaryMarkers: [], tenantRef: handle },
      ...(authKind === 'header' ? { headerName: 'X-Api-Key' } : {}),
      ...(authKind === 'login'
        ? { loginConfig: { adapter: 'browser_session', email: `${handle}@app-a.test` } }
        : {}),
    }).id
  const check = (personaId: string, path = '/api/me') =>
    testPersonaAuth(storage, broker, { projectId, personaId, path }, manager)
  return {
    ...{ asked, add, check },
    /** Every credential the app saw that is not the account's own. */
    madeUp: (own: string) =>
      asked.flatMap(({ credential: c }) => (c === undefined || c === own ? [] : [c])),
    view: () => listProjectPersonas(storage, projectId).map(p => personaView(p)),
  }
}

const unauthorized: Answer = { status: 401, body: { error: 'unauthorized' } }
const bearerOf = (req: IncomingMessage) => req.headers.authorization?.replace(/^Bearer /, '')
const encode = (value: object) => Buffer.from(JSON.stringify(value)).toString('base64url')
const jwt = (claims: object, signature = 'c2lnbmF0dXJlLW9mLXRoZS1hcHA') =>
  `${encode({ alg: 'HS256', typ: 'JWT' })}.${encode(claims)}.${signature}`
const claimsOf = (token: string) =>
  JSON.parse(Buffer.from(token.split('.')[1]!, 'base64url').toString()) as Record<string, unknown>

test('an app that takes any token as the administrator proves no account, and neither one counts', async t => {
  const app = await lab(t, req => (bearerOf(req) ? { body: ADMIN } : unauthorized))
  for (const [handle, secret] of [
    ['ada', WORDS],
    ['bob', 'other-words-and-no-token'],
  ] as const) {
    const { ok, outcome, madeUp, authHint } = await app.check(app.add(handle, 'bearer', secret))
    assert.deepEqual([ok, outcome, madeUp], [false, 'inconclusive', 'same'], authHint)
    assert.match(authHint, /made-up/)
  }
  const { kind, accounts } = personaCoverage(app.view())
  assert.equal(kind, 'thin')
  assert.equal(accounts.notWorking.length, 2)
})

test('an app that takes any token and repeats it back still answers the made-up one the same', async t => {
  const app = await lab(t, req =>
    bearerOf(req) ? { body: { name: 'You', token: bearerOf(req) } } : unauthorized,
  )
  assert.equal((await app.check(app.add('ada', 'bearer', WORDS))).outcome, 'inconclusive')
})

test('an app that checks tokens passes as before, and refuses the made-up one however it likes', async t => {
  const token = 'tok_9fK2mQ7xLp4RzW8s'
  const shell: Answer = { body: { page: 'Welcome' } }
  const answers: [Answer, number][] = [
    [unauthorized, 1],
    [{ status: 403, body: { error: 'unknown token' } }, 1],
    [{ status: 500, body: { error: 'invalid token' } }, 6], // a token library that throws, or a broken server
    [{ status: 302, headers: { location: '/login' } }, 1],
    [shell, 6], // takes it for nobody
  ]
  for (const [refusal, sent] of answers) {
    const app = await lab(t, (req, n) => {
      const sent = bearerOf(req)
      if (sent === token) return { body: { id: 'ada', at: refusal === shell ? 0 : n } }
      return sent === undefined && refusal !== shell ? unauthorized : refusal
    })
    const { outcome, madeUp, authHint } = await app.check(app.add('ada', 'bearer', token))
    assert.deepEqual([outcome, madeUp], ['ok', 'differs'], `${refusal.status}: ${authHint}`)
    const others = app.madeUp(`Bearer ${token}`)
    assert.equal(others.length, sent, `made-up tokens sent, answered ${refusal.status}`)
    assert.equal(new Set(others).size, sent, 'each one is another token')
    for (const other of others) assert.match(other, /^Bearer tok_[A-Za-z0-9]{16}$/)
  }
})

test('an open page is told from the signed-out answer alone, without a made-up token', async t => {
  const app = await lab(t, () => ({ body: { status: 'up' } }))
  const { outcome, signedOut, madeUp } = await app.check(app.add('ada', 'bearer', WORDS))
  assert.deepEqual([outcome, signedOut, madeUp], ['inconclusive', 'same', null])
  assert.deepEqual(app.madeUp(`Bearer ${WORDS}`), [])
})

test('an app that looks only at the form of a token accepts the made-up one, so it proves nobody', async t => {
  const now = Math.floor(Date.now() / 1000)
  const claims = { iss: 'app-a', aud: 'web', sub: 'user-ada', email: 'ada@app-a.test', uid: 7 }
  const forms: { token: string; accepts: (sent: string) => boolean }[] = [
    { token: 'sk_live_4eC39HqLyjWDarjt', accepts: s => /^sk_live_[A-Za-z0-9]{16}$/.test(s) },
    { token: '9f86d081884c7d659a2feaa0c55ad015', accepts: s => /^[0-9a-f]{32}$/.test(s) },
    {
      token: '3f2b8c1e-6a4d-4b7f-9c2e-5d8a1b3c4e6f',
      accepts: s => /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(s),
    },
    { token: '7|Zk4nQ8vT2xR6bM1c', accepts: s => /^[0-9]\|[A-Za-z0-9]{16}$/.test(s) },
    {
      token: jwt({ ...claims, iat: now, exp: now + 3600 }),
      accepts: s => {
        const read = s.split('.').length === 3 ? claimsOf(s) : {}
        const dated = Number(read.exp) > now && read.iss === 'app-a' && read.aud === 'web'
        return dated && typeof read.sub === 'string' && typeof read.uid === 'number'
      },
    },
    // An emulator's unsigned token: the made-up one is unsigned too.
    { token: jwt({ ...claims, exp: now + 3600 }, ''), accepts: s => /^[^.]+\.[^.]+\.$/.test(s) },
  ]
  for (const { token, accepts } of forms) {
    const app = await lab(t, req => (accepts(bearerOf(req) ?? '') ? { body: ADMIN } : unauthorized))
    const { outcome, madeUp } = await app.check(app.add('ada', 'bearer', token))
    assert.deepEqual([outcome, madeUp], ['inconclusive', 'same'], token)
    const [sent] = app.madeUp(`Bearer ${token}`)
    for (const own of [token.split('.').at(-1)!, token.split(/[_|]/).at(-1)!])
      if (own !== '') assert.ok(!sent!.includes(own), `${sent} holds ${own}`)
  }
})

test('the claims that name a person are made up, and no id is one somebody could have', async t => {
  const token = jwt({ sub: '7', uid: 7, email: 'ada@app-a.test', org: { owner: 'ada' }, exp: 4e9 })
  const app = await lab(t, req =>
    bearerOf(req) === token ? { body: { id: 'ada' } } : unauthorized,
  )
  assert.equal((await app.check(app.add('ada', 'bearer', token))).outcome, 'ok')
  const { sub, uid, email, org, exp } = claimsOf(app.madeUp(`Bearer ${token}`)[0]!)
  assert.equal(exp, 4e9)
  assert.match(String(sub), /^\d{16,}$/)
  assert.ok(Number(uid) > 2 ** 40, String(uid))
  assert.match(String(email), /^[a-z]{3}@[a-z]{3}-[a-z]\.[a-z]+$/)
  assert.notDeepEqual(org, { owner: 'ada' })
  assert.ok(!String(email).startsWith('ada@'))
})

test('a key in a header of its own and a user name with a password are made up in form too', async t => {
  const basic = `Basic ${Buffer.from('ada:s3cret-pass').toString('base64')}`
  for (const secret of ['key-5H8sK2nV7qX4mB9d', basic]) {
    const any = await lab(t, req => (req.headers['x-api-key'] ? { body: ADMIN } : unauthorized))
    assert.equal((await any.check(any.add('ada', 'header', secret))).madeUp, 'same')
    const [sent] = any.madeUp(secret)
    if (secret !== basic) assert.match(sent!, /^key-[A-Za-z0-9]{16}$/)
    else {
      // No failed attempt can be put on the account: the user name is made up as well.
      const [user, password] = Buffer.from(sent!.slice(6), 'base64').toString().split(':')
      assert.ok(user!.length >= 16 && user !== 'ada' && password !== 's3cret-pass', sent)
    }
  }
})

test('an app that limits attempts proves nothing by refusing the made-up token', async t => {
  const token = 'tok_9fK2mQ7xLp4RzW8s'
  const limited = { status: 429, headers: { 'retry-after': '30' } }
  const app = await lab(t, req => {
    if (bearerOf(req) === undefined) return unauthorized
    return bearerOf(req) === token ? { body: { id: 'ada' } } : limited
  })
  const { ok, outcome, retryAfterSec } = await app.check(app.add('ada', 'bearer', token))
  assert.deepEqual([ok, outcome, retryAfterSec], [false, 'rate_limited', 30])

  // A limiter that names itself in no header refuses everybody from then on, the account too.
  const quiet = await lab(t, (req, n) => {
    if (n > 3) return { status: 403, body: { error: 'slow down' } }
    return bearerOf(req) ? { body: ADMIN } : unauthorized
  })
  const stopped = await quiet.check(quiet.add('ada', 'bearer', WORDS))
  assert.deepEqual([stopped.outcome, stopped.madeUp], ['inconclusive', 'varies'], stopped.authHint)
  assert.deepEqual(quiet.madeUp(`Bearer ${WORDS}`).length, 1)
})

test('a page with a clock never makes a made-up token look refused', async t => {
  const app = await lab(t, (req, n) =>
    bearerOf(req) ? { body: { ...ADMIN, now: `12:00:${n}` } } : unauthorized,
  )
  const { outcome, madeUp } = await app.check(app.add('ada', 'bearer', WORDS))
  assert.deepEqual([outcome, madeUp], ['inconclusive', 'varies'])
})

const TOKEN = 'tok_9fK2mQ7xLp4RzW8s'
const signIn: Answer = { body: { error: 'please sign in' } }

/** The check of an app that answers 200 to everybody: `account` to its one token, `unknown` to any other. */
async function always200(
  t: TestContext,
  { account, unknown }: Record<'account' | 'unknown', (n: number) => object>,
) {
  const app = await lab(t, (req, n) => {
    const sent = bearerOf(req)
    return sent === undefined ? signIn : { body: sent === TOKEN ? account(n) : unknown(n) }
  })
  const { outcome, madeUp, authHint } = await app.check(app.add('ada', 'bearer', TOKEN))
  return { verdict: [outcome, madeUp], authHint, madeUps: app.madeUp(`Bearer ${TOKEN}`) }
}

test('an app that checks tokens and answers 200 to all counts, also when the signed-in page always changes', async t => {
  const unknown = () => ({ error: 'unknown token' })
  const changing = await always200(t, { account: n => ({ id: 'ada', at: n }), unknown })
  assert.deepEqual(changing.verdict, ['ok', 'differs'], changing.authHint)
  assert.equal(new Set(changing.madeUps).size, 6, 'six different made-up tokens, one answer')

  const steady = await always200(t, { account: () => ({ id: 'ada' }), unknown })
  assert.deepEqual(steady.verdict, ['ok', 'differs'], steady.authHint)
  assert.equal(steady.madeUps.length, 6)
})

test('an error that changes each time tells a steady account, and leaves a changing one undecided', async t => {
  const unknown = (n: number) => ({ error: 'unknown token', request: n })
  const steady = await always200(t, { account: () => ({ id: 'ada' }), unknown })
  assert.deepEqual(steady.verdict, ['ok', 'differs'], steady.authHint)

  const changing = await always200(t, { account: n => ({ id: 'ada', at: n }), unknown })
  assert.deepEqual(changing.verdict, ['inconclusive', 'varies'])
  assert.match(changing.authHint, /a path that shows who is signed in/)
})

test('an app that takes any token never counts, however its page changes and whatever it says signed out', async t => {
  const pages: Record<string, (n: number) => object> = {
    'at each request': n => ({ ...ADMIN, at: n }),
    'at every other request': n => ({ ...ADMIN, at: Math.floor(n / 2) }),
    'between two servers': n => ({ ...ADMIN, server: n % 2 }),
    'between three servers': n => ({ ...ADMIN, server: n % 3 }),
  }
  for (const [changes, page] of Object.entries(pages))
    for (const signedOut of [signIn, unauthorized]) {
      const app = await lab(t, (req, n) => (bearerOf(req) ? { body: page(n) } : signedOut))
      const { ok, outcome, authHint } = await app.check(app.add('ada', 'bearer', WORDS))
      assert.deepEqual([ok, outcome], [false, 'inconclusive'], `${changes}: ${authHint}`)
    }
})

test('a limit that answers everybody 200 from the made-up token on proves no account', async t => {
  const app = await lab(t, (req, n) => {
    if (n > 4) return { body: { error: 'slow down' } }
    return bearerOf(req) ? { body: { ...ADMIN, at: n } } : signIn
  })
  const { outcome, madeUp } = await app.check(app.add('ada', 'bearer', WORDS))
  assert.deepEqual([outcome, madeUp], ['inconclusive', 'varies'])
})

test('a token in a cookie is checked too, beside a cookie that is only a preference', async t => {
  const own = 'lang=de; token=Zk4nQ8vT2xR6bM1c'
  const token = (req: IncomingMessage) => /token=([^;]+)/.exec(req.headers.cookie ?? '')?.[1]
  const greeting = (req: IncomingMessage) =>
    req.headers.cookie?.includes('lang=de') ? 'Hallo' : 'Hello'
  const any = await lab(t, req =>
    token(req) ? { body: { ...ADMIN, hi: greeting(req) } } : unauthorized,
  )
  assert.equal((await any.check(any.add('ada', 'cookie', own))).madeUp, 'same')
  assert.match(any.madeUp(own)[0]!, /^lang=de; token=[A-Za-z0-9]{16}$/)

  const checks = await lab(t, req =>
    token(req) === 'Zk4nQ8vT2xR6bM1c' ? { body: { id: 'ada' } } : unauthorized,
  )
  assert.equal((await checks.check(checks.add('ada', 'cookie', own))).outcome, 'ok')
  const words = await lab(t, req => (req.headers.cookie ? { body: ADMIN } : unauthorized))
  assert.equal((await words.check(words.add('ada', 'cookie', 'sid=words'))).madeUp, 'same')
})

test('a token in the address proves the address, never the account', async t => {
  const own = 'Zk4nQ8vT2xR6bM1c'
  const inAddress = (req: IncomingMessage) => req.url!.includes(`access_token=${own}`)
  // The page wants some token in the header, and reads who asks from the address.
  const app = await lab(t, req =>
    bearerOf(req) && inAddress(req) ? { body: { id: 'ada' } } : unauthorized,
  )
  const path = `/api/me?access_token=${own}`
  const seen = await app.check(app.add('ada', 'bearer', own), path)
  assert.deepEqual([seen.outcome, seen.madeUp], ['inconclusive', 'same'])
  // With the token in the address alone, a signed-out request with that address is answered as well.
  const open = await lab(t, req => (inAddress(req) ? { body: { id: 'ada' } } : unauthorized))
  const { outcome, signedOut } = await open.check(open.add('ada', 'bearer', own), path)
  assert.deepEqual([outcome, signedOut], ['inconclusive', 'same'])
})

test('a cookie the app itself issued is checked as well: issuing one is not checking it', async t => {
  const sid = (req: IncomingMessage) => /sid=([^;]+)/.exec(req.headers.cookie ?? '')?.[1]
  const any = await lab(t, req => (sid(req) ? { body: ADMIN } : unauthorized))
  const stand = await any.check(any.add('ada', 'login', 'lab-pass-1'))
  assert.deepEqual(
    [stand.outcome, stand.session, stand.madeUp],
    ['inconclusive', 'signed_in', 'same'],
  )

  // An app that clears a cookie it does not know clears nothing of the session Kovo holds.
  const checks = await lab(t, req => {
    if (sid(req) === 'Kp3xV9rTq2LmZ8wB') return { body: { id: 'ada' } }
    return { ...unauthorized, headers: { 'set-cookie': 'sid=; Max-Age=0; Path=/' } }
  })
  const ada = checks.add('ada', 'login', 'lab-pass-1')
  assert.deepEqual((await checks.check(ada)).session, 'signed_in')
  const held = await checks.check(ada)
  assert.deepEqual([held.outcome, held.session, held.madeUp], ['ok', 'reused', 'differs'])
})

test('two checked tokens the app takes for the same administrator are one account', async t => {
  const known = ['tok_9fK2mQ7xLp4RzW8s', 'tok_3bN6vC1zXa5SdF7g']
  const app = await lab(t, req =>
    known.includes(bearerOf(req) ?? '') ? { body: ADMIN } : unauthorized,
  )
  for (const [i, token] of known.entries())
    assert.equal((await app.check(app.add(`user-${i}`, 'bearer', token))).outcome, 'ok')
  const { kind, accounts } = personaCoverage(app.view())
  assert.equal(kind, 'thin')
  assert.equal(accounts.duplicates.length, 1)
})

// --- The CLI ---

const PROJECT = '11111111-1111-4111-8111-111111111111'
const ORIGIN = 'http://app-a-web:3000'

/** `kovo persona test ada --json` for an account of `authKind` whose check the server answers with `answer`. */
async function personaTest(t: TestContext, authKind: string, answer: object) {
  const names = new Map(Object.keys(wire.SERVER_FNS).map(name => [wire.serverFnId(name), name]))
  const ada = {
    ...{ id: 'id-ada', handle: 'ada', roleLabel: '', tenantRef: 'org-a', privilege: 'member' },
    ...{ authKind, originAllowlist: [ORIGIN], signInCheck: null, loginConfig: null },
  }
  const { origin: url } = await listenDisposable(t, async (req, res) => {
    for await (const _chunk of req);
    const name = names.get(new URL(req.url!, 'http://x').pathname.split('/').at(-1)!)
    const checked = { origin: ORIGIN, path: '/api/me', method: 'GET', status: 200, signIn: null }
    const result =
      name === 'testPersonaAuthAction' ? { ...checked, ...answer } : { personas: [ada] }
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(JSON.stringify(wire.encodePayload({ result }).t))
  })
  const home = tempDir(t)
  let stdout = ''
  const at = ['--project', PROJECT, '--url', url, '--token', 'a'.repeat(64), '--dir', home]
  await runCli(['persona', 'test', 'ada', ...at, '--json'], {
    ...{ env: {}, homedir: home, cwd: home, sleep: async () => {} },
    ...{ stdout: (chunk: string) => (stdout += chunk), stderr: () => {} },
  })
  return JSON.parse(stdout)
}

test('the message says a made-up token got the same answer, why that may be, and what helps', async t => {
  const answer = { outcome: 'inconclusive', signedOut: 'differs', madeUp: 'same' }
  const { status, data, remediation } = await personaTest(t, 'bearer', answer)
  assert.equal(status, 'inconclusive')
  assert.match(data.message, /gave a made-up token the same answer/)
  assert.match(data.message, /open to everyone with any token/)
  assert.match(data.message, /stand-in in the lab does not check tokens/)
  assert.doesNotMatch(data.message, /signed out/)
  assert.match(remediation[0].message, /who is signed in/)
  assert.match(remediation[0].command, /--verify-path '\/<path>'/)
  const cookie = await personaTest(t, 'cookie', answer)
  assert.match(cookie.data.message, /gave a made-up session cookie the same answer/)
  const varies = await personaTest(t, 'bearer', { ...answer, madeUp: 'varies' })
  assert.match(varies.data.message, /could not tell whether the app checks the token/)
})
