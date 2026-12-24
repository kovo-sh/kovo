/**
 * Redaction needles of the headers a browser sign-in was issued (real loopback app, real vault files):
 *   - a qualified session header is a primary needle whatever its length or padding, also beside a junk cookie, and stays
 *     one after every later sign-in replaced its value; the tenant selector beside it is never one;
 *   - a value no sign-in qualified, also one only recorded by a failed sign-in or an older session file, is a needle by
 *     its shape alone, never at the primary tier;
 *   - a sign-in never changes another persona's session file.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { recordIssuedHeaders } from '../src/server/boundary/custody/vault-browser-session.ts'
import {
  readLegacyIssuedHeaderNeedles,
  readVerifiedSessionFile,
} from '../src/server/boundary/custody/vault-credential-files.ts'
import { looksLikeCookieHeaderString } from '../src/server/boundary/custody/vault-secret-needles.ts'
import {
  buildPersonaHeader,
  createProjectPersona,
  type MintedPersonaSession,
  personaSecrets,
  resolveRunPersonas,
  writePersonaSessionFile,
} from '../src/server/boundary/custody/vault.ts'
import { Store } from '../src/server/store.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { PEER_EMAIL, signInPeer } from './helpers/peer-sign-in.ts'
import { scriptedSignInBrowser, type PageScript } from './helpers/scripted-sign-in-browser.ts'
import { withEnv } from './helpers/with-env.ts'

const EMAIL = 'ada@app-a.test'
const PASSWORD = 'issued-needle-pass-51c9'
const ORG = 'org-7f3a'
const PEER_TOKEN = 'Bq8Tn4Wc6Hs1Kd3V'

/** An app that answers `ada`'s sign-ins with `tokens` in turn; its API reads only `x-app-sid`. */
async function app(t: TestContext, tokens: readonly string[]) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  let signIns = 0
  const { origin } = await listenDisposable(t, async (req, res) => {
    let raw = ''
    for await (const chunk of req) raw += String(chunk)
    const reply = (status: number, body: unknown) =>
      res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
    if (req.method === 'POST') {
      const peer = (JSON.parse(raw) as { email: string }).email === PEER_EMAIL
      return void reply(200, {
        token: peer ? PEER_TOKEN : tokens[signIns++],
        org: peer ? 'org-9c1e' : ORG,
      })
    }
    const sid = String(req.headers['x-app-sid'])
    if (sid === PEER_TOKEN) return void reply(200, { email: PEER_EMAIL })
    reply(tokens.includes(sid) ? 200 : 401, tokens.includes(sid) ? { email: EMAIL } : {})
  })
  const page: PageScript = {
    signedIn: (send, { body }) => {
      const { token, org } = JSON.parse(body) as { token: string; org: string }
      return send('GET', '/api/me', { 'x-app-sid': token, 'x-org-id': org })
    },
    cookies: [{ name: 'locale', value: 'en' }],
  }
  const dir = mkdtempSync(join(tmpdir(), 'kovo-issued-needles-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const storage = new Store(dir)
  t.after(() => storage.close())
  const { id: projectId } = storage.createProject({
    ...{ requestId: randomUUID(), name: 'Issued needles', seeds: [origin] },
    environment: 'local-lab',
  })
  const { id } = createProjectPersona(storage, {
    ...{ requestId: randomUUID(), projectId, handle: 'ada', roleLabel: 'Member' },
    ...{ originAllowlist: [origin], authKind: 'login', secret: PASSWORD, canaryMarkers: [] },
    loginConfig: { adapter: 'browser_session', email: EMAIL },
  })
  const manager = new PersonaAuthManager({
    ...{ launchBrowser: scriptedSignInBrowser(origin, page), timeoutMs: 2_000 },
    resolveHost: async () => ['127.0.0.1'],
  })
  const resolve = (handle: string) => {
    const { id: personaId } = storage.session
      .listProjectPersonas(projectId)
      .find(row => row.handle === handle)!
    return resolveRunPersonas(storage, projectId, [personaId])
  }
  return {
    origin,
    signIn: () => manager.authenticatePersona(storage, projectId, id),
    signInPeer: () =>
      signInPeer({ storage, projectId, origin, password: PASSWORD, signedIn: page.signedIn }),
    header: () => buildPersonaHeader(resolve('ada').get('ada')!, origin),
    sessionPath: (handle = 'ada') => resolve(handle).get(handle)!.sessionPath!,
    needles: () => personaSecrets(resolve('ada')).map(({ value }) => value),
  }
}

const cookieSession = (extra: Partial<MintedPersonaSession> = {}): MintedPersonaSession => ({
  headerType: 'cookie',
  value: 'locale=en',
  adapterUsed: 'browser_session',
  ...extra,
})

test('short and base64 session tokens beside a junk cookie stay needles across sign-ins', async t => {
  const tokens = ['s_19', 'Q2xhZGFiblY4cQ==', 's_21']
  const lab = await app(t, tokens)
  await lab.signInPeer()
  for (const [index, token] of tokens.entries()) {
    await lab.signIn()
    assert.deepEqual(lab.header(), { Cookie: 'locale=en', 'x-app-sid': token })
    const { session } = readVerifiedSessionFile(lab.sessionPath())!
    assert.deepEqual(session.headerCustody, {
      minted: { [lab.origin]: ['x-app-sid'] },
      companions: {},
      retired: tokens.slice(0, index).reverse(),
    })
    const needles = lab.needles()
    for (const seen of tokens.slice(0, index + 1)) assert.ok(needles.includes(seen), seen)
    assert.ok(!needles.includes(ORG), 'the selector beside a qualified token is no secret')
  }
  // A refresh that qualifies nothing keeps every earlier token.
  writePersonaSessionFile(lab.sessionPath(), cookieSession())
  for (const token of tokens) assert.ok(lab.needles().includes(token), token)
})

test('a token left unproven is a needle, and a selector stops being one once the token is qualified', async t => {
  const [first, second] = ['Sx7Lm2Rz9Wb4YcQv', 'Tk1qVx7Lm2Rz9Wb4']
  const lab = await app(t, [first!, second!])
  await lab.signIn()
  assert.deepEqual(lab.header(), { Cookie: 'locale=en' }, 'no other account yet')
  assert.ok(lab.needles().includes(first!))
  assert.ok(lab.needles().includes(ORG), 'nothing tells it from a token yet')
  await lab.signInPeer()
  const peerFile = readFileSync(lab.sessionPath('bea'), 'utf8')
  await lab.signIn()
  const needles = lab.needles()
  assert.ok(needles.includes(first!) && needles.includes(second!))
  assert.ok(!needles.includes(ORG))
  assert.equal(readFileSync(lab.sessionPath('bea'), 'utf8'), peerFile, 'byte-identical')
})

test('recorded values without a session are heuristic needles, and survive the next session', async t => {
  const lab = await app(t, [])
  const path = lab.sessionPath()
  const issued = { 'x-session': 'Q2xhZGFiblY4cQ==', 'x-org-id': 'acme' }
  recordIssuedHeaders(path, { [lab.origin]: issued })
  assert.equal(readVerifiedSessionFile(path), null)
  assert.deepEqual(readLegacyIssuedHeaderNeedles(path), Object.values(issued))
  assert.ok(lab.needles().includes('Q2xhZGFiblY4cQ=='))
  assert.ok(!lab.needles().includes('acme'), 'never the primary tier, which takes four characters')

  const written = writePersonaSessionFile(path, cookieSession())
  assert.equal(
    written.headerCustody,
    undefined,
    'an unqualified value is never retired as a credential',
  )
  assert.ok(lab.needles().includes('Q2xhZGFiblY4cQ=='))
  assert.ok(!lab.needles().includes('acme'))
})

test('values of a failed sign-in are needles beside a held session that qualified that header', async t => {
  const lab = await app(t, [])
  const path = lab.sessionPath()
  const minted = { [lab.origin]: ['X-App-Sid'] }
  writePersonaSessionFile(
    path,
    cookieSession({
      bundle: { v: 2, attachments: [{ origin: lab.origin, headers: { 'x-app-sid': 's_19' } }] },
      headerCustody: { minted, companions: { [lab.origin]: { 'x-org-id': ORG } }, retired: [] },
    }),
  )
  recordIssuedHeaders(path, { [lab.origin]: { 'x-app-sid': 'Tk1qVx7Lm2Rz9Wb4' } })
  const needles = lab.needles()
  assert.ok(needles.includes('s_19') && needles.includes('Tk1qVx7Lm2Rz9Wb4'))
  assert.ok(!needles.includes(ORG), 'a companion is no secret')
})

test('a session file with malformed header custody fails closed', async t => {
  const lab = await app(t, [])
  const path = lab.sessionPath()
  const custody = { minted: {}, companions: {}, retired: [], extra: 1 }
  writeFileSync(path, JSON.stringify({ ...cookieSession(), headerCustody: custody }), {
    mode: 0o600,
  })
  assert.throws(() => readVerifiedSessionFile(path), /Invalid persona session header custody/)
})

test('trailing base64 padding is not a cookie pair', () => {
  for (const token of ['Q2xhZGFiblY4cQ==', 'c2Vzc2lvbi10b2tlbjE='])
    assert.equal(looksLikeCookieHeaderString(token), false, token)
  for (const cookie of ['sid=abc', 'sid=YWJjZA==', 'sid=abc; theme=', 'a=; b='])
    assert.equal(looksLikeCookieHeaderString(cookie), true, cookie)
})
