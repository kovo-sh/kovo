/**
 * Account coverage counts only accounts that sign in, and each account once (hermetic: the CLI's leaf module, and
 * `kovo persona add|test` against a fake server function table):
 *   - an account never tested, or whose last test was not `ok`, is listed with the command that tests it;
 *   - two accounts with one credential, or one user id on the checked page, are the same account;
 *   - `--verify-path` is stored for cookie, bearer and header accounts, and usage examples match the kind.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'
import { withCause } from './helpers/sign-in-cause.ts'

const ROOT = resolve(import.meta.dirname, '..')
const load = name => import(pathToFileURL(join(ROOT, 'packages', 'cli', 'src', name)).href)
const { personaCoverage, personaView } = await load('persona-scan.mjs')
const { describeSignInObservation, parseSignInObservation, signInObservationFix } = await load(
  'persona-sign-in-observed.mjs',
)
const { cmdPersonaAdd } = await load('persona.mjs')
const { createContext } = await load('util.mjs')
const wire = await load('wire.mjs')

const PROJECT = '11111111-1111-4111-8111-111111111111'
const ORIGIN = 'http://app-a-web:3000'
const ok = (...accountKeys) => ({ outcome: 'ok', path: '/api/me', checkedAt: 1, accountKeys })
const failed = outcome => ({ outcome, path: '/', checkedAt: 1, accountKeys: [] })
const account = (handle, tenantRef, privilege, signInCheck, over = {}) =>
  personaView({
    id: `id-${handle}`,
    handle,
    roleLabel: handle,
    tenantRef,
    privilege,
    authKind: 'login',
    loginConfig: { adapter: 'browser_session', email: `${handle}@app-a.test` },
    originAllowlist: [ORIGIN],
    signInCheck,
    ...over,
  })
const token = (handle, tenantRef, signInCheck) =>
  account(handle, tenantRef, null, signInCheck, { authKind: 'header', loginConfig: null })

test('three login accounts with zero working sign-ins cover nothing and name the command of each', () => {
  const coverage = personaCoverage(
    [
      account('ada', 'org-a', 'admin', failed('failed')),
      account('alice', 'org-a', 'member', null),
      account('bob', 'org-b', 'member', failed('rejected')),
    ],
    PROJECT,
  )
  assert.equal(coverage.kind, 'thin')
  assert.deepEqual(coverage.pairs, [])
  assert.deepEqual(coverage.missing, ['cross_tenant', 'privilege'])
  const command = handle => `kovo persona test ${handle} --project ${PROJECT}`
  assert.deepEqual(coverage.accounts.notWorking, [
    { handle: 'ada', state: 'failing', outcome: 'failed', command: command('ada') },
    { handle: 'alice', state: 'untested', outcome: null, command: command('alice') },
    { handle: 'bob', state: 'failing', outcome: 'rejected', command: command('bob') },
  ])
  assert.match(coverage.hint, /^Not counted, .*: ada, alice, bob\./)
  assert.doesNotMatch(coverage.hint, /Add a test account/, 'the accounts exist: they must sign in')
})

test('a failing admin takes its privilege pair with it, and the pair comes back once it signs in', () => {
  const set = check => [
    account('ada', 'org-a', 'admin', check),
    account('alice', 'org-a', 'member', ok()),
    account('bob', 'org-b', 'member', ok()),
  ]
  const thin = personaCoverage(set(failed('expired')))
  assert.deepEqual([thin.kind, thin.pairs, thin.missing], ['thin', ['cross_tenant'], ['privilege']])
  const covered = personaCoverage(set(ok()))
  assert.deepEqual([covered.kind, covered.pairs], ['covered', ['cross_tenant', 'privilege']])
  assert.equal(covered.hint, '')
})

test('an untested account in another tenant is pending, never "not applicable"', () => {
  const coverage = personaCoverage([
    account('ada', 'org-a', 'admin', ok()),
    account('alice', 'org-a', 'member', ok()),
    account('bob', 'org-b', 'member', null),
  ])
  assert.deepEqual([coverage.kind, coverage.missing], ['thin', ['cross_tenant']])
})

test('one credential, or one user id on the checked page, is one account', () => {
  const sameToken = personaCoverage([
    token('api-a', 'org-a', ok('credential:c1')),
    token('api-b', 'org-b', ok('credential:c1')),
  ])
  assert.equal(sameToken.kind, 'thin')
  assert.deepEqual(sameToken.accounts.duplicates, [['api-a', 'api-b']])
  assert.match(
    sameToken.hint,
    /api-a and api-b sign in as the same account \(the same credential\)/,
  )
  const sameUser = personaCoverage([
    token('api-a', 'org-a', ok('credential:c1', 'user:u1')),
    account('ada', 'org-b', null, ok('credential:c2', 'user:u1')),
  ])
  assert.deepEqual(sameUser.accounts.duplicates, [['api-a', 'ada']])
  assert.match(sameUser.hint, /the same user id on the checked page/)
  const distinct = personaCoverage([
    token('api-a', 'org-a', ok('credential:c1', 'user:u1')),
    token('api-b', 'org-b', ok('credential:c2', 'user:u2')),
  ])
  assert.equal(distinct.kind, 'covered')
  assert.deepEqual(distinct.accounts, { duplicates: [], unconfirmed: [], notWorking: [] })
})

test('of two handles for one account the working one counts', () => {
  const coverage = personaCoverage([
    account('ada', 'org-a', null, failed('rejected')),
    account('ada-token', 'org-a', null, ok(), {
      loginConfig: { adapter: 'json', email: 'ada@app-a.test' },
    }),
    account('bob', 'org-b', null, ok()),
  ])
  assert.deepEqual([coverage.kind, coverage.pairs], ['covered', ['cross_tenant']])
})

test('a request Kovo refused owns the fix, unless the app answered an error', () => {
  const refused = {
    step: 'open_sign_in',
    url: `${ORIGIN}/login`,
    httpStatus: 200,
    inputs: { identifier: false, password: false, oneTimeCode: false, ssoLink: false },
    errorResponses: [],
    blockedRequests: [
      {
        method: null,
        resourceType: 'script',
        url: `${ORIGIN}/app.js`,
        code: 'scope_denied',
        reason: 'denied',
        needed: true,
        refusedBy: 'kovo',
        overHttps: false,
        ledNowhere: false,
      },
    ],
  }
  const sent = withCause(refused)
  const observation = parseSignInObservation(sent)
  assert.deepEqual(observation, {
    ...sent,
    ...{ pageLoad: null, providerControl: null, notRunning: null, forms: null },
  })
  assert.match(describeSignInObservation(observation, 'refer'), /stopped opening the sign-in page/)
  const newer = { kind: 'available', what: 'Kovo v9.9.9', command: 'kovo upgrade' }
  const [fix] = signInObservationFix(observation, ['ada'], PROJECT, newer)
  assert.match(fix.text, /^Kovo itself refused .*do not change --login-url or the secret/)
  assert.equal(fix.command, 'kovo upgrade')
  const answered = parseSignInObservation(
    withCause({
      ...refused,
      errorResponses: [
        { responder: 'app', method: 'POST', url: null, status: 401, codes: [], message: null },
      ],
    }),
  )
  assert.match(signInObservationFix(answered, ['ada'], PROJECT)[0].text, /HTTP 401 is the app's/)
  const image = { ...refused.blockedRequests[0], resourceType: 'image', needed: false }
  const cosmetic = parseSignInObservation(withCause({ ...refused, blockedRequests: [image] }))
  assert.match(signInObservationFix(cosmetic, ['ada'], PROJECT)[0].text, /--login-url/)
  // A server that predates the field sends none.
  const { blockedRequests: _old, ...older } = refused
  assert.deepEqual(parseSignInObservation(older).blockedRequests, [])
  // Its message says why; this CLI chooses no cause of its own.
  assert.equal(parseSignInObservation(older).cause, null)
  assert.equal(signInObservationFix(parseSignInObservation(older), ['ada'], PROJECT, null), null)
})

/** The two server functions `persona add` needs; every registered persona is kept. */
async function fakeKovo(t) {
  const names = new Map(Object.keys(wire.SERVER_FNS).map(name => [wire.serverFnId(name), name]))
  const registered = []
  const server = createServer((req, res) => {
    const chunks = []
    req.on('data', chunk => chunks.push(chunk))
    req.on('end', () => {
      const name = names.get(new URL(req.url ?? '/', 'http://x').pathname.split('/').at(-1) ?? '')
      if (name === 'registerPersona') {
        const { data } = wire.decodePayload(JSON.parse(Buffer.concat(chunks).toString('utf8')))
        registered.push({ id: `id-${data.handle}`, ...data })
      }
      const result =
        name === 'registerPersona'
          ? { id: registered.at(-1).id, handle: registered.at(-1).handle }
          : { assets: [{ origin: ORIGIN, thirdParty: false }], personas: registered }
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify(wire.encodePayload({ result }).t))
    })
  })
  await new Promise(done => server.listen(0, '127.0.0.1', done))
  t.after(() => {
    server.closeAllConnections()
    return new Promise(done => server.close(done))
  })
  return { url: `http://127.0.0.1:${server.address().port}`, registered }
}

async function addAccount(t, flags) {
  const fake = await fakeKovo(t)
  const home = mkdtempSync(join(tmpdir(), 'kovo-verify-path-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  let stdout = ''
  const ctx = createContext({
    env: {},
    homedir: home,
    cwd: home,
    stdout: text => (stdout += text),
    stderr: () => {},
  })
  const io = {
    readStdin: async () => ({ kind: 'text', text: 'made-up-lab-token' }),
    prompt: async () => ({ kind: 'no_tty' }),
    fetch,
  }
  const code = await cmdPersonaAdd(
    ctx,
    {
      dir: home,
      url: fake.url,
      token: 'a'.repeat(64),
      project: PROJECT,
      json: true,
      handle: 'api',
      ...flags,
    },
    [],
    io,
  )
  return { code, env: JSON.parse(stdout), registered: fake.registered }
}

for (const [kind, extra] of [
  ['header', { 'header-name': 'X-Api-Key' }],
  ['bearer', {}],
  ['cookie', {}],
]) {
  test(`--verify-path is stored for a ${kind} account`, async t => {
    const flags = { kind, ...extra, 'verify-path': '/api/me', 'secret-stdin': true }
    const { code, env, registered } = await addAccount(t, flags)
    assert.equal(code, 0, JSON.stringify(env))
    assert.equal(registered[0].verifyPath, '/api/me')
    assert.equal(registered[0].loginConfig, undefined)
  })
}

test('a usage error shows an example of the kind being added', async t => {
  const noHeaderName = await addAccount(t, { kind: 'header', 'secret-stdin': true })
  assert.equal(noHeaderName.code, 8)
  const shown = JSON.stringify(noHeaderName.env)
  assert.match(shown, /--kind header --header-name X-Api-Key --verify-path/)
  assert.doesNotMatch(shown, /--kind login --email/)
  const badPath = await addAccount(t, { kind: 'bearer', 'verify-path': 'https://x.test/me' })
  assert.equal(badPath.code, 8)
  assert.match(JSON.stringify(badPath.env), /--verify-path must be a path on the app/)
  assert.match(JSON.stringify(badPath.env), /--kind bearer --verify-path/)
})
