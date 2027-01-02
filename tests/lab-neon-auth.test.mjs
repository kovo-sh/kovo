// @linux-only: two cases need Docker
/**
 * The lab's own Neon Auth (`packages/cli/assets/lab-neon/`): its settings, its pinned packages, and, with
 * `KOVO_REQUIRE_DOCKER_TESTS=1`, what it answers to Neon's own libraries on a real Postgres. The packages, those of the server and
 * Neon's libraries (`fixtures/lab-neon-client/`), are in the test's image only. `helpers/lab-neon-questions.mjs` asks; the
 * answers are here. Containers run hardened, and without a network beside Postgres.
 */
import assert from 'node:assert/strict'
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { certificateOf } from '../packages/cli/assets/lab-sign-in/certificate.mjs'
import { numberOf, parseSettings } from '../packages/cli/assets/lab-neon/settings.mjs'
import { GATE_IMAGE } from '../packages/cli/src/node-image.mjs'
import { engineRun, hardened, PG, probeEngines, scratchDir } from './helpers/container-engines.ts'
import { newKey } from './helpers/lab-firebase-rig.mjs'
import { docker, needsDocker } from './helpers/real-emulate.mjs'

const ROOT = join(import.meta.dirname, '..')
const INSTALL = join(ROOT, 'packages', 'cli', 'assets', 'lab-neon-install')
const CLIENT = join(ROOT, 'tests', 'fixtures', 'lab-neon-client')

const HOST = 'ep-app-a.neonauth.app-a.test'
const ada = { email: 'ada@app-a.test', name: 'Ada', password: 'password-of-ada', role: 'admin' }
const ben = { email: 'ben@app-a.test', name: 'Ben', password: 'password-of-ben' }
const cleo = {
  email: 'cleo@app-a.test',
  name: 'Cleo',
  password: 'password-of-cleo',
  emailVerified: true,
}
const north = {
  name: 'North',
  slug: 'north',
  members: [
    { email: ada.email, role: 'owner' },
    { email: ben.email, role: 'member' },
  ],
}
const south = { name: 'South', slug: 'south', members: [{ email: cleo.email, role: 'owner' }] }
/** @param {object} [changes] */
const given = changes => ({
  origin: `https://${HOST}`,
  listen: { host: '0.0.0.0', port: 443, certFile: '/tls/cert.pem', keyFile: '/tls/key.pem' },
  postgresPort: 6432,
  database: {
    host: '127.0.0.1',
    port: 5432,
    database: 'postgres',
    user: 'postgres',
    password: 'su_pw',
  },
  smtp: { host: 'mock-smtp', port: 2525 },
  appOrigins: ['https://app-a.test'],
  trustedOrigins: ['https://*.preview.app-a.test'],
  confirmAddress: false,
  accounts: [ada, ben, cleo],
  organizations: [north, south],
  ...changes,
})

test('numbers follow from address and name, are the same in every lab, and may be given', () => {
  const { accounts, organizations } = parseSettings(given())
  assert.equal(accounts[0].id, '73af33af-d7c1-5c93-b32e-ad7aa76697c3')
  assert.equal(organizations[0].id, numberOf('organization', 'North'))
  const numbers = [...accounts, ...organizations].map(({ id }) => id)
  assert.equal(new Set(numbers).size, 5)
  assert.notEqual(numberOf('user', 'North'), numberOf('organization', 'North'))

  const id = '7f0c5a34-6f0e-4b0f-9a43-1f5f3b1c2d10'
  const again = parseSettings(
    given({ accounts: [{ ...ada, id }, { ...ben, email: 'Ben@App-A.test' }, cleo] }),
  ).accounts
  assert.equal(again[0].id, id)
  assert.deepEqual([again[1].id, again[1].email], [accounts[1].id, ben.email])
})

test('what the settings leave out is as at Neon: an ordinary user with an unconfirmed address', () => {
  const [, plain] = parseSettings(given()).accounts
  assert.deepEqual([plain.role, plain.emailVerified], ['user', false])
  // Where a password needs a confirmed address, only an account that says so is without one.
  const without = { ...ben, emailVerified: false }
  const { accounts } = parseSettings(
    given({ confirmAddress: true, accounts: [ada, without, cleo] }),
  )
  assert.deepEqual(
    accounts.map(({ emailVerified }) => emailVerified),
    [true, false, true],
  )
})

test('an unknown name or a wrong value stops the start, and the message never has the value', () => {
  const secret = 'a-secret-value'
  /** @type {[object, RegExp][]} */
  const wrong = [
    [{ plugins: [] }, /no "plugins"/],
    [{ accounts: [{ ...ada, passwort: secret }] }, /no "accounts\[0\]\.passwort"/],
    [
      { accounts: [{ ...ada, password: [secret] }] },
      /"accounts\[0\]\.password" is missing or not valid/,
    ],
    [{ accounts: [{ ...ada, id: '7' }], organizations: [] }, /"accounts\[0\]\.id"/],
    [{ accounts: undefined }, /"accounts" is missing/],
    [{ origin: `http://${HOST}` }, /"origin"/],
    [{ origin: `https://${HOST}/neondb/auth` }, /"origin"/],
    [{ trustedOrigins: ['https://my-app-*.app-a.test'] }, /"trustedOrigins\[0\]"/],
    [{ trustedOrigins: ['*'] }, /"trustedOrigins\[0\]"/],
    [{ database: { ...given().database, password: [secret] } }, /"database\.password"/],
    [
      { accounts: [ada, ben, cleo, { ...ada, email: 'ADA@app-a.test' }] },
      /the account "ada@app-a.test" twice/,
    ],
    [{ organizations: [north, { ...south, name: 'North' }] }, /organization number .* twice/],
    [
      { organizations: [{ ...north, members: [{ email: 'x@app-a.test', role: 'owner' }] }] },
      /has no account/,
    ],
  ]
  for (const [changes, message] of wrong)
    assert.throws(
      () => parseSettings(given(changes)),
      error => {
        assert.match(error.message, message)
        return !error.message.includes(secret)
      },
    )
})

test('every package is pinned exactly and comes from npm with its SHA-512', () => {
  for (const [dir, wanted] of [
    [INSTALL, ['better-auth', 'kysely', 'pg', 'ws']],
    [CLIENT, ['@neon/auth', '@neondatabase/auth']],
  ]) {
    const read = name => JSON.parse(readFileSync(join(dir, name), 'utf8'))
    const { dependencies } = read('package.json')
    const { '': root, ...packages } = read('package-lock.json').packages
    assert.deepEqual(Object.keys(dependencies), wanted)
    assert.deepEqual(root.dependencies, dependencies)
    for (const [name, version] of Object.entries(dependencies))
      assert.equal(packages[`node_modules/${name}`].version, version)
    for (const [path, { resolved, integrity }] of Object.entries(packages)) {
      assert.ok(resolved.startsWith('https://registry.npmjs.org/'), path)
      assert.match(integrity, /^sha512-[A-Za-z0-9+/]{86}==$/, path)
    }
  }
})

/** What each question must be answered with, through each of the two libraries. */
const EXPECTED = {
  1: {
    action: ada.email,
    app: ['__Secure-neon-auth.local.session_data', '__Secure-neon-auth.session_token'],
    status: 200,
    cookies: [['__Secure-neon-auth.session_token', 'HttpOnly', 'SameSite=None', 'Secure']],
  },
  2: {
    wrongPassword: '401 INVALID_EMAIL_OR_PASSWORD',
    unknownAddress: '401 INVALID_EMAIL_OR_PASSWORD',
  },
  3: '422 USER_ALREADY_EXISTS_USE_ANOTHER_EMAIL',
  4: {
    signIn: ['403 MISSING_OR_NULL_ORIGIN'],
    signInWithCode: ['403 MISSING_OR_NULL_ORIGIN'],
    signOut: ['403 MISSING_OR_NULL_ORIGIN'],
    signUp: ['400 MISSING_ORIGIN'],
    nullOrigin: '403 MISSING_OR_NULL_ORIGIN',
    stillSignedIn: true,
  },
  5: {
    foreign: '403 INVALID_ORIGIN',
    looksLikeOurs: '403 INVALID_ORIGIN',
    foreignSignOut: '403 INVALID_ORIGIN',
    foreignCode: '403 INVALID_ORIGIN',
    localhost: 'ok',
    listed: 'ok',
  },
  6: {
    'https://elsewhere.test/': '403 INVALID_CALLBACK_URL',
    '//elsewhere.test/': '403 INVALID_CALLBACK_URL',
    'http://localhost:4321@elsewhere.test/': '403 INVALID_CALLBACK_URL',
    '/dashboard': '200 /dashboard',
  },
  7: {
    right: '200 a session',
    madeUp: '200 null',
    unsigned: '200 null',
    otherToken: '200 null',
    otherSignature: '200 null',
  },
  8: '200 null',
  9: { withCopy: true, withoutCopy: null, seconds: 300 },
  10: {
    alg: 'EdDSA',
    seconds: 900,
    iss: `https://${HOST}`,
    aud: `https://${HOST}`,
    role: 'authenticated',
    subjectIsUser: true,
    imageOfUser: 'https://app-a.test/me.png',
    // Those of the example in Neon's document, and no other.
    names: [
      ...['aud', 'banExpires', 'banReason', 'banned', 'createdAt', 'email', 'emailVerified', 'exp'],
      ...['iat', 'id', 'iss', 'name', 'role', 'sub', 'updatedAt'],
    ],
  },
  11: {
    keysWithItsKid: 1,
    privateParts: 0,
    right: 'ok',
    altered: 'ERR_JWS_SIGNATURE_VERIFICATION_FAILED',
    alteredSignature: 'ERR_JWS_SIGNATURE_VERIFICATION_FAILED',
    expired: 'ERR_JWT_EXPIRED',
    foreign: 'ERR_JWS_SIGNATURE_VERIFICATION_FAILED',
  },
  12: { before: false, sameId: true, active: { id: 'its id', slug: 'north', role: 'member' } },
  13: { next: 'admin', old: 'member', oldStillVerifies: 'ok' },
  14: { active: true, role: 'owner' },
  15: { has: 10, oneMore: '403 YOU_HAVE_REACHED_THE_MAXIMUM_NUMBER_OF_ORGANIZATIONS' },
  16: '403 YOU_ARE_NOT_ALLOWED_TO_UPDATE_THIS_ORGANIZATION',
  17: {
    full: '403 USER_IS_NOT_A_MEMBER_OF_THE_ORGANIZATION',
    members: '403 YOU_ARE_NOT_A_MEMBER_OF_THIS_ORGANIZATION',
    setActive: '403 USER_IS_NOT_A_MEMBER_OF_THE_ORGANIZATION',
  },
  18: '403 YOU_ARE_NOT_THE_RECIPIENT_OF_THE_INVITATION',
  19: {
    list: '403 YOU_ARE_NOT_ALLOWED_TO_LIST_USERS',
    setRole: '403 YOU_ARE_NOT_ALLOWED_TO_CHANGE_USERS_ROLE',
    administrator: 'ok',
  },
  20: {
    answer: 'ok',
    role: 'user',
    emailVerified: false,
    hasPlan: false,
    ownId: true,
    administrator: '403 YOU_ARE_NOT_ALLOWED_TO_LIST_USERS',
  },
  27: {
    mailedTo: cleo.email,
    digits: 6,
    once: 'ok',
    twice: '400 INVALID_OTP',
    misses: ['400 INVALID_OTP', '400 INVALID_OTP', '400 INVALID_OTP'],
    rightAfterThem: '403 TOO_MANY_ATTEMPTS',
    seconds: 300,
    late: '400 OTP_EXPIRED',
  },
  newPasswordByCode: {
    mailedToIt: true,
    wrong: '400 INVALID_OTP',
    right: 'ok',
    again: '400 INVALID_OTP',
    old: '401 INVALID_EMAIL_OR_PASSWORD',
    new: 'ok',
  },
  newPasswordByLink: {
    mailedToIt: true,
    leadsTo:
      'https://app-a.test/api/auth/reset-password/its token?callbackURL=%2Fauth%2Freset-password',
    opened: '302 /auth/reset-password?token=its token',
    seconds: 3600,
    right: 'ok',
    again: '400 INVALID_TOKEN',
    openedAgain: '302 /auth/reset-password?error=INVALID_TOKEN',
    unknown: 'ok',
    old: '401 INVALID_EMAIL_OR_PASSWORD',
    new: 'ok',
    foreign: '403 INVALID_ORIGIN',
    foreignPage: '403 INVALID_REDIRECT_URL',
    foreignOriginInLink: false,
  },
}

/** The app's route follows a redirect itself with a library before `@neondatabase/auth` 0.8.1-beta, and finds no page of the app at Neon. */
const OLDER = {
  newPasswordByLink: {
    ...EXPECTED.newPasswordByLink,
    ...{ opened: '404 nowhere', openedAgain: '404 nowhere' },
  },
}

/** The same, with `confirmAddress`. */
const CONFIRMING = {
  confirmed: 'ok',
  notConfirmed: '403 EMAIL_NOT_VERIFIED',
  mailedToIt: true,
  signUp: { emailVerified: false, noSession: true },
  signIn: { said: '403 EMAIL_NOT_VERIFIED', noSession: true },
  wrongPassword: '401 INVALID_EMAIL_OR_PASSWORD',
  again: 'ok',
  mailedTo: true,
  older: '400 INVALID_OTP',
  wrong: '400 INVALID_OTP',
  right: 'ok',
  signedIn: true,
  twice: '400 INVALID_OTP',
  then: 'ok',
}

/** The server's packages where Node finds them from `/srv/packages/cli/assets/lab-neon/`, and Neon's libraries apart from them. */
const DOCKERFILE = [
  `FROM ${GATE_IMAGE}`,
  'RUN mkdir -p /srv /opt/client && chown node:node /srv /opt/client',
  'USER node',
  'COPY --chown=node:node lab-neon-install/ /srv/',
  'COPY --chown=node:node client/ /opt/client/',
  'RUN for dir in /srv /opt/client; do cd "$dir" && npm ci --ignore-scripts --no-audit --no-fund; done',
  '',
].join('\n')

function buildImage(t) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-lab-neon-image-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  cpSync(INSTALL, join(dir, 'lab-neon-install'), { recursive: true })
  cpSync(CLIENT, join(dir, 'client'), { recursive: true })
  writeFileSync(join(dir, 'Dockerfile'), DOCKERFILE)
  return docker('build', '-q', dir)
}

test(
  "Neon's libraries get Neon's answers, and a second start changes nothing",
  needsDocker,
  async t => {
    const image = await buildImage(t)
    const run = engineRun(t, probeEngines()[0])
    const postgres = await run.startDb(PG, 'pg', { mounts: ['--add-host', `${HOST}:127.0.0.1`] })

    const dir = scratchDir(t, 'lab-neon-')
    const key = newKey()
    writeFileSync(join(dir, 'cert.pem'), certificateOf(key, HOST))
    writeFileSync(join(dir, 'key.pem'), key.export({ type: 'pkcs8', format: 'pem' }))
    const listen = {
      host: '127.0.0.1',
      port: 8443,
      certFile: '/lab/cert.pem',
      keyFile: '/lab/key.pem',
    }
    const { smtp: _, ...settings } = parseSettings(
      given({ origin: `https://${HOST}:8443`, listen }),
    )
    writeFileSync(join(dir, 'settings.json'), JSON.stringify(settings))

    const SECRET = 'the-secret-of-this-test-lab-only'
    /** The arguments that run a program of this repository beside Postgres. @param {string} secret @param {string[]} program */
    const beside = (secret, ...program) => [
      ...['run', '--rm', '--init', '--read-only', '--tmpfs', '/tmp', ...run.labels],
      ...hardened(`${process.getuid?.()}:${process.getgid?.()}`, `container:${postgres}`),
      ...['packages/cli/assets', 'scripts', 'tests'].flatMap(path => [
        '--volume',
        `${join(ROOT, path)}:/srv/${path}:ro`,
      ]),
      ...['--volume', `${dir}:/lab:ro`],
      ...['--env', `KOVO_NEON_AUTH_SECRET=${secret}`, '--env', 'NODE_EXTRA_CA_CERTS=/lab/cert.pem'],
      ...['--', image, 'node', ...program],
    ]
    /** @param {'ask' | 'confirm' | 'start'} what */
    const questions = async what => {
      const script = '/srv/tests/helpers/lab-neon-questions.mjs'
      const out = await run.must(beside(SECRET, script, '/lab/settings.json', what))
      return JSON.parse(out.trim().split('\n').at(-1))
    }
    const dump = async () => {
      const text = await run.must([
        'exec',
        postgres,
        'pg_dump',
        '--username=postgres',
        '--schema=neon_auth',
        'postgres',
      ])
      // Newer releases put a random word around each dump.
      return text.replace(/^\\(un)?restrict .*$/gm, '')
    }

    const first = await questions('ask')
    const ORIGIN = settings.origin
    for (const [library, answers] of Object.entries(first.answers))
      for (const [number, answer] of Object.entries({
        ...EXPECTED,
        ...(library === '@neondatabase/auth' && OLDER),
      }))
        await t.test(`${library}, question ${number}`, () => {
          const expected =
            number === '10'
              ? { .../** @type {object} */ (answer), iss: ORIGIN, aud: ORIGIN }
              : answer
          assert.deepEqual(answers[number], expected)
        })

    const confirming = await questions('confirm')
    for (const [library, answers] of Object.entries(confirming.answers))
      await t.test(`${library}, a password needs a confirmed address`, () => {
        assert.deepEqual(answers, CONFIRMING)
      })

    await t.test('calls that are no part of it get 404', () => {
      assert.deepEqual(Object.keys(first.notServed), ['404'], JSON.stringify(first.notServed))
    })

    await t.test(
      'every answer of Neon Auth has a number, the log has one line for each, and no secret',
      () => {
        const lines = first.log.filter(line => line.startsWith('lab-neon request='))
        assert.equal(new Set(first.requestIds).size, first.requestIds.length)
        const idOf = (/** @type {string} */ line) => /request=(\S+)/.exec(line)?.[1]
        // The older library shows only the last answer of the two when it follows a redirect.
        const followed = lines.filter(line => !first.requestIds.includes(idOf(line)))
        const toTheLink = 'method=GET path="/neondb/auth/reset-password/..." status=302'
        assert.deepEqual(
          followed.map(line => line.replace(/^.*(?=method=)/, '')),
          [toTheLink, toTheLink],
        )
        assert.deepEqual(
          lines
            .filter(line => !followed.includes(line))
            .map(idOf)
            .sort(),
          [...first.requestIds].sort(),
        )
        for (const line of lines)
          assert.match(
            line,
            /^lab-neon request=kovo-lab-\d+ method=[A-Z]+ path="[^"?]*" status=\d{3}$/,
          )
        assert.ok(
          lines.some(line =>
            line.endsWith('method=POST path="/neondb/auth/delete-user" status=404'),
          ),
        )
        assert.deepEqual(
          first.log.filter(line => !lines.includes(line)),
          [
            `lab-neon ready at ${ORIGIN}/neondb/auth`,
            // Better Auth's own word on a call that Neon's document names.
            '[Deprecation] The "/forget-password/email-otp" endpoint is deprecated. Please use "/email-otp/request-password-reset" ' +
              'instead. This endpoint will be removed in the next major version.',
          ],
        )
        assert.ok(first.secrets > 50)
        assert.deepEqual([first.leaked, confirming.leaked], [0, 0])
        assert.deepEqual([first.mailsLeft, confirming.mailsLeft], [0, 0])
      },
    )

    await t.test(
      'the accounts have the numbers of the settings, and the numbers are of the type uuid',
      async () => {
        const query = sql => run.query(postgres, { db: 'postgres' }, sql)
        const rows = (await query('SELECT id, email FROM neon_auth."user"')).split('\n')
        for (const { id, email } of settings.accounts)
          assert.ok(rows.includes(`${id}|${email}`), email)
        const slugs = (await query('SELECT id, slug FROM neon_auth.organization')).split('\n')
        for (const { id, slug } of settings.organizations)
          assert.ok(slugs.includes(`${id}|${slug}`), slug)
        const others = `SELECT table_name FROM information_schema.columns
      WHERE table_schema = 'neon_auth' AND column_name IN ('id', 'userId', 'organizationId') AND data_type <> 'uuid'`
        assert.equal(await query(others), '')
      },
    )

    await t.test('a start that cannot work ends with one line that says why', async () => {
      const smtp = given().smtp
      const database = { ...settings.database, database: 'nowhere' }
      const files = {
        'complete.json': { ...settings, smtp },
        'unknown-name.json': { ...settings, smtp, google: {} },
        'no-database.json': { ...settings, smtp, database },
      }
      for (const [name, content] of Object.entries(files))
        writeFileSync(join(dir, name), JSON.stringify(content))
      /** @type {[string, string, string][]} */
      const cases = [
        ['', 'complete.json', 'KOVO_NEON_AUTH_SECRET is not set'],
        [SECRET, 'unknown-name.json', 'the settings have no "google"'],
        [SECRET, 'no-database.json', '3D000 database "nowhere" does not exist'],
      ]
      for (const [secret, name, why] of cases) {
        const server = '/srv/packages/cli/assets/lab-neon/server.mjs'
        const { code, stdout, stderr } = await run.raw(beside(secret, server, `/lab/${name}`))
        assert.deepEqual([code, stdout, stderr], [1, `lab-neon did not start: ${why}\n`, ''])
      }
    })

    await t.test('a second start changes nothing', async () => {
      const before = await dump()
      assert.ok(before.includes('CREATE TABLE neon_auth.organization'))
      assert.deepEqual((await questions('start')).health, { status: 'ok' })
      assert.equal(await dump(), before)
    })
  },
)
