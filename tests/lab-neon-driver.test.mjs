// @linux-only: one case needs Docker
/**
 * Neon's own database driver in a lab (`packages/cli/assets/lab-neon/{sql-over-http,socket}.mjs`): what the front takes and refuses,
 * the `neon` block without `auth`, the check at every boot, and, with `KOVO_REQUIRE_DOCKER_TESTS=1`, what the unchanged driver, Drizzle
 * and Prisma's adapter get from a real Postgres through it. Their packages (`fixtures/lab-neon-driver-client/`) are in the test's
 * image only. `helpers/lab-neon-driver-questions.mjs` asks; the answers are here. `lab-neon-docker.test.ts` has the boot of a lab.
 */
import assert from 'node:assert/strict'
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { checkDriver } from '../packages/cli/assets/lab-neon/check.mjs'
import {
  DATABASE_HOST,
  parseSettings,
  SQL_HOST,
} from '../packages/cli/assets/lab-neon/settings.mjs'
import {
  connectionShortage,
  readCall,
  Refused,
} from '../packages/cli/assets/lab-neon/sql-over-http.mjs'
import { createLabCa, issueLeaf } from '../packages/cli/src/lab-ca.mjs'
import {
  checkServicesLab,
  makeServiceKeys,
  readSignInServices,
  serviceReports,
  withServiceRoutes,
} from '../packages/cli/src/lab-sign-in-services.mjs'
import { GATE_IMAGE } from '../packages/cli/src/node-image.mjs'
import { engineRun, hardened, PG, probeEngines, scratchDir } from './helpers/container-engines.ts'
import { docker, needsDocker } from './helpers/real-emulate.mjs'

const ROOT = join(import.meta.dirname, '..')
const INSTALL = join(ROOT, 'packages', 'cli', 'assets', 'lab-neon-install')
const CLIENT = join(ROOT, 'tests', 'fixtures', 'lab-neon-driver-client')

const PASSWORD = 'p@ss/w%rd'
const DATABASE = { host: 'db', port: 5433, database: 'app', user: 'app', password: PASSWORD }
const ADDRESS = `postgresql://app:${encodeURIComponent(PASSWORD)}@${DATABASE_HOST}/app`
/** The headers of the driver, with some changed; `undefined` takes one out. */
const headers = (changes = {}) => ({
  'neon-connection-string': `${ADDRESS}?sslmode=require&application_name=x`,
  'neon-raw-text-output': 'true',
  'neon-array-mode': 'true',
  ...changes,
})
const ONE = { query: 'select $1', params: ['x'] }
const call = (changes, body = ONE) => readCall(headers(changes), JSON.stringify(body), DATABASE)

test('a query goes to the database of the lab, with the login that the app sent', () => {
  assert.deepEqual(call(), { kind: 'one', login: DATABASE, query: ONE })
  const other = `postgresql://reader:other@${DATABASE_HOST.toUpperCase()}:6543/app`
  assert.deepEqual(call({ 'neon-connection-string': other }).login, {
    ...DATABASE,
    user: 'reader',
    password: 'other',
  })
})

test("a list of queries starts a transaction with the driver's three settings", () => {
  const begin = changes => call(changes, { queries: [ONE] }).begin
  assert.equal(begin(), 'begin')
  assert.equal(
    begin({ 'neon-batch-isolation-level': 'RepeatableRead' }),
    'begin isolation level repeatable read',
  )
  const all = {
    'neon-batch-isolation-level': 'Serializable',
    'neon-batch-read-only': 'true',
    'neon-batch-deferrable': 'true',
  }
  assert.equal(begin(all), 'begin isolation level serializable read only deferrable')
  assert.equal(
    begin({ 'neon-batch-read-only': 'false', 'neon-batch-deferrable': 'false' }),
    'begin',
  )
  assert.deepEqual(call({}, { queries: [] }).queries, [])
})

test('what the driver never sends is refused, and the words repeat nothing of it', () => {
  const to = address => ({ 'neon-connection-string': address })
  const secret = 'a-secret-value'
  for (const [changes, body, says] of [
    [
      to(ADDRESS.replace(DATABASE_HOST, `ep-${secret}.us-east-1.aws.neon.tech`)),
      ONE,
      /database is at ep-kovo-lab/,
    ],
    [to(ADDRESS.replace(DATABASE_HOST, 'db')), ONE, /and nowhere else/],
    [to(ADDRESS.replace(/app$/, secret)), ONE, /has one database/],
    [
      to(`postgresql://${secret}@${DATABASE_HOST}/app`),
      ONE,
      /needs user, password, host and database/,
    ],
    [to(`mysql://app:${secret}@${DATABASE_HOST}/app`), ONE, /needs user, password/],
    [to(undefined), ONE, /needs user, password/],
    [{ authorization: `Bearer ${secret}` }, ONE, /no `authToken`/],
    [{ 'neon-raw-text-output': undefined }, ONE, /rows as arrays of texts only/],
    [{ 'neon-array-mode': 'false' }, ONE, /rows as arrays of texts only/],
    [
      { 'neon-batch-isolation-level': `Serializable; ${secret}` },
      { queries: [ONE] },
      /no such isolation level/,
    ],
    [{ 'neon-batch-isolation-level': 'toString' }, { queries: [ONE] }, /no such isolation level/],
    [
      { 'neon-batch-read-only': secret },
      { queries: [ONE] },
      /neon-batch-read-only is true or false/,
    ],
    [{}, { query: secret }, /not what Neon's driver sends/],
    [{}, { query: 'select $1', params: [{ a: secret }] }, /not what Neon's driver sends/],
    [{}, { queries: [ONE, secret] }, /not what Neon's driver sends/],
    [{}, null, /not what Neon's driver sends/],
  ])
    assert.throws(
      () => call(changes, body),
      error => {
        assert.ok(error instanceof Refused, error.stack)
        assert.match(error.message, says)
        return !error.message.includes(secret)
      },
    )
  assert.throws(() => readCall(headers(), `{"${secret}`, DATABASE), /^Error: the body is no JSON$/)
})

test('a full database is one line in the log each time it begins, whichever way the queries come', () => {
  const lines = []
  const shortage = connectionShortage(line => lines.push(line))
  const refused = (began, code = '53300') => shortage.refused(code, began)
  assert.equal(refused(shortage.now(), '28P01'), false)
  assert.deepEqual(lines, [])

  const burst = shortage.now()
  for (let n = 0; n < 300; n++) {
    assert.equal(refused(burst), true)
    shortage.waits()
  }
  // Connections end and are taken again while others wait.
  for (let n = 0; n < 300; n++) {
    shortage.ended()
    refused(shortage.now())
    shortage.waitsNoMore()
  }
  assert.equal(lines.length, 1)
  assert.match(lines[0], /no connection free.* `command: postgres -c max_connections=300`$/)

  // A pool over WebSockets: some logins of the same moment are refused only after a connection has ended.
  shortage.ended()
  const pool = shortage.now()
  refused(pool)
  shortage.ended()
  refused(pool)
  assert.equal(lines.length, 2)
  refused(shortage.now())
  assert.equal(lines.length, 3)
})

/** `.kovo/lab.json` of an app that has the driver, and Neon Auth only with `auth`. */
function labWith(t, neon, more = {}) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-neon-driver-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  mkdirSync(join(repo, '.kovo'))
  const block = { database: 'postgres://app:lab-db-pw@db:5432/app', ...neon }
  writeFileSync(join(repo, '.kovo', 'lab.json'), JSON.stringify({ neon: block, ...more }))
  return repo
}

test('the block without `auth` gives the driver its two hosts, and nothing of Neon Auth', t => {
  const repo = labWith(t, {})
  const { services, kind } = readSignInServices(repo)
  assert.equal(kind, 'read')
  makeServiceKeys(repo, services)
  assert.throws(() => readFileSync(join(repo, '.kovo', '.env')), /ENOENT/)
  const [{ entry, on }] = services
  assert.deepEqual(entry.accounts(repo), { kind: 'accounts', accounts: [] })
  const routes = withServiceRoutes(services, [])
  assert.deepEqual(
    routes.map(({ host, composeService }) => [host, composeService]),
    [SQL_HOST, DATABASE_HOST].map(host => [host, 'kovo-neon']),
  )
  // The server says of a lab with this vendor that it runs Better Auth.
  assert.ok(routes.every(({ vendor }) => vendor !== 'neon'))
  const listen = { host: '0.0.0.0', port: 443, certFile: 'cert', keyFile: 'key' }
  const settings = entry.settings(on, { appOrigins: ['http://app'], listen })
  assert.deepEqual(parseSettings(settings), {
    origin: null,
    listen,
    database: { host: 'db', port: 5432, database: 'app', user: 'app', password: 'lab-db-pw' },
  })
  assert.throws(() => parseSettings({ ...settings, accounts: [] }), /no "accounts"/)
  const healthcheck = { test: ['CMD', 'pg_isready'] }
  const model = { services: { db: { healthcheck }, app: { depends_on: { db: {} } } } }
  assert.deepEqual(entry.container(on, model).service.environment, {})
  assert.deepEqual(checkServicesLab(services, model), { kind: 'fine' })
  const [{ note, untested }] = serviceReports(services, [], 'plain')
  assert.match(note, /^Neon's database driver: .*postgresql:\/\/<user>:<password>@ep-kovo-lab\./)
  assert.ok(!/Better Auth|lab-db-pw/.test(note))
  assert.ok(!untested.some(what => /sign-in|driver'?s? own/.test(what)))

  const signsIn = readSignInServices(labWith(t, { auth: {} })).services
  assert.deepEqual(
    withServiceRoutes(signsIn, []).map(({ host, vendor }) => [host, vendor]),
    [
      ['ep-kovo-lab.neonauth.us-east-1.aws.neon.tech', 'neon'],
      [SQL_HOST, 'neon-database'],
      [DATABASE_HOST, 'neon-database'],
    ],
  )
})

test('Kovo refuses a database that takes every password, and a host that would also be the real one', t => {
  const { services } = readSignInServices(labWith(t, {}))
  const db = {
    healthcheck: { test: ['CMD', 'pg_isready'] },
    environment: { POSTGRES_HOST_AUTH_METHOD: 'trust' },
  }
  const fit = checkServicesLab(services, { services: { db } })
  assert.match(fit.hint, /^db takes every password/)
  for (const host of [SQL_HOST, DATABASE_HOST]) {
    const { reason } = readSignInServices(
      labWith(t, {}, { externalServices: [{ name: 'Neon', host, mode: 'test' }] }),
    )
    assert.ok(reason.includes(`answers for ${host}, which externalServices also lists`), reason)
  }
})

test('the check asks each way with the right and with a wrong password, and one wrong answer fails it', async () => {
  const reply = (status, body) => ({ status, headers: {}, text: JSON.stringify(body), body })
  const answer = password =>
    password === PASSWORD ? reply(200, { rows: [['kovo']] }) : reply(400, { code: '28P01' })
  const checked = async (n, wrong) => {
    let asked = 0
    const next = password => (asked++ === n ? wrong : answer(password))
    const ask = async ({ host, method, path, headers, body }) => {
      assert.deepEqual([host, method, path], [SQL_HOST, 'POST', '/sql'])
      return next(readCall(headers, body, DATABASE).login.password)
    }
    const report = await checkDriver({
      database: DATABASE,
      ask,
      askSocket: async password => next(password),
    })
    return { report, asked }
  }
  const { report, asked } = await checked(-1)
  assert.deepEqual(
    report.checks.map(({ tried, result }) => [tried, result]),
    [
      ['a wrong database password over HTTPS', 'refused'],
      ['a wrong database password over a WebSocket', 'refused'],
    ],
  )
  assert.equal(asked, 4)
  const answers = [reply(200, { rows: [['other']] }), reply(400, { code: '3D000' }), reply(0, null)]
  for (let n = 0; n < asked; n++)
    for (const wrong of answers) {
      const { report } = await checked(n, wrong)
      const passes =
        report.kind === 'asked' && report.checks.every(({ result }) => result === 'refused')
      assert.ok(!passes, `question ${n}: ${JSON.stringify(report)}`)
    }
})

test("the driver's packages are pinned exactly and come from npm with their SHA-512", () => {
  const read = name => JSON.parse(readFileSync(join(CLIENT, name), 'utf8'))
  const { '': root, ...packages } = read('package-lock.json').packages
  assert.deepEqual(root.dependencies, read('package.json').dependencies)
  for (const [path, { resolved, integrity }] of Object.entries(packages)) {
    assert.ok(resolved.startsWith('https://registry.npmjs.org/'), path)
    assert.match(integrity, /^sha512-[A-Za-z0-9+/]{86}==$/, path)
  }
  // Drizzle Kit takes `pg` when it is there, and this test is about the other one.
  assert.equal(packages['node_modules/pg'], undefined)
})

const HTTP_REFUSED = 'Kovo refused this query: '
const WAYS = ['http', 'socket']
/** What each question must be answered with, through each version of the driver. */
const EXPECTED = {
  21: Object.fromEntries(WAYS.map(way => [way, { asked: 22, other: [] }])),
  22: {
    ...Object.fromEntries(WAYS.map(way => [way, { code: '42P01', sameAsPg: true }])),
    name: 'NeonDbError',
  },
  24: {
    second: '42P01',
    afterFailure: [],
    whole: [[{ word: 'a' }], [{ word: 'b' }]],
    kept: ['a', 'b'],
    empty: [],
    settings: [
      'read committed off off',
      'read uncommitted off off',
      'read committed off off',
      'repeatable read on off',
      'serializable on on',
    ],
    writeInReadOnly: '25006',
    deferred: '23505',
  },
  25: { inside: [{ word: 'taken back' }], kept: [] },
  26: {
    elsewhere: {
      message: `${HTTP_REFUSED}the lab's database is at ${DATABASE_HOST} and nowhere else`,
    },
    otherProject: `${HTTP_REFUSED}the lab's database is at ${DATABASE_HOST} and nowhere else`,
    otherDatabase: `${HTTP_REFUSED}the lab has one database, the one in \`neon.database\` of .kovo/lab.json`,
    otherDatabaseBySocket: {
      message:
        'Kovo refused this connection: the lab has one database, the one in `neon.database` of .kovo/lab.json',
      severity: 'FATAL',
      code: '08004',
    },
    dialled: 0,
  },
  drizzle: Object.fromEntries(
    WAYS.map(way => [way, { asPg: true, written: true, missing: '42P01' }]),
  ),
  withoutAddress: null,
  authToken: `${HTTP_REFUSED}the lab has no \`authToken\`, only the user and password of its database`,
  twoInOne: '42601',
  passwordWhenAsked: [{ is: 'in' }],
  olderLogin: [[{ is: 'old' }], [{ is: 'old' }]],
  manyAtOnce: true,
  closed: {
    before: 1,
    byApp: '0 left after the app closed',
    aborted: '0 left after the app gave up',
    kept: [],
  },
}

/** The server's packages where Node finds them from `/srv/packages/cli/assets/lab-neon/`, and the app's apart from them. */
const DOCKERFILE = [
  `FROM ${GATE_IMAGE}`,
  'RUN mkdir -p /srv /opt/client && chown node:node /srv /opt/client',
  'USER node',
  'COPY --chown=node:node server/ /srv/',
  'COPY --chown=node:node client/ /opt/client/',
  'RUN for dir in /srv /opt/client; do cd "$dir" && npm ci --ignore-scripts --no-audit --no-fund; done',
  '',
].join('\n')

function buildImage(t) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-lab-neon-driver-image-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  cpSync(INSTALL, join(dir, 'server'), { recursive: true })
  cpSync(CLIENT, join(dir, 'client'), { recursive: true })
  writeFileSync(join(dir, 'Dockerfile'), DOCKERFILE)
  return docker('build', '-q', dir)
}

test(
  "Neon's driver, Drizzle and Prisma's adapter get from the lab's Postgres what `pg` gets",
  needsDocker,
  async t => {
    const image = await buildImage(t)
    const run = engineRun(t, probeEngines()[0])
    // `md5` takes the current login and the older one, each from who has it. The image itself lets everybody in on 127.0.0.1.
    const asks = { ...PG, env: ['POSTGRES_PASSWORD=su_pw', 'POSTGRES_INITDB_ARGS=--auth-host=md5'] }
    const names = [SQL_HOST, DATABASE_HOST, 'decoy.test'].map(
      host => `--add-host=${host}:127.0.0.1`,
    )
    const postgres = await run.startDb(asks, 'pg', { mounts: names })

    const dir = scratchDir(t, 'lab-neon-driver-')
    const ca = createLabCa('app-a', Date.now())
    const leaf = issueLeaf(ca, [SQL_HOST, DATABASE_HOST], Date.now())
    const database = {
      host: '127.0.0.1',
      port: 5432,
      database: 'postgres',
      user: 'postgres',
      password: 'su_pw',
    }
    const listen = {
      host: '127.0.0.1',
      port: 443,
      certFile: '/lab/cert.pem',
      keyFile: '/lab/key.pem',
    }
    const files = {
      'ca.pem': ca.cert,
      'cert.pem': leaf.cert,
      'key.pem': leaf.key,
      'settings.json': JSON.stringify({ origin: null, listen, database }),
    }
    for (const [name, content] of Object.entries(files)) writeFileSync(join(dir, name), content)

    const out = await run.must([
      ...['run', '--rm', '--init', '--read-only', '--tmpfs', '/tmp', ...run.labels],
      ...hardened(`${process.getuid?.()}:${process.getgid?.()}`, `container:${postgres}`),
      ...['packages/cli/assets', 'scripts', 'tests'].flatMap(path => [
        '--volume',
        `${join(ROOT, path)}:/srv/${path}:ro`,
      ]),
      ...[
        '--volume',
        `${dir}:/lab:ro`,
        '--env',
        'NODE_EXTRA_CA_CERTS=/lab/ca.pem',
        '--env',
        'HOME=/tmp',
      ],
      ...[
        '--',
        image,
        'node',
        '/srv/tests/helpers/lab-neon-driver-questions.mjs',
        '/lab/settings.json',
      ],
    ])
    const asked = JSON.parse(out.trim().split('\n').at(-1))

    for (const [version, { 23: wrong, ...answers }] of Object.entries(asked.answers)) {
      for (const [question, expected] of Object.entries(EXPECTED))
        await t.test(`driver ${version}, question ${question}`, () => {
          // As `docs/llms-install/neon.md` says of an image build without the address.
          const needsAddress = question === 'withoutAddress' && version === '1.0'
          if (needsAddress) assert.match(answers[question], /^No database connection string was/)
          else assert.deepEqual(answers[question], expected)
        })
      await t.test(`driver ${version}, question 23`, () => {
        const said = 'password authentication failed for user "postgres"'
        for (const way of WAYS)
          assert.deepEqual(
            [wrong[way].code, wrong[way].message, wrong[way].rows],
            ['28P01', said, undefined],
          )
        assert.equal(wrong.unknownUser, '28P01')
      })
    }

    await t.test('migrations of Drizzle Kit and of `neon-http` make their tables', () => {
      assert.deepEqual(asked.migrations, {
        driver: '@neondatabase/serverless',
        byKit: 1,
        byHttp: 1,
      })
    })
    await t.test("Prisma's adapter reads, and takes a transaction back", () => {
      assert.deepEqual(asked.prisma, { rows: [[1], [2]], kept: [] })
    })
    await t.test('without Neon Auth in the settings nothing of it is there', () => {
      assert.equal(asked.schemas, 0)
      assert.deepEqual(asked.notServed, [404, 404, 404, 404])
      assert.equal(asked.otherSocket, 'refused')
    })
    await t.test(
      'a stop in the middle of two transactions ends the server, and keeps nothing of them',
      () => {
        assert.deepEqual(asked.stopped, {
          code: 0,
          signal: null,
          running: 'cut',
          left: [],
          kept: [],
        })
      },
    )
    await t.test(
      '400 queries at once, then a `Pool` of 120, each leave one line, which says why',
      () => {
        const { answered, refused, codes, https, socket, reserved } = asked.load
        assert.equal(answered, 400)
        assert.ok(refused > 0)
        assert.deepEqual(codes, ['53300'])
        for (const lines of [https, socket, reserved]) {
          assert.equal(lines.length, 1, lines.join('\n'))
          assert.match(lines[0], /no connection free: .*max_connections=300/)
        }
      },
    )
    await t.test('the log has a line for what did not work, and no secret, query or value', () => {
      assert.equal(asked.leaked, 0)
      const known =
        /^lab-neon (ready at https:\/\/api\.\S+\/sql|request=N method=[A-Z]+ path="[^"?]*" status=(\d{3}|none)|refused a (query|database connection): .+|the database has no connection free: .+|the database refused a connection: \w{5}|a database connection failed: \w+)$/
      assert.deepEqual(
        asked.log.filter(line => !known.test(line)),
        [],
      )
      assert.deepEqual(
        asked.log.filter(line => /status=(200|101)$/.test(line)),
        [],
      )
      assert.ok(asked.log.includes('lab-neon request=N method=POST path="/sql" status=400'))
      // A wrong password over a WebSocket.
      assert.ok(asked.log.includes('lab-neon the database refused a connection: 28P01'))
      assert.ok(asked.log.includes('lab-neon request=N method=POST path="/v1/sql" status=404'))
    })
  },
)
