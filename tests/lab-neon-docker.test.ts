/**
 * A lab with a `neon` block on a real engine: the real boot, Kovo's Neon Auth on the lab's own Postgres, and a small Next.js app with
 * the unchanged `@neon/auth` and `pg`. Three accounts in two organizations. One lab goes through all of it:
 *
 * - the app's seed, which has rows that belong to the organizations, runs after they are there, although the lab file says nothing of it;
 * - each account signs in through the app and sees the notes of its own organization; a member is refused the administrator's page;
 * - the check of the boot leaves no account and no organization, and no secret is in the log;
 * - the lab stops and starts, and the sessions go on;
 * - a wrong password of the database fails the boot, and the message names `neon.database`;
 * - without `auth` in the block the lab boots with Neon's database driver alone, and the app's container reaches the lab's database at
 *   Neon's two addresses (`lab-neon-driver.test.mjs` has the driver itself);
 * - PHP's official image reaches that stand-in and a public host the lab lists, by the curl extension and by PHP's streams, and still
 *   reads the settings of the image.
 *
 * The browser is not Kovo's: these are plain requests. The app's cookies start with `__Secure-`, which a browser takes only from an
 * address it treats as secure, and a lab has none yet.
 *
 * Runs only under `KOVO_REQUIRE_DOCKER_TESTS=1`, and then fails when there is no engine. It gets pinned packages from npm (Next.js
 * by the lockfile of `fixtures/lab-neon-client/`). A container stands in for Kovo's server.
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { request } from 'node:http'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test, { type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import { promisify } from 'node:util'
import { strangerOwned } from './helpers/owner-labels.ts'

const ROOT = resolve(import.meta.dirname, '..')
const cli = (file: string) =>
  import(pathToFileURL(join(ROOT, 'packages', 'cli', 'src', file)).href) as Promise<any>
const { GATE_IMAGE } = await cli('node-image.mjs')
const { labBoot, labDown, labProjectName, LAB_COMPOSE_FILE } = await cli('lab-boot.mjs')
const { labRestore } = await cli('lab-restore.mjs')
const { restLab } = await cli('lab-stop.mjs')

const PROJECT_LABEL = 'com.docker.compose.project'
const BASE_URL = 'https://ep-kovo-lab.neonauth.us-east-1.aws.neon.tech/neondb/auth'
const DB_PASSWORD = 'lab-db-password'
const account = (name: string, tenant: string, privilege: string) => ({
  ...{ email: `${name}@${tenant}.test`, password: `password-of-${name}` },
  persona: { tenant, privilege },
})
const ADA = account('ada', 'org-a', 'admin')
const CLEO = account('cleo', 'org-a', 'member')
const BOB = account('bob', 'org-b', 'member')
/** In the app's container: a query as the driver sends it, over the lab's own way to a vendor's host, and its WebSocket. */
const AS_DRIVER = `const address = new URL(process.env.DATABASE_URL)
const { pathname, username, password } = address
const headers = {
  'neon-connection-string': 'postgresql://' + username + ':' + password + '@ep-kovo-lab.us-east-1.aws.neon.tech' + pathname,
  'neon-raw-text-output': 'true', 'neon-array-mode': 'true',
}
const body = JSON.stringify({ query: 'select text from notes order by text', params: [] })
const answer = await fetch('https://api.us-east-1.aws.neon.tech/sql', { method: 'POST', headers, body })
const socket = new WebSocket('wss://ep-kovo-lab.us-east-1.aws.neon.tech/v2')
const opened = await new Promise(done => { socket.onopen = () => done(true); socket.onerror = () => done(false) })
socket.close()
console.log(JSON.stringify({ status: answer.status, rows: (await answer.json()).rows, opened }))`
/** The official `php:8-cli`. */
const PHP_IMAGE = 'php@sha256:a0db6ef9e38b73a8f87ea30c1797bbb7425f4213488c98d43a25d989916b0a50'
/** A public host the lab lists; the image builds of this test need it too. */
const PUBLIC_HOST = 'registry.npmjs.org'
/** In PHP's container: each address by the curl extension and by PHP's streams. A status, or what went wrong. */
const AS_PHP = `$said = [];
foreach (array_slice($argv, 1) as $address) {
  $curl = curl_init($address);
  curl_setopt($curl, CURLOPT_RETURNTRANSFER, true);
  curl_exec($curl);
  $said[] = curl_errno($curl) ? curl_error($curl) : curl_getinfo($curl, CURLINFO_RESPONSE_CODE);
  $stream = @fopen($address, 'r', false, stream_context_create(['http' => ['ignore_errors' => true]]));
  $said[] = $stream ? (int) explode(' ', stream_get_meta_data($stream)['wrapper_data'][0])[1] : error_get_last()['message'];
}
echo json_encode($said);`
const block = (password: string) => ({
  neon: {
    database: `postgres://app:${password}@db:5432/app`,
    auth: { organizations: true, accounts: [ADA, CLEO, BOB] },
  },
})

/** The app as Neon's guide has it: the library's route, and pages that ask it who is there and Postgres for the rest. */
const APP: Record<string, string> = {
  'lib/auth.js': `import { createNeonAuth } from '@neon/auth/next/server'
export const auth = createNeonAuth({
  baseUrl: process.env.NEON_AUTH_BASE_URL,
  cookies: { secret: process.env.NEON_AUTH_COOKIE_SECRET },
})
`,
  'lib/member.js': `import pg from 'pg'
import { auth } from './auth.js'
export const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL })
export async function member() {
  const { data } = await auth.getSession()
  if (!data?.user) return null
  const { rows } = await pool.query('select "organizationId" as organization, role from neon_auth.member where "userId" = $1', [data.user.id])
  return { email: data.user.email, ...rows[0] }
}
`,
  'app/api/auth/[...path]/route.js': `import { auth } from '../../../../lib/auth.js'
export const { GET, POST } = auth.handler()
`,
  'app/layout.js': `export default ({ children }) => <html lang="en"><body>{children}</body></html>
`,
  'app/page.js': `export default () => <p>welcome</p>
`,
  'app/notes/page.js': `import { member, pool } from '../../lib/member.js'
export const dynamic = 'force-dynamic'
export default async function Notes() {
  const who = await member()
  if (who === null) return <p>[signed out]</p>
  const { rows } = await pool.query('select text from notes where organization = $1', [who.organization])
  return <p>{'[' + who.email + ': ' + rows.map(row => row.text).join(', ') + ']'}</p>
}
`,
  'app/admin/page.js': `import { member } from '../../lib/member.js'
export const dynamic = 'force-dynamic'
export default async function Admin() {
  const who = await member()
  return <p>{who?.role === 'admin' ? '[administrator]' : '[refused]'}</p>
}
`,
  'seed.mjs': `import pg from 'pg'
const client = new pg.Client(process.env.DATABASE_URL)
await client.connect()
await client.query('create table if not exists notes (organization uuid primary key references neon_auth.organization(id), text text)')
for (const slug of ['org-a', 'org-b'])
  await client.query("insert into notes select id, 'note of ' || slug from neon_auth.organization where slug = $1 on conflict do nothing", [slug])
await client.end()
`,
}

type Res = { code: number; stdout: string; stderr: string }
const execFileAsync = promisify(execFile)
/** One docker command run to its end, whatever its exit code. */
async function docker(args: string[], { input }: { input?: Buffer } = {}): Promise<Res> {
  const running = execFileAsync('docker', args, { maxBuffer: Infinity })
  running.child.stdin?.on('error', () => {}).end(input)
  return running.then(
    ({ stdout, stderr }) => ({ code: 0, stdout, stderr }),
    error => ({ code: Number(error.code) || 1, stdout: error.stdout, stderr: error.stderr }),
  )
}
const did = async (...args: string[]) => {
  const res = await docker(args)
  assert.equal(res.code, 0, `docker ${args.slice(0, 3).join(' ')}: ${res.stderr}`)
  return res.stdout.trim()
}

async function startLab(t: TestContext) {
  const base = mkdtempSync(join(tmpdir(), 'kovo-neon-lab-'))
  const repo = join(base, `app-${randomBytes(4).toString('hex')}`)
  const home = join(base, 'home')
  const project: string = labProjectName(repo)
  const [server, app] = [`${project}-server`, `${project}-app`]
  t.after(async () => {
    const mine = async (...list: string[]) =>
      (await docker([...list, '--filter', `label=${PROJECT_LABEL}=${project}`])).stdout
        .split(/\s+/)
        .filter(Boolean)
    await docker(['rm', '-f', '-v', server, ...(await mine('ps', '-aq'))])
    for (const kind of ['volume', 'network'])
      for (const name of await mine(kind, 'ls', '-q')) await docker([kind, 'rm', name])
    await docker(['volume', 'rm', server])
    await docker(['rmi', '-f', server, app])
    rmSync(base, { recursive: true, force: true })
  })

  // `pg` is found above the app's own packages.
  const image = join(base, 'image')
  mkdirSync(image)
  cpSync(join(ROOT, 'packages/cli/assets/lab-neon-install'), join(image, 'above'), {
    recursive: true,
  })
  cpSync(join(ROOT, 'tests/fixtures/lab-neon-client'), join(image, 'app'), { recursive: true })
  for (const [path, text] of Object.entries(APP)) {
    mkdirSync(join(image, 'app', path, '..'), { recursive: true })
    writeFileSync(join(image, 'app', path), text)
  }
  const install = 'npm ci --ignore-scripts --no-audit --no-fund'
  const dockerfile = [
    `FROM ${GATE_IMAGE}`,
    'ENV NEXT_TELEMETRY_DISABLED=1',
    'RUN mkdir /srv/app && chown -R node:node /srv',
    'USER node',
    'COPY --chown=node:node above/package*.json /srv/',
    'COPY --chown=node:node app/package*.json /srv/app/',
    `RUN cd /srv && ${install} && cd app && ${install}`,
    'WORKDIR /srv/app',
    'COPY --chown=node:node app/ ./',
    // The library wants a secret of 32 characters at the build too; this one is used for nothing.
    `RUN NEON_AUTH_COOKIE_SECRET=${'b'.repeat(32)} node_modules/.bin/next build`,
  ]
  writeFileSync(join(image, 'Dockerfile'), dockerfile.join('\n'))
  await did('build', '-q', '-t', app, image)
  const ext = `for (const port of [8080, 8081, 2525]) process.getBuiltinModule("node:net").createServer(s => s.destroy()).listen(port)`
  const stub = join(base, 'stub')
  mkdirSync(stub)
  const lines = [
    `FROM ${GATE_IMAGE}`,
    `RUN mkdir -p /app/scripts && echo '${ext}' > /app/scripts/lab-ext.ts`,
  ]
  writeFileSync(join(stub, 'Dockerfile'), lines.join('\n'))
  await did('build', '-q', '-t', server, stub)
  await did(
    ...['run', '-d', ...strangerOwned, '--init', '--name', server],
    ...['--label', `${PROJECT_LABEL}=${server}`, '--label', 'com.docker.compose.service=kovo'],
    ...['-e', 'KOVO_ALLOW_LOCAL_LAB=1', '-v', `${server}:/data`, server, 'sleep', '1800'],
  )

  mkdirSync(join(repo, '.kovo'), { recursive: true })
  const environment = { DATABASE_URL: `postgres://app:${DB_PASSWORD}@db:5432/app` }
  const services = {
    db: {
      image: 'postgres:16-alpine',
      environment: { POSTGRES_USER: 'app', POSTGRES_PASSWORD: DB_PASSWORD, POSTGRES_DB: 'app' },
      volumes: ['data:/var/lib/postgresql/data'],
      // By the socket, where Postgres answers while it still sets itself up, as many lab files have it.
      healthcheck: { test: ['CMD', 'pg_isready', '-U', 'app'], interval: '1s' },
    },
    php: { image: PHP_IMAGE, init: true, command: ['sleep', 'infinity'] },
    seed: { image: app, init: true, command: ['node', 'seed.mjs'], environment },
    web: {
      ...{ image: app, init: true, command: ['node_modules/.bin/next', 'start', '-p', '3000'] },
      environment: {
        ...environment,
        NEON_AUTH_BASE_URL: BASE_URL,
        NEON_AUTH_COOKIE_SECRET: '${KOVO_NEON_COOKIE_SECRET}',
      },
      ...{ expose: ['3000'], ports: ['127.0.0.1::3000'] },
      depends_on: { seed: { condition: 'service_completed_successfully' } },
    },
  }
  writeFileSync(join(repo, LAB_COMPOSE_FILE), JSON.stringify({ services, volumes: { data: {} } }))
  const write = (manifest: object) =>
    writeFileSync(join(repo, '.kovo/lab.json'), JSON.stringify(manifest))
  write(block(DB_PASSWORD))

  const sleep = (ms: number) => new Promise(done => setTimeout(done, ms))
  const compose = (args: string[], options = {}) => docker(['compose', ...args], options)
  const engine = {
    ...{ kovoProject: server, docker, compose },
    sandbox: { homedir: base, env: {}, sleep, now: Date.now },
  }
  const answers: Record<string, unknown> = {
    createProject: { id: '00000000-0000-4000-8000-0000000000ef' },
    workspaceData: { projects: [] },
  }
  const stages: string[] = []
  const input = {
    ...{ repo, home, engine, fetch, knownProjectId: null, learnBuildHosts: false, force: false },
    ...{ sameApp: null, labSource: async () => ({ kind: 'host', path: repo }) },
    rpc: async (name: string) => answers[name] ?? { hosts: [] },
    onProgress: ({ label }: { label: string }) => stages.push(label),
  }
  const clock = { now: Date.now, sleep, platform: process.platform }
  const runner = async () => ({ code: 1, stdout: '', stderr: 'no git here' })
  const boot = () =>
    labBoot(
      { cwd: repo, ...clock, runner, env: {} },
      { ...input, composeFile: LAB_COMPOSE_FILE, service: 'web', port: 3000, env: {} },
    )
  const container = (service: string) => `${project}-${service}-1`
  const sql = (query: string) =>
    did('exec', container('db'), 'psql', '-U', 'app', '-d', 'app', '-tAc', query)
  return {
    ...{ repo, project, stages, write, boot, container, sql },
    restore: () => labRestore({ ...clock, runner }, input),
    stop: () => restLab(clock, engine, home, project, 'end'),
    down: () => labDown(engine, home, project, 'remove'),
  }
}

/** Somebody at a browser of their own that takes the app's cookies, at the address where Kovo opens the app. */
function visitor(origin: string, port: () => Promise<number>) {
  const jar = new Map<string, string>()
  const call = async (path: string, body?: object) => {
    const to = await port()
    const cookie = [...jar].map(([name, value]) => `${name}=${value}`).join('; ')
    const headers = {
      host: new URL(origin).host,
      origin,
      cookie,
      'content-type': 'application/json',
    }
    const method = body === undefined ? 'GET' : 'POST'
    return new Promise<{ status: number; text: string; id: unknown }>((done, fail) => {
      const req = request({ host: '127.0.0.1', port: to, path, method, headers }, async res => {
        for (const line of res.headers['set-cookie'] ?? []) {
          const [, name, value] = /^([^=]+)=([^;]*)/.exec(line) ?? []
          if (/max-age=0/i.test(line)) jar.delete(name!)
          else jar.set(name!, value!)
        }
        let text = ''
        for await (const chunk of res) text += chunk
        done({ status: res.statusCode ?? 0, text, id: res.headers['x-neon-ret-request-id'] })
      })
      req.on('error', fail).end(body && JSON.stringify(body))
    })
  }
  const shown = async (path: string) => /\[[^\]]*\]/.exec((await call(path)).text)?.[0]
  return { jar, call, shown }
}

test(
  "a Next.js app with Neon's library signs its accounts in to their own organizations, over a stop of the lab",
  {
    skip:
      process.env.KOVO_REQUIRE_DOCKER_TESTS === '1'
        ? false
        : 'needs a container engine: run with KOVO_REQUIRE_DOCKER_TESTS=1',
  },
  async t => {
    const lab = await startLab(t)
    const ready = await lab.boot()
    assert.equal(ready.kind, 'ready', JSON.stringify(ready, null, 1))
    assert.equal(ready.credentialChecks.length, 10)
    assert.ok(
      ready.credentialChecks.every((c: any) => c.service === 'Neon' && c.result === 'refused'),
    )
    assert.ok(lab.stages.includes("checking the packages of the lab's Neon"))

    const port = async () =>
      Number(/127\.0\.0\.1:(\d+)/.exec(await did('port', lab.container('kovo-egress')))?.[1])
    const signedIn = async ({ email, password }: typeof ADA) => {
      const who = visitor(ready.origin, port)
      assert.equal(await who.shown('/notes'), '[signed out]')
      const wrong = await who.call('/api/auth/sign-in/email', {
        email,
        password: 'not-the-password',
      })
      assert.equal(wrong.status, 401)
      const said = await who.call('/api/auth/sign-in/email', { email, password })
      assert.equal(said.status, 200, said.text)
      assert.match(String(said.id), /^kovo-lab-\d+$/)
      return who
    }
    const [ada, cleo, bob] = [await signedIn(ADA), await signedIn(CLEO), await signedIn(BOB)]
    const seesItsOwn = async () => {
      assert.equal(await ada.shown('/notes'), '[ada@org-a.test: note of org-a]')
      assert.equal(await cleo.shown('/notes'), '[cleo@org-a.test: note of org-a]')
      assert.equal(await bob.shown('/notes'), '[bob@org-b.test: note of org-b]')
      const pages = [
        await ada.shown('/admin'),
        await cleo.shown('/admin'),
        await bob.shown('/admin'),
      ]
      assert.deepEqual(pages, ['[administrator]', '[refused]', '[refused]'])
    }
    await seesItsOwn()

    const left = async () => {
      assert.equal(await lab.sql('select count(*) from neon_auth."user"'), '3')
      assert.equal(
        await lab.sql("select string_agg(slug, ' ' order by slug) from neon_auth.organization"),
        'org-a org-b',
      )
    }
    await left()
    const secrets = [ADA, CLEO, BOB].map(({ password }) => password)
    const env = readFileSync(join(lab.repo, '.kovo/.env'), 'utf8')
    secrets.push(DB_PASSWORD, ...[...env.matchAll(/[0-9a-f]{64}/g)].map(([value]) => value))
    for (const { jar } of [ada, cleo, bob])
      secrets.push(...[...jar.values()].map(value => decodeURIComponent(value)))
    const log = await docker(['logs', lab.container('kovo-neon')])
    assert.match(log.stdout, /path="\/neondb\/auth\/sign-in\/email" status=200/)
    for (const secret of secrets)
      assert.ok(
        ![log.stdout, log.stderr, JSON.stringify(ready)].some(text => text.includes(secret)),
      )

    const wasStopped = await lab.stop()
    assert.notEqual(wasStopped?.kind, 'failed', JSON.stringify(wasStopped))
    const again = await lab.restore()
    assert.equal(again.kind, 'ready', JSON.stringify(again, null, 1))
    assert.equal(again.credentialChecks.length, 10)
    // Without its own copy the app has to ask who that is.
    for (const { jar } of [ada, cleo, bob])
      assert.ok(jar.delete('__Secure-neon-auth.local.session_data'))
    await seesItsOwn()
    await left()

    lab.write(block('another-password'))
    const wrong = await lab.boot()
    assert.equal(wrong.kind, 'failed')
    assert.match(
      wrong.hint,
      /Neon did not start: the lab's database refused it: password authentication failed.*`neon\.database`/,
    )
    assert.equal(wrong.fixBy, 'compose_file')
    assert.ok(!JSON.stringify(wrong).includes('another-password'))

    lab.write({
      neon: { database: block(DB_PASSWORD).neon.database },
      externalServices: [{ name: 'npm', host: PUBLIC_HOST, mode: 'test' }],
    })
    const driver = await lab.boot()
    assert.equal(driver.kind, 'ready', JSON.stringify(driver, null, 1))
    assert.equal(driver.credentialChecks.length, 2)
    const asDriver = ['exec', lab.container('web'), 'node', '--input-type=module', '-e', AS_DRIVER]
    assert.deepEqual(JSON.parse(await did(...asDriver)), {
      status: 200,
      rows: [['note of org-a'], ['note of org-b']],
      opened: true,
    })
    const php = (...args: string[]) => did('exec', lab.container('php'), 'php', ...args)
    const asked = ['https://api.us-east-1.aws.neon.tech/sql', `https://${PUBLIC_HOST}/`]
    const [byCurl, byStream, ...publicHost] = JSON.parse(await php('-r', AS_PHP, ...asked))
    // The stand-in takes only a POST with a query; any status is its answer over a connection that was trusted.
    assert.equal(typeof byCurl, 'number', byCurl)
    assert.equal(byStream, byCurl)
    assert.deepEqual(publicHost, [200, 200])
    // Without Kovo's folder the curl extension trusts nothing of the lab, whatever the other variables say.
    const bare = ['exec', '-e', 'PHP_INI_SCAN_DIR=', lab.container('php'), 'php', '-r', AS_PHP]
    const [untrusted, trusted] = JSON.parse(await did(...bare, asked[0]!))
    assert.match(untrusted, /unable to get local issuer certificate/)
    assert.equal(trusted, byCurl)
    const read = await php('--ini')
    assert.match(read, /\/usr\/local\/etc\/php\/conf\.d\/docker-php-ext-sodium\.ini/)
    assert.match(read, /\/etc\/kovo\/php\/kovo\.ini/)

    await lab.down()
    const filter = `label=${PROJECT_LABEL}=${lab.project}`
    assert.equal(await did('volume', 'ls', '-q', '--filter', filter), '')
    assert.equal(
      await did('volume', 'ls', '-q', '--filter', 'label=dev.kovo.shared=neon-packages'),
      'kovo-neon-packages',
    )
  },
)
