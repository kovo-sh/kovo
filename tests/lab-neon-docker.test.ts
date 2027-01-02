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
 * - `pg`, `postgres`, `psql`, the migrations of Drizzle Kit with `pg` and of Prisma, and Neon's driver all take the app's one address,
 *   with `sslmode=require` and without, and a wrong password fails in each; no other host and no other port leads anywhere;
 * - PHP's official image reaches that stand-in and a public host the lab lists, by the curl extension and by PHP's streams, and still
 *   reads the settings of the image.
 *
 * The lab has no `secureAddress`, so no browser can sign in, and the boot warns of that. These are plain requests;
 * `ui/lab-neon-real-browser.test.ts` has the lab with the setting, and Kovo's own browser.
 *
 * Runs only under `KOVO_REQUIRE_DOCKER_TESTS=1`, and then fails when there is no engine. It gets pinned packages from npm (Next.js
 * by the lockfile of `fixtures/lab-neon-client/`). A container stands in for Kovo's server.
 */
import assert from 'node:assert/strict'
import { cpSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { request } from 'node:http'
import { connect } from 'node:net'
import { join } from 'node:path'
import test from 'node:test'
import {
  ADA,
  block,
  BOB,
  CLEO,
  cli,
  DB_PASSWORD,
  did,
  docker,
  neonAddress,
  PROJECT_LABEL,
  ROOT,
  standIn,
  startLab,
} from './helpers/lab-neon-app.ts'

const { LAB_COMPOSE_FILE } = await cli('lab-boot.mjs')
const { GATE_IMAGE } = await cli('node-image.mjs')
/** The clients an app may have, with what each needs on Debian: `prisma migrate` runs a program of its own that uses OpenSSL. */
const CLIENTS_IMAGE = [
  `FROM ${GATE_IMAGE}`,
  'RUN apt-get update && apt-get install -y --no-install-recommends openssl',
  'RUN mkdir /srv/app && chown node:node /srv/app',
  'USER node',
  'WORKDIR /srv/app',
  'COPY --chown=node:node . ./',
  'RUN npm ci --ignore-scripts --no-audit --no-fund && node node_modules/@prisma/engines/dist/scripts/postinstall.js',
]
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
    const lab = await startLab(t, block(DB_PASSWORD), standIn)
    const ready = await lab.boot()
    assert.equal(ready.kind, 'ready', JSON.stringify(ready, null, 1))
    assert.equal(ready.credentialChecks.length, 11)
    assert.deepEqual(
      ready.warnings.map(({ code }: { code: string }) => code),
      ['neon_needs_secure_address'],
    )
    const { note } = ready.vendors.find(({ vendor }: { vendor: string }) => vendor === 'neon')
    assert.ok(note.startsWith(ready.warnings[0].message), note)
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
    assert.equal(again.credentialChecks.length, 11)
    // Without its own copy the app has to ask who that is.
    for (const { jar } of [ada, cleo, bob])
      assert.ok(jar.delete('__Secure-neon-auth.local.session_data'))
    await seesItsOwn()
    await left()

    // The app removes its accounts and organizations: the check of a boot and of a restart needs none of them.
    // The notes stay for the steps below.
    await lab.sql('alter table notes drop constraint notes_organization_fkey')
    for (const start of [lab.boot, lab.restore]) {
      await lab.sql('delete from neon_auth.organization; delete from neon_auth."user"')
      if (start === lab.restore) await lab.stop()
      const without = await start()
      assert.equal(without.kind, 'ready', JSON.stringify(without, null, 1))
      assert.equal(without.credentialChecks.length, 11)
    }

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
    const file = join(lab.repo, LAB_COMPOSE_FILE)
    const composed = JSON.parse(readFileSync(file, 'utf8'))
    const clients = `${lab.project}-clients`
    t.after(() => docker(['rmi', '-f', clients]))
    const folder = join(lab.home, '..', 'clients')
    cpSync(join(ROOT, 'tests/fixtures/lab-neon-clients'), folder, { recursive: true })
    writeFileSync(join(folder, 'Dockerfile'), CLIENTS_IMAGE.join('\n'))
    await did('build', '-q', '-t', clients, folder)
    rmSync(folder, { recursive: true })
    composed.services.clients = { image: clients, init: true, command: ['sleep', 'infinity'] }
    composed.services.php = { image: PHP_IMAGE, init: true, command: ['sleep', 'infinity'] }
    writeFileSync(file, JSON.stringify(composed))
    const driver = await lab.boot()
    assert.equal(driver.kind, 'ready', JSON.stringify(driver, null, 1))
    assert.equal(driver.credentialChecks.length, 3)
    const asDriver = ['exec', lab.container('web'), 'node', '--input-type=module', '-e', AS_DRIVER]
    assert.deepEqual(JSON.parse(await did(...asDriver)), {
      status: 200,
      rows: [['note of org-a'], ['note of org-b']],
      opened: true,
    })

    const right = neonAddress(DB_PASSWORD)
    const wrongLogin = neonAddress('not-the-password')
    const plain = (address: string) => address.replace('?sslmode=require', '')
    const ask = async (address: string) =>
      JSON.parse(await did('exec', lab.container('clients'), 'node', 'ask.mjs', address))
    const every = ['pg', 'postgres', 'drizzle-kit', 'prisma', 'neon', 'neon-pool']
    for (const address of [right, plain(right)]) {
      const said = await ask(address)
      assert.deepEqual(said, Object.fromEntries(every.map(client => [client, 'worked'])))
      // Each migration made its table anew, in this database.
      const tables = "select string_agg(tablename, ' ' order by tablename) from pg_tables"
      const made = `${tables} where tablename in ('by_kit', 'by_prisma')`
      assert.equal(await lab.sql(made), 'by_kit by_prisma')
      await lab.sql('drop schema if exists drizzle cascade')
      await lab.sql('drop table by_kit, by_prisma, _prisma_migrations')
    }
    const refusals = async () =>
      (await docker(['logs', lab.container('db')])).stderr.split('password authentication failed')
        .length
    for (const address of [wrongLogin, plain(wrongLogin)]) {
      const before = await refusals()
      const expected = Object.fromEntries(every.map(client => [client, 'wrong password']))
      assert.deepEqual(await ask(address), {
        ...expected,
        // Only the log of the database tells why.
        'drizzle-kit': 'failed, no reason given',
      })
      assert.ok((await refusals()) - before >= every.length)
      assert.equal(await lab.sql("select to_regclass('by_kit') is null"), 't')
    }
    // The database's own container has `psql`, and the same name server as every other service.
    const psql = (address: string) =>
      docker(['exec', lab.container('db'), 'psql', address, '-tAc', 'select count(*) from notes'])
    for (const address of [right, plain(right)]) assert.equal((await psql(address)).stdout, '2\n')
    for (const address of [wrongLogin, plain(wrongLogin)])
      assert.match((await psql(address)).stderr, /password authentication failed/)
    // As the guide says of it.
    assert.match((await psql(`${right}&channel_binding=require`)).stderr, /channel binding/)

    const reach = `const [host, port] = process.argv.slice(1)
      require('net').connect(port, host).on('connect', () => { console.log('open'); process.exit() })
        .on('error', error => console.log(error.code))`
    const opens = (host: string, port: number) =>
      did('exec', lab.container('clients'), 'node', '-e', reach, host, String(port))
    const neonHost = new URL(right).hostname
    assert.equal(await opens(neonHost, 5432), 'open')
    for (const port of [5431, 5433, 6432]) assert.equal(await opens(neonHost, port), 'ECONNREFUSED')
    assert.equal(await opens(neonHost.replace('kovo-lab', 'other'), 5432), 'ENOTFOUND')
    // This computer has an address on the gate's other network, and finds nothing there.
    const networks = '{{json .NetworkSettings.Networks}}'
    const gate = JSON.parse(await did('inspect', '-f', networks, lab.container('kovo-egress')))
    const [, out] = Object.entries<any>(gate).find(([name]) => name.endsWith('kovo-egress-out'))!
    const seen = await new Promise(done => {
      const socket = connect(5432, out.IPAddress)
      socket.on('connect', () => done('open')).on('error', (error: any) => done(error.code))
      t.after(() => socket.destroy())
    })
    assert.equal(seen, 'ECONNREFUSED')
    const serviceLog = await docker(['logs', lab.container('kovo-neon')])
    for (const secret of [DB_PASSWORD, 'not-the-password'])
      assert.ok(!(serviceLog.stdout + serviceLog.stderr).includes(secret))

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
