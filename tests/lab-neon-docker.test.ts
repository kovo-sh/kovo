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
 *   Neon's two addresses (`lab-neon-driver.test.mjs` has the driver itself).
 *
 * The lab has no `secureAddress`, so no browser can sign in, and the boot warns of that. These are plain requests;
 * `ui/lab-neon-real-browser.test.ts` has the lab with the setting, and Kovo's own browser.
 *
 * Runs only under `KOVO_REQUIRE_DOCKER_TESTS=1`, and then fails when there is no engine. It gets pinned packages from npm (Next.js
 * by the lockfile of `fixtures/lab-neon-client/`). A container stands in for Kovo's server.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { request } from 'node:http'
import { join } from 'node:path'
import test from 'node:test'
import {
  ADA,
  block,
  BOB,
  CLEO,
  DB_PASSWORD,
  did,
  docker,
  PROJECT_LABEL,
  standIn,
  startLab,
} from './helpers/lab-neon-app.ts'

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
    assert.equal(ready.credentialChecks.length, 10)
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

    lab.write({ neon: { database: block(DB_PASSWORD).neon.database } })
    const driver = await lab.boot()
    assert.equal(driver.kind, 'ready', JSON.stringify(driver, null, 1))
    assert.equal(driver.credentialChecks.length, 2)
    const asDriver = ['exec', lab.container('web'), 'node', '--input-type=module', '-e', AS_DRIVER]
    assert.deepEqual(JSON.parse(await did(...asDriver)), {
      status: 200,
      rows: [['note of org-a'], ['note of org-b']],
      opened: true,
    })

    await lab.down()
    const filter = `label=${PROJECT_LABEL}=${lab.project}`
    assert.equal(await did('volume', 'ls', '-q', '--filter', filter), '')
    assert.equal(
      await did('volume', 'ls', '-q', '--filter', 'label=dev.kovo.shared=neon-packages'),
      'kovo-neon-packages',
    )
  },
)
