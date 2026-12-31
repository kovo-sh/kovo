/**
 * `kovo lab logs`: why the lab's app failed, read through a fake engine holding this lab, another lab and Kovo's own
 * server (no Docker, no network, temp dirs only):
 *   - every service's newest lines, both streams in the order they were written, stopped services included;
 *   - every value of `.kovo/.env` is replaced, also URL-, HTML- and JSON-escaped and as the lines of a PEM key;
 *   - nothing of what Kovo puts into every lab, or of another lab, is ever asked for;
 *   - Kovo's Firebase sign-in service and its Supabase are read only when they are asked for by name;
 *   - of `kovo-ext` only the requests its stand-ins refused are shown, and no value in their paths;
 *   - one service, `--tail` and `--since` reach the engine; a wrong one is a usage error that says what to pass.
 */
import assert from 'node:assert/strict'
import { mkdirSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'
import { auth0Refusal } from '../src/server/runtime/lab/lab-idp-auth0.ts'
import { harness } from './helpers/cli-setup-harness.ts'

const SRC = join(resolve(import.meta.dirname, '..'), 'packages', 'cli', 'src')
const load = rel => import(pathToFileURL(join(SRC, rel)).href)
const { labProjectName } = await load('lab-boot.mjs')
const { labSecretScrub } = await load('lab-secret-scrub.mjs')

/** @param {number} second */
const at = second => `2026-01-31T09:30:${String(second).padStart(2, '0')}.000000000Z`
const lines = (...rows) => rows.map(([second, text]) => `${at(second)} ${text}\n`).join('')

const ok = stdout => ({ code: 0, stdout, stderr: '' })

/** An engine whose containers are `rows`; `docker logs` answers `logs[id]`. Every call is recorded. */
function fakeEngine(rows, logs) {
  const calls = []
  const docker = async (args, options) => {
    calls.push(args)
    if (args[0] === 'logs')
      assert.equal(options.newestLines, Number(args[args.indexOf('--tail') + 1]))
    if (args[0] === 'ps') {
      const wanted = args[args.indexOf('--filter') + 1].replace(
        'label=com.docker.compose.project=',
        '',
      )
      const mine = rows.filter(row => row.project === wanted)
      return ok(mine.map(row => `${row.id} ${row.service} ${row.status}\n`).join(''))
    }
    assert.equal(args[0], 'logs', args.join(' '))
    return logs[args.at(-1)] ?? assert.fail(`read the log of ${args.at(-1)}`)
  }
  return {
    calls,
    engine: { kovoProject: 'kovo', docker, compose: async () => assert.fail('no compose call') },
  }
}

/** A lab of `web` and `db`, beside Kovo's own containers and another lab; `env` is its `.kovo/.env`. */
function world(t, env, logs, more = []) {
  const h = harness(t)
  mkdirSync(join(h.repo, '.kovo'))
  writeFileSync(join(h.repo, '.kovo', 'lab.json'), '{}')
  writeFileSync(join(h.repo, '.kovo', '.env'), env)
  const project = labProjectName(h.repo)
  const { calls, engine } = fakeEngine(
    [
      { project, id: 'c-web', service: 'web', status: 'Exited (1) 2 minutes ago' },
      { project, id: 'c-db', service: 'db', status: 'Up 3 minutes (healthy)' },
      { project, id: 'c-ext', service: 'kovo-ext', status: 'Up 3 minutes (healthy)' },
      { project, id: 'c-gate', service: 'kovo-egress', status: 'Up 3 minutes (healthy)' },
      { project, id: 'c-trust', service: 'kovo-trust', status: 'Exited (0) 3 minutes ago' },
      { project, id: 'c-build', service: '', status: 'Up 1 minute' },
      ...more.map(service => ({ project, id: `c-${service}`, service, status: 'Up 1 minute' })),
      { project: 'kovo', id: 'c-kovo', service: 'kovo', status: 'Up 1 hour' },
      { project: 'kovo-lab-other-0123abcd', id: 'c-other', service: 'web', status: 'Up 1 hour' },
    ],
    logs,
  )
  const run = (args, json = true) =>
    h.cli(['lab', 'logs', ...args, ...(json ? ['--json'] : [])], {
      setup: { labEngine: () => engine },
    })
  return { h, calls, run }
}

const DB = ok(lines([1, 'ready to accept connections']))
const readIds = calls => calls.filter(args => args[0] === 'logs').map(args => args.at(-1))

test("every service's log in the order it was written, and only this lab's own services", async t => {
  const { calls, run } = world(t, '', {
    'c-web': {
      code: 0,
      stdout: lines([1, 'GET /auth/google/callback'], [4, 'exiting']),
      stderr: lines(
        [
          2,
          "\u001b[31mTypeError\u001b[0m: Cannot read properties of undefined (reading 'picture')",
        ],
        [3, '  at signIn'],
      ),
    },
    'c-db': DB,
  })
  const { envelope, data } = await run([])
  assert.equal(envelope.command, 'lab logs')
  assert.equal(envelope.status, 'ok')
  assert.deepEqual(data.logs, [
    {
      kind: 'read',
      name: 'db',
      state: 'Up 3 minutes (healthy)',
      lines: ['ready to accept connections'],
    },
    {
      kind: 'read',
      name: 'web',
      state: 'Exited (1) 2 minutes ago',
      lines: [
        'GET /auth/google/callback',
        "TypeError: Cannot read properties of undefined (reading 'picture')",
        '  at signIn',
        'exiting',
      ],
    },
  ])
  assert.deepEqual(readIds(calls).sort(), ['c-db', 'c-web'])
})

test('the secure name of another service beside an error gets the name to write, and nothing else does', async t => {
  const logs = { 'c-db': DB }
  const { h, run } = world(t, '', logs, ['orders', 'supabase-kong'])
  const slug = labProjectName(h.repo).replace('kovo-lab-', '')
  const host = `orders.${slug}.localhost`
  writeFileSync(join(h.repo, '.kovo', '.env'), `ORDERS_URL=http://${host}:3000\n`)
  const said = async (line, service = 'web') => {
    logs[`c-${service}`] = ok(lines([1, line]))
    return /Between containers, .*/.exec((await run([service])).data.message)?.[0] ?? ''
  }
  const instead = (write, of = host) => `write \`${write}\` instead of \`${of}\``
  for (const [line, write] of [
    [
      `[client 10.9.0.5:4321] cURL error 7: Failed to connect to ${host} port 3000 after 0 ms: Couldn't connect to server for http://${host}:3000/x`,
      'http://orders:3000',
    ],
    [`Error: connect ECONNREFUSED 127.0.0.1:80 http://${host}/v1`, 'http://orders'],
    [`https://${host}:8443/: Connection refused`, 'https://orders:8443'],
    [`${host}: connection refused`, 'orders'],
  ]) {
    const text = await said(line)
    assert.ok(text.includes(instead(write)), text)
    assert.equal(text.split('instead of').length, 2, text)
  }
  const supabase = `supabase.${slug}.localhost`
  assert.ok(
    (await said(`Failed to connect to ${supabase} port 8000 after 0 ms`)).includes(
      instead('http://supabase-kong:8000', supabase),
    ),
  )
  for (const line of [
    `Calling http://${host}:3000/x`,
    `Failed to connect to orders port 3000 after 0 ms: Couldn't connect to server`,
    `Failed to connect to orders.other-0123abcd.localhost port 3000 after 0 ms`,
    `Failed to connect to pay.example port 443: Connection refused, referer: http://${host}:3000/`,
    `connect() failed (111: Connection refused), upstream: "http://10.9.0.4:9000", host: "x", referrer: "http://${host}:3000/"`,
    // The name did lead to the other container, which does not listen.
    `connect ECONNREFUSED 10.9.0.4:3000 http://${host}:3000`,
  ])
    assert.equal(await said(line), '', line)
  assert.equal(await said(`Failed to connect to ${host} port 3000`, 'orders'), '')
})

const SECRET = 'p&s <"w\'/+= d%'
const html = text =>
  text
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;')
/** How apps, frameworks and proxies write one value into a log line. */
const WRITTEN = {
  plain: SECRET,
  'URL component': encodeURIComponent(SECRET),
  'lower-case percent': encodeURIComponent(SECRET).replace(/%../g, escape => escape.toLowerCase()),
  'form body': new URLSearchParams({ v: SECRET }).toString().slice(2),
  'URL in a URL': encodeURIComponent(encodeURIComponent(SECRET)),
  HTML: html(SECRET),
  'HTML, hex references': [...SECRET]
    .map(c => (/[a-z0-9]/i.test(c) ? c : `&#x${c.charCodeAt(0).toString(16).toUpperCase()};`))
    .join(''),
  'HTML twice': html(html(SECRET)),
  'URL in HTML': html(encodeURIComponent(SECRET)),
  JSON: JSON.stringify(SECRET).slice(1, -1),
  'JSON in JSON': JSON.stringify(JSON.stringify(SECRET)).slice(3, -3),
  'JSON for a script tag': JSON.stringify(SECRET)
    .slice(1, -1)
    .replaceAll('<', '\\u003c')
    .replaceAll('&', '\\u0026'),
}

test('a minted value is replaced however the app wrote it', () => {
  const scrub = labSecretScrub([{ name: 'DB_PASSWORD', value: SECRET, from: '.kovo/.env' }])
  for (const [how, written] of Object.entries(WRITTEN))
    assert.equal(
      scrub(`failed for ${written}, retrying`),
      'failed for [DB_PASSWORD from .kovo/.env], retrying',
      how,
    )
})

test('the longest value wins, a short one is replaced only as a word, and names are never replaced again', () => {
  const secrets = [
    { name: 'SHORT', value: 'env', from: '.kovo/.env' },
    { name: 'USER', value: 'lab_user_1', from: '.kovo/.env' },
    { name: 'URL', value: 'postgres://lab_user_1:pw@db/app', from: '.kovo/.env' },
  ]
  assert.equal(
    labSecretScrub(secrets)('env environment postgres://lab_user_1:pw@db/app lab_user_1'),
    '[SHORT from .kovo/.env] environment [URL from .kovo/.env] [USER from .kovo/.env]',
  )
})

test('no value of .kovo/.env reaches the envelope or the terminal', async t => {
  const pemBody = 'MIIEvQIBADANBgkqhkiG9w0BAQEFAASC'
  const values = {
    KOVO_GOOGLE_CLIENT_SECRET: 'kovo-lab-0a1b2c3d4e5f',
    SESSION_KEY: 'k3y/with+signs==',
    SIGNING_KEY: `-----BEGIN PRIVATE KEY-----\\n${pemBody}\\n-----END PRIVATE KEY-----`,
  }
  const env = Object.entries(values)
    .map(([name, value]) => `${name}="${value}"\n`)
    .join('')
  const { run } = world(t, env, {
    'c-web': ok(
      lines(
        [1, `redeem client=${values.KOVO_GOOGLE_CLIENT_SECRET}`],
        [2, `<a href="/x?k=${encodeURIComponent(values.SESSION_KEY)}">`],
        // The tail starts inside the key: no BEGIN line says that this is one.
        [3, pemBody],
      ),
    ),
    'c-db': { code: 1, stdout: '', stderr: `cannot read ${values.SESSION_KEY}` },
  })
  const machine = await run([])
  const human = await run([], false)
  for (const text of [machine.stdout, human.stdout]) {
    for (const value of ['0a1b2c3d4e5f', 'k3y/with', 'k3y%2F', pemBody])
      assert.ok(!text.includes(value), text)
    assert.ok(text.includes('[KOVO_GOOGLE_CLIENT_SECRET from .kovo/.env]'), text)
    assert.ok(text.includes('[SIGNING_KEY from .kovo/.env]'), text)
  }
  const db = machine.data.logs.find(log => log.name === 'db')
  assert.deepEqual(db, {
    kind: 'unreadable',
    name: 'db',
    state: 'Up 3 minutes (healthy)',
    reason: 'cannot read [SESSION_KEY from .kovo/.env]',
  })
})

test('one service, --tail and --since', async t => {
  const { calls, run } = world(t, '', { 'c-db': DB })
  const args = async (...flags) => {
    calls.length = 0
    const { envelope } = await run(flags)
    assert.equal(envelope.status, 'ok')
    return calls.find(call => call[0] === 'logs')
  }
  assert.deepEqual(await args('db'), ['logs', '--timestamps', '--tail', '40', 'c-db'])
  assert.deepEqual(await args('db', '--tail', '200', '--since', '1h30m'), [
    ...['logs', '--timestamps', '--tail', '200', '--since', '1h30m'],
    'c-db',
  ])
  assert.ok(
    (await args('db', '--since', '2026-01-31T09:30:00+01:00')).includes('2026-01-31T08:30:00.000Z'),
  )
  assert.deepEqual(readIds(calls), ['c-db'])
})

test('a wrong service or range is a usage error, and nothing is read', async t => {
  const { calls, run } = world(t, '', {})
  for (const [flags, says] of [
    [['api'], /no service "api"\. Its services: db, kovo-ext, web\./],
    [['kovo-egress'], /no service "kovo-egress"/],
    [['--tail', '0'], /--tail must be a number of lines/],
    [['--since', '--follow'], /--since/],
    [['--since', 'yesterday'], /--since must be how long ago/],
    [['web', 'db'], /Unexpected argument "db"/],
  ]) {
    const { envelope, data } = await run(flags)
    assert.equal(envelope.status, 'usage', flags.join(' '))
    assert.match(data.message, says)
  }
  assert.deepEqual(readIds(calls), [])
})

test("Kovo's Firebase and Supabase are read by their names, and left out without one", async t => {
  const copies = ['kovo-firebase', 'supabase-auth', 'supabase-migrate']
  const { calls, run } = world(t, '', { 'c-web': ok(''), 'c-db': DB }, copies)
  const { data } = await run([])
  assert.deepEqual(
    data.logs.map(log => log.name),
    ['db', 'web'],
  )
  assert.match(
    data.message,
    /lines of db, web, .* by its name: kovo-ext, kovo-firebase, supabase-auth, supabase-migrate\./,
  )
  assert.deepEqual(readIds(calls).sort(), ['c-db', 'c-web'])

  const said = Object.fromEntries(copies.map(name => [`c-${name}`, ok(lines([1, `${name} says`]))]))
  const named = world(t, '', said, copies)
  for (const name of copies) {
    const { envelope, data: one } = await named.run([name])
    assert.equal(envelope.status, 'ok', name)
    assert.deepEqual(one.logs, [
      { kind: 'read', name, state: 'Up 1 minute', lines: [`${name} says`] },
    ])
  }
})

test('kovo-ext shows which calls of Auth0 the lab lacks, and nothing that names a person or a ticket', async t => {
  const ext = (method, path, status, error) => {
    const headers = [['content-type', 'application/json']]
    const answer = { status, headers, body: JSON.stringify({ error }) }
    return `kovo-ext: ${auth0Refusal({ method, path }, answer)}`
  }
  const log = lines(
    [1, 'kovo-ext: saved the records of ada@app-a.test'],
    [2, ext('GET', '/api/v2/users/auth0%7Cada/organizations', 404, 'not_found')],
    [3, ext('GET', '/api/v2/users/ada@app-a.test', 404, 'not_found')],
    [4, ext('POST', '/oauth/token', 400, 'invalid_grant')],
    [5, ext('GET', '/u/reset-verify/Zk3v9QxT', 404, 'not_found')],
  )
  const { calls, run } = world(t, '', { 'c-ext': ok(log) })
  const { envelope, data } = await run(['kovo-ext'])
  assert.equal(envelope.status, 'ok')
  assert.deepEqual(data.logs[0].lines, [
    'Auth0 stand-in: GET /api/v2/users/<id>/organizations is not in the lab (404)',
    'Auth0 stand-in: GET /api/v2/users/<id> is not in the lab (404)',
    'Auth0 stand-in: POST /oauth/token refused (400 invalid_grant)',
    'Auth0 stand-in: GET /u/reset-verify/<id> is not in the lab (404)',
  ])
  assert.deepEqual(readIds(calls), ['c-ext'])
})

test('a lab that is down says how to boot it, and an unreachable engine how to start it', async t => {
  const { h } = world(t, '', {})
  const with_ = docker =>
    h.cli(['lab', 'logs', '--json'], { setup: { labEngine: () => ({ docker }) } })
  const down = await with_(async () => ok(''))
  assert.equal(down.envelope.status, 'error')
  assert.match(down.envelope.remediation[0].command, /^kovo lab boot /)
  const dead = await with_(async () => ({
    code: 1,
    stdout: '',
    stderr: 'Cannot connect to the Docker daemon',
  }))
  assert.equal(dead.envelope.status, 'error')
  assert.match(dead.data.message, /Cannot connect to the Docker daemon/)
  assert.equal(dead.envelope.remediation[0].command, 'kovo setup --json')
})

test('a line written over many times gives no more lines than were asked for', async t => {
  const bar = Array.from({ length: 500 }, (_, i) => `${i} %`).join('\r')
  const { run } = world(t, '', { 'c-web': ok(lines([1, bar], [2, 'done'])), 'c-db': DB })
  const { data } = await run(['web', '--tail', '3'])
  assert.deepEqual(data.logs[0].lines, ['498 %', '499 %', 'done'])
})
