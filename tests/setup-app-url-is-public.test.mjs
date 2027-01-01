// `kovo setup --app-url` takes only an address that the Kovo server takes, too: a public HTTPS name. One on the user's own computer is
// refused at once, before anything is saved, with the way that works: the folder of the app, which Kovo starts itself. Hermetic: the
// setup harness with the real choice of the app, and the server's own rule for the address of a project.
import assert from 'node:assert/strict'
import { existsSync, readFileSync } from 'node:fs'
import test from 'node:test'
import { resolveChoice } from '../packages/cli/src/app-pick.mjs'
import { newProject } from '../src/domain.ts'
import { harness } from './helpers/cli-setup-harness.ts'

const PUBLIC = 'https://staging.example.com'
const FOLDER = '`kovo setup --json --app-folder <path>`'
const REFUSED = [
  'http://localhost:3000',
  'https://localhost',
  'http://127.0.0.1:3000',
  'http://127.8.0.1',
  'http://2130706433:3000', // 127.0.0.1 as one number
  'http://0.0.0.0:8080',
  'http://[::1]:3000',
  'http://10.0.0.5',
  'http://172.20.1.2:8080',
  'https://192.168.1.20',
  'http://169.254.10.1',
  'http://[fd00::1]:3000',
  'http://[fe80::1]:3000',
  'http://web.localhost:3000',
  'https://web.shop.localhost',
  'https://WEB.LOCALHOST/login',
  'https://mac-mini.local',
  'https://app.internal',
  'https://nas.home.arpa',
  'http://my-computer:3000',
  'http://staging.example.com',
  `${PUBLIC}:8443`,
]
const serverTakes = origin => {
  const seeds = [new URL(origin).origin]
  return newProject.safeParse({ requestId: crypto.randomUUID(), name: 'App', seeds }).success
}

/** Setup with the real choice of the app; `registered`: the addresses it gave the server. */
function setup(t) {
  const h = harness(t)
  const registered = []
  Object.assign(h.setup, {
    resolveChoice: undefined,
    probeRunningApp: async () => ({ kind: 'reachable', status: 200 }),
    registerRunningApp: async (_ctx, _conn, origin) => {
      registered.push(origin)
      return { kind: 'registered', projectId: 'project-url' }
    },
  })
  const run = (...args) => h.cli(['setup', '--json', '--skip-model-key', ...args])
  return { ...h, registered, run }
}

for (const url of REFUSED)
  test(`--app-url ${url} is refused before setup does anything`, async t => {
    const h = setup(t)
    const out = await h.run('--app-url', url)
    assert.equal(out.envelope.status, 'needs_human', out.stdout)
    assert.match(out.data.message, /only at a public HTTPS name without a port/)
    assert.ok(out.data.message.includes(FOLDER), out.data.message)
    assert.deepEqual(h.calls, [])
    assert.ok(!existsSync(h.stateFile), 'nothing is saved')
    // A name of the user's own network over https is refused here only: the server does not look at the name.
    assert.equal(serverTakes(url), /^https:.*\.(localhost|local|internal|home\.arpa)/i.test(url))
  })

test('after setup, such an address changes nothing about the chosen app', async t => {
  const h = setup(t)
  assert.equal((await h.run('--app-url', PUBLIC)).data.complete, true)
  const before = readFileSync(h.stateFile, 'utf8')
  const out = await h.run('--app-url', 'http://localhost:3000')
  assert.ok(out.data.message.includes(FOLDER), out.data.message)
  assert.equal(readFileSync(h.stateFile, 'utf8'), before)
  assert.deepEqual(h.registered, [PUBLIC])
})

test('a public HTTPS address goes on, with a path too', async t => {
  for (const url of [PUBLIC, `${PUBLIC}/login`, `${PUBLIC}:443`]) {
    const h = setup(t)
    const out = await h.run('--app-url', url)
    assert.equal(out.data.complete, true, out.stdout)
    assert.deepEqual(h.registered, [PUBLIC])
    assert.ok(serverTakes(url))
  }
})

test('the menu of the terminal refuses it, too, and what is no address at all names a public one', async () => {
  const choose = url => resolveChoice({}, { kind: 'running_url', url })
  const local = await choose('http://localhost:3000')
  assert.equal(local.kind, 'invalid')
  assert.ok(local.hint.includes(FOLDER))
  for (const url of [
    'not an address',
    'ftp://staging.example.com',
    'https://a:b@staging.example.com',
  ])
    assert.match((await choose(url)).hint, /https:\/\/staging\.example\.com/)
})

test('the question which app to test says that the address has to be public', async t => {
  const h = setup(t)
  const asked = await h.run()
  const offer = asked.envelope.remediation.find(({ command }) => command?.includes('--app-url'))
  assert.match(offer.message, /public HTTPS address/)
})
