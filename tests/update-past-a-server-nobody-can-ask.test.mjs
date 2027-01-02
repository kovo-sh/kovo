/**
 * `kovo setup`, `kovo up` and `kovo lab boot` after an update of the CLI: a scan at work is never cut off without a word, and nothing but
 * such a scan holds the update up. The real CLI and the real stack start run on a stand-in Docker with one server container, a stand-in
 * network and a temp home.
 */
import assert from 'node:assert/strict'
import { writeFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { writeSession } from '../packages/cli/src/rpc.mjs'
import { runJobTask } from '../packages/cli/src/setup-jobs.mjs'
import { restartServer, writeState } from '../packages/cli/src/stack.mjs'
import { cmdUp } from '../packages/cli/src/stack-up.mjs'
import { createContext } from '../packages/cli/src/util.mjs'
import {
  DEFAULT_IMAGE_TAG,
  DEFAULT_KOVO_IMAGE,
  KOVO_IMAGE_REPOSITORY,
} from '../packages/cli/src/version.mjs'
import { encodePayload } from '../packages/cli/src/wire.mjs'
import { harness } from './helpers/cli-setup-harness.ts'
import { SYSTEMS } from './helpers/kovo-machines.mjs'

const OLD_TAG = 'v0.0.7-rc.3'
const OLD = {
  'org.opencontainers.image.version': OLD_TAG,
  'org.opencontainers.image.revision': 'a7af711'.padEnd(40, '0'),
}
const NEW = { 'org.opencontainers.image.version': DEFAULT_IMAGE_TAG }
const TOKEN = 'c'.repeat(64)
const AT_WORK = [{ id: 'run-7', status: 'running', sendsRequests: true }]
const OLD_URL = 'http://127.0.0.1:8000'
const labFileMissing = async () => ({ kind: 'lab_file_missing', path: '.kovo/lab.compose.yml' })
const failed = code => Object.assign(new Error(code), { code })
const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const no = stderr => ({ code: 1, stdout: '', stderr })

/** Setup was made by an older CLI, whose server `world.server` still is; then the CLI was updated. */
async function updated(t) {
  const h = harness(t)
  h.setup.labBoot = labFileMissing
  const first = await h.cli(['setup', '--json', '--app-current'])
  assert.equal(first.envelope.status, 'lab_file_needed', first.stdout)
  const running = {
    kind: 'labeled',
    version: OLD_TAG,
    revision: OLD['org.opencontainers.image.revision'],
  }
  const old = {
    ...{ tag: OLD_TAG, port: 8000, bind: '127.0.0.1', project: 'kovo' },
    server: { pinned: { kind: 'release', tag: OLD_TAG }, running },
  }
  writeState(h.home, old)
  writeSession(h.home, { url: OLD_URL, origin: OLD_URL, token: TOKEN })

  const world = {
    /** Null after `kovo down`, which removes the container. */
    server: {
      labels: OLD,
      port: '8000',
      imageId: 'sha256:old',
      hash: 'older',
      state: { Running: true, Restarting: false, Health: { Status: 'healthy' } },
    },
    /** The image id that the pinned tag names now. */
    pinnedId: 'sha256:new',
    runs: [],
    /** The server's session, as in /data/local-session. */
    token: TOKEN,
    /** Another program at a port: what it answers. */
    others: {},
    silent: false,
    ups: 0,
    replaced: [],
    onImageLook: () => {},
  }
  const startedAt = '2027-01-01T00:00:00Z'
  const runner = async (_command, args, options) => {
    const line = args.join(' ')
    if (args[0] === 'version')
      return ok(JSON.stringify({ Server: { Version: '27.3.1', ApiVersion: '1.47' } }))
    const { server } = world
    if (args[0] === 'compose') {
      if (args.includes('version')) return ok('v2.29.1\n')
      if (args.includes('ps')) return ok(server ? 'kovoid\n' : '')
      if (args.includes('exec'))
        return server && line.includes('/data/local-session') ? ok(world.token) : no('not running')
      const hash = `${options.env.KOVO_IMAGE}|${options.env.KOVO_PORT}`
      if (args.includes('--hash')) return ok(`kovo ${hash}\n`)
      if (args.includes('up')) {
        const port = options.env.KOVO_PORT
        if (world.others[port])
          return no('Bind for 127.0.0.1:8000 failed: port is already allocated')
        world.ups++
        // Compose makes a container anew for other settings, and for another image behind the same name.
        if (!server || server.hash !== hash || server.imageId !== world.pinnedId) {
          if (world.runs.some(run => run.status === 'running')) world.replaced.push('run-7')
          const state = { Running: true, Restarting: false, Health: { Status: 'starting' } }
          world.server = { labels: NEW, port, imageId: world.pinnedId, hash, state }
          world.silent = false
        }
      }
      return ok()
    }
    const isOfServer = args.at(-1) === 'kovo-kovo-1' || args.at(-1) === 'kovoid'
    if (line.includes('config-hash'))
      return server
        ? ok(`${server.state.Running} ${server.hash} ${server.imageId}\n`)
        : no('No such container')
    if (line.includes('{{json .State}}'))
      return server
        ? ok(JSON.stringify({ ...server.state, StartedAt: startedAt }))
        : no('No such container')
    if (args[0] === 'ps' && line.includes('service=kovo')) return ok(server ? 'kovoid\n' : '')
    if (args[0] === 'container' && args[1] === 'inspect' && isOfServer) {
      const labels = {
        'com.docker.compose.project': 'kovo',
        'com.docker.compose.service': 'kovo',
        'com.docker.compose.project.working_dir': h.home,
      }
      return ok(
        JSON.stringify({
          ...{ Id: 'kovoid', Name: '/kovo-kovo-1', Image: server.imageId, Ref: DEFAULT_KOVO_IMAGE },
          ...{ Labels: labels, Created: startedAt, StartedAt: startedAt, Restarts: 0 },
          ...{ Restarting: false, Running: server.state.Running, Mounts: [], Networks: {} },
        }),
      )
    }
    if (args[0] === 'image') {
      world.onImageLook()
      return ok(`${world.pinnedId}\n`)
    }
    if (args[0] === 'inspect') {
      if (isOfServer) return server ? ok(JSON.stringify(server.labels)) : no('No such container')
      world.onImageLook()
      return ok(JSON.stringify(args.at(-1).includes(OLD_TAG) ? OLD : NEW))
    }
    return ok()
  }
  const request = async (url, options) => {
    const { port, pathname } = new URL(url)
    if (world.others[port]) return world.others[port]
    if (world.server?.port !== port || world.silent) throw failed('ECONNREFUSED')
    if (pathname === '/health') return { status: 200, headers: {}, text: 'ok' }
    if (options.headers.cookie !== `kovo_local=${world.token}`)
      return { status: 401, headers: {}, text: '{"error":"Local session required."}' }
    const data = { projects: [], recentRuns: [], openRuns: world.runs }
    return { status: 200, headers: {}, text: JSON.stringify(encodePayload({ result: data }).t) }
  }
  const host = {
    runner,
    request,
    readTextFile: path => {
      throw Object.assign(new Error(`ENOENT: ${path}`), { code: 'ENOENT' })
    },
    sleep: async () => {},
  }
  const withEngine = ctx => ({ ...ctx, stackRuntime: h.readyRuntime })
  const setup = {
    ...{ startStack: undefined, readContainerSessionToken: undefined, loadImages: async () => {} },
    restartServer: (ctx, home, lines) => restartServer(withEngine(ctx), home, lines),
    checkHealth: async (ctx, conn) => {
      try {
        const res = await request(`${conn.url}/health`, { headers: {} })
        return { ok: res.status === 200, status: res.status, degraded: false }
      } catch (error) {
        return { ok: false, status: 0, degraded: false, error: error.code }
      }
    },
  }
  const cli = (args, more = {}, clock = {}) =>
    h.cli(args, { ...host, ...clock, setup: { ...setup, ...more } })
  let out = ''
  const upCtx = withEngine({
    ...createContext({
      ...{ ...host, env: {}, homedir: h.home, platform: 'linux' },
      stdout: text => void (out += text),
      stderr: () => {},
    }),
  })
  const up = async flags => {
    out = ''
    await cmdUp(upCtx, { json: true, dir: h.home, ...flags }, { setup: h.setup })
    return JSON.parse(out)
  }
  return { ...h, world, cli, up, old }
}

const HTML = { 'content-type': 'text/html' }
const ELSES = {
  'a server of files': { status: 404, headers: HTML, text: '<h1>Not Found</h1>' },
  'the dev server of an app, which answers every path': {
    ...{ status: 200, headers: HTML },
    text: '<!doctype html><div id="root"></div>',
  },
}

for (const [what, answer] of Object.entries(ELSES)) {
  test(`after kovo down and an update, ${what} at Kovo's old port does not keep kovo up --port from starting Kovo`, async t => {
    const { world, up } = await updated(t)
    world.server = null
    world.others['8000'] = answer
    const started = await up({ port: '8123' })
    assert.equal(started.status, 'ok')
    assert.equal(world.server.port, '8123')
  })
}

test('after kovo down and an update, kovo setup names the port that the dev server of an app has, not a scan', async t => {
  const { world, cli } = await updated(t)
  world.server = null
  world.others['8000'] = ELSES['the dev server of an app, which answers every path']
  const { envelope, stdout } = await cli(['setup', '--json'])
  assert.match(envelope.data.message, /already allocated/, stdout)
})

test('an update goes on by itself when the session on this computer was ended in the dashboard and no scan is open', async t => {
  const { world, cli } = await updated(t)
  // "Sign out everywhere": the server has a new token, and session.json has the old one.
  world.token = 'd'.repeat(64)
  const { envelope, stdout } = await cli(['setup', '--json'])
  assert.equal(envelope.status, 'lab_file_needed', stdout)
  assert.equal(world.ups, 1)
})

test('kovo up goes on the same way with an ended session', async t => {
  const { world, up } = await updated(t)
  world.token = 'd'.repeat(64)
  assert.equal((await up({})).status, 'ok')
})

test('an older server that is still at its start holds nothing up', async t => {
  const { world, cli } = await updated(t)
  world.silent = true
  world.server.state.Health = { Status: 'starting' }
  const { envelope, stdout } = await cli(['setup', '--json'])
  assert.equal(envelope.status, 'lab_file_needed', stdout)
  assert.equal(world.ups, 1)
})

/** A server that runs and gives no answer: nobody can say whether it has a scan, and here it does. */
async function silentWithScan(t) {
  const made = await updated(t)
  made.world.runs = AT_WORK
  made.world.silent = true
  made.world.server.state.Health = { Status: 'unhealthy', FailingStreak: 4 }
  return made
}

test('a server that runs and gives no answer may have a scan: setup stops, and names the command that goes on', async t => {
  const { world, cli } = await silentWithScan(t)
  const { envelope, stdout } = await cli(['setup', '--json'])
  assert.equal(envelope.status, 'needs_human', stdout)
  assert.match(envelope.data.message, /could not check whether a scan is at work/)
  assert.equal(world.ups, 0)
  const { command } = envelope.remediation.at(-1)
  assert.match(command, /^kovo setup .*--force/)
  const forced = await cli(command.split(' ').slice(1))
  assert.equal(forced.envelope.status, 'lab_file_needed', forced.stdout)
  assert.equal(world.ups, 1)
})

test('kovo up and kovo lab boot stop the same way, and kovo up --force goes on', async t => {
  const { world, cli, up } = await silentWithScan(t)
  await assert.rejects(up({}), { status: 'needs_human' })
  const { envelope, stdout } = await cli(['lab', 'boot', '--json'])
  assert.equal(envelope.status, 'needs_human', stdout)
  assert.deepEqual([world.ups, world.replaced], [0, []])
  assert.equal((await up({ force: true })).status, 'ok')
  assert.equal(world.ups, 1)
})

for (const [system, { make, skip }] of Object.entries(SYSTEMS))
  test(
    `${system}: after kovo down and an update, kovo setup leaves the start of the machine to its background job`,
    { skip },
    async t => {
      const pc = make(t)
      const { home, world } = pc
      await world.ready?.()
      const revision = OLD['org.opencontainers.image.revision']
      writeState(home, {
        ...{ tag: OLD_TAG, port: 8000, bind: '127.0.0.1', project: 'kovo' },
        server: {
          pinned: { kind: 'release', tag: OLD_TAG },
          running: { kind: 'labeled', version: OLD_TAG, revision },
        },
      })
      writeSession(home, { url: OLD_URL, origin: OLD_URL, token: TOKEN })
      const down = await pc.cli('down', '--json')
      assert.equal(world.on, false, down.said)
      world.did.length = 0
      const atSpawn = []
      world.setup = {
        browserSignIn: async () => ({
          ...{ kind: 'needs_human', reason: 'Waiting for the sign-in.', action: 'Sign in.' },
          url: 'https://openrouter.ai/auth',
        }),
        spawnJob: () => async (_home, name) => {
          atSpawn.push({ name, did: [...world.did], on: world.on })
          // The job takes longer than a call waits for it.
          const { now } = Date
          t.mock.method(Date, 'now', () => now() + 60_000)
          return process.pid
        },
      }
      const { said } = await pc.cli('setup', '--json')
      assert.deepEqual(atSpawn, [{ name: 'start', did: [], on: false }], said)
    },
  )

test('kovo up repairs a session.json that nobody can read, as before, and --force gets past it', async t => {
  for (const flags of [{}, { force: true }]) {
    const { world, up, home } = await updated(t)
    writeFileSync(join(home, 'session.json'), '{"version":1,"tok', { mode: 0o600 })
    assert.equal((await up(flags)).status, 'ok')
    assert.equal(world.ups, 1)
  }
})

test('the image behind the same name was replaced: kovo up does not end the scan without a word', async t => {
  const { world, up } = await updated(t)
  assert.equal((await up({})).status, 'ok')
  world.runs = AT_WORK
  // `--pull` brings another image for the tag, as for a local KOVO_IMAGE that was built again.
  world.pinnedId = 'sha256:newer'
  await up({ pull: true }).catch(error => assert.equal(error.status, 'needs_human'))
  assert.deepEqual(world.replaced, [])
})

test('the command that kovo up --no-wait names for later is the same one', async t => {
  const { world, up } = await updated(t)
  world.runs = AT_WORK
  // As `cli.mjs` gives the flags of `kovo up --no-wait --json`.
  await assert.rejects(up({ wait: false }), error => {
    const [, again] = error.remediation.map(({ command }) => command)
    assert.match(again, /--no-wait/)
    return true
  })
})

test('a scan that starts while kovo lab boot looks at the images: the answer names the lab boot, not only kovo up', async t => {
  const { world, cli } = await updated(t)
  world.onImageLook = () => void (world.runs = AT_WORK)
  const { envelope, stdout } = await cli(['lab', 'boot', '--json'])
  assert.deepEqual(world.replaced, [])
  assert.equal(envelope.status, 'needs_human', stdout)
  assert.ok(
    envelope.remediation.some(({ command }) => command?.startsWith('kovo lab boot')),
    stdout,
  )
})

test('a question that the start job left is not shown once its scan is over', async t => {
  const { world, cli } = await updated(t)
  const jobs = []
  let loaded
  const images = new Promise(resolve => (loaded = resolve))
  let now = Date.now()
  const clock = {
    now: () => now,
    sleep: async ms => {
      now += ms
      await new Promise(resolve => setImmediate(resolve))
    },
  }
  const more = {
    loadImages: () => images,
    spawnJob: (ctx, deps) => async (home, name, task, startedAt) => {
      jobs.push(runJobTask(ctx, home, name, task, deps, startedAt))
      return process.pid
    },
  }
  const first = await cli(['setup', '--json'], more, clock)
  assert.equal(first.data.job?.kind, 'running', first.stdout)
  // The scan starts while the images download, and is over before the agent asks again.
  world.runs = AT_WORK
  loaded()
  await Promise.all(jobs)
  world.runs = []
  const next = await cli(['setup', '--json'], more, clock)
  await Promise.all(jobs)
  assert.doesNotMatch(next.stdout, /a scan is at work/)
})
