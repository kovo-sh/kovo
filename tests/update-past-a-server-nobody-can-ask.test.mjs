/**
 * `kovo setup` after an update of the CLI: a scan at work is never cut off without a word, and nothing but such a scan holds the update
 * up. The real CLI and the real stack start run on a stand-in Docker with one server container, a stand-in
 * network and a temp home.
 */
import assert from 'node:assert/strict'
import { readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { writeSession } from '../packages/cli/src/rpc.mjs'
import { SETUP_LINES } from '../packages/cli/src/setup-job-poll.mjs'
import { runJobTask } from '../packages/cli/src/setup-jobs.mjs'
import { restartServer, startStack, writeState } from '../packages/cli/src/stack.mjs'
import { writeStarted } from '../packages/cli/src/stack-started.mjs'
import { CliError, createContext } from '../packages/cli/src/util.mjs'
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
    hangs: false,
    ups: 0,
    replaced: [],
    onImageLook: () => {},
  }
  const startedAt = '2027-01-01T00:00:00Z'
  const runner = async (command, args, options) => {
    const line = args.join(' ')
    // What a command that only looks asks, to find the Docker that answers.
    if (command === 'uname') return ok('x86_64\n')
    if (command === 'id') return ok(args[0] === '-u' ? '1000\n' : 'ana\n')
    if (command === 'podman') return no('not here')
    if (args[0] === '--version') return ok('Docker version 27.3.1\n')
    if (args[0] === 'info')
      return ok(line.includes('DockerRootDir') ? '/var/lib/docker\n' : '27.3.1\n')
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
    // It takes the connection and never answers: the request ends at its own time-out (`http.mjs`).
    if (world.hangs) throw new CliError(`Request to ${OLD_URL} timed out after 3s.`)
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
    restartServer: (ctx, home) => restartServer(withEngine(ctx), home),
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
  const startCtx = withEngine(
    createContext({
      ...{ ...host, env: {}, homedir: h.home, platform: 'linux' },
      ...{ stdout: () => {}, stderr: () => {} },
    }),
  )
  /** The start of the stack that setup makes. */
  const start = flags => startStack(startCtx, { json: true, dir: h.home, ...flags }, SETUP_LINES)
  return { ...h, world, cli, start, old }
}

test('after kovo down and an update, kovo setup names the port that the dev server of an app has, not a scan', async t => {
  const { world, cli } = await updated(t)
  world.server = null
  world.others['8000'] = {
    ...{ status: 200, headers: { 'content-type': 'text/html' } },
    text: '<!doctype html><div id="root"></div>',
  }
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

test('a server that hangs: the call itself asks, as a job would take longer to find out than a call waits for it', async t => {
  const { world, cli, home } = await silentWithScan(t)
  Object.assign(world, { silent: false, hangs: true })
  // Kovo runs in the Docker of the user, which answers also a call that only looks.
  const path = join(home, 'setup-state.json')
  const runtime = { setting: 'native', engine: 'native' }
  const state = { ...JSON.parse(readFileSync(path, 'utf8')), runtime }
  writeFileSync(path, JSON.stringify(state), { mode: 0o600 })
  writeStarted(home, { fingerprint: null, engine: 'docker', host: null })
  const spawnJob = () => async (_home, name) => assert.fail(`no job expected: ${name}`)
  const { envelope, stdout } = await cli(['setup', '--json'], { spawnJob })
  assert.equal(envelope.status, 'needs_human', stdout)
  assert.match(envelope.data.message, /could not check whether a scan is at work/)
  assert.match(envelope.remediation.at(-1).command, /^kovo setup .*--force/)
})

/** The CLI on a computer with Kovo's own Docker was updated; the older server is the last one that ran there. */
async function updatedMachine(t, make) {
  const pc = make(t)
  await pc.world.ready?.()
  const revision = OLD['org.opencontainers.image.revision']
  writeState(pc.home, {
    ...{ tag: OLD_TAG, port: 8000, bind: '127.0.0.1', project: 'kovo' },
    server: {
      pinned: { kind: 'release', tag: OLD_TAG },
      running: { kind: 'labeled', version: OLD_TAG, revision },
    },
  })
  writeSession(pc.home, { url: OLD_URL, origin: OLD_URL, token: TOKEN })
  return pc
}

for (const [system, { make, skip }] of Object.entries(SYSTEMS)) {
  const REMOTE = 'https://kovo.example.com'
  for (const [what, prepare] of Object.entries({
    'after kovo down': async pc => {
      const down = await pc.cli('down', '--json')
      assert.equal(pc.world.on, false, down.said)
    },
    'after kovo down, with another program at the port and the session of another server':
      async pc => {
        await pc.cli('down', '--json')
        writeSession(pc.home, { url: REMOTE, origin: REMOTE, token: TOKEN })
        pc.world.healthy = true
      },
    'with a machine that is on and a Docker that does not answer': async ({ world }) => {
      const { runner } = world
      world.runner = async (cmd, args, options) =>
        /docker.* (info|version|ps|inspect|image|container|compose) /.test(
          `${cmd} ${args.join(' ')} `,
        )
          ? no('Cannot connect to the Docker daemon')
          : runner(cmd, args, options)
    },
  }))
    test(
      `${system}: an update ${what}: kovo setup leaves the start of the machine to its background job`,
      { skip },
      async t => {
        const pc = await updatedMachine(t, make)
        const { world } = pc
        await prepare(pc)
        world.did.length = 0
        const atSpawn = []
        world.setup = {
          browserSignIn: async () => ({
            ...{ kind: 'needs_human', reason: 'Waiting for the sign-in.', action: 'Sign in.' },
            url: 'https://openrouter.ai/auth',
          }),
          spawnJob: () => async (_home, name) => {
            atSpawn.push({ name, did: [...world.did] })
            // The job takes longer than a call waits for it.
            const { now } = Date
            t.mock.method(Date, 'now', () => now() + 60_000)
            return process.pid
          },
        }
        const { said } = await pc.cli('setup', '--json')
        assert.deepEqual(atSpawn, [{ name: 'start', did: [] }], said)
      },
    )

  test(
    `${system}: a server that answers is asked also when Kovo's own Docker counts as off, before anything starts`,
    { skip },
    async t => {
      const pc = await updatedMachine(t, make)
      const { world } = pc
      // As on Windows, where the first start of a newer CLI has to replace the Docker of an older one, and would end the scan with it.
      Object.assign(world, { on: false, healthy: true, runs: AT_WORK })
      world.did.length = 0
      const { said } = await pc.cli('setup', '--json')
      assert.match(said, /a scan is at work on it \(run-7\)/)
      assert.deepEqual([world.did, world.on], [[], false])
    },
  )
}

test('the image behind the same name was replaced: a start of setup does not end the scan without a word', async t => {
  const { world, start } = await updated(t)
  await start({})
  assert.equal(world.ups, 1)
  world.runs = AT_WORK
  // `--pull` brings another image for the tag, as for a local KOVO_IMAGE that was built again.
  world.pinnedId = 'sha256:newer'
  await assert.rejects(start({ pull: true }), { status: 'needs_human' })
  assert.deepEqual(world.replaced, [])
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
