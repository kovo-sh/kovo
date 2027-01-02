/**
 * A lab comes back after a computer restart, on a real engine (`bringLabUp` in `packages/cli/src/lab-up-failure.mjs`),
 * without the Kovo server: a database stand-in that answers only 8 seconds after its start, a one-time migration and a
 * one-time seed after it, and an app that waits for the seed alone and exits at once when the database does not answer. A
 * labelled seed nobody waits for makes the boot's first `up --wait` fail, so its second call runs too.
 *
 * - every container is killed and the lab restarted, 5 times: it comes back each time, and each one-time container ran once;
 * - control: the call an older Kovo made, without the waits the finished ones hand on, leaves the app exited;
 * - a one-time container whose start is given up reads as Kovo expects, and the next boot runs it.
 *
 * Runs only under `KOVO_REQUIRE_DOCKER_TESTS=1`, and then fails when there is no engine. It pulls one pinned image.
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { request } from 'node:http'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { pathToFileURL } from 'node:url'
import { promisify } from 'node:util'

const SRC = resolve(import.meta.dirname, '..', 'packages', 'cli', 'src')
const cli = (file: string) => import(pathToFileURL(join(SRC, file)).href)
const { GATE_IMAGE }: any = await cli('lab-egress.mjs')
const { containerStops }: any = await cli('lab-boot-diagnostics.mjs')
const { bringLabUp }: any = await cli('lab-up-failure.mjs')
const { LAB_UP_ARGS }: any = await cli('lab-boot.mjs')

const REQUIRE_DOCKER = process.env['KOVO_REQUIRE_DOCKER_TESTS'] === '1'
const RESTARTS = 5
type Res = { code: number; stdout: string; stderr: string }

const execFileAsync = promisify(execFile)
/** One docker command run to its end, whatever its exit code. */
async function run(args: string[], options: { input?: Buffer } = {}): Promise<Res> {
  const running = execFileAsync('docker', args, { maxBuffer: Infinity })
  running.child.stdin?.end(options.input)
  return running.then(
    ({ stdout, stderr }) => ({ code: 0, stdout, stderr }),
    error => ({ code: Number(error.code) || 1, stdout: error.stdout, stderr: error.stderr }),
  )
}
async function docker(...args: string[]): Promise<string> {
  const res = await run(args)
  assert.equal(res.code, 0, `docker ${args.slice(0, 3).join(' ')}: ${res.stderr}`)
  return res.stdout.trim()
}

const DATABASE = "setTimeout(() => require('net').createServer(s => s.end()).listen(5432), 8000)"
const HEALTH =
  "require('net').connect(5432, '127.0.0.1').on('connect', () => process.exit(0)).on('error', () => process.exit(1))"
/** Exits 1 at once when the database does not answer. */
const ask = (then: string) =>
  `require('net').connect(5432, 'db').on('error', e => { console.log('no database: ' + e.code); process.exit(1) })` +
  `.on('connect', () => { console.log('ran'); ${then} })`
const node = (script: string, more: object = {}) => ({
  image: GATE_IMAGE,
  user: 'node',
  cap_drop: ['ALL'],
  security_opt: ['no-new-privileges:true'],
  read_only: true,
  networks: ['default'],
  entrypoint: ['node', '-e', script],
  ...more,
})
const after = (service: string, condition: string) => ({ depends_on: { [service]: { condition } } })
const ONCE = ask('process.exit(0)')
const SERVICES = {
  // Its data outlives a restart: a store that forgets is filled again (`lab-fills-lost-data-docker.test.ts`).
  db: node(DATABASE, {
    volumes: ['data:/data'],
    healthcheck: { test: ['CMD', 'node', '-e', HEALTH], interval: '1s', retries: 60 },
  }),
  migrate: node(ONCE, after('db', 'service_healthy')),
  seed: node(ONCE, after('migrate', 'service_completed_successfully')),
  app: node(ask('setInterval(() => {}, 1000)'), after('seed', 'service_completed_successfully')),
  extra: node(ONCE, {
    ...after('app', 'service_started'),
    labels: { 'sh.kovo.one-shot': 'true' },
  }),
}
const ONE_TIME = ['migrate', 'seed', 'extra']

async function lab(t: TestContext) {
  const version = await run(['compose', 'version', '--short'])
  assert.equal(version.code, 0, `this test needs Docker with Compose: ${version.stderr}`)
  t.diagnostic(`Compose ${version.stdout.trim()}`)
  const dir = mkdtempSync(join(tmpdir(), 'kovo-restart-order-'))
  const project = `kovo-lab-restart-order-${randomBytes(4).toString('hex')}`
  const file = join(dir, 'lab.compose.yml')
  // Its own subnet: an engine with many networks runs out of the ones it hands out.
  const ipam = { config: [{ subnet: `10.214.${randomBytes(1)[0]}.0/24` }] }
  const networks = { default: { internal: true, ipam } }
  writeFileSync(file, JSON.stringify({ services: SERVICES, networks, volumes: { data: {} } }))
  const compose = (args: string[], options?: { input?: Buffer }) =>
    run(['compose', '-p', project, '-f', file, ...args], options)
  t.after(async () => {
    const down = await compose(['down', '--volumes', '--remove-orphans', '--timeout', '0'])
    rmSync(dir, { recursive: true, force: true })
    assert.equal(down.code, 0, down.stderr)
  })
  const config = await compose(['config', '--format', 'json'])
  assert.equal(config.code, 0, config.stderr)
  const engine = { kovoProject: `${project}-none`, docker: run, compose }
  // Like Kovo's own override, it says for each service which capabilities it drops.
  const drops = Object.keys(SERVICES).map(name => [name, { cap_drop: ['ALL'] }])
  const override = JSON.stringify({ services: Object.fromEntries(drops) })
  const up = async (attempt: 'boot' | 'restart', seeded = new Set<string>()) =>
    bringLabUp(
      { now: Date.now },
      {
        attempt,
        engine,
        boot: { project, before: await containerStops(engine, project) },
        lab: compose,
        override,
        deadline: Date.now() + 120_000,
        model: JSON.parse(config.stdout),
        recreate: false,
        seeded,
        place: { root: dir, hostRoot: dir },
      },
    )
  const id = (service: string) => docker('ps', '-aq', '--filter', `name=^${project}-${service}-1$`)
  const state = async (service: string) =>
    docker('inspect', '-f', '{{.State.Status}} {{.State.ExitCode}}', await id(service))
  /** How often a one-time container ran: a container keeps the log of every run. */
  const ran = async (service: string) =>
    (await docker('logs', await id(service))).split('\n').filter(line => line === 'ran').length
  /** What a computer restart leaves: everything that ran was killed. */
  const kill = async () => {
    const running = (
      await docker('ps', '-q', '--filter', `label=com.docker.compose.project=${project}`)
    ).split('\n')
    await docker('kill', ...running)
  }
  return { compose, override, up, id, state, ran, kill }
}

test(
  'a lab with finished one-time containers comes back after every restart, and none of them runs twice',
  {
    skip: !REQUIRE_DOCKER && 'set KOVO_REQUIRE_DOCKER_TESTS=1',
  },
  async t => {
    const { compose, override, up, id, state, ran, kill } = await lab(t)
    const booted = await up('boot')
    assert.equal(booted.kind, 'up', JSON.stringify(booted))
    const app = await id('app')
    for (let i = 1; i <= RESTARTS; i++) {
      await kill()
      assert.equal(await state('app'), 'exited 137')
      const begun = Date.now()
      assert.deepEqual(await up('restart'), { kind: 'up', refilled: false, doubts: [] })
      t.diagnostic(
        `restart ${i} of ${RESTARTS}: up after ${Math.round((Date.now() - begun) / 100) / 10} s`,
      )
      // An app that found no database exits at once, but `up` may not have waited to see it.
      await delay(1_000)
      assert.equal(await state('app'), 'running 0')
      t.diagnostic(
        (await id('app')) === app ? 'the app kept its container' : 'the app got a new container',
      )
      for (const service of ONE_TIME) assert.equal(await ran(service), 1, `${service} ran once`)
    }

    await kill()
    const old = await compose(['-f', '-', ...LAB_UP_ARGS, '--no-deps', 'app', 'db'], {
      input: Buffer.from(override),
    })
    await delay(1_000)
    assert.equal(
      await state('app'),
      'exited 1',
      'control: without the waits handed on, the app finds no database',
    )
    t.diagnostic(
      `control: the call of an older Kovo ended with exit ${old.code}, and the app exited 1`,
    )
  },
)

/** Ask the engine to start a container and hang up after `ms`, as Compose does when it gives up. */
function startAndHangUp(socketPath: string, id: string, ms: number): Promise<void> {
  return new Promise(done => {
    const req = request({ socketPath, method: 'POST', path: `/containers/${id}/start` }, res => {
      res.resume()
      res.on('close', done)
    })
    req.on('error', () => done())
    req.end()
    setTimeout(() => req.destroy(), ms)
  })
}

test(
  'a one-time container whose start was given up reads as exited 128, and the next start runs it',
  {
    skip: !REQUIRE_DOCKER && 'set KOVO_REQUIRE_DOCKER_TESTS=1',
  },
  async t => {
    const host = await docker('context', 'inspect', '-f', '{{.Endpoints.docker.Host}}')
    const at = process.env['DOCKER_HOST'] ?? host
    if (!at.startsWith('unix://')) return t.skip('hanging up needs the unix socket of the engine')
    const { up, id, state, ran, kill } = await lab(t)
    assert.equal((await up('boot')).kind, 'up')
    await kill()
    const seed = await id('seed')
    // The moment the engine notices differs by machine: ask with ever longer patience.
    let given = false
    for (let ms = 2; !given && ms <= 80; ms += 2) {
      await startAndHangUp(at.slice('unix://'.length), seed, ms)
      await docker('wait', seed)
      given = (await state('seed')) === 'exited 128'
    }
    assert.ok(given, 'the engine never left the start half done')
    assert.match(await docker('inspect', '-f', '{{.State.Error}}', seed), /context canceled/)
    const before = await ran('seed')
    assert.deepEqual(await up('restart'), { kind: 'up', refilled: false, doubts: [] })
    // Compose before 2.40 makes a new container, with a log of its own, for a service whose waits changed.
    const runs = (await id('seed')) === seed ? before + 1 : 1
    assert.deepEqual([await ran('seed'), await state('seed')], [runs, 'exited 0'])
    assert.equal(await state('app'), 'running 0')
  },
)

test(
  'a seed that runs once per lab data stays out of a boot, and the app still waits for the database',
  {
    skip: !REQUIRE_DOCKER && 'set KOVO_REQUIRE_DOCKER_TESTS=1',
  },
  async t => {
    const { compose, up, id, state, ran } = await lab(t)
    assert.equal((await up('boot')).kind, 'up')
    const seeded = new Set(['seed'])
    assert.equal((await up('boot', seeded)).kind, 'up')
    assert.equal(await ran('seed'), 1)
    // As after a `down` that kept the volumes: no container is left, not even the seed's.
    const down = await compose(['down', '--timeout', '0'])
    assert.equal(down.code, 0, down.stderr)
    assert.equal((await up('boot', seeded)).kind, 'up')
    assert.deepEqual([await id('seed'), await state('app')], ['', 'running 0'])
  },
)
