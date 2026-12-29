/**
 * Services that share a new volume, on a real engine (`packages/cli/src/lab-shared-volumes.mjs`, `bringLabUp`), without the Kovo
 * server. Docker fills an empty volume from the image while it creates a container, and two at once collide there:
 *
 * - two and four services on one volume of some thousand files, 20 starts in a row, the volume removed before each: each start works
 *   and each service has every file;
 * - the containers made ahead are the ones that start, also next to Kovo's gate, a dependency and a shared network;
 * - after a collision Kovo removes the half-filled volume and starts again, while Docker still fills it for another container;
 * - a creation that fails half way through the files, for example on a volume that is too small, ends the start with Docker's reason,
 *   and the volume goes, so that the next start fills it from the beginning.
 *
 * Without that, two of 20 starts of the four services failed on Docker 29.10. Runs only under `KOVO_REQUIRE_DOCKER_TESTS=1`, and
 * then fails when there is no engine. It pulls one pinned image and builds a small one on it.
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { pathToFileURL } from 'node:url'
import { promisify } from 'node:util'

const SRC = resolve(import.meta.dirname, '..', 'packages', 'cli', 'src')
const cli = (file: string) => import(pathToFileURL(join(SRC, file)).href)
const { egressOverride, GATE_IMAGE }: any = await cli('lab-egress.mjs')
const { containerStops }: any = await cli('lab-boot-diagnostics.mjs')
const { labCompose }: any = await cli('lab-repo-config.mjs')
const { bringLabUp }: any = await cli('lab-up-failure.mjs')

const STARTS = 20
type Res = { code: number; stdout: string; stderr: string }
type Options = { input?: Buffer }
type Compose = (args: string[], options?: Options) => Promise<Res & { refused?: object }>

const execFileAsync = promisify(execFile)
/** One docker command run to its end, whatever its exit code. */
async function run(args: string[], options: Options = {}): Promise<Res> {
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

/** 400 packages of 10 files, with the links that package managers put into `.bin`. */
const FILL = `
const fs = require('node:fs')
fs.mkdirSync('/app/node_modules/.bin', { recursive: true })
for (let p = 0; p < 400; p++) {
  fs.mkdirSync('/app/node_modules/p' + p + '/lib', { recursive: true })
  for (let f = 0; f < 10; f++) fs.writeFileSync('/app/node_modules/p' + p + '/lib/' + f + '.js', p + ' ' + f)
  fs.symlinkSync('../p' + p + '/lib/0.js', '/app/node_modules/.bin/p' + p)
}`
const COUNT =
  "console.log(require('fs').readdirSync('/app/node_modules', { recursive: true }).length)"
const FILES = 1 + 400 * (1 + 1 + 10 + 1)

/** Fails when the other name that a link gives a service leads nowhere. */
const LINKED = "require('dns').lookup('store', error => process.exit(error ? 1 : 0))"

async function image(t: TestContext): Promise<string> {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-shared-volume-image-'))
  const name = `kovo-shared-volume-test:${randomBytes(4).toString('hex')}`
  t.after(async () => {
    rmSync(dir, { recursive: true, force: true })
    await docker('image', 'rm', '-f', name)
  })
  writeFileSync(join(dir, 'fill.js'), FILL)
  const lines = [`FROM ${GATE_IMAGE}`, 'COPY fill.js /fill.js', 'RUN node /fill.js', 'USER node']
  writeFileSync(join(dir, 'Dockerfile'), lines.join('\n'))
  await docker('build', '-q', '-t', name, dir)
  return name
}

/** `gated`: with the network gate Kovo adds to every lab. `nodemods`: how the lab file declares the volume. */
async function lab(
  t: TestContext,
  services: Record<string, object>,
  { gated = false, nodemods = {} }: { gated?: boolean; nodemods?: object } = {},
) {
  const version = await docker('compose', 'version', '--short')
  const engineVersion = await docker('version', '--format', '{{.Server.Version}}')
  t.diagnostic(`Compose ${version}, Docker ${engineVersion}`)
  const dir = mkdtempSync(join(tmpdir(), 'kovo-shared-volume-'))
  const project = `kovo-lab-shared-volume-${randomBytes(4).toString('hex')}`
  const file = join(dir, 'lab.compose.yml')
  // Its own subnet: an engine with many networks runs out of the ones it hands out.
  const net = `10.216.${randomBytes(1)[0]}`
  const ipam = { config: [{ subnet: `${net}.0/24` }] }
  const networks = gated ? {} : { networks: { default: { internal: true, ipam } } }
  writeFileSync(file, JSON.stringify({ services, ...networks, volumes: { nodemods } }))
  const compose = async (args: string[], options?: Options) =>
    run(['compose', '-p', project, '-f', file, ...args], options)
  let override = '{"services":{}}'
  const down = async () => {
    // With what Kovo adds: the gate has a network of its own.
    const args = ['-f', '-', 'down', '--volumes', '--remove-orphans', '--timeout', '0']
    const done = await compose(args, { input: Buffer.from(override) })
    assert.equal(done.code, 0, done.stderr)
  }
  t.after(async () => {
    await down()
    rmSync(dir, { recursive: true, force: true })
  })
  const config = await compose(['config', '--format', 'json'])
  assert.equal(config.code, 0, config.stderr)
  const model = JSON.parse(config.stdout)
  const range = { subnet: `${net}.0/24`, ipRange: `${net}.0/25`, gateway: `${net}.1` }
  const subnet = { default: { ...range, gate: `${net}.254` } }
  if (gated) override = egressOverride(override, model, [], subnet, { kind: 'off' })
  const calls: string[][] = []
  const engine = {
    kovoProject: `${project}-none`,
    docker: run,
    compose: (args: string[], options?: Options) => run(['compose', ...args], options),
  }
  const kovoCompose: Compose = labCompose(engine, {
    ...{ repo: dir, project, args: ['-p', project, '-f', file], env: {} },
  })
  const up = async (attempt: 'boot' | 'restart', through = (inner: Compose): Compose => inner) => {
    calls.length = 0
    const sent = through(kovoCompose)
    const seen: Compose = (args, options) => {
      calls.push(args)
      return sent(args, options)
    }
    return bringLabUp(
      { now: Date.now, sleep: (ms: number) => delay(ms) },
      {
        ...{ attempt, engine, lab: seen, override, model },
        boot: { project, before: await containerStops(engine, project) },
        ...{ deadline: Date.now() + 120_000, recreate: false, seeded: new Set() },
        place: { root: dir, hostRoot: dir },
      },
    )
  }
  const ids = async () =>
    (await docker('ps', '-aq', '--filter', `label=com.docker.compose.project=${project}`))
      .split('\n')
      .sort()
  const files = async (service: string) =>
    Number(await docker('exec', `${project}-${service}-1`, 'node', '-e', COUNT))
  return { project, calls, compose, up, down, ids, files, volume: `${project}_nodemods` }
}

const service = (from: string, more: object = {}) => ({
  ...{ image: from, init: true, cap_drop: ['ALL'], security_opt: ['no-new-privileges:true'] },
  entrypoint: ['node', '-e', 'setInterval(() => {}, 1000)'],
  volumes: ['nodemods:/app/node_modules'],
  ...more,
})

const required = process.env['KOVO_REQUIRE_DOCKER_TESTS'] === '1'
const skip = required ? false : 'set KOVO_REQUIRE_DOCKER_TESTS=1 to run it on a real engine'

for (const names of [
  ['web', 'worker'],
  ['cron', 'mailer', 'web', 'worker'],
])
  test(
    `${names.length} services fill one new volume, ${STARTS} times in a row`,
    { skip },
    async t => {
      const from = await image(t)
      const it = await lab(t, Object.fromEntries(names.map(name => [name, service(from)])))
      const failures: string[] = []
      let spent = 0
      for (let start = 0; start < STARTS; start++) {
        const began = Date.now()
        const started = await it.up('boot')
        spent += Date.now() - began
        if (started.kind === 'up')
          for (const name of names) assert.equal(await it.files(name), FILES, name)
        else failures.push(started.up.stderr.trim().split('\n').at(-1))
        await it.down()
      }
      t.diagnostic(
        `${failures.length} of ${STARTS} starts failed; ${Math.round(spent / STARTS)} ms each`,
      )
      assert.deepEqual(failures, [])
    },
  )

test(
  'the containers made ahead are the ones that start, and a filled volume needs none',
  { skip },
  async t => {
    const from = await image(t)
    const healthcheck = { test: ['CMD', 'true'], interval: '1s' }
    const services = {
      db: service(from, { volumes: [], healthcheck }),
      web: service(from, { healthcheck, depends_on: { db: { condition: 'service_healthy' } } }),
      beside: service(from, { network_mode: 'service:web' }),
      api: service(from, { links: ['db:store'] }),
      worker: service(from),
    }
    const it = await lab(t, services, { gated: true })
    const ahead: string[] = []
    const booted = await it.up('boot', inner => async (args, options) => {
      const res = await inner(args, options)
      if (args.includes('--no-start')) ahead.push(...(await it.ids()))
      return res
    })
    assert.equal(booted.kind, 'up', JSON.stringify(booted))
    const all = await it.ids()
    assert.equal(all.length, 6, 'with the gate')
    assert.ok(ahead.length > 3 && ahead.every(id => all.includes(id)), 'none was made twice')
    for (const name of ['api', 'web', 'beside', 'worker']) assert.equal(await it.files(name), FILES)
    await docker('exec', `${it.project}-api-1`, 'node', '-e', LINKED)

    for (const attempt of ['restart', 'boot'] as const) {
      assert.equal((await it.compose(['stop', '--timeout', '0'])).code, 0)
      const again = await it.up(attempt)
      assert.equal(again.kind, 'up', JSON.stringify(again))
      assert.ok(!it.calls.some(args => args.includes('--no-start')), attempt)
      assert.deepEqual(await it.ids(), all)
    }
  },
)

test(
  'after a collision the half-filled volume goes, and the second start fills it',
  { skip },
  async t => {
    const from = await image(t)
    const it = await lab(t, { web: service(from), worker: service(from) })
    let collided = false
    const late: Promise<Res>[] = []
    const started = await it.up('boot', inner => async (args, options) => {
      if (collided || args.includes('--no-start')) return inner(args, options)
      collided = true
      // What a collision leaves: a container that never ran, a part of the files, and Docker still busy with another container.
      await inner(['up', '--no-start'], options)
      const drop = "require('fs').rmSync('/v/p7', { recursive: true })"
      const mount = `${it.volume}:/v`
      await docker(
        'run',
        '--rm',
        '--user',
        '0',
        '-v',
        mount,
        '--entrypoint',
        'node',
        from,
        '-e',
        drop,
      )
      late.push(run(['create', '-v', `${it.volume}:/app/node_modules`, from]))
      const refused = { kind: 'refused', services: ['worker'], error: 'file exists', port: null }
      const said = { code: 1, stdout: '', stderr: 'file exists' }
      return { ...said, refused: { ...refused, collidedIn: it.volume } }
    })
    const other = await Promise.all(late)
    assert.ok(collided)
    assert.equal(started.kind, 'up', JSON.stringify([started, other]))
    for (const name of ['web', 'worker']) assert.equal(await it.files(name), FILES)
    await run(['rm', '-f', ...other.map(res => res.stdout.trim()).filter(Boolean)])
  },
)

const volumeThere = async (name: string) =>
  (await docker('volume', 'ls', '-q')).split('\n').includes(name)

test(
  'a new volume that is too small for the files ends the start with the reason, and goes',
  { skip },
  async t => {
    const from = await image(t)
    const tooSmall = { driver_opts: { type: 'tmpfs', device: 'tmpfs', o: 'size=2m' } }
    const it = await lab(t, { web: service(from), worker: service(from) }, { nodemods: tooSmall })
    const started = await it.up('boot')
    assert.equal(started.kind, 'failed')
    assert.match(started.up.refused.error, /no space left on device/)
    assert.deepEqual(started.up.refused.services, ['web'])
    assert.equal(it.calls.filter(args => args.includes('up')).length, 1, 'nothing after it')
    assert.deepEqual(started.halfFilled, [])
    assert.equal(await volumeThere(it.volume), false)
  },
)

test(
  'after a creation that ended half way through the files, the next start has all of them',
  { skip },
  async t => {
    const from = await image(t)
    const it = await lab(t, { web: service(from), worker: service(from) })
    let ended = false
    const started = await it.up('boot', inner => async (args, options) => {
      const res = await inner(args, options)
      if (ended || !args.includes('--no-start')) return res
      ended = true
      // What a disk that is full for a moment leaves: a part of the files, and no container.
      const drop = "require('fs').rmSync('/v/p7', { recursive: true })"
      const asRoot = ['--user', '0', '-v', `${it.volume}:/v`, '--entrypoint', 'node']
      await docker('run', '--rm', ...asRoot, from, '-e', drop)
      await docker('rm', `${it.project}-web-1`)
      const refused = { kind: 'refused', services: ['web'], error: 'no space left', port: null }
      return {
        code: 1,
        stdout: '',
        stderr: 'no space left',
        refused: { ...refused, collidedIn: null },
      }
    })
    assert.ok(ended)
    assert.equal(started.kind, 'failed', JSON.stringify(started))
    assert.equal(await volumeThere(it.volume), false)

    const again = await it.up('boot')
    assert.equal(again.kind, 'up', JSON.stringify(again))
    for (const name of ['web', 'worker']) assert.equal(await it.files(name), FILES)
  },
)
