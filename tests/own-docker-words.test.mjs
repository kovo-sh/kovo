// What Kovo says about a Docker the user already had on Linux: whose it is, that it is stopped (one cause in setup, doctor and
// the purge), what a purge freed, and which image may be Kovo's; and the last line of the script that undoes the root setup.
// Hermetic: the real CLI over temp homes and stubbed commands. Only the uninstall script runs, with stubs for what it calls.
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import fsp from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { runCli } from '../packages/cli/src/cli.mjs'
import { runtimeFor } from '../packages/cli/src/runtime/index.mjs'
import { writeRootUninstall } from '../packages/cli/src/runtime/linux-root-fixes.mjs'
import * as linux from '../packages/cli/src/runtime/linux.mjs'
import { harness } from './helpers/cli-setup-harness.ts'

const ROOT = join(import.meta.dirname, '..')
const REUSED =
  'Kovo uses the Docker you already have. Its containers have names that start with kovo.'
const OLD = 'Docker Engine 28 or newer isolates image builds better.'
const CAUSE =
  'Kovo runs in the Docker that was already on this computer (/usr/bin/docker), and it does not answer'
const PROXY = 'tecnativa/docker-socket-proxy:0.3'
const PURGE = ['uninstall', '--purge', '--json']

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const no = (stderr = '') => ({ code: 1, stdout: '', stderr })
const enoent = () => Object.assign(new Error('ENOENT'), { code: 'ENOENT' })

function tempDir(t) {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-own-docker-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** An executable stub. */
function program(dir, name, script) {
  mkdirSync(dir, { recursive: true })
  writeFileSync(join(dir, name), script)
  chmodSync(join(dir, name), 0o755)
}

const image = (tag, size, tagged) => ({
  Id: `sha256:${Buffer.from(tag).toString('hex').padEnd(64, '0').slice(0, 64)}`,
  RepoTags: [tag],
  RepoDigests: [],
  Config: { Labels: {} },
  RootFS: { Layers: [] },
  Size: size,
  Metadata: { LastTagTime: tagged },
})

/**
 * This computer's commands. `dataRoot`: where the engine keeps its data; `up: false`: Docker is installed and stopped, and what
 * Kovo's own Docker needs is missing. `totals`: what `docker system df` says about images, one answer per call.
 */
function computer({
  dataRoot = '/var/lib/docker',
  version = '29.1.0',
  images = [],
  totals = [],
} = {}) {
  const world = { up: true, images, calls: [] }
  const docker = args => {
    const line = args.join(' ')
    if (line === '--version') return ok('Docker version 29.0.0\n')
    if (!world.up) return no('Cannot connect to the Docker daemon at unix:///var/run/docker.sock.')
    if (line.includes('.DockerRootDir')) return ok(`${dataRoot}\n`)
    if (line.includes('.CgroupDriver')) return ok('{}\n')
    if (args[0] === 'info') return ok(`${version}\n`)
    if (line.startsWith('system df'))
      return totals.length > 0 ? ok(totals.shift()) : no('timed out')
    if (line.startsWith('image ls')) return ok(world.images.map(i => `${i.Id}\n`).join(''))
    if (line.startsWith('image inspect'))
      return ok(
        world.images
          .filter(i => args.includes(i.Id))
          .map(i => `${JSON.stringify(i)}\n`)
          .join(''),
      )
    if (line.startsWith('image rm')) {
      world.images = world.images.filter(i => !args.includes(i.RepoTags[0]))
      return ok()
    }
    return ok()
  }
  world.runner = async (cmd, args) => {
    world.calls.push([cmd, ...args].join(' '))
    if (cmd === 'docker') return docker(args)
    if (cmd === 'id') return ok(args[0] === '-u' ? '1000\n' : 'ana\n')
    if (cmd === 'uname') return ok('x86_64\n')
    if (cmd === 'sh' && args[1].includes('KOVO_DOCKER=')) return ok('KOVO_DOCKER=/usr/bin/docker\n')
    return no()
  }
  return world
}

/** The runtime's host over `world`: an `/etc` and `/proc` without anything in them. */
function runtimeHost(world, homedir, files = {}) {
  const readFile = async path => {
    if (path.startsWith(homedir)) return fsp.readFile(path, 'utf8')
    if (path in files) return files[path]
    throw enoent()
  }
  return {
    homedir,
    env: { PATH: '/usr/bin' },
    interactive: false,
    log: () => {},
    notice: () => {},
    sleep: async () => {},
    fetch: async url => assert.fail(`no download expected: ${url}`),
    fs: {
      ...fsp,
      readFile,
      access: async path => void (await readFile(path)),
      readdir: async () => [],
    },
    exec: world.runner,
  }
}

/**
 * The CLI's answer, not through the harness: it refuses an envelope that says a fact twice, which doctor's and uninstall's do in
 * their steps. Doctor also reads the real computer (Ubuntu's AppArmor setting adds a warning), so that depends on the host.
 */
async function readPlain(args, world, homedir) {
  let stdout = ''
  await runCli(args, {
    env: {},
    cwd: homedir,
    homedir,
    platform: 'linux',
    runner: world.runner,
    request: async () => ({ status: 503, headers: {}, text: '' }),
    stdout: text => (stdout += text),
    stderr: () => {},
  })
  return { stdout, ...JSON.parse(stdout) }
}

/** A finished `kovo setup` whose sandbox step is the real install over `world`. */
async function setUp(t, world) {
  const h = harness(t)
  // The harness home is <user>/.kovo.
  const homedir = join(h.home, '..')
  h.setup.runtime = ctx => ({
    install: () => linux.install(runtimeHost(world, homedir)),
    ensureRunning: () => (world.up ? h.readyRuntime : runtimeFor(ctx, false).ensureRunning()),
  })
  h.setup.checkHealth = async () => ({ ok: world.up, status: world.up ? 200 : 0 })
  // No app in a lab: only the sandbox matters here.
  h.setup.registerRunningApp = async () => ({ kind: 'registered', projectId: 'p' })
  const run = (args, extra = {}) =>
    h.cli(args, {
      runner: world.runner,
      request: async () => ({ status: 503, headers: {}, text: '' }),
      ...extra,
    })
  const plain = args => readPlain(args, world, homedir)
  const first = await run([
    ...['setup', '--json', '--runtime', 'native', '--skip-model-key'],
    ...['--app-url', 'https://app.example.com'],
  ])
  assert.equal(first.data.complete, true, first.stdout)
  return { ...h, homedir, run, plain, first }
}

const dockerRow = out => out.data.checks.find(check => check.id === 'docker')

for (const [version, note] of [
  ['29.1.0', REUSED],
  ['28.0.0', REUSED],
  ['27.5.1', `${REUSED} ${OLD}`],
]) {
  test(`the user's own Docker ${version}: setup and doctor say the same about it`, async t => {
    const kovo = await setUp(t, computer({ version }))
    assert.equal(kovo.first.data.runtimeNotice, note)
    const row = dockerRow(await kovo.plain(['doctor', '--json']))
    assert.equal(row.detail, `server ${version}. ${note}`)
  })
}

test("Kovo's own Docker is not called the user's, also when the system's docker command reaches it", async t => {
  const world = computer({ version: '27.5.1' })
  const h = harness(t)
  const homedir = join(h.home, '..')
  const own = computer({ version: '27.5.1', dataRoot: linux.linuxPaths(homedir, {}).dataRoot })
  assert.deepEqual((await linux.install(runtimeHost(own, homedir))).reuse, { kind: 'fresh' })
  assert.equal((await linux.install(runtimeHost(world, homedir))).reuse.kind, 'reused')

  // A computer without a set up Kovo: whose Docker Kovo would use is not decided.
  const row = dockerRow(await readPlain(['doctor', '--json'], world, homedir))
  assert.equal(row.detail, 'server 27.5.1')
})

test('a stopped Docker has one cause in setup, doctor and the purge', async t => {
  const world = computer()
  const kovo = await setUp(t, world)
  writeFileSync(join(kovo.home, 'docker-compose.yml'), '')
  world.up = false

  const setup = await kovo.run(['setup', '--json'])
  assert.equal(setup.envelope.status, 'env_missing')
  assert.ok(
    setup.data.message.startsWith(`${CAUSE}. Start Docker, then run setup again.`),
    setup.data.message,
  )

  const doctor = await kovo.plain(['doctor', '--json'])
  assert.equal(dockerRow(doctor).status, 'FAIL')
  assert.equal(dockerRow(doctor).detail, `${CAUSE}.`)
  assert.match(dockerRow(doctor).hint, /^Start Docker, then run setup again\./)

  const purge = await kovo.plain(PURGE)
  assert.equal(purge.status, 'error')
  assert.ok(purge.data.message.includes(`${CAUSE}. Kovo's data may still be`), purge.data.message)
  assert.match(purge.data.message, /Start that Docker, then run `kovo uninstall --purge --json`/)
  assert.ok(existsSync(kovo.stateFile))

  for (const { stdout } of [setup, doctor, purge])
    assert.doesNotMatch(stdout, /newuidmap|rootless|one-time/i)
})

/** The script that undoes the root setup, run by `sh` with stubs: `rm` deletes only in the temp home. */
async function runUndo(t, { rmFails }) {
  const homedir = tempDir(t)
  const sysctl = '/etc/sysctl.d/99-kovo-user-max_user_namespaces.conf'
  const undo = await writeRootUninstall(runtimeHost(computer(), homedir, { [sysctl]: '' }))
  assert.deepEqual(undo.leftovers, [sysctl])
  const bin = join(homedir, 'bin')
  const system = rmFails ? 'echo "rm: read-only" >&2; exit 1' : 'exit 0'
  program(
    bin,
    'rm',
    `#!/bin/sh\ncase "$2" in "${homedir}"/*) exec /bin/rm "$@" ;; esac\n${system}\n`,
  )
  const ran = spawnSync('/bin/sh', [undo.script], { env: { PATH: bin }, encoding: 'utf8' })
  return { ran, script: undo.script }
}

test('the uninstall script ends with one line that it is done, and deletes itself', async t => {
  const { ran, script } = await runUndo(t, { rmFails: false })
  assert.equal(ran.status, 0, ran.stderr)
  assert.match(ran.stdout, /^Kovo: done\. [^\n]+\n$/)
  assert.ok(!existsSync(script))
})

test('an uninstall script that fails halfway stays, and does not say that it is done', async t => {
  const { ran, script } = await runUndo(t, { rmFails: true })
  assert.notEqual(ran.status, 0)
  assert.equal(ran.stdout, '')
  assert.ok(existsSync(script))
})

const KOVO_IMAGE = 'ghcr.io/kovo-sh/kovo:v1.0.0'
const WORKER_IMAGE = 'ghcr.io/kovo-sh/kovo-worker:v1.0.0'

/** The proxy image as the compose file of the stack names it. */
function proxyInCompose() {
  const compose = readFileSync(join(ROOT, 'packages/cli/assets/docker-compose.yml'), 'utf8')
  const ref = /image: (tecnativa\/\S+@sha256:[0-9a-f]{64})\n/.exec(compose)?.[1]
  assert.ok(ref, 'the compose file pins the proxy image')
  return ref
}

/** `kovo uninstall --purge` of a Kovo that was installed again after its folder was deleted, before setup ran. */
async function purge(t, world) {
  const homedir = tempDir(t)
  mkdirSync(join(homedir, '.kovo', 'cli'), { recursive: true })
  program(join(homedir, 'bin'), 'docker', '')
  let stdout = ''
  await runCli(PURGE, {
    env: { PATH: join(homedir, 'bin') },
    homedir,
    platform: 'linux',
    sleep: async () => {},
    runner: world.runner,
    stdout: text => (stdout += text),
    stderr: () => {},
  })
  const { status, data } = JSON.parse(stdout)
  assert.equal(status, 'ok', stdout)
  return { data, images: data.steps?.find(({ step }) => step === 'remove_images')?.result, stdout }
}

for (const [what, totals, size] of [
  ['what Docker says', ['Images=10.83GB\n', 'Images=3.13GB\n'], '7.7 GB'],
  ['no size when Docker does not say', [], null],
  [
    'no size when the difference is lost in the rounding',
    ['Images=108.3GB\n', 'Images=108.2GB\n'],
    null,
  ],
]) {
  test(`the freed size of images that share layers is ${what}`, async t => {
    const images = [KOVO_IMAGE, WORKER_IMAGE].map(tag => image(tag, 5.4e9, '2026-06-01T00:00:00Z'))
    const world = computer({ images, totals })
    const { stdout } = await purge(t, world)
    assert.deepEqual(world.images, [])
    assert.doesNotMatch(stdout, /10\.8 GB/)
    if (size === null) assert.doesNotMatch(stdout, /\d [GM]B/)
    else assert.ok(stdout.includes(`(Docker's images now take ${size} less)`), stdout)
  })
}

test("the proxy image an earlier Kovo left is named as maybe Kovo's, with the command, and stays", async t => {
  // Older than anything of the new Kovo's, like another image of the user's.
  const world = computer({
    images: [
      image(PROXY, 25e6, '2026-01-01T00:00:00Z'),
      image('debian:13', 120e6, '2026-01-01T00:00:00Z'),
      image(KOVO_IMAGE, 5.4e9, '2026-06-01T00:00:00Z'),
    ],
  })
  const { data } = await purge(t, world)
  assert.match(data.message, /docker-socket-proxy:0\.3, 25 MB\. This image may be Kovo's/)
  assert.ok(data.message.includes(`\`docker image rm ${PROXY}\``), data.message)
  assert.doesNotMatch(data.message, /debian|labs used/)
  assert.deepEqual(
    world.images.map(i => i.RepoTags[0]),
    [PROXY, 'debian:13'],
  )
  // The name Kovo looks for is the one its stack runs.
  assert.equal(proxyInCompose().split('@')[0], PROXY)
})

test('the proxy image this Kovo pulled is found by its digest alone, and another digest of it is not', async t => {
  const [repository, digest] = [PROXY.split(':')[0], proxyInCompose().split('@')[1]]
  // Docker gives an image that was pulled by digest no tag.
  const pulled = (name, hash) => ({
    ...image(name, 25e6, '2026-01-01T00:00:00Z'),
    RepoTags: [],
    RepoDigests: [`${repository}@${hash}`],
  })
  const mine = pulled('this', digest)
  const other = pulled('other', `sha256:${'0'.repeat(64)}`)
  const world = computer({
    images: [mine, other, image(KOVO_IMAGE, 5.4e9, '2026-06-01T00:00:00Z')],
  })
  const { data } = await purge(t, world)
  const id = mine.Id.slice('sha256:'.length, 'sha256:'.length + 12)
  assert.ok(
    data.message.includes(`${repository} (${id}), 25 MB. This image may be Kovo's`),
    data.message,
  )
  assert.ok(data.message.includes(`\`docker image rm ${id}\``), data.message)
  assert.deepEqual(world.images, [mine, other])
})
