/**
 * macOS: the sandbox engine is ready only when `docker buildx version` runs through the docker client Kovo drives.
 *   - A fresh Kovo Colima install downloads and verifies the pinned buildx plugin with the rest of its binaries.
 *   - A reused engine (Docker Desktop, a docker context, DOCKER_HOST) whose client has no buildx gets Kovo's pinned
 *     buildx (and compose) in Kovo's own docker config dir; Kovo then runs the user's client with `DOCKER_CONFIG=<that dir>`
 *     and the same explicit `--host` endpoint, and never writes to the user's `~/.docker`.
 *   - A client whose buildx already runs is left alone; a buildx download failing its SHA-256 check fails closed.
 *   - `kovo doctor` runs its buildx check through that same client on macOS.
 * Hermetic: fake runtime ctx and docker runner (no process, Docker, network or real home dir).
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test, { after } from 'node:test'
import { pathToFileURL } from 'node:url'

const CLI = resolve(import.meta.dirname, '..', 'packages', 'cli')
const load = file => import(pathToFileURL(join(CLI, 'src', file)).href)
const macos = await load('runtime/macos.mjs')
const { runCli } = await load('cli.mjs')

// Only the lock of a VM start is a real file.
const HOME = mkdtempSync(join(tmpdir(), 'kovo-mac-home-'))
after(() => rmSync(HOME, { recursive: true, force: true }))
const BUILDX_OK = 'github.com/docker/buildx v0.39.1 6a8a5d5\n'
const NO_BUILDX = {
  code: 1,
  stdout: '',
  stderr: "docker: unknown command: docker buildx\n\nRun 'docker --help'\n",
}
const ok = (stdout = 'ok\n') => ({ code: 0, stdout, stderr: '' })
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex')
const bytesFor = url => new TextEncoder().encode(`fake bytes of ${url}`)

/**
 * A fake Mac. `engines` maps an endpoint host to whether its engine answers; the user's `docker` client has compose
 * through the user's config and buildx only when `userBuildx`; under `env DOCKER_CONFIG=<Kovo's dir>` (or the `--config`
 * flag) its plugins are Kovo's placed files. `colima start` makes Kovo's socket answer; `colima ssh` runs Kovo's
 * Chromium userns repair in the VM, whose kernel here has no userns restriction.
 */
function fakeMac({
  env = {},
  contextHost = null,
  engines = {},
  userBuildx = false,
  userSays = { compose: '2.40.0\n', buildx: BUILDX_OK },
  present = [],
  fetchBytes = bytesFor,
} = {}) {
  const files = new Set(present)
  const answering = new Map(Object.entries(engines))
  const calls = []
  const writes = []
  const fetched = []
  const modes = new Map()
  /** @type {any} */
  const ctx = {
    homedir: () => HOME,
    env: { PATH: '/usr/bin:/bin', ...env },
    interactive: false,
    log: () => {},
    fetch: async url => {
      fetched.push(url)
      return { ok: true, status: 200, arrayBuffer: async () => fetchBytes(url).buffer }
    },
    fs: {
      mkdir: async path => void writes.push(path),
      writeFile: async path => {
        writes.push(path)
        files.add(path)
      },
      rm: async path => void files.delete(path),
      chmod: async (path, mode) => void modes.set(path, mode),
      rename: async (from, to) => {
        writes.push(to)
        files.delete(from)
        files.add(to)
        modes.set(to, modes.get(from))
      },
      access: async path => {
        if (!files.has(path)) throw Object.assign(new Error(`ENOENT ${path}`), { code: 'ENOENT' })
      },
    },
    exec: async (cmd, args) => {
      calls.push([cmd, ...args])
      return answer(cmd, args)
    },
  }
  const paths = macos.macPaths(ctx)

  function answer(argv0, argv) {
    let [cmd, args, config] = [argv0, argv, null]
    if (cmd === 'env') {
      config = args[0].slice('DOCKER_CONFIG='.length)
      ;[cmd, ...args] = args.slice(1)
    }
    if (cmd === paths.colima && args[0] === 'ssh') return ok('kovo-chromium-userns: unrestricted\n')
    if (cmd === 'sw_vers') return ok('14.5\n')
    if (cmd === 'sysctl') return ok('1\n')
    if (cmd === paths.colima && args[0] === 'start') {
      answering.set(`unix://${paths.kovoSocket}`, true)
      files.add(paths.kovoSocket)
      return ok()
    }
    if (cmd !== 'docker' && cmd !== paths.docker) return ok()
    if (cmd === 'docker' && args[0] === 'context')
      return contextHost ? ok(`${contextHost}\n`) : { code: 1, stdout: '', stderr: 'no context' }
    const rest = [...args]
    let host = null
    while (rest[0] === '--config' || rest[0] === '--host') {
      const [flag, value] = rest.splice(0, 2)
      if (flag === '--config') config = value
      else host = value
    }
    const kovoConfig = config === paths.dockerConfig
    if (cmd === paths.docker && rest[0] === '--version') return ok('Docker version 29.10.2\n')
    if (rest[0] === 'info')
      return host && answering.get(host)
        ? ok('29.0.0\n')
        : { code: 1, stdout: '', stderr: 'Cannot connect' }
    if (rest[0] === 'compose')
      return !kovoConfig || files.has(paths.compose)
        ? ok(kovoConfig ? '5.8.1\n' : userSays.compose)
        : { code: 1, stdout: '', stderr: 'unknown command: docker compose' }
    if (rest[0] === 'buildx')
      return (kovoConfig ? files.has(paths.buildx) : userBuildx)
        ? ok(kovoConfig ? BUILDX_OK : userSays.buildx)
        : NO_BUILDX
    return ok()
  }

  return { ctx, paths, calls, writes, fetched, modes, files }
}

/** The pinned asset table with hashes over the fake bytes (tarballs placed raw: extraction is not under test). */
const fakeAssets = Object.fromEntries(
  Object.entries(macos.PINNED_ASSETS).map(([arch, assets]) => [
    arch,
    assets.map(a => ({
      ...a,
      sha256: sha256(bytesFor(a.url)),
      layout: a.layout.kind === 'tar' ? { kind: 'raw', name: a.id } : a.layout,
    })),
  ]),
)
const fakeInstall = macos.makeInstall(fakeAssets)
const BUILDX_ARM64 =
  'https://github.com/docker/buildx/releases/download/v0.39.1/buildx-v0.39.1.darwin-arm64'

test("macOS pins buildx v0.39.1 per arch into Kovo's cli-plugins dir by the GitHub-recorded asset digests", () => {
  const buildx = arch => macos.PINNED_ASSETS[arch].find(a => a.id === 'buildx')
  const paths = macos.macPaths({ homedir: () => HOME })
  assert.equal(buildx('arm64').url, BUILDX_ARM64)
  assert.equal(
    buildx('arm64').sha256,
    '7a7f10602f0826d36b046e8db012b4cbfaa4ba56f9d2a5d374fe5bb7ae864fc4',
  )
  assert.equal(
    buildx('x86_64').url,
    'https://github.com/docker/buildx/releases/download/v0.39.1/buildx-v0.39.1.darwin-amd64',
  )
  assert.equal(
    buildx('x86_64').sha256,
    '52f6c18ba57d1d103aaaecd9c38087af124909c83aa8aa66fd6f130fc6c0619d',
  )
  for (const arch of ['arm64', 'x86_64']) {
    assert.deepEqual(buildx(arch).layout, { kind: 'raw', name: 'docker-buildx' })
    assert.equal(buildx(arch).dest(paths), paths.plugins)
  }
  assert.equal(paths.buildx, join(paths.plugins, 'docker-buildx'))
})

test("a fresh Kovo Colima install downloads buildx, checks it runs, and is ready through Kovo's client", async () => {
  const mac = fakeMac()
  const result = await fakeInstall(mac.ctx)
  assert.equal(result.kind, 'ready', JSON.stringify(result))
  assert.equal(result.engine, 'Kovo Colima profile')
  assert.ok(mac.fetched.includes(BUILDX_ARM64))
  assert.ok(mac.files.has(mac.paths.buildx))
  assert.equal(mac.modes.get(mac.paths.buildx), 0o755)
  assert.ok(
    mac.calls.some(
      c => c.join(' ') === `${mac.paths.docker} --config ${mac.paths.dockerConfig} buildx version`,
    ),
  )
  assert.deepEqual(result.dockerArgv(['buildx', 'version']), [
    'env',
    `DOCKER_CONFIG=${mac.paths.dockerConfig}`,
    mac.paths.docker,
    '--host',
    `unix://${mac.paths.kovoSocket}`,
    'buildx',
    'version',
  ])
})

for (const { name, env, contextHost, source } of [
  {
    name: 'an active docker context',
    env: {},
    contextHost: `unix://${HOME}/engines/team/docker.sock`,
    source: 'docker context',
  },
  {
    name: 'DOCKER_HOST',
    env: { DOCKER_HOST: 'tcp://127.0.0.1:2375' },
    contextHost: null,
    source: 'DOCKER_HOST',
  },
]) {
  test(`a reused engine via ${name} whose client lacks buildx gets Kovo's plugin and keeps its endpoint`, async () => {
    const host = contextHost ?? env.DOCKER_HOST
    const mac = fakeMac({ env, contextHost, engines: { [host]: true } })

    const before = await macos.detect(mac.ctx)
    assert.equal(before.kind, 'missing', 'the engine is not ready while its client has no buildx')
    assert.match(before.plan, /no working buildx; Kovo will install docker buildx v0\.39\.1/)
    assert.match(before.plan, /never ~\/\.docker/)

    const result = await fakeInstall(mac.ctx)
    assert.equal(result.kind, 'ready', JSON.stringify(result))
    assert.equal(result.engine, source)
    assert.equal(result.dockerHost, host)
    // The user's own client, Kovo's config dir (its pinned plugins), the user's endpoint carried explicitly.
    assert.deepEqual(result.dockerArgv(['buildx', 'version']), [
      'env',
      `DOCKER_CONFIG=${mac.paths.dockerConfig}`,
      'docker',
      '--host',
      host,
      'buildx',
      'version',
    ])
    assert.deepEqual(result.composeArgv(['up']), [
      'env',
      `DOCKER_CONFIG=${mac.paths.dockerConfig}`,
      'docker',
      '--host',
      host,
      'compose',
      'up',
    ])
    // Only the client plugins are downloaded: no Colima, Lima or docker CLI, and no VM is started.
    assert.deepEqual(
      mac.fetched.map(url => url.split('/').at(-1)),
      ['docker-compose-darwin-aarch64', 'buildx-v0.39.1.darwin-arm64'],
    )
    assert.ok(!mac.calls.some(c => c[0] === mac.paths.colima))
    assert.equal(mac.modes.get(mac.paths.buildx), 0o755)
    // Nothing is written outside Kovo's runtime dir (never the user's ~/.docker).
    assert.ok(mac.writes.length > 0)
    for (const path of mac.writes) assert.ok(path.startsWith(mac.paths.root), path)

    // The next run (stack commands, `kovo setup --json`) finds it ready without downloading again.
    const again = await macos.ensureRunning(mac.ctx)
    assert.equal(again.kind, 'ready')
    assert.equal(again.dockerHost, host)
    assert.equal(mac.fetched.length, 2)
  })
}

test('a reused Docker Desktop client whose buildx runs is left alone', async () => {
  const sock = `unix://${HOME}/.docker/run/docker.sock`
  const mac = fakeMac({
    engines: { [sock]: true },
    userBuildx: true,
    present: [`${HOME}/.docker/run/docker.sock`],
  })
  const result = await fakeInstall(mac.ctx)
  assert.equal(result.kind, 'ready')
  assert.equal(result.engine, 'Docker Desktop')
  assert.deepEqual(result.dockerArgv(['buildx', 'version']), [
    'docker',
    '--host',
    sock,
    'buildx',
    'version',
  ])
  assert.deepEqual(mac.fetched, [])
  assert.deepEqual(mac.writes, [])
})

for (const [what, userSays] of Object.entries({
  'buildx is too old': {
    compose: '2.26.1\n',
    buildx: 'github.com/docker/buildx v0.12.1 30feaa1\n',
  },
  'Compose is too old': { compose: '2.23.3\n', buildx: BUILDX_OK },
  'buildx is too old for its Compose': {
    compose: '2.40.3\n',
    buildx: 'github.com/docker/buildx v0.13.1 7884339\n',
  },
})) {
  test(`a reused client whose ${what} runs with Kovo's own Compose and buildx on the same engine`, async () => {
    const host = `unix://${HOME}/engines/team/docker.sock`
    const mac = fakeMac({
      contextHost: host,
      engines: { [host]: true },
      userBuildx: true,
      userSays,
    })
    assert.equal((await macos.detect(mac.ctx)).kind, 'missing')
    const result = await fakeInstall(mac.ctx)
    assert.equal(result.kind, 'ready', JSON.stringify(result))
    assert.equal(result.dockerHost, host)
    assert.deepEqual(result.composeArgv(['up']), [
      ...[
        'env',
        `DOCKER_CONFIG=${mac.paths.dockerConfig}`,
        'docker',
        '--host',
        host,
        'compose',
        'up',
      ],
    ])
    for (const path of mac.writes) assert.ok(path.startsWith(mac.paths.root), path)
  })
}

test('a buildx download that fails its SHA-256 check fails closed and installs nothing', async () => {
  const sock = `unix://${HOME}/.docker/run/docker.sock`
  const compose = macos.PINNED_ASSETS.arm64.find(a => a.id === 'compose')
  const probe = macos.macPaths({ homedir: () => HOME })
  const composeMarker = join(
    probe.downloads,
    `compose-${compose.version}-${compose.sha256.slice(0, 12)}.ok`,
  )
  const mac = fakeMac({
    engines: { [sock]: true },
    present: [`${HOME}/.docker/run/docker.sock`, probe.compose, composeMarker],
    fetchBytes: () => new TextEncoder().encode('tampered'),
  })
  // ensureRunning (every stack command and a resumed `kovo setup --json`) repairs with the real pins.
  const result = await macos.ensureRunning(mac.ctx)
  assert.equal(result.kind, 'blocked')
  assert.match(result.reason, /Installing docker buildx for Docker Desktop failed/)
  assert.match(
    result.reason,
    new RegExp(
      `buildx download from ${BUILDX_ARM64.replaceAll('.', '\\.')} failed its SHA-256 check`,
    ),
  )
  assert.match(result.reason, /expected 7a7f10602f08.*nothing was installed from it/)
  assert.equal(result.remediation[0].command, 'kovo setup --json')
  assert.deepEqual(mac.fetched, [BUILDX_ARM64])
  assert.ok(!mac.files.has(mac.paths.buildx))
})

// ---- kovo doctor on macOS ----

function tempHome(t) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-mac-buildx-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** `kovo doctor --json` on a fake Mac whose user client has no buildx; returns the buildx check and docker calls. */
async function macDoctor(t, { setupDone }) {
  const homedir = tempHome(t)
  const kovoHome = join(homedir, '.kovo')
  const managed = join(kovoHome, 'runtime', 'mac', 'docker-config')
  mkdirSync(join(homedir, '.docker', 'run'), { recursive: true })
  writeFileSync(join(homedir, '.docker', 'run', 'docker.sock'), '')
  mkdirSync(join(managed, 'cli-plugins'), { recursive: true })
  writeFileSync(join(managed, 'cli-plugins', 'docker-buildx'), '')
  mkdirSync(kovoHome, { recursive: true })
  if (setupDone) writeFileSync(join(kovoHome, 'setup-state.json'), '{}')
  const calls = []
  const runner = async (command, argv) => {
    calls.push([command, ...argv])
    let [cmd, args, config] = [command, argv, null]
    if (cmd === 'env') {
      config = args[0].slice('DOCKER_CONFIG='.length)
      ;[cmd, ...args] = args.slice(1)
    }
    if (cmd !== 'docker') return ok('1\n')
    if (args[0] === 'context') return { code: 1, stdout: '', stderr: 'no context' }
    const sub = args.includes('--host') ? args.slice(args.lastIndexOf('--host') + 2) : args
    if (sub[0] === 'buildx') return config === managed ? ok(BUILDX_OK) : NO_BUILDX
    if (sub[0] === 'info') return ok('29.0.0\n')
    if (sub[0] === 'compose' && sub[1] === 'version') return ok('2.40.0\n')
    return ok('')
  }
  let stdout = ''
  await runCli(['doctor', '--dir', kovoHome, '--json'], {
    env: {},
    homedir,
    platform: 'darwin',
    runner,
    request: async () => ({ status: 200, headers: {}, text: 'ok' }),
    nodeVersion: '24.1.0',
    readTextFile: path => {
      throw Object.assign(new Error(`ENOENT: ${path}`), { code: 'ENOENT' })
    },
    sleep: async () => {},
    pollMs: 1,
    stdout: s => void (stdout += s),
    stderr: () => {},
  })
  const envelope = JSON.parse(stdout)
  return { buildx: envelope.data.checks.find(c => c.id === 'buildx'), calls, managed }
}

test("kovo doctor on macOS checks buildx through the client Kovo runs (the user client with Kovo's config)", async t => {
  const { buildx, calls, managed } = await macDoctor(t, { setupDone: true })
  assert.equal(buildx.status, 'PASS', JSON.stringify(buildx))
  assert.equal(buildx.detail, BUILDX_OK.trim())
  assert.ok(
    calls.some(
      c =>
        c[0] === 'env' &&
        c[1] === `DOCKER_CONFIG=${managed}` &&
        c[2] === 'docker' &&
        c.at(-2) === 'buildx',
    ),
  )
})

test('kovo doctor on macOS fails a client without buildx and points at `kovo setup --json`', async t => {
  const { buildx } = await macDoctor(t, { setupDone: false })
  assert.equal(buildx.status, 'FAIL')
  assert.match(buildx.detail, /unknown command: docker buildx/)
  assert.match(buildx.hint, /Run `kovo setup --json`: it installs Kovo's pinned buildx plugin/)
  assert.match(buildx.hint, /never ~\/\.docker/)
})
