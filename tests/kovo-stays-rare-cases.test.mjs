// Three rare cases of "Kovo stays in the Docker it was set up in" (`kovo-stays-in-its-docker.test.mjs`):
//   - No docker program is found, and the user's Docker is there all the same: its app is closed, and its folder is not on PATH. An
//     uninstall must not take it for removed, and a purge must not delete the Kovo home while Kovo's data stays in that Docker.
//   - An older Kovo on a Mac recorded `DOCKER_HOST` or `docker context` for its own VM.
//   - A Docker of the user's on a Mac that answers, and has no Compose.
// The real CLI and the real runtimes over temp homes; every command is a fake: no Docker, Colima or network.
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync } from 'node:fs'
import * as fs from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { runCli } from '../packages/cli/src/cli.mjs'
import { lastDocker, runtimeFor } from '../packages/cli/src/runtime/index.mjs'
import { repairClient } from '../packages/cli/src/runtime/macos-client-repair.mjs'
import { macPaths } from '../packages/cli/src/runtime/macos-host.mjs'
import { PINNED_ASSETS } from '../packages/cli/src/runtime/macos.mjs'
import { usersDockerGone } from '../packages/cli/src/sandbox-left.mjs'
import { initialSetupState, saveSetupState } from '../packages/cli/src/setup-state.mjs'
import { materializeStack } from '../packages/cli/src/stack.mjs'
import { createContext } from '../packages/cli/src/util.mjs'
import { failed, ok, put } from './helpers/kovo-machines.mjs'

const never = () => assert.fail('no download expected')

/**
 * A computer where Kovo was set up in a Docker of the user's. `record`: of the last start; `host` may depend on the user's home.
 * `world.found`: what the search for docker programs prints; `world.docker`: what the user's docker command answers.
 */
function computer(t, platform, record) {
  const homedir = mkdtempSync(join(tmpdir(), 'kovo-rare-'))
  t.after(() => rmSync(homedir, { recursive: true, force: true }))
  const home = join(homedir, '.kovo')
  mkdirSync(home)
  materializeStack(home, { now: Date.now })
  const first = initialSetupState(0)
  const done = details => ({ status: 'done', at: '2026-12-29T10:00:00.000Z', details })
  const steps = { ...first.steps, preflight: done({}), start: done({}) }
  steps.runtime = done({ engine: record.engine })
  const runtime = platform === 'linux' ? { setting: 'native', engine: 'native' } : first.runtime
  saveSetupState(home, { ...first, steps, runtime })
  const host = typeof record.host === 'function' ? record.host(homedir) : record.host
  put(
    join(home, 'run', 'stack-started.json'),
    JSON.stringify({ fingerprint: 'x', ...record, host }),
  )
  const world = { found: 'none', docker: () => failed('command not found', 127), fetch: never }
  const runner = async (cmd, argv) => {
    if (cmd === 'sh' && argv.join().includes('KOVO_DOCKER='))
      return ok(`KOVO_DOCKER=${world.found}\n`)
    if (cmd === 'docker') return world.docker(argv, 'user')
    if (cmd === 'env' && argv[1] === 'docker') return world.docker(argv.slice(2), 'kovo')
    if (cmd === 'id') return ok(argv[0] === '-u' ? '1000\n' : 'ana\n')
    if (cmd === 'uname') return ok('x86_64\n')
    if (cmd === 'sysctl') return ok('1\n')
    if (cmd === 'sw_vers') return ok('15.1\n')
    return failed('not here', 127)
  }
  t.mock.method(globalThis, 'fetch', async url => world.fetch(url))
  const deps = {
    env: { PATH: join(homedir, 'no-programs'), KOVO_DISABLE_UPDATE_CHECK: '1' },
    ...{ homedir, cwd: homedir, platform, runner, sleep: async () => {} },
    request: async () => {
      throw Object.assign(new Error('refused'), { code: 'ECONNREFUSED' })
    },
  }
  const cli = async (...args) => {
    let [stdout, stderr] = ['', '']
    const say = { stdout: text => (stdout += text), stderr: text => (stderr += text) }
    const code = await runCli(args, { ...deps, ...say })
    return { code, said: stdout + stderr }
  }
  return { homedir, home, host, world, cli, ctx: createContext(deps) }
}

/** Neither uninstall goes through, and both say why. @param {RegExp} says */
async function staysPut(pc, says) {
  for (const args of [
    ['uninstall', '--json'],
    ['uninstall', '--purge', '--json'],
  ]) {
    const answer = await pc.cli(...args)
    assert.notEqual(answer.code, 0, `${args.join(' ')}: ${answer.said}`)
    assert.match(answer.said, /does not answer/, args.join(' '))
    assert.match(answer.said, /Start that Docker/, args.join(' '))
    assert.match(answer.said, says, args.join(' '))
    assert.ok(
      existsSync(join(pc.home, 'docker-compose.yml')),
      `${args.join(' ')} deleted the Kovo home`,
    )
  }
}

/** An uninstall goes through, and a purge deletes the Kovo home. */
async function goesThrough(pc, ...purge) {
  const answer = await pc.cli('uninstall', ...purge, '--json')
  assert.equal(answer.code, 0, answer.said)
  assert.match(answer.said, /The Docker that Kovo ran in is no longer on this computer/)
  assert.equal(existsSync(pc.home), purge.length === 0)
}

// A Docker that Kovo's search has no name for.
const OTHER = { engine: 'docker context', host: homedir => `unix://${homedir}/.rarely/docker.sock` }

test('macOS: a Docker that the search does not know is closed: both uninstalls stop, name its folder, and keep the Kovo home', async t => {
  const pc = computer(t, 'darwin', OTHER)
  mkdirSync(join(pc.homedir, '.rarely', 'bin'), { recursive: true })
  await staysPut(
    pc,
    /its folder \S+\/\.rarely is still there, and Kovo uninstalls once that folder is gone too/,
  )
  // A new install after a plain uninstall does not forget it either.
  assert.equal(await usersDockerGone(pc.ctx, pc.home), false)
  const setup = await runtimeFor(pc.ctx, false).install()
  assert.equal(setup.kind, 'blocked')
})

test('macOS: the folder of its socket is gone, and no docker program is there: both uninstalls go through', async t => {
  await goesThrough(computer(t, 'darwin', OTHER))
  await goesThrough(computer(t, 'darwin', OTHER), '--purge')
})

test('macOS: the folder of its socket is gone, but a docker program is there: both uninstalls stop', async t => {
  const pc = computer(t, 'darwin', OTHER)
  pc.world.found = '/opt/homebrew/bin/docker'
  await staysPut(pc, /\/opt\/homebrew\/bin\/docker/)
})

test('macOS: Docker Desktop is off, then really removed: only then do the uninstalls go through', async t => {
  const pc = computer(t, 'darwin', {
    engine: 'Docker Desktop',
    host: homedir => `unix://${homedir}/.docker/run/docker.sock`,
  })
  // Its app leaves this folder behind.
  mkdirSync(join(pc.homedir, '.docker', 'run'), { recursive: true })
  pc.world.found = '/Applications/Docker.app'
  await staysPut(pc, /\/Applications\/Docker\.app/)
  pc.world.found = 'none'
  await goesThrough(pc, '--purge')
})

test('macOS: what cannot be proved is a Docker that does not answer', async t => {
  const stops = async (record, prepare = () => {}) => {
    const pc = computer(t, 'darwin', record)
    prepare(pc)
    await staysPut(pc, /does not answer/)
    const { said } = await pc.cli('uninstall', '--purge', '--json')
    assert.match(said, /the volume kovo_kovo_data holds its database/)
    assert.doesNotMatch(said, /once that folder is gone/)
  }
  // On a Mac this is a link that any Docker can make.
  await stops({ engine: '/var/run/docker.sock', host: 'unix:///var/run/docker.sock' })
  // The system empties this folder by itself.
  await stops({ engine: 'DOCKER_HOST', host: 'unix:///tmp/kovo-no-such-folder/docker.sock' })
  // Never ask for the home folder to go.
  await stops({ engine: 'DOCKER_HOST', host: homedir => `unix://${homedir}/docker.sock` })
  await stops({ engine: 'DOCKER_HOST', host: 'tcp://192.0.2.1:2375' })
  // Its folder is on a drive that is not connected.
  await stops(OTHER, pc =>
    symlinkSync(join(pc.homedir, 'no-such-drive'), join(pc.homedir, '.rarely')),
  )
})

test('without its stack files, a purge does not take a closed Docker for removed either', async t => {
  for (const found of ['none', '/Applications/Docker.app']) {
    const pc = computer(t, 'darwin', OTHER)
    pc.world.found = found
    if (found === 'none') mkdirSync(join(pc.homedir, '.rarely'))
    rmSync(join(pc.home, 'docker-compose.yml'))
    const purge = await pc.cli('uninstall', '--purge', '--json')
    assert.notEqual(purge.code, 0, purge.said)
    assert.match(purge.said, /does not answer/)
    assert.ok(existsSync(join(pc.home, 'setup-state.json')))
  }
})

test('Linux: the Docker of a context that is still there is not gone; the removed Docker of the system is', async t => {
  const pc = computer(t, 'linux', { engine: 'docker', host: null })
  const meta = join(pc.homedir, '.docker', 'contexts', 'meta', 'abc', 'meta.json')
  const Host = `unix://${pc.homedir}/.rarely/docker.sock`
  put(meta, JSON.stringify({ Name: 'rarely', Endpoints: { docker: { Host } } }))
  mkdirSync(join(pc.homedir, '.rarely'))
  await staysPut(pc, /its folder \S+\/\.rarely is still there/)
  put(meta, '{"Name": "cut o')
  await staysPut(pc, /does not answer/)
  put(meta, JSON.stringify({ Name: 'rarely', Endpoints: { docker: { Host } } }))
  rmSync(join(pc.homedir, '.rarely'), { recursive: true })
  await goesThrough(pc, '--purge')

  await goesThrough(computer(t, 'linux', { engine: 'docker', host: null }))
  await goesThrough(computer(t, 'linux', { engine: 'docker', host: null }), '--purge')

  const off = computer(t, 'linux', { engine: 'docker', host: null })
  off.world.found = '/usr/bin/docker'
  await staysPut(off, /\/usr\/bin\/docker/)
})

test("macOS: an older record that names only DOCKER_HOST or a docker context is unclear while Kovo's own VM is there", t => {
  for (const engine of ['DOCKER_HOST', 'docker context']) {
    const pc = computer(t, 'darwin', { engine })
    const last = () => lastDocker(pc.ctx, pc.home)
    // Without a VM of Kovo's it can only be one of the user's.
    assert.deepEqual(last(), { kind: 'users', engine, host: null })
    mkdirSync(macPaths({ homedir: () => pc.homedir, env: {} }).colimaProfileDir, {
      recursive: true,
    })
    assert.deepEqual(last(), { kind: 'none' })
    // The next start writes a full record, and that one counts.
    const started = join(pc.home, 'run', 'stack-started.json')
    put(started, JSON.stringify({ fingerprint: 'x', engine, host: 'unix:///mine.sock' }))
    assert.deepEqual(last(), { kind: 'users', engine, host: 'unix:///mine.sock' })
    put(started, JSON.stringify({ fingerprint: 'x', engine: 'Docker Desktop' }))
    assert.deepEqual(last(), { kind: 'users', engine: 'Docker Desktop', host: null })
  }
})

test("macOS: with such a record, every command finds Kovo's own VM again", async t => {
  const pc = computer(t, 'darwin', { engine: 'docker context' })
  const p = macPaths({ homedir: () => pc.homedir, env: {} })
  put(p.kovoSocket)
  const own = `unix://${p.kovoSocket}`
  pc.world.docker = args => {
    if (args[0] === 'context') return ok(`${own}\n`)
    if (args[1] !== own) return failed('Cannot connect')
    if (args[2] === 'info') return ok('29.0.0\n')
    return args[2] === 'compose' ? ok('2.40.0\n') : ok('github.com/docker/buildx v0.30.0 abc\n')
  }
  const found = await runtimeFor(pc.ctx, false).detect()
  assert.equal(found.kind, 'ready', JSON.stringify(found))
  assert.equal(found.engine, 'Kovo Colima profile')
})

/** A Docker of the user's that answers. Compose and buildx run only with Kovo's plugins. */
const withoutCompose = pc => (args, config) => {
  if (args[0] === 'context') return failed()
  if (args[0] === '--version') return ok('Docker version 29.0.0\n')
  assert.equal(args[1], pc.host)
  if (args[2] === 'info') return ok('29.0.0\n')
  if (config === 'user') return failed(`docker: unknown command: docker ${args[2]}`)
  return args[2] === 'compose' ? ok('5.8.1\n') : ok('github.com/docker/buildx v0.39.1 abc\n')
}

test("macOS: the user's Docker answers without Compose: Kovo adds its own, and until then says that Compose is missing", async t => {
  const pc = computer(t, 'darwin', OTHER)
  pc.world.found = '/usr/local/bin/docker'
  pc.world.docker = withoutCompose(pc)
  const detected = await runtimeFor(pc.ctx, false).detect()
  assert.match(
    detected.plan,
    /Docker works \(docker context\).*no working compose; Kovo will install/,
  )

  pc.world.fetch = async () => {
    throw new Error('offline')
  }
  for (const args of [['up', '--no-wait'], ['down'], ['uninstall', '--json']]) {
    const { code, said } = await pc.cli(...args)
    assert.notEqual(code, 0, said)
    assert.match(
      said,
      /Your Docker \(docker context\) works; what does not is the program `docker compose` on this Mac/,
    )
    assert.match(said, /Installing docker compose for docker context failed/)
    assert.doesNotMatch(said, /does not answer/)
  }
  const install = await runtimeFor(pc.ctx, false).install()
  assert.match(install.reason, /Installing docker compose for docker context failed/)
})

test("macOS: Kovo's Compose goes into Kovo's own folder, and the user's Docker is ready with it", async t => {
  const pc = computer(t, 'darwin', OTHER)
  pc.world.docker = withoutCompose(pc)
  const bytes = new TextEncoder().encode('a plugin')
  const sha256 = createHash('sha256').update(bytes).digest('hex')
  const assets = { arm64: PINNED_ASSETS.arm64.map(asset => ({ ...asset, sha256 })), x86_64: [] }
  const host = {
    ...{ homedir: () => pc.homedir, env: pc.ctx.env, fs, log: () => {}, interactive: false },
    exec: pc.ctx.runner,
    fetch: async () => new Response(bytes),
  }
  const p = macPaths(host)
  const endpoint = { host: pc.host, source: 'docker context' }
  const lacks = { kind: 'needs_program', program: 'compose', endpoint, why: 'unknown command' }
  const last = { kind: 'users', engine: 'docker context', host: pc.host }
  const ready = await repairClient(host, p, assets, lacks, last)
  assert.equal(ready.kind, 'ready', JSON.stringify(ready))
  assert.equal(ready.dockerHost, pc.host)
  assert.deepEqual(ready.composeArgv(['up']).slice(0, 2), [
    'env',
    `DOCKER_CONFIG=${p.dockerConfig}`,
  ])
  assert.equal(readFileSync(p.compose, 'utf8'), 'a plugin')
  assert.ok(!existsSync(join(pc.homedir, '.docker')))
})
