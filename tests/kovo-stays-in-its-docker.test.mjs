// @linux-only: three cases are about Kovo's rootless Docker on Linux
// Kovo stays in the Docker it was set up in, whatever other Docker runs on this computer. Each computer here has two: Kovo's own
// sandbox, and one of the user's (Docker Desktop). Every command goes to the one that the record names; when that one does not
// answer, no command sets up a second, empty Kovo in the other. Moving is `kovo setup --reset`, and what the other Docker holds is
// said, never touched.
// The real CLI and the real runtimes over temp homes; every command is a fake (`helpers/kovo-machines.mjs`): no Docker, WSL, Colima
// or network.
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import fsp from 'node:fs/promises'
import { syncBuiltinESMExports } from 'node:module'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { runCli } from '../packages/cli/src/cli.mjs'
import { askWhere } from '../packages/cli/src/kovo-elsewhere.mjs'
import { machineStandsStill, offSinceDown, runtimeFor } from '../packages/cli/src/runtime/index.mjs'
import { linuxPaths } from '../packages/cli/src/runtime/linux.mjs'
import { macPaths } from '../packages/cli/src/runtime/macos-host.mjs'
import { markMachineOff } from '../packages/cli/src/runtime/own-machine.mjs'
import { sandboxOnDisk } from '../packages/cli/src/sandbox-disk.mjs'
import { runJobTask } from '../packages/cli/src/setup-jobs.mjs'
import { initialSetupState, saveSetupState } from '../packages/cli/src/setup-state.mjs'
import { createContext } from '../packages/cli/src/util.mjs'
import { failed, ok, PROJECT, put, SYSTEMS } from './helpers/kovo-machines.mjs'
import { runScheduledRemoval } from './helpers/windows-scheduled-removal.mjs'
import { userPathRegistry } from './helpers/windows-user-path.ts'

const VOLUME = 'kovo_kovo_data'
const COMPUTERS = {
  Windows: { own: 'wsl-kovo', users: 'docker-desktop', sandbox: "Kovo's WSL distro" },
  macOS: { own: 'Kovo Colima profile', users: 'Docker Desktop', sandbox: "Kovo's virtual machine" },
}
const { version } = JSON.parse(
  readFileSync(new URL('../packages/cli/package.json', import.meta.url), 'utf8'),
)

/**
 * The user's own Docker. `did`: what a command changed in it; `asked`: what it was asked while it `hangs`, until `wake`; `onListed`: it
 * is asked for its volumes, and answers.
 */
function dockerOf(users) {
  return args => {
    // The docker program answers this one by itself.
    if (args[0] === 'context') return failed()
    if (users.hangs) {
      users.asked.push(args.join(' '))
      users.onAsked()
      return users.awake.then(() => dockerOf({ ...users, hangs: false })(args))
    }
    if (!users.on) return failed('Cannot connect to the Docker daemon')
    const changes = ['up', 'down', 'stop', 'rm', 'pull', 'run', 'create', 'build', 'exec']
    const change = args.find(arg => changes.includes(arg))
    if (change !== undefined) users.did.push(change)
    if (args[0] === 'info')
      return ok(args.join().includes('RootDir') ? '/var/lib/docker\n' : '29.0.0\n')
    if (args[0] === 'version')
      return ok(JSON.stringify({ Server: { Version: '29.0.0', ApiVersion: '1.47' } }))
    if (args[0] === 'buildx') return ok('github.com/docker/buildx v0.30.0 abc\n')
    if (args.includes('compose') && args.includes('version')) return ok('2.40.0\n')
    if (args.includes('{{json .Config.Labels}}'))
      return ok(JSON.stringify({ 'org.opencontainers.image.version': `v${version}` }))
    if (args[0] === 'volume' && args[1] === 'ls') {
      users.onListed()
      return ok(users.volumes.map(name => `${name}\n`).join(''))
    }
    if (args[0] === 'volume' && args[1] === 'inspect') {
      const Labels = { [PROJECT]: 'kovo', 'com.docker.compose.volume': 'kovo_data' }
      return ok(`${JSON.stringify({ Name: VOLUME, Labels, CreatedAt: '2026-12-01T00:00:00Z' })}\n`)
    }
    if (args.includes('-q') && args.includes('compose')) return ok('kovo-kovo-1\n')
    return ok()
  }
}

/** Which Docker a command line on a Mac reaches, and with which arguments; null when it is no docker command. */
function macDocker(p, cmd, argv) {
  const [program, ...args] =
    cmd === 'env' ? argv.filter(arg => !arg.startsWith('DOCKER_CONFIG=')) : [cmd, ...argv]
  if (program !== 'docker' && program !== p.docker) return null
  const host = args[0] === '--host' ? args[1] : null
  return {
    own: host === `unix://${p.kovoSocket}`,
    client: program,
    args: host === null ? args : args.slice(2),
  }
}

/**
 * A computer with both Dockers. `ran`: the one Kovo last ran in. `record`: `start`: this CLI's record of the last start; `older`:
 * the one of an older CLI; `setup`: a home without one, where only setup's sandbox step names the Docker.
 */
function computer(t, system, ran, record = 'start') {
  const names = COMPUTERS[system]
  const pc = SYSTEMS[system].make(t)
  const { homedir, home, platform, world } = pc
  const p = macPaths({ homedir: () => homedir, env: {} })
  const users = { on: true, did: [], volumes: [], hangs: false, asked: [] }
  users.awake = new Promise(resolve => (users.wake = resolve))
  users.firstAsked = new Promise(resolve => (users.onAsked = resolve))
  users.listed = new Promise(resolve => (users.onListed = resolve))
  const desktop = dockerOf(users)
  const socket = join(homedir, '.docker', 'run', 'docker.sock')
  put(socket)
  const engine = names[ran]
  const done = details => ({ status: 'done', at: '2026-12-29T10:00:00.000Z', details })
  const steps = {
    ...initialSetupState(0).steps,
    preflight: done({}),
    runtime: done({ engine }),
    start: done({}),
  }
  saveSetupState(home, { ...initialSetupState(0), steps })
  const host = system === 'Windows' ? null : `unix://${ran === 'own' ? p.kovoSocket : socket}`
  const started = join(home, 'run', 'stack-started.json')
  if (record === 'start') put(started, JSON.stringify({ fingerprint: 'x', engine, host }))
  if (record === 'older') put(started, JSON.stringify({ fingerprint: 'x', engine }))
  if (ran === 'users') world.containers.clear()
  const inner = world.runner
  const probes = { docker: 'C:\\docker.exe', distro: 'registered' }
  const runner = async (cmd, argv, options) => {
    const line = argv.join(' ')
    if (cmd === 'powershell' && line.includes('KOVO_DISTRO='))
      return ok(`KOVO_DISTRO=${probes.distro}\r\nKOVO_DOCKER=${probes.docker}\r\n`)
    const onPath = userPathRegistry().run(cmd, argv, options)
    if (onPath !== null) return onPath
    if (cmd === 'powershell' && options?.env?.KOVO_UNINSTALL_PATH)
      return runScheduledRemoval(options) ?? ok()
    if (cmd === 'sh' && line.includes('KOVO_DOCKER=')) return ok(`KOVO_DOCKER=${probes.docker}\n`)
    if (platform === 'win32') return cmd === 'docker' ? desktop(argv) : inner(cmd, argv, options)
    const docker = macDocker(p, cmd, argv)
    if (docker === null) return inner(cmd, argv, options)
    if (!docker.own) return desktop(docker.args)
    return docker.client === p.docker ? inner(cmd, argv, options) : failed('no engine')
  }
  const host_ = {
    env: { PATH: join(homedir, 'no-programs'), KOVO_DISABLE_UPDATE_CHECK: '1' },
    ...{ homedir, cwd: homedir, platform, runner, sleep: async () => {} },
    readTextFile: () => {
      throw Object.assign(new Error('no such file'), { code: 'ENOENT' })
    },
    request: async () => {
      await health.after
      if (health.serves) return { status: 200, headers: {}, text: '{"status":"ok"}' }
      throw Object.assign(new Error('refused'), { code: 'ECONNREFUSED' })
    },
  }
  /** `ok`: what setup hears of the server; `serves`: it answers every request; `after`: it takes as long as this to answer or refuse. */
  const health = { ok: true, serves: false, after: null }
  const setup = {
    spawnJob: (ctx, deps) => async (jobHome, name, task, startedAt) => {
      await runJobTask(ctx, jobHome, name, task, deps, startedAt)
      return process.pid
    },
    enableLocalLab: async () => ({ kind: 'enabled' }),
    checkHealth: async () => ({ ok: health.ok, status: health.ok ? 200 : 0 }),
    // A real sign-in would leave a process behind that waits for the browser.
    browserSignIn: async () => assert.fail('no test here gets as far as the sign-in'),
    // The lab goes where the engine that it is given is.
    labBoot: async (_ctx, { engine: labEngine }) => {
      const { code, stderr } = await labEngine.docker(['run', 'the-lab'])
      return { kind: 'error', reason: code === 0 ? 'the end of this test lab' : stderr, fixes: [] }
    },
  }
  /** `soFar`: what the command has said by now; `until`: it has said something that `isIt`, or has ended. */
  const begin = (...args) => {
    let [stdout, stderr] = ['', '']
    let onSaid = () => {}
    const say = {
      stdout: text => {
        stdout += text
        onSaid()
      },
      stderr: text => {
        stderr += text
        onSaid()
      },
    }
    const ended = runCli(args, { ...host_, ...say, setup }).then(code => {
      const envelope = args.includes('--json') && stdout.trim() !== '' ? JSON.parse(stdout) : null
      return { code, said: stdout + stderr, envelope }
    })
    const until = isIt => {
      const said = new Promise(resolve => {
        onSaid = () => isIt() && resolve()
        onSaid()
      })
      return Promise.race([said, ended])
    }
    return { ended, until, soFar: () => ({ stdout, stderr }) }
  }
  const cli = (...args) => begin(...args).ended
  const quitDesktop = () => {
    users.on = false
    rmSync(socket, { force: true })
  }
  const startDesktop = () => {
    users.on = true
    put(socket)
  }
  const recorded = () => (existsSync(started) ? JSON.parse(readFileSync(started, 'utf8')) : null)
  const ctx = createContext(host_)
  return {
    ...pc,
    ...names,
    users,
    cli,
    begin,
    health,
    probes,
    ctx,
    recorded,
    quitDesktop,
    startDesktop,
  }
}

/** A repo with a lab file. */
function repoOf(pc) {
  const repo = join(pc.homedir, 'app')
  put(
    join(repo, '.kovo', 'lab.compose.yml'),
    'services:\n  web:\n    image: nginx\n    ports: ["127.0.0.1:3000:3000"]\n',
  )
  mkdirSync(join(repo, '.git'), { recursive: true })
  return repo
}

/** Commands that go to the Docker of Kovo alone: their arguments, and what they do there. */
const IN_OWN_SANDBOX = {
  status: { args: () => ['status', '--json'], does: null },
  setup: {
    args: pc => {
      const started = { get: () => pc.world.did.includes('Kovo started') }
      Object.defineProperties(pc.health, { ok: started, serves: started })
      return ['setup', '--json', '--skip-model-key']
    },
    does: 'Kovo started',
  },
  up: { args: () => ['up', '--no-wait'], does: 'Kovo started' },
  'lab boot': { args: pc => ['lab', 'boot', '--json', '--repo', repoOf(pc)], does: null },
  upgrade: { args: () => ['upgrade', '--no-wait', '--force'], does: 'Kovo started' },
  // The way into the dashboard.
  login: { args: () => ['login'], does: null },
  down: { args: () => ['down'], does: 'Kovo stopped' },
}

for (const system of Object.keys(COMPUTERS)) {
  for (const record of ['start', 'older', 'setup']) {
    const home = {
      start: '',
      older: ', with the record of an older Kovo',
      setup: ', in a home without a record of a start',
    }[record]

    test(`${system}: set up in Kovo's own sandbox${home}, every command stays there while Docker Desktop runs`, async t => {
      const pc = computer(t, system, 'own', record)
      const { cli, world, users } = pc
      const untouched = what =>
        assert.deepEqual(users.did, [], `${what} did something in Docker Desktop`)

      const status = await cli('status', '--json')
      assert.equal(status.code, 0, status.said)
      untouched('status')

      const up = await cli('up', '--no-wait')
      assert.equal(up.code, 0, up.said)
      assert.deepEqual(world.did.splice(0), ['Kovo started'])
      untouched('up')
      assert.equal(pc.recorded().engine, pc.own)

      const lab = await cli('lab', 'boot', '--json', '--repo', repoOf(pc))
      assert.match(lab.said, /the end of this test lab/)
      untouched('lab boot')

      const upgrade = await cli('upgrade', '--no-wait', '--force')
      assert.equal(upgrade.code, 0, upgrade.said)
      assert.ok(world.did.splice(0).includes('Kovo started'))
      untouched('upgrade')

      const down = await cli('down')
      assert.equal(down.code, 0, down.said)
      assert.ok(world.did.includes('Kovo stopped') && world.did.at(-1) === 'the machine stopped')
      untouched('down')

      // Off, it is started: it is Kovo's own.
      world.did.length = 0
      assert.equal((await cli('up', '--no-wait')).code, 0)
      assert.deepEqual(world.did.splice(0), ['the machine started', 'Kovo started'])
      untouched('up of a sandbox that was off')

      const uninstall = await cli('uninstall', '--json')
      assert.equal(uninstall.code, 0, uninstall.said)
      assert.ok(world.did.includes('Kovo stopped') && world.did.at(-1) === 'the machine stopped')
      untouched('uninstall')
    })

    test(`${system}: set up in Docker Desktop${home}, then it is closed: no command turns to Kovo's own sandbox`, async t => {
      const pc = computer(t, system, 'users', record)
      const { cli, world, users } = pc
      pc.quitDesktop()
      for (const args of [
        ['up', '--no-wait'],
        ['down'],
        ['upgrade', '--no-wait', '--force'],
        ['lab', 'boot', '--json', '--repo', repoOf(pc)],
        ['uninstall', '--json'],
        ['uninstall', '--purge', '--json'],
      ]) {
        const answer = await cli(...args)
        assert.notEqual(answer.code, 0, `${args.join(' ')}: ${answer.said}`)
        assert.match(answer.said, /and it does not answer/, args.join(' '))
        assert.deepEqual(world.did, [], `${args.join(' ')} did something in Kovo's own sandbox`)
      }
      const status = await cli('status', '--json')
      assert.equal(status.code, 0, status.said)
      assert.deepEqual(world.did, [])

      pc.startDesktop()
      const up = await cli('up', '--no-wait')
      assert.equal(up.code, 0, up.said)
      assert.ok(users.did.includes('up'))
      assert.equal((await cli('down')).code, 0)
      assert.ok(users.did.includes('down'))
      assert.deepEqual(world.did, [])
    })
  }

  for (const [name, { args, does }] of Object.entries(IN_OWN_SANDBOX))
    test(`${system}: a Docker Desktop that never answers does not keep ${name} waiting`, async t => {
      const pc = computer(t, system, 'own')
      pc.users.hangs = true
      const command = pc.begin(...args(pc))
      await Promise.race([command.ended, pc.users.firstAsked])
      assert.deepEqual(pc.users.asked, [])
      const { said } = await command.ended
      if (does !== null) assert.ok(pc.world.did.includes(does), said)
    })

  test(`${system}: while Docker Desktop does not answer, doctor shows its other rows and says what it waits for`, async t => {
    for (const json of [false, true]) {
      const pc = computer(t, system, 'own')
      pc.users.hangs = true
      pc.users.volumes = [VOLUME]
      // Doctor finds Docker Desktop by files, next to its other rows: one of those is ready only when Docker Desktop has been asked.
      pc.health.after = pc.users.firstAsked
      const doctor = pc.begin('doctor', ...(json ? ['--json'] : []))
      const shown = () => doctor.soFar()[json ? 'stderr' : 'stdout']
      // The fake Mac also has the `/var/run/docker.sock` of the computer that runs this test.
      const waits =
        /Still waiting for Docker Desktop.* to say whether it holds a Kovo of this home too/
      await doctor.until(() => waits.test(shown()))
      const before = shown()
      assert.match(before, waits)
      assert.match(before, /^STATUS +CHECK +DETAIL\n/)
      for (const title of ['Docker CLI & daemon', 'Kovo /health'])
        assert.ok(before.split(waits)[0].includes(title), before)
      assert.ok(!before.includes('The Docker that Kovo runs in'), before)
      if (json) assert.equal(doctor.soFar().stdout, '', 'one envelope, at the end')

      pc.users.wake()
      const { said, envelope } = await doctor.ended
      assert.match(said, /Docker Desktop also holds a Kovo of this home/)
      assert.match(said, /To look at that one, run `kovo down`/)
      if (json) {
        const rows = envelope.data.checks.filter(c => c.id === 'kovo-docker')
        assert.deepEqual(
          rows.map(c => c.status),
          ['WARN'],
        )
      }
    }
  })

  test(`${system}: a doctor that need not wait shows one table`, async t => {
    const pc = computer(t, system, 'own')
    // It need not wait when Docker Desktop has answered before the last of the other rows is ready.
    pc.health.after = pc.users.listed.then(() => new Promise(resolve => setImmediate(resolve)))
    const { said } = await pc.cli('doctor')
    assert.equal(said.split('STATUS').length, 2, said)
    assert.match(said, /The Docker that Kovo runs in/)
    assert.doesNotMatch(said, /Still waiting/)
  })

  test(`${system}: an uninstall says that it asks Docker Desktop`, async t => {
    const pc = computer(t, system, 'own')
    pc.users.hangs = true
    const uninstall = pc.begin('uninstall', '--json')
    await pc.users.firstAsked
    assert.match(uninstall.soFar().stderr, /asking Docker Desktop whether it holds a Kovo too/)
    pc.users.wake()
    assert.equal((await uninstall.ended).code, 0)
  })

  test(`${system}: a setup from the start is the first one again: it looks for a Docker, and takes the one that runs`, async t => {
    const pc = computer(t, system, 'own')
    const engine = async () => (await runtimeFor(pc.ctx, false).ensureRunning()).engine
    assert.equal(await engine(), pc.own)
    // The setup itself ends at its first check.
    let said = ''
    const setup = {
      browserSignIn: async () => assert.fail('setup ends before that'),
      preflight: async () => ({
        kind: 'blocked',
        reason: 'the end',
        remediation: [],
        facts: {},
        checks: [],
        warnings: [],
      }),
    }
    await runCli(['setup', '--reset', '--json'], {
      ...pc.ctx,
      stdout: text => (said += text),
      stderr: () => {},
      setup,
    })
    assert.match(said, /the end/)
    assert.equal(pc.recorded(), null)
    // On a Mac the user's docker command decides, and Kovo's own VM is off after `kovo down`.
    pc.world.on = false
    rmSync(macPaths({ homedir: () => pc.homedir, env: {} }).kovoSocket, { force: true })
    assert.equal(await engine(), COMPUTERS[system].users)
  })

  test(`${system}: a Kovo in Docker Desktop too is named by doctor and uninstall, with the way to it, and status asks nobody`, async t => {
    const pc = computer(t, system, 'own')
    const plain = (await pc.cli('doctor', '--json')).envelope.data.checks.find(
      c => c.id === 'kovo-docker',
    )
    assert.equal(plain.status, 'PASS')
    assert.match(
      plain.detail,
      /To move it, run `kovo down`, start that Docker.*`kovo setup --reset`; its data does not move along/,
    )
    assert.deepEqual((await pc.cli('status', '--json')).envelope.warnings, [])

    pc.users.volumes = [VOLUME, `${VOLUME}_old`]
    const row = (await pc.cli('doctor', '--json')).envelope.data.checks.find(
      c => c.id === 'kovo-docker',
    )
    assert.equal(row.status, 'WARN')
    assert.equal(row.required, false)
    assert.ok(row.detail.includes(`${pc.sandbox}. Kovo stays there`), row.detail)
    assert.match(
      row.detail,
      /Docker Desktop also holds a Kovo of this home, with its own data \(volume kovo_kovo_data\)/,
    )
    assert.match(
      row.hint,
      /To look at that one, run `kovo down`, start that Docker.*then `kovo setup --reset`\. The same way leads back/,
    )

    assert.match(row.hint, /nothing is merged or deleted/)
    // Agents call status often, and only an answer of Docker Desktop could tell.
    assert.deepEqual((await pc.cli('status', '--json')).envelope.warnings, [])

    const { message } = (await pc.cli('uninstall', '--json')).envelope.data
    assert.match(
      message,
      /Docker Desktop also holds a Kovo of this home.*This uninstall left it alone/,
    )
    assert.deepEqual(pc.users.did, [])
  })

  test(`${system}: Kovo in Docker Desktop: its own sandbox from before is named, and not started for that`, async t => {
    const pc = computer(t, system, 'users')
    pc.world.on = false
    rmSync(macPaths({ homedir: () => pc.homedir, env: {} }).kovoSocket, { force: true })
    for (const command of ['status', 'doctor']) {
      const { said } = await pc.cli(command, '--json')
      assert.ok(
        said.includes(
          `${pc.sandbox} is still on this computer and may hold a Kovo of this home too`,
        ),
        said,
      )
      assert.match(said, /quit Docker Desktop, then `kovo setup --reset`/)
    }
    assert.equal(pc.world.on, false)
    assert.deepEqual(pc.world.did, [])

    // Status reads that from the files, also while the sandbox runs and gives no answer.
    pc.world.on = true
    pc.world.calls.length = 0
    const [warning] = (await pc.cli('status', '--json')).envelope.warnings
    assert.equal(warning.code, 'kovo_elsewhere')
    assert.match(warning.message, /only `kovo doctor` looks/)
    assert.deepEqual(pc.world.calls, [])
  })

  test(`${system}: Docker Desktop is removed from the computer: setup leaves the older sandbox to the user, and uninstall ends`, async t => {
    const pc = computer(t, system, 'users')
    pc.quitDesktop()
    pc.probes.docker = 'none'
    pc.health.ok = false
    const setup = await pc.cli('setup', '--json')
    assert.equal(setup.envelope.status, 'env_missing', setup.said)
    assert.match(
      setup.envelope.data.message,
      /no longer on this computer\. Kovo's own .*older data, run `kovo setup --reset --json`/,
    )
    assert.deepEqual(pc.world.did, [])

    const uninstall = await pc.cli('uninstall', '--json')
    assert.equal(uninstall.code, 0, uninstall.said)
    const steps = uninstall.envelope.data.steps.filter(({ step }) =>
      ['stop_stack', 'stop_labs'].includes(step),
    )
    for (const { result } of steps) assert.match(result.reason, /no longer on this computer/)
  })

  test(`${system}: a new install after a plain uninstall goes on in the same Docker`, async t => {
    const own = computer(t, system, 'own')
    assert.equal((await own.cli('uninstall', '--json')).code, 0)
    assert.equal(own.recorded().engine, own.own)

    const desktop = computer(t, system, 'users')
    assert.equal((await desktop.cli('uninstall', '--json')).code, 0)
    desktop.quitDesktop()
    const install = await runtimeFor(desktop.ctx, false).install()
    assert.equal(install.kind, 'blocked')
    assert.match(install.reason, /does not answer\. Start it.*`kovo setup --reset --json`/)
  })
}

test('macOS: Kovo stays in the Docker of the user it was set up in, whatever DOCKER_HOST or a docker context names by now', async t => {
  const pc = computer(t, 'macOS', 'users')
  const host = `unix://${join(pc.homedir, '.docker', 'run', 'docker.sock')}`
  const other = 'unix:///tmp/another-docker.sock'
  const ctx = { ...pc.ctx, env: { ...pc.ctx.env, DOCKER_HOST: other } }
  assert.equal((await runtimeFor(ctx, false).ensureRunning()).dockerHost, host)
  // Closed: the other one is not taken either.
  const runner = async (cmd, argv, options) =>
    argv.includes(host) ? failed('Cannot connect') : pc.ctx.runner(cmd, argv, options)
  assert.equal((await runtimeFor({ ...ctx, runner }, false).ensureRunning()).kind, 'missing')
})

test('macOS: the disk check of setup asks only the Docker of the user that Kovo ran in', async t => {
  const pc = computer(t, 'macOS', 'users')
  const asked = new Set()
  const runner = async (_cmd, _args, options) => {
    asked.add(options.env.DOCKER_HOST)
    return failed('Cannot connect')
  }
  await sandboxOnDisk({ ...pc.ctx, runner }, pc.home)
  asked.delete(undefined) // `du`
  assert.deepEqual([...asked], [`unix://${join(pc.homedir, '.docker', 'run', 'docker.sock')}`])
})

const realFs = { ...fsp }

/**
 * The runtime sees the temp homes and none of this computer's own files: Ubuntu 24.04 restricts user namespaces (AppArmor), and
 * setup then asks for a change as root.
 */
function hideThisComputer(t) {
  const names = ['readFile', 'access', 'readdir']
  for (const name of names)
    fsp[name] = async (path, ...rest) => {
      if (String(path).startsWith(tmpdir())) return realFs[name](path, ...rest)
      throw Object.assign(new Error(`ENOENT ${path}`), { code: 'ENOENT' })
    }
  syncBuiltinESMExports()
  t.after(() => {
    for (const name of names) fsp[name] = realFs[name]
    syncBuiltinESMExports()
  })
}

/** A disk that finds no file until `goOn`. */
function slowDisk(t) {
  hideThisComputer(t)
  const { access } = fsp
  let goOn
  const held = new Promise(resolve => (goOn = resolve))
  fsp.access = (...args) => held.then(() => access(...args))
  syncBuiltinESMExports()
  return { goOn }
}

/** Is it still open after the event loop turned a few times? */
async function staysOpen(promise) {
  let open = true
  void promise.then(() => (open = false))
  for (let turn = 0; turn < 20; turn++) await new Promise(resolve => setImmediate(resolve))
  return open
}

for (const system of Object.keys(COMPUTERS))
  test(`${system}: while Kovo reads its own files and has no Docker to ask, doctor does not say that it waits for one`, async t => {
    const pc = computer(t, system, 'users')
    const disk = slowDisk(t)
    const where = askWhere(pc.ctx, pc.home)
    const known = where.byNow()
    assert.ok(await staysOpen(known))
    disk.goOn()
    assert.deepEqual(
      (await known)?.map(row => row.status),
      ['PASS'],
    )
    assert.deepEqual(pc.users.asked, [])
  })

for (const answers of ['late', 'at once'])
  test(`macOS: a slow disk, and then a Docker Desktop that answers ${answers}: doctor waits for the question first`, async t => {
    const pc = computer(t, 'macOS', 'own')
    pc.users.hangs = answers === 'late'
    pc.users.volumes = [VOLUME]
    const disk = slowDisk(t)
    const where = askWhere(pc.ctx, pc.home)
    const known = where.byNow()
    assert.ok(await staysOpen(known))
    disk.goOn()
    if (answers === 'late') {
      assert.equal(await known, null)
      assert.match(where.waitText(), /^Still waiting for Docker Desktop to say whether/)
      pc.users.wake()
    } else assert.notEqual(await known, null)
    const [row, ...more] = await where.rows
    assert.match(row.detail, /Docker Desktop also holds a Kovo of this home/)
    assert.deepEqual(more, [])
  })

/** Linux with `--runtime native`: Kovo's rootless Docker, which any docker client reaches, and the system's. */
function linux(t, record) {
  hideThisComputer(t)
  const pc = SYSTEMS.Linux.make(t)
  const { homedir, home } = pc
  const p = linuxPaths(homedir, {})
  const steps = initialSetupState(0).steps
  const done = {
    status: 'done',
    at: '2026-12-29T10:00:00.000Z',
    details: { engine: record.engine },
  }
  saveSetupState(home, {
    ...initialSetupState(0),
    ...{
      runtime: { setting: 'native', engine: 'native' },
      steps: { ...steps, preflight: done, runtime: done, start: done },
    },
  })
  put(join(home, 'run', 'stack-started.json'), JSON.stringify({ fingerprint: 'x', ...record }))
  for (const file of [p.manifest, p.dockerd, p.dockerdRootless, p.rootlesskit]) put(file, '{}')
  mkdirSync(p.dataRoot, { recursive: true })
  const world = { system: true, own: true, asked: [] }
  world.firstAsked = new Promise(resolve => (world.onAsked = resolve))
  const runner = async (cmd, argv, options) => {
    const args =
      cmd === 'env'
        ? argv.slice(argv.findIndex(arg => arg === 'docker' || arg === p.docker))
        : [cmd, ...argv]
    if (cmd === 'id') return ok(argv[0] === '-u' ? '1000\n' : 'ana\n')
    if (cmd === 'uname') return ok('x86_64\n')
    if (args[0] !== 'docker' && args[0] !== p.docker) return failed('not here')
    if (args.includes('--version')) return ok('Docker version 29.0.0\n')
    if (args.includes('compose')) return ok('2.40.0\n')
    if (args.includes('buildx')) return ok('github.com/docker/buildx v0.30.0 abc\n')
    const own = String(options?.env?.DOCKER_HOST ?? '').includes('1000')
    if (!own && world.system === 'hangs') {
      world.asked.push(args.join(' '))
      world.onAsked({ kind: 'the system Docker was asked' })
      return new Promise(() => {})
    }
    if (!(own ? world.own : world.system)) return failed('Cannot connect to the Docker daemon')
    if (args.some(arg => arg.includes('DockerRootDir')))
      return ok(`${own ? p.dataRoot : '/var/lib/docker'}\n`)
    return ok('29.0.0\n')
  }
  const ctx = createContext({
    env: { PATH: '/usr/bin', XDG_RUNTIME_DIR: '/run/user/1000' },
    ...{ homedir, cwd: homedir, platform: 'linux', runner, sleep: async () => {} },
  })
  return { ctx, world, home, ready: () => runtimeFor(ctx, false).detect() }
}

test(
  'Linux with native Docker: Kovo stays in the one it ran in, by the data of the engine and not by its client',
  { skip: process.platform !== 'linux' },
  async t => {
    const own = linux(t, {
      engine: 'kovo-rootless-docker',
      host: 'unix:///run/user/1000/docker.sock',
    })
    const found = await own.ready()
    assert.equal(found.engine, 'kovo-rootless-docker', JSON.stringify(found))
    assert.match(found.dockerHost, /user\/1000/)

    const users = linux(t, { engine: 'docker', host: null })
    assert.equal((await users.ready()).engine, 'docker')
    users.world.system = false
    const down = await users.ready()
    assert.equal(down.kind, 'missing')
    assert.match(down.plan, /Docker that Kovo runs in does not answer/)

    // An older CLI wrote `docker` for either one, so the order of a first setup still decides.
    const older = linux(t, { engine: 'docker' })
    assert.equal((await older.ready()).engine, 'docker')
    older.world.system = false
    assert.equal((await older.ready()).engine, 'kovo-rootless-docker')
  },
)

test(
  'Linux with native Docker: a Docker of the system that never answers keeps no command waiting while Kovo is in its own',
  { skip: process.platform !== 'linux' },
  async t => {
    const own = linux(t, {
      engine: 'kovo-rootless-docker',
      host: 'unix:///run/user/1000/docker.sock',
    })
    own.world.system = 'hangs'
    const runtime = runtimeFor(own.ctx, false)
    // Every command finds its Docker with one of these.
    for (const find of [runtime.detect, runtime.ensureRunning, runtime.install]) {
      const found = await Promise.race([find(), own.world.firstAsked])
      assert.equal(found.engine, 'kovo-rootless-docker', JSON.stringify(found))
    }
    let said = ''
    const status = runCli(['status', '--json'], { ...own.ctx, stdout: text => (said += text) })
    await Promise.race([status, own.world.firstAsked])
    assert.deepEqual(own.world.asked, [])
    await status
    assert.deepEqual(JSON.parse(said).warnings, [])
  },
)

test(
  'Linux: of several Dockers of the user, only the recorded one counts, also while it does not answer',
  { skip: process.platform !== 'linux' },
  async t => {
    const recorded = 'unix:///run/user/1000/docker.sock'
    const pc = linux(t, { engine: 'docker', host: recorded })
    /** The user's rootless Docker is off or on; the system's answers everywhere else. */
    const detect = async isOn => {
      const asked = []
      const runner = async (cmd, argv, options) => {
        const isDocker = [cmd, ...argv].some(arg => arg === 'docker')
        if (!isDocker || !argv.includes('info')) return pc.ctx.runner(cmd, argv, options)
        const host = options?.env?.DOCKER_HOST ?? null
        asked.push(host)
        if (host === recorded && !isOn) return failed('Cannot connect to the Docker daemon')
        const folder = host === recorded ? '/home/ana/.local/share/docker' : '/var/lib/docker'
        return ok(argv.some(arg => arg.includes('DockerRootDir')) ? `${folder}\n` : '29.0.0\n')
      }
      return { found: await runtimeFor({ ...pc.ctx, runner }, false).detect(), asked }
    }
    const on = await detect(true)
    assert.deepEqual([on.found.kind, on.found.dockerHost], ['ready', recorded])
    const off = await detect(false)
    assert.equal(off.found.kind, 'missing', JSON.stringify(off.found))
    assert.match(off.found.plan, /Docker that Kovo runs in does not answer/)
    for (const { asked } of [on, off]) assert.deepEqual([...new Set(asked)], [recorded])
  },
)

test('Linux: whether Kovo is off is said of the Kovo home that is asked about, not of the one of this shell', async t => {
  const homedir = mkdtempSync(join(tmpdir(), 'kovo-homes-'))
  t.after(() => rmSync(homedir, { recursive: true, force: true }))
  const homeWith = engine => {
    const home = join(homedir, engine)
    const done = { status: 'done', at: '2026-12-29T10:00:00.000Z', details: {} }
    const steps = { ...initialSetupState(0).steps, preflight: done, runtime: done }
    saveSetupState(home, { ...initialSetupState(0), runtime: { setting: engine, engine }, steps })
    return home
  }
  const homes = { vm: homeWith('vm'), native: homeWith('native') }
  // `kovo down` stopped Kovo's virtual machine, and only the first home runs in it.
  markMachineOff({ homedir })
  for (const shell of Object.values(homes)) {
    const ctx = createContext({
      ...{ env: { KOVO_HOME: shell }, homedir, cwd: homedir, platform: 'linux' },
      runner: async () => failed('no machine runs'),
    })
    for (const ask of [offSinceDown, machineStandsStill])
      assert.deepEqual([await ask(ctx, homes.vm), await ask(ctx, homes.native)], [true, false])
  }
})

test('kovo setup --help says how to move Kovo, and that its data does not move along', async () => {
  let said = ''
  await runCli(['setup', '--help'], { env: {}, stdout: text => (said += text), stderr: () => {} })
  assert.match(said, /Kovo stays in the Docker it was set up in/)
  assert.match(said, /`kovo down`, start that Docker[^]*then `kovo setup --reset`/)
  assert.match(said, /do not move along/)
})
