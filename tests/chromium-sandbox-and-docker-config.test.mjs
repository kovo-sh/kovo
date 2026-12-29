/**
 * Chromium's sandbox where Kovo runs it, and one docker config for every Kovo docker call.
 *   - `kovo doctor` and the post-`up` check judge the kernel the kovo container runs on with a sandboxed Chromium launch
 *     in that container: on macOS too (PASS / FAIL / a WARN "unknown" when it cannot run, never a PASS).
 *   - Kovo's own Colima VM gets the scoped `kovo-chromium-userns` AppArmor profile as root over `colima ssh`, on create
 *     and on reuse (idempotent); an engine the user runs is never changed, its failed probe carries the exact fix.
 *   - The root repair script itself, run by `sh` against temp-dir stand-ins for /proc, /etc and securityfs.
 *   - Every docker / compose call through Kovo's managed client sets DOCKER_CONFIG in the child's own env (macOS, Linux),
 *     so compose sees the builders buildx made, and the user's shell DOCKER_CONFIG never wins; WSL never forwards it.
 * Hermetic: fake runners and runtime ctx; no Docker, VM, network or real home dir.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test, { after } from 'node:test'
import { pathToFileURL } from 'node:url'

const CLI = resolve(import.meta.dirname, '..', 'packages', 'cli')
const load = file => import(pathToFileURL(join(CLI, 'src', file)).href)
const macos = await load('runtime/macos.mjs')
const linux = await load('runtime/linux.mjs')
const windows = await load('runtime/windows.mjs')
const userns = await load('runtime/chromium-userns.mjs')
const wall = await load('runtime/lab-wall.mjs')
const stack = await load('stack.mjs')
const labBoot = await load('lab-boot.mjs')
const { createContext } = await load('util.mjs')
const { runCli } = await load('cli.mjs')

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const PROBE = {
  pass: ok('kovo-sandbox-probe: ok\n'),
  fail: {
    code: 1,
    stdout: 'kovo-sandbox-probe: launch_failed\n',
    stderr: 'browserType.launch: [FATAL:zygote_host_impl_linux.cc] No usable sandbox!\n',
  },
  unknown: { code: 1, stdout: '', stderr: 'service "kovo" is not running\n' },
}

function tempDir(t) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-sandbox-cfg-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** A compose sub-command after `compose <project flags>`; null for a plain docker call. */
function composeSub(args) {
  if (args[0] !== 'compose') return null
  const i = args.lastIndexOf('-f')
  return i === -1 ? args.slice(1) : args.slice(i + 2)
}

// ---- probe-based doctor on macOS ----

/** `kovo doctor --json` on a fake Mac reusing the user's Docker (no Kovo setup yet); the probe answers `probe`. */
async function macDoctor(t, probe) {
  const homedir = tempDir(t)
  const kovoHome = join(homedir, '.kovo')
  stack.materializeStack(kovoHome)
  const execs = []
  const runner = async (command, args) => {
    const sub = composeSub(args)
    if (sub?.[0] === 'exec') {
      execs.push(sub)
      return PROBE[probe]
    }
    if (sub?.[0] === 'version') return ok('2.40.0\n')
    if (args[0] === 'buildx') return ok('github.com/docker/buildx v0.39.1\n')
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
    readTextFile: () => assert.fail('macOS never reads a host sysctl for the Chromium sandbox'),
    sleep: async () => {},
    pollMs: 1,
    stdout: s => void (stdout += s),
    stderr: () => {},
  })
  const row = JSON.parse(stdout).data.checks.find(c => c.id === 'apparmor-userns')
  return { row, execs }
}

test('kovo doctor on macOS runs the Chromium probe in the kovo container: PASS only when Chromium starts sandboxed', async t => {
  const pass = await macDoctor(t, 'pass')
  assert.equal(pass.row.status, 'PASS', JSON.stringify(pass.row))
  assert.doesNotMatch(pass.row.detail, /not applicable/)
  assert.deepEqual(pass.execs[0].slice(0, 5), ['exec', '-T', 'kovo', 'node', '-e'])
  assert.match(pass.execs[0][5], /chromiumSandbox: true/)
  assert.doesNotMatch(pass.execs[0][5], /no-sandbox/)

  const fail = await macDoctor(t, 'fail')
  assert.equal(fail.row.status, 'FAIL')
  assert.equal(fail.row.required, true)
  assert.match(
    fail.row.detail,
    /cannot start its sandbox in the kovo container.*No usable sandbox!/,
  )
  // The user's own engine: Kovo never changes it; the hint carries the exact root commands.
  assert.match(fail.row.hint, /Kovo never changes a Docker engine it does not own/)
  assert.ok(fail.row.hint.includes(userns.chromiumProfileLines().join('\n')))

  const unknown = await macDoctor(t, 'unknown')
  assert.equal(unknown.row.status, 'WARN', 'a probe that cannot run is never a PASS')
  assert.equal(unknown.row.required, false)
  assert.match(unknown.row.detail, /^unknown: .*service "kovo" is not running/)
})

/** A stack ctx whose runtime is `ready` (as `kovo setup` hands it over) and whose runner answers the probe. */
function stackCtx(t, { platform, ready, probe, env = {}, readTextFile }) {
  const homedir = tempDir(t)
  const calls = []
  const ctx = createContext({
    env,
    homedir,
    platform,
    readTextFile: readTextFile ?? (() => assert.fail('no host sysctl read expected')),
    runner: async (command, args, options) => {
      calls.push({ command, args, options })
      return composeSub(args.slice(args.indexOf('compose')))?.[0] === 'exec' ? PROBE[probe] : ok('')
    },
    stdout: () => {},
    stderr: () => {},
  })
  ctx.stackRuntime = ready
  const home = join(homedir, '.kovo')
  return { ctx, config: stack.resolveStackConfig(ctx, home), calls, home }
}

const fakeReady = (engine, prefix = ['docker']) => ({
  kind: 'ready',
  engine,
  dockerHost: 'unix:///fake.sock',
  dockerArgv: args => [...prefix, ...args],
  composeArgv: args => [...prefix, 'compose', ...args],
})

test("a failed probe on Kovo's own macOS VM stops `kovo up` with the setup repair; unknown is reported, never passed", async t => {
  const failing = stackCtx(t, {
    platform: 'darwin',
    ready: fakeReady(macos.KOVO_ENGINE_SOURCE),
    probe: 'fail',
  })
  await assert.rejects(stack.assertChromiumSandbox(failing.ctx, failing.config), error => {
    assert.match(error.message, /^Kovo started, but Chromium cannot start its sandbox/)
    assert.match(
      error.hint,
      /Run `kovo setup --json`: it installs the scoped kovo-chromium-userns AppArmor profile inside the Kovo VM/,
    )
    return true
  })
  const unknown = stackCtx(t, {
    platform: 'darwin',
    ready: fakeReady(macos.KOVO_ENGINE_SOURCE),
    probe: 'unknown',
  })
  assert.equal((await stack.assertChromiumSandbox(unknown.ctx, unknown.config)).kind, 'unknown')
  const pass = stackCtx(t, {
    platform: 'darwin',
    ready: fakeReady(macos.KOVO_ENGINE_SOURCE),
    probe: 'pass',
  })
  assert.equal((await stack.assertChromiumSandbox(pass.ctx, pass.config)).kind, 'pass')
})

test('native Linux keeps the host sysctl as the cause: it fails a probe that cannot run yet (before `kovo up`)', async t => {
  const restricted = path => {
    if (path === userns.APPARMOR_RESTRICT_SYSCTL) return '1\n'
    throw Object.assign(new Error(`ENOENT ${path}`), { code: 'ENOENT' })
  }
  const before = stackCtx(t, {
    platform: 'linux',
    ready: fakeReady('docker'),
    probe: 'unknown',
    readTextFile: restricted,
  })
  const verdict = await stack.checkChromiumSandbox(before.ctx, before.config)
  assert.equal(verdict.kind, 'fail')
  assert.match(
    verdict.detail,
    /apparmor_restrict_unprivileged_userns=1 blocks the Chromium sandbox/,
  )
  assert.match(verdict.hint, /enable-sandbox\.sh/)
  const after = stackCtx(t, {
    platform: 'linux',
    ready: fakeReady('docker'),
    probe: 'fail',
    readTextFile: restricted,
  })
  const failed = await stack.checkChromiumSandbox(after.ctx, after.config)
  assert.match(
    failed.detail,
    /No usable sandbox!.*; host kernel\.apparmor_restrict_unprivileged_userns=1/,
  )
})

// ---- macOS: the scoped profile inside Kovo's own Colima VM ----

// Only the lock of a VM start is a real file.
const HOME = mkdtempSync(join(tmpdir(), 'kovo-mac-home-'))
after(() => rmSync(HOME, { recursive: true, force: true }))

/** A fake Mac: `present` paths exist; `colima ssh` answers `repair` (the VM's state after Kovo's root script). */
function fakeMac({ present = [], repair = ok('kovo-chromium-userns: written\n') } = {}) {
  const files = new Set(present)
  const calls = []
  const ctx = {
    homedir: () => HOME,
    env: { PATH: '/usr/bin:/bin' },
    interactive: false,
    log: () => {},
    fetch: async () => assert.fail('no downloads in this test'),
    fs: {
      mkdir: async () => {},
      writeFile: async path => void files.add(path),
      rm: async path => void files.delete(path),
      chmod: async () => {},
      rename: async (_from, to) => void files.add(to),
      access: async path => {
        if (!files.has(path)) throw Object.assign(new Error(`ENOENT ${path}`), { code: 'ENOENT' })
      },
    },
    exec: async (cmd, args) => {
      calls.push([cmd, ...args])
      if (cmd === paths.colima && args[0] === 'ssh') return repair
      if (cmd === paths.colima && args[0] === 'start') files.add(paths.kovoSocket)
      if (cmd === 'sw_vers') return ok('14.5\n')
      if (cmd === 'sysctl') return ok('1\n')
      if (cmd === 'docker' && args[0] === 'context')
        return { code: 1, stdout: '', stderr: 'no context' }
      const host = args.includes('--host') ? args[args.indexOf('--host') + 1] : null
      if (args.includes('info') && host !== null && !files.has(host.slice('unix://'.length)))
        return { code: 1, stdout: '', stderr: 'Cannot connect' }
      return ok('ok\n')
    },
  }
  const paths = macos.macPaths(ctx)
  // Kovo runs one other root script there: the wall of `lab-cannot-reach-host-vm.test.mjs`.
  const ssh = () =>
    calls.filter(
      c => c[0] === paths.colima && c[1] === 'ssh' && c.at(-1) !== wall.guestWallCommand(),
    )
  return { ctx, paths, calls, ssh }
}

const noAssets = macos.makeInstall({ arm64: [], x86_64: [] })

/** The script a recorded `colima ssh ... sudo sh -c <command>` call runs as root. */
function sshScript(call) {
  assert.deepEqual(call.slice(1, 8), ['ssh', '--profile', 'kovo', '--', 'sudo', 'sh', '-c'])
  const match = /^echo ([A-Za-z0-9+/=]+) \| base64 -d \| sh$/.exec(call[8])
  assert.ok(match, call[8])
  return Buffer.from(match[1], 'base64').toString('utf8')
}

test("creating Kovo's Colima VM installs the Chromium userns profile in it as root, through one shared definition", async () => {
  const mac = fakeMac()
  const ready = await noAssets(mac.ctx)
  assert.equal(ready.kind, 'ready', JSON.stringify(ready))
  assert.equal(ready.engine, macos.KOVO_ENGINE_SOURCE)
  const [call] = mac.ssh()
  assert.ok(call, 'the repair ran')
  const start = mac.calls.findIndex(c => c[0] === mac.paths.colima && c[1] === 'start')
  assert.ok(start !== -1 && start < mac.calls.indexOf(call), 'after the VM starts')
  const script = sshScript(call)
  assert.equal(script, userns.usernsRepairScript())
  assert.ok(script.includes(userns.chromiumProfile()))
  assert.ok(script.includes(`file=${userns.CHROMIUM_PROFILE_PATH}`))
  assert.doesNotMatch(
    script,
    /sysctl -w|> \/proc\/sys/,
    'the restriction itself is never turned off',
  )
  assert.ok(script.includes('/opt/ms-playwright/chromium_headless_shell-*/**'))
})

test('reusing a running or stopped Kovo VM (re-run setup, stack commands) repairs an old install too', async () => {
  const running = fakeMac({ present: [macos.macPaths({ homedir: () => HOME }).kovoSocket] })
  const reused = await noAssets(running.ctx)
  assert.equal(reused.kind, 'ready')
  assert.equal(reused.reuse.kind, 'reused')
  assert.equal(running.ssh().length, 1)

  const revived = fakeMac({ present: [macos.macPaths({ homedir: () => HOME }).colima] })
  assert.equal((await macos.ensureRunning(revived.ctx)).kind, 'ready')
  assert.equal(
    revived.ssh().length,
    1,
    'ensureRunning restarts the VM, then re-applies the profile',
  )

  const already = fakeMac({
    present: [macos.macPaths({ homedir: () => HOME }).kovoSocket],
    repair: ok('kovo-chromium-userns: present\n'),
  })
  assert.equal(
    (await macos.ensureRunning(already.ctx)).kind,
    'ready',
    'an applied profile is a no-op',
  )
})

test('a VM repair that fails blocks the runtime with its own output; a user engine is never touched', async () => {
  const denied = fakeMac({
    repair: { code: 1, stdout: '', stderr: 'apparmor_parser: Access denied\n' },
  })
  const blocked = await noAssets(denied.ctx)
  assert.equal(blocked.kind, 'blocked')
  assert.match(
    blocked.reason,
    /could not allow Chromium's sandbox .* Colima VM: exit 1: apparmor_parser: Access denied/,
  )
  assert.equal(blocked.remediation[0].command, 'kovo setup --json')

  const garbled = fakeMac({ repair: ok('ok\n') })
  assert.equal(
    (await noAssets(garbled.ctx)).kind,
    'blocked',
    'no report line is never taken as repaired',
  )

  const desktop = fakeMac({ present: [join(HOME, '.docker', 'run', 'docker.sock')] })
  const ready = await noAssets(desktop.ctx)
  assert.equal(ready.kind, 'ready')
  assert.equal(ready.engine, 'Docker Desktop')
  assert.equal(desktop.ssh().length, 0)
  assert.ok(!desktop.calls.some(c => c[0] === desktop.paths.colima))
})

// ---- the root repair script itself ----

/** Run the repair script against temp-dir stand-ins for the sysctl, /etc/apparmor.d and securityfs. */
function scriptHost(t, { restricted }) {
  const dir = tempDir(t)
  const bin = join(dir, 'bin')
  const etc = join(dir, 'apparmor.d')
  mkdirSync(bin)
  mkdirSync(etc)
  const sysctl = join(dir, 'sysctl')
  const loaded = join(dir, 'profiles')
  const log = join(dir, 'log')
  writeFileSync(sysctl, restricted ? '1\n' : '0\n')
  writeFileSync(loaded, '')
  writeFileSync(log, '')
  const shim = (name, body) => {
    writeFileSync(join(bin, name), `#!/bin/sh\necho "${name} $*" >> ${log}\n${body}\n`)
    chmodSync(join(bin, name), 0o755)
  }
  shim('apparmor_parser', `echo '${userns.CHROMIUM_PROFILE_NAME} (unconfined)' >> ${loaded}`)
  shim('systemctl', 'case "$1" in is-enabled) exit 1 ;; *) exit 0 ;; esac')
  const script = userns
    .usernsRepairScript()
    .replaceAll(userns.APPARMOR_RESTRICT_SYSCTL, sysctl)
    .replaceAll('/etc/apparmor.d/', `${etc}/`)
    .replaceAll('/sys/kernel/security/apparmor/profiles', loaded)
  const run = () => {
    const res = spawnSync('sh', ['-c', script], {
      encoding: 'utf8',
      env: { PATH: `${bin}:/usr/bin:/bin` },
    })
    return userns.readUsernsRepair({
      code: res.status ?? 1,
      stdout: res.stdout,
      stderr: res.stderr,
    })
  }
  return { run, file: join(etc, userns.CHROMIUM_PROFILE_NAME), loaded, log }
}

test('the root repair script writes the profile once, reloads only when unloaded, and enables the AppArmor unit', t => {
  const host = scriptHost(t, { restricted: true })
  assert.deepEqual(host.run(), { kind: 'repaired', state: 'written' })
  assert.equal(readFileSync(host.file, 'utf8'), `${userns.chromiumProfile()}\n`)
  assert.match(readFileSync(host.log, 'utf8'), new RegExp(`apparmor_parser -r ${host.file}`))
  assert.match(readFileSync(host.log, 'utf8'), /systemctl enable --quiet apparmor\.service/)

  writeFileSync(host.log, '')
  assert.deepEqual(host.run(), { kind: 'repaired', state: 'present' }, 'idempotent')
  assert.doesNotMatch(readFileSync(host.log, 'utf8'), /apparmor_parser/)

  writeFileSync(host.loaded, '') // a VM restart whose boot did not load it
  assert.deepEqual(host.run(), { kind: 'repaired', state: 'loaded' })

  writeFileSync(host.file, 'profile kovo-chromium-userns /tmp/** {}\n') // an older, different profile
  assert.deepEqual(host.run(), { kind: 'repaired', state: 'written' })
  assert.equal(readFileSync(host.file, 'utf8'), `${userns.chromiumProfile()}\n`)

  const free = scriptHost(t, { restricted: false })
  assert.deepEqual(free.run(), { kind: 'repaired', state: 'unrestricted' })
  assert.ok(!existsSync(free.file), 'nothing is written on a kernel without the restriction')
})

test('the repair command survives any quoting layer and decodes to the exact script', () => {
  const command = userns.usernsRepairCommand()
  const [, b64] = /^echo (\S+) \| base64 -d \| sh$/.exec(command) ?? []
  assert.match(b64, /^[A-Za-z0-9+/=]+$/)
  assert.equal(Buffer.from(b64, 'base64').toString('utf8'), userns.usernsRepairScript())
})

// ---- DOCKER_CONFIG for every docker call through Kovo's managed client ----

test("macOS: Kovo's client sets DOCKER_CONFIG in the child env for docker and compose; the user's shell value never wins", async t => {
  const mac = fakeMac()
  const ready = await noAssets(mac.ctx)
  const managed = mac.paths.dockerConfig
  for (const argv of [ready.dockerArgv(['buildx', 'create']), ready.composeArgv(['build'])]) {
    assert.deepEqual(argv.slice(0, 3), ['env', `DOCKER_CONFIG=${managed}`, mac.paths.docker])
    assert.ok(argv.includes('--host'), 'the explicit endpoint stays')
  }
  // Lab compose (only the engine CLI's env passes through) and stack docker both go through the argv helper.
  const { ctx, home, calls } = stackCtx(t, {
    platform: 'darwin',
    ready,
    probe: 'pass',
    env: { DOCKER_CONFIG: '/Users/tester/.docker-other', PATH: '/usr/bin' },
  })
  const engine = labBoot.labEngine(ctx, home)
  await engine.compose(['-p', 'kovo-lab-x', 'build', '--builder', 'kovo-lab-x-build', 'web'])
  await engine.docker(['buildx', 'create', '--name', 'kovo-lab-x-build'])
  for (const call of calls) {
    assert.equal(call.command, 'env')
    assert.equal(call.args[0], `DOCKER_CONFIG=${managed}`)
  }
  // `env NAME=value cmd` overrides an inherited NAME: the child sees Kovo's dir.
  const child = spawnSync(
    'env',
    [`DOCKER_CONFIG=${managed}`, process.execPath, '-p', 'process.env.DOCKER_CONFIG'],
    {
      encoding: 'utf8',
      env: { ...process.env, DOCKER_CONFIG: '/Users/tester/.docker-other' },
    },
  )
  assert.equal(child.stdout.trim(), managed)
})

test('macOS: the user client with Kovo plugins (a reused engine) also runs under Kovo DOCKER_CONFIG', async () => {
  const mac = fakeMac({ present: [join(HOME, '.docker', 'run', 'docker.sock')] })
  mac.ctx.exec = (exec => async (cmd, args) => {
    // The user's client has no buildx under its own config; Kovo's dir has the plugins once placed.
    if (cmd === 'docker' && args.includes('buildx'))
      return { code: 1, stdout: '', stderr: 'unknown command: docker buildx' }
    return exec(cmd, args)
  })(mac.ctx.exec)
  mac.ctx.fs.access = (
    access => async path =>
      path === mac.paths.buildx ? undefined : access(path)
  )(mac.ctx.fs.access)
  const ready = await noAssets(mac.ctx)
  assert.equal(ready.kind, 'ready', JSON.stringify(ready))
  assert.deepEqual(ready.composeArgv(['build']).slice(0, 3), [
    'env',
    `DOCKER_CONFIG=${mac.paths.dockerConfig}`,
    'docker',
  ])
})

test("Linux: Kovo's own client (rootless Docker, Kovo VM) carries its managed DOCKER_CONFIG; the system client keeps the user's", t => {
  const home = tempDir(t)
  const vm = linux.kovoClientsReady(home, 'kovo-vm', 'unix:///vm.sock')
  const managed = `DOCKER_CONFIG=${linux.linuxPaths(home).root}`
  assert.deepEqual(vm.dockerArgv(['buildx', 'ls']).slice(0, 2), ['env', managed])
  assert.deepEqual(vm.composeArgv(['build']).slice(0, 2), ['env', managed])
  assert.deepEqual(linux.systemDocker().composeArgv(['build']), ['docker', 'compose', 'build'])
})

test('Windows: compose runs inside the kovo WSL distro and the Windows DOCKER_CONFIG is never forwarded into it', async t => {
  const wsl = {
    kind: 'ready',
    engine: 'wsl-kovo',
    dockerArgv: args => ['wsl', '-d', 'kovo', '--exec', 'docker', ...args],
    composeArgv: windows.wslComposeArgv,
  }
  const { ctx, config, calls } = stackCtx(t, {
    platform: 'win32',
    ready: wsl,
    probe: 'pass',
    env: { DOCKER_CONFIG: 'C:\\Users\\tester\\.docker', WSLENV: 'DOCKER_CONFIG/p:FOO' },
  })
  await stack.runCompose(ctx, config, ['build'])
  const [call] = calls
  assert.equal(call.command, 'wsl')
  assert.deepEqual(call.args, [
    ...['-d', 'kovo', '--cd', config.home, '--exec', 'docker', 'compose', 'build'],
  ])
  assert.equal(call.options.env.WSLENV, 'FOO')
})
