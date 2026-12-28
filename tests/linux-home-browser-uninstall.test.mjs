// Three Linux bugs that stopped a user: a home behind a symlink (Fedora Silverblue's `/home`) kept every container from
// starting, `kovo setup` waited until the browser it opened was closed, and an uninstall cut off its own data removal and
// then deleted what the retry needs. Homes are temp dirs and openers are real child processes; Docker, systemd and
// rootlesskit are fakes.
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import fsp from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'

const SRC = resolve(import.meta.dirname, '..', 'packages', 'cli', 'src')
const load = file => import(pathToFileURL(join(SRC, file)).href)
const linux = await load('runtime/linux.mjs')
const { startEngine } = await load('runtime/linux-engine.mjs')
const { openBrowser } = await load('setup-host.mjs')
const { createContext, defaultRunner } = await load('util.mjs')
const { runCli } = await load('cli.mjs')
const { initialSetupState, saveSetupState } = await load('setup-state.mjs')

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const failed = (stderr = '') => ({ code: 1, stdout: '', stderr })
const IDENT = { user: 'ana', uid: '1000' }
/** Far longer than any test here waits; a leftover ends by itself. */
const BROWSER_LIFE_S = 60

function tempDir(t) {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-home-browser-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function script(path, body) {
  writeFileSync(path, `#!/bin/sh\n${body}\n`, { mode: 0o755 })
}

/** `/home` is a link to `var/home`, as on Fedora Silverblue. */
function linkedHome(t) {
  const root = tempDir(t)
  mkdirSync(join(root, 'var', 'home', 'ana'), { recursive: true })
  symlinkSync(join('var', 'home'), join(root, 'home'))
  return { given: join(root, 'home', 'ana'), real: join(root, 'var', 'home', 'ana') }
}

const SYSTEM_FILES = {
  '/etc/subuid': 'ana:100000:65536\n',
  '/etc/subgid': 'ana:100000:65536\n',
  '/run/systemd/system': '',
  '/dev/net/tun': '',
  '/proc/modules': 'nf_tables 1 0 - Live 0x0\n',
}

/** The real files below `root`; of the system only {@link SYSTEM_FILES}. */
function hostFiles(root) {
  const own = path => path.startsWith(root)
  const missing = path => Object.assign(new Error(`ENOENT ${path}`), { code: 'ENOENT' })
  const readFile = async path => {
    if (own(path)) return fsp.readFile(path, 'utf8')
    if (path in SYSTEM_FILES) return SYSTEM_FILES[path]
    throw missing(path)
  }
  return {
    ...fsp,
    readFile,
    access: async path => (own(path) ? fsp.access(path) : void (await readFile(path))),
  }
}

/** Files under `home` are real; the systemd user service and the engine behind it are fakes. */
function engineHost(home, { containers = '' } = {}) {
  const p = linux.linuxPaths(home, {})
  const xdg = join(home, 'xdg')
  mkdirSync(xdg, { recursive: true })
  const host = { running: false, dataRoot: null, containers, calls: [] }
  /** Like dockerd: it follows the symlinks of a data root that is there, and keeps the name of one that is not. */
  const startService = () => {
    const given = /"--data-root" "([^"]+)"/.exec(readFileSync(p.unit, 'utf8'))[1]
    host.dataRoot = existsSync(given) ? realpathSync(given) : given
    mkdirSync(given, { recursive: true })
    host.running = true
  }
  const systemctl = args => {
    if (args.includes('is-active')) return host.running ? ok() : failed()
    if (args.includes('stop')) host.running = false
    else if (
      args.includes('enable') ||
      (args.includes('start') && args.includes(linux.SERVICE_NAME))
    )
      startService()
    return ok()
  }
  const docker = args => {
    if (args.includes('version')) return ok('v1\n')
    if (args.includes('--version')) return ok('Docker version 29.0.0\n')
    if (!host.running) return failed('Cannot connect to the Docker daemon')
    if (args.includes('ps')) return ok(host.containers)
    if (args.includes('{{.DockerRootDir}}')) return ok(`${host.dataRoot}\n`)
    if (args.some(arg => arg.includes('.CgroupDriver')))
      return ok(JSON.stringify({ driver: 'systemd', security: ['name=seccomp'] }))
    return ok('29.0.0\n')
  }
  const ctx = {
    homedir: home,
    env: { PATH: '/usr/bin:/bin', XDG_RUNTIME_DIR: xdg },
    interactive: false,
    log: () => {},
    sleep: async () => {},
    fetch: async url => assert.fail(`no download expected: ${url}`),
    fs: hostFiles(realpathSync(join(home, '..', '..'))),
    exec: async (cmd, args) => {
      host.calls.push([cmd, ...args].join(' '))
      if (cmd === 'id') return ok(args[0] === '-u' ? '1000\n' : 'ana\n')
      if (cmd === 'uname') return ok('x86_64\n')
      if (cmd === 'loginctl') return ok('yes\n')
      if (cmd === 'systemctl') return systemctl(args)
      if (cmd === 'sh') return ok()
      return args.includes(p.docker) ? docker(args) : failed()
    },
  }
  const install = () => {
    for (const dir of [p.bin, p.pluginDir]) mkdirSync(dir, { recursive: true })
    for (const program of [p.docker, p.compose, p.buildx]) writeFileSync(program, '')
    writeFileSync(p.manifest, '{}\n')
  }
  return { ctx, host, p, install, startService }
}

test('a home behind a symlink: the engine gets real paths, and its data folder exists before the first start', async t => {
  const { given, real } = linkedHome(t)
  const { ctx, host, p } = engineHost(given)
  await startEngine(ctx, IDENT)
  const data = join(real, '.kovo', 'runtime', 'docker', 'data')
  const unit = readFileSync(p.unit, 'utf8')
  assert.ok(unit.includes(`"--data-root" "${data}"`), unit)
  assert.ok(!unit.includes(given), 'nothing in the unit goes through the link')
  assert.equal(host.dataRoot, data)
  // Sockets and the exec root live here when the computer has no /run/user/<uid>.
  assert.equal(p.xdgFallback, join(real, '.kovo', 'run', 'xdg-runtime'))
})

test('an engine an older Kovo left on the unresolved path starts again with the real one, once', async t => {
  for (const repair of [linux.ensureRunning, linux.install]) {
    const { given, real } = linkedHome(t)
    const { ctx, host, p, install, startService } = engineHost(given)
    install()
    mkdirSync(join(given, '.config', 'systemd', 'user'), { recursive: true })
    writeFileSync(
      p.unit,
      linux.systemdUnit(
        p,
        ['--data-root', join(given, '.kovo', 'runtime', 'docker', 'data')],
        {},
        [],
      ),
    )
    startService()
    assert.ok(host.dataRoot.startsWith(given), 'the engine is stuck')

    const result = await repair(ctx)
    assert.equal(result.kind, 'ready', JSON.stringify(result))
    assert.equal(host.dataRoot, join(real, '.kovo', 'runtime', 'docker', 'data'))

    host.calls.length = 0
    assert.equal((await repair(ctx)).kind, 'ready')
    assert.ok(
      !host.calls.some(call => call.includes('--user stop')),
      'a repaired engine is left alone',
    )
  }
})

test('an engine that runs containers is never stopped for its path', async t => {
  const { given } = linkedHome(t)
  const { ctx, host, p, install, startService } = engineHost(given, { containers: '0123abcd\n' })
  install()
  mkdirSync(join(given, '.config', 'systemd', 'user'), { recursive: true })
  writeFileSync(
    p.unit,
    linux.systemdUnit(
      p,
      ['--data-root', join(given, '.kovo', 'runtime', 'docker', 'data')],
      {},
      [],
    ),
  )
  startService()
  assert.equal((await linux.ensureRunning(ctx)).kind, 'ready')
  assert.equal(host.running, true)
  assert.ok(!host.calls.some(call => call.includes('--user stop')))
})

/** A PATH whose `xdg-open` and `open` run `body`; `browser()` is the pid `body` wrote to `$PID_FILE`. */
function opener(t, body) {
  const bin = tempDir(t)
  const pidFile = join(bin, 'pid')
  for (const name of ['xdg-open', 'open']) script(join(bin, name), body)
  t.after(() => {
    if (!existsSync(pidFile)) return
    try {
      process.kill(Number(readFileSync(pidFile, 'utf8')), 'SIGKILL')
    } catch (error) {
      if (error.code !== 'ESRCH') throw error
    }
  })
  return {
    env: { PATH: `${bin}:/usr/bin:/bin`, PID_FILE: pidFile },
    browser: () => Number(readFileSync(pidFile, 'utf8')),
  }
}

const LEAVES_A_BROWSER = `sleep ${BROWSER_LIFE_S} &\necho $! > "$PID_FILE"`
const BECOMES_THE_BROWSER = `echo $$ > "$PID_FILE"\nexec sleep ${BROWSER_LIFE_S}`
const URL_TO_OPEN = 'https://openrouter.ai/auth'

test('the opener returns while the browser it started still runs, and the browser goes on', async t => {
  for (const [platform, body] of [
    ['linux', LEAVES_A_BROWSER],
    ['linux', BECOMES_THE_BROWSER],
    ['darwin', LEAVES_A_BROWSER],
  ]) {
    const { env, browser } = opener(t, body)
    // Resolves only because nothing waits for the browser: it outlives the test's own timeout.
    await openBrowser(createContext({ env, platform }), URL_TO_OPEN)
    assert.equal(process.kill(browser(), 0), true, `${platform}: the browser still runs`)
  }
})

test(
  "an agent that reads setup's output to its end gets it while the browser still runs",
  { timeout: 30_000 },
  async t => {
    const { env, browser } = opener(t, BECOMES_THE_BROWSER)
    const setup = `
    const { openBrowser } = await import(${JSON.stringify(pathToFileURL(join(SRC, 'setup-host.mjs')).href)})
    const { createContext } = await import(${JSON.stringify(pathToFileURL(join(SRC, 'util.mjs')).href)})
    await openBrowser(createContext({ platform: 'linux' }), ${JSON.stringify(URL_TO_OPEN)})
    console.log('the link')`
    // Like an agent, spawnSync returns once every holder of the output pipes has closed them.
    const run = spawnSync(process.execPath, ['--input-type=module', '-e', setup], {
      env,
      encoding: 'utf8',
      timeout: 30_000,
    })
    assert.equal(run.status, 0, `${run.error}\n${run.stderr}`)
    assert.equal(run.stdout, 'the link\n')
    assert.equal(process.kill(browser(), 0), true)
  },
)

test('an opener that is missing or fails at once is noticed', async t => {
  const failing = opener(t, 'exit 3')
  await assert.rejects(
    openBrowser(createContext({ env: failing.env, platform: 'linux' }), URL_TO_OPEN),
    /Could not open/,
  )
  const empty = createContext({ env: { PATH: tempDir(t) }, platform: 'linux' })
  await assert.rejects(openBrowser(empty, URL_TO_OPEN), /Could not open/)
})

test('the Windows opener gets no pipe either, and its link stays off the command line', async () => {
  const calls = []
  const runner = async (cmd, args, options) => {
    calls.push({ line: [cmd, ...args].join(' '), options })
    return calls.length === 1 ? ok() : failed()
  }
  const ctx = createContext({ env: {}, platform: 'win32', runner })
  await openBrowser(ctx, URL_TO_OPEN)
  assert.ok(calls[0].options.handOffMs > 0)
  assert.equal(calls[0].options.env.KOVO_OPEN_URL, URL_TO_OPEN)
  assert.ok(!calls[0].line.includes(URL_TO_OPEN))
  await assert.rejects(openBrowser(ctx, URL_TO_OPEN), /Windows could not open/)
})

test('a data removal that takes an hour is not cut off, and says that it is working', async t => {
  const home = tempDir(t)
  const { ctx, p, install } = engineHost(home)
  install()
  mkdirSync(join(p.dataRoot, 'layers'), { recursive: true })
  writeFileSync(p.rootlesskit, '')
  const hourMs = 3_600_000
  const notices = []
  const { exec } = ctx
  const result = await linux.cleanup(
    {
      ...ctx,
      notice: event => notices.push(event.label),
      exec: async (cmd, args, options) => {
        if (cmd !== p.rootlesskit) return exec(cmd, args, options)
        if (options.timeoutMs !== undefined && options.timeoutMs < hourMs)
          return failed('terminated')
        assert.ok(!existsSync(p.dataRoot), 'an engine that starts now cannot find half of its data')
        assert.deepEqual(args.slice(0, 2), ['rm', '-rf'])
        rmSync(args[2], { recursive: true })
        return ok()
      },
    },
    { purge: true },
  )
  assert.equal(result.kind, 'cleaned', JSON.stringify(result))
  assert.match(notices[0], /deleting the data of Kovo's sandbox/)
  assert.ok(!existsSync(p.root))
})

/** An installed Kovo with a stack, its own engine with data, and a rootlesskit that fails while `broken` exists. */
function installed(t) {
  const homedir = tempDir(t)
  const home = join(homedir, '.kovo')
  const { ctx, p, install } = engineHost(homedir)
  install()
  const broken = join(homedir, 'broken')
  script(
    p.rootlesskit,
    `[ ! -e '${broken}' ] || { echo 'permission denied' >&2; exit 1; }\nexec "$@"`,
  )
  mkdirSync(join(p.dataRoot, 'layers'), { recursive: true })
  const files = [
    join('runtime', 'node', 'bin', 'node'),
    join('cli', 'src', 'cli.mjs'),
    join('bin', 'kovo'),
    'docker-compose.yml',
  ]
  for (const file of files) {
    mkdirSync(join(home, file, '..'), { recursive: true })
    writeFileSync(join(home, file), '')
  }
  // Setup ran here, so every stack command drives Kovo's own engine.
  saveSetupState(home, initialSetupState(0))
  const rc = join(homedir, '.bashrc')
  writeFileSync(rc, '# >>> kovo >>>\nexport PATH="$HOME/.kovo/bin:$PATH"\n# <<< kovo <<<\n')
  const runner = async (cmd, args, options) => {
    if (cmd === p.rootlesskit) return defaultRunner(cmd, args, options)
    // The engine's client works while its programs are there.
    if ([cmd, ...args].includes(p.docker))
      return !existsSync(p.docker)
        ? failed('no docker')
        : ok(args.includes('info') ? '29.0.0\n' : '')
    return cmd === 'systemctl' ? failed() : ctx.exec(cmd, args, options)
  }
  const run = async command => {
    let stdout = ''
    let stderr = ''
    await runCli(command.split(' ').slice(1), {
      env: { PATH: '/usr/bin:/bin', XDG_RUNTIME_DIR: ctx.env.XDG_RUNTIME_DIR },
      homedir,
      platform: 'linux',
      runner,
      sleep: async () => {},
      stdout: text => (stdout += text),
      stderr: text => (stderr += text),
    })
    return { envelope: JSON.parse(stdout), stderr }
  }
  const commandWorks = () => {
    for (const file of files.slice(0, 3)) assert.ok(existsSync(join(home, file)), `${file} is kept`)
    assert.match(readFileSync(rc, 'utf8'), /\.kovo\/bin/, 'the command stays on PATH')
  }
  return { homedir, home, p, broken, rc, run, commandWorks }
}

test('a failed data removal keeps rootlesskit, Node and the CLI, and the command it names finishes the uninstall', async t => {
  const kovo = installed(t)
  writeFileSync(kovo.broken, '')
  const first = await kovo.run('kovo uninstall --purge --json')
  assert.equal(first.envelope.status, 'error', JSON.stringify(first.envelope))
  assert.equal(first.envelope.data.kind, 'partial', JSON.stringify(first.envelope))
  assert.match(JSON.stringify(first.envelope.data.failed), /could not delete.*permission denied/)
  assert.match(first.stderr, /deleting the data of Kovo's sandbox/)
  assert.ok(existsSync(kovo.p.rootlesskit))
  kovo.commandWorks()

  rmSync(kovo.broken)
  const { command } = first.envelope.remediation[0]
  assert.equal(command, 'kovo uninstall --purge --json')
  const second = await kovo.run(command)
  assert.equal(second.envelope.status, 'ok', JSON.stringify(second.envelope))
  assert.ok(!existsSync(kovo.home))
  assert.ok(!readFileSync(kovo.rc, 'utf8').includes('kovo'))
})

test('a file the user cannot delete is noticed while the command still works, and the retry needs no engine', async t => {
  if (process.getuid?.() === 0) return t.skip('root can delete everything')
  const kovo = installed(t)
  const locked = join(kovo.home, 'apps', 'shop')
  mkdirSync(locked, { recursive: true })
  writeFileSync(join(locked, 'made-by-root'), '')
  chmodSync(locked, 0o555)
  t.after(() => existsSync(locked) && chmodSync(locked, 0o755))

  const first = await kovo.run('kovo uninstall --purge --json')
  assert.equal(first.envelope.status, 'error', JSON.stringify(first.envelope))
  assert.ok(!existsSync(kovo.p.root), 'the engine is already gone')
  kovo.commandWorks()

  chmodSync(locked, 0o755)
  const second = await kovo.run(first.envelope.remediation[0].command)
  assert.equal(second.envelope.status, 'ok', JSON.stringify(second.envelope))
  assert.deepEqual(
    readdirSync(kovo.homedir).filter(name => name.startsWith('.kovo')),
    [],
  )
})
