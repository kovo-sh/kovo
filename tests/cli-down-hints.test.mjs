// Two quiet spots of the CLI on a fresh Linux box: `kovo persona test` with Kovo down names the command that starts it
// again, and a refused `loginctl enable-linger` is said once in setup.log and shown by `kovo doctor`.
// Stubbed commands and requests over temp homes: no Docker, systemd, network or real home dir.
// @linux-only: `kovo doctor` finds the real background process in /proc
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import * as fsp from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'
import { spawnDisposable } from './helpers/disposable.ts'

const src = join(import.meta.dirname, '..', 'packages', 'cli', 'src')
const load = file => import(pathToFileURL(join(src, file)).href)
const { runCli } = await load('cli.mjs')
const { onboardingCommand } = await load('setup-envelope.mjs')
const { CliError } = await load('util.mjs')
const { rpcCall } = await load('rpc.mjs')
const { localConnection } = await load('setup-recovery.mjs')
const linux = await load('runtime/linux.mjs')
const { initialSetupState, saveSetupState } = await load('setup-state.mjs')

const PROJECT = '11111111-2222-4333-8444-555555555555'
const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const failed = (stderr = '') => ({ code: 1, stdout: '', stderr })

function tempHome(t) {
  const homedir = mkdtempSync(join(tmpdir(), 'kovo-down-hints-'))
  t.after(() => rmSync(homedir, { recursive: true, force: true }))
  return homedir
}

function put(file, text) {
  mkdirSync(dirname(file), { recursive: true })
  writeFileSync(file, text)
}

async function cliJson(homedir, args, { env = {}, runner = async () => failed(), request } = {}) {
  let stdout = ''
  await runCli([...args, '--json'], {
    env,
    homedir,
    cwd: homedir,
    platform: 'linux',
    nodeVersion: '24.1.0',
    runner,
    request:
      request ??
      (async () => {
        throw Object.assign(new Error('refused'), { code: 'ECONNREFUSED' })
      }),
    stdout: text => {
      stdout += text
    },
    stderr: () => {},
  })
  return JSON.parse(stdout)
}

/** A home `kovo setup` used, with its stack on `port`. */
function setUpHome(t, port = 8000) {
  const homedir = tempHome(t)
  const home = join(homedir, '.kovo')
  saveSetupState(home, initialSetupState(0))
  put(join(home, 'kovo-cli.json'), JSON.stringify({ bind: '127.0.0.1', port }))
  return homedir
}

const personaTest = (homedir, args = [], opts = {}) =>
  cliJson(
    homedir,
    ['persona', 'test', 'alice', '--project', PROJECT, '--token', 'a'.repeat(64), ...args],
    opts,
  )

test('persona test with the local Kovo down: the remediation command is kovo setup --json', async t => {
  const homedir = setUpHome(t, 8123)
  for (const args of [[], ['--url', 'http://localhost:8123']]) {
    const envelope = await personaTest(homedir, args)
    assert.equal(envelope.status, 'error')
    assert.match(envelope.data.message, /Cannot reach Kovo at .*:8123 \(ECONNREFUSED\)/)
    assert.deepEqual(
      envelope.remediation.map(r => r.command),
      ['kovo setup --json'],
    )
  }
})

test('a KOVO_HOME setup also gets the command, through a connection resolved without the environment', async t => {
  const home = join(setUpHome(t), '.kovo')
  const conn = {
    ...localConnection({ env: {}, homedir: tempHome(t) }, home),
    token: 'a'.repeat(64),
  }
  const ctx = {
    env: { KOVO_HOME: home },
    homedir: tempHome(t),
    request: async () => {
      throw Object.assign(new Error('refused'), { code: 'ECONNREFUSED' })
    },
  }
  await assert.rejects(rpcCall(ctx, conn, 'workspaceData', undefined), {
    name: 'RpcError',
    hint: 'kovo setup --json',
  })
})

test('a remote, unknown or never set up server gets the general advice and no setup command', async t => {
  const local = setUpHome(t)
  const otherDir = join(setUpHome(t), '.kovo')
  for (const [name, homedir, args, opts] of [
    ['remote --url', local, ['--url', 'https://kovo.example.test']],
    ['remote KOVO_URL', local, [], { env: { KOVO_URL: 'https://kovo.example.test' } }],
    ['another local port', local, ['--url', 'http://127.0.0.1:9999']],
    ['a --dir home, which setup cannot name', local, ['--dir', otherDir]],
    ['no setup on this computer', tempHome(t), []],
  ]) {
    const envelope = await personaTest(homedir, args, opts)
    assert.equal(envelope.remediation.length, 1, name)
    assert.equal(envelope.remediation[0].command, null, name)
    assert.match(envelope.remediation[0].message, /Is the stack running\?/, name)
  }
})

test('a command outside the runs/persona family also turns that hint into the command (e.g. lab mail)', async () => {
  let stdout = ''
  const ctx = { now: () => 0, write: text => (stdout += text), labNews: [], namedEnds: [] }
  await onboardingCommand(ctx, { json: true }, 'lab mail', () => {
    throw new CliError('Cannot reach Kovo.', { hint: 'kovo setup --json' })
  })
  assert.equal(JSON.parse(stdout).remediation[0].command, 'kovo setup --json')
})

/** A process whose command line names Kovo's engine dir, as the background dockerd's does. */
function engineStandIn(t, homedir) {
  const script = 'setInterval(() => {}, 1000)'
  return spawnDisposable(t, process.execPath, ['-e', script, linux.linuxPaths(homedir).root]).child
    .pid
}

/** Kovo's engine is installed but stopped; `linger` decides `loginctl enable-linger`. The engine answers once started. */
function engineHost(t, { linger, pid }) {
  const homedir = tempHome(t)
  const p = linux.linuxPaths(homedir, {})
  put(p.manifest, '{}\n')
  for (const program of [
    p.docker,
    p.compose,
    p.buildx,
    p.dockerd,
    p.dockerdRootless,
    p.rootlesskit,
  ])
    put(program, '')
  let service = false
  let background = false
  const exec = async (cmd, args) => {
    if (cmd === 'id') return ok(args[0] === '-u' ? '1000\n' : 'ana\n')
    if (cmd === 'uname') return ok(args[0] === '-r' ? '6.12.0\n' : 'x86_64\n')
    if (cmd === 'loginctl' && args[0] === 'enable-linger')
      return linger ? ok() : failed('Could not enable linger: Access denied\n')
    if (cmd === 'systemctl') {
      if (args.includes('enable')) service = true
      return args.includes('is-active') && !service ? failed() : ok()
    }
    if (cmd === 'sh' && args[1] === 'command -v "$1"') return ok()
    if (cmd === 'sh' && args[1].startsWith('nohup ')) {
      background = true
      return ok(`${pid(homedir)}\n`)
    }
    if (args.includes(p.docker) && args.includes('--version')) return ok('Docker version 29.0.0\n')
    if ([cmd, ...args].includes(p.docker))
      return service || background ? ok('29.0.0\n') : failed('not running')
    return failed()
  }
  const files = {
    '/run/systemd/system': '',
    '/dev/net/tun': '',
    '/etc/subuid': 'ana:100000:65536\n',
    '/etc/subgid': 'ana:100000:65536\n',
  }
  const missing = path => Object.assign(new Error(`ENOENT ${path}`), { code: 'ENOENT' })
  const inHome = path => path.startsWith(homedir)
  const ctx = {
    homedir,
    env: { PATH: '/usr/bin', XDG_RUNTIME_DIR: join(homedir, 'xdg') },
    interactive: false,
    log: () => {},
    sleep: async () => {},
    fetch: async url => assert.fail(`no download expected: ${url}`),
    // The temp home is real; the machine's own files are not read.
    fs: {
      ...fsp,
      readFile: async (path, enc) => {
        if (inHome(path)) return fsp.readFile(path, enc)
        if (path in files) return files[path]
        throw missing(path)
      },
      access: async path => {
        if (inHome(path)) return fsp.access(path)
        if (!(path in files)) throw missing(path)
      },
    },
    exec,
  }
  const stopEngine = () => {
    background = false
  }
  return { homedir, ctx, exec, stopEngine }
}

const lingerLines = homedir => {
  const file = join(homedir, '.kovo', 'logs', 'setup.log')
  if (!existsSync(file)) return []
  return readFileSync(file, 'utf8')
    .split('\n')
    .filter(line => line.includes('linger='))
}

async function engineRow({ homedir, exec }) {
  const envelope = await cliJson(homedir, ['doctor'], { runner: exec })
  return envelope.data.checks.find(c => c.id === 'engine-process')
}

test('linger denied: one setup.log line however often setup runs, and doctor shows a background process', async t => {
  const host = engineHost(t, { linger: false, pid: homedir => engineStandIn(t, homedir) })
  const first = await linux.install(host.ctx)
  assert.equal(first.kind, 'ready', JSON.stringify(first))
  // The engine stopped (a reboot) and setup starts it again: refused again, said once.
  host.stopEngine()
  assert.equal((await linux.install(host.ctx)).kind, 'ready')

  const lines = lingerLines(host.homedir)
  assert.equal(lines.length, 1, lines.join('\n'))
  assert.match(
    lines[0],
    /linger=denied engine=background reason="Could not enable linger: Access denied"/,
  )

  const row = await engineRow(host)
  assert.equal(row.status, 'PASS')
  assert.equal(row.required, false)
  assert.match(row.detail, /^background process \(pid \d+\)/)
  assert.match(row.detail, /setup\.log/)
})

test('linger granted: no log line, and doctor shows the systemd user service', async t => {
  const host = engineHost(t, {
    linger: true,
    pid: () => assert.fail('no background dockerd expected'),
  })
  const result = await linux.install(host.ctx)
  assert.equal(result.kind, 'ready', JSON.stringify(result))
  assert.deepEqual(lingerLines(host.homedir), [])
  const row = await engineRow(host)
  assert.equal(row.status, 'PASS')
  assert.equal(row.detail, 'systemd user service (kovo-docker.service)')
})

test('doctor has no engine row when Kovo did not install its own Docker', async t => {
  const envelope = await cliJson(tempHome(t), ['doctor'])
  assert.ok(envelope.data.checks.length > 0)
  assert.equal(
    envelope.data.checks.find(c => c.id === 'engine-process'),
    undefined,
  )
})
