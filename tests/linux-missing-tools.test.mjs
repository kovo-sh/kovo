// Kovo names everything a Linux computer lacks in one message, on any distro: what an administrator has to install when
// Kovo does not know the package manager, plus the root script for the rest. Also: the Gentoo package manager, no waiting
// for an engine that has ended, `kovo doctor` naming the same items as setup, and an uninstall that leaves no empty
// ~/.profile. Commands and system files are stubs over temp dirs: no Docker, network, root or real home is used.
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import fsp from 'node:fs/promises'
import { syncBuiltinESMExports } from 'node:module'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import test, { after } from 'node:test'
import { pathToFileURL } from 'node:url'
import { harness } from './helpers/cli-setup-harness.ts'

const ROOT = resolve(import.meta.dirname, '..')
const SRC = join(ROOT, 'packages', 'cli', 'src')
const load = file => import(pathToFileURL(join(SRC, file)).href)
const linux = await load('runtime/linux.mjs')
const { waitForEngine } = await load('runtime/linux-engine.mjs')
const { hostFixes, needsHuman } = await load('runtime/linux-root-fixes.mjs')
const { removePosixPathBlocks } = await load('uninstall.mjs')

const { runCli } = await load('cli.mjs')

/** A computer that systemd runs, with the network device its sandbox needs. */
const SYSTEM = { '/run/systemd/system': '', '/dev/net/tun': '' }
const IDENT = { user: 'ana', uid: '1000' }
const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const failed = (stderr = '') => ({ code: 1, stdout: '', stderr })

function tempDir(t) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-missing-tools-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** `files` exist too for code that reads this machine's own files. */
function addSystemFiles(t, files) {
  const access = fsp.access
  t.after(() => {
    fsp.access = access
    syncBuiltinESMExports()
  })
  fsp.access = async (path, ...rest) => (files.includes(path) ? undefined : access(path, ...rest))
  syncBuiltinESMExports()
}

/** A command over the harness's temp home; doctor and uninstall repeat a check's text in `remediation`. */
async function runJson(h, args, overrides) {
  let stdout = ''
  await runCli(args, {
    env: {},
    cwd: h.repo,
    homedir: dirname(h.home),
    platform: 'linux',
    stdout: text => (stdout += text),
    stderr: () => {},
    ...overrides,
  })
  return { envelope: JSON.parse(stdout) }
}

/** Host commands: `commands` are installed, no engine answers and there is no systemd user manager. */
const hostExec = commands => async (cmd, args) => {
  if (cmd === 'id') return ok(args[0] === '-u' ? '1000\n' : 'ana\n')
  if (cmd === 'uname') return ok(args[0] === '-r' ? '6.12.0\n' : 'x86_64\n')
  if (cmd === 'sh' && args[1] === 'command -v "$1"')
    return commands.includes(args.at(-1)) ? ok() : failed()
  return failed()
}

/** Kovo's start lock is a real file, so the home of the fakes is a real folder. */
const FAKE_HOME = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-fake-home-')))
after(() => rmSync(FAKE_HOME, { recursive: true, force: true }))

/** A host without subordinate id ranges; `files` are its other files. */
function fakeHost({ commands = ['sudo'], files = {}, exec = hostExec(commands) } = {}) {
  const contents = new Map(Object.entries({ ...SYSTEM, ...files }))
  const slept = []
  const read = async path => {
    if (contents.has(path)) return contents.get(path)
    throw Object.assign(new Error(`ENOENT ${path}`), { code: 'ENOENT' })
  }
  const ctx = {
    homedir: FAKE_HOME,
    env: { PATH: '/usr/bin' },
    interactive: false,
    log: () => {},
    sleep: async ms => void slept.push(ms),
    now: () => 0,
    notice: () => {},
    fetch: async url => assert.fail(`no download expected: ${url}`),
    exec,
    fs: {
      readFile: read,
      readdir: read,
      access: async path => void (await read(path)),
      open: read,
      mkdir: async () => {},
      chmod: async () => {},
      writeFile: async (path, text) => void contents.set(path, text),
      rm: async path => void contents.delete(path),
    },
  }
  return { ctx, contents, slept, p: linux.linuxPaths(ctx.homedir, {}) }
}

test('unknown package manager: one message names every program, the packages, the admin, and the script does the rest', async () => {
  const { ctx, contents, p } = fakeHost()
  const result = await linux.install(ctx)
  assert.equal(result.kind, 'blocked', JSON.stringify(result))
  for (const text of [
    /newuidmap\/newgidmap are missing/,
    /no firewall tool \(iptables or nft\) is installed/,
    /an administrator of this computer has to install/,
    /\(1\) newuidmap and newgidmap \(usual package names: [^)]*\bshadow\b[^)]*\buidmap\b/,
    /\(2\) nft \(usual package names: nftables\)/,
    /user ana has no subordinate id range/,
  ])
    assert.match(result.reason, text)
  assert.doesNotMatch(result.reason, /sys-apps/)

  const script = contents.get(p.enableScript)
  assert.match(script, /^echo ana:100000:65536 >> \/etc\/subuid$/m)
  assert.match(script, /^echo ana:100000:65536 >> \/etc\/subgid$/m)
  assert.match(script, /^modprobe nf_tables$/m)
  assert.equal(spawnSync('sh', ['-n'], { input: script }).status, 0, 'the script parses')
  assert.equal(result.script.changes.length, 3)
  for (const { change } of result.script.changes) assert.ok(result.reason.includes(change), change)

  // `detect` names the same items and writes nothing.
  const looked = fakeHost()
  const found = await linux.detect(looked.ctx)
  assert.match(found.reason, /newuidmap.*nft.*no subordinate id range/s)
  assert.deepEqual([...looked.contents.keys()], Object.keys(SYSTEM))
})

test('the envelope leads with what the user does, without a command, and ends with setup', async t => {
  const h = harness(t)
  const { ctx, p } = fakeHost()
  const setup = {
    runtime: () => ({ install: () => linux.install(ctx), detect: () => linux.detect(ctx) }),
  }
  const { envelope } = await h.cli(['setup', '--json', '--runtime', 'native'], { setup })
  assert.equal(envelope.status, 'env_missing')
  const [install, script, again, ...more] = envelope.remediation
  assert.deepEqual(more, [])
  assert.match(install.message, /administrator.*newuidmap.*nftables/)
  assert.equal(install.command, null)
  assert.ok(script.message.includes(`\`sudo sh ${p.enableScript}\``), script.message)
  assert.equal(script.command, null)
  assert.match(again.message, /^When that is done/)
  assert.equal(again.command, 'kovo setup --json')
  assert.equal(envelope.data.sandboxScript.changes.length, 3)
  assert.doesNotMatch(envelope.data.message, /\[truncated\]/)
})

test('nothing for the script to do: only the programs, and no script is written', async () => {
  const files = {
    '/etc/subuid': 'ana:100000:65536\n',
    '/etc/subgid': 'ana:100000:65536\n',
    '/proc/modules': 'nf_tables 1 0 - Live 0x0\n',
  }
  const { ctx, contents, p } = fakeHost({ files })
  const result = await linux.install(ctx)
  assert.deepEqual(
    result.remediation.map(({ command }) => command),
    [null, 'kovo setup --json'],
  )
  assert.ok(!contents.has(p.enableScript))
  assert.ok(!('script' in result))
})

/** Run the Gentoo script in a real shell whose only Gentoo commands are recording stubs. @returns {string[]} their calls */
async function runGentoo(t, { packageList, binaryHost }) {
  const dir = tempDir(t)
  const bin = join(dir, 'bin')
  const repo = join(dir, 'repo')
  const log = join(dir, 'calls')
  const binrepos = join(dir, 'binrepos.conf')
  mkdirSync(bin)
  const tool = (name, body) =>
    writeFileSync(join(bin, name), `#!/bin/sh\n${body}\n`, { mode: 0o755 })
  const record = name => `echo "${name} $*" >> '${log}'`
  // `emerge` also installs: the script then looks for what the package brings, which this computer itself may not have.
  const installs = `for name in newuidmap newgidmap; do cp '${join(bin, 'portageq')}' "${bin}/$name"; done`
  tool('emerge', `${record('emerge')}\n${installs}`)
  tool('emerge-webrsync', record('emerge-webrsync'))
  tool('portageq', `[ "$1" = get_repo_path ] && echo '${repo}'`)
  if (packageList) {
    mkdirSync(join(repo, 'profiles'), { recursive: true })
    writeFileSync(join(repo, 'profiles', 'repo_name'), 'gentoo\n')
  }
  if (binaryHost) {
    mkdirSync(binrepos)
    writeFileSync(join(binrepos, 'gentoo.conf'), '[gentoo]\nsync-uri = https://example.test/\n')
  }

  const files = {
    '/etc/os-release': 'ID=gentoo\n',
    '/etc/subuid': 'ana:1:65536\n',
    '/etc/subgid': 'ana:1:65536\n',
  }
  const { ctx, contents, p } = fakeHost({ commands: ['emerge', 'sudo', 'nft'], files })
  const fixes = await hostFixes(ctx, IDENT)
  const { script } = await needsHuman(ctx, fixes.reasons, fixes.steps)
  assert.equal(
    script.changes[0].undo,
    'run `sudo emerge --ask --depclean sys-apps/shadow` if nothing else needs it',
  )
  const text = contents.get(p.enableScript).replaceAll('/etc/portage/binrepos.conf', binrepos)
  const ran = spawnSync('/bin/sh', ['-c', text], {
    env: { PATH: `${bin}:/usr/bin:/bin` },
    encoding: 'utf8',
  })
  assert.equal(ran.status, 0, ran.stderr)
  return readFileSync(log, 'utf8').trim().split('\n')
}

test('Gentoo: the package list is fetched only when it is missing, and a binary host is used only when it is set up', async t => {
  const source = 'emerge --ask=n sys-apps/shadow'
  const binary = 'emerge --ask=n --getbinpkg sys-apps/shadow'
  assert.deepEqual(await runGentoo(t, { packageList: true, binaryHost: false }), [source])
  assert.deepEqual(await runGentoo(t, { packageList: true, binaryHost: true }), [binary])
  assert.deepEqual(await runGentoo(t, { packageList: false, binaryHost: false }), [
    'emerge-webrsync ',
    source,
  ])
})

test('Gentoo: every tool has its package', async () => {
  const { ctx } = fakeHost({ commands: ['emerge'], files: { '/etc/os-release': 'ID=gentoo\n' } })
  const { kind, steps } = await hostFixes(ctx, IDENT)
  assert.equal(kind, 'fixes')
  assert.deepEqual(
    steps.flatMap(step => step.ledger ?? []),
    ['emerge:sys-apps/shadow', 'emerge:net-firewall/nftables'],
  )
  for (const { change } of steps) assert.ok(change.length <= 80, change)
})

test('an engine that has ended is not waited for; one that is still starting or restarting is', async () => {
  const cmdline = (p, pid) => ({ [`/proc/${pid}/cmdline`]: `sh\0${p.dockerdRootless}\0` })
  const { p } = fakeHost()
  const pidfile = { [p.pidfile]: '77\n' }

  const gone = fakeHost({ files: pidfile })
  assert.equal(await waitForEngine(gone.ctx, 'unix:///x.sock', 'background'), false)
  assert.deepEqual(gone.slept, [])

  // A live process gets the whole time, until it ends.
  const alive = fakeHost({ files: { ...pidfile, ...cmdline(p, 77) } })
  assert.equal(await waitForEngine(alive.ctx, 'unix:///x.sock', 'background'), false)
  assert.equal(alive.slept.length, 60)

  for (const [states, polls] of [
    [['failed'], 0],
    [['dead'], 0],
    [['auto-restart', 'start', 'failed'], 2],
  ]) {
    const left = [...states]
    const exec = async cmd => (cmd === 'systemctl' ? ok(`${left.shift()}\n`) : failed())
    const service = fakeHost({ exec })
    assert.equal(await waitForEngine(service.ctx, 'unix:///x.sock', 'systemd'), false)
    assert.equal(service.slept.length, polls, states.join())
  }
})

test('doctor names the same missing items as setup, and never Docker Desktop', async t => {
  addSystemFiles(t, Object.keys(SYSTEM)) // the test machine may be a container without systemd
  const h = harness(t)
  // Kovo's own Docker: one the user had would only have to be started.
  h.readyRuntime.engine = 'kovo-rootless-docker'
  await h.cli(['setup', '--json', '--runtime', 'native'])
  assert.ok(existsSync(h.stateFile))
  const { envelope } = await runJson(h, ['doctor', '--json'], {
    runner: hostExec(['sudo']),
    request: async () => ({ status: 503, headers: {}, text: '' }),
  })
  const row = id => envelope.data.checks.find(check => check.id === id)
  const docker = row('docker')
  assert.equal(docker.status, 'FAIL')
  // The real system files of this machine decide the rest, so only the programs are compared here.
  assert.match(docker.detail, /newuidmap\/newgidmap are missing; no firewall tool/)
  assert.match(docker.detail, /\(1\) newuidmap and newgidmap .*\(2\) nft /)
  assert.match(docker.hint, /administrator.*newuidmap.*nftables.*`kovo setup --json`/)
  assert.doesNotMatch(JSON.stringify(envelope), /Docker Desktop|docs\.docker\.com\/compose/)
  assert.match(row('compose').hint, /Fix the "Docker CLI & daemon" check first/)

  // The same check on the same host gives setup's list.
  const { ctx } = fakeHost()
  const setup = await linux.install(ctx)
  const [install] = setup.remediation
  assert.ok(docker.hint.startsWith(install.title), docker.hint)
})

test('doctor names no missing tools when Kovo setup did not choose Docker on this computer', async t => {
  const h = harness(t)
  const { envelope } = await runJson(h, ['doctor', '--json'], {
    runner: hostExec([]),
    request: async () => ({ status: 503, headers: {}, text: '' }),
  })
  const docker = envelope.data.checks.find(check => check.id === 'docker')
  assert.equal(docker.status, 'FAIL')
  assert.doesNotMatch(JSON.stringify(docker), /newuidmap|nft/)
})

/** The rc-file part of install.sh over a fake home. */
function installPath(home) {
  const text = readFileSync(join(ROOT, 'install', 'install.sh'), 'utf8')
  const part = text.slice(text.indexOf("MARK_BEGIN='"), text.indexOf('ZDIR='))
  assert.match(part, /add_path_block "\$HOME\/\.profile"/)
  const env = { HOME: home, PATH: '/usr/bin:/bin', SHELL: '/bin/sh' }
  const setup = `set -eu\nsay() { :; }\nNODE_OS=linux\nKOVO_DIR="$HOME/.kovo"\nSTAGE="$KOVO_DIR"\nmkdir -p "$KOVO_DIR"\n`
  const ran = spawnSync('/bin/sh', ['-c', setup + part], { env, encoding: 'utf8' })
  assert.equal(ran.status, 0, ran.stderr)
}

test('uninstall deletes a ~/.profile the installer made when it is empty again, and keeps any other', t => {
  const profile = home => join(home, '.profile')
  const made = tempDir(t)
  installPath(made)
  installPath(made) // a second install does not forget who made the file
  assert.match(readFileSync(profile(made), 'utf8'), /\.kovo\/bin/)
  const result = removePosixPathBlocks(made)
  assert.match(result.detail, /deleted ~\/\.profile/)
  assert.ok(!existsSync(profile(made)))
  assert.ok(!existsSync(join(made, '.kovo', 'created-rc-files')))

  const added = tempDir(t)
  installPath(added)
  writeFileSync(profile(added), `${readFileSync(profile(added), 'utf8')}export EDITOR=vi\n`)
  removePosixPathBlocks(added)
  assert.equal(readFileSync(profile(added), 'utf8'), 'export EDITOR=vi\n')

  const already = tempDir(t)
  writeFileSync(profile(already), '')
  installPath(already)
  removePosixPathBlocks(already)
  assert.equal(readFileSync(profile(already), 'utf8'), '', 'an empty file the user had stays')
})

test('uninstall says what the leftover system files are before it lists them', async t => {
  const file = '/etc/modules-load.d/kovo-nf_tables.conf'
  addSystemFiles(t, [file])
  const h = harness(t)
  const { envelope } = await runJson(h, ['uninstall', '--purge', '--json'], {
    runner: hostExec(['sudo']),
  })
  assert.equal(envelope.status, 'needs_human')
  const [{ message }] = envelope.remediation
  assert.match(message, /^These system files were added by the one-time root script of Kovo setup/)
  assert.ok(message.includes(file), message)
})
