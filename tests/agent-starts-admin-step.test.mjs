// On a Linux desktop the coding agent starts Kovo's one admin line after the user's yes, and the password goes into the
// system's own box. Where that box could appear on another screen, or not at all, the user runs the line in a terminal. The
// answers of setup and of uninstall say which of the two it is, and running a script twice is safe.
// Commands and system files are fakes; scripts run in a real shell over a temp dir: no root, polkit, network or real home.
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import fsp from 'node:fs/promises'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { syncBuiltinESMExports } from 'node:module'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { repeatedFacts } from './helpers/envelope-repeats.ts'
import { spawnAsync } from './helpers/spawn-async.ts'
import { runCli } from '../packages/cli/src/cli.mjs'
import { runtimeOutcome } from '../packages/cli/src/setup-recovery.mjs'
import * as linux from '../packages/cli/src/runtime/linux.mjs'

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const failed = (stderr = '') => ({ code: 1, stdout: '', stderr })
const enoent = path => Object.assign(new Error(`ENOENT ${path}`), { code: 'ENOENT' })

const DESKTOP = { WAYLAND_DISPLAY: 'wayland-0', DISPLAY: ':0' }
const SSH = { SSH_CONNECTION: '192.0.2.7 50000 192.0.2.1 22' }
const SCOPE = id => `0::/user.slice/user-1000.slice/session-${id}.scope\n`
/** Where GNOME and KDE start a terminal: under the user's systemd, in no login session of its own. */
const USER_UNIT = '0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-terminal.scope\n'
/** What logind says about a desktop that someone uses now. */
const IN_USE = { Remote: 'no', Active: 'yes', LockedHint: 'no', IdleHint: 'no', Seat: 'seat0' }
const WSL_MOUNTS = '90 80 0:35 /init /init ro - tmpfs none ro\n'
const SYSCTL = '/etc/sysctl.d/99-kovo-user-max_user_namespaces.conf'

/**
 * A computer whose user has no subordinate ids yet, so setup needs the root script. Session 2 is its desktop, with a
 * password box; `session`: what logind says of the session that is asked for; `bus`: can the system bus be reached.
 */
function computer(
  t,
  { env = DESKTOP, cgroup = USER_UNIT, session = {}, bus = true, files = {}, programs = [] } = {},
) {
  const home = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-admin-step-')))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const installed = ['newuidmap', 'newgidmap', 'nft', 'sudo', 'pkexec', ...programs]
  const system = new Map(
    Object.entries({
      '/run/systemd/system': '',
      '/dev/net/tun': '',
      '/proc/self/cgroup': cgroup,
      ...files,
    }),
  )
  const mine = path => String(path).startsWith(home)
  const read = async path => {
    if (system.has(path)) return system.get(path)
    throw enoent(path)
  }
  const ctx = {
    homedir: home,
    env: { PATH: '/usr/bin', ...env },
    interactive: false,
    log: () => {},
    notice: () => {},
    sleep: async () => {},
    fetch: async url => assert.fail(`no download expected: ${url}`),
    fs: {
      ...fsp,
      readFile: (path, enc) => (mine(path) ? fsp.readFile(path, enc) : read(path)),
      readdir: async path => (mine(path) ? fsp.readdir(path) : []),
      access: async path => (mine(path) ? fsp.access(path) : void (await read(path))),
      open: async path => Promise.reject(enoent(path)),
    },
    exec: async (cmd, args) => {
      if (cmd === 'id') return ok(args[0] === '-u' ? '1000\n' : 'ana\n')
      if (cmd === 'uname') return ok(args[0] === '-r' ? '6.12.0\n' : 'x86_64\n')
      if (cmd === 'sh')
        return ctx.installed.includes(args.at(-1)) ? ok(`/usr/bin/${args.at(-1)}\n`) : failed()
      if (cmd === 'loginctl' && args.includes('--property=Display')) return ok('2\n')
      if (cmd === 'loginctl' && args[0] === 'show-session') {
        const shown = Object.entries({ ...IN_USE, ...session })
        return bus
          ? ok(shown.map(pair => `${pair.join('=')}\n`).join(''))
          : failed('Failed to connect to bus')
      }
      if (cmd === 'busctl') {
        if (!bus) return failed('Failed to connect to bus: Operation not permitted')
        const asked = args[args.indexOf('session-id') + 2]
        return asked === '2'
          ? failed('Call failed: An authentication agent already exists for the given subject')
          : ok()
      }
      return failed()
    },
    installed,
  }
  return { ctx, home, p: linux.linuxPaths(home, {}) }
}

/** What the agent reads when setup needs the script. */
async function setupAnswer(t, options) {
  const { ctx, home, p } = computer(t, options)
  const result = await linux.install(ctx)
  assert.equal(result.kind, 'needs_human', JSON.stringify(result))
  const outcome = runtimeOutcome(result)
  assert.deepEqual(
    repeatedFacts({
      data: { ...outcome.data, message: outcome.reason },
      remediation: outcome.fixes,
    }),
    [],
  )
  return { line: outcome.data.sandboxScript.adminLine, text: outcome.fixes[0].text, ctx, home, p }
}

test('a desktop with a password box: the agent starts the pkexec line, after the yes', async t => {
  for (const cgroup of [USER_UNIT, SCOPE(2)]) {
    const { line, text, p } = await setupAnswer(t, { cgroup })
    assert.equal(line.kind, 'agent_after_yes')
    assert.equal(line.command, `pkexec sh ${p.enableScript}`)
    assert.ok(text.includes(`\`${line.command}\``), text)
    assert.match(text, /once you have agreed to the changes/)
  }
})

test('a closed box, no bus or a user who is no administrator: the same answer already has the line for a terminal', async t => {
  const { line, text, p } = await setupAnswer(t)
  assert.equal(line.ifItFails.command, `sudo sh ${p.enableScript}`)
  assert.ok(
    text.includes(
      `run \`${line.ifItFails.command}\` instead (in a terminal; sudo asks for your own password`,
    ),
    text,
  )
  assert.match(text, /administrator of this computer can run it\)\.$/)
})

const ELSEWHERE = {
  'ssh without a display': [
    { env: SSH, cgroup: SCOPE(7), session: { Remote: 'yes', Seat: '' } },
    /ssh/,
  ],
  'ssh with a forwarded display': [
    { env: { ...SSH, DISPLAY: 'localhost:10.0' }, cgroup: SCOPE(7) },
    /ssh/,
  ],
  'a forwarded display, and no word of ssh in the environment': [
    { env: { DISPLAY: 'localhost:10.0' } },
    /another computer/,
  ],
  'ssh with the display of the desktop set by hand': [{ env: { ...SSH, DISPLAY: ':0' } }, /ssh/],
  'an ssh login whose environment was emptied': [
    { cgroup: SCOPE(7), session: { Remote: 'yes', Seat: '' } },
    /desktop/,
  ],
  'tmux from the desktop, used over ssh, with the old display': [
    { env: { ...DESKTOP, TMUX: '/tmp/tmux-1000/default,1,0' } },
    /tmux/,
  ],
  'screen from the desktop, used over ssh': [
    { env: { ...DESKTOP, STY: '4242.pts-0.host' } },
    /screen/,
  ],
  'a remote editor': [
    { env: { ...DESKTOP, VSCODE_IPC_HOOK_CLI: '/run/user/1000/vscode-ipc.sock' } },
    /editor/,
  ],
  'a container with every user id': [{ files: { '/.dockerenv': '' } }, /container/],
  'a container that systemd started in': [
    { files: { '/run/systemd/container': 'lxc' } },
    /container/,
  ],
  'WSL, which has a display': [{ files: { '/proc/self/mountinfo': WSL_MOUNTS } }, /WSL/],
  'a locked screen': [{ session: { LockedHint: 'yes' } }, /locked/],
  'a desktop nobody uses now': [{ session: { IdleHint: 'yes' } }, /idle/],
  'another person at the screen': [{ session: { Active: 'no' } }, /anyone at this desktop/],
  'a session that is at no screen of this computer': [
    { session: { Seat: '' } },
    /anyone at this desktop/,
  ],
  'an agent whose sandbox closes the system bus': [{ bus: false }, /cannot see anyone/],
  'an agent whose sandbox lets no program become root': [
    { files: { '/proc/self/status': 'Name:\tnode\nNoNewPrivs:\t1\n' } },
    /cannot become root/,
  ],
  'no desktop at all': [{ env: {} }, /no desktop/],
}

for (const [name, [options, why]] of Object.entries(ELSEWHERE)) {
  test(`${name}: the user runs the line in a terminal`, async t => {
    const { line, text, home, p } = await setupAnswer(t, options)
    assert.equal(line.kind, 'user_in_terminal')
    assert.equal(line.command, `sudo sh ${p.enableScript}`)
    assert.match(line.why, why)
    // The random name of the home can spell the word.
    assert.doesNotMatch(text.replaceAll(home, '~'), /pkexec|coding agent starts/)
  })
}

test('without pkexec it is the user too, with sudo, doas or su, whichever is there', async t => {
  for (const [programs, command] of [
    [['sudo', 'doas'], /^sudo sh /],
    [['doas'], /^doas sh /],
    [[], /^su - -c 'sh /],
  ]) {
    const { ctx } = computer(t)
    ctx.installed.splice(3, Infinity, ...programs)
    const { adminLine } = (await linux.install(ctx)).script
    assert.equal(adminLine.kind, 'user_in_terminal')
    assert.match(adminLine.command, command)
    assert.match(adminLine.why, /pkexec is not installed/)
  }
})

test('the uninstall line says who runs it, for the runtime and in the answer of kovo uninstall', async t => {
  const agent = computer(t, { files: { [SYSCTL]: '' } })
  const { rootFollowUp } = await linux.cleanup(agent.ctx, { purge: true })
  const script = join(agent.home, '.kovo-uninstall-root.sh')
  assert.deepEqual(
    [
      rootFollowUp.adminLine.kind,
      rootFollowUp.adminLine.command,
      rootFollowUp.adminLine.ifItFails.command,
    ],
    ['agent_after_yes', `pkexec sh ${script}`, `sudo sh ${script}`],
  )

  const user = computer(t, { env: SSH, files: { [SYSCTL]: '' } })
  mkdirSync(join(user.home, '.kovo', 'run'), { recursive: true })
  const access = fsp.access
  t.mock.method(fsp, 'access', async path => {
    if (String(path).startsWith('/etc/'))
      return path === SYSCTL ? undefined : Promise.reject(enoent(path))
    return access(path)
  })
  syncBuiltinESMExports()
  t.after(() => {
    t.mock.restoreAll()
    syncBuiltinESMExports()
  })
  let stdout = ''
  await runCli(['uninstall', '--purge', '--json'], {
    env: SSH,
    homedir: user.home,
    platform: 'linux',
    runner: async (cmd, args) => user.ctx.exec(cmd, args),
    stdout: text => {
      stdout += text
    },
  })
  const envelope = JSON.parse(stdout)
  assert.equal(envelope.status, 'needs_human', stdout)
  assert.equal(envelope.data.adminLine.kind, 'user_in_terminal')
  assert.equal(
    envelope.data.adminLine.command,
    `sudo sh ${join(user.home, '.kovo-uninstall-root.sh')}`,
  )
  assert.equal(envelope.remediation[0].command, envelope.data.adminLine.command)
})

test('the script can run twice: the user gets each id range once, and the last line says that it finished', async t => {
  const { p, home } = await setupAnswer(t)
  const etc = join(home, 'etc')
  mkdirSync(etc)
  writeFileSync(join(etc, 'subuid'), 'bob:200000:65536\n')
  const script = readFileSync(p.enableScript, 'utf8').replaceAll('/etc/', `${etc}/`)
  for (const run of [1, 2]) {
    const ran = spawnSync('/bin/sh', ['-c', script], { encoding: 'utf8' })
    assert.equal(ran.status, 0, `run ${run}: ${ran.stderr}`)
    assert.match(ran.stdout, /^Kovo: done\. [^\n]*\n$/, `run ${run}`)
  }
  // What `kovo wait` reads: how each run ended, also one that failed.
  assert.equal(readFileSync(p.enableEnded, 'utf8'), '0\n0\n')
  const broken = spawnSync('/bin/sh', ['-c', script.replaceAll(etc, join(home, 'none'))])
  assert.notEqual(broken.status, 0)
  assert.equal(readFileSync(p.enableEnded, 'utf8'), `0\n0\n${broken.status}\n`)
  for (const file of ['subuid', 'subgid'])
    assert.equal(readFileSync(join(etc, file), 'utf8').match(/^ana:/gm).length, 1, file)
})

test('setup asked again while the script still runs leaves the running one whole', async t => {
  const { ctx, home, p } = computer(t)
  const [started, go] = [join(home, 'started'), join(home, 'go')]
  assert.equal(spawnSync('mkfifo', [started, go]).status, 0)
  // The shell of an earlier offer waits in its second line; it reads the rest of its file only afterwards.
  const earlier = `echo started > '${started}'\nread go < '${go}'\n${'#'.repeat(70_000)}\necho finished\n`
  mkdirSync(p.run, { recursive: true })
  writeFileSync(p.enableScript, earlier)
  const running = spawnAsync(t, '/bin/sh', [p.enableScript], { cwd: home, signal: t.signal })
  await fsp.readFile(started)
  await linux.install(ctx)
  assert.notEqual(readFileSync(p.enableScript, 'utf8'), earlier, 'setup wrote its own script')
  await fsp.writeFile(go, 'go\n')
  const { status, stdout, stderr } = await running
  assert.deepEqual([status, stdout, stderr], [0, 'finished\n', ''])
})
