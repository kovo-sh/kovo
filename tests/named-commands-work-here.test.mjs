/**
 * Every command Kovo names works in the terminal it is read in: the full path of the launcher in PowerShell and in cmd, for
 * user folders of every shape; plain `kovo` only where the PATH leads to the Kovo that answers; and `npx.cmd` on Windows.
 * `kovo setup` also says when a new terminal would run another, older Kovo.
 *
 * The CLI under test is a copy in `.kovo/cli` of a temp home, run as a real process with a PATH made here. `kovo setup` is only
 * ever called as another process while this one holds the setup lock (`busySetup`), so no setup step runs: a lock does not stop
 * its own process. Never touches Docker, the network or the real home.
 */
import assert from 'node:assert/strict'
import {
  chmodSync,
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, dirname, join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { pathToFileURL } from 'node:url'

import { runCli } from '../packages/cli/src/cli.mjs'
import { updateCommand } from '../packages/cli/src/install-behind.mjs'
import { writeLauncher } from '../packages/cli/src/install-layout.mjs'
import { acquireSetupLock } from '../packages/cli/src/setup-lock.mjs'
import { fullPathKovo, userKovoCommand, windowsNotes } from '../packages/cli/src/user-command.mjs'
import { harness } from './helpers/cli-setup-harness.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const ROOT = resolve(import.meta.dirname, '..')
const CLI = join(ROOT, 'packages', 'cli')
const NODE = realpathSync(process.execPath)
const VERSION = JSON.parse(readFileSync(join(CLI, 'package.json'), 'utf8')).version
const FULL = '~/.kovo/bin/kovo'
const POWERSHELL_FORM = '& "$HOME\\.kovo\\bin\\kovo.cmd"'
const CMD_FORM = '"%USERPROFILE%\\.kovo\\bin\\kovo.cmd"'
const NEEDS_SH = process.platform === 'win32' ? 'runs the POSIX launcher' : false
const BASH = ['/bin/bash', '/usr/bin/bash'].find(path => existsSync(path))

// --- The two Windows shells, as far as the first word of a line goes ---

/** The program PowerShell starts: a bare word, or after `&` a string in which `$HOME` is replaced. Null: it starts none. */
function inPowerShell(line, home) {
  const called = /^& "([^"`]*)"(?= |$)/.exec(line)
  if (called) return called[1].replaceAll('$HOME', home)
  // about_Parsing: white space, quotes and these characters end a bare word or mean something else in it.
  return /^[^\s'"`$(){};,|&<>@#\u2018-\u201e]+(?= |$)/.exec(line)?.[0] ?? null
}

/** The program cmd starts: `%NAME%` is replaced first, then a word ends at white space or an operator outside `"`. */
function inCmd(line, home) {
  const word = /^(?:"[^"]*"|[^\s"&|<>^()%!,;=])+(?= |$)/.exec(
    line.replaceAll('%USERPROFILE%', home),
  )
  return word?.[0].replaceAll('"', '') ?? null
}

const PLAIN_FOLDERS = ['zoe', 'Zoë', 'José.Núñez', 'user-1', 'ZOE~1', '李雷']
const ODD_FOLDERS = [
  'Zoe Smith',
  'Zoë & Co',
  'A&B',
  "O'Neil",
  'a(b)',
  '100%',
  'a^b',
  'a;b',
  'a,b',
  'a$b',
  'a!b',
  'a=b',
  'a`b',
]

test('the full path on Windows starts Kovo in PowerShell and in cmd, for a user folder of any shape', () => {
  for (const user of [...PLAIN_FOLDERS, ...ODD_FOLDERS]) {
    const home = `C:\\Users\\${user}`
    const kovo = `${home}\\.kovo\\bin\\kovo.cmd`
    const line = `${fullPathKovo({ platform: 'win32', homedir: home })} setup --json`
    assert.equal(inPowerShell(line, home), kovo, line)
    if (PLAIN_FOLDERS.includes(user)) assert.equal(inCmd(line, home), kovo, line)
    else {
      // No single form is safe in both: this one is PowerShell's, and the answer names the one for cmd (next tests).
      assert.equal(line, `${POWERSHELL_FORM} setup --json`)
      assert.equal(inCmd(`${CMD_FORM} setup --json`, home), kovo)
    }
  }
})

test('a line with a value quoted for PowerShell stays one for PowerShell, and the answer says what cmd takes', () => {
  const ctx = { platform: 'win32', homedir: 'C:\\Users\\zoe', env: {} }
  const { command } = userKovoCommand(ctx, ['setup', '--app-folder', 'C:\\my app'])
  assert.equal(command, `${POWERSHELL_FORM} setup --app-folder '"C:\\my app"'`)
  assert.equal(inCmd(command, ctx.homedir), null, 'cmd refuses it, rather than read another folder')
  const [form, quotes, ...more] = windowsNotes(command).map(note => note.message)
  assert.ok(
    form.includes(CMD_FORM) && /In cmd, type only the `"`/.test(quotes) && more.length === 0,
  )
  assert.deepEqual(windowsNotes(userKovoCommand(ctx, ['setup', '--key-prompt']).command), [])
})

// --- An installed Kovo in a temp home ---

function installed(t, name = "Zoë's home") {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-named-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const home = join(dir, name)
  const bin = join(home, '.kovo', 'bin')
  const cli = join(home, '.kovo', 'cli')
  mkdirSync(bin, { recursive: true })
  cpSync(CLI, cli, { recursive: true })
  writeLauncher({ platform: process.platform, homedir: home }, bin, {
    systemNode: NODE,
    version: VERSION,
  })
  const env = (path, extra = {}) => ({
    HOME: home,
    SHELL: '/bin/sh',
    KOVO_OFFLINE: '1',
    PATH: [...path, dirname(NODE), '/usr/bin', '/bin'].join(delimiter),
    ...extra,
  })
  const kovo = (args, path, extra) =>
    spawnAsync(t, join(bin, 'kovo'), args, { cwd: home, env: env(path, extra), signal: t.signal })
  const json = async (args, path, extra) => {
    const res = await kovo([...args, '--json'], path, extra)
    assert.match(res.stdout, /^\{.*\}\n$/, `${res.stdout}\n${res.stderr}`)
    return JSON.parse(res.stdout)
  }
  const sh = (line, path) =>
    spawnAsync(t, '/bin/sh', ['-c', line], { cwd: home, env: env(path), signal: t.signal })
  /** `kovo setup` that finds another setup running: it answers without a step of its own. */
  const busySetup = async (args, path, extra) => {
    const lock = acquireSetupLock(join(home, '.kovo'), Date.now())
    assert.equal(lock.kind, 'acquired')
    try {
      const res = await kovo(['setup', ...args], path, extra)
      assert.equal(res.status, 0, res.stderr)
      assert.match(res.stdout + res.stderr, /Kovo setup is already running/)
      return res
    } finally {
      lock.release()
    }
  }
  /** `kovo status` in this process, for a system and a PATH that are not this computer's. */
  const statusAs = async (seams, args, path, from = cli) => {
    const { runCli: run } = await import(pathToFileURL(join(from, 'src', 'cli.mjs')).href)
    let text = ''
    const add = chunk => (text += chunk)
    const env = { HOME: home, KOVO_HOME: join(home, '.kovo'), KOVO_OFFLINE: '1', PATH: path }
    await run(['status', ...args], {
      homedir: home,
      cwd: home,
      env,
      stdout: add,
      stderr: add,
      ...seams,
    })
    return text
  }
  return { dir, home, bin, cli, kovo, json, sh, busySetup, statusAs }
}

/** `npm install -g @kovo-sh/cli@0.0.6` for the Node.js in `prefix`: a Kovo that knows no `setup`. */
function oldKovo(prefix) {
  const cli = join(prefix, 'lib', 'node_modules', '@kovo-sh', 'cli')
  mkdirSync(join(cli, 'bin'), { recursive: true })
  mkdirSync(join(prefix, 'bin'), { recursive: true })
  writeFileSync(
    join(cli, 'package.json'),
    JSON.stringify({
      name: '@kovo-sh/cli',
      version: '0.0.6',
      type: 'module',
      bin: { kovo: 'bin/kovo.mjs' },
    }),
  )
  writeFileSync(join(cli, 'bin', 'kovo.mjs'), '#!/usr/bin/env node\nconsole.log("old")\n')
  chmodSync(join(cli, 'bin', 'kovo.mjs'), 0o755)
  symlinkSync('../lib/node_modules/@kovo-sh/cli/bin/kovo.mjs', join(prefix, 'bin', 'kovo'))
  return join(prefix, 'bin')
}

/** The program a printed command starts, asked for its version in the same terminal. */
const versionOf = async (pc, command, path) => {
  const program = command.slice(0, command.indexOf(' '))
  return (await pc.sh(`${program} --version`, path)).stdout.trim()
}

test(
  'a command in an answer is plain `kovo` only where that starts the Kovo that answers',
  { skip: NEEDS_SH },
  async t => {
    const pc = installed(t)
    const old = oldKovo(join(pc.home, 'old node'))
    const link = join(pc.dir, 'link')
    symlinkSync(pc.bin, link)
    const linkedHome = join(pc.dir, 'linked home')
    symlinkSync(pc.home, linkedHome)
    const folder = join(pc.dir, 'folder')
    mkdirSync(join(folder, 'kovo'), { recursive: true })
    const terminals = [
      { path: [], call: FULL },
      { path: [old], call: FULL },
      { path: [old, pc.bin], call: FULL },
      { path: [pc.bin], call: 'kovo' },
      { path: [pc.bin, old], call: 'kovo' },
      { path: [join(linkedHome, '.kovo', 'bin')], call: 'kovo' },
      // The launcher looks for its Kovo beside the folder it is called by, and beside this link there is none.
      { path: [link], call: FULL },
      { path: [folder, pc.bin], call: 'kovo' },
    ]
    for (const { path, call } of terminals) {
      // Not the first answer only: each one.
      for (let round = 0; round < 2; round++) {
        const { data, remediation } = await pc.json(['status'], path)
        assert.equal(remediation[0].command, `${call} setup --json`)
        assert.equal(data.next.command, `${call} setup --json`)
        assert.equal(await versionOf(pc, remediation[0].command, path), VERSION, `${path}`)
      }
      const { stderr } = await pc.kovo(['nonsense'], path)
      assert.ok(stderr.includes(`Run \`${call} --help\``), stderr)
    }
  },
)

test(
  'a Kovo from a global npm install is named by its own path when the PATH leads to another one',
  { skip: NEEDS_SH },
  async t => {
    const pc = installed(t)
    const prefix = join(pc.dir, 'node')
    const bin = oldKovo(prefix)
    const cli = join(prefix, 'lib', 'node_modules', '@kovo-sh', 'cli')
    rmSync(cli, { recursive: true })
    cpSync(CLI, cli, { recursive: true })
    const call = async path => {
      const { remediation } = JSON.parse(
        await pc.statusAs({ platform: 'linux' }, ['--json'], path, cli),
      )
      return remediation[0].command.replace(/ setup --json$/, '')
    }
    assert.equal(await call(bin), 'kovo')
    assert.equal(await call(`${pc.bin}:${bin}`), join(bin, 'kovo'))
    assert.equal(await call(''), join(bin, 'kovo'))
  },
)

test(
  'commands inside sentences are named the same way, with and without backticks',
  { skip: NEEDS_SH },
  async t => {
    const pc = installed(t)
    const { stderr } = await pc.kovo(['persona', 'nonsense'], [])
    assert.match(stderr, /`~\/\.kovo\/bin\/kovo persona --help`/)
    assert.match((await pc.busySetup([], [])).stderr, /\(~\/\.kovo\/bin\/kovo status\)/)
    assert.match((await pc.busySetup([], [pc.bin])).stderr, /\(kovo status\)/)
    // The help is a reference, the same everywhere.
    assert.match((await pc.kovo(['setup', '--help'], [])).stdout, /^Usage: kovo setup/)

    const { namesKovoHere } = await import(
      pathToFileURL(join(pc.cli, 'src', 'which-kovo.mjs')).href
    )
    const said = text => {
      let line = ''
      const ctx = { platform: 'linux', homedir: pc.home, env: {}, out: s => (line = s) }
      namesKovoHere(ctx, ['setup', 'runs (?:list|--help)']).out(text)
      return line
    }
    assert.equal(said('Then run kovo setup --json again.'), `Then run ${FULL} setup --json again.`)
    assert.equal(said('x | kovo runs list'), `x | ${FULL} runs list`)
    // A container, a folder, a heading and the program itself are not commands.
    for (const text of [
      'kovo runs privileged',
      '/a/kovo setup/x',
      'kovo setup: done',
      'the `kovo` command',
    ])
      assert.equal(said(text), text)
  },
)

test(
  'where one Windows form does not do for both shells, each answer names both',
  { skip: NEEDS_SH },
  async t => {
    // To the CLI a home that is no plain Windows path is one more folder with characters a shell could misread.
    const pc = installed(t)
    const status = (args, path) => pc.statusAs({ platform: 'win32' }, args, path)
    const answer = JSON.parse(await status(['--json'], ''))
    assert.equal(answer.remediation[0].command, `${POWERSHELL_FORM} setup --json`)
    assert.equal(
      answer.warnings.filter(w => w.message.includes(CMD_FORM)).length,
      1,
      JSON.stringify(answer.warnings),
    )
    const text = await status([], '')
    assert.ok(text.includes(CMD_FORM), text)

    // PowerShell takes `kovo.ps1` of an old npm install before a `kovo.cmd` further down the PATH.
    const npm = join(pc.dir, 'npm')
    mkdirSync(npm)
    writeFileSync(join(npm, 'kovo.ps1'), '', { mode: 0o755 })
    writeFileSync(join(pc.bin, 'kovo.cmd'), '', { mode: 0o755 })
    const shadowed = JSON.parse(await status(['--json'], `${npm};${pc.bin}`))
    assert.equal(shadowed.remediation[0].command, `${POWERSHELL_FORM} setup --json`)
    const known = JSON.parse(await status(['--json'], `${pc.bin};${npm}`))
    assert.equal(known.remediation[0].command, 'kovo setup --json')
    assert.deepEqual(
      known.warnings.filter(w => w.message.includes(CMD_FORM)),
      [],
    )
  },
)

test(
  'an npx run names npx, with its own version: the `kovo` npx put on its PATH is gone afterwards',
  { skip: NEEDS_SH },
  async t => {
    const pc = installed(t)
    const modules = join(pc.home, '.npm', '_npx', '0a1b', 'node_modules')
    const cli = join(modules, '@kovo-sh', 'cli')
    cpSync(CLI, cli, { recursive: true })
    mkdirSync(join(modules, '.bin'))
    symlinkSync('../@kovo-sh/cli/bin/kovo.mjs', join(modules, '.bin', 'kovo'))
    for (const [platform, npx] of [
      ['linux', 'npx'],
      ['win32', 'npx.cmd'],
    ]) {
      const text = await pc.statusAs({ platform }, ['--json'], join(modules, '.bin'), cli)
      assert.equal(
        JSON.parse(text).remediation[0].command,
        `${npx} @kovo-sh/cli@${VERSION} setup --json`,
      )
    }
  },
)

// --- Another Kovo in front in new terminals ---

const BLOCK = '# >>> kovo >>>\nexport PATH="$HOME/.kovo/bin:$PATH"\n# <<< kovo <<<\n'

describe(
  'kovo setup looks which `kovo` a new terminal finds',
  { skip: NEEDS_SH || (BASH ? false : 'needs bash') },
  () => {
    /** The answer of a setup that finds the setup lock held, called from a terminal that does not know any `kovo`. */
    const setup = (pc, args = ['--json']) => pc.busySetup(args, [], { SHELL: BASH })
    const others = res => JSON.parse(res.stdout).warnings.filter(w => w.code === 'other_kovo')
    /** The file a new terminal of this system reads: the shell of one on macOS is a login shell, which leaves `.bashrc` out. */
    const shellFile = pc =>
      join(pc.home, process.platform === 'darwin' ? '.bash_profile' : '.bashrc')
    /** nvm: its folder goes in front of everything the shell file did before. */
    const nvm = prefix => `${BLOCK}echo welcome\nexport PATH="${prefix}/bin:$PATH"\n`

    test('an older one from npm is named with its file and the line that removes it, and that line works', async t => {
      const pc = installed(t)
      const prefix = join(pc.home, '.nvm', 'versions', 'node', 'v20.1.0')
      const file = join(oldKovo(prefix), 'kovo')
      writeFileSync(shellFile(pc), nvm(prefix))
      const [other, ...more] = others(await setup(pc))
      assert.deepEqual(more, [])
      assert.ok(other.message.includes(file) && other.message.includes('0.0.6'), other.message)
      const line = /`(npm uninstall -g [^`]*@kovo-sh\/cli)`/.exec(other.message)?.[1]
      assert.ok(line, other.message)
      assert.ok(existsSync(file), 'Kovo removes nothing by itself')
      assert.match((await setup(pc, [])).stderr, /npm uninstall -g /)

      // From a terminal with another Node.js, whose npm would look in its own folder.
      const removed = await pc.sh(line, [])
      assert.equal(removed.status, 0, removed.stderr)
      assert.ok(
        !existsSync(file) && !existsSync(join(prefix, 'lib', 'node_modules', '@kovo-sh', 'cli')),
      )
      assert.deepEqual(others(await setup(pc)), [])
    })

    test('one that is not from npm is named without a line that would not remove it', async t => {
      const pc = installed(t)
      const bin = join(pc.home, 'tools', 'bin')
      mkdirSync(bin, { recursive: true })
      writeFileSync(join(bin, 'kovo'), '#!/bin/sh\necho other\n', { mode: 0o755 })
      writeFileSync(shellFile(pc), nvm(join(pc.home, 'tools')))
      const [other] = others(await setup(pc))
      assert.ok(other.message.includes(join(bin, 'kovo')), other.message)
      assert.doesNotMatch(other.message, /uninstall/)
    })

    test('nothing is said when this Kovo is in front, when there is no other, or when the shell cannot tell', async t => {
      const pc = installed(t)
      const prefix = join(pc.home, 'node')
      oldKovo(prefix)
      for (const bashrc of [
        `export PATH="${prefix}/bin:$PATH"\n${BLOCK}`,
        BLOCK,
        '',
        `${nvm(prefix)}exit 0\n`,
        `${nvm(prefix)}alias kovo=true\n`,
      ]) {
        writeFileSync(shellFile(pc), bashrc)
        assert.deepEqual(others(await setup(pc)), [], bashrc)
      }
    })

    test('a shell that never answers is ended, also when macOS says EPERM for its group that is over', async t => {
      const pc = installed(t)
      writeFileSync(join(pc.home, '.bashrc'), 'exec sleep 600\n')
      const copy = pathToFileURL(join(pc.cli, 'src', 'which-kovo.mjs')).href
      const { otherKovoWarnings } = await import(copy)
      const kill = process.kill.bind(process)
      const ended = t.mock.method(process, 'kill', (pid, signal) => {
        kill(pid, signal)
        throw Object.assign(new Error('kill EPERM'), { code: 'EPERM' })
      })
      t.mock.timers.enable({ apis: ['setTimeout'] })
      const env = { HOME: pc.home, SHELL: BASH }
      const warnings = otherKovoWarnings({ platform: 'linux', env, homedir: pc.home })
      t.mock.timers.tick(10_000)
      assert.deepEqual(await warnings, [])
      assert.equal(ended.mock.callCount(), 1)
    })
  },
)

// --- npx on Windows ---

const PLAIN_NPX = /\b(?:npx|npm)(?!\.cmd)\b(?=[^`\n]*@kovo-sh)/

test('every npx and npm line the CLI prints on Windows has .cmd, and says why', async () => {
  const help = async (args, platform) => {
    let text = ''
    await runCli(args, { platform, env: {}, stdout: s => (text += s), stderr: () => {} })
    return text
  }
  const names = [...(await help(['--help'], 'linux')).matchAll(/^ {2}([a-z]+) {2,}\S/gm)].map(
    m => m[1],
  )
  assert.ok(names.includes('upgrade') && names.includes('mcp'), `${names}`)
  let seen = 0
  for (const args of [['--help'], ...names.map(name => [name, '--help'])]) {
    const windows = await help(args, 'win32')
    assert.doesNotMatch(windows, PLAIN_NPX, `${args}`)
    if (!/npx/.test(windows)) continue
    seen++
    assert.match(windows, /PowerShell/)
    assert.doesNotMatch(await help(args, 'linux'), /\.cmd/)
  }
  assert.ok(seen >= 4, `${seen}`)

  const from = installDir => ({
    platform: 'win32',
    env: {},
    installDir,
    installSource: () => ({ kind: 'package' }),
  })
  const npm = 'C:\\Users\\u\\AppData\\Roaming\\npm\\node_modules\\@kovo-sh\\cli\\'
  const npx = 'C:\\Users\\u\\AppData\\Local\\npm-cache\\_npx\\0a1b\\node_modules\\@kovo-sh\\cli\\'
  assert.equal(updateCommand(from(npm)).command, 'npm.cmd install -g @kovo-sh/cli@latest')
  assert.equal(updateCommand(from(npx)).command, 'npx.cmd @kovo-sh/cli@latest upgrade')
})

test('the READMEs and the release notes name npx.cmd for Windows wherever they name npx', () => {
  const read = file => readFileSync(join(ROOT, file), 'utf8')
  for (const file of ['README.md', 'packages/cli/README.md']) {
    // Each section that has such a line (a comment in a code block starts in lower case), so nobody has to have read another one.
    const sections = read(file)
      .split(/^#{1,4} (?=[A-Z@])/m)
      .filter(text => /^(?:npx|npm).*@kovo-sh/m.test(text))
    assert.ok(sections.length >= 2, file)
    for (const text of sections)
      assert.match(
        text,
        /On Windows.*`npx\.cmd`[\s\S]*PowerShell/,
        `${file}: ${text.split('\n')[0]}`,
      )
  }
  const notes = read('.github/workflows/release.yml')
    .split('\n')
    .filter(line => /echo.*npx @kovo-sh/.test(line))
  assert.equal(notes.length, 1)
  assert.match(notes[0], /npx\.cmd @kovo-sh.*PowerShell/)
  for (const file of ['README.md', 'packages/cli/README.md', '.github/workflows/release.yml'])
    assert.doesNotMatch(read(file), /ExecutionPolicy/, `${file} tells nobody to change the setting`)
})

// --- What a reader of setup has to know ---

test('in a terminal on Windows, setup says that a permission prompt can come before it comes', async t => {
  const h = harness(t, 'win32')
  const told = (await h.cli(['setup', '--skip-model-key', '--app-current'])).stderr
  assert.match(
    told,
    /Windows may ask for admin permission once, to turn on WSL\. Please click Yes within about 2 minutes/,
  )
  const linux = harness(t)
  assert.doesNotMatch(
    (await linux.cli(['setup', '--skip-model-key', '--app-current'])).stderr,
    /admin permission/,
  )
})

test('the question which app to test names every option that answers it', async t => {
  const h = harness(t)
  const asked = await h.cli(['setup', '--json', '--skip-model-key'])
  assert.match(asked.data.message, /Which app should Kovo test\?/)
  assert.doesNotMatch(JSON.stringify(asked.envelope), /running|already runs|app-url/i)
  assert.deepEqual(
    asked.envelope.remediation.map(fix => fix.command),
    ['--app-current', '--app-folder <path>', '--app-github <url>'].map(
      option => `kovo setup --json ${option}`,
    ),
  )
})
