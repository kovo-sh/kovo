/**
 * Kovo writes its PATH lines into the user's shell files between two marks. These cases hold for the three programs that do it:
 * `npx @kovo-sh/cli setup`, install/install.sh and `kovo uninstall`. No line of the user is ever lost: a file whose marks are not
 * in order stays byte for byte as it is, and the answer names it. The package's `bin/install.mjs` has the code of npx for this, so
 * one case is enough for what it does with the result.
 *
 * npx: a copy of packages/cli in a folder named like npx's own runs as a process of its own, with two options that exclude each
 * other, so no setup step starts. install.sh: its shell-file part runs in a real `sh`. Uninstall: the real CLI, without a Docker.
 * All in temp homes.
 */
import assert from 'node:assert/strict'
import {
  chmodSync,
  chownSync,
  closeSync,
  cpSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readdirSync,
  readFileSync,
  readlinkSync,
  realpathSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, before, describe, test } from 'node:test'

import { runCli } from '../packages/cli/src/cli.mjs'
import { installForScript } from '../packages/cli/src/self-install.mjs'
import { createContext } from '../packages/cli/src/util.mjs'
import { spawnAsync } from './helpers/spawn-async.ts'

const ROOT = resolve(import.meta.dirname, '..')
const LINE = 'export PATH="$HOME/.kovo/bin:$PATH"'
const [BEGIN, END] = ['# >>> kovo >>>', '# <<< kovo <<<']
const BLOCK = `${BEGIN}\n${LINE}\n${END}\n`
const GUARD = 'case $- in *i*) ;; *) return;; esac\n'

const skip =
  process.platform === 'win32'
    ? 'Windows has no shell files'
    : process.getuid?.() === 0
      ? 'Kovo is never installed for root, who can also read and write every file'
      : false

let dir
let npxCli
let homes = 0
function newHome(files) {
  const home = join(dir, `home ${(homes += 1)}`)
  mkdirSync(join(home, '.kovo'), { recursive: true })
  for (const [file, text] of Object.entries(files)) writeFileSync(join(home, file), text, 'latin1')
  return home
}
const envOf = (home, shell) => ({ HOME: home, PATH: '/usr/bin:/bin', SHELL: shell })

/** What `npx @kovo-sh/cli setup --json` tells the user. */
async function npx(t, home, shell = '/bin/bash') {
  const args = [npxCli, 'setup', '--json', '--restart-now', '--restart-later']
  const options = { cwd: home, env: envOf(home, shell), signal: t.signal }
  const res = await spawnAsync(t, process.execPath, args, options)
  assert.equal(res.status, 8, `${res.stdout}\n${res.stderr}`)
  const { data, warnings } = JSON.parse(res.stdout)
  assert.equal(data.message, 'Choose one restart option.', 'the installed Kovo did the setup')
  assert.ok(existsSync(join(home, '.kovo', 'bin', 'kovo')))
  return warnings[0].message
}

/** What the shell-file part of install.sh tells the user. */
async function script(t, home, shell = '/bin/bash') {
  const text = readFileSync(join(ROOT, 'install', 'install.sh'), 'utf8')
  const part = text.slice(text.indexOf("MARK_BEGIN='"), text.indexOf('\nif [ "$RUN_SETUP" = '))
  assert.match(part, /\.bashrc/)
  const vars = [
    `say() { printf '%s\\n' "$*" >&2; }`,
    'NODE_OS=linux SYSTEM_NODE=node SYSTEM_NODE_VERSION=24.0.0 INSTALL_LABEL=x REF= REINSTALL_REF=v0.0.7 GITHUB_REPO=x',
    'KOVO_DIR="$HOME/.kovo"; BIN_DIR="$KOVO_DIR/bin"; CLI_DIR="$KOVO_DIR/cli"; STAGE="$KOVO_DIR/stage"; mkdir -p "$STAGE"',
  ]
  const options = { cwd: home, env: envOf(home, shell), signal: t.signal }
  const res = await spawnAsync(
    t,
    '/bin/sh',
    ['-c', `set -eu\n${vars.join('\n')}\n${part}`],
    options,
  )
  assert.equal(res.status, 0, res.stderr)
  assert.match(res.stderr, /kovo is installed at/, 'the install went on to its end')
  return res.stderr
}

/** What `kovo uninstall --json` tells the user. */
async function uninstall(_t, home) {
  let stdout = ''
  const code = await runCli(['uninstall', '--json'], {
    homedir: home,
    env: envOf(home, '/bin/bash'),
    platform: 'linux',
    runner: async () => ({ code: 1, stdout: '', stderr: 'no such program' }),
    sleep: async () => {},
    stdout: text => (stdout += text),
    stderr: () => {},
  })
  assert.equal(code, 0, stdout)
  return JSON.parse(stdout).data.message
}

const INSTALLERS = { npx, 'install.sh': script }
const PROGRAMS = { ...INSTALLERS, uninstall }

const read = (home, file) => readFileSync(join(home, file), 'latin1')
/** Kovo's temporary files, which must not stay beside the user's. */
const strays = home =>
  readdirSync(home).filter(name => name.startsWith('.kovo') && name !== '.kovo')

const WRONG_ORDER = {
  'a complete block, then a begin without its end': `${BLOCK}${GUARD}alias a=b\n${BEGIN}\nexport MINE=1\n`,
  'a begin without its end, then a complete block': `${GUARD}${BEGIN}\nexport MINE=1\n${BLOCK}alias a=b\n`,
  'only a begin, in the first line': `${BEGIN}\nexport MINE=1\n`,
  'only a begin, further down': `${GUARD}${BEGIN}\n${LINE}\nexport MINE=1\n`,
  'only an end': `${GUARD}export MINE=1\n${END}\nalias a=b\n`,
  'the end before the begin': `${GUARD}${END}\nexport MINE=1\n${BEGIN}\nalias a=b\n`,
  'a complete block, then a second end': `${GUARD}${BLOCK}export MINE=1\n${END}\n`,
  'two begins, then two ends': `${GUARD}${BEGIN}\n${BEGIN}\n${LINE}\n${END}\nexport MINE=1\n${END}\n`,
  'a begin without its end, with Windows line endings':
    `${BLOCK}${GUARD}${BEGIN}\nexport MINE=1\n`.replaceAll('\n', '\r\n'),
}

describe("the user's shell files", { skip, concurrency: 4 }, () => {
  before(() => {
    dir = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-shell-files-')))
    const cli = join(dir, '_npx', '1', 'node_modules', '@kovo-sh', 'cli')
    cpSync(join(ROOT, 'packages', 'cli'), cli, { recursive: true })
    npxCli = join(cli, 'bin', 'kovo.mjs')
  })
  after(() => rmSync(dir, { recursive: true, force: true }))

  for (const [program, run] of Object.entries(PROGRAMS)) {
    for (const [order, text] of Object.entries(WRONG_ORDER)) {
      test(`${program} leaves a file as it is and names it: ${order}`, async t => {
        // .bashrc gets the lines at its top, .profile at its end.
        const home = newHome({ '.bashrc': text, '.profile': text })
        const said = await run(t, home)
        for (const file of ['.bashrc', '.profile']) {
          assert.equal(read(home, file), text, file)
          assert.ok(said.includes(program === 'uninstall' ? `~/${file}` : join(home, file)), said)
        }
        assert.match(said, /marks .*not in order/)
        assert.ok(said.includes(program === 'uninstall' ? BEGIN : LINE), said)
        assert.deepEqual(strays(home), [])
      })
    }

    test(`${program} replaces a linked file in one step: the link, its rights and its group stay`, async t => {
      const text = `${GUARD}\n${BLOCK}export MINE=1\n`
      const home = newHome({})
      const real = join(home, 'dotfiles', 'bashrc')
      mkdirSync(join(home, 'dotfiles'))
      writeFileSync(real, text)
      const group = process.getgroups().find(id => id !== process.getgid()) ?? process.getgid()
      chownSync(real, process.getuid(), group)
      chmodSync(real, 0o640)
      symlinkSync('dotfiles/bashrc', join(home, 'link'))
      symlinkSync('link', join(home, '.bashrc'))
      const open = openSync(real, 'r')
      t.after(() => closeSync(open))
      await run(t, home)
      const rest = `${GUARD}export MINE=1\n`
      assert.equal(readFileSync(real, 'utf8'), program === 'uninstall' ? rest : `${BLOCK}${rest}`)
      assert.equal(readFileSync(open, 'utf8'), text, 'who had it open reads the old one to its end')
      assert.equal(readlinkSync(join(home, '.bashrc')), 'link')
      assert.ok(lstatSync(join(home, 'link')).isSymbolicLink())
      const { mode, uid, gid } = statSync(real)
      assert.deepEqual([mode & 0o7777, uid, gid], [0o640, process.getuid(), group])
      assert.deepEqual(readdirSync(join(home, 'dotfiles')), ['bashrc'])
    })
  }

  for (const [program, run] of Object.entries(INSTALLERS)) {
    test(`${program}, then uninstall: every byte of the user is the same`, async t => {
      const files = {
        'no line break at its end': `${GUARD}export MINE=1`,
        'Windows line endings': `${GUARD}export MINE=1\n`.replaceAll('\n', '\r\n'),
        'bytes that are no UTF-8': `# caf\xe9\n\n${GUARD}`,
      }
      for (const [name, text] of Object.entries(files)) {
        const home = newHome({ '.bashrc': text })
        await run(t, home)
        assert.equal(read(home, '.bashrc'), `${BLOCK}${text}`, name)
        await uninstall(t, home)
        assert.equal(read(home, '.bashrc'), text, name)
      }
    })

    test(`${program} knows its block in a file with Windows line endings`, async t => {
      const crlf = text => text.replaceAll('\n', '\r\n')
      const [bashrc, profile] = [
        crlf(`${GUARD}${BLOCK}export MINE=1`),
        crlf(`export A=1\n${BLOCK}`),
      ]
      const home = newHome({ '.bashrc': bashrc, '.profile': profile })
      await run(t, home)
      assert.equal(read(home, '.bashrc'), `${BLOCK}${crlf(`${GUARD}export MINE=1`)}`)
      assert.equal(read(home, '.profile'), profile)
    })

    test(`${program} goes on when a shell file cannot be read or written, or is a folder, and names it`, async t => {
      const home = newHome({ '.bashrc': GUARD, '.bash_profile': 'export A=1\n' })
      chmodSync(join(home, '.bashrc'), 0o000)
      chmodSync(join(home, '.bash_profile'), 0o444)
      mkdirSync(join(home, '.profile'))
      const said = await run(t, home, '/bin/sh')
      for (const file of ['.bashrc', '.bash_profile', '.profile'])
        assert.ok(said.includes(join(home, file)), said)
      assert.ok(said.includes(LINE), said)
      chmodSync(join(home, '.bashrc'), 0o600)
      assert.equal(read(home, '.bashrc'), GUARD)
      assert.equal(read(home, '.bash_profile'), 'export A=1\n')
      assert.deepEqual(strays(home), [])
    })
  }

  test('bin/install.mjs leaves a file whose marks are not in order as it is, warns, and ends with 0', async () => {
    const text = WRONG_ORDER['only a begin, further down']
    const home = newHome({ '.bashrc': text, '.profile': 'export A=1\n' })
    let said = ''
    const stderr = part => (said += part)
    const env = envOf(home, '/bin/bash')
    const ctx = createContext({ homedir: home, env, platform: 'linux', stderr })
    assert.equal(await installForScript(['--system-node', process.execPath], ctx), 0, said)
    const warning = /^kovo-install: warning: .*$/m.exec(said)?.[0] ?? assert.fail(said)
    assert.ok(warning.includes(join(home, '.bashrc')) && warning.includes(LINE), warning)
    assert.match(warning, /marks .*not in order/)
    assert.ok(!warning.includes('.profile'), warning)
    assert.match(said, /kovo is installed at/)
    assert.equal(read(home, '.bashrc'), text)
    assert.equal(read(home, '.profile'), `export A=1\n\n${BLOCK}`)
    assert.deepEqual(strays(home), [])
  })

  test('uninstall goes on when a shell file cannot be read or written, and names it', async t => {
    const home = newHome({
      '.bashrc': BLOCK,
      '.bash_profile': BLOCK,
      '.zshrc': `${BLOCK}alias a=b\n`,
    })
    chmodSync(join(home, '.bashrc'), 0o000)
    chmodSync(join(home, '.bash_profile'), 0o444)
    mkdirSync(join(home, '.profile'))
    mkdirSync(join(home, '.kovo', 'cli'))
    const said = await uninstall(t, home)
    for (const file of ['~/.bashrc', '~/.bash_profile']) assert.ok(said.includes(file), said)
    assert.ok(!said.includes('~/.profile'), 'a folder holds no lines')
    assert.equal(read(home, '.bash_profile'), BLOCK)
    assert.equal(read(home, '.zshrc'), 'alias a=b\n', 'the other files are done')
    assert.ok(!existsSync(join(home, '.kovo', 'cli')))
  })
})
