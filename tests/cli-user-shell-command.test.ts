// User-typed kovo lines fit the user's login shell: reload the rc file holding the installer's PATH block, then plain
// `kovo`; the absolute path whenever that block is not provably there. Temp dirs stand in for HOME.
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import test, { type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'

const PKG_DIR = join(resolve(import.meta.dirname, '..'), 'packages', 'cli')
const load = (rel: string): Promise<any> => import(pathToFileURL(join(PKG_DIR, rel)).href)
const { userKovoCommand, shellQuote } = await load('src/user-command.mjs')
const auth = await load('src/openrouter-auth.mjs')
const util = await load('src/util.mjs')

const BLOCK = '# >>> kovo >>>\nexport PATH="$HOME/.kovo/bin:$PATH"\n# <<< kovo <<<\n'
const ABSOLUTE = { kind: 'absolute', command: '~/.kovo/bin/kovo setup --key-prompt' }

function tempHome(t: TestContext): string {
  const home = mkdtempSync(join(tmpdir(), 'kovo-user-shell-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  return home
}

function write(file: string, text: string): void {
  mkdirSync(dirname(file), { recursive: true })
  writeFileSync(file, text)
}

const ctxFor = (home: string, env: Record<string, string>, platform = 'linux') =>
  util.createContext({ env, homedir: home, platform })

test('bash with the PATH block in ~/.bashrc reloads it, then runs plain kovo', t => {
  const home = tempHome(t)
  write(join(home, '.bashrc'), `${BLOCK}case $- in *i*) ;; *) return;; esac\n`)
  assert.deepEqual(
    userKovoCommand(ctxFor(home, { SHELL: '/bin/bash' }), ['setup', '--key-prompt']),
    {
      kind: 'reload',
      shell: 'bash',
      command: 'source ~/.bashrc && kovo setup --key-prompt',
    },
  )
})

test('zsh reloads ~/.zshrc, or the ZDOTDIR .zshrc the installer wrote to', t => {
  const home = tempHome(t)
  write(join(home, '.zshrc'), `alias ll='ls -l'\n\n${BLOCK}`)
  assert.equal(
    userKovoCommand(ctxFor(home, { SHELL: '/usr/bin/zsh' }), ['setup', '--key-prompt']).command,
    'source ~/.zshrc && kovo setup --key-prompt',
  )
  write(join(home, '.config', 'zsh', '.zshrc'), BLOCK)
  assert.deepEqual(
    userKovoCommand(ctxFor(home, { SHELL: '/bin/zsh', ZDOTDIR: join(home, '.config', 'zsh') }), [
      'setup',
      '--key-prompt',
    ]),
    {
      kind: 'reload',
      shell: 'zsh',
      command: 'source ~/.config/zsh/.zshrc && kovo setup --key-prompt',
    },
  )
  // ZDOTDIR is set but its .zshrc lacks the block: the ~/.zshrc block is not what a new zsh reads.
  const other = tempHome(t)
  write(join(other, '.zshrc'), BLOCK)
  assert.deepEqual(
    userKovoCommand(ctxFor(other, { SHELL: '/bin/zsh', ZDOTDIR: join(other, 'zdot') }), [
      'setup',
      '--key-prompt',
    ]),
    ABSOLUTE,
  )
})

test('fish sources the conf.d snippet with fish syntax', t => {
  const home = tempHome(t)
  write(
    join(home, '.config', 'fish', 'conf.d', 'kovo.fish'),
    '# >>> kovo >>>\nfish_add_path -g "$HOME/.kovo/bin"\n# <<< kovo <<<\n',
  )
  assert.deepEqual(
    userKovoCommand(ctxFor(home, { SHELL: '/usr/local/bin/fish' }), ['setup', '--key-prompt']),
    {
      kind: 'reload',
      shell: 'fish',
      command: 'source ~/.config/fish/conf.d/kovo.fish; and kovo setup --key-prompt',
    },
  )
})

test('unknown, POSIX-only or unset SHELL keeps the absolute path', t => {
  const home = tempHome(t)
  write(join(home, '.bashrc'), BLOCK)
  const envs: Record<string, string>[] = [
    { SHELL: '/bin/sh' },
    { SHELL: '/bin/dash' },
    { SHELL: '/opt/nu' },
    {},
  ]
  for (const env of envs) {
    assert.deepEqual(userKovoCommand(ctxFor(home, env), ['setup', '--key-prompt']), ABSOLUTE)
  }
})

test('a missing rc file, one without the block, or an unterminated block keeps the absolute path', t => {
  const home = tempHome(t)
  const ctx = ctxFor(home, { SHELL: '/bin/bash' })
  assert.deepEqual(userKovoCommand(ctx, ['setup', '--key-prompt']), ABSOLUTE)
  write(join(home, '.bashrc'), 'export PATH="$HOME/.kovo/bin:$PATH"\n')
  assert.deepEqual(userKovoCommand(ctx, ['setup', '--key-prompt']), ABSOLUTE)
  write(join(home, '.bashrc'), '# >>> kovo >>>\nexport PATH="$HOME/.kovo/bin:$PATH"\n')
  assert.deepEqual(userKovoCommand(ctx, ['setup', '--key-prompt']), ABSOLUTE)
  write(join(home, '.config', 'fish', 'conf.d', 'other.fish'), BLOCK)
  assert.deepEqual(
    userKovoCommand(ctxFor(home, { SHELL: '/usr/bin/fish' }), ['setup', '--key-prompt']),
    ABSOLUTE,
  )
})

test('win32 always uses the PowerShell absolute path, even with a bash SHELL and block', t => {
  const home = tempHome(t)
  write(join(home, '.bashrc'), BLOCK)
  assert.deepEqual(
    userKovoCommand(ctxFor(home, { SHELL: '/usr/bin/bash' }, 'win32'), ['setup', '--key-prompt']),
    {
      kind: 'absolute',
      command: '& "$HOME\\.kovo\\bin\\kovo.cmd" setup --key-prompt',
    },
  )
})

test('the remote key-prompt line and steps carry the shell-fitted command', t => {
  const home = tempHome(t)
  write(join(home, '.zshrc'), BLOCK)
  const ctx = ctxFor(home, { SHELL: '/bin/zsh' })
  assert.equal(auth.keyPromptCommand(ctx), 'source ~/.zshrc && kovo setup --key-prompt')
  assert.ok(
    auth
      .remoteKeySteps(ctx)
      .includes('(not through the agent):\n  source ~/.zshrc && kovo setup --key-prompt\nIt asks'),
  )
})

test('shellQuote leaves plain words bare and single-quotes the rest', () => {
  assert.equal(shellQuote('dave@app-a.test'), 'dave@app-a.test')
  assert.equal(shellQuote("o'brien x"), "'o'\\''brien x'")
})
