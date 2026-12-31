/**
 * Windows repo import and clone, and the project `kovo persona` acts on (hermetic: a fake Windows runner, real git on
 * temp repos, a 127.0.0.1 server; no WSL, Docker, network or real home):
 *   - Windows system programs run by full path, never whatever PATH (Git Bash) puts first;
 *   - a GitHub clone keeps the repository's line endings; a picked folder with CRLF scripts gets a warning and its fix;
 *   - executable bits git records are set again on the sandbox copy;
 *   - persona commands outside the repo use the app setup chose, like `kovo lab boot`.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import * as fsp from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { resolveChoice } from '../packages/cli/src/app-pick.mjs'
import { labProjectName } from '../packages/cli/src/lab-boot.mjs'
import { cmdPersonaList, cmdPersonaTest } from '../packages/cli/src/persona.mjs'
import { personaLab, personaProject } from '../packages/cli/src/persona-context.mjs'
import * as windows from '../packages/cli/src/runtime/windows.mjs'
import { initialSetupState, saveSetupState, SETUP_STEPS } from '../packages/cli/src/setup-state.mjs'
import { createContext, defaultRunner } from '../packages/cli/src/util.mjs'
import { windowsExe } from '../packages/cli/src/windows-exe.mjs'
import * as wire from '../packages/cli/src/wire.mjs'
import { harness } from './helpers/cli-setup-harness.ts'
import { listenDisposable } from './helpers/disposable.ts'

const PROJECT = '11111111-1111-4111-8111-111111111111'
const OTHER = '22222222-2222-4222-8222-222222222222'
const SCRIPT = '#!/bin/sh\necho hi\n'
const CRLF_SCRIPT = SCRIPT.replaceAll('\n', '\r\n')

function tempDir(t, name) {
  const dir = mkdtempSync(join(tmpdir(), `kovo-${name}-`))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** The environment of a user whose global git config converts line endings, as Git for Windows sets it up. */
function convertingGitEnv(t) {
  const config = join(tempDir(t, 'gitconfig'), 'config')
  writeFileSync(config, '[core]\n\tautocrlf = true\n[user]\n\tname = t\n\temail = t@example.test\n')
  return { PATH: process.env.PATH, GIT_CONFIG_GLOBAL: config, GIT_CONFIG_NOSYSTEM: '1' }
}

/** Commit `files` (name -> content; `bin/` ones as 100755) with the bytes given. */
function commitRepo(env, repo, files) {
  const git = (...args) => execFileSync('git', ['-C', repo, ...args], { env, encoding: 'utf8' })
  mkdirSync(repo, { recursive: true })
  git('init', '-q')
  for (const [name, content] of Object.entries(files)) {
    mkdirSync(join(repo, name, '..'), { recursive: true })
    writeFileSync(join(repo, name), content)
    if (name.startsWith('bin/')) chmodSync(join(repo, name), 0o755)
  }
  git('-c', 'core.autocrlf=false', 'add', '.')
  git('commit', '-qm', 'init')
  return git
}

// --- Windows system programs ---

test('Windows system programs resolve to System32; other commands and platforms are unchanged', () => {
  const win = { platform: 'win32', env: { SystemRoot: 'C:\\Windows' } }
  assert.equal(windowsExe('tar.exe', win), 'C:\\Windows\\System32\\tar.exe')
  assert.equal(windowsExe('wsl', win), 'C:\\Windows\\System32\\wsl.exe')
  const powershell = 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe'
  assert.equal(windowsExe('powershell', win), powershell)
  // Git Bash exports the variable in capitals.
  assert.equal(
    windowsExe('powershell.exe', { platform: 'win32', env: { SYSTEMROOT: 'C:\\Windows' } }),
    powershell,
  )
  assert.equal(windowsExe('docker', win), 'docker')
  assert.equal(windowsExe('git', win), 'git')
  assert.equal(windowsExe('tar', { platform: 'win32', env: {} }), 'tar')
  assert.equal(windowsExe('tar', { platform: 'linux', env: { SystemRoot: 'C:\\Windows' } }), 'tar')
})

test('the CLI runner starts the System32 tar on Windows, not the first tar on PATH', async t => {
  const platform = Object.getOwnPropertyDescriptor(process, 'platform')
  const root = process.env.SystemRoot
  t.after(() => {
    Object.defineProperty(process, 'platform', platform)
    if (root === undefined) delete process.env.SystemRoot
    else process.env.SystemRoot = root
  })
  process.env.SystemRoot = 'C:\\KovoTestWindows'
  Object.defineProperty(process, 'platform', { ...platform, value: 'win32' })
  const ran = await defaultRunner('tar.exe', ['--version'])
  assert.equal(ran.code, 127)
  assert.ok(ran.stderr.includes('C:\\KovoTestWindows\\System32\\tar.exe'), ran.stderr)
})

// --- Clone and line endings ---

test('a GitHub pick keeps the repository bytes although the user converts line endings', async t => {
  const env = convertingGitEnv(t)
  const origin = join(tempDir(t, 'origin'), 'app-a')
  commitRepo(env, origin, {
    'bin/run': SCRIPT,
    'auto.sh': SCRIPT,
    '.gitattributes': 'auto.sh text=auto\n',
  })
  const home = tempDir(t, 'home')
  const runner = (cmd, args, opts) =>
    defaultRunner(
      cmd,
      args.map(a => (a === 'https://github.com/acme/app-a.git' ? `file://${origin}` : a)),
      opts,
    )
  const ctx = { env, homedir: home, cwd: home, runner }
  const got = await resolveChoice(ctx, { kind: 'github', url: 'https://github.com/acme/app-a' })
  assert.equal(got.kind, 'resolved', JSON.stringify(got))
  for (const file of ['bin/run', 'auto.sh'])
    assert.equal(readFileSync(join(got.app.path, file), 'utf8'), SCRIPT)
  // The options stay with the checkout: a later checkout there does not convert either.
  const git = (...args) =>
    execFileSync('git', ['-C', got.app.path, ...args], { env, encoding: 'utf8' })
  rmSync(join(got.app.path, 'bin/run'))
  git('checkout', '--', 'bin/run')
  assert.equal(readFileSync(join(got.app.path, 'bin/run'), 'utf8'), SCRIPT)
})

test('setup warns about CRLF scripts in a picked folder, and the fix it names restores them', async t => {
  const h = harness(t)
  const env = convertingGitEnv(t)
  const git = commitRepo(env, h.repo, {
    'bin/run': SCRIPT,
    "bin/it's here": SCRIPT,
    'bin/lf': SCRIPT,
    'bin/committed-crlf': CRLF_SCRIPT,
    'notes.txt': 'a\nb\n',
    'win.sh': SCRIPT,
    '.gitattributes': 'win.sh text eol=crlf\n',
  })
  for (const name of ['bin/run', "bin/it's here", 'win.sh'])
    writeFileSync(join(h.repo, name), CRLF_SCRIPT)
  writeFileSync(join(h.repo, 'notes.txt'), 'a\r\nb\r\n')
  git('add', '.')
  const options = { env, runner: defaultRunner, setup: { crlfScripts: undefined } }
  const out = await h.cli(['setup', '--json', '--app-current'], options)
  const warning = out.envelope.warnings.find(w => w.code === 'crlf_scripts')
  assert.match(warning?.message ?? '', /^2 script\(s\)/, out.stdout)
  const fix = out.envelope.remediation.find(r => r.message.includes('committed line endings'))
  assert.ok(fix, out.stdout)
  execFileSync('sh', ['-c', fix.message.slice(fix.message.indexOf('git -C'))], { env })
  assert.equal(readFileSync(join(h.repo, 'bin/run'), 'utf8'), SCRIPT)
  assert.equal(readFileSync(join(h.repo, "bin/it's here"), 'utf8'), SCRIPT)
  assert.equal(readFileSync(join(h.repo, 'win.sh'), 'utf8'), CRLF_SCRIPT)
  assert.equal(git('status', '--short', '--', 'bin'), '')
})

test('setup says nothing about line endings for an app without CRLF scripts', async t => {
  const h = harness(t)
  const env = convertingGitEnv(t)
  commitRepo(env, h.repo, { 'bin/run': SCRIPT })
  const options = { env, runner: defaultRunner, setup: { crlfScripts: undefined } }
  const out = await h.cli(['setup', '--json', '--app-current'], options)
  assert.deepEqual(
    out.envelope.warnings.filter(w => w.code === 'crlf_scripts'),
    [],
  )
  assert.ok(!out.stdout.includes('line endings'))
})

// --- Import into the kovo distro ---

const MERGE = { image: 'kovo:test', mode: 'merge' }
/** A Windows host whose kovo distro is up; `git` answers `ls-files -s -z` and `chmod` is the exit code of xargs. */
function distroHost(t, { git, chmod = 0 }) {
  const calls = []
  const user = tempDir(t, 'win-import')
  const exec = async (cmd, args, opts) => {
    calls.push({ cmd, args, input: opts?.input })
    if (cmd === 'git') return git
    return { code: args.includes('xargs') ? chmod : 0, stdout: '', stderr: '' }
  }
  const ctx = { exec, fs: fsp, homedir: () => user, log: () => {}, sleep: async () => {} }
  return { ctx, calls, execBits: () => calls.filter(c => c.args.includes('xargs')) }
}
const listing = {
  code: 0,
  stderr: '',
  stdout: [
    '100755 aaaa 0\tbin/run',
    '100644 bbbb 0\tREADME.md',
    "100755 cccc 0\tbin/it's $(id)",
    '120000 dddd 0\tlink',
    '',
  ].join('\0'),
}

test('the import sets the executable bits git records on the sandbox copy, after unpacking', async t => {
  const host = distroHost(t, { git: listing })
  const got = await windows.importRepo(host.ctx, 'C:\\Users\\a\\repo', MERGE)
  assert.equal(got.kind, 'imported')
  const [set] = host.execBits()
  // On the unpacked files, before they are merged into the copy the lab runs on.
  const at = flag => host.calls.findIndex(c => c.args.includes(flag))
  assert.ok(at('-xf') < host.calls.indexOf(set) && host.calls.indexOf(set) < at('docker'))
  const next = host.calls[at('-xf')].args.at(-1)
  assert.ok(host.calls[at('docker')].args.includes(`${next}:/kovo-next:ro`))
  assert.ok(host.calls[at('docker')].args.includes(`${got.distroPath}:/kovo-copy`))
  assert.equal(set.input, `${next}/bin/run\0${next}/bin/it's $(id)\0`)

  // The real script, on real files: awkward names work, a missing file is skipped, a symlink is not followed.
  const dir = tempDir(t, 'chmod')
  const files = ['plain', "it's $(id) *", 'target']
  for (const name of files) writeFileSync(join(dir, name), '', { mode: 0o644 })
  await fsp.symlink('target', join(dir, 'link'))
  const argv = set.args.slice(set.args.indexOf('--exec') + 1)
  const input = ['plain', "it's $(id) *", 'gone', 'link']
    .map(name => `${join(dir, name)}\0`)
    .join('')
  execFileSync(argv[0], argv.slice(1), { input })
  assert.deepEqual(
    files.map(name => statSync(join(dir, name)).mode & 0o111),
    [0o111, 0o111, 0],
  )
})

test('a folder without git modes imports as is; a failed chmod blocks with its reason', async t => {
  const plain = distroHost(t, { git: { code: 128, stdout: '', stderr: 'not a git repository' } })
  assert.equal((await windows.importRepo(plain.ctx, 'C:\\Users\\a\\repo', MERGE)).kind, 'imported')
  assert.deepEqual(plain.execBits(), [])
  const broken = distroHost(t, { git: listing, chmod: 123 })
  const got = await windows.importRepo(broken.ctx, 'C:\\Users\\a\\repo', MERGE)
  assert.equal(got.kind, 'blocked')
  assert.match(got.reason, /executable files.*123/)
})

// --- The project persona commands act on ---

/** A Kovo home where setup finished with `app`, whose lab step registered `projectId`. */
function setupHome(t, app, projectId) {
  const home = join(tempDir(t, 'home'), '.kovo')
  const at = new Date(0).toISOString()
  const state = initialSetupState(0)
  const steps = Object.fromEntries(
    SETUP_STEPS.map(step => [step, { status: 'done', at, details: {} }]),
  )
  steps.lab_boot.details = { projectId }
  saveSetupState(home, { ...state, app, steps })
  return home
}
function labRecord(home, repo, projectId) {
  mkdirSync(join(home, 'labs'), { recursive: true })
  writeFileSync(
    join(home, 'labs', `${labProjectName(repo)}.json`),
    JSON.stringify({ projectId, origin: 'http://web:3000' }),
  )
}
const contextIn = (home, cwd, over = {}) =>
  createContext({ env: {}, homedir: join(home, '..'), cwd, ...over })

test('persona commands outside the repo use the app setup chose; the current folder and --project still win', async t => {
  const repo = tempDir(t, 'repo')
  const elsewhere = tempDir(t, 'elsewhere')
  const home = setupHome(t, { kind: 'repo', path: repo }, PROJECT)
  const flags = { dir: home }
  const outside = contextIn(home, elsewhere)
  const chosen = await personaProject(outside, flags)
  assert.deepEqual(chosen, { projectId: PROJECT, source: 'lab' })
  assert.deepEqual(await personaLab(outside, home, chosen), { repo, name: labProjectName(repo) })

  assert.equal((await personaProject(outside, { ...flags, project: OTHER })).projectId, OTHER)
  assert.equal(await personaLab(outside, home, { projectId: OTHER, source: 'flag' }), null)

  labRecord(home, elsewhere, OTHER)
  mkdirSync(join(elsewhere, 'src'))
  assert.equal(
    (await personaProject(contextIn(home, join(elsewhere, 'src')), flags)).projectId,
    OTHER,
  )
})

test('a running URL chosen in setup is found too, and has no lab', async t => {
  const home = setupHome(t, { kind: 'url', url: 'http://127.0.0.1:3000' }, PROJECT)
  const ctx = contextIn(home, tempDir(t, 'elsewhere'))
  const project = await personaProject(ctx, { dir: home })
  assert.deepEqual(project, { projectId: PROJECT, source: 'running_url' })
  assert.equal(await personaLab(ctx, home, project), null)
})

test('without any project the advice lists the known projects instead of booting a lab', async t => {
  const home = join(tempDir(t, 'home'), '.kovo')
  let stdout = ''
  const ctx = contextIn(home, tempDir(t, 'elsewhere'), { stdout: text => (stdout += text) })
  assert.equal(await cmdPersonaList(ctx, { dir: home, json: true }, []), 8)
  assert.ok(!existsSync(home))
  assert.ok(stdout.includes('kovo runs list --json'))
  assert.ok(!stdout.includes('kovo lab boot'), stdout)
})

// --- Inconclusive sign-in ---

test('an inconclusive login account names token accounts; a cookie account does not', async t => {
  const names = new Map(Object.keys(wire.SERVER_FNS).map(name => [wire.serverFnId(name), name]))
  const persona = (handle, authKind) => ({
    id: `id-${handle}`,
    handle,
    roleLabel: handle,
    tenantRef: null,
    privilege: 'member',
    authKind,
    loginConfig:
      authKind === 'login' ? { adapter: 'browser_session', email: `${handle}@app-a.test` } : null,
    originAllowlist: ['http://web:3000'],
    signInCheck: null,
  })
  const personas = [persona('ada', 'login'), persona('bob', 'cookie')]
  const { port } = await listenDisposable(
    t,
    (req, res) => {
      req.resume().on('end', () => {
        const name = names.get(new URL(req.url, 'http://x').pathname.split('/').at(-1))
        const result =
          name === 'testPersonaAuthAction'
            ? {
                outcome: 'inconclusive',
                origin: 'http://web:3000',
                path: '/',
                status: 200,
                signIn: null,
              }
            : { personas }
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(JSON.stringify(wire.encodePayload({ result }).t))
      })
    },
    { host: '127.0.0.1' },
  )
  const home = tempDir(t, 'inconclusive')
  const run = async handle => {
    let stdout = ''
    const ctx = createContext({
      env: {},
      homedir: home,
      cwd: home,
      stdout: text => (stdout += text),
      stderr: () => {},
    })
    const flags = {
      dir: home,
      url: `http://127.0.0.1:${port}`,
      token: 'a'.repeat(64),
      project: PROJECT,
      json: true,
    }
    assert.equal(await cmdPersonaTest(ctx, flags, [handle]), 7, stdout)
    return stdout
  }
  const login = await run('ada')
  assert.match(login, /API does not read the browser session, a token account works/)
  assert.match(
    login,
    /Token accounts for an API that ignores cookies.*`kovo guide test-accounts-more`/,
  )
  assert.match(login, /--verify-path/)
  assert.doesNotMatch(await run('bob'), /token account/i)
})
