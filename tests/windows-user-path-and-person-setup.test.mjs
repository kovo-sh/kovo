// @linux-only: one case needs PowerShell, which no Mac of the gate has
/**
 * Windows, for a person without a coding agent: the PATH of the user keeps every other entry byte for byte, and `kovo setup` typed
 * in a terminal names commands as people type them and goes on by itself where nobody has to do anything. Fakes and temp dirs only.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { publishJob } from '../packages/cli/src/background-job.mjs'
import { addToPath } from '../packages/cli/src/install-layout.mjs'
import { identityOf } from '../packages/cli/src/process-identity.mjs'
import {
  browserSignIn,
  pendingKeyFile,
  readSignInState,
  runDir,
} from '../packages/cli/src/openrouter-signin.mjs'
import { PERSON_WORDS } from '../packages/cli/src/person-words.mjs'
import { personFix, personText } from '../packages/cli/src/setup-person.mjs'
import { initialSetupState, saveSetupState } from '../packages/cli/src/setup-state.mjs'
import {
  addToUserPath,
  READ_USER_PATH,
  removeFromUserPath,
  WRITE_USER_PATH,
} from '../packages/cli/src/windows-user-path.mjs'
import {
  harness,
  parkedWindows,
  serverHasKeyOf,
  waitingSignIn,
} from './helpers/cli-setup-harness.ts'
import { userPathRegistry } from './helpers/windows-user-path.ts'

const ROOT = join(import.meta.dirname, '..')
const read = (...path) => readFileSync(join(ROOT, ...path), 'utf8').replaceAll('\r\n', '\n')

// ---- The PATH of the user

const PROFILE = 'C:\\Users\\zoe'
const BIN = `${PROFILE}\\.kovo\\bin`
const missing = { kind: 'missing', value: '' }

/** What is on the PATH before; `added`: with Kovo on it, the same when it is there already; `removed`: that one without Kovo. */
const PATHS = ['ExpandString', 'String'].flatMap(kind =>
  [
    ['%USERPROFILE%\\go\\bin;C:\\Tools;%NOT_SET%\\x'],
    ['C:\\Tools'],
    ['', BIN],
    ['C:\\Tools;'],
    [';C:\\Tools;;D:\\é\u0141 \ud800;'],
    [`C:\\A;${BIN.toUpperCase()}\;%USERPROFILE%\\b;`, null, 'C:\\A;%USERPROFILE%\\b;'],
    // Windows fills in a variable only in a REG_EXPAND_SZ: in the other kind this entry leads nowhere.
    kind === 'ExpandString'
      ? ['%USERPROFILE%\\.kovo\\bin;C:\\Tools', null, 'C:\\Tools']
      : ['%USERPROFILE%\\.kovo\\bin;C:\\Tools'],
  ].map(([value, added = `${BIN};${value}`, removed = value]) => ({
    before: { kind, value },
    added: { kind, value: added ?? value },
    removed: { kind, value: removed },
  })),
)
PATHS.push({
  before: missing,
  added: { kind: 'ExpandString', value: BIN },
  removed: { kind: 'ExpandString', value: '' },
})

const pathCtx = (runner, said = []) => ({
  platform: 'win32',
  env: { UserProfile: PROFILE },
  homedir: PROFILE,
  err: line => said.push(line),
  runner: async (...call) => runner(...call) ?? assert.fail('another command'),
})

test('Kovo goes on and off the user PATH, and every other entry stays byte for byte, with the kind of the value', async () => {
  for (const { before, added, removed } of PATHS) {
    const registry = userPathRegistry(before)
    const ctx = pathCtx(registry.run)
    const isThere = JSON.stringify(before) === JSON.stringify(added)
    assert.equal((await addToUserPath(ctx, BIN)).kind, isThere ? 'unchanged' : 'changed')
    assert.deepEqual(registry.path, added)
    assert.equal((await addToUserPath(ctx, BIN)).kind, 'unchanged')
    assert.equal(registry.writes, isThere ? 0 : 1, 'nothing is written without a change')
    assert.equal((await removeFromUserPath(ctx, BIN)).kind, 'changed')
    assert.deepEqual(registry.path, removed)
    assert.equal((await removeFromUserPath(ctx, BIN)).kind, 'unchanged')
  }
})

test('a user PATH that is no text, or that another program changes meanwhile, is left as it is', async () => {
  const binary = userPathRegistry({ kind: 'Binary', value: 'x' })
  const said = []
  assert.deepEqual(await addToPath(pathCtx(binary.run, said), 'dir'), [{ kind: 'windows_path' }])
  assert.match(said[0], /not text \(Binary\)/)
  assert.equal(binary.writes, 0)
  const busy = userPathRegistry({ kind: 'String', value: 'C:\\A' })
  const meddled = (command, args, options) => {
    if (args.at(-1) === WRITE_USER_PATH) busy.path = { kind: 'String', value: 'C:\\A;C:\\New' }
    return busy.run(command, args, options)
  }
  assert.equal((await addToUserPath(pathCtx(meddled), BIN)).kind, 'failed')
  assert.equal(busy.path.value, 'C:\\A;C:\\New')
})

test('an uninstall takes Kovo off the user PATH and keeps the variables in it', async t => {
  const h = harness(t, 'win32')
  mkdirSync(h.home, { recursive: true })
  const rest = '%USERPROFILE%\\go\\bin;C:\\Tools;'
  h.userPath.path = { kind: 'ExpandString', value: `${join(h.home, 'bin')};${rest}` }
  const runner = async cmd => ({ code: cmd === 'powershell' ? 0 : 1, stdout: '', stderr: '' })
  const out = await h.cli(['uninstall', '--json'], { runner })
  assert.equal(out.envelope.status, 'ok', out.stdout)
  assert.deepEqual(h.userPath.path, { kind: 'ExpandString', value: rest })
})

test('nothing that ships writes the user PATH through .NET, which fills in the variables', () => {
  const files = [
    'install/install.ps1',
    ...readdirSync(join(ROOT, 'packages/cli'), { recursive: true }).map(f => `packages/cli/${f}`),
  ].filter(file => /\.(mjs|ps1)$/.test(file) && !file.includes('node_modules'))
  assert.ok(files.length > 100)
  for (const file of files)
    assert.doesNotMatch(read(file), /SetEnvironmentVariable\(["']Path/i, file)
  assert.match(read('install/install.ps1'), /\n {4}if \(Add-UserPathEntry \$binDir\) \{/)
})

const POWERSHELL = ['powershell', 'pwsh'].find(
  program => spawnSync(program, ['-NoProfile', '-Command', 'exit 0']).status === 0,
)

/** The registry key of the scripts: it lives in a file, and never is the real one. */
const KEY = `
class StandIn { [string]$Kind; $Raw
  StandIn() { $file = Get-Content -Raw -Encoding UTF8 $env:KOVO_KEY | ConvertFrom-Json; $this.Kind = $file.kind
    if ($file.kind -ne 'missing') { $this.Raw = -join ([int[]]@($file.value) | ForEach-Object { [char]$_ }) } }
  [object] GetValue($name, $default, $options) { if ("$options" -ne 'DoNotExpandEnvironmentNames') { throw 'expands' }; return $this.Raw }
  [object] GetValueKind($name) { return $this.Kind }
  [void] SetValue($name, $value, $kind) {
    @{ kind = "$kind"; value = @(([string]$value).ToCharArray() | ForEach-Object { [int]$_ }) } | ConvertTo-Json -Compress | Set-Content -Encoding UTF8 $env:KOVO_KEY }
  [void] Close() {} }
$standIn = [StandIn]::new()
`
const REAL_KEY = /\[Microsoft\.Win32\.Registry\]::CurrentUser\.CreateSubKey\(["']Environment["']\)/

/** The script on the stand-in key. The news for the running programs is left out. */
function onStandIn(script) {
  const news =
    /\[Environment\]::SetEnvironmentVariable\(["']KOVO_PATH_CHANGED["'], \[NullString\]::Value, ["']User["']\)/
  assert.match(script, REAL_KEY)
  const text = script.replace(REAL_KEY, '$standIn').replace(news, '')
  assert.doesNotMatch(text, /Microsoft\.Win32\.Registry\]|["']User["']/)
  return `${KEY}${text}`
}

test(
  'the PowerShell of the installer and of the CLI does the same on a stand-in registry',
  { skip: POWERSHELL === undefined && 'no PowerShell on this computer' },
  async t => {
    const dir = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-user-path-')))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const file = join(dir, 'key.json')
    const save = ({ kind, value }) => {
      const units = Array.from({ length: value.length }, (_, i) => value.charCodeAt(i))
      writeFileSync(file, JSON.stringify({ kind, value: units }))
    }
    const saved = () => {
      const { kind, value } = JSON.parse(readFileSync(file, 'utf8').replace(/^\ufeff/, ''))
      return { kind, value: String.fromCharCode(...value) }
    }
    const run = (script, input) => {
      const env = { ...process.env, USERPROFILE: PROFILE, KOVO_KEY: file, KOVO_BIN: BIN }
      const args = ['-NoProfile', '-NonInteractive', '-Command', onStandIn(script)]
      const { status, stdout, stderr } = spawnSync(POWERSHELL, args, {
        ...{ env, input, encoding: 'utf8' },
      })
      return { code: status, stdout, stderr }
    }
    const ctx = pathCtx((_command, args, options) => run(args.at(-1), options.input))
    const ps1 = read('install/install.ps1')
    const from = ps1.indexOf('  function Add-UserPathEntry')
    const installer = `Set-StrictMode -Version 2.0; $ErrorActionPreference = 'Stop'\n${ps1.slice(from, ps1.indexOf('\n  }\n', from) + 5)}
      [void](Add-UserPathEntry $env:KOVO_BIN)`
    for (const { before, added, removed } of PATHS) {
      save(before)
      const installed = run(installer)
      assert.equal(installed.code, 0, installed.stderr)
      assert.deepEqual(saved(), added, 'install.ps1')
      save(before)
      assert.notEqual((await addToUserPath(ctx, BIN)).kind, 'failed')
      assert.deepEqual(saved(), added, READ_USER_PATH)
      assert.equal((await removeFromUserPath(ctx, BIN)).kind, 'changed')
      assert.deepEqual(saved(), removed)
    }
  },
)

// ---- `kovo setup` typed by a person

const WINDOW = { env: { KOVO_SETUP_WINDOW: '1' } }
const RUNNING = { step: 1, total: null, label: 'installing WSL' }

test('commands for agents become the ones people type', () => {
  for (const [agents, people] of [
    ['Run `kovo setup --json` again.', 'Run `kovo setup` again.'],
    ['or run kovo setup --json --model-key and', 'or run kovo setup --model-key and'],
    ['use `kovo setup --json --key-stdin`.', 'use `kovo setup --key-prompt`.'],
    ['`kovo setup --json --app-folder <path>`', '`kovo setup --app-folder <path>`'],
    ['Then `kovo lab boot --repo C:\\app --json`.', 'Then `kovo lab boot --repo C:\\app`.'],
    ['the app ran `npm view x --json`', 'the app ran `npm view x --json`'],
  ])
    assert.equal(personText(agents), people)
  assert.deepEqual(personFix({ text: 'Again', command: 'kovo setup --json --resume' }), {
    text: 'Again',
    command: 'kovo setup',
  })
  assert.equal(personFix({ text: 'Look', command: null }).command, null)
})

/** The text of a module, with strings that are written over several lines in one piece, and without comments. */
const spoken = file =>
  read(join('packages/cli/src', file))
    .replace(/^\s*\/?\*.*$|\/\/ .*$/gm, '')
    .replace(/\\(['"`])/g, '$1')
    .replace(/(['"`])\s*\+\s*(['"`])/g, '')

/**
 * Modules whose words reach a person through `personText`: all but the ones about runs, test accounts and live apps, which print
 * by themselves. Only `kovo persona` says what `lab-clerk-organizations.mjs` has.
 */
const spokenFiles = () =>
  readdirSync(join(import.meta.dirname, '../packages/cli/src'), { recursive: true })
    .map(String)
    .filter(file => file.endsWith('.mjs') && file !== 'person-words.mjs')
    .filter(
      file => !/^(?:cli|runs?|run-.*|live-.*|persona.*|lab-clerk-organizations)\.mjs$/.test(file),
    )

/** Only in \`data\`, which nobody sees without \`--json\`, or in the answer that only an agent gets. */
const ONLY_DATA = [
  'Ask the user whether to start the lab.',
  'Ask the user ${question}.',
  'Ask the user which folder Kovo should test.',
  'If the user has named an amount, pass it',
  'Ask the user how the lab should reach each vendor.',
  'Only if the user asks for the dashboard',
  'Only if the user asks for it',
  'The agent continues setup',
]

/** The end of `bin/install.mjs`, which a person and an agent both read: the line names whom it is for. */
const NAMES_ITS_READER = ['coding agents: go on with the guide ']

test('every sentence for an agent in setup and the lab has one for a person', () => {
  const speech =
    /\b(?:ask|tell|show) the user\b(?! (?:when|that has))|\bif the user\b|\bthe user (?:runs|types|wants|says|picks|picked|confirms|can|may|must|opens|ran|has done)\b|\bthe user's (?:own|choice|yes)\b|their own terminal|\bthe agent\b|\bagents:/gi
  let all = ''
  const left = []
  for (const file of spokenFiles()) {
    let text = spoken(file)
    all += text
    const known = [...PERSON_WORDS.map(([agent]) => agent), ...ONLY_DATA, ...NAMES_ITS_READER]
    for (const words of known) text = text.replaceAll(words, '')
    for (const { index } of text.matchAll(speech))
      left.push(`${file}: ${text.slice(Math.max(0, index - 60), index + 80)}`)
  }
  assert.deepEqual(left, [])
  for (const [agent, person] of PERSON_WORDS) {
    assert.ok(all.includes(agent), `no module says any more: ${agent}`)
    assert.equal(personText(personText(agent)), personText(agent), 'it is said once')
    assert.doesNotMatch(person, /the user|the agent|their own/)
  }
})

test('the end of setup asks about a commit once, with the new files: a person reads it, an agent has to ask', async t => {
  const h = harness(t)
  const git = async (_command, args) => {
    assert.ok(args.includes('--others'), args.join(' '))
    return { code: 0, stdout: '.kovo/lab.compose.yml\0.kovo/seed.sql\0', stderr: '' }
  }
  mkdirSync(join(h.repo, '.kovo'))
  mkdirSync(join(h.repo, '.git'))
  writeFileSync(join(h.repo, '.kovo', 'lab.json'), '{}\n')
  writeFileSync(join(h.repo, '.kovo', 'lab.compose.yml'), 'services: {}\n')
  h.setup.askLabVendors = async () => {}
  const FILES = 'Git does not know these lab files yet: .kovo/lab.compose.yml, .kovo/seed.sql. '
  const boot = await h.cli(['lab', 'boot', '--json'])
  assert.equal(boot.envelope.status, 'ok', boot.stdout)
  assert.doesNotMatch(boot.data.message, /commit/)
  const ready = args =>
    h.cli(['setup', '--app-current', '--skip-model-key', ...args], { runner: git })
  const first = await ready(['--json'])
  assert.equal(first.data.complete, true, first.stdout)
  assert.ok(
    first.data.message.includes(
      ` Ask the user (and never commit for them): "${FILES}Do you want to commit them, so that anyone can start the same lab? ` +
        'Secrets stay in `.kovo/.env`, which git ignores."',
    ),
  )
  const second = await ready(['--json'])
  assert.equal(second.data.complete, true)
  assert.doesNotMatch(second.data.message, /commit/)

  rmSync(h.home, { recursive: true })
  const person = await ready([])
  assert.equal(person.code, 0, person.stderr)
  assert.ok(
    person.stdout.includes(`${FILES}If you commit them, anyone can start the same lab. Secrets`),
    person.stdout,
  )
  assert.doesNotMatch(person.stdout, /sk the user|"/)
  assert.doesNotMatch((await ready([])).stdout, /commit/)
})

test('once the lab file is written, setup in a terminal asks whether to start the lab', async t => {
  const wrote = async (t, answer) => {
    const h = harness(t)
    const boot = h.setup.labBoot
    h.setup.labBoot = async () => ({ kind: 'lab_file_missing', path: '.kovo/lab.compose.yml' })
    h.setup.askLabVendors = async () => {}
    const first = await h.cli(['setup', '--app-current', '--skip-model-key'])
    assert.equal(first.code, 0, first.stderr)
    mkdirSync(join(h.repo, '.kovo'))
    writeFileSync(join(h.repo, '.kovo', 'lab.compose.yml'), 'services: {}\n')
    h.setup.labBoot = boot
    const asked = []
    h.setup.ask = async (question, onLeft) => {
      asked.push(question)
      return answer === null ? (onLeft(), '') : answer
    }
    return { h, asked, booted: () => h.calls.includes('lab_boot') }
  }
  for (const yes of ['', 'Y']) {
    const { h, asked, booted } = await wrote(t, yes)
    const out = await h.cli(['setup'])
    assert.equal(out.code, 0, out.stderr)
    assert.match(asked[0], /\(\.kovo\/lab\.compose\.yml\)\. Start the lab now\? \[Y\/n\]\n> $/)
    assert.equal(asked.length, 1)
    assert.ok(booted())
    assert.match(out.stdout, /Kovo is ready/)
    assert.doesNotMatch(out.stdout + out.stderr, /did not boot the lab/)
  }
  // Ctrl+C at the question is no yes, although Enter is one.
  for (const no of ['n', null]) {
    const { h, asked, booted } = await wrote(t, no)
    const out = await h.cli(['setup'])
    assert.equal(asked.length, 1)
    assert.ok(!booted())
    assert.match(out.stdout, /Setup did not boot the lab on its own/)
    assert.match(out.stdout, /\(kovo lab boot\)/)
    const { data } = await h.cli(['setup', '--json'])
    assert.equal(asked.length, 1, 'an agent is never asked here')
    assert.match(data.message, /Setup did not boot the lab on its own/)
  }
})

test('setup without an agent names no command for agents; with one it does', async t => {
  for (const platform of ['linux', 'win32']) {
    const h = harness(t, platform)
    const alone = await h.cli(['setup'], { setup: { browserSignIn: waitingSignIn } })
    assert.equal(alone.code, 0)
    assert.match(alone.stderr, /\(kovo setup\)/)
    assert.match(alone.stderr, /existing OpenRouter key instead \(kovo setup --key-prompt\)/)
    assert.match(alone.stderr, /\(kovo setup --skip-model-key\)/)
    assert.doesNotMatch(alone.stderr, /--json|coding agent/)
    assert.doesNotMatch((await h.cli(['status'])).stdout, /--json/)
    const agent = await h.cli(['setup', '--json'], { setup: { browserSignIn: waitingSignIn } })
    assert.equal(agent.envelope.remediation[0].command, 'kovo wait --json')
    const after = await h.cli(['setup'], { setup: { browserSignIn: waitingSignIn } })
    assert.match(
      after.stderr,
      /\(kovo setup --json\)/,
      'the setup state says that an agent is there',
    )
  }
})

test('a job that outlasts one call goes on in the terminal of a person, and is reported to an agent', async t => {
  const slow = () => {
    const h = harness(t, 'win32')
    const { spawnJob } = h.setup
    let clock = Date.now()
    let ends = null
    let polls = 0
    h.setup.spawnJob = (ctx, deps) => async (home, name, task, startedAt) => {
      if (name !== 'runtime') return spawnJob(ctx, deps)(home, name, task, startedAt)
      ends = () => spawnJob(ctx, deps)(home, name, task, startedAt)
      // As a real job records it: without one, this fast clock makes the job look older than a computer that just started.
      const identity = identityOf(process.pid)
      const owner = { schema: 'kovo.job/v1', pid: process.pid, identity, task, startedAt }
      publishJob(home, name, { ...owner, kind: 'running', progress: RUNNING })
      return process.pid
    }
    const time = {
      now: () => clock,
      // Ten minutes: more than one call waits.
      sleep: async () => {
        clock += 20_000
        polls += 1
        if (polls === 30) await ends()
        assert.ok(polls < 100, 'it waits for nothing')
      },
    }
    return { ...h, time, polls: () => polls }
  }
  const agent = slow()
  const reported = await agent.cli(['setup', '--json'], agent.time)
  assert.equal(reported.data.next.kind, 'running', reported.stdout)
  const person = slow()
  person.setup.ask = async () => '1'
  const done = await person.cli(['setup'], person.time)
  assert.equal(done.code, 0, done.stderr)
  assert.ok(person.polls() >= 30)
  assert.match(done.stdout, /Kovo is ready/)
  assert.doesNotMatch(`${done.stdout}${done.stderr}`, /again in about|--json/)
})

/** `h` with the real sign-in, whose listener is this process. `over`: how it ends once setup waits. */
function signIn(h, over) {
  let links = 0
  const publish = (home, state) => {
    mkdirSync(runDir(home), { recursive: true })
    writeFileSync(
      join(runDir(home), 'openrouter-signin.json'),
      JSON.stringify({ pid: process.pid, ...state }),
    )
  }
  h.setup.stopSignInListener = home =>
    rmSync(join(runDir(home), 'openrouter-signin.json'), { force: true })
  h.setup.browserSignIn = (ctx, home, options) => {
    const state = readSignInState(home)
    if (state?.kind === 'saved') return { kind: 'ready', ...state.profile, said: [] }
    return browserSignIn(ctx, home, {
      ...options,
      spawnListener: (_ctx, { sink, timeoutMs }) => {
        const url = `https://openrouter.ai/auth?link=${++links}`
        publish(home, { kind: 'waiting', sink, url, expiresAt: ctx.now() + timeoutMs })
        return process.pid
      },
    })
  }
  let sleeps = 0
  const sleep = async () => {
    assert.ok((sleeps += 1) < 100, 'it waits for nothing')
    publish(h.home, over())
  }
  return { sleep, links: () => links }
}

const { kind: _, ...profile } = {
  ...{ kind: 'ready', source: 'oauth', profileId: 'profile', profileName: 'OpenRouter' },
  ...{ model: 'deepseek/deepseek-v4.1-flash-1017', credit: { kind: 'ok', balanceUsd: 2 } },
}
/** The server has the key from then on, and not before. */
const signedIn = h => {
  const server = { setup: { listSavedModels: async () => [] } }
  h.setup.listSavedModels = () => server.setup.listSavedModels()
  return () => {
    serverHasKeyOf(server, profile)
    return { kind: 'saved', sink: 'save', profile }
  }
}
const linkEnded = () => ({
  ...{ kind: 'needs_human', sink: 'save', stage: 'link_ended', at: '2026-12-29T10:00:00.000Z' },
  ...{ reason: 'The sign-in link ended before it was used.', action: 'x', url: null },
})

test('setup waits for the browser sign-in of a person and goes on by itself', async t => {
  const h = harness(t)
  const { sleep, links } = signIn(h, signedIn(h))
  h.setup.ask = async () => '1'
  const out = await h.cli(['setup'], { sleep })
  assert.equal(out.code, 0, out.stderr)
  assert.match(out.stderr, /approve Kovo: https:\/\/openrouter\.ai\/auth\?link=1 /)
  assert.match(out.stderr, /Kovo waits for the sign-in and then goes on by itself\./)
  assert.match(out.stderr, /press Ctrl\+C and run its command\./)
  assert.doesNotMatch(out.stderr, /Check again after the browser sign-in|--json/)
  assert.equal(links(), 1)
  assert.deepEqual(h.calls, ['preflight', 'runtime', 'ensure_running', 'start', 'app', 'lab_boot'])
})

test('a link nobody used ends the wait; an agent never waits', async t => {
  const h = harness(t)
  const { sleep, links } = signIn(h, linkEnded)
  const out = await h.cli(['setup'], { sleep })
  assert.equal(out.code, 0)
  assert.match(out.stderr, /That sign-in link has ended\. Run `kovo setup` for a fresh one\./)
  assert.equal(links(), 1, 'no fresh link for nobody')
  const other = harness(t)
  signIn(other, linkEnded)
  const agent = await other.cli(['setup', '--json'], { sleep: () => assert.fail('it waited') })
  assert.equal(agent.envelope.status, 'needs_human')
})

test('a wait uses the key of another terminal, and the options of the first call count once', async t => {
  const h = harness(t)
  signIn(h, linkEnded)
  h.setup.ask = async () => assert.fail('the app was named')
  const sleep = async () => {
    const key = { key: 'sk-or-v1-from-another-terminal', source: 'stdin', credit: { kind: 'ok' } }
    writeFileSync(pendingKeyFile(h.home), JSON.stringify(key), { mode: 0o600 })
  }
  const out = await h.cli(['setup', '--reset', '--app-current'], { sleep })
  assert.equal(out.code, 0, out.stderr)
  assert.equal(h.calls.filter(call => call === 'preflight').length, 1, 'one reset')
})

test('after the restart the window waits for a person too, and says what they do next', async t => {
  const h = parkedWindows(t)
  h.setup.ask = async () => '2'
  await h.cli(['setup', '--app-current'], { setup: { browserSignIn: waitingSignIn } })
  h.state.rebooted = true
  h.toasts.length = 0
  h.setup.labBoot = async () => ({ kind: 'lab_file_missing', path: 'lab.compose.yml' })
  const { sleep } = signIn(h, signedIn(h))
  const out = await h.cli(['setup', '--resume'], { ...WINDOW, sleep })
  assert.equal(out.code, 0, out.stderr)
  assert.match(
    out.stderr.replace(/\s+/g, ' '),
    /close this window and run its command in a terminal/,
  )
  assert.doesNotMatch(`${out.stdout}${out.stderr}`, /--json|coding agent/)
  assert.deepEqual(
    h.toasts.map(({ title }) => title),
    ['Kovo setup needs you', 'Kovo is running'],
  )
  assert.equal(h.toasts[1].body, 'The Kovo setup window shows what to do next.')
})

test('the last words of the window go by the setup state', () => {
  const script = read('packages/cli/assets/windows/resume.ps1')
  assert.match(
    script,
    /\n\$alone = \$null -ne \$after -and \[string\]\$after\.driver\.kind -eq 'human'\n/,
  )
  for (const words of script.match(/^.*(?:coding agent|kovo setup --json).*$/gm))
    if (!words.startsWith('#'))
      assert.match(words, /if \(\$alone\) \{ '[^']*run: kovo setup' \} else \{/)
})
