/**
 * After the Windows restart the "Kovo setup" window offers the way back to the chat Kovo was installed from: what Kovo keeps of the
 * agent's environment, how each agent's chat is opened, and when Kovo only says how. Fakes and temp dirs only: no Windows, no
 * agent and no real home. PowerShell is not available here, so the window's script is read as text.
 */
import assert from 'node:assert/strict'
import { existsSync, readFileSync, renameSync, statSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { AGENTS, chatOf, validChat, wayBack } from '../packages/cli/src/agent-chat.mjs'
import { validateSetupState } from '../packages/cli/src/setup-state.mjs'
import { parkedWindows } from './helpers/cli-setup-harness.ts'

const ID = '0199a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b'
const SHOP = 'C:\\work\\shop'
const PROFILE = 'C:\\Users\\Ann'
const CLAUDE_EXE = `${PROFILE}\\.local\\bin\\claude.exe`
const CODEX_CMD = `${PROFILE}\\AppData\\Roaming\\npm\\codex.cmd`
const NOW = Date.parse('2026-12-28T10:00:00.000Z')
const SECRET = 'sk-ant-do-not-keep-this'

const claude = (entrypoint, program = CLAUDE_EXE) => ({
  CLAUDECODE: '1',
  CLAUDE_CODE_SESSION_ID: ID,
  CLAUDE_CODE_ENTRYPOINT: entrypoint,
  CLAUDE_CODE_EXECPATH: program,
  CLAUDE_CODE_MESSAGING_TOKEN: SECRET,
  ANTHROPIC_API_KEY: SECRET,
})
const inEditor = folder =>
  claude(
    'claude-vscode',
    `${PROFILE}\\${folder}\\extensions\\anthropic.claude-code-2.1.358-win32-x64\\resources\\native-binary\\claude.exe`,
  )
const codex = host => ({
  CODEX_THREAD_ID: ID,
  OPENAI_API_KEY: SECRET,
  ...(host === undefined ? {} : { CODEX_INTERNAL_ORIGINATOR_OVERRIDE: host }),
})
const saved = (folder, home = `${PROFILE}\\.claude`) =>
  `${home}\\projects\\${folder.replace(/[^a-zA-Z0-9]/g, '-')}\\${ID}.jsonl`

/** A computer with these files and folders; `links` lead somewhere else. */
function computer({ files = [], links = {}, ...rest } = {}) {
  const there = new Set([SHOP, PROFILE, CLAUDE_EXE, CODEX_CMD, saved(SHOP), ...files])
  return {
    appFolder: SHOP,
    profile: PROFILE,
    path: `C:\\Windows\\system32;${PROFILE}\\.local\\bin;${PROFILE}\\AppData\\Roaming\\npm`,
    running: true,
    realPath: path => links[path] ?? (there.has(path) ? path : null),
    ...rest,
  }
}
const back = (env, place = computer(), cwd = SHOP) => wayBack(chatOf(env, cwd, NOW), place)
const GO_ON = 'Kovo is running. Continue the Kovo setup.'
const terminal = (name, file, args, env = {}) => [
  {
    ask: `Press Enter to go back to your chat in ${name}. Or close this window.`,
    start: { kind: 'program', file, arguments: args, folder: SHOP, env },
  },
]
const tells = (way, tell) => assert.deepEqual([way.steps, way.tell], [[], tell])

// --- Each agent of the table ---

const editorSteps = scheme => [
  `${scheme}://file/C:/work/shop/`,
  `${scheme}://anthropic.claude-code/open?session=${ID}&prompt=Kovo%20is%20running.%20Continue%20the%20Kovo%20setup.`,
]
/** What each entry of the table does: its environment, then the exact program or links, or the words for the user. */
const WAYS = {
  'claude-terminal': way =>
    assert.deepEqual(way.steps, terminal('Claude Code', CLAUDE_EXE, ['--resume', ID, GO_ON])),
  'claude-vscode': way =>
    assert.deepEqual(
      way.steps.map(step => step.start.link),
      editorSteps('vscode'),
    ),
  'claude-cursor': way =>
    assert.deepEqual(
      way.steps.map(step => step.start.link),
      editorSteps('cursor'),
    ),
  'claude-desktop': way =>
    tells(way, 'Open the Claude app in C:\\work\\shop and write: continue the Kovo setup'),
  'codex-terminal': way =>
    assert.deepEqual(way.steps, terminal('Codex', CODEX_CMD, ['resume', ID, GO_ON])),
  'codex-app': way =>
    assert.deepEqual(
      way.steps.map(step => step.start),
      [{ kind: 'link', link: `codex://threads/${ID}` }],
    ),
  'codex-editor': way =>
    tells(way, 'Open Codex in your editor in C:\\work\\shop and write: continue the Kovo setup'),
  cursor: way => tells(way, 'Open Cursor in C:\\work\\shop and write: continue the Kovo setup'),
}
const ENVIRONMENTS = {
  'claude-terminal': claude('cli'),
  'claude-vscode': inEditor('.vscode'),
  'claude-cursor': inEditor('.cursor'),
  'claude-desktop': claude('claude-desktop'),
  'codex-terminal': codex(),
  'codex-app': codex('Codex Desktop'),
  'codex-editor': codex('codex_vscode'),
  cursor: { CURSOR_AGENT: '1' },
}

for (const [agent, check] of Object.entries(WAYS))
  test(`the chat of ${agent} is recognized and has its way back`, () => {
    const chat = chatOf(ENVIRONMENTS[agent], SHOP, NOW)
    assert.equal(chat.agent, agent)
    check(wayBack(chat, computer()))
  })

test('every entry of the table has a case here', () => {
  assert.deepEqual(AGENTS.map(entry => entry.agent).sort(), Object.keys(WAYS).sort())
})

test('an agent that is not in the table, or two at once, is told by its folder only', () => {
  const words = 'Open your coding agent in C:\\work\\shop and write: continue the Kovo setup'
  for (const env of [
    {},
    { AI_AGENT: 'new-agent_1' },
    claude('sdk-ts'),
    { ...claude('cli'), ...codex() },
  ]) {
    assert.equal(chatOf(env, SHOP, NOW).agent, 'other')
    tells(back(env), words)
  }
  const unknown = { ...chatOf({}, SHOP, NOW), agent: 'of-a-newer-kovo', id: ID }
  assert.ok(validChat(unknown))
  tells(wayBack(unknown, computer()), words)
})

// --- What comes from the environment ---

test('a hostile id opens nothing', () => {
  for (const id of [
    `${ID} & calc`,
    `${ID}"; calc; "`,
    '--dangerously-skip-permissions',
    `${ID}&prompt=x`,
    '..\\..\\x',
    `${ID}\n`,
  ]) {
    for (const env of [
      { ...claude('cli'), CLAUDE_CODE_SESSION_ID: id },
      { ...inEditor('.vscode'), CLAUDE_CODE_SESSION_ID: id },
      { ...codex(), CODEX_THREAD_ID: id },
      { ...codex('Codex Desktop'), CODEX_THREAD_ID: id },
    ]) {
      const chat = chatOf(env, SHOP, NOW)
      assert.equal(chat.id, null, id)
      const way = wayBack(chat, computer())
      assert.deepEqual(way.steps, [])
      assert.ok(!JSON.stringify(way).includes('calc'))
    }
  }
})

test('a hostile folder name is an argument of its own, is encoded in a link, or is not used at all', () => {
  const folder = "C:\\work\\a&calc 'x' $(calc) %PATH% #"
  const place = computer({ files: [folder, saved(folder)] })
  const [step] = back(claude('cli'), place, folder).steps
  assert.deepEqual([step.start.folder, step.start.arguments], [folder, ['--resume', ID, GO_ON]])
  const [open] = back(inEditor('.vscode'), place, folder).steps
  assert.equal(
    open.start.link,
    "vscode://file/C:/work/a%26calc%20'x'%20%24(calc)%20%25PATH%25%20%23/",
  )
  for (const bad of [
    '\\\\server\\share\\x',
    'work\\shop',
    'C:\\a"b',
    'C:\\a\u001b[2Jb',
    'C:\\a\u202eb',
    'C:\\work\\..\\x',
    '/etc',
  ]) {
    const way = back(claude('cli'), computer({ files: [bad] }), bad)
    tells(way, 'Open Claude Code and write: continue the Kovo setup')
  }
})

test('a program inside the app is never started, also not through a link into it', () => {
  const own = `${SHOP}\\node_modules\\.bin`
  const planted = [`${own}\\claude.exe`, `${own}\\codex.cmd`]
  const none = { files: planted, path: `${own};.;tools;${SHOP}` }
  const files = path => (planted.includes(path) || path === SHOP ? path : null)
  tells(
    back(claude('cli', planted[0]), computer({ ...none, realPath: files })),
    'Open Claude Code in C:\\work\\shop and write: continue the Kovo setup',
  )
  assert.deepEqual(back(codex(), computer({ ...none, realPath: files })).steps, [])
  // Also when the agent ran elsewhere and only the chosen app holds it.
  const elsewhere = computer({ ...none, files: [...planted, 'C:\\other'] })
  assert.deepEqual(back(codex(), elsewhere, 'C:\\other').steps, [])
  const link = computer({
    path: 'C:\\tools',
    links: { 'C:\\tools\\codex.exe': `${own}\\codex.exe` },
  })
  assert.deepEqual(back(codex(), link).steps, [])
  // The one outside is taken instead.
  const both = computer({ files: planted, path: `${own};${PROFILE}\\.local\\bin` })
  assert.equal(back(claude('cli', planted[0]), both).steps[0].start.file, CLAUDE_EXE)
})

test('an agent that ran in the folder of the user still has its program there', () => {
  const place = computer({ appFolder: SHOP, files: [saved(PROFILE)] })
  const [{ start }] = back(claude('cli'), place, PROFILE).steps
  assert.deepEqual([start.file, start.folder], [CLAUDE_EXE, PROFILE])
})

test('settings in a folder of their own go along, but not ones in the app', () => {
  const own = `${PROFILE}\\.claude-work`
  const env = { ...claude('cli'), CLAUDE_CONFIG_DIR: own }
  assert.deepEqual(back(env).steps[0].start.env, { CLAUDE_CONFIG_DIR: own })
  const codexHome = { ...codex(), CODEX_HOME: 'D:\\codex' }
  assert.deepEqual(back(codexHome).steps[0].start.env, { CODEX_HOME: 'D:\\codex' })
  assert.deepEqual(back({ ...codex(), CODEX_HOME: `${SHOP}\\.codex` }).steps, [])
  // Without its settings the agent would look for the chat in the wrong place.
  assert.equal(chatOf({ ...codex(), CODEX_HOME: 'relative' }, SHOP, NOW).id, null)
})

test('a program, a folder or a saved chat that is gone is told, not opened', () => {
  const only = (...there) =>
    computer({ realPath: path => (there.includes(path) ? path : null), path: '' })
  assert.deepEqual(back(claude('cli'), only(SHOP)).steps, [])
  assert.deepEqual(back(claude('cli'), only(CLAUDE_EXE)).steps, [])
  assert.deepEqual(back(codex(), only(SHOP)).steps, [])
  // An editor starts a new chat when it does not find the one of the link.
  assert.deepEqual(back(inEditor('.vscode'), only(SHOP)).steps, [])
  assert.deepEqual(back(inEditor('.windsurf')).steps, [])
})

test('an editor opens the folder that has the chat, not the one below it where the command ran', () => {
  const below = `${SHOP}\\packages\\web`
  const [open] = back(inEditor('.vscode'), computer({ files: [below] }), below).steps
  assert.equal(open.start.link, 'vscode://file/C:/work/shop/')
})

// --- The setup state and the window ---

const WINDOW = { env: { KOVO_SETUP_WINDOW: '1' } }
const FIRST = ['setup', '--json', '--skip-model-key', '--app-current']
const read = file => JSON.parse(readFileSync(file, 'utf8'))

/** Windows with a parked setup that an agent with `env` started in {@link SHOP}. */
async function parkedBy(t, env) {
  const h = parkedWindows(t)
  h.setup.realPath = computer().realPath
  const calls = h.cli
  const cli = (args, options = {}) =>
    calls(args, { cwd: SHOP, ...options })
  const parked = await cli(FIRST, { env })
  assert.equal(parked.code, 3, JSON.stringify(parked.data))
  return { ...h, cli, wayFile: join(h.home, 'run', 'back-to-chat.json') }
}

test('the state keeps the chat and no other variable of the environment', async t => {
  const env = {
    ...claude('cli'),
    CLAUDE_CONFIG_DIR: 'D:\\claude',
    PATH: 'C:\\private-path',
    SOME_TOKEN: SECRET,
    USERNAME: 'only-in-env',
  }
  const h = await parkedBy(t, env)
  const { restart } = read(h.stateFile)
  const { since, ...chat } = restart.chat
  assert.deepEqual(chat, {
    agent: 'claude-terminal',
    id: ID,
    folder: SHOP,
    program: CLAUDE_EXE,
    home: 'D:\\claude',
  })
  assert.ok(!Number.isNaN(Date.parse(since)))
  assert.deepEqual(Object.keys(restart).sort(), ['bootId', 'chat', 'choice'])
  const text = readFileSync(h.stateFile, 'utf8')
  for (const value of [SECRET, 'private-path', 'only-in-env', 'CLAUDE_CODE_', 'TOKEN'])
    assert.ok(!text.includes(value), value)
  assert.equal(statSync(h.stateFile).mode & 0o777, 0o600)
})

test('a newer call from another chat replaces the chat; a person at the terminal does not', async t => {
  const h = await parkedBy(t, claude('cli'))
  await h.cli(['setup', '--json'], { env: codex() })
  assert.equal(read(h.stateFile).restart.chat.agent, 'codex-terminal')
  await h.cli(['setup', '--restart-later'], { env: {} })
  assert.equal(read(h.stateFile).restart.chat.agent, 'codex-terminal')
  await h.cli(['setup', '--json'], { env: {} })
  assert.equal(read(h.stateFile).restart.chat.agent, 'other')
})

test('the window gets the way back, once, and an agent that calls again ends the offer', async t => {
  const h = await parkedBy(t, codex('Codex Desktop'))
  // The window from the Start menu before the restart: the chat is still open.
  await h.cli(['setup', '--resume'], WINDOW)
  assert.ok(!existsSync(h.wayFile))
  h.state.rebooted = true
  h.toasts.length = 0
  const done = await h.cli(['setup', '--resume'], WINDOW)
  assert.equal(done.code, 0, done.stderr)
  const way = read(h.wayFile)
  assert.equal(way.since, read(h.stateFile).restart.chat.since)
  assert.deepEqual(
    way.steps.map(step => step.start.link),
    [`codex://threads/${ID}`],
  )
  assert.equal(statSync(h.wayFile).mode & 0o777, 0o600)
  assert.deepEqual(h.toasts, [
    {
      title: 'Kovo is ready',
      body: 'Click here, or press Enter in the Kovo setup window, to go back to your chat.',
      url: `codex://threads/${ID}`,
    },
  ])
  // The window has opened the chat: a second window must not open it again.
  const opened = join(h.home, 'run', 'back-to-chat-opened.json')
  renameSync(h.wayFile, opened)
  await h.cli(['setup', '--resume'], WINDOW)
  tells(read(h.wayFile), way.tell)
  await h.cli(['setup', '--json'], { env: codex('Codex Desktop') })
  assert.equal(read(h.stateFile).restart.chat, undefined)
  assert.ok(!existsSync(h.wayFile) && !existsSync(opened))
})

test('a stop that needs the user keeps its message and still leaves the way back', async t => {
  const h = await parkedBy(t, { CURSOR_AGENT: '1' })
  h.state.rebooted = true
  h.setup.startStack = async () => assert.fail('no engine')
  await h.cli(['setup', '--resume'], WINDOW)
  assert.equal(h.toasts.at(-1).title, 'Kovo setup stopped')
  tells(
    read(h.wayFile),
    'Open Cursor in C:\\work\\shop and write: continue the Kovo setup',
  )
})

test('without an agent nothing is kept and the window offers nothing', async t => {
  const h = parkedWindows(t)
  h.setup.ask = async () => '2'
  await h.cli(['setup', '--skip-model-key', '--app-current'], { env: claude('cli') })
  assert.equal(read(h.stateFile).restart.chat, undefined)
  h.state.rebooted = true
  await h.cli(['setup', '--resume'], WINDOW)
  assert.ok(!existsSync(join(h.home, 'run', 'back-to-chat.json')))
})

test('a chat record with anything else in it is not a setup state', async t => {
  const h = await parkedBy(t, claude('cli'))
  const state = read(h.stateFile)
  assert.equal(validateSetupState(state), null)
  const { chat } = state.restart
  for (const bad of [
    { ...chat, token: SECRET },
    { ...chat, id: 'x y' },
    { ...chat, program: 'claude.exe' },
    { ...chat, folder: 'C:\\a"b' },
    null,
  ])
    assert.equal(
      validateSetupState({ ...state, restart: { ...state.restart, chat: bad } }),
      'invalid restart record',
    )
})

// --- The window's script ---

const script = readFileSync(
  join(import.meta.dirname, '../packages/cli/assets/windows/resume.ps1'),
  'utf8',
).replaceAll('\r\n', '\n')

test('the window opens nothing before Enter, and gives the chat to no command line', () => {
  const end = script.slice(script.indexOf('function Wait-End'), script.indexOf('# How setup ended'))
  assert.ok(end.indexOf('Wait-Enter $step.ask') < end.indexOf('Open-ChatStep $step.start'))
  assert.ok(end.indexOf('Move-Item') < end.indexOf('Open-ChatStep $step.start'))
  assert.equal(script.split('Start-Process').length, 3)
  const window = script.split('\n').find(line => line.includes('$window = @('))
  assert.doesNotMatch(window, /\$Start|\$step|\$wayBack/)
  // The agent runs with its arguments as they are, in the folder as it is written.
  assert.match(script, /^ {2}Set-Location -LiteralPath \$start\.folder -ErrorAction Stop$/m)
  assert.match(script, /^ {2}& \$start\.file @arguments$/m)
  assert.doesNotMatch(script, /Invoke-Expression|\biex\b|-EncodedCommand|cmd(\.exe)? \/c/)
})

test('what the window starts gets none of its own settings', () => {
  for (const name of ['KOVO_SETUP_WINDOW', 'KOVO_CONSOLE_CHECK_MARK', 'PSExecutionPolicyPreference'])
    assert.ok(script.includes(`'Env:${name}'`), name)
  assert.match(script, /^ {2}\$env:NoDefaultCurrentDirectoryInExePath = '1'$/m)
})

test('the guide says what the message that reopens the chat means', () => {
  const guide = readFileSync(
    join(import.meta.dirname, '../docs/llms-install/guide.md'),
    'utf8',
  )
  const step = guide.split('## Step 3')[1].split('## Step 4')[0]
  assert.ok(step.includes(`"${GO_ON}"`))
})
