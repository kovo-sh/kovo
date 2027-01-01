// `kovo setup` uses the OpenRouter key that is there already: from OPENROUTER_API_KEY (its own, or the one Windows keeps for the user)
// or from an earlier install without a question, and one that another tool saved only after a yes. A refused key is named, and the
// next one has its turn, down to the sign-in. Hermetic: the setup harness with temp homes, OpenRouter answered here, made-up keys.
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { basename, dirname, join } from 'node:path'
import test from 'node:test'
import { findModelKey, windowsUserKey } from '../packages/cli/src/found-model-key.mjs'
import { OPENROUTER_PLACE } from '../packages/cli/src/model-providers.mjs'
import { pendingKeyFile, runDir } from '../packages/cli/src/openrouter-signin.mjs'
import { loadSetupState, saveSetupState } from '../packages/cli/src/setup-state.mjs'
import { withCodeSignIn } from './helpers/code-sign-in.mjs'
import {
  harness,
  parkedWindows,
  serverHasKeyOf,
  signInUrl,
  waitingSignIn,
} from './helpers/cli-setup-harness.ts'

const ENV = 'sk-or-v1-made-up-environment-env1'
const USER = 'sk-or-v1-made-up-windows-user-usr2'
const TOOL = 'sk-or-v1-made-up-opencode-ocd3'
const APP = 'sk-or-v1-made-up-of-the-app-app4'
const ALL = [ENV, USER, TOOL, APP]

const FROM_ENV = 'Kovo uses the OpenRouter key from OPENROUTER_API_KEY (ends in …env1). '
const FROM_USER = 'Kovo uses the OpenRouter key from OPENROUTER_API_KEY (ends in …usr2). '
const FROM_TOOL = 'Kovo uses the OpenRouter key that OpenCode saved (ends in …ocd3). '
const FROM_KEPT = 'Kovo uses the OpenRouter key that an earlier install saved. '
const QUESTION =
  'Kovo found an OpenRouter key that OpenCode saved (ends in …ocd3). Use it for Kovo?'
const REFUSED_ENV =
  'OpenRouter refused the key from OPENROUTER_API_KEY (ends in …env1), so Kovo does not use it.'
const YES = 'kovo setup --json --found-key yes'
const NO = 'kovo setup --json --found-key no'
const entry = key => JSON.stringify({ openrouter: { type: 'api', key } })

/**
 * `h` with the keys of `there`, OpenRouter as `answers` says (`refused`, `empty`, else good), the keys the Kovo server got, and at the
 * end of the test: no output and no file but the kept key itself ever held a key.
 */
function withKeys(t, h, there = {}, answers = {}) {
  const printed = []
  const saved = []
  const checked = []
  const user = dirname(h.home)
  const authFile = join(there.xdg ?? join(user, '.local', 'share'), 'opencode', 'auth.json')
  if (there.tool !== undefined) {
    mkdirSync(dirname(authFile), { recursive: true })
    writeFileSync(authFile, there.tool)
  }
  h.setup.browserSignIn = waitingSignIn
  h.setup.prepareOpenRouter = undefined // The real one.
  h.setup.windowsUserKey = async (_ctx, variable) =>
    variable === 'OPENROUTER_API_KEY' ? (there.user ?? '') : ''
  h.setup.saveOpenRouter = async (_ctx, _conn, { key, source, credit }) => {
    saved.push(key)
    return { ...h.model, source, credit }
  }
  const request = async (url, { headers }) => {
    const key = headers.authorization.replace('Bearer ', '')
    checked.push(key)
    if (answers[key] === 'refused') return { status: 401, headers: {}, text: '{}' }
    const total = answers[key] === 'empty' ? 0 : 50
    const data = url.endsWith('/credits') ? { total_credits: total, total_usage: 0 } : {}
    return { status: 200, headers: {}, text: JSON.stringify({ data }) }
  }
  const run = async (args, overrides = {}) => {
    const out = await h.cli(args, {
      env: {
        ...(there.env === undefined ? {} : { OPENROUTER_API_KEY: there.env }),
        ...(there.xdg === undefined ? {} : { XDG_DATA_HOME: there.xdg }),
        ...there.more,
      },
      request,
      readTextFile: path => readFileSync(path, 'utf8'),
      ...overrides,
    })
    printed.push(out.stdout, out.stderr)
    return out
  }
  t.after(() => {
    const files = existsSync(h.home)
      ? readdirSync(h.home, { recursive: true, withFileTypes: true })
          .filter(file => file.isFile() && file.name !== basename(pendingKeyFile(h.home)))
          .map(file => readFileSync(join(file.parentPath, file.name), 'utf8'))
      : []
    for (const text of [...printed, ...files])
      for (const key of ALL) assert.ok(!text.includes(key), text)
  })
  const agent = (...more) => run(['setup', '--json', ...more])
  return { ...h, run, agent, saved, checked }
}

const commands = out => out.envelope.remediation.map(fix => fix.command)
/** Setup went past the key step, and asks for the app now. */
const wentOn = out => assert.equal(out.data.next.step, 'app', out.stdout)

/** The browser sign-in ended well: what its listener leaves. */
function signInFinished(h) {
  mkdirSync(runDir(h.home), { recursive: true })
  const { kind: _, ...profile } = h.model
  const listener = { kind: 'saved', pid: 2 ** 30, sink: 'save', profile }
  writeFileSync(join(runDir(h.home), 'openrouter-signin.json'), JSON.stringify(listener))
  serverHasKeyOf(h, profile)
  h.setup.browserSignIn = undefined // The real one, which takes it up.
}

for (const [name, platform, there, key, said] of [
  ['its own environment', 'linux', { env: ENV }, ENV, FROM_ENV],
  ['the variables Windows keeps for the user', 'win32', { user: USER }, USER, FROM_USER],
  [
    'all places at once',
    'win32',
    { env: ENV, user: USER, tool: entry(TOOL), kept: true },
    ENV,
    FROM_ENV,
  ],
])
  test(`a key from ${name} is used without a question, and setup says so`, async t => {
    const h = withKeys(t, harness(t, platform), there)
    if (there.kept)
      saveSetupState(h.home, {
        ...loadSetupState(h.home, 0),
        keptKey: { profileId: 'profile' },
      })
    const out = await h.agent()
    wentOn(out)
    assert.ok(out.data.message.startsWith(`${said}To sign in for another key: \`${NO}\`.`))
    assert.deepEqual(h.saved, [key])
  })

test('a key an earlier install kept comes before the one of another tool, and setup says so', async t => {
  const h = withKeys(t, harness(t), { tool: entry(TOOL) })
  saveSetupState(h.home, { ...loadSetupState(h.home, 0), keptKey: { profileId: 'profile' } })
  const profile = { id: 'profile', enabled: true, endpoint: 'https://openrouter.ai/api/v1' }
  h.setup.listSavedModels = async () => [profile]
  const out = await h.agent()
  wentOn(out)
  assert.ok(out.data.message.startsWith(FROM_KEPT), out.data.message)
  assert.deepEqual(h.saved, [])

  // The server does not have it any more: the other tool's is next.
  const gone = withKeys(t, harness(t), { tool: entry(TOOL) })
  saveSetupState(gone.home, { ...loadSetupState(gone.home, 0), keptKey: { profileId: 'profile' } })
  gone.setup.listSavedModels = async () => []
  assert.equal((await gone.agent()).data.message, QUESTION)
})

for (const [name, platform, xdg] of [
  ['Linux', 'linux', false],
  ['Windows', 'win32', false],
  ['a computer with XDG_DATA_HOME', 'linux', true],
])
  test(`a key OpenCode saved on ${name} is asked about, and only a yes uses it`, async t => {
    const base = harness(t, platform)
    const there = { tool: entry(TOOL), ...(xdg ? { xdg: join(dirname(base.home), 'data') } : {}) }
    const h = withKeys(t, base, there)
    const asked = await h.agent()
    assert.equal(asked.envelope.status, 'needs_human')
    assert.equal(asked.data.message, QUESTION)
    assert.deepEqual(commands(asked), [YES, NO])
    assert.deepEqual([h.saved, h.checked], [[], []], 'nothing is copied or sent before the answer')
    assert.ok(!existsSync(pendingKeyFile(h.home)))
    const used = await h.agent('--found-key', 'yes')
    wentOn(used)
    assert.ok(used.data.message.startsWith(FROM_TOOL), used.data.message)
    assert.deepEqual(h.saved, [TOOL])
  })

test('a no leads to the sign-in and is not asked again; a later yes still counts', async t => {
  const h = withKeys(t, harness(t), { tool: entry(TOOL) })
  await h.agent()
  for (const more of [['--found-key', 'no'], []]) {
    const out = await h.agent(...more)
    assert.equal(out.data.signInUrl, signInUrl)
    assert.doesNotMatch(out.data.message, /OpenCode/)
  }
  assert.deepEqual(h.saved, [])
  wentOn(await h.agent('--found-key', 'yes'))
  assert.deepEqual(h.saved, [TOOL])
})

test('a person at a terminal answers the question there', async t => {
  for (const [answer, saved] of [
    ['', [TOOL]],
    ['n', []],
  ]) {
    const h = withKeys(t, harness(t), { tool: entry(TOOL) })
    const asked = []
    const ask = async question => {
      asked.push(question)
      return asked.length === 1 ? answer : '1'
    }
    const out = await h.run(['setup'], { setup: { ask } })
    assert.equal(asked[0], `${QUESTION} [Y/n]\n> `)
    assert.deepEqual(h.saved, saved)
    const link = out.stderr.includes('Waiting for the OpenRouter sign-in.')
    assert.equal(link, answer === 'n', out.stderr)
  }
})

test('without any key setup offers the sign-in and says nothing of a key', async t => {
  const h = withKeys(t, harness(t, 'win32'))
  const out = await h.agent()
  assert.equal(out.data.signInUrl, signInUrl)
  assert.doesNotMatch(out.data.message, /ends in|refused/)
  assert.deepEqual(h.checked, [])
})

test('a refused key is named, once, and the next place or the sign-in has its turn', async t => {
  const h = withKeys(t, harness(t), { env: ENV }, { [ENV]: 'refused' })
  const out = await h.agent()
  assert.equal(out.envelope.status, 'needs_human')
  assert.ok(out.data.message.startsWith(REFUSED_ENV), out.data.message)
  assert.equal(out.data.signInUrl, signInUrl)
  const again = await h.agent()
  assert.ok(!again.data.message.includes(REFUSED_ENV))
  assert.deepEqual(h.checked, [ENV], 'OpenRouter is not asked about it again')

  const there = { env: ENV, user: USER, tool: entry(TOOL) }
  const next = withKeys(t, harness(t, 'win32'), there, { [ENV]: 'refused', [USER]: 'refused' })
  const asked = await next.agent()
  const both = `${REFUSED_ENV} ${REFUSED_ENV.replace('env1', 'usr2')} ${QUESTION}`
  assert.equal(asked.data.message, both)
  assert.deepEqual(commands(asked), [YES, NO])
})

test('a refused key of another tool leads to the sign-in, and over SSH to the link that shows a code', async t => {
  const h = withKeys(t, harness(t), { tool: entry(TOOL) }, { [TOOL]: 'refused' })
  await h.agent()
  const out = await h.agent('--found-key', 'yes')
  assert.match(
    out.data.message,
    /^OpenRouter refused the key that OpenCode saved \(ends in …ocd3\)/,
  )
  assert.equal(out.data.signInUrl, signInUrl)

  const more = { SSH_TTY: '/dev/pts/1' }
  const remote = withKeys(t, harness(t), { env: ENV, more }, { [ENV]: 'refused' })
  withCodeSignIn(t, remote)
  const line = await remote.agent('--full')
  assert.ok(line.data.message.startsWith(REFUSED_ENV), line.data.message)
  assert.ok(line.data.message.includes(line.data.signInUrl))
  assert.equal(commands(line)[0], 'kovo setup --json --signin-code <code>')
})

test('a value that is no key is named without asking OpenRouter', async t => {
  const h = withKeys(t, harness(t), { env: 'two words' })
  const out = await h.agent()
  assert.match(out.data.message, /^The value from OPENROUTER_API_KEY \(ends in …ords\) is not an/)
  assert.equal(out.data.signInUrl, signInUrl)
  assert.deepEqual(h.checked, [])
})

test('a key without credit is named with the way to another one, and setup goes on', async t => {
  const h = withKeys(t, harness(t), { env: ENV }, { [ENV]: 'empty' })
  const out = await h.agent()
  wentOn(out)
  const said =
    'OPENROUTER_API_KEY (ends in …env1), which has too little credit for a scan. To sign in for ' +
    `another key: \`${NO}\`.`
  assert.ok(out.data.message.includes(said), out.data.message)
  assert.equal(out.envelope.warnings[0].code, 'model_credit_low')
})

test('after a key that was there is saved, the command for another key signs in, and setup takes that one', async t => {
  const h = withKeys(t, harness(t), { env: ENV, tool: entry(TOOL) })
  wentOn(await h.agent())
  const link = await h.agent('--found-key', 'no')
  assert.equal(link.envelope.status, 'needs_human')
  assert.equal(link.data.signInUrl, signInUrl)
  assert.doesNotMatch(link.data.message, /OpenCode/)
  // Until then the key that is saved counts.
  wentOn(await h.agent())
  signInFinished(h)
  wentOn(await h.agent())
  const { model_key: step } = loadSetupState(h.home, 0).steps
  assert.equal(step.details.source, 'oauth')
  assert.deepEqual(h.saved, [ENV])
  // The same command once more changes nothing: the key is the one the user signed in for.
  h.setup.browserSignIn = async () => assert.fail('no second sign-in')
  wentOn(await h.agent('--found-key', 'no'))
})

test('`--model-key` takes neither a saved key that a typed one replaced, nor one the user declined', async t => {
  const h = withKeys(t, harness(t), { env: ENV }, { [ENV]: 'empty', [USER]: 'empty' })
  h.setup.testModel = async () => Promise.reject(new Error('No credit.'))
  wentOn(await h.agent())
  const promptKey = async () => ({ kind: 'key', key: USER })
  const typed = await h.run(['setup', '--key-prompt'], { setup: { promptKey } })
  assert.match(typed.stdout, /key saved/)
  assert.deepEqual(h.saved, [ENV, USER])
  assert.equal((await h.agent('--model-key')).data.signInUrl, signInUrl)
  assert.deepEqual(h.saved, [ENV, USER])

  const no = withKeys(t, harness(t), { env: ENV })
  await no.agent('--found-key', 'no')
  signInFinished(no)
  wentOn(await no.agent())
  wentOn(await no.agent('--model-key'))
  assert.deepEqual(no.saved, [])
})

test('after a key without credit, `--model-key` asks about the one of another tool, and a yes takes that one', async t => {
  const h = withKeys(t, harness(t), { env: ENV, tool: entry(TOOL) }, { [ENV]: 'empty' })
  h.setup.testModel = async () => Promise.reject(new Error('No credit.'))
  wentOn(await h.agent())
  assert.equal((await h.agent('--model-key')).data.message, QUESTION)
  for (const _ of ['yes', 'the same once more']) wentOn(await h.agent('--found-key', 'yes'))
  assert.deepEqual(h.saved, [ENV, TOOL])

  // The yes is about the key of the question: when that one is gone, it does not bring back one the user declined.
  const gone = withKeys(t, harness(t), { env: ENV, tool: entry(TOOL) }, { [ENV]: 'empty' })
  gone.setup.testModel = async () => Promise.reject(new Error('No credit.'))
  wentOn(await gone.agent())
  const other = { env: { OPENROUTER_API_KEY: USER } }
  await gone.run(['setup', '--json', '--found-key', 'no'], other)
  const state = loadSetupState(gone.home, 0)
  const askedKey = {
    provider: 'openrouter',
    from: 'that OpenCode saved',
    mark: 'of a key that is gone',
  }
  saveSetupState(gone.home, { ...state, askedKey })
  wentOn(await gone.run(['setup', '--json', '--found-key', 'yes'], other))
  assert.deepEqual(gone.saved, [ENV])
})

test('a finished sign-in is newer than a key that was there', async t => {
  const h = withKeys(t, harness(t), { env: ENV })
  signInFinished(h)
  wentOn(await h.agent())
  assert.deepEqual(h.saved, [])
})

test('a skipped key step takes a key that is there when the user wants to finish it', async t => {
  const h = withKeys(t, harness(t), { tool: entry(TOOL) })
  wentOn(await h.agent('--skip-model-key'))
  const asked = await h.agent('--model-key')
  assert.equal(asked.data.message, QUESTION)
  wentOn(await h.agent('--found-key', 'yes'))
  assert.deepEqual(h.saved, [TOOL])
})

test('before a Windows restart the same question comes with the restart, and the key is kept', async t => {
  const h = withKeys(t, parkedWindows(t), { tool: entry(TOOL) })
  const asked = await h.agent('--app-current')
  assert.ok(asked.data.message.startsWith(QUESTION), asked.data.message)
  assert.deepEqual(commands(asked).slice(0, 2), [YES, NO])
  assert.match(asked.data.message, /Windows needs to restart/)
  const kept = await h.agent('--found-key', 'yes')
  assert.equal(kept.data.modelKey.kind, 'received')
  assert.ok(kept.data.message.includes(FROM_TOOL), kept.data.message)
  assert.deepEqual(h.saved, [])
  h.state.rebooted = true
  await h.agent()
  assert.deepEqual(h.saved, [TOOL])
})

for (const when of ['before', 'after'])
  test(`a no ${when} the Windows restart removes a key that Kovo found, and not one the user typed`, async t => {
    const there = { env: ENV }
    const h = withKeys(t, parkedWindows(t), there)
    const kept = await h.agent('--app-current')
    assert.ok(kept.data.message.includes(NO), kept.data.message)
    assert.ok(existsSync(pendingKeyFile(h.home)))
    h.state.rebooted = when === 'after'
    const no = await h.agent('--found-key', 'no')
    assert.equal(no.data.signInUrl, signInUrl, no.stdout)
    assert.ok(!existsSync(pendingKeyFile(h.home)))
    h.state.rebooted = true
    assert.equal((await h.agent()).data.signInUrl, signInUrl)
    assert.deepEqual(h.saved, [])

    const own = withKeys(t, parkedWindows(t), {})
    await own.agent('--app-current')
    const promptKey = async () => ({ kind: 'key', key: USER })
    await own.run(['setup', '--key-prompt'], { setup: { promptKey } })
    own.state.rebooted = when === 'after'
    await own.agent('--found-key', 'no')
    own.state.rebooted = true
    await own.agent()
    assert.deepEqual(own.saved, [USER])
  })

test('a key in a .env of the app or of a repository is not read', async t => {
  const h = withKeys(t, harness(t))
  for (const dir of [h.repo, join(h.repo, '.kovo'), dirname(h.home)]) {
    mkdirSync(dir, { recursive: true })
    for (const name of ['.env', '.env.local'])
      writeFileSync(join(dir, name), `OPENROUTER_API_KEY=${APP}\n`)
  }
  const read = []
  const readTextFile = path => {
    read.push(basename(path))
    return readFileSync(path, 'utf8')
  }
  const out = await h.run(['setup', '--json', '--app-current'], { readTextFile })
  assert.equal(out.data.signInUrl, signInUrl, out.stdout)
  assert.ok(read.includes('auth.json'))
  assert.ok(!read.some(name => name.startsWith('.env')), read.join())
  assert.deepEqual(h.checked, [])
})

test('a file that cannot be read or has another shape holds no key', async () => {
  const look = {
    ...{ passed: [], kept: false, asks: true, chosen: false },
    ...{ place: OPENROUTER_PLACE, windowsUserKey: async () => '' },
  }
  const find = readTextFile =>
    findModelKey({ env: {}, homedir: '/nonexistent', platform: 'linux', readTextFile }, look)
  for (const text of [
    ...['', '{', `"${TOOL}"`, 'null', '[]', '{}', `{"openrouter":"${TOOL}"}`],
    ...['{"openrouter":null}', '{"openrouter":{"type":"api"}}'],
    ...['{"openrouter":{"type":"api","key":7}}', '{"openrouter":{"type":"api","key":" "}}'],
    ...[
      `{"openrouter":{"type":"oauth","key":"${TOOL}"}}`,
      `{"other":{"type":"api","key":"${TOOL}"}}`,
    ],
  ])
    assert.deepEqual(await find(() => text), { kind: 'none' }, text)
  const locked = () => {
    throw Object.assign(new Error('EACCES'), { code: 'EACCES' })
  }
  assert.deepEqual(await find(locked), { kind: 'none' })
  assert.equal((await find(() => entry(TOOL))).key, TOOL)
})

test('Windows is asked for the variable of the user, and a failed answer is no key', async () => {
  const answer = (code, stdout) => ({
    env: {},
    runner: async (command, args) => {
      assert.equal(command, 'powershell')
      assert.ok(args.includes('-NoProfile'))
      assert.match(args.at(-1), /GetEnvironmentVariable\('OPENROUTER_API_KEY', 'User'\)/)
      return { code, stdout, stderr: '' }
    },
  })
  const read = ctx => windowsUserKey(ctx, 'OPENROUTER_API_KEY')
  assert.equal(await read(answer(0, `${USER}\r\n`)), USER)
  assert.equal(await read(answer(0, '\r\n')), '')
  assert.equal(await read(answer(1, 'an error')), '')
})

test('--found-key takes yes or no, and no other option for the key beside it', async t => {
  const h = withKeys(t, harness(t))
  for (const more of [['maybe'], ['yes', '--skip-model-key'], ['no', '--key-prompt']])
    assert.equal((await h.agent('--found-key', ...more)).envelope.status, 'usage')
})
