/**
 * Every command that reads stdin or takes injected input gets it through the CLI's own dispatch, never a direct call:
 *   - real `bin/kovo.mjs` processes with piped stdin for `persona test --verify-body -`, `persona add --secret-stdin`
 *     and `mcp`, and `runCli` for the injected readers and for `setup` and `lab vendor`;
 *   - a help scan that fails when a new stdin or prompt flag has no case here.
 * Also what Kovo says next to such input: a placeholder passed back, a pending Windows restart, a quiet image build.
 * Fakes, temp homes and a loopback server only.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { Readable } from 'node:stream'
import test from 'node:test'
import { runCli } from '../packages/cli/src/cli.mjs'
import { buildProgress } from '../packages/cli/src/lab-build-progress.mjs'
import { kovoCommand, userShellQuote } from '../packages/cli/src/user-command.mjs'
import * as wire from '../packages/cli/src/wire.mjs'
import { harness, parkedWindows } from './helpers/cli-setup-harness.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const BIN = join(import.meta.dirname, '..', 'packages', 'cli', 'bin', 'kovo.mjs')
const TOKEN = 'b'.repeat(64)
const PROJECT_ID = '11111111-1111-4111-8111-111111111111'
const PERSONA_ID = '66666666-6666-4666-8666-666666666666'
const ORIGIN = 'http://web:3000'
const SECRET = 'lab-password-not-real'
const KEY = 'sk-or-v1-not-a-real-key'
const JSON_BODY = '{"query":"{ me { id } }"}'

const persona = {
  id: PERSONA_ID,
  projectId: PROJECT_ID,
  handle: 'carol',
  roleLabel: 'member',
  tenantRef: 'org-a',
  privilege: null,
  originAllowlist: [ORIGIN],
  authKind: 'login',
  headerName: null,
  loginConfig: { adapter: 'browser_session', email: 'carol@app-a.test' },
  canaryMarkers: [],
  createdAt: 1,
}

/** A temp home and a loopback Kovo server that records each call. */
async function fakeKovo(t) {
  const home = mkdtempSync(join(tmpdir(), 'kovo-stdin-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const handlers = {
    projectData: () => ({ assets: [{ origin: ORIGIN, thirdParty: false }], personas: [persona] }),
    registerPersona: data => ({ id: PERSONA_ID, handle: data.handle }),
    testPersonaAuthAction: () => ({
      ok: true,
      outcome: 'ok',
      origin: ORIGIN,
      path: '/api/graphql',
      status: 200,
      authHint: null,
    }),
  }
  const byId = new Map(Object.keys(wire.SERVER_FNS).map(name => [wire.serverFnId(name), name]))
  const calls = []
  const server = createServer(async (req, res) => {
    const chunks = []
    for await (const chunk of req) chunks.push(chunk)
    const url = new URL(req.url, 'http://x')
    const name = byId.get(url.pathname.split('/').pop())
    if (!handlers[name]) return res.writeHead(404).end('{}')
    const raw =
      req.method === 'GET' ? url.searchParams.get('payload') : String(Buffer.concat(chunks))
    const { data } = wire.decodePayload(JSON.parse(raw ?? 'null'))
    calls.push({ name, data })
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(JSON.stringify(wire.encodePayload({ result: handlers[name](data) }).t))
  })
  await new Promise(done => server.listen(0, '127.0.0.1', done))
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  const conn = ['--url', `http://127.0.0.1:${server.address().port}`, '--token', TOKEN]
  return { home, conn, sent: name => calls.find(c => c.name === name)?.data }
}

/** The real CLI process with `input` piped to its stdin. */
async function kovo(t, home, argv, input) {
  const env = {
    PATH: process.env.PATH,
    HOME: home,
    USERPROFILE: home,
    KOVO_HOME: join(home, '.kovo'),
    KOVO_DISABLE_UPDATE_CHECK: '1',
  }
  const options = { cwd: home, env, input, signal: t.signal }
  const { status, stdout, stderr } = await spawnAsync(t, process.execPath, [BIN, ...argv], options)
  return { code: status, stdout, stderr }
}

/** `runCli` in this process, with the seams a test injects. */
async function inProcess(home, argv, overrides = {}) {
  let stdout = ''
  let stderr = ''
  const code = await runCli(argv, {
    env: { KOVO_HOME: join(home, '.kovo') },
    homedir: home,
    cwd: home,
    runner: async cmd => assert.fail(`Unexpected process ${cmd}`),
    stdout: s => (stdout += s),
    stderr: s => (stderr += s),
    ...overrides,
  })
  return { code, stdout, stderr }
}

/** Run `fn` while this process's stdin is a pipe that holds `text`. */
async function withStdin(text, fn) {
  const real = Object.getOwnPropertyDescriptor(process, 'stdin')
  Object.defineProperty(process, 'stdin', {
    configurable: true,
    value: Readable.from([Buffer.from(text)]),
  })
  try {
    return await fn()
  } finally {
    Object.defineProperty(process, 'stdin', real)
  }
}

const testArgs = conn => [
  'persona',
  'test',
  'carol',
  '--project',
  PROJECT_ID,
  '--verify',
  'POST /api/graphql',
  '--verify-body',
  '-',
  '--verify-read-only',
  ...conn,
]
const addArgs = (conn, source) => [
  'persona',
  'add',
  '--project',
  PROJECT_ID,
  '--handle',
  'carol',
  '--kind',
  'login',
  '--email',
  'carol@app-a.test',
  source,
  ...conn,
]
const unread = {
  readStdin: () => assert.fail('stdin was read'),
  prompt: () => assert.fail('a prompt was shown'),
}

/** Each stdin or prompt flag, and a run through the CLI's dispatch that proves its input arrives. */
const CASES = {
  'persona --verify-body': async t => {
    const fake = await fakeKovo(t)
    for (const json of [['--json'], []]) {
      const out = await kovo(t, fake.home, [...testArgs(fake.conn), ...json], `${JSON_BODY}\r\n`)
      assert.equal(out.code, 0, out.stdout + out.stderr)
      assert.ok(
        JSON.stringify(fake.sent('testPersonaAuthAction')).includes(JSON.stringify(JSON_BODY)),
      )
    }
    const injected = await fakeKovo(t)
    const readStdin = async () => ({ kind: 'text', text: JSON_BODY })
    const out = await inProcess(injected.home, [...testArgs(injected.conn), '--json'], {
      personaIo: { ...unread, readStdin },
    })
    assert.equal(out.code, 0, out.stdout + out.stderr)
    assert.ok(
      JSON.stringify(injected.sent('testPersonaAuthAction')).includes(JSON.stringify(JSON_BODY)),
    )
  },
  'persona --secret-stdin': async t => {
    const fake = await fakeKovo(t)
    const out = await kovo(
      t,
      fake.home,
      [...addArgs(fake.conn, '--secret-stdin'), '--json'],
      `${SECRET}\n`,
    )
    assert.equal(out.code, 0, out.stdout + out.stderr)
    assert.equal(fake.sent('registerPersona').secret, SECRET)
    assert.ok(!(out.stdout + out.stderr).includes(SECRET))
  },
  'persona --secret-prompt': async t => {
    const fake = await fakeKovo(t)
    const prompt = async () => ({ kind: 'line', text: SECRET })
    const out = await inProcess(fake.home, [...addArgs(fake.conn, '--secret-prompt'), '--json'], {
      personaIo: { ...unread, prompt },
    })
    assert.equal(out.code, 0, out.stdout + out.stderr)
    assert.equal(fake.sent('registerPersona').secret, SECRET)
  },
  'setup --key-stdin': t => setupKey(t, '--key-stdin', {}),
  'setup --key-prompt': t =>
    setupKey(t, '--key-prompt', { promptKey: async () => ({ kind: 'key', key: KEY }) }),
}

/** The key reaches the real `prepareOpenRouter`, which checks it with (fake) OpenRouter and hands it to be kept. */
async function setupKey(t, flag, seams) {
  const h = parkedWindows(t)
  const kept = []
  const bearers = new Set()
  const request = async (_url, options) => {
    bearers.add(options.headers.authorization)
    const data = { limit_remaining: 5, total_credits: 5, total_usage: 0 }
    return { status: 200, headers: {}, text: JSON.stringify({ data }) }
  }
  const setup = {
    ...seams,
    prepareOpenRouter: undefined,
    stageModel: async (_ctx, _home, prepared) => void kept.push(prepared.key),
  }
  const piped = flag === '--key-stdin' ? `${KEY}\n` : ''
  const out = await withStdin(piped, () =>
    h.cli(['setup', '--json', flag, '--app-current'], { request, setup }),
  )
  assert.deepEqual(kept, [KEY], out.stdout)
  assert.deepEqual([...bearers], [`Bearer ${KEY}`])
  assert.ok(!(out.stdout + out.stderr).includes(KEY))
}

for (const [name, run] of Object.entries(CASES))
  test(`kovo ${name} gets its input through the CLI's dispatch`, run)

test('every stdin or prompt flag in the help has a case here', async t => {
  const home = mkdtempSync(join(tmpdir(), 'kovo-stdin-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const main = await inProcess(home, ['--help'])
  const commands = [...main.stdout.matchAll(/^ {2}([a-z]+) {2,}/gm)].map(m => m[1])
  const found = new Set()
  for (const command of commands) {
    const { stdout } = await inProcess(home, [command, '--help'])
    for (const [flag] of stdout.matchAll(/--[a-z-]+-(?:stdin|prompt)\b/g))
      found.add(`${command} ${flag}`)
    for (const [, flag] of stdout.matchAll(/^ +(--[a-z-]+) .*\bfrom stdin\b/gm))
      found.add(`${command} ${flag}`)
  }
  assert.deepEqual([...found].sort(), Object.keys(CASES).sort())
})

test('kovo mcp answers a request piped to its stdin', async t => {
  const fake = await fakeKovo(t)
  const params = {
    protocolVersion: '2025-06-18',
    capabilities: {},
    clientInfo: { name: 'test', version: '1' },
  }
  const request = { jsonrpc: '2.0', id: 7, method: 'initialize', params }
  const out = await kovo(t, fake.home, ['mcp', ...fake.conn], `${JSON.stringify(request)}\n`)
  assert.equal(out.code, 0, out.stderr)
  const answer = JSON.parse(out.stdout)
  assert.equal(answer.id, 7)
  assert.ok(answer.result.serverInfo, out.stdout)
})

test('kovo lab vendor gets its injected key prompt', async t => {
  const h = harness(t)
  mkdirSync(join(h.repo, '.kovo'), { recursive: true })
  writeFileSync(
    join(h.repo, '.kovo', 'lab.json'),
    JSON.stringify({ vendors: { stripe: { uses: ['other'] } } }),
  )
  const key = 'sk_test_A1b2C3d4E5f6G7h8J9k0LmNoPq'
  const args = ['lab', 'vendor', 'stripe', '--use', 'test', '--json', '--repo', h.repo]
  const out = await h.cli(args, {
    setup: { promptVendorKey: async () => ({ kind: 'line', text: key }) },
  })
  assert.equal(out.envelope.status, 'ok', out.stdout)
  assert.ok(readFileSync(join(h.repo, '.kovo', '.env'), 'utf8').includes(key))
  assert.ok(!out.stdout.includes(key))
})

/** What the CLI answers when `flag` gets back the placeholder Kovo printed for `value`. */
async function placeholderAnswer(t, platform, argv, flag, value) {
  const home = mkdtempSync(join(tmpdir(), 'kovo-stdin-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const printed = userShellQuote({ platform }, value, flag)
  const placeholder = /<.*>/.exec(printed)?.[0]
  assert.ok(placeholder, printed)
  const text = await inProcess(home, [...argv, flag, placeholder], { platform, personaIo: unread })
  const json = await inProcess(home, [...argv, flag, placeholder, '--json'], {
    platform,
    personaIo: unread,
  })
  assert.deepEqual([text.code, json.code], [8, 8])
  const { message } = JSON.parse(json.stdout).data
  assert.ok(text.stderr.includes(message), text.stderr)
  return message
}

test('on Windows a placeholder passed back never leads to typing the value', async t => {
  const add = ['persona', 'add', '--handle', 'a', '--kind', 'login']
  assert.equal(
    await placeholderAnswer(t, 'win32', add, '--login-url', 'http://web:3000/"&hostname&"'),
    'The value of --login-url cannot be typed safely on Windows: part of it could run as a command, so do not type it. ' +
      'Use another path, URL or value, without ", % or invisible characters.',
  )
  assert.equal(
    await placeholderAnswer(
      t,
      'win32',
      ['persona', 'test', 'a', '--verify', 'POST /me'],
      '--verify-body',
      '{"a":1}',
    ),
    'The value of --verify-body cannot be typed safely on Windows: part of it could run as a command, so do not type it. ' +
      'Pipe the JSON to the command and pass --verify-body - instead.',
  )
})

test('elsewhere a placeholder passed back says how to quote the value', async t => {
  for (const platform of ['linux', 'darwin']) {
    assert.equal(
      await placeholderAnswer(t, platform, ['persona', 'add'], '--tenant', 'a\u001bb'),
      "Replace the <placeholder> of --tenant with the value in single quotes, and inside them write each ' as " +
        "'\\'' and each \\ as '\\\\'.",
    )
    // The advice is the quoting Kovo itself prints.
    assert.equal(kovoCommand(["'\\"], { platform }), "kovo ''\\'''\\\\''")
  }
})

test('kovo status --json asks to save work before a restart, in the words of setup', async t => {
  const h = parkedWindows(t)
  const setup = await h.cli(['setup', '--json', '--skip-model-key', '--app-current'])
  const restart =
    /Windows needs to restart to finish Kovo\. Save your work in other apps first: .*Later\.$/
  const [sentence] = restart.exec(setup.data.message) ?? []
  assert.ok(sentence, setup.data.message)
  const status = await h.cli(['status', '--json'])
  assert.equal(status.data.message, sentence)
  assert.ok(status.envelope.remediation.some(r => r.command === 'kovo setup --restart-now --json'))
  // "Later" still leaves "Restart now" on offer.
  await h.cli(['setup', '--json', '--restart-later'])
  assert.equal((await h.cli(['status', '--json'])).data.message, sentence)
})

test('a quiet build says installs are silent for minutes and gives starting over last', () => {
  const subject = { image: null, dockerfile: null, services: ['web'] }
  const activity = { step: 'builder 3/9', output: null }
  const label = quietMs =>
    buildProgress({ label: 'building' }, 300_000, false, subject, activity, quietMs).label
  assert.doesNotMatch(label(59_999), /no new build output/)
  assert.match(
    label(60_000),
    /no new build output for 1 min: installs can print nothing for several minutes, so waiting is right; only as a last resort, run `kovo lab down --json`, then boot again/,
  )
})
