/**
 * `runCli` hands every subcommand the arguments it declares (hermetic: fake runner, temp home, loopback fake RPC):
 *   - every subcommand documented in `kovo <command> --help` dispatches through `runCli` without a TypeError, both for
 *     `--help` and for a real call against a closed port (a dispatch shape mismatch surfaces as "is not a function");
 *   - `persona add --secret-stdin` reaches the injected secret source through `runCli` (not just a direct call);
 *   - a relative `--login-url` is a plain usage message with an example, never a raw validator error;
 *   - a failed `persona test` reports what the server observed and only blames the secret on an explicit refusal.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'

const ROOT = resolve(import.meta.dirname, '..')
const load = rel => import(pathToFileURL(join(ROOT, 'packages', 'cli', rel)).href)
const { runCli } = await load('src/cli.mjs')
const wire = await load('src/wire.mjs')

const TOKEN = 'b'.repeat(64)
const PROJECT_ID = '11111111-1111-4111-8111-111111111111'
const PERSONA_ID = '66666666-6666-4666-8666-666666666666'
const ORIGIN = 'http://web:3000'
const SECRET = 'lab-password-not-real'
const CRASH = /is not a function|unexpected error|TypeError|Cannot read properties/

function sandbox(t) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-dispatch-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const home = join(root, 'home')
  const repo = join(root, 'repo')
  mkdirSync(home, { recursive: true })
  mkdirSync(repo, { recursive: true })
  return { home, repo }
}

async function cli(cwd, home, argv, extra = {}) {
  let stdout = ''
  let stderr = ''
  const code = await runCli(argv, {
    env: { KOVO_HOME: home, KOVO_DISABLE_UPDATE_CHECK: '1' },
    homedir: home,
    cwd,
    sleep: async () => {},
    pollMs: 1,
    // Never touch real Docker/WSL/git: every subprocess fails like a missing binary.
    runner: async () => ({ code: 127, stdout: '', stderr: 'not installed (test runner)' }),
    setup: {},
    stdout: s => (stdout += s),
    stderr: s => (stderr += s),
    ...extra,
  })
  return { code, stdout, stderr }
}

/** Subcommands as documented in each command's `--help` usage lines (`kovo runs stop|pause|resume …` expands). */
async function documentedSubcommands(t) {
  const { home, repo } = sandbox(t)
  const main = await cli(repo, home, ['--help'])
  const commands = [...main.stdout.matchAll(/^ {2}([a-z]+) {2,}/gm)].map(m => m[1])
  const out = []
  for (const command of commands) {
    const help = await cli(repo, home, [command, '--help'])
    const subs = new Set()
    for (const m of help.stdout.matchAll(
      new RegExp(`^\\s*(?:Usage: )?kovo ${command} ([a-z|]+)`, 'gm'),
    )) {
      for (const sub of m[1].split('|')) subs.add(sub)
    }
    for (const sub of subs) out.push([command, sub])
  }
  return out
}

async function fakeKovo(t, handlers) {
  const byId = new Map(Object.keys(wire.SERVER_FNS).map(name => [wire.serverFnId(name), name]))
  const calls = []
  const server = createServer((req, res) => {
    const chunks = []
    req.on('data', c => chunks.push(c))
    req.on('end', () => {
      const url = new URL(req.url ?? '/', 'http://x')
      const name = byId.get(/^\/_serverFn\/([0-9a-f]{64})$/.exec(url.pathname)?.[1] ?? '')
      const handler = name === undefined ? undefined : handlers[name]
      if (!handler) {
        res.writeHead(404)
        return res.end('{}')
      }
      const raw =
        req.method === 'GET'
          ? url.searchParams.get('payload')
          : Buffer.concat(chunks).toString('utf8')
      const data = wire.decodePayload(JSON.parse(raw ?? 'null')).data
      calls.push({ name, data })
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify(wire.encodePayload({ result: handler(data) }).t))
    })
  })
  await new Promise(r => server.listen(0, '127.0.0.1', r))
  t.after(
    () =>
      new Promise(r => {
        server.closeAllConnections()
        server.close(() => r())
      }),
  )
  return { url: `http://127.0.0.1:${server.address().port}`, calls }
}

const persona = data => ({
  id: PERSONA_ID,
  projectId: PROJECT_ID,
  handle: data?.handle ?? 'carol',
  roleLabel: 'member',
  tenantRef: 'org-a',
  privilege: null,
  originAllowlist: [ORIGIN],
  authKind: 'login',
  headerName: null,
  loginConfig: { adapter: 'browser_session', email: 'carol@app-a.test' },
  canaryMarkers: [],
  createdAt: 1,
})

test('every documented subcommand dispatches through runCli without a TypeError', async t => {
  const subs = await documentedSubcommands(t)
  for (const expected of [
    ['persona', 'add'],
    ['persona', 'test'],
    ['runs', 'stop'],
    ['lab', 'vendor'],
    ['runs', 'budget'],
  ]) {
    assert.ok(
      subs.some(s => s[0] === expected[0] && s[1] === expected[1]),
      `help documents ${expected.join(' ')}`,
    )
  }
  assert.ok(!subs.some(([command]) => command === 'target'), 'help names no removed command')
  const { home, repo } = sandbox(t)
  for (const [command, sub] of subs) {
    const help = await cli(repo, home, [command, sub, '--help'])
    assert.equal(help.code, 0, `${command} ${sub} --help`)
    assert.doesNotMatch(help.stdout + help.stderr, CRASH, `${command} ${sub} --help`)
    // A real call: positionals where the usage line takes them, a closed port for RPC commands.
    const argv = [command, sub, ...(command === 'lab' && sub !== 'vendor' ? [] : ['x']), '--json']
    if (command === 'runs' || command === 'persona')
      argv.push('--url', 'http://127.0.0.1:9', '--token', TOKEN)
    const real = await cli(repo, home, argv, {
      personaIo: {
        readStdin: async () => ({ kind: 'tty' }),
        prompt: async () => ({ kind: 'no_tty' }),
      },
    })
    assert.doesNotMatch(
      real.stdout + real.stderr,
      CRASH,
      `${argv.join(' ')}: ${real.stdout}${real.stderr}`,
    )
  }
})

test('persona add --secret-stdin through runCli reads the injected secret and registers the login', async t => {
  const { home, repo } = sandbox(t)
  const fake = await fakeKovo(t, {
    projectData: () => ({ assets: [{ origin: ORIGIN, thirdParty: false }], personas: [persona()] }),
    registerPersona: data => ({ id: PERSONA_ID, handle: data.handle }),
  })
  const r = await cli(
    repo,
    home,
    [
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
      '--secret-stdin',
      '--url',
      fake.url,
      '--token',
      TOKEN,
      '--json',
    ],
    {
      personaIo: {
        readStdin: async () => ({ kind: 'text', text: `${SECRET}\n` }),
        prompt: async () => ({ kind: 'no_tty' }),
      },
    },
  )
  assert.doesNotMatch(r.stdout + r.stderr, CRASH)
  assert.equal(r.code, 0, r.stdout + r.stderr)
  assert.equal(JSON.parse(r.stdout).status, 'ok')
  assert.equal(fake.calls.find(c => c.name === 'registerPersona')?.data.secret, SECRET)
  assert.ok(!r.stdout.includes(SECRET) && !r.stderr.includes(SECRET))
})

test('a relative --login-url is a plain usage message with an absolute example', async t => {
  const { home, repo } = sandbox(t)
  const r = await cli(repo, home, [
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
    '--login-url',
    '/login',
    '--secret-stdin',
    '--url',
    'http://127.0.0.1:9',
    '--token',
    TOKEN,
    '--json',
  ])
  assert.equal(r.code, 8)
  const env = JSON.parse(r.stdout)
  assert.equal(env.status, 'usage')
  assert.match(
    env.data.message,
    /--login-url must be the sign-in page's absolute URL \(got "\/login"\)/,
  )
  assert.match(env.data.message, /--login-url <origin>\/account\/login/)
  assert.match(env.data.message, /data\.origin of kovo lab boot --json/)
})

test('a failed persona test reports the observation and blames the secret only on an explicit refusal', async t => {
  const { home, repo } = sandbox(t)
  let verdict
  const fake = await fakeKovo(t, {
    projectData: () => ({ assets: [{ origin: ORIGIN, thirdParty: false }], personas: [persona()] }),
    testPersonaAuthAction: () => verdict,
  })
  const run = () =>
    cli(repo, home, [
      'persona',
      'test',
      'carol',
      '--project',
      PROJECT_ID,
      '--url',
      fake.url,
      '--token',
      TOKEN,
      '--json',
    ])
  verdict = {
    ok: false,
    outcome: 'expired',
    origin: ORIGIN,
    path: '/',
    status: 200,
    authHint: 'Session expired (redirected to login)',
  }
  const expired = JSON.parse((await run()).stdout)
  assert.equal(expired.status, 'error')
  assert.match(expired.data.message, /Kovo observed: Session expired \(redirected to login\)\./)
  assert.match(expired.data.message, /No signed-in session reached the page/)
  assert.doesNotMatch(expired.data.message, /secret is wrong/)
  verdict = {
    ok: false,
    outcome: 'rejected',
    origin: ORIGIN,
    path: '/',
    // The sign-in itself was refused, so the check page was never opened.
    status: null,
    authHint: 'www-authenticate: Basic',
  }
  const rejected = JSON.parse((await run()).stdout)
  assert.match(
    rejected.data.message,
    /Kovo observed: www-authenticate: Basic\. The app refused these credentials/,
  )
  assert.match(rejected.data.message, /secret is wrong or expired/)
})
