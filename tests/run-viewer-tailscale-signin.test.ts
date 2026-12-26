/** The run viewer's Tailscale sign-in: who gets in, that only a Unix socket serves it, and what the devbox installs. */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { once } from 'node:events'
import {
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { request, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { Store } from '../src/server/store.ts'
import { RunViewer } from '../tools/run-viewer/server/app.ts'
import { TailscaleSignIn, type ViewerAuth } from '../tools/run-viewer/server/sign-in.ts'
import { spawnDisposable } from './helpers/disposable.ts'

const VIEWER = join(import.meta.dirname, '../tools/run-viewer')
const CLI = join(VIEWER, 'server.mts')
const INSTALL = join(VIEWER, 'deploy/install-devbox.sh')
const TOKEN = 'test-token-0123456789-0123456789-abcdef'
const GOAL = 'planted goal text'
const LOGIN = 'Tailscale-User-Login'
const TEAM: ViewerAuth = {
  ...{ kind: 'tailscale', allowedDomains: ['team.example'], allowedAccounts: [] },
}

function tempDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-viewer-ts-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function makePages(t: TestContext): string {
  const dir = tempDir(t)
  writeFileSync(join(dir, 'index.html'), '<!doctype html><title>pages</title>')
  return dir
}

function makeRun(dataDir: string): string {
  const store = new Store(dataDir)
  const { id: projectId } = store.createProject({
    ...{ requestId: randomUUID(), name: 'app-a', seeds: ['https://app-a.example.test'] },
    environment: 'public',
  })
  const { id } = store.createRun({
    ...{ requestId: randomUUID(), projectId, goal: GOAL, sourceMode: 'public' },
    ...{ capabilityTier: 2, approvedPersonaIds: [], budgetUsd: 1, budgetRequests: 0 },
    ...{ maxRpsPerOrigin: 5, workerConcurrency: 1, workerMaxTurns: 5 },
  })
  store.close()
  return id
}

type Headers = Readonly<Record<string, string | string[]>>

/** `fetch` takes no socket path, and would join a repeated header. */
async function ask(socketPath: string, path: string, headers: Headers = {}, method = 'GET') {
  const sent = request({ socketPath, path, headers, method })
  sent.end()
  const [response] = await once(sent, 'response')
  let text = ''
  for await (const chunk of response) text += String(chunk)
  return { status: response.statusCode as number, text, type: response.headers['content-type'] }
}

const makeViewer = (t: TestContext, auth: ViewerAuth) =>
  new RunViewer({ roots: [tempDir(t)], auth, pagesDir: makePages(t), workRoot: tempDir(t) })

function closeAfter(t: TestContext, server: Server): void {
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
}

async function openSocket(t: TestContext, auth: ViewerAuth) {
  const socket = join(tempDir(t), 'viewer.sock')
  const server = await makeViewer(t, auth).listenSocket(socket)
  closeAfter(t, server)
  return { socket, server }
}

/** Both the API and the pages refuse, each in its own form, and neither repeats what was sent. */
async function assertRefused(socket: string, value: string | string[] | null, reason: string) {
  const headers: Headers = value === null ? {} : { [LOGIN]: value }
  const api = await ask(socket, '/api/runs', headers)
  assert.equal(api.status, 403, String(value))
  assert.deepEqual(JSON.parse(api.text), { error: reason })
  const page = await ask(socket, '/', headers)
  assert.equal(page.status, 403, String(value))
  assert.match(page.type ?? '', /^text\/html/)
  assert.ok(page.text.includes(reason), page.text)
  for (const sent of [value ?? []].flat())
    if (sent.trim() !== '' && sent.includes('@')) assert.ok(!page.text.includes(sent), sent)
}

test('a request without an account name is refused', async t => {
  const { socket } = await openSocket(t, TEAM)
  await assertRefused(socket, null, 'No Tailscale account was sent with this request.')
  for (const empty of ['', '   '])
    await assertRefused(socket, empty, 'Empty Tailscale account name.')
})

test('nobody can hand the app a name past Tailscale: no network address, no trust in token mode', async t => {
  const { socket, server } = await openSocket(t, TEAM)
  assert.equal(server.address(), socket)
  assert.equal(lstatSync(socket).mode & 0o777, 0o600)
  await assert.rejects(makeViewer(t, TEAM).listen(0, '127.0.0.1'), /needs a Unix socket/)

  const withToken = makeViewer(t, { kind: 'token', token: TOKEN })
  await assert.rejects(withToken.listenSocket(join(tempDir(t), 's')), /needs a network address/)
  const network = await withToken.listen(0, '127.0.0.1')
  closeAfter(t, network)
  const url = `http://127.0.0.1:${(network.address() as AddressInfo).port}/api/runs`
  const named = { [LOGIN]: 'alice@team.example' }
  assert.equal((await fetch(url, { headers: named })).status, 401)
  const authorization = `Bearer ${TOKEN}`
  assert.equal((await fetch(url, { headers: { ...named, authorization } })).status, 200)
})

test('a name faked through the link is refused: repeated or malformed', async t => {
  const { socket } = await openSocket(t, TEAM)
  const twice = 'Multiple Tailscale accounts were sent with this request.'
  await assertRefused(socket, ['alice@team.example', 'bob@team.example'], twice)
  await assertRefused(socket, ['alice@team.example', 'alice@team.example'], twice)
  const malformed = 'Malformed Tailscale account name.'
  for (const value of [
    ...['notanemail', 'a@b@c.com', 'alice@localhost', '@team.example', 'alice@'],
    ...['alice@team.example, bob@team.example', 'al ice@team.example', '<alice@team.example>'],
  ])
    await assertRefused(socket, value, malformed)
  // Node's own client and parser stop these before the viewer sees them.
  const signIn = new TailscaleSignIn(TEAM)
  for (const value of ['alice@team.example\r\n', 'al\u0000ice@team.example', ' alice@team.example'])
    assert.deepEqual(signIn.check([LOGIN, value]), { kind: 'refused', reason: malformed })
  // Only names count: a value that reads like the header's name is not one.
  assert.equal(signIn.check(['X-Other', LOGIN, 'X-More', 'alice@team.example']).kind, 'refused')
  assert.deepEqual(
    signIn.check(['TAILSCALE-USER-LOGIN', 'a@team.example', 'tailscale-user-login', '']),
    {
      ...{ kind: 'refused', reason: twice },
    },
  )
})

test('a tagged machine is refused, even by a list that names it', async t => {
  const { socket } = await openSocket(t, {
    ...{ kind: 'tailscale', allowedDomains: ['tailnet.example'] },
    allowedAccounts: ['tagged-devices@tailnet.example'],
  })
  for (const value of [
    'tagged-devices',
    'TAGGED-DEVICES',
    'tagged-devices@tailnet',
    'tagged-devices@tailnet.example',
  ])
    await assertRefused(socket, value, 'Tagged machines cannot open the run viewer.')
})

test('only the exact domain counts', async t => {
  const { socket } = await openSocket(t, TEAM)
  for (const value of [
    ...['guest@other.example', 'alice@evil.team.example', 'alice@notteam.example'],
    'alice@team.example.other.example',
  ])
    await assertRefused(socket, value, 'This account is not allowed to open the run viewer.')
})

test('a listed account gets in, and others at its public mail service do not', async t => {
  const { socket } = await openSocket(t, {
    ...{ kind: 'tailscale', allowedDomains: [], allowedAccounts: ['Alice@gmail.com'] },
  })
  assert.equal((await ask(socket, '/api/runs', { [LOGIN]: 'alice@gmail.com' })).status, 200)
  const reason = 'This account is not allowed to open the run viewer.'
  await assertRefused(socket, 'bob@gmail.com', reason)
})

/** The settings of whoever runs the tests must not reach the server. */
function cliEnv(extra: Readonly<Record<string, string>> = {}): NodeJS.ProcessEnv {
  const own = Object.entries(process.env).filter(([name]) => !name.startsWith('KOVO_RUN_VIEWER_'))
  return { ...Object.fromEntries(own), ...extra }
}

test('the real server lets a team account in, logs the runs it opened, and removes its socket', async t => {
  const dataDir = tempDir(t)
  const runId = makeRun(dataDir)
  const work = tempDir(t)
  const socket = join(tempDir(t), 'viewer.sock')
  const { child } = spawnDisposable(
    t,
    process.execPath,
    [
      ...[CLI, '--roots', dataDir, '--pages', makePages(t), '--auth', 'tailscale'],
      ...['--socket', socket, '--allowed-accounts', ''],
    ],
    {
      env: cliEnv({ KOVO_TMPDIR: work, KOVO_RUN_VIEWER_ALLOWED_DOMAINS: '@Team.example' }),
      stdio: ['ignore', 'pipe', 'inherit'],
    },
  )
  assert.ok(child.stdout)
  let out = ''
  child.stdout.setEncoding('utf8').on('data', chunk => (out += chunk))
  await once(child.stdout, 'data')
  assert.equal(out, `Run viewer: unix:${socket}\n`)

  const run = `/api/runs/${runId}`
  const alice = { [LOGIN]: 'Alice@TEAM.EXAMPLE' }
  assert.equal((await ask(socket, '/api/runs', { [LOGIN]: 'alice@team.example' })).status, 200)
  const page = await ask(socket, run, alice)
  assert.equal(page.status, 200)
  assert.equal(JSON.parse(page.text).runId, runId)
  assert.equal((await ask(socket, `/runs/${runId}`, alice)).status, 200)
  assert.equal((await ask(socket, `${run}/files`, alice)).status, 200)
  await ask(socket, `${run}/files?path=secret-name.txt`, alice)
  await ask(socket, `${run}/timeline`, alice)
  // Not openings: an unknown run, an unknown part, and a refused account.
  await ask(socket, '/api/runs/unknown', alice)
  await ask(socket, `${run}/other`, alice)
  await ask(socket, run, { [LOGIN]: 'guest@other.example' })

  const authorization = `Bearer ${TOKEN}`
  assert.equal((await ask(socket, '/api/runs', { authorization })).status, 403)
  for (const method of ['GET', 'POST'])
    assert.equal((await ask(socket, '/sign-in', alice, method)).status, 404, method)
  assert.equal((await ask(socket, '/api/runs', alice, 'POST')).status, 405)

  child.kill('SIGTERM')
  const [exitCode] = await once(child, 'close')
  assert.equal(exitCode, 0)
  assert.equal(existsSync(socket), false)
  assert.deepEqual(readdirSync(work), [])
  const opened = (section: string) => ({
    ...{ event: 'run_open', user: 'alice@team.example', runId, section },
  })
  const logged = out.trim().split('\n').slice(1)
  assert.deepEqual(
    logged.map(line => JSON.parse(line)),
    ['run', 'files', 'files', 'timeline'].map(opened),
  )
})

test('a socket left behind is replaced; anything else at its path is not', async t => {
  const dir = tempDir(t)
  const stale = join(dir, 'stale.sock')
  const left = spawnSync(process.execPath, [
    ...['-e', 'require("net").createServer().listen(process.argv[1], () => process.exit())', stale],
  ])
  assert.equal(left.status, 0)
  assert.ok(lstatSync(stale).isSocket())
  closeAfter(t, await makeViewer(t, TEAM).listenSocket(stale))
  const alice = { [LOGIN]: 'alice@team.example' }
  assert.equal((await ask(stale, '/api/runs', alice)).status, 200)
  await assert.rejects(makeViewer(t, TEAM).listenSocket(stale), /Another server is listening/)

  const file = join(dir, 'file')
  writeFileSync(file, 'kept')
  const folder = join(dir, 'folder')
  mkdirSync(folder)
  const link = join(dir, 'link')
  symlinkSync(stale, link)
  for (const path of [file, folder, link])
    await assert.rejects(makeViewer(t, TEAM).listenSocket(path), /is not a socket/)
  assert.equal(readFileSync(file, 'utf8'), 'kept')
  assert.ok(lstatSync(link).isSymbolicLink())
  assert.equal((await ask(stale, '/api/runs', alice)).status, 200)
})

const PUBLIC_MAIL = [
  ...['gmail.com', 'googlemail.com', 'yahoo.com', 'outlook.com', 'hotmail.com', 'live.com'],
  ...['msn.com', 'icloud.com', 'me.com', 'mac.com', 'proton.me', 'protonmail.com', 'aol.com'],
  ...['fastmail.com', 'hey.com', 'ymail.com', 'gmx.com', 'mail.com'],
]

test('a list that is empty, too wide or unclear is refused', () => {
  const make = (allowedDomains: string[], allowedAccounts: string[] = []) =>
    new TailscaleSignIn({ allowedDomains, allowedAccounts })
  for (const domain of PUBLIC_MAIL)
    assert.throws(() => make(['team.example', domain]), /list each person in --allowed-accounts/)
  assert.throws(() => make([' @GMAIL.com ']), /list each person/)
  assert.throws(() => make([]), /at least one entry/)
  for (const domain of ['', ' ', '*', '*.team.example', 'team', 'a b.example', 'a@team.example'])
    assert.throws(() => make([domain], ['a@team.example']), /is not a domain/, domain)
  for (const domain of ['team.example/x', '.example', 'team.', '@@team.example'])
    assert.throws(() => make([domain]), /is not a domain/, domain)
  for (const account of [
    '',
    '*@team.example',
    'team.example',
    '@team.example',
    'a@team',
    'a@b@c.d',
  ])
    assert.throws(() => make(['team.example'], [account]), /is not an account/, account)
  for (const account of ['a b@team.example', 'a/b@team.example'])
    assert.throws(() => make([], [account]), /is not an account/, account)
})

test('the server does not start with settings of the other sign-in, or without its own', async t => {
  const socket = join(tempDir(t), 'viewer.sock')
  const base = ['--roots', tempDir(t), '--pages', makePages(t)]
  const tailscale = ['--auth', 'tailscale', '--socket', socket]
  const team = ['--allowed-domains', 'team.example']
  const cases: readonly (readonly [string[], RegExp, Record<string, string>?])[] = [
    [tailscale, /at least one entry/],
    [[...tailscale, '--allowed-domains', '*'], /is not a domain/],
    [[...tailscale, '--allowed-domains', 'team.example,'], /is not a domain/],
    [[...tailscale, '--allowed-domains', 'gmail.com'], /list each person in --allowed-accounts/],
    [[...tailscale, ...team, '--host', '127.0.0.1'], /leave out the host and the port/],
    [[...tailscale, ...team, '--port', '0'], /leave out the host and the port/],
    [[...tailscale, ...team], /takes no token/, { KOVO_RUN_VIEWER_TOKEN: TOKEN }],
    [['--auth', 'tailscale', ...team], /needs --socket/],
    [['--auth', 'token', '--socket', socket], /--socket needs --auth tailscale/],
    [['--socket', socket], /--socket needs --auth tailscale/],
    [team, /need --auth tailscale/],
    [['--auth', 'both'], /must be token, tailscale or none/],
  ]
  const start = async ([args, message, extra]: (typeof cases)[number]) => {
    const { child } = spawnDisposable(t, process.execPath, [CLI, ...base, ...args], {
      ...{ env: cliEnv(extra), stdio: ['ignore', 'ignore', 'pipe'] },
    })
    assert.ok(child.stderr)
    let stderr = ''
    child.stderr.setEncoding('utf8').on('data', chunk => (stderr += chunk))
    const [status] = await once(child, 'close')
    assert.equal(status, 2, `${args.join(' ')}: ${stderr}`)
    assert.match(stderr, message)
  }
  await Promise.all(cases.map(start))
  assert.equal(existsSync(socket), false)
})

function install(home: string, args: readonly string[]) {
  const env: NodeJS.ProcessEnv = { ...process.env, HOME: home }
  delete env.XDG_CONFIG_HOME
  return spawnSync('bash', [INSTALL, '--roots', '~/runs', ...args], { encoding: 'utf8', env })
}
const SERVE = '  tailscale serve --bg --https=4180 unix:/run/kovo-run-viewer/viewer.sock'

test('the devbox unit has a socket, no network and no token', t => {
  const home = tempDir(t)
  const { status, stdout, stderr } = install(home, [
    ...['--dry-run', '--auth', 'tailscale', '--allowed-domains', '@Team.example,other.example'],
    ...['--allowed-accounts', 'Alice@gmail.com'],
  ])
  assert.equal(status, 0, stderr)
  assert.deepEqual(readdirSync(home), [])
  const lines = stdout.split('\n')
  for (const line of [
    ...['RestrictAddressFamilies=AF_UNIX', 'IPAddressDeny=any', 'TemporaryFileSystem=/run:ro'],
    ...['RuntimeDirectory=kovo-run-viewer', 'RuntimeDirectoryMode=0700', 'UMask=0077'],
    ...['ProtectSystem=strict', 'ProtectHome=tmpfs', 'PrivateTmp=yes', 'NoNewPrivileges=yes'],
    ...[`ReadOnlyPaths=${join(home, '.local/share/kovo-run-viewer/runs')}`, SERVE],
  ])
    assert.ok(lines.includes(line), line)
  const start = lines.find(line => line.startsWith('ExecStart=') && line.includes('server.mts'))
  assert.ok(start)
  assert.ok(
    start.endsWith(
      ' --socket "%t/kovo-run-viewer/viewer.sock" --auth tailscale' +
        ' --allowed-domains "team.example,other.example" --allowed-accounts "alice@gmail.com"',
    ),
    start,
  )
  assert.doesNotMatch(stdout, /token\.env|EnvironmentFile|AF_INET|127\.0\.0\.1|@[A-Z_]+@/)
})

test('the devbox installer writes no token, and refuses unclear or mixed settings', t => {
  const home = tempDir(t)
  for (const args of [
    ...[[], ['--allowed-domains', 'gmail.com'], ['--allowed-domains', '*']],
    ...[
      ['--allowed-domains', 'a.example,'],
      ['--allowed-accounts', 'alice'],
      ['--allowed-accounts', 'a%h@team.example'],
      ['--allowed-domains', 'team.example', '--bind-host', '127.0.0.1'],
      ['--auth', 'token', '--allowed-domains', 'team.example'],
      ['--auth', 'both'],
    ],
  ]) {
    const { status, stderr } = install(home, args)
    assert.equal(status, 2, args.join(' '))
    assert.match(stderr, /^install-devbox\.sh: /m)
  }
  assert.deepEqual(readdirSync(home), [])

  const only = ['--allowed-accounts', 'alice@gmail.com']
  const first = install(home, only)
  assert.equal(first.status, 0, first.stderr)
  const config = join(home, '.config/kovo-run-viewer')
  assert.deepEqual(readdirSync(config), ['kovo-run-viewer-devbox.service'])
  const unit = readFileSync(join(config, 'kovo-run-viewer-devbox.service'), 'utf8')
  assert.match(unit, / --allowed-domains "" --allowed-accounts "alice@gmail\.com"$/m)

  // Coming from a shared token: it is left for the operator to remove once the new way works.
  writeFileSync(join(config, 'token.env'), 'old')
  const { stdout } = install(home, only)
  assert.ok(stdout.includes(`  rm "${join(config, 'token.env')}"`), stdout)
  assert.equal(readFileSync(join(config, 'token.env'), 'utf8'), 'old')
})
