/** The run viewer without a sign-in: only asked for by name, only on a Unix socket, and closed to other web sites. */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { once } from 'node:events'
import {
  existsSync,
  lstatSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { connect } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { RunViewer } from '../tools/run-viewer/server/app.ts'
import { parseAllowedHosts, type ViewerAuth } from '../tools/run-viewer/server/sign-in.ts'
import { spawnDisposable } from './helpers/disposable.ts'

const VIEWER = join(import.meta.dirname, '../tools/run-viewer')
const CLI = join(VIEWER, 'server.mts')
const INSTALL = join(VIEWER, 'deploy/install-devbox.sh')
const TOKEN = 'test-token-0123456789-0123456789-abcdef'
const HOST = 'viewer.tailnet.example'
const OPEN: ViewerAuth = { kind: 'none', allowedHosts: [HOST] }

function tempDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-viewer-open-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function makePages(t: TestContext): string {
  const dir = tempDir(t)
  writeFileSync(join(dir, 'index.html'), '<!doctype html><title>pages</title>')
  return dir
}

const makeViewer = (t: TestContext, auth: ViewerAuth) =>
  new RunViewer({ roots: [tempDir(t)], auth, pagesDir: makePages(t), workRoot: tempDir(t) })

async function openSocket(t: TestContext, auth: ViewerAuth = OPEN) {
  const socket = join(tempDir(t), 'viewer.sock')
  const server = await makeViewer(t, auth).listenSocket(socket)
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  return { socket, server }
}

type Lines = readonly string[]

/** Written by hand, as Node's client adds a Host of its own and will not send a wrong one. */
async function ask(socket: string, target: string, lines: Lines, method = 'GET') {
  const connection = connect(socket)
  connection.write(
    [`${method} ${target} HTTP/1.1`, ...lines, 'Connection: close', '', ''].join('\r\n'),
  )
  let answer = ''
  for await (const chunk of connection.setEncoding('utf8')) answer += String(chunk)
  const end = answer.indexOf('\r\n\r\n')
  const head = answer.slice(0, end)
  // On every answer, allowed or not: nothing lets another site read it, and nobody is asked to sign in.
  assert.doesNotMatch(head, /^access-control-/im)
  assert.doesNotMatch(answer, /type="password"/)
  const status = Number(head.split(' ')[1])
  assert.notEqual(status, 401)
  return { status, head, text: answer.slice(end + 4) }
}

/** Both the API and the pages refuse, each in its own form. */
async function assertRefused(socket: string, lines: Lines, reason: RegExp) {
  const api = await ask(socket, '/api/runs', lines)
  assert.equal(api.status, 403, lines.join(' | '))
  assert.match(api.head, /^content-type: application\/json/im)
  assert.match(api.text, /"error":/)
  assert.match(api.text, reason)
  const page = await ask(socket, '/', lines)
  assert.equal(page.status, 403, lines.join(' | '))
  assert.match(page.head, /^content-type: text\/html/im)
  assert.match(page.text, reason)
}

/** The settings of whoever runs the tests must not reach the server. */
function cliEnv(extra: Readonly<Record<string, string>> = {}): NodeJS.ProcessEnv {
  const own = Object.entries(process.env).filter(([name]) => !name.startsWith('KOVO_RUN_VIEWER_'))
  return { ...Object.fromEntries(own), ...extra }
}

function startCli(t: TestContext, args: Lines, extra?: Readonly<Record<string, string>>) {
  const base = ['--roots', tempDir(t), '--pages', makePages(t)]
  const { child } = spawnDisposable(t, process.execPath, [CLI, ...base, ...args], {
    ...{ env: cliEnv(extra), stdio: ['ignore', 'pipe', 'pipe'] },
  })
  assert.ok(child.stdout && child.stderr)
  return { child, stdout: child.stdout, stderr: child.stderr }
}

test('a token is still asked for when --auth is left out', async t => {
  const { stdout } = startCli(t, ['--port', '0'], { KOVO_RUN_VIEWER_TOKEN: TOKEN })
  const [line] = await once(stdout, 'data')
  const url = /http:\S+/.exec(String(line))?.[0]
  assert.ok(url)
  assert.equal((await fetch(`${url}api/runs`)).status, 401)
  const headers = { authorization: `Bearer ${TOKEN}` }
  assert.equal((await fetch(`${url}api/runs`, { headers })).status, 200)
})

test('only a private Unix socket is opened, never a network address', async t => {
  const { socket, server } = await openSocket(t)
  assert.equal(server.address(), socket)
  assert.equal(lstatSync(socket).mode & 0o777, 0o600)
  await assert.rejects(makeViewer(t, OPEN).listen(0, '127.0.0.1'), /needs a Unix socket/)
})

test('the real server opens without a sign-in and removes its socket', async t => {
  const socket = join(tempDir(t), 'viewer.sock')
  const { child, stdout } = startCli(t, ['--auth', 'none', '--socket', socket], {
    KOVO_RUN_VIEWER_ALLOWED_HOSTS: ` ${HOST.toUpperCase()} `,
  })
  const [line] = await once(stdout, 'data')
  assert.equal(String(line), `Run viewer: unix:${socket}\n`)
  assert.equal(lstatSync(socket).mode & 0o777, 0o600)
  assert.equal((await ask(socket, '/api/runs', [`Host: ${HOST}`])).status, 200)
  await assertRefused(socket, ['Host: other.example'], /does not answer to this host name/)
  child.kill('SIGTERM')
  const [exitCode] = await once(child, 'close')
  assert.equal(exitCode, 0)
  assert.equal(existsSync(socket), false)
})

test('the server does not start with settings that do not go together', async t => {
  const socket = join(tempDir(t), 'viewer.sock')
  const none = ['--auth', 'none', '--socket', socket]
  const hosts = ['--allowed-hosts', HOST]
  const tailscale = ['--auth', 'tailscale', '--socket', socket, '--allowed-domains', 'team.example']
  const cases: readonly (readonly [string[], RegExp, Record<string, string>?])[] = [
    [none, /at least one host name/],
    [[...none, '--allowed-hosts', ''], /at least one host name/],
    [[...none, '--allowed-hosts', '*'], /is not a host name/],
    [['--auth', 'none', ...hosts], /--auth none needs --socket/],
    [[...none, ...hosts, '--host', '127.0.0.1'], /leave out the host and the port/],
    [[...none, ...hosts, '--port', '0'], /leave out the host and the port/],
    [[...none, ...hosts], /leave out the host and the port/, { KOVO_RUN_VIEWER_PORT: '0' }],
    [[...none, ...hosts], /takes no token/, { KOVO_RUN_VIEWER_TOKEN: TOKEN }],
    [[...none, ...hosts, '--allowed-domains', 'team.example'], /need --auth tailscale/],
    [[...none, ...hosts, '--allowed-accounts', 'a@team.example'], /need --auth tailscale/],
    [
      [...none, ...hosts],
      /need --auth tailscale/,
      { KOVO_RUN_VIEWER_ALLOWED_DOMAINS: 'a.example' },
    ],
    [
      [...none, ...hosts],
      /need --auth tailscale/,
      { KOVO_RUN_VIEWER_ALLOWED_ACCOUNTS: 'a@b.example' },
    ],
    [['--socket', socket], /--socket needs --auth tailscale or none/],
    [['--auth', 'token', ...hosts], /Allowed hosts need --auth none/],
    [[], /Allowed hosts need --auth none/, { KOVO_RUN_VIEWER_ALLOWED_HOSTS: HOST }],
    [[...tailscale, ...hosts], /Allowed hosts need --auth none/],
    [['--auth', 'open'], /must be token, tailscale or none/],
  ]
  const start = async ([args, message, extra]: (typeof cases)[number]) => {
    const { child, stderr } = startCli(t, args, extra)
    let text = ''
    stderr.setEncoding('utf8').on('data', chunk => (text += chunk))
    const [status] = await once(child, 'close')
    assert.equal(status, 2, `${args.join(' ')}: ${text}`)
    // The first line only: the usage below it names every option.
    assert.match(text.split('\n')[0] ?? '', message)
  }
  await Promise.all(cases.map(start))
  assert.equal(existsSync(socket), false)
})

test('a list of host names that is empty, too wide or unclear is refused', () => {
  assert.deepEqual(parseAllowedHosts(' Viewer.Example ,devbox,viewer.example:4180'), [
    ...['viewer.example', 'devbox', 'viewer.example:4180'],
  ])
  for (const raw of ['', '  '])
    assert.throws(() => parseAllowedHosts(raw), /at least one host name/)
  for (const raw of [
    ...[
      '*',
      '*.example',
      'http://a.example',
      'a.example/',
      'a.example/x',
      'a b.example',
      'a.example,',
    ],
    ...[
      'a\u0000.example',
      'a.example\n',
      '.example',
      'a..example',
      'a.example.',
      '-a.example',
      'a_b',
    ],
    ...['a.example:', 'a.example:0', 'a.example:65536', 'a.example:x', 'u@a.example', '[::1]'],
  ])
    assert.throws(() => parseAllowedHosts(raw), /is not a host name/, JSON.stringify(raw))
  assert.throws(
    () =>
      new RunViewer({
        ...{ roots: [], pagesDir: '', workRoot: '' },
        auth: { kind: 'none', allowedHosts: [] },
      }),
    /at least one/,
  )
})

test('a request for another host name is refused', async t => {
  const { socket } = await openSocket(t)
  await assertRefused(socket, [], /No host name/)
  await assertRefused(socket, ['Host:'], /Malformed host name/)
  await assertRefused(socket, [`Host: ${HOST}`, `Host: ${HOST}`], /Multiple host names/)
  await assertRefused(socket, [`Host: ${HOST}`, 'hOST: other.example'], /Multiple host names/)
  for (const host of [
    ...['other.example', `evil-${HOST}`, `evil.${HOST}`, `${HOST}.evil.test`, 'tailnet.example'],
    ...['127.0.0.1:4180', 'localhost'],
  ])
    await assertRefused(socket, [`Host: ${host}`], /does not answer to this host name/)
  for (const port of ['', '0', '65536', '99999999', 'x', '4180x', '-1', '80:80'])
    await assertRefused(socket, [`Host: ${HOST}:${port}`], /Malformed host name/)
  for (const host of [`${HOST}, other.example`, `user@${HOST}`, `${HOST}/x`, `${HOST}.`])
    await assertRefused(socket, [`Host: ${host}`], /Malformed host name/)
})

test('an entry with a port allows that port only', async t => {
  const { socket } = await openSocket(t, { kind: 'none', allowedHosts: [`${HOST}:4180`] })
  assert.equal((await ask(socket, '/api/runs', [`Host: ${HOST}:4180`])).status, 200)
  for (const host of [HOST, `${HOST}:4181`])
    await assertRefused(socket, [`Host: ${host}`], /does not answer to this host name/)
})

test('a request another site made is refused', async t => {
  const { socket } = await openSocket(t)
  const host = `Host: ${HOST}:4180`
  const own = `Origin: https://${HOST}:4180`
  const site = 'Sec-Fetch-Site: same-origin'
  for (const lines of [
    ...[['Sec-Fetch-Site: cross-site'], ['Sec-Fetch-Site: same-site'], ['Sec-Fetch-Site: other']],
    ...[['Sec-Fetch-Site:'], [site, site], [site, 'Sec-Fetch-Site: cross-site']],
    [own, 'Sec-Fetch-Site: cross-site'],
  ])
    await assertRefused(socket, [host, ...lines], /other sites/)
  for (const lines of [
    ...[['Origin: https://evil.test'], ['Origin: null'], ['Origin: not a url'], ['Origin:']],
    ...[[`Origin: https://${HOST}.evil.test:4180`], [`Origin: https://evil-${HOST}:4180`]],
    ...[[`Origin: https://${HOST}`], [`Origin: https://${HOST}:4181`], [`Origin: ${HOST}:4180`]],
    ...[
      [`${own}/path`],
      [`Origin: https://evil.test@${HOST}:4180`],
      [`Origin: ftp://${HOST}:4180`],
    ],
    ...[
      [own, own],
      [own, 'Origin: https://evil.test'],
      ['Origin: https://evil.test', site],
    ],
  ])
    await assertRefused(socket, [host, ...lines], /other origins/)
})

const FORWARDED = `X-Forwarded-Host: ${HOST}:4180`

test('behind tailscale serve the forwarded host name counts, and only there', async t => {
  const { socket } = await openSocket(t)
  for (const lines of [
    ['Host: localhost', FORWARDED],
    ['Host: LOCALHOST:80', `x-forwarded-HOST: ${HOST.toUpperCase()}`],
    ['Host: localhost', FORWARDED, `Origin: https://${HOST}:4180`, 'Sec-Fetch-Site: same-origin'],
    // A listed Host is enough by itself.
    [`Host: ${HOST}`, 'X-Forwarded-Host: evil.example'],
  ])
    for (const target of ['/', '/api/runs'])
      assert.equal((await ask(socket, target, lines)).status, 200, lines.join(' | '))

  for (const lines of [
    ['Host: localhost'],
    ['Host: localhost', 'X-Forwarded-Host: evil.example'],
    ['Host: localhost', 'X-Forwarded-Host: localhost'],
    ...['evil.example', '127.0.0.1', 'localhost.evil.example'].map(h => [`Host: ${h}`, FORWARDED]),
  ])
    await assertRefused(socket, lines, /does not answer to this host name/)
  for (const lines of [
    [FORWARDED, FORWARDED],
    [FORWARDED, 'x-forwarded-host: evil.example'],
    [FORWARDED, 'X-Forwarded-Host:'],
  ])
    await assertRefused(socket, ['Host: localhost', ...lines], /Multiple host names/)
  for (const value of ['', `${HOST},evil.example`, `${HOST}, ${HOST}`, `${HOST} x`, `${HOST},`])
    await assertRefused(
      socket,
      ['Host: localhost', `X-Forwarded-Host: ${value}`],
      /Malformed host name/,
    )
  for (const origin of [
    'https://evil.example',
    'http://localhost',
    `https://${HOST}`,
    `https://${HOST}:4181`,
  ])
    await assertRefused(
      socket,
      ['Host: localhost', FORWARDED, `Origin: ${origin}`],
      /other origins/,
    )
})

test('a link on any site opens a page, but no data, frame or script', async t => {
  const { socket } = await openSocket(t)
  const navigate = 'Sec-Fetch-Mode: navigate'
  const inTab = 'Sec-Fetch-Dest: document'
  for (const host of [[`Host: ${HOST}:4180`], ['Host: localhost', FORWARDED]])
    for (const site of ['cross-site', 'same-site']) {
      const from = [...host, `Sec-Fetch-Site: ${site}`]
      for (const target of ['/', '/runs/abc/timeline', '/runs/abc?step=s1'])
        for (const method of ['GET', 'HEAD'])
          assert.equal((await ask(socket, target, [...from, navigate, inTab], method)).status, 200)

      const refusedOn = async (target: string, lines: Lines) => {
        const { status, head } = await ask(socket, target, [...from, ...lines])
        assert.equal(status, 403, [target, site, ...lines].join(' | '))
        assert.match(head, /^x-frame-options: DENY\r?$/im)
        assert.match(head, /^content-security-policy: .*frame-ancestors 'none'/im)
      }
      for (const target of ['/api/runs', '/api/runs/abc/events', '/events'])
        for (const lines of [
          [navigate, inTab],
          ['Sec-Fetch-Mode: cors', 'Sec-Fetch-Dest: empty'],
          ['Sec-Fetch-Mode: no-cors', 'Sec-Fetch-Dest: empty'],
        ])
          await refusedOn(target, lines)
      for (const dest of ['iframe', 'frame', 'object', 'embed', 'script', 'empty'])
        await refusedOn('/', [navigate, `Sec-Fetch-Dest: ${dest}`])
      for (const lines of [
        ...[[navigate], [inTab], ['Sec-Fetch-Mode: no-cors', inTab]],
        ...[
          [navigate, navigate, inTab],
          [navigate, inTab, 'Sec-Fetch-Dest: iframe'],
        ],
        [navigate, inTab, 'Origin: https://evil.example'],
        [navigate, inTab, 'Origin: null'],
      ])
        await refusedOn('/', lines)
      await refusedOn('/app.js', [navigate, inTab])
    }
})

test('a wrong host name is answered with a link to the first listed one', async t => {
  const allowedHosts = [`${HOST}:4180`, 'devbox']
  const { socket } = await openSocket(t, { kind: 'none', allowedHosts })
  const url = `https://${HOST}:4180/`
  for (const lines of [['Host: old.example'], ['Host: localhost'], []]) {
    const page = await ask(socket, '/', lines)
    assert.equal(page.status, 403)
    assert.match(page.head, /^content-type: text\/html; charset=utf-8/im)
    assert.ok(page.text.includes(`Open <a href="${url}">${url}</a> instead.`), page.text)
    const api = await ask(socket, '/api/runs', lines)
    assert.equal(api.status, 403)
    assert.match(api.head, /^content-type: application\/json/im)
    assert.ok(api.text.includes(`Open ${url} instead.`), api.text)
  }
})

test('nothing but GET and HEAD is answered', async t => {
  const { socket } = await openSocket(t)
  for (const [method, target] of [
    ...[['POST', '/'] as const, ['POST', '/sign-in'] as const, ['PUT', '/api/runs'] as const],
    ...[['DELETE', '/api/runs'] as const, ['PATCH', '/'] as const, ['OPTIONS', '/'] as const],
  ])
    assert.equal((await ask(socket, target, [`Host: ${HOST}`], method)).status, 405, method)
})

test('the pages and the runs open without a sign-in', async t => {
  const { socket } = await openSocket(t)
  const withPort = `Host: ${HOST}:4180`
  for (const lines of [
    ...[[`Host: ${HOST}`], [withPort], [`Host: ${HOST.toUpperCase()}`]],
    ...[
      [withPort, 'Sec-Fetch-Site: none'],
      [withPort, 'Sec-Fetch-Site: same-origin'],
    ],
    [withPort, `Origin: https://${HOST}:4180`, 'Sec-Fetch-Site: same-origin'],
    [`Host: ${HOST}:443`, `Origin: https://${HOST}`],
  ]) {
    const page = await ask(socket, '/', lines)
    assert.equal(page.status, 200, lines.join(' | '))
    assert.match(page.text, /<title>pages<\/title>/)
    const runs = await ask(socket, '/api/runs', lines)
    assert.equal(runs.status, 200, lines.join(' | '))
    assert.match(runs.head, /^content-type: application\/json/im)
    for (const target of ['/', '/api/runs']) {
      const head = await ask(socket, target, lines, 'HEAD')
      assert.deepEqual([head.status, head.text], [200, ''])
    }
  }
  assert.equal((await ask(socket, '/api/runs/unknown', [withPort])).status, 404)
  for (const method of ['GET', 'HEAD'])
    assert.equal((await ask(socket, '/sign-in', [withPort], method)).status, 404)
})

function install(home: string, args: Lines) {
  const env: NodeJS.ProcessEnv = { ...process.env, HOME: home }
  delete env.XDG_CONFIG_HOME
  return spawnSync('bash', [INSTALL, '--roots', '~/runs', ...args], { encoding: 'utf8', env })
}

test('the devbox unit has a socket, no network, no token and no sign-in', t => {
  const home = tempDir(t)
  const { status, stdout, stderr } = install(home, [
    '--dry-run',
    '--auth',
    'none',
    '--allowed-hosts',
    HOST,
  ])
  assert.equal(status, 0, stderr)
  assert.deepEqual(readdirSync(home), [])
  const lines = stdout.split('\n')
  for (const line of [
    ...['RestrictAddressFamilies=AF_UNIX', 'IPAddressDeny=any', 'TemporaryFileSystem=/run:ro'],
    ...['RuntimeDirectory=kovo-run-viewer', 'RuntimeDirectoryMode=0700', 'UMask=0077'],
    ...['ProtectSystem=strict', 'ProtectHome=tmpfs', 'PrivateTmp=yes', 'NoNewPrivileges=yes'],
    `ReadOnlyPaths=${join(home, '.local/share/kovo-run-viewer/runs')}`,
    '  tailscale serve --bg --https=4180 unix:/run/kovo-run-viewer/viewer.sock',
  ])
    assert.ok(lines.includes(line), line)
  const start = lines.find(line => line.startsWith('ExecStart=') && line.includes('server.mts'))
  const tail = ` --socket "%t/kovo-run-viewer/viewer.sock" --auth none --allowed-hosts "${HOST}"`
  assert.ok(start?.endsWith(tail), String(start))
  assert.doesNotMatch(stdout, /token\.env|EnvironmentFile|AF_INET|127\.0\.0\.1|@[A-Z_]+@/)
})

test('the devbox installer writes no token, and refuses unclear or mixed settings', t => {
  const home = tempDir(t)
  const none = ['--auth', 'none', '--allowed-hosts', HOST]
  const cases: readonly (readonly [string[], RegExp])[] = [
    [['--auth', 'none'], /needs --allowed-hosts/],
    [['--auth', 'none', '--allowed-hosts', '*'], /is not a host name/],
    [['--auth', 'none', '--allowed-hosts', `https://${HOST}`], /is not a host name/],
    [[...none, '--bind-host', '127.0.0.1'], /leave out --bind-host/],
    [[...none, '--allowed-domains', 'team.example'], /need --auth tailscale/],
    [[...none, '--allowed-accounts', 'a@team.example'], /need --auth tailscale/],
    [['--auth', 'token', '--allowed-hosts', HOST], /--allowed-hosts needs --auth none/],
    [
      ['--allowed-domains', 'team.example', '--allowed-hosts', HOST],
      /--allowed-hosts needs --auth none/,
    ],
  ]
  for (const [args, message] of cases) {
    const { status, stderr } = install(home, args)
    assert.equal(status, 2, args.join(' '))
    assert.match(stderr, message)
  }
  assert.deepEqual(readdirSync(home), [])

  const { status, stderr } = install(home, [
    '--auth',
    'none',
    '--allowed-hosts',
    `${HOST.toUpperCase()}, devbox:4180`,
  ])
  assert.equal(status, 0, stderr)
  const config = join(home, '.config/kovo-run-viewer')
  assert.deepEqual(readdirSync(config), ['kovo-run-viewer-devbox.service'])
  const unit = readFileSync(join(config, 'kovo-run-viewer-devbox.service'), 'utf8')
  assert.ok(unit.includes(` --auth none --allowed-hosts "${HOST},devbox:4180"\n`), unit)
})
