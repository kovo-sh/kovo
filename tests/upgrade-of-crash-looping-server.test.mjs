/**
 * A server that crashes at each start has no scans to lose, and an upgrade (or going back) is what repairs it. Docker lists its
 * container as running while it waits for the next start, so `kovo upgrade` must not take it for a server at work. A server that runs
 * and does not answer yet still counts as one, also when Kovo has never seen it healthy. What Kovo then advises fits
 * what Docker says, and `kovo login` gives no link that no server would take.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { askBeforeNewServer, refuseWhileScanning } from '../packages/cli/src/active-scans.mjs'
import { writeSession } from '../packages/cli/src/rpc.mjs'
import { sandboxUse } from '../packages/cli/src/sandbox-use.mjs'
import { cmdBack } from '../packages/cli/src/stack-back.mjs'
import { cmdUpgrade } from '../packages/cli/src/stack-upgrade.mjs'
import { cmdLogin, materializeStack, writeState } from '../packages/cli/src/stack.mjs'
import { encodePayload } from '../packages/cli/src/wire.mjs'
import { dockerIn } from './helpers/kovo-machines.mjs'
import { checks, COMMANDS, computer, labelsOf, noAnswer } from './helpers/silent-kovo.mjs'

function tempHome(t) {
  const home = mkdtempSync(join(tmpdir(), 'kovo-crash-loop-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  return home
}

async function goesOn(commands) {
  for (const command of commands)
    assert.deepEqual(await command(), { checked: true, active: [], kept: [] })
}
async function isRefused(commands) {
  for (const command of commands)
    await assert.rejects(command(), /^CliError: Could not check for active scans \(/)
}

/** What `docker inspect --format` prints for a container, for a format of `{{json .A.B}}` parts. */
const printed = (format, container) =>
  format.replace(/\{\{json \.([\w.]+)\}\}/g, (_, path) =>
    JSON.stringify(path.split('.').reduce((value, key) => value?.[key], container) ?? null),
  )

const RUNS = { Running: true, Restarting: false, StartedAt: '2026-12-31T08:00:00Z' }
const WAITS = { ...RUNS, Restarting: true }
const NEVER_RAN = { Running: false, Restarting: false, StartedAt: '0001-01-01T00:00:00Z' }

/** A Docker with the container of the server in this state; `docker ps` without `-a` lists only one that runs. */
const dockerWith = (home, state) => args => {
  const container = {
    ...{ Id: 'f00d', Name: '/kovo-kovo-1', Image: 'sha256:1', Created: '', Mounts: [] },
    ...{ Config: { Image: 'kovo', Labels: labelsOf(home, 'kovo') }, RestartCount: 7 },
    ...{ State: state, NetworkSettings: { Networks: {} } },
  }
  const at = args.indexOf('--format')
  const isListed = state.Running || args.some(arg => /^-a|^--all$/.test(arg))
  const listed = isListed ? 'f00d\n' : ''
  const stdout = args[0] === 'ps' ? listed : at >= 0 ? `${printed(args[at + 1], container)}\n` : ''
  return { code: 0, stdout, stderr: '' }
}

for (const restarting of [true, false])
  test(`a container with Restarting=${restarting}: ${restarting ? 'the command goes on' : 'the command is refused'}`, async t => {
    const home = tempHome(t)
    const commands = checks(home, 'kovo', dockerWith(home, restarting ? WAITS : RUNS))
    await (restarting ? goesOn : isRefused)(commands)
  })

test('setup asks about a silent server that runs, and about none that ends at each start or that is still at its start', async t => {
  const home = tempHome(t)
  const lines = { again: 'kovo setup --json', now: 'kovo setup --force --json' }
  const ask = (state, flags = {}) => {
    const { ctx, config } = computer(home, 'kovo', dockerWith(home, state), noAnswer('ECONNRESET'))
    return askBeforeNewServer(ctx, config, { json: true, ...flags }, lines)
  }
  const healthy = { ...RUNS, Health: { Status: 'healthy' } }
  for (const state of [healthy, { ...RUNS, Health: { Status: 'unhealthy' } }])
    await assert.rejects(ask(state), error => {
      assert.equal(error.status, 'needs_human')
      assert.match(
        error.message,
        /could not check whether a scan .* runs since .*setup --force --json/,
      )
      return true
    })
  assert.deepEqual(await ask(healthy, { force: true }), [])
  // Right after a restart of the computer.
  assert.deepEqual(await ask({ ...RUNS, Health: { Status: 'starting' } }), [])
  for (const state of [WAITS, NEVER_RAN]) assert.deepEqual(await ask(state), [])
  // The start repairs the Docker first, and then it looks again.
  const broken = () => ({ code: 1, stdout: '', stderr: 'Cannot connect to the Docker daemon' })
  const { ctx, config } = computer(home, 'kovo', broken, noAnswer('ECONNRESET'))
  assert.deepEqual(await askBeforeNewServer(ctx, config, { json: true }, lines), [])
})

test('a silent server that says it changes its database has no scans, and kovo upgrade goes on with it', async t => {
  const home = tempHome(t)
  materializeStack(home)
  const CHANGE = '{"code":"DATABASE_CHANGE","stage":"change","step":1,"of":2}\n'
  const sandbox = dockerIn({ containers: new Map(), did: [] })
  let ups = 0
  const docker = args => {
    if (args[0] === 'logs') return { code: 0, stdout: '', stderr: CHANGE }
    if (args.includes('up')) ups++
    if (args[0] === 'ps' || args.slice(-3).join(' ') === 'ps -q kovo')
      return { code: 0, stdout: 'f00d\n', stderr: '' }
    const isAboutServer = args.some(arg => /\{\{json \.(State|RestartCount)|"Labels"/.test(arg))
    return (isAboutServer ? dockerWith(home, RUNS) : sandbox)(args)
  }
  await goesOn(checks(home, 'kovo', docker))
  const { ctx } = computer(home, 'kovo', docker)
  ctx.env.KOVO_DISABLE_UPDATE_CHECK = '1'
  ctx.readTextFile = () => {
    throw Object.assign(new Error('no such file'), { code: 'ENOENT' })
  }
  assert.equal(await cmdUpgrade(ctx, { dir: home, wait: false }), 0)
  assert.equal(ups, 1)
})

/** What `kovo-cli.json` says after a start: which server it was, and which one was healthy last. */
function started(home, { server, worked }) {
  const { pin } = computer(home, 'kovo', () => ({ code: 0, stdout: '', stderr: '' })).config
  const older = { kind: 'release', tag: 'v0.0.1' }
  const pinOf = { this: pin, older, none: null }
  writeState(home, {
    ...{ tag: pin.tag, server: { pinned: pinOf[server], running: {} }, worked: pinOf[worked] },
  })
}
const signIn = home => {
  const url = 'http://127.0.0.1:8000'
  writeSession(home, { url, origin: url, token: 'a'.repeat(64) })
}
const AT_WORK = { id: 'run-7', status: 'running' }
/** `/health` does this, and the list of scans has this one. */
const withScan =
  (health, scan = AT_WORK) =>
  async url => {
    if (String(url).endsWith('/health')) return health()
    const workspace = { projects: [], recentRuns: [], openRuns: [scan] }
    return {
      ...{ status: 200, headers: {} },
      text: JSON.stringify(encodePayload({ result: workspace }).t),
    }
  }

test('a silent server that is up may have scans, whatever Kovo has on record of it', async t => {
  const home = tempHome(t)
  for (const code of ['ECONNRESET', 'timed out']) {
    const silent = [home, 'kovo', dockerWith(home, RUNS), noAnswer(code)]
    for (const state of [
      { server: 'this', worked: 'none' },
      { server: 'this', worked: 'older' },
      { server: 'this', worked: 'this' },
      { server: 'older', worked: 'none' },
    ]) {
      started(home, state)
      await isRefused(checks(...silent))
      const { ctx } = computer(...silent)
      assert.equal((await sandboxUse(ctx, home)).scans.kind, 'unknown')
    }
  }
})

test('kovo upgrade --back asks for --force when the server of an upgrade --no-wait became healthy, began a scan and went silent', async t => {
  const home = tempHome(t)
  started(home, { server: 'older', worked: 'older' })
  materializeStack(home)
  signIn(home)
  let state = NEVER_RAN
  const stops = []
  const ok = stdout => ({ code: 0, stdout, stderr: '' })
  const sandbox = dockerIn({ containers: new Map(), did: [] })
  const docker = args => {
    if (args.includes('run') && args.at(-1) === 'look')
      return ok('{"kind":"database","form":7,"copy":null,"refusal":null}\n')
    if (args.includes('up')) state = RUNS
    if (args.slice(-3).join(' ') === 'ps -q kovo') return ok('f00d\n')
    if (args.includes('stop')) stops.push(args)
    const isAboutServer =
      args[0] === 'ps' || args.some(arg => /\{\{json \.State|"Labels"/.test(arg))
    return (isAboutServer ? dockerWith(home, state) : sandbox)(args)
  }
  let request = noAnswer('ECONNREFUSED')
  const { ctx, config } = computer(home, 'kovo', docker, (...args) => request(...args))
  ctx.env.KOVO_DISABLE_UPDATE_CHECK = '1'
  // Not the settings of the computer that runs this test.
  ctx.readTextFile = () => {
    throw Object.assign(new Error('no such file'), { code: 'ENOENT' })
  }
  assert.equal(await cmdUpgrade(ctx, { dir: home, wait: false }), 0)
  assert.equal(state, RUNS)

  const healthy = async () => ({ status: 200, headers: {}, text: 'ok' })
  request = withScan(healthy)
  await assert.rejects(
    refuseWhileScanning(ctx, config, {}, { ...COMMANDS[1], say: () => {} }),
    /^CliError: Active scan\(s\) in progress/,
  )
  const paused = { id: 'run-8', status: 'paused', sendsRequests: false }
  request = withScan(noAnswer('timed out'), paused)
  await assert.rejects(cmdBack(ctx, { dir: home }, null), /^CliError: Unfinished scan\(s\)/)
  const degraded = async url =>
    String(url).endsWith('/health')
      ? { status: 503, headers: {}, text: '{"status":"degraded"}' }
      : { status: 401, headers: {}, text: '' }
  for (const silent of [noAnswer('timed out'), degraded]) {
    request = silent
    await assert.rejects(cmdBack(ctx, { dir: home }, null), error => {
      assert.match(error.message, /^Could not check for active scans \(/)
      assert.match(error.hint, /--force to go back anyway\.$/)
      return true
    })
    assert.deepEqual(stops, [], 'the server with the scan goes on')
  }
  await assert.rejects(cmdBack(ctx, { dir: home, force: true }, null), /only stopped its server/)
  assert.equal(stops.length, 1)
})

test('a scan that the server names counts, also when nobody has seen that server healthy', async t => {
  const home = tempHome(t)
  started(home, { server: 'this', worked: 'none' })
  signIn(home)
  const healths = [async () => ({ status: 200, headers: {}, text: 'ok' }), noAnswer('timed out')]
  for (const health of healths)
    for (const command of checks(home, 'kovo', dockerWith(home, RUNS), withScan(health)))
      await assert.rejects(command(), /^CliError: Active scan\(s\) in progress/)
})

test('a healthy server that nobody could ask may have scans, also when nobody has seen it healthy before', async t => {
  const home = tempHome(t)
  started(home, { server: 'this', worked: 'none' })
  const healthy = async () => ({ status: 200, headers: {}, text: 'ok' })
  await isRefused(checks(home, 'kovo', dockerWith(home, RUNS), healthy))
})

test('a server whose container is not up has no scans, whatever its address answers', async t => {
  const home = tempHome(t)
  started(home, { server: 'this', worked: 'this' })
  signIn(home)
  const other = async () => ({ status: 200, headers: {}, text: '<html>another program</html>' })
  for (const state of [WAITS, NEVER_RAN])
    for (const request of [noAnswer('ECONNRESET'), noAnswer('timed out'), other])
      await goesOn(checks(home, 'kovo', dockerWith(home, state), request))
})

test('the advice is a sign-in only when the server answers and wants one', async t => {
  const home = tempHome(t)
  started(home, { server: 'this', worked: 'this' })
  const hintOf = async request => {
    const [command] = checks(home, 'kovo', dockerWith(home, RUNS), request)
    return command().then(
      () => assert.fail('not refused'),
      error => error.hint,
    )
  }
  const healthy = { status: 200, headers: {}, text: 'ok' }
  const gate = async url =>
    String(url).endsWith('/health') ? healthy : { ...healthy, status: 401 }
  assert.match(await hintOf(gate), /^Run `kovo login`.*--force to upgrade anyway\.$/, 'no session')
  for (const isSignedIn of [false, true]) {
    if (isSignedIn) signIn(home)
    const silent = await hintOf(noAnswer('ECONNRESET'))
    assert.doesNotMatch(silent, /kovo login/)
    assert.match(silent, /Docker says .* runs since 2026-12-31T08:00:00Z.* 7 times/)
    assert.match(silent, /again.*--force to upgrade anyway\.$/)
  }
  assert.match(await hintOf(gate), /^Run `kovo login`/, 'a session that ended')
})

test('kovo login of a server that does not run or answer gives no link, and names the command that starts it', async t => {
  const home = tempHome(t)
  const secret = 'b'.repeat(64)
  for (const [state, code] of [
    [WAITS, 'ECONNRESET'],
    [NEVER_RAN, 'ECONNREFUSED'],
    [RUNS, 'ECONNRESET'],
  ]) {
    // The files of the server can be read all the same.
    const docker = args =>
      args.includes('exec')
        ? { code: 0, stdout: secret, stderr: '' }
        : dockerWith(home, state)(args)
    for (const json of [true, false]) {
      const { ctx, said } = computer(home, 'kovo', docker, noAnswer(code))
      const error = json
        ? (assert.equal(await cmdLogin(ctx, { json, dir: home }), 1), JSON.parse(said()))
        : await cmdLogin(ctx, { dir: home }).then(
            () => assert.fail(said()),
            e => e,
          )
      const text = JSON.stringify(json ? error : [error.message, error.hint])
      assert.match(text, state === RUNS ? /Cannot reach Kovo/ : /Kovo does not run/)
      assert.match(text, /kovo up/)
      assert.ok(!(text + said()).includes(secret), text)
      if (json && state !== RUNS)
        assert.equal(error.remediation[0].command, `kovo up --dir ${home}`)
    }
  }
})
