/**
 * A server that crashes at each start has no scans to lose, and an upgrade (or going back) is what repairs it. Docker lists its
 * container as running while it waits for the next start, so `kovo upgrade` must not take it for a server at work. A server that runs
 * and does not answer yet still counts as one, also when Kovo has never seen it healthy. What Kovo then advises fits
 * what Docker says, and `kovo login` gives no link that no server would take.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { refuseWhileScanning } from '../packages/cli/src/active-scans.mjs'
import { writeSession } from '../packages/cli/src/rpc.mjs'
import { sandboxUse } from '../packages/cli/src/sandbox-use.mjs'
import { databaseWork } from '../packages/cli/src/server-refusal.mjs'
import { cmdBack } from '../packages/cli/src/stack-back.mjs'
import { cmdUpgrade } from '../packages/cli/src/stack-upgrade.mjs'
import {
  cmdLogin,
  materializeStack,
  resolveStackConfig,
  writeState,
} from '../packages/cli/src/stack.mjs'
import { createContext } from '../packages/cli/src/util.mjs'
import { encodePayload } from '../packages/cli/src/wire.mjs'
import { dockerIn } from './helpers/kovo-machines.mjs'

const COMMANDS = [
  { verb: 'upgrade', doing: 'upgrading', does: 'Upgrading restarts Kovo' },
  { verb: 'go back', doing: 'going back', does: 'Going back stops Kovo' },
]

function tempHome(t) {
  const home = mkdtempSync(join(tmpdir(), 'kovo-crash-loop-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  return home
}

const noAnswer = code => async () => {
  throw Object.assign(new Error(code), { code })
}

/** A computer with this Docker; `request`: what the address of Kovo does. */
function computer(home, project, docker, request = noAnswer('ECONNREFUSED')) {
  const argv = args => ['docker', ...args]
  let stdout = ''
  const ctx = createContext({
    ...{ env: { KOVO_COMPOSE_PROJECT: project }, homedir: home, platform: 'linux', request },
    ...{ runner: async (_command, args) => docker(args), stderr: () => {} },
    stdout: text => (stdout += text),
  })
  const publish = async () => ({ kind: 'ok' })
  const runtime = { kind: 'ready', engine: 'docker', dockerHost: null, publish }
  ctx.stackRuntime = { ...runtime, dockerArgv: argv, composeArgv: argv }
  return { ctx, config: resolveStackConfig(ctx, home), said: () => stdout }
}

/** The check that both commands make before they change anything. */
function checks(home, project, docker, request) {
  const { ctx, config } = computer(home, project, docker, request)
  return COMMANDS.map(
    words => () => refuseWhileScanning(ctx, config, {}, { ...words, say: () => {} }),
  )
}

const labelsOf = (home, project) => ({
  'com.docker.compose.project': project,
  'com.docker.compose.service': 'kovo',
  'com.docker.compose.project.working_dir': home,
})

async function goesOn(commands) {
  for (const command of commands) assert.deepEqual(await command(), { checked: true, active: [] })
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
/** `/health` does this, and the list of scans has one at work. */
const withScan = health => async url => {
  if (String(url).endsWith('/health')) return health()
  const workspace = { projects: [], recentRuns: [], openRuns: [{ id: 'run-7', status: 'running' }] }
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

const realDocker = args => {
  const res = spawnSync('docker', args, { encoding: 'utf8', timeout: 60_000 })
  return { code: res.status ?? 1, stdout: res.stdout ?? '', stderr: res.stderr ?? '' }
}
/** An image with a shell that is here already: the test downloads nothing. */
const image = ['busybox:1.36', 'alpine:latest', 'node:24-alpine', 'kovo-worker:v4'].find(
  ref => realDocker(['image', 'inspect', '--format', '{{.Id}}', ref]).code === 0,
)

test(
  'on a real Docker: a server that crashes at each start is no server at work, and one that is slow to listen is',
  { skip: image === undefined && 'no Docker with a small image here' },
  async t => {
    const home = tempHome(t)
    /** @returns {{ id: string, commands: (() => Promise<unknown>)[] }} */
    const server = script => {
      const project = `kovo-test-${randomUUID().slice(0, 8)}`
      const labels = Object.entries(labelsOf(home, project)).flatMap(pair => [
        '--label',
        pair.join('='),
      ])
      const name = `${project}-kovo-1`
      t.after(() => realDocker(['rm', '-f', name]))
      const sandbox = ['--network', 'none', '--cap-drop', 'ALL', '--user', '65534:65534']
      const made = realDocker([
        ...['run', '-d', '--pull', 'never', '--restart', 'unless-stopped', '--name', name],
        ...[...sandbox, '--security-opt', 'no-new-privileges', ...labels],
        ...['--entrypoint', 'sh', image, '-c', script],
      ])
      assert.equal(made.code, 0, made.stderr)
      return { id: made.stdout.trim(), commands: checks(home, project, realDocker) }
    }
    const crashes = server('exit 1')
    const slow = server('sleep 600')

    // Docker doubles the wait before each start, from 0.1 s: after six starts the next one is seconds away.
    const state = ['inspect', '--format', '{{.RestartCount}} {{.State.Restarting}}', crashes.id]
    for (;;) {
      const [count, restarting] = realDocker(state).stdout.trim().split(' ')
      if (Number(count) >= 6 && restarting === 'true') break
      await delay(100, undefined, { signal: t.signal })
    }
    const listed = realDocker(['ps', '-q', '--no-trunc']).stdout.split('\n')
    assert.ok(listed.includes(crashes.id), 'control: Docker lists it among those that run')
    await goesOn(crashes.commands)
    await isRefused(slow.commands)
  },
)

test(
  'on a real Docker: a server that ends in the change of the database tries again, until a command starts it anew',
  { skip: image === undefined && 'no Docker with a small image here' },
  async t => {
    const home = tempHome(t)
    const project = `kovo-test-${randomUUID().slice(0, 8)}`
    const name = `${project}-kovo-1`
    t.after(() => realDocker(['rm', '-f', name]))
    const word = '{"code":"DATABASE_CHANGE","stage":"change","step":1,"of":2}'
    const made = realDocker([
      ...['run', '-d', '--pull', 'never', '--restart', 'unless-stopped', '--name', name],
      ...['--network', 'none', '--cap-drop', 'ALL', '--user', '65534:65534'],
      ...['--security-opt', 'no-new-privileges', '--entrypoint', 'sh', image],
      // It is at work until the signal ends it.
      ...['-c', `echo '${word}' >&2; trap 'exit 1' USR1 TERM; while :; do sleep 0.1; done`],
    ])
    assert.equal(made.code, 0, made.stderr)
    const { ctx, config } = computer(home, project, realDocker)
    const becomes = async kind => {
      while ((await databaseWork(ctx, config)).kind !== kind)
        await delay(50, undefined, { signal: t.signal })
    }
    await becomes('at_work')
    assert.equal(realDocker(['exec', name, 'kill', '-USR1', '1']).code, 0)
    await becomes('tries_again')
    assert.equal(realDocker(['stop', name]).code, 0)
    assert.equal((await databaseWork(ctx, config)).kind, 'stopped')
    assert.equal(realDocker(['start', name]).code, 0)
    await becomes('at_work')
  },
)
