/**
 * A server that crashes at each start has no scans to lose, and an upgrade (or going back) is what repairs it. Docker lists its
 * container as running while it waits for the next start, so `kovo upgrade` must not take it for a server at work. A server that runs
 * and does not answer yet still counts as one, unless the server of this version has never been healthy here. What Kovo then advises
 * fits what Docker says, and `kovo login` gives no link that no server would take.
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
import { cmdLogin, resolveStackConfig, writeState } from '../packages/cli/src/stack.mjs'
import { createContext } from '../packages/cli/src/util.mjs'
import { encodePayload } from '../packages/cli/src/wire.mjs'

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

test('a server of this version that was never healthy here has no scans, and any other one that is silent may have', async t => {
  const home = tempHome(t)
  for (const code of ['ECONNRESET', 'timed out']) {
    const silent = [home, 'kovo', dockerWith(home, RUNS), noAnswer(code)]
    for (const worked of ['none', 'older']) {
      started(home, { server: 'this', worked })
      await goesOn(checks(...silent))
      const { ctx } = computer(...silent)
      assert.equal((await sandboxUse(ctx, home)).scans.kind, 'none')
    }
    // It was healthy; the older one still runs, as no start of this one came so far.
    for (const state of [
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
