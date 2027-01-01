/**
 * A server that crashes at each start has no scans to lose, and an upgrade (or going back) is what repairs it. Docker lists its
 * container as running while it waits for the next start, so `kovo upgrade` must not take it for a server at work. A server that runs
 * and does not answer yet still counts as one.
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
import { resolveStackConfig } from '../packages/cli/src/stack.mjs'
import { createContext } from '../packages/cli/src/util.mjs'

const COMMANDS = [
  { verb: 'upgrade', doing: 'upgrading', does: 'Upgrading restarts Kovo' },
  { verb: 'go back', doing: 'going back', does: 'Going back stops Kovo' },
]

function tempHome(t) {
  const home = mkdtempSync(join(tmpdir(), 'kovo-crash-loop-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  return home
}

/** The check that both commands make before they change anything, while nobody listens at Kovo's address. */
function checks(home, project, docker) {
  const argv = args => ['docker', ...args]
  const ctx = createContext({
    ...{ env: { KOVO_COMPOSE_PROJECT: project }, homedir: home, platform: 'linux' },
    request: async () => {
      throw Object.assign(new Error('refused'), { code: 'ECONNREFUSED' })
    },
    runner: async (_command, args) => docker(args),
  })
  const publish = async () => ({ kind: 'ok' })
  const runtime = { kind: 'ready', engine: 'docker', dockerHost: null, publish }
  ctx.stackRuntime = { ...runtime, dockerArgv: argv, composeArgv: argv }
  const config = resolveStackConfig(ctx, home)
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

for (const restarting of [true, false])
  test(`a container with Restarting=${restarting}: ${restarting ? 'the command goes on' : 'the command is refused'}`, async t => {
    const home = tempHome(t)
    const container = {
      ...{ Id: 'f00d', Name: '/kovo-kovo-1', Image: 'sha256:1', Created: '', Mounts: [] },
      Config: { Image: 'kovo', Labels: labelsOf(home, 'kovo') },
      State: { Running: true, Restarting: restarting },
      NetworkSettings: { Networks: {} },
    }
    const commands = checks(home, 'kovo', args => {
      const at = args.indexOf('--format')
      const stdout =
        args[0] === 'ps' ? 'f00d\n' : at >= 0 ? `${printed(args[at + 1], container)}\n` : ''
      return { code: 0, stdout, stderr: '' }
    })
    await (restarting ? goesOn : isRefused)(commands)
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
