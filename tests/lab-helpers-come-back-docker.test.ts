/**
 * What Kovo adds to a lab comes back on a real engine, with its network gate and a stand-in for `kovo-ext`: the app of the lab has a
 * restart policy, so Docker brings it back after a restart of the computer, and the helpers have none.
 *
 * - `kovo setup` starts the helpers that are off, and the app keeps its container and its start time;
 * - so it does for the lab of another app than the one it is for, one lab after the other;
 * - the stop script of Kovo's Docker writes the helpers down before the app, and its start brings them back in that order.
 *
 * Runs only under `KOVO_REQUIRE_DOCKER_TESTS=1`, and then fails when there is no engine. It pulls one pinned image. The script would
 * stop every lab in the engine, so it gets a docker program that lists the containers of this lab only.
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test, { type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import { promisify } from 'node:util'
import { harness } from './helpers/cli-setup-harness.ts'
import { strangerOwned } from './helpers/owner-labels.ts'

const SRC = resolve(import.meta.dirname, '..', 'packages', 'cli', 'src')
const cli = (file: string) => import(pathToFileURL(join(SRC, file)).href)
const { GATE_IMAGE }: any = await cli('node-image.mjs')
const { labBoot, labProjectName }: any = await cli('lab-boot.mjs')
const { labLive, labRestore }: any = await cli('lab-restore.mjs')
const { guestLabsScript }: any = await cli('runtime/linux-lab-shutdown.mjs')

const it = { skip: process.env['KOVO_REQUIRE_DOCKER_TESTS'] !== '1' }
const SHOWN = '.kovo/lab.compose.yml'
const PROJECT_LABEL = 'com.docker.compose.project'
const HELPERS = ['kovo-egress', 'kovo-ext']
type Res = { code: number; stdout: string; stderr: string }
type Options = { input?: Buffer; env?: Record<string, string> }

const execFileAsync = promisify(execFile)
/** One program run to its end, whatever its exit code. */
async function run(program: string, args: string[], { input, env = {} }: Options = {}) {
  const running = execFileAsync(program, args, {
    maxBuffer: Infinity,
    env: { ...process.env, ...env },
  })
  running.child.stdin?.on('error', () => {}).end(input)
  return running.then(
    ({ stdout, stderr }): Res => ({ code: 0, stdout, stderr }),
    (error): Res => ({
      code: Number(error.code) || 1,
      stdout: error.stdout,
      stderr: error.stderr,
    }),
  )
}
const docker = (args: string[], options?: Options) => run('docker', args, options)
const did = async (args: string[], options?: Options) => {
  const res = await docker(args, options)
  assert.equal(res.code, 0, `docker ${args.slice(0, 3).join(' ')}: ${res.stderr}`)
  return res.stdout.trim()
}

/** What stands in for Kovo's server and its `kovo-ext`: a container with a data volume, and three open ports. */
const EXT = `for (const port of [8080, 8081, 2525]) process.getBuiltinModule("node:net").createServer(s => s.destroy()).listen(port)`
const LAB = `services:
  web:
    image: ${GATE_IMAGE}
    init: true
    restart: POLICY
    command: ['node', '-e', 'require("http").createServer((q, a) => a.end("ok")).listen(3000)']
    expose: ['3000']
`

function writeApp(repo: string, policy: string) {
  mkdirSync(join(repo, '.kovo'), { recursive: true })
  writeFileSync(join(repo, SHOWN), LAB.replace('POLICY', policy))
  writeFileSync(join(repo, '.kovo/lab.json'), '{}')
}

/** A finished setup whose lab the real boot has started, with the app under this restart policy. */
async function bootedLab(t: TestContext, policy: string) {
  const h = harness(t)
  const project = labProjectName(h.repo)
  const projects = [project]
  const server = `kovo-helpers-server-${randomBytes(4).toString('hex')}`
  t.after(async () => {
    const mine = async (of: string, ...list: string[]) =>
      (await docker([...list, '--filter', `label=${PROJECT_LABEL}=${of}`])).stdout
        .split(/\s+/)
        .filter(Boolean)
    await docker(['rm', '-f', '-v', server])
    for (const of of projects) {
      const containers = await mine(of, 'ps', '-aq')
      if (containers.length > 0) await docker(['rm', '-f', '-v', ...containers])
      for (const kind of ['volume', 'network'])
        for (const name of await mine(of, kind, 'ls', '-q')) await docker([kind, 'rm', name])
    }
    await docker(['volume', 'rm', server])
    await docker(['rmi', server])
  })
  writeApp(h.repo, policy)
  const image = `FROM ${GATE_IMAGE}\nRUN mkdir -p /app/scripts && echo '${EXT}' > /app/scripts/lab-ext.ts\n`
  await did(['build', '-t', server, '-'], { input: Buffer.from(image) })
  await did([
    ...[
      'run',
      '-d',
      ...strangerOwned,
      '--init',
      '--name',
      server,
      '--label',
      `${PROJECT_LABEL}=${server}`,
    ],
    ...['--label', 'com.docker.compose.service=kovo', '-e', 'KOVO_ALLOW_LOCAL_LAB=1'],
    ...['-v', `${server}:/data`, server, 'sleep', '600'],
  ])
  const engine = {
    ...{ kovoProject: server, docker },
    compose: (args: string[], options?: Options) => docker(['compose', ...args], options),
    sandbox: { homedir: h.home, env: {}, sleep: async () => {}, now: Date.now },
  }
  const answers: Record<string, unknown> = {
    createProject: { id: '00000000-0000-4000-8000-0000000000eb' },
    workspaceData: { projects: [] },
  }
  const real = { engine, rpc: async (name: string) => answers[name] ?? { hosts: [] }, fetch }
  let restores = 0
  Object.assign(h.setup, {
    labEngine: () => engine,
    labBoot: (ctx: object, input: object) =>
      labBoot(ctx, { ...input, ...real, service: 'web', port: 3000 }),
    labRestore: (ctx: object, input: object) => {
      restores++
      return labRestore(ctx, { ...input, ...real })
    },
    labLive: (ctx: object, _engine: object, home: string, repo: string, deadline: number) =>
      labLive(ctx, engine, home, repo, async () => true, deadline),
  })
  const runner = async (cmd: string) => ({ code: 1, stdout: '', stderr: `no ${cmd} here` })
  const call = (...args: string[]) => h.cli([...args, '--json'], { runner })
  const done = await call('setup', '--skip-model-key', '--app-current')
  assert.equal(done.data.complete, true, done.stdout)
  /** The lab of a second app, which setup is not for. */
  const other = async () => {
    const repo = join(h.repo, '..', 'other')
    projects.push(labProjectName(repo))
    writeApp(repo, policy)
    const booted = await h.cli(['lab', 'boot', '--repo', repo], { runner })
    assert.equal(booted.code, 0, booted.stdout + booted.stderr)
    return { repo, container: (service: string) => `${labProjectName(repo)}-${service}-1` }
  }
  const container = (service: string) => `${project}-${service}-1`
  const stateOf = async (service: string, of = container) => {
    const format = '{{.ID}} {{.State.StartedAt}} {{.State.Running}}'
    const [id, startedAt, running] = (
      await did(['inspect', '--format', format, of(service)])
    ).split(' ')
    return { id, startedAt, running: running === 'true' }
  }
  return { ...h, project, container, stateOf, call, other, restored: () => restores }
}

test('setup starts the helpers that are off, and the app runs on', it, async t => {
  const lab = await bootedLab(t, 'always')
  assert.equal((await lab.call('status')).data.complete, true)
  const before = await lab.stateOf('web')
  await did(['stop', ...HELPERS.map(lab.container)])

  const status = await lab.call('status')
  assert.deepEqual(status.data.live, { kind: 'lab_part_off', off: HELPERS }, status.stdout)
  assert.equal((await lab.stateOf('kovo-egress')).running, false, 'status changes nothing')

  const began = Date.now()
  const setup = await lab.call('setup')
  t.diagnostic(`setup brought them back in ${Math.round((Date.now() - began) / 100) / 10} s`)
  assert.equal(setup.data.complete, true, setup.stdout)
  for (const name of HELPERS) assert.equal((await lab.stateOf(name)).running, true, name)
  assert.deepEqual(await lab.stateOf('web'), before, 'the same container since the same moment')
  assert.equal(lab.restored(), 1)
  assert.equal((await lab.call('setup')).data.complete, true)
  assert.equal(lab.restored(), 1, 'a whole lab is not started again')
})

test(
  'setup for one app starts the helpers of the other lab too, whose app runs on',
  it,
  async t => {
    const lab = await bootedLab(t, 'always')
    const other = await lab.other()
    const before = await lab.stateOf('web', other.container)
    // What a restart of Docker leaves of both.
    await did(['stop', ...HELPERS.flatMap(name => [lab.container(name), other.container(name)])])

    const status = await lab.call('status')
    const named = status.envelope!.warnings.filter(
      ({ code }: { code: string }) => code === 'lab_part_off',
    )
    assert.equal(named.length, 1, status.stdout)
    assert.ok(named[0].message.includes(`\`kovo lab boot --repo ${other.repo} --json\``))

    const setup = await lab.call('setup')
    assert.equal(setup.data.complete, true, setup.stdout)
    assert.equal(lab.restored(), 2)
    for (const name of HELPERS) {
      assert.equal((await lab.stateOf(name)).running, true, name)
      assert.equal((await lab.stateOf(name, other.container)).running, true, name)
    }
    assert.deepEqual(await lab.stateOf('web', other.container), before)
    assert.equal((await lab.call('setup')).data.complete, true)
    assert.equal(lab.restored(), 2, 'whole labs are not started again')
  },
)

test(
  'an orderly stop writes the helpers down, and the start brings them back first',
  it,
  async t => {
    const lab = await bootedLab(t, 'unless-stopped')
    const dir = mkdtempSync(join(tmpdir(), 'kovo-helpers-script-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const real = (await run('sh', ['-c', 'command -v docker'])).stdout.trim()
    const mine = `--filter label=${PROJECT_LABEL}=${lab.project}`
    const only = `#!/bin/sh\nif [ "$1" = ps ]; then shift; set -- ps ${mine} "$@"; fi\nexec '${real}' "$@"\n`
    writeFileSync(join(dir, 'docker'), only, { mode: 0o755 })
    const list = join(dir, 'labs-to-start')
    writeFileSync(join(dir, 'labs'), guestLabsScript(list, join(dir, 'times')), { mode: 0o755 })
    const script = async (verb: string) => {
      const res = await run(join(dir, 'labs'), [verb], {
        env: { PATH: `${dir}:${process.env['PATH']}` },
      })
      assert.equal(res.code, 0, res.stderr)
    }
    await script('stop')
    const order = [...HELPERS, 'web']
    const ids = await Promise.all(order.map(async name => (await lab.stateOf(name)).id))
    const listed = readFileSync(list, 'utf8').trim().split('\n')
    assert.deepEqual([listed.slice(0, 2).sort(), listed[2]], [ids.slice(0, 2).sort(), ids[2]])
    assert.equal((await lab.stateOf('web')).running, false)

    await script('start')
    const states = await Promise.all(order.map(name => lab.stateOf(name)))
    assert.ok(states.every(state => state.running))
    const web = states[2]!
    assert.ok(states.slice(0, 2).every(state => state.startedAt < web.startedAt))
    assert.equal((await lab.call('status')).data.complete, true)
    assert.equal(lab.restored(), 0, 'nothing is left for setup to start')
  },
)
