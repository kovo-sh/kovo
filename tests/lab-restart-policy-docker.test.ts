/**
 * A running lab without a record of its last start, on a real engine and with the real `kovo setup`, `kovo status` and `kovo lab boot`, for
 * a lab with one service per restart policy that notes each of its starts in the lab's volume:
 *
 * - setup leaves the same containers running, with the same start times and networks, and takes their restart policies, once;
 * - one `kovo lab boot` gives the policies back and writes the record, with the same containers and data: while the lab runs, and after a
 *   restart of the engine, which leaves it off and named by status and setup;
 * - after that boot a restart of the engine starts the lab again.
 *
 * And a lab at rest with `restart: always`, with the mark of `kovo down` and no start record. After the first `kovo up` or `kovo setup` a restart of the engine, with the stop and start scripts of Kovo's Docker on Linux around it,
 * does not even try to start it, and `kovo setup`, `kovo up` and `kovo status` name it with its command.
 *
 * And one that runs although `kovo down` had stopped it, with a link on its path: setup stops it, keeps its containers and rows, and asks
 * the user.
 *
 * Kovo's server is a stand-in, and so is what a boot does around the containers; their start is the real one. The engine that restarts is
 * one of its own (`helpers/own-docker-engine.ts`): it restarts, and never that of this computer.
 * Runs only under `KOVO_REQUIRE_DOCKER_TESTS=1`. The two tests without a restart then use the engine of this computer, and fail when
 * there is none. The two with a restart skip, and say why, where this computer cannot run an engine of its own. It pulls one pinned image.
 */
import assert from 'node:assert/strict'
import {
  existsSync,
  mkdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { pathToFileURL } from 'node:url'
import { harness } from './helpers/cli-setup-harness.ts'
import {
  ownEngine,
  run,
  type Again,
  type Engine,
  type Options,
} from './helpers/own-docker-engine.ts'
import { strangerOwned } from './helpers/owner-labels.ts'

const SRC = resolve(import.meta.dirname, '..', 'packages', 'cli', 'src')
const cli = (file: string) => import(pathToFileURL(join(SRC, file)).href)
const { containerStops }: any = await cli('lab-boot-diagnostics.mjs')
const { GATE_IMAGE }: any = await cli('lab-egress.mjs')
const { LAB_COMPOSE_FILE, labProjectName }: any = await cli('lab-engine.mjs')
const { heldRestarts, markStoppedByDown, rememberLabFolder }: any = await cli('lab-folders.mjs')
const { writeLabRecord }: any = await cli('lab-record.mjs')
const { beginStart }: any = await cli('lab-stop.mjs')
const { bringLabUp }: any = await cli('lab-up-failure.mjs')
const { linuxPaths }: any = await cli('runtime/linux-host.mjs')
const { labsScript }: any = await cli('runtime/linux-lab-shutdown.mjs')
const { runCli }: any = await cli('cli.mjs')
// Not typed: a stand-in computer for the commands on Kovo's own stack.
const { SYSTEMS }: any = await import(new URL('./helpers/kovo-machines.mjs', import.meta.url).href)

const skip = process.env['KOVO_REQUIRE_DOCKER_TESTS'] !== '1' && 'set KOVO_REQUIRE_DOCKER_TESTS=1'
const POLICIES = {
  always: 'always:0',
  stopped: 'unless-stopped:0',
  failing: 'on-failure:3',
  plain: 'no:0',
}
const NONE = Object.fromEntries(Object.keys(POLICIES).map(name => [name, 'no:0']))
const APP =
  "require('fs').appendFileSync('/data/' + process.env.NAME, 'started\\n'); setInterval(() => {}, 1000)"
const LOCKED = { cap_drop: ['ALL'], security_opt: ['no-new-privileges:true'], network_mode: 'none' }
const asksAbout = (repo: string) => `Kovo does not know whether the lab of ${repo} still belongs`
const bootOf = (repo: string) => `kovo lab boot --repo ${repo} --same-app --json`
const POLICY = '{{.HostConfig.RestartPolicy.Name}}:{{.HostConfig.RestartPolicy.MaximumRetryCount}}'

/** An app with a lab on this engine, which setup has booted. `policies`: as `docker inspect` shows them, by service. */
async function labOn(
  t: TestContext,
  { env, image }: Omit<Engine, 'again'>,
  policies: Record<string, string>,
) {
  const SERVICES = Object.keys(policies)
  const docker = (args: string[], options?: Options) => run('docker', args, env, options)
  const ask = async (...args: string[]) => {
    const res = await docker(args)
    assert.equal(res.code, 0, `docker ${args.slice(0, 3).join(' ')}: ${res.stderr}`)
    return res.stdout.trim()
  }
  const h = harness(t)
  const repo = realpathSync(h.repo)
  const project: string = labProjectName(repo)
  const file = join(repo, LAB_COMPOSE_FILE)
  mkdirSync(dirname(file), { recursive: true })
  const services = Object.fromEntries(
    Object.entries(policies).map(([name, policy]) => [
      name,
      {
        ...{ image, restart: policy.replace(/:0$/, ''), stop_grace_period: '0s', ...LOCKED },
        ...{ volumes: ['data:/data'], environment: { NAME: name } },
        entrypoint: ['node', '-e', APP],
      },
    ]),
  )
  const labFile = JSON.stringify({ services, volumes: { data: {} } })
  writeFileSync(file, labFile)
  const compose = (args: string[], options?: Options) =>
    docker(['compose', '-p', project, '-f', file, ...args], options)
  const neighbour = `${project}-neighbour`
  t.after(async () => {
    await docker(['rm', '-f', neighbour])
    // The app folder is gone by now.
    const down = await docker(
      ['compose', '-p', project, '-f', '-', 'down', '--volumes', '--timeout', '0'],
      { input: Buffer.from(labFile) },
    )
    assert.equal(down.code, 0, down.stderr)
  })
  const config = await compose(['config', '--format', 'json'])
  assert.equal(config.code, 0, config.stderr)

  const id = (name: string) => `${project}-${name}-1`
  const each = async (format: string) =>
    Object.fromEntries(
      await Promise.all(
        SERVICES.map(async name => [name, await ask('inspect', '-f', format, id(name))]),
      ),
    )
  const containers = () =>
    each('{{.Id}} {{.State.Running}} {{.State.StartedAt}} {{json .NetworkSettings.Networks}}')
  const running = async () => {
    const on = await each('{{.State.Running}}')
    return SERVICES.filter(name => on[name] === 'true')
  }
  /** How often each service started: the rows in the lab's volume. */
  const starts = async () => {
    const read = `for (const n of ${JSON.stringify(SERVICES)}) console.log(require('fs').readFileSync('/data/' + n, 'utf8').trim().split('\\n').length)`
    const at = ['--network', 'none', '-v', `${project}_data:/data`, '--entrypoint', 'node', image]
    return (await ask('run', '--rm', ...at, '-e', read)).split('\n').map(Number)
  }

  const clock = { now: Date.now, sleep: (ms: number) => delay(ms) }
  const runner = (cmd: string, args: string[], options?: Options) => run(cmd, args, env, options)
  const engine = {
    ...{ kovoProject: `${project}-none`, docker, compose },
    sandbox: { ...clock, homedir: dirname(h.home), env: {}, runner, err: () => {} },
  }
  let boots = 0
  Object.assign(h.setup, {
    ...{ resolveChoice: undefined, listCandidates: undefined, labEngine: () => engine },
    labLive: async () =>
      (await running()).length > 0 ? { kind: 'live' } : { kind: 'down', reason: 'it exited' },
    labRestore: async () => assert.fail('nothing starts this lab by itself'),
    labBoot: async (_ctx: unknown, { labSource }: any) => {
      boots++
      await labSource()
      const begun = await beginStart(engine, h.home, project, repo, LAB_COMPOSE_FILE)
      assert.deepEqual(begun, { kind: 'begun' })
      const drops = Object.fromEntries(SERVICES.map(name => [name, { cap_drop: ['ALL'] }]))
      const up = await bringLabUp(clock, {
        ...{ attempt: 'boot', engine, lab: compose, recreate: false, seeded: new Set() },
        place: { root: repo, hostRoot: repo },
        boot: { project, before: await containerStops(engine, project) },
        override: JSON.stringify({ services: drops }),
        deadline: Date.now() + 120_000,
        model: JSON.parse(config.stdout),
      })
      assert.equal(up.kind, 'up', JSON.stringify(up))
      writeLabRecord(h.home, project, {
        ...{ projectId: '00000000-0000-4000-8000-0000000000ca', origin: 'http://always:3000' },
        ...{ hostPorts: [], database: { kind: 'none' } },
        restore: {
          ...{
            args: ['-p', project],
            override: '{"services":{}}',
            service: 'always',
            network: 'n',
            alias: 'a',
          },
          ...{ root: repo, composeFile: LAB_COMPOSE_FILE },
        },
      })
      rememberLabFolder(h.home, project, repo)
      return {
        ...{ kind: 'ready', origin: 'http://always:3000', projectId: 'project-1', vendors: [] },
        services: [{ name: 'always', healthy: true }],
        ...{ blockedHosts: [], baseImageRegistries: [], warnings: [] },
        buildHosts: { kind: 'not_built' },
      }
    },
  })
  const kovo = (...args: string[]) => h.cli([...args, '--json'], { cwd: dirname(repo), runner })
  const started = join(h.home, 'labs', `${project}.started-in`)

  const done = await kovo('setup', '--skip-model-key', '--app-folder', repo)
  assert.equal(done.data['complete'], true, done.stdout)
  assert.deepEqual([await running(), await each(POLICY), boots], [SERVICES, policies, 1])
  rmSync(started)

  const locked = ['--network', 'none', '--cap-drop', 'ALL', '--stop-timeout', '1']
  const idle = ['--entrypoint', 'node', image, '-e', 'setInterval(() => {}, 1000)']
  // Beside it a container of another lab, which Kovo's scripts and Docker start again.
  const label = `com.docker.compose.project=kovo-lab-${neighbour.slice(-20)}`
  const beside = ['--name', neighbour, '--label', label, '--restart', 'unless-stopped']
  await ask('run', '-d', ...strangerOwned, ...beside, ...locked, ...idle)
  /** The engine is through with what it starts by itself once the neighbour runs again, and a moment later. */
  const engineRestarts = async (restart: () => Promise<void>) => {
    const look = () => ask('inspect', '-f', '{{.State.Running}} {{.State.StartedAt}}', neighbour)
    const last = await look()
    await restart()
    for (let now = last; now === last || !now.startsWith('true'); now = await look())
      await delay(200)
    await delay(3_000)
  }
  return {
    ...{ h, repo, project, engine, env, ask, each, containers, running, starts, kovo, started },
    ...{ engineRestarts, ids: Object.keys(policies).map(id), boots: () => boots },
  }
}

async function setupThenBoot(t: TestContext, on: Engine) {
  const { again } = on
  const pc = await labOn(t, on, POLICIES)
  const { h, repo, project, each, containers, running, starts, kovo, started, engineRestarts } = pc
  const SERVICES = Object.keys(POLICIES)

  const before = await containers()
  let held: Record<string, string> | null = null
  for (const command of ['setup', 'status', 'setup']) {
    const answer = await kovo(command)
    assert.equal(answer.data['complete'], true, answer.stdout)
    // The lab goes on, so the message asks nothing. A warning says what the lab needs later.
    assert.doesNotMatch(answer.data.message, /Kovo does not know whether the lab/)
    const runs = `The lab of ${repo} runs, and Kovo does not start it again by itself until the user confirms the folder.`
    assert.equal(answer.stdout.split(runs).length, 2, answer.stdout)
    assert.ok(answer.stdout.includes(`\`${bootOf(repo)}\``), answer.stdout)
    assert.doesNotMatch(answer.stdout, /is off|stays off/)
    assert.deepEqual([await containers(), await each(POLICY)], [before, NONE])
    held ??= heldRestarts(h.home, project)
    assert.equal(Object.keys(held ?? {}).length, 3)
    assert.deepEqual(heldRestarts(h.home, project), held)
  }
  assert.deepEqual([existsSync(started), pc.boots()], [false, 1])

  if (again !== null) {
    await engineRestarts(again.restart)
    assert.deepEqual(await running(), [])
    for (const command of ['status', 'setup', 'status']) {
      const answer = await kovo(command)
      const status = command === 'status' ? 'ok' : 'needs_human'
      assert.deepEqual([answer.envelope?.status, answer.data['complete']], [status, false])
      const { message } = answer.data
      assert.ok(message.includes(asksAbout(repo)), message)
      assert.ok(message.includes(`\`${bootOf(repo)}\``), message)
    }
    assert.deepEqual([await running(), pc.boots()], [[], 1])
  }

  const booted = await kovo('lab', 'boot', '--repo', repo, '--same-app')
  assert.equal(booted.envelope?.status, 'ok', booted.stdout)
  assert.deepEqual([await running(), await each(POLICY), pc.boots()], [SERVICES, POLICIES, 2])
  assert.equal(JSON.parse(readFileSync(started, 'utf8')).real, repo)
  assert.deepEqual(heldRestarts(h.home, project), {})
  // The same containers and rows. The boot of a lab that runs starts none of them anew.
  if (again === null) assert.deepEqual(await containers(), before)
  const ids = (all: Record<string, string>) => Object.values(all).map(text => text.split(' ')[0])
  assert.deepEqual(ids(await containers()), ids(before))
  assert.deepEqual(
    await starts(),
    SERVICES.map(() => (again === null ? 1 : 2)),
  )

  assert.equal((await kovo('setup')).data['complete'], true)
  assert.deepEqual(await each(POLICY), POLICIES)
  if (again === null) return
  await engineRestarts(again.restart)
  assert.deepEqual(await running(), ['always', 'stopped', 'failing'])
}

/** `restart: always` and nothing else, as many a lab has it. */
const ALWAYS = { web: 'always:0', db: 'always:0' }

async function atRestWithPolicies(t: TestContext, on: Engine & { again: Again }) {
  const pc = await labOn(t, on, ALWAYS)
  const { h, repo, project, ask, each, running, kovo, started, engineRestarts } = pc
  /** `kovo up` with the same Kovo folder. Its own stack is a stand-in, the lab is on the real engine. */
  const machine = SYSTEMS.macOS.make(t)
  const up = async () => {
    let stdout = ''
    const code = await runCli(['up', '--no-wait', '--json'], {
      env: { PATH: '/none', KOVO_HOME: h.home, KOVO_DISABLE_UPDATE_CHECK: '1' },
      ...{ homedir: machine.homedir, cwd: machine.homedir, platform: machine.platform },
      ...{ now: Date.now, sleep: async () => {}, runner: machine.world.runner },
      readTextFile: () => {
        throw Object.assign(new Error('no such file'), { code: 'ENOENT' })
      },
      request: async (url: string) => assert.fail(url),
      ...{ stdout: (text: string) => (stdout += text), stderr: () => {} },
      setup: {
        labEngine: () => pc.engine,
        spawnJob: () => async () => assert.fail('nothing starts this lab by itself'),
      },
    })
    assert.equal(code, 0, stdout)
    return stdout
  }
  const commands: Record<string, () => Promise<string>> = {
    up,
    setup: async () => (await kovo('setup')).stdout,
    status: async () => (await kovo('status')).stdout,
  }

  // The scripts of Kovo's own Docker on Linux, with this engine as theirs.
  const p = linuxPaths(dirname(h.home), {})
  const xdg = join(dirname(h.home), 'xdg')
  for (const dir of [xdg, dirname(p.docker), dirname(p.labsToStart), dirname(p.stopTimes)])
    mkdirSync(dir, { recursive: true })
  symlinkSync(String(on.env['DOCKER_HOST']).slice('unix://'.length), join(xdg, 'docker.sock'))
  symlinkSync((await run('sh', ['-c', 'command -v docker'], process.env)).stdout.trim(), p.docker)
  const script = async (verb: string) => {
    const env = { ...process.env, XDG_RUNTIME_DIR: xdg }
    const done = await run('sh', ['-c', labsScript(p), 'sh', verb], env)
    assert.equal(done.code, 0, done.stderr)
  }
  const restart = () =>
    engineRestarts(async () => {
      await script('stop')
      await on.again.restart()
      await script('start')
    })
  const last = () => each('{{.State.StartedAt}} {{.State.FinishedAt}} [{{.State.Error}}]')

  for (const first of ['up', 'setup'] as const) {
    rmSync(started, { force: true })
    markStoppedByDown(h.home, project, repo)
    await ask('stop', '-t', '0', ...pc.ids)
    assert.deepEqual(await each(POLICY), ALWAYS)
    if (first === 'up') {
      await restart()
      assert.deepEqual(await running(), Object.keys(ALWAYS), 'control: before Kovo looked')
      await ask('stop', '-t', '0', ...pc.ids)
    }

    await commands[first]?.()
    assert.deepEqual(await each(POLICY), { web: 'no:0', db: 'no:0' })
    const atRest = await last()
    await restart()
    // A start that Docker tries and that fails leaves its error there.
    assert.deepEqual([await running(), await last()], [[], atRest], first)
    assert.ok(Object.values<string>(atRest).every(text => text.endsWith('[]')))
    for (const [name, command] of Object.entries(commands)) {
      const said = await command()
      assert.ok(said.includes(asksAbout(repo)), `${name}: ${said}`)
      assert.ok(said.includes(bootOf(repo)), `${name}: ${said}`)
    }
    assert.deepEqual([await running(), await last()], [[], atRest], first)

    assert.equal((await kovo('lab', 'boot', '--repo', repo, '--same-app')).envelope?.status, 'ok')
    assert.deepEqual([await running(), await each(POLICY)], [Object.keys(ALWAYS), ALWAYS])
  }
}

test(
  'a running lab without a start record loses its restart policies at setup, and one typed boot gives them back while it runs',
  { skip },
  async t => {
    const pulled = await run('docker', ['pull', '--quiet', GATE_IMAGE], process.env)
    assert.equal(pulled.code, 0, pulled.stderr)
    await setupThenBoot(t, { env: process.env, image: GATE_IMAGE, again: null })
  },
)

test(
  'a lab without a start record that runs behind a link although kovo down had stopped it stops at setup, with its containers and rows',
  { skip },
  async t => {
    const pulled = await run('docker', ['pull', '--quiet', GATE_IMAGE], process.env)
    assert.equal(pulled.code, 0, pulled.stderr)
    const pc = await labOn(t, { env: process.env, image: GATE_IMAGE }, ALWAYS)
    const other = `${pc.repo}-other`
    renameSync(pc.repo, other)
    symlinkSync(other, pc.repo)
    markStoppedByDown(pc.h.home, pc.project, pc.repo)
    const before = Object.values(await pc.each('{{.Id}}'))
    const answer = await pc.kovo('setup')
    assert.equal(answer.envelope?.status, 'needs_human', answer.stdout)
    const { message } = answer.data
    assert.ok(message.includes(`${pc.repo} is a link to ${other}`), message)
    assert.match(answer.stdout, /may have run on this lab's data\. Kovo stopped it/)
    assert.deepEqual([await pc.running(), await pc.each(POLICY)], [[], { web: 'no:0', db: 'no:0' }])
    assert.deepEqual([Object.values(await pc.each('{{.Id}}')), pc.boots()], [before, 1])
    assert.deepEqual(await pc.starts(), [1, 1])

    assert.equal(
      (await pc.kovo('lab', 'boot', '--repo', pc.repo, '--same-app')).envelope?.status,
      'ok',
    )
    assert.deepEqual([await pc.running(), await pc.each(POLICY)], [Object.keys(ALWAYS), ALWAYS])
    assert.equal(JSON.parse(readFileSync(pc.started, 'utf8')).real, other)
    assert.equal((await pc.kovo('setup')).data['complete'], true)
  },
)

test(
  'it is off after a restart of the engine, status and setup name it, and one typed boot brings it back for good',
  { skip },
  async t => {
    const own = await ownEngine(t)
    if ('missing' in own) return t.skip(`no engine of its own here: ${own.missing}`)
    await t.test('setup, restart, boot', nested => setupThenBoot(nested, own))
  },
)

test(
  'a lab at rest with restart: always and no start record: after setup or kovo up no restart of the engine tries to start it',
  { skip },
  async t => {
    const own = await ownEngine(t)
    if ('missing' in own) return t.skip(`no engine of its own here: ${own.missing}`)
    await t.test('at rest, looked at, restart', nested => atRestWithPolicies(nested, own))
  },
)
