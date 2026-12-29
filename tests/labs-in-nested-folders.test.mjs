/**
 * Kovo runs one lab of two whose app folders lie one inside the other, or are one folder under two names: the boot, the restore, setup,
 * status and `kovo lab stop`. The real commands run on a fake engine that keeps the containers of several labs.
 * `labs-in-nested-folders-docker.test.ts` does the same stop on a real engine.
 */
import assert from 'node:assert/strict'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  realpathSync,
  renameSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { takeJob } from '../packages/cli/src/background-job.mjs'
import { runCli } from '../packages/cli/src/cli.mjs'
import { LAB_COMPOSE_FILE, labBoot, labProjectName } from '../packages/cli/src/lab-boot.mjs'
import { labRestore } from '../packages/cli/src/lab-restore.mjs'
import { linuxPaths } from '../packages/cli/src/runtime/linux-host.mjs'
import { harness } from './helpers/cli-setup-harness.ts'
import { noProjects, withEgressFakes } from './helpers/lab-egress-engine.ts'

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const KOVO_ID = 'kovo0000ca11'
const NEVER = '0001-01-01T00:00:00Z'
const PROJECT_LABEL = 'com.docker.compose.project'
const clock = { now: () => 0, sleep: async () => {}, platform: 'linux' }

/** What `docker inspect --format` prints of a container. */
const print = (format, container) =>
  format.replace(/\{\{(.*?)\}\}/g, (_, expression) => {
    const [, asJson, label, path] =
      /^(json )?\(?(?:index \.Config\.Labels "(.*?)"|\.([\w.]+))\)?$/.exec(expression) ??
      assert.fail(expression)
    const value =
      label === undefined
        ? path.split('.').reduce((at, key) => at?.[key], container)
        : container.Config.Labels[label]
    return asJson ? JSON.stringify(value ?? null) : String(value ?? '')
  })

/** A computer with labs of one service each, by app folder. `home`: the Kovo home. */
function computer(t, home, top) {
  /** @type {Map<string, any>} one container per lab */
  const containers = new Map()
  const calls = []
  let seconds = 0
  const tick = () => new Date(Date.UTC(2026, 0, 1) + ++seconds * 1000).toISOString()
  const end = container =>
    Object.assign(container.State, { Status: 'exited', ExitCode: 137, FinishedAt: tick() })
  const run = container =>
    Object.assign(container.State, { Status: 'running', ExitCode: 0, StartedAt: tick() })
  const isRunning = project => containers.get(project)?.State.Status === 'running'
  const model = project => ({
    name: project,
    services: { web: { image: 'web:1', networks: { default: null }, expose: ['3000'] } },
    networks: { default: { name: `${project}_default` } },
  })
  const fakes = withEgressFakes({
    kovoProject: 'kovo',
    compose: async args => {
      const project = args[args.indexOf('-p') + 1]
      const verb = ['config', 'up', 'ps', 'stop', 'down', 'logs'].find(one => args.includes(one))
      if (verb === 'config') return ok(JSON.stringify(model(project)))
      if (verb === 'up') {
        calls.push(`up ${project}`)
        const Labels = { 'com.docker.compose.service': 'web', [PROJECT_LABEL]: project }
        const fresh = {
          ...{ Id: `web-of-${project}`, Created: tick(), Mounts: [], Config: { Labels } },
          HostConfig: { RestartPolicy: { Name: 'no', MaximumRetryCount: 0 } },
          State: { Status: 'created', ExitCode: 0, StartedAt: NEVER, FinishedAt: NEVER, Error: '' },
        }
        if (!containers.has(project)) containers.set(project, fresh)
        if (!isRunning(project)) run(containers.get(project))
      }
      if (['stop', 'down'].includes(verb) && isRunning(project)) end(containers.get(project))
      const one = containers.get(project)
      if (verb !== 'ps' || one === undefined) return ok()
      const { Status, ExitCode } = one.State
      const row = { ID: one.Id, Service: 'web', State: Status, ExitCode, Health: '' }
      return ok(JSON.stringify(row))
    },
    docker: async args => {
      const cmd = args.join(' ')
      const asked = [...containers.values()].filter(({ Id }) => args.includes(Id))
      const label = new RegExp(`label=${PROJECT_LABEL}=(kovo-lab-\\S+)`).exec(cmd)?.[1]
      if (args[0] === 'ps' && label !== undefined) {
        const isListed = args[1].includes('a') ? containers.has(label) : isRunning(label)
        return ok(isListed ? `${containers.get(label).Id}\n` : '')
      }
      if (cmd.startsWith('ps -a --filter id='))
        return ok(
          [...containers]
            .filter(([, { Id }]) => cmd.includes(`id=${Id} `))
            .map(([project]) => `${project} ${project}-web-1\n`)
            .join(''),
        )
      if (cmd.startsWith('ps -q --filter label='))
        return ok(cmd.includes('=kovo-lab-') ? '' : `${KOVO_ID}\n`)
      if (args.at(-1) === KOVO_ID && cmd.includes('.Config.Env'))
        return ok('["KOVO_ALLOW_LOCAL_LAB=1"]\n')
      if (args.at(-1) === KOVO_ID && cmd.includes('.NetworkSettings.Networks'))
        return ok(
          `${JSON.stringify(Object.fromEntries([...containers.keys()].map(p => [`${p}_default`, {}])))}\n`,
        )
      if (args.includes('inspect') && asked.length > 0) {
        const format = args[args.indexOf('--format') + 1]
        return ok(asked.map(container => `${print(format, container)}\n`).join(''))
      }
      if (args[0] === 'update') {
        const [Name, retries = '0'] = args[2].split(':')
        const RestartPolicy = { Name, MaximumRetryCount: Number(retries) }
        for (const container of asked) Object.assign(container.HostConfig, { RestartPolicy })
      }
      if (args[0] === 'stop') for (const container of asked) end(container)
      if (args[0] === 'exec' && args[2] === 'node') return ok('200\n')
      if (args[0] === 'exec' && args[2] === 'id') return ok('10001\n')
      return ok()
    },
  })
  const homedir = join(top, 'user')
  mkdirSync(homedir, { recursive: true })
  const sandbox = {
    ...{ homedir, env: {}, now: () => 0, sleep: async () => {}, err: () => {} },
    runner: async () => ok(),
  }
  const engine = { ...fakes, sandbox }
  const answers = {
    createProject: { id: '00000000-0000-4000-8000-0000000000ca' },
    registerLabVendorRoutes: { hosts: [] },
    workspaceData: { projects: [] },
  }
  /** The app in the folder `rel`, by that name of it. */
  const app = rel => {
    const repo = join(top, rel)
    if (!existsSync(join(repo, LAB_COMPOSE_FILE))) {
      mkdirSync(dirname(join(repo, LAB_COMPOSE_FILE)), { recursive: true })
      writeFileSync(join(repo, LAB_COMPOSE_FILE), 'services:\n  web:\n    image: web:1\n')
      writeFileSync(join(repo, '.kovo/lab.json'), '{"externalServices":[]}')
    }
    const project = labProjectName(repo)
    const both = { repo, engine, home, onProgress: () => {} }
    const labSource = async () => ({ kind: 'host', path: repo })
    return {
      ...{ repo, project },
      container: () => containers.get(project),
      isRunning: () => isRunning(project),
      boot: () =>
        labBoot(
          { cwd: repo, ...clock, runner: async () => ok() },
          {
            ...{ ...both, labSource, composeFile: LAB_COMPOSE_FILE, service: 'web', port: 3000 },
            ...{ knownProjectId: null, learnBuildHosts: false, force: false },
            rpc: async method => answers[method] ?? assert.fail(method),
            enableLocalLab: async () => assert.fail('consent already given'),
          },
        ),
      restore: () => labRestore(clock, { ...both, labSource, rpc: noProjects }),
      policy: (Name, MaximumRetryCount = 0) =>
        Object.assign(containers.get(project).HostConfig, {
          RestartPolicy: { Name, MaximumRetryCount },
        }),
      stops: () => end(containers.get(project)),
      runs: () => run(containers.get(project)),
      /** An older Kovo started it: it wrote down no folder. */
      isOlder: () => rmSync(join(home, 'labs', `${project}.started-in`), { force: true }),
    }
  }
  return { app, calls, containers, engine, home, homedir, top }
}

function apps(t) {
  const top = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-nested-labs-')))
  t.after(() => rmSync(top, { recursive: true, force: true }))
  return computer(t, join(top, 'kovo-home'), top)
}

const isReady = result => assert.equal(result.kind, 'ready', JSON.stringify(result))
/** Two labs whose containers are there, both stopped. */
async function both(pc, ...names) {
  const labs = names.map(pc.app)
  for (const lab of labs) {
    isReady(await lab.boot())
    lab.stops()
  }
  pc.calls.length = 0
  return labs
}
/** The start was refused before anything of the lab started, for the lab of `other`. */
function isRefusedFor(pc, result, other) {
  assert.equal(result.kind, 'failed', JSON.stringify(result))
  const command = `kovo lab stop --app-folder ${other.repo} --json`
  for (const part of [other.project, other.repo, command, 'its data stays'])
    assert.ok(result.hint.includes(part), `${part} is not in: ${result.hint}`)
  assert.deepEqual(
    result.fixes.map(fix => fix.command),
    [command],
  )
  assert.deepEqual(pc.calls, [])
}
const ORDERS = {
  'the folder around it': ['shop', 'shop/api'],
  'a folder inside': ['shop/api', 'shop'],
}

for (const [what, [first, second]] of Object.entries(ORDERS))
  for (const start of ['boot', 'restore'])
    test(`a ${start} waits until the lab of ${what} is stopped`, async t => {
      const pc = apps(t)
      const [other, lab] = await both(pc, first, second)
      other.runs()
      isRefusedFor(pc, await lab[start](), other)
      assert.deepEqual([other.isRunning(), lab.isRunning()], [true, false])

      // One that is stopped, and that nothing starts by itself, does not count.
      other.stops()
      for (const policy of ['no', 'unless-stopped']) {
        other.policy(policy)
        isReady(await lab[start]())
        lab.stops()
      }
    })

test('a stopped lab counts when Docker or the start list of Kovo starts it by itself', async t => {
  const pc = apps(t)
  const [outer, inner] = await both(pc, 'shop', 'shop/api')
  for (const policy of ['always', 'on-failure']) {
    outer.policy(policy)
    isRefusedFor(pc, await inner.boot(), outer)
  }
  outer.container().State.ExitCode = 0
  isReady(await inner.boot())
  inner.stops()
  pc.calls.length = 0
  outer.policy('unless-stopped')
  const { labsToStart } = linuxPaths(pc.homedir, {})
  mkdirSync(dirname(labsToStart), { recursive: true })
  writeFileSync(labsToStart, `${outer.container().Id}\n`)
  isRefusedFor(pc, await inner.boot(), outer)
})

test('two apps side by side in one repository run together, and so does one lab for a repository', async t => {
  const pc = apps(t)
  mkdirSync(join(pc.top, 'mono/.git'), { recursive: true })
  const labs = ['mono/web', 'mono/web-2', 'mono/api', 'shop'].map(pc.app)
  for (const lab of labs) isReady(await lab.boot())
  for (const lab of labs) isReady(await lab.restore())
  assert.deepEqual(
    labs.map(lab => lab.isRunning()),
    [true, true, true, true],
  )
})

test('two names of one folder are one folder, and a link on the way is followed', async t => {
  const pc = apps(t)
  const shop = pc.app('shop')
  mkdirSync(join(pc.top, 'else/where'), { recursive: true })
  symlinkSync(join(pc.top, 'shop'), join(pc.top, 'by-link'))
  mkdirSync(join(pc.top, 'shop/packages'))
  symlinkSync(join(pc.top, 'else/where'), join(pc.top, 'shop/packages/linked'))
  isReady(await shop.boot())
  pc.calls.length = 0
  for (const name of ['by-link', 'by-link/api', 'shop/packages/linked'])
    isRefusedFor(pc, await pc.app(name).boot(), shop)
  isReady(await pc.app('else/other').boot())
})

/** Both labs run, as an older Kovo left them. */
async function bothRun(pc, names = ['shop', 'shop/api']) {
  const labs = await both(pc, ...names)
  for (const lab of labs) {
    lab.isOlder()
    lab.runs()
  }
  return labs
}
const saidOf = ({ warnings }) =>
  warnings.filter(({ code }) => code === 'lab_stopped').map(({ message }) => message)

for (const start of ['boot', 'restore'])
  test(`of two nested labs that run already, the next ${start} stops the inner one and says so once`, async t => {
    const pc = apps(t)
    const [outer, inner] = await bothRun(pc)
    inner.policy('always')
    const result = await outer[start]()
    isReady(result)
    assert.deepEqual([outer.isRunning(), inner.isRunning()], [true, false])
    assert.equal(inner.container().HostConfig.RestartPolicy.Name, 'no')
    const [said, ...more] = saidOf(result)
    assert.match(said, /^Kovo stopped the lab of \S+\/shop\/api and kept its data: /)
    assert.deepEqual(more, [])
    assert.deepEqual(saidOf(await outer[start]()), [])
  })

test('a restore of the inner one of two that run stops it, and names the outer one', async t => {
  const pc = apps(t)
  const [outer, inner] = await bothRun(pc)
  const result = await inner.restore()
  isRefusedFor(pc, result, outer)
  assert.match(result.hint, /Kovo stopped the lab of \S+\/shop\/api and kept its data/)
  assert.deepEqual([outer.isRunning(), inner.isRunning()], [true, false])
})

test('of two labs of one folder that run already, the one that was started last gives way', async t => {
  const pc = apps(t)
  symlinkSync(join(pc.top, 'shop'), join(pc.top, 'by-link'))
  const [shop, linked] = await both(pc, 'shop', 'by-link')
  linked.runs()
  shop.runs()
  isReady(await pc.app('elsewhere').boot())
  assert.deepEqual([linked.isRunning(), shop.isRunning()], [true, false])
})

test('of two that are being started, the first one goes on', async t => {
  const pc = apps(t)
  const [outer, inner] = await both(pc, 'shop', 'shop/api')
  const starts = (lab, at) =>
    takeJob(pc.home, lab.project.replace('kovo-lab-', 'lab-'), { kind: 'lab_boot' }, at)
  assert.ok(starts(inner, 1) && starts(outer, 2))
  const refused = await outer.boot()
  isRefusedFor(pc, refused, inner)
  assert.match(refused.hint, /is being started/)
  isReady(await inner.boot())
})

/** Another folder comes to the path of the app, with the same files in it. */
function exchange(pc, lab) {
  renameSync(lab.repo, `${lab.repo}-before`)
  pc.app(lab.repo.slice(pc.top.length + 1))
}

test('a lab whose app folder is another one now is stopped, and a boot starts it with the new folder', async t => {
  const pc = apps(t)
  const [lab] = await both(pc, 'shop')
  lab.runs()
  lab.policy('unless-stopped')
  exchange(pc, lab)
  const restored = await lab.restore()
  assert.equal(restored.kind, 'failed', JSON.stringify(restored))
  assert.match(restored.hint, /not the one the lab was started with.*kovo lab boot --repo/)
  assert.match(restored.hint, /Kovo stopped the lab of \S+ and kept its data/)
  assert.deepEqual([lab.isRunning(), pc.calls], [false, []])

  isReady(await lab.boot())
  assert.equal(lab.container().HostConfig.RestartPolicy.Name, 'unless-stopped')
  isReady(await lab.restore())
  rmSync(`${lab.repo}-before`, { recursive: true })
  exchange(pc, lab)
  assert.match(saidOf(await lab.boot()).join(), /not the one the lab was started with/)
})

test('the start of any lab stops one whose folder has gone elsewhere, but not a lab of an older Kovo', async t => {
  const pc = apps(t)
  const [moved, older] = await both(pc, 'shop', 'desk')
  for (const lab of [moved, older]) lab.runs()
  older.isOlder()
  for (const lab of [moved, older]) renameSync(lab.repo, `${lab.repo}-elsewhere`)
  const result = await pc.app('new').boot()
  isReady(result)
  assert.equal(saidOf(result).length, 1)
  assert.deepEqual([moved.isRunning(), older.isRunning()], [false, true])
})

test('work in the app folder does not make it another one', async t => {
  const pc = apps(t)
  const lab = pc.app('shop')
  isReady(await lab.boot())
  for (const name of ['a', 'b', 'c']) {
    writeFileSync(join(lab.repo, name), name)
    renameSync(join(lab.repo, name), join(lab.repo, 'file'))
    const result = await lab.restore()
    isReady(result)
    assert.deepEqual(saidOf(result), [])
  }
})

test('a lab whose lab file is gone is stopped', async t => {
  const pc = apps(t)
  const [lab] = await both(pc, 'shop')
  for (const start of ['boot', 'restore']) {
    lab.runs()
    rmSync(join(lab.repo, LAB_COMPOSE_FILE))
    const result = await lab[start]()
    assert.equal(result.kind, start === 'boot' ? 'lab_file_missing' : 'failed')
    assert.match(
      result.said ?? result.hint,
      /Kovo stopped the lab of \S+ and kept its data: its lab file/,
    )
    assert.deepEqual([lab.isRunning(), pc.calls], [false, []])
    pc.app('shop')
  }
})

test('without a lab file, Docker is not asked about a lab that nobody started', async t => {
  const pc = apps(t)
  const lab = pc.app('shop')
  rmSync(join(lab.repo, LAB_COMPOSE_FILE))
  pc.engine.docker = async args => assert.fail(args.join(' '))
  assert.equal((await lab.boot()).kind, 'lab_file_missing')
})

test("in Kovo's WSL distro each app has a copy of its own, so nested apps run together", async t => {
  const pc = apps(t)
  mkdirSync(join(pc.home, 'run'), { recursive: true })
  const started = JSON.stringify({ fingerprint: 'f', engine: 'wsl-kovo' })
  writeFileSync(join(pc.home, 'run/stack-started.json'), started)
  for (const name of ['shop', 'shop/api']) isReady(await pc.app(name).boot())
})

/** The CLI on the same computer. The harness's fakes stand for everything but the labs. */
function withCli(t) {
  const h = harness(t)
  const pc = computer(t, h.home, dirname(h.repo))
  Object.assign(h.setup, { labEngine: () => pc.engine })
  const lab = async (...args) => {
    let out = ''
    await runCli([...args, '--json'], {
      ...{ env: { KOVO_HOME: h.home, KOVO_DISABLE_UPDATE_CHECK: '1' }, homedir: pc.homedir },
      ...{ cwd: pc.top, platform: 'linux', sleep: async () => {}, runner: async () => ok() },
      ...{ stdout: text => (out += text), stderr: () => {}, setup: h.setup },
    })
    return JSON.parse(out)
  }
  return { ...pc, h, lab }
}

test('kovo lab stop keeps the containers, and nothing starts them by itself until a boot', async t => {
  const pc = withCli(t)
  const lab = pc.app('shop')
  isReady(await lab.boot())
  for (const [policy, retries] of [['always'], ['unless-stopped'], ['on-failure', 3]]) {
    lab.policy(policy, retries)
    writeFileSync(join(pc.home, 'labs', `${lab.project}.stopped-by-down`), lab.repo)
    // What a start that was killed left of the lab file.
    const left = join(pc.home, 'labs', `${lab.project}.checked-1`)
    mkdirSync(left)
    const stopped = await pc.lab('lab', 'stop', '--app-folder', lab.repo)
    assert.ok(!existsSync(left))
    assert.deepEqual([stopped.status, stopped.data.lab], ['ok', { kind: 'stopped' }])
    assert.match(stopped.data.message, /data were kept/)
    assert.equal(lab.isRunning(), false)
    assert.equal(lab.container().HostConfig.RestartPolicy.Name, 'no')
    assert.ok(!existsSync(join(pc.home, 'labs', `${lab.project}.stopped-by-down`)))
    const again = await pc.lab('lab', 'stop', '--app-folder', lab.repo)
    assert.deepEqual([again.status, again.data.lab], ['ok', { kind: 'not_running' }])

    const { Id } = lab.container()
    isReady(await lab.boot())
    assert.equal(lab.container().Id, Id)
    assert.deepEqual(lab.container().HostConfig.RestartPolicy, {
      Name: policy,
      MaximumRetryCount: retries ?? 0,
    })
  }
})

test('status only says that two nested labs run, and the next setup stops the inner one', async t => {
  const pc = withCli(t)
  const setup = () => pc.lab('setup', '--skip-model-key', '--app-folder', pc.h.repo)
  // The harness's setup: Kovo runs, and the app of `repo` has a lab.
  const first = await setup()
  assert.equal(first.data.complete, true, JSON.stringify(first))
  const [, inner] = await bothRun(pc, ['repo', 'repo/api'])
  const status = await pc.lab('status')
  const told = status.warnings.filter(({ code }) => code === 'lab_to_stop')
  assert.equal(told.length, 1, JSON.stringify(status))
  assert.match(told[0].message, /repo\/api still runs.*The next `kovo setup --json` stops it/)
  assert.equal(inner.isRunning(), true)

  const next = await setup()
  assert.match(next.data.message, /Kovo stopped the lab of \S+\/repo\/api and kept its data/)
  assert.equal(inner.isRunning(), false)
  assert.doesNotMatch((await setup()).data.message, /Kovo stopped/)
})
