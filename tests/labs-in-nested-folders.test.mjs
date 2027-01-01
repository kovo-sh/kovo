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
  readdirSync,
  readFileSync,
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
import { labsToBringBack, yesTo } from '../packages/cli/src/lab-folders.mjs'
import { isStartedByUp, planOf } from '../packages/cli/src/lab-now.mjs'
import { stopRunningLabs } from '../packages/cli/src/lab-stop.mjs'
import { linuxPaths } from '../packages/cli/src/runtime/linux-host.mjs'
import { jobDeps, startStoppedLabs } from '../packages/cli/src/setup-jobs.mjs'
import { createContext } from '../packages/cli/src/util.mjs'
import { harness } from './helpers/cli-setup-harness.ts'
import { noProjects, withEgressFakes } from './helpers/lab-egress-engine.ts'

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const KOVO_ID = 'kovo0000ca11'
const NEVER = '0001-01-01T00:00:00Z'
const NOT_THERE = 'kovo:start-this-lab-with-kovo-lab-boot'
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
  /** The networks that Docker has beside those of the labs. */
  const networks = new Set()
  let seconds = 0
  const tick = () => new Date(Date.UTC(2026, 0, 1) + ++seconds * 1000).toISOString()
  const end = container =>
    Object.assign(container.State, { Status: 'exited', ExitCode: 137, FinishedAt: tick() })
  const run = container =>
    Object.assign(container.State, {
      ...{ Status: 'running', ExitCode: 0, Error: '', StartedAt: tick() },
    })
  const isRunning = project => containers.get(project)?.State.Status === 'running'
  /**
   * `docker start`, as Docker 28 and later do it: they look at the limits, make a folder for each volume that lies inside the app's
   * folder, and only then look for each network of the container.
   */
  const start = (container, mount = () => {}) => {
    const { Memory, MemorySwap } = container.HostConfig
    if (MemorySwap > 0 && (Memory === 0 || MemorySwap < Memory))
      return { code: 1, stdout: '', stderr: 'Error response from daemon: see Memoryswap limit' }
    mount()
    const missing = Object.keys(container.NetworkSettings.Networks).find(
      name => name === NOT_THERE && !networks.has(name),
    )
    if (missing === undefined) return ok(run(container).Status)
    const Error = `network ${missing} not found`
    Object.assign(container.State, { Error, ExitCode: container.State.ExitCode || 128 })
    return { code: 1, stdout: '', stderr: `Error response from daemon: ${Error}` }
  }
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
          HostConfig: {
            RestartPolicy: { Name: 'no', MaximumRetryCount: 0 },
            NetworkMode: `${project}_default`,
            ...{ Memory: 0, MemorySwap: 0 },
          },
          NetworkSettings: { Networks: { [`${project}_default`]: { NetworkID: 'n1' } } },
          State: { Status: 'created', ExitCode: 0, StartedAt: NEVER, FinishedAt: NEVER, Error: '' },
        }
        if (!containers.has(project)) containers.set(project, fresh)
        const started = isRunning(project) ? ok() : start(containers.get(project))
        if (started.code !== 0) return started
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
      if (cmd === `ps --filter label=${PROJECT_LABEL} --format {{.Label "${PROJECT_LABEL}"}}`)
        return ok([...containers.keys()].filter(isRunning).join('\n'))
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
      if (args[0] === 'network' && asked.length === 1 && args.includes(NOT_THERE)) {
        const { Networks } = asked[0].NetworkSettings
        if (args[1] === 'disconnect') delete Networks[NOT_THERE]
        else Networks[NOT_THERE] = { NetworkID: networks.has(NOT_THERE) ? 'n2' : '' }
      }
      // Docker takes 0 as no change.
      if (args[0] === 'update' && args[1] === '--memory-swap' && args[2] !== '0')
        for (const { HostConfig } of asked) HostConfig.MemorySwap = Number(args[2])
      if (args[0] === 'update' && args[1] === '--restart') {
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
      boot: (more = {}) =>
        labBoot(
          { cwd: repo, ...clock, runner: async () => ok() },
          {
            ...{ ...both, labSource, composeFile: LAB_COMPOSE_FILE, service: 'web', port: 3000 },
            ...{ knownProjectId: null, learnBuildHosts: false, force: false },
            rpc: async method => answers[method] ?? assert.fail(method),
            enableLocalLab: async () => assert.fail('consent already given'),
            ...more,
          },
        ),
      restore: (more = {}) => labRestore(clock, { ...both, labSource, rpc: noProjects, ...more }),
      policy: (Name, MaximumRetryCount = 0) =>
        Object.assign(containers.get(project).HostConfig, {
          RestartPolicy: { Name, MaximumRetryCount },
        }),
      stops: () => end(containers.get(project)),
      runs: () => run(containers.get(project)),
      /** `docker start`, or the start button of Docker Desktop. */
      startByHand: () =>
        start(containers.get(project), () => {
          for (const target of ['node_modules', 'a/b'])
            mkdirSync(join(repo, target), { recursive: true })
        }),
      limits: (Memory, MemorySwap) =>
        Object.assign(containers.get(project).HostConfig, { Memory, MemorySwap }),
      files: () => readdirSync(repo, { recursive: true }).sort(),
      /** It was stopped by something that leaves it as it was: an older Kovo, or the user. */
      isOpen: () => delete containers.get(project).NetworkSettings.Networks[NOT_THERE],
      /** An older Kovo started it: it wrote down no folder. */
      isOlder: () => rmSync(join(home, 'labs', `${project}.started-in`), { force: true }),
      /** The user's yes that the folder there is the one of this lab: only with it Kovo starts one of an older Kovo. */
      yes: () => ({ sameApp: yesTo(repo) }),
    }
  }
  return { app, calls, containers, engine, home, homedir, networks, top }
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
    outer.isOpen()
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
    const result = await outer[start](outer.yes())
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
  const result = await inner.restore(inner.yes())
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

const saysOtherFolder = result =>
  result.warnings.filter(({ code }) => code === 'other_folder').map(({ message }) => message)

for (const git of [true, false]) {
  const where = git ? 'in a git repository' : 'outside of git'

  test(`${where}: a boot says once that another folder is at the path of the lab`, async t => {
    const pc = apps(t)
    const [lab] = await both(pc, 'code/shop')
    if (git) mkdirSync(join(pc.top, 'code/.git'))
    exchange(pc, lab)
    const [said, ...more] = saysOtherFolder(await lab.boot())
    assert.ok(said.includes(`The folder at ${lab.repo} is another one than at the last start`))
    assert.match(said, /goes on with the data that is in its volumes/)
    const [down, start] = ['down', 'boot'].map(
      verb => `\`kovo lab ${verb} --repo ${lab.repo} --json\``,
    )
    assert.ok(said.includes(`run ${down}, which deletes the lab's data, and then ${start}`), said)
    assert.deepEqual(more, [])
    assert.deepEqual(saysOtherFolder(await lab.boot()), [])

    // One that does not get ready says it too.
    rmSync(`${lab.repo}-before`, { recursive: true })
    exchange(pc, lab)
    rmSync(join(lab.repo, LAB_COMPOSE_FILE))
    const missing = await lab.boot()
    assert.equal(missing.kind, 'lab_file_missing')
    assert.match(missing.said, /is another one than at the last start/)
  })

  test(`${where}: with another folder at the path, the printed boots name a lab file that is not the usual one`, async t => {
    const pc = apps(t)
    const [lab] = await both(pc, 'code/shop')
    if (git) mkdirSync(join(pc.top, 'code/.git'))
    const composeFile = '.kovo/other.yml'
    const hasOtherFile = () =>
      renameSync(join(lab.repo, LAB_COMPOSE_FILE), join(lab.repo, composeFile))
    hasOtherFile()
    isReady(await lab.boot({ composeFile }))
    exchange(pc, lab)
    hasOtherFile()
    const start = `\`kovo lab boot --repo ${lab.repo} --compose-file ${composeFile} --json\``
    const restored = await lab.restore()
    assert.equal(restored.kind, 'failed', JSON.stringify(restored))
    assert.ok(restored.hint.includes(`the folder that is there now: ${start}`), restored.hint)
    assert.equal(`\`${restored.fixes[0].command}\``, start)
    const [said] = saysOtherFolder(await lab.boot({ composeFile }))
    const down = `\`kovo lab down --repo ${lab.repo} --json\``
    assert.ok(said.includes(`run ${down}, which deletes the lab's data, and then ${start}`), said)
  })

  test(`${where}: a lab whose path leads elsewhere while it starts does not go on running`, async t => {
    const pc = apps(t)
    const [lab, other] = [pc.app('code/shop'), pc.app('else/other')]
    if (git) mkdirSync(join(pc.top, 'code/.git'))
    const { compose } = pc.engine
    pc.engine.compose = async (args, ...rest) => {
      const result = await compose(args, ...rest)
      if (args.includes('up') && !existsSync(`${lab.repo}-before`)) {
        renameSync(lab.repo, `${lab.repo}-before`)
        symlinkSync(other.repo, lab.repo)
      }
      return result
    }
    const result = await lab.boot()
    assert.equal(result.kind, 'failed', JSON.stringify(result))
    assert.ok(result.hint.includes(`that path leads to ${other.repo} now`), result.hint)
    assert.match(result.hint, /Nothing of the lab runs now\./)
    assert.deepEqual([lab.isRunning(), pc.calls.length > 0], [false, true])
  })

  test(`${where}: it does not go on running either when the start fails for another reason`, async t => {
    const pc = apps(t)
    const [lab, other] = [pc.app('code/shop'), pc.app('else/other')]
    if (git) mkdirSync(join(pc.top, 'code/.git'))
    const rpc = async method => {
      if (method === 'workspaceData') return { projects: [] }
      if (!existsSync(`${lab.repo}-before`)) {
        renameSync(lab.repo, `${lab.repo}-before`)
        symlinkSync(other.repo, lab.repo)
      }
      throw new Error('the server does not answer')
    }
    const result = await lab.boot({ rpc })
    assert.equal(result.kind, 'failed', JSON.stringify(result))
    assert.match(result.hint, /the server does not answer/)
    assert.ok(result.hint.includes(`that path leads to ${other.repo} now`), result.hint)
    assert.match(result.hint, /Kovo stopped the lab, .* Nothing of the lab runs now\./)
    assert.equal(lab.isRunning(), false)
  })
}

for (const policy of ['always', 'unless-stopped', 'on-failure'])
  test(`a lab with restart: ${policy} that stops because its path was swapped starts only through Kovo`, async t => {
    const pc = apps(t)
    const [lab, other] = [pc.app('shop'), pc.app('other')]
    const rpc = async method => {
      if (method === 'workspaceData') return { projects: [] }
      lab.policy(policy)
      renameSync(lab.repo, `${lab.repo}-before`)
      symlinkSync(other.repo, lab.repo)
      throw new Error('the server does not answer')
    }
    const result = await lab.boot({ rpc })
    assert.ok(result.hint.includes(`that path leads to ${other.repo} now`), result.hint)
    const files = lab.files()
    assert.deepEqual([lab.isRunning(), policyOf(lab)], [false, 'no'])
    assert.match(lab.startByHand().stderr, /Memoryswap limit/)
    assert.deepEqual([lab.isRunning(), lab.files()], [false, files])

    // With the folder back, a boot starts it as its lab file says.
    rmSync(lab.repo)
    renameSync(`${lab.repo}-before`, lab.repo)
    isReady(await lab.boot())
    assert.deepEqual([lab.isRunning(), policyOf(lab)], [true, policy])
  })

test('a boot that fails after its containers have started says what goes on running', async t => {
  const pc = apps(t)
  const lab = pc.app('shop')
  const rpc = async method => {
    if (method === 'workspaceData') return { projects: [] }
    throw new Error('the server does not answer')
  }
  const result = await lab.boot({ rpc })
  assert.equal(result.kind, 'failed', JSON.stringify(result))
  const stop = `\`kovo lab stop --app-folder ${lab.repo} --json\` stops it`
  assert.match(result.hint, /What runs of the lab goes on running \(web\), for `kovo lab logs/)
  assert.ok(result.hint.includes(stop), result.hint)
  assert.equal(lab.isRunning(), true)

  // Refused before anything started: there is nothing to say about what runs.
  rmSync(join(lab.repo, '.kovo/lab.json'))
  writeFileSync(join(lab.repo, '.kovo/lab.json'), '{')
  const early = await lab.boot({ rpc })
  assert.equal(early.kind, 'failed')
  assert.doesNotMatch(early.hint, /of the lab (goes on running|runs now)/)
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

for (const start of ['boot', 'restore']) {
  test(`a lab that Kovo refuses at a ${start} rests: it starts only through Kovo, which puts its restart policy back`, async t => {
    const pc = apps(t)
    const lab = pc.app('app')
    const file = join(lab.repo, LAB_COMPOSE_FILE)
    const good = readFileSync(file, 'utf8')
    isReady(await lab.boot())
    const { Id } = lab.container()
    for (const [policy, retries] of [['on-failure', 3], ['always'], ['unless-stopped']]) {
      lab.policy(policy, retries)
      writeFileSync(file, `${good}    env_file: ../../beside.env\n`)
      const refused = await lab[start]()
      assert.equal(refused.kind, 'failed')
      assert.match(
        refused.hint,
        /env_file.* Kovo stopped the lab, which was still running; its data stays\.$/,
      )
      assert.equal(lab.isRunning(), false)
      isHeld(lab)
      // Asked once more, there is nothing left to stop.
      assert.doesNotMatch((await lab[start]()).hint, /stop/)
      isHeld(lab)

      writeFileSync(file, good)
      isReady(await lab[start]())
      assert.equal(lab.container().Id, Id)
      assert.deepEqual(lab.container().HostConfig.RestartPolicy, {
        ...{ Name: policy, MaximumRetryCount: retries ?? 0 },
      })
    }
  })
}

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

const policyOf = lab => lab.container().HostConfig.RestartPolicy.Name
/** Nobody but Kovo can start it, Docker does not try to by itself, and a refused start leaves nothing in the folder that is there. */
const isHeld = lab => {
  assert.equal(policyOf(lab), 'no')
  assert.deepEqual(lab.container().NetworkSettings.Networks[NOT_THERE], { NetworkID: '' })
  const before = lab.files()
  const byHand = lab.startByHand()
  assert.deepEqual([byHand.code, lab.isRunning()], [1, false])
  assert.match(byHand.stderr, /Memoryswap limit/)
  assert.deepEqual(lab.files(), before)
}

const down = pc => () => stopRunningLabs(clock, pc.engine, pc.home, true)
for (const [how, { policy, limits = [0, 0], rest }] of Object.entries({
  'kovo lab stop': {
    policy: 'always',
    limits: [6e8, 7e8],
    rest: pc => inner => pc.lab('lab', 'stop', '--app-folder', inner.repo),
  },
  'kovo down, with restart: always': { policy: 'always', limits: [6e8, -1], rest: down },
  'kovo down, with restart: unless-stopped': { policy: 'unless-stopped', rest: down },
  'the user, with a lab of an older Kovo': {
    policy: 'unless-stopped',
    rest: () => inner => {
      inner.stops()
      inner.isOlder()
    },
  },
}))
  test(`a resting nested lab that was stopped by ${how} starts only through Kovo`, async t => {
    const pc = withCli(t)
    const [outer, inner] = await both(pc, 'shop', 'shop/api')
    inner.policy(policy)
    inner.limits(...limits)
    const before = structuredClone(inner.container())
    // Docker takes 0 as no change; -1 is no limit too.
    before.HostConfig.MemorySwap ||= -1
    inner.runs()
    await rest(pc)(inner)
    for (const start of ['boot', 'restore']) {
      isReady(await outer[start]())
      isHeld(inner)
      // The failed start leaves an error on the container, and the lab still rests.
      outer.stops()
    }
    // It stays so after the outer lab has stopped, until Kovo starts it: with the same container and networks.
    isHeld(inner)
    for (const start of ['restore', 'boot']) {
      isReady(await inner[start](inner.yes()))
      assert.equal(inner.isRunning(), true)
      for (const part of ['Id', 'NetworkSettings', 'HostConfig'])
        assert.deepEqual(inner.container()[part], before[part])
      await rest(pc)(inner)
      isReady(await outer.boot())
      isHeld(inner)
      outer.stops()
    }
  })

/** When the path moves while a start prepares. `hooks`: what moves it. */
const MOMENTS = {
  'while Kovo prepares the lab': move => ({ onProgress: move }),
  // The last thing before the start: Kovo asks its server about the addresses of the projects.
  'at the last look before the start': move => ({
    rpc: async method => {
      move()
      return method === 'workspaceData' ? { projects: [], openRuns: [] } : {}
    },
  }),
}
for (const start of ['boot', 'restore'])
  for (const [when, hooks] of Object.entries(MOMENTS))
    test(`a ${start} whose path comes to lead elsewhere ${when} asks the user, and does not count the yes`, async t => {
      const pc = apps(t)
      const [desk] = await both(pc, 'desk')
      const other = pc.app('other').repo
      const record = join(pc.home, 'labs', `${desk.project}.started-in`)
      // A lab of which no record at all is left is booted, never restored.
      for (const keeps of start === 'boot' ? [true, false] : [true])
        for (const runs of [true, false]) {
          desk.isOlder()
          if (!keeps) rmSync(join(pc.home, 'labs', `${desk.project}.json`), { force: true })
          if (runs) desk.runs()
          pc.calls.length = 0
          const { sameApp } = desk.yes()
          let moved = false
          const move = () => {
            if (!moved) {
              renameSync(desk.repo, `${desk.repo}-before`)
              symlinkSync(other, desk.repo)
            }
            moved = true
          }
          await assert.rejects(desk[start]({ sameApp, ...hooks(move) }), error => {
            assert.equal(error.status, 'needs_human')
            assert.match(error.message, /It leads to \S+other now\. Is that the app/)
            assert.equal(error.message.includes("may have run on this lab's data"), runs)
            assert.equal(
              error.remediation[0].command,
              `kovo lab boot --repo ${desk.repo} --same-app --json`,
            )
            return true
          })
          assert.equal(moved, true)
          assert.deepEqual([pc.calls, existsSync(record)], [[], false])
          isHeld(desk)
          rmSync(desk.repo)
          renameSync(`${desk.repo}-before`, desk.repo)
        }
      isReady(await desk[start](desk.yes()))
      assert.equal(JSON.parse(readFileSync(record, 'utf8')).real, desk.repo)
    })

for (const start of ['boot', 'restore'])
  test(`a ${start} whose path moves after the last look records the folder that Kovo looked at, and does not go on running`, async t => {
    const pc = apps(t)
    const [desk] = await both(pc, 'desk')
    const other = pc.app('other').repo
    isReady(await desk.boot())
    await stopRunningLabs(clock, pc.engine, pc.home, true)
    desk.isOlder()
    const { docker } = pc.engine
    let moved = false
    // Docker lets the containers start again.
    pc.engine.docker = async (args, ...more) => {
      if (args[1] === 'disconnect' && args.includes(NOT_THERE) && !moved) {
        moved = true
        renameSync(desk.repo, `${desk.repo}-before`)
        symlinkSync(other, desk.repo)
      }
      return docker(args, ...more)
    }
    const result = await desk[start](desk.yes())
    assert.equal(moved, true)
    assert.equal(result.kind, 'failed', JSON.stringify(result))
    assert.ok(result.hint.includes(`leads to ${other} now, and led to ${desk.repo}`), result.hint)
    assert.equal(desk.isRunning(), false)
    const record = join(pc.home, 'labs', `${desk.project}.started-in`)
    const { real, links } = JSON.parse(readFileSync(record, 'utf8'))
    assert.deepEqual([real, links], [desk.repo, []])
  })

test('a first boot whose path moves while Docker answers the last look does not go on running', async t => {
  const pc = apps(t)
  const [first, other] = ['first', 'other'].map(name => pc.app(name).repo)
  const repo = join(pc.top, 'desk')
  symlinkSync(first, repo)
  const desk = pc.app('desk')
  const { docker } = pc.engine
  let [isPrepared, moved] = [false, false]
  const { rpc } = MOMENTS['at the last look before the start'](() => (isPrepared = true))
  // Docker has nothing of the lab, and with that answer the look ends.
  pc.engine.docker = async (args, ...more) => {
    const answer = await docker(args, ...more)
    if (args[0] === 'volume' && isPrepared && !moved) {
      moved = true
      rmSync(repo)
      symlinkSync(other, repo)
    }
    return answer
  }
  const result = await desk.boot({ rpc })
  assert.equal(moved, true)
  assert.equal(result.kind, 'failed', JSON.stringify(result))
  assert.ok(result.hint.includes(`leads to ${other} now, and led to ${first}`), result.hint)
  assert.equal(desk.isRunning(), false)
  const record = join(pc.home, 'labs', `${desk.project}.started-in`)
  assert.equal(JSON.parse(readFileSync(record, 'utf8')).real, first)
})

test('a nested lab that Kovo stops because both run starts only through Kovo', async t => {
  const pc = apps(t)
  const [outer, inner] = await bothRun(pc)
  isRefusedFor(pc, await inner.restore(inner.yes()), outer)
  isHeld(inner)
  assert.equal(outer.isRunning(), true)
})

test('after a switch into a nested app, the lab around it starts only through Kovo', async t => {
  const pc = apps(t)
  const [outer, inner] = await both(pc, 'shop', 'shop/api')
  for (const start of ['boot', 'restore']) {
    isReady(await inner[start]())
    isHeld(outer)
    inner.stops()
    isReady(await outer[start]())
    isHeld(inner)
    outer.stops()
  }
})

test('beside a lab that runs already, setup holds the one that an older Kovo stopped', async t => {
  const pc = withCli(t)
  const setup = () => pc.lab('setup', '--skip-model-key', '--app-folder', pc.h.repo)
  assert.equal((await setup()).data.complete, true)
  const [outer, inner] = await bothRun(pc, ['repo', 'repo/api'])
  inner.stops()
  inner.policy('unless-stopped')
  const next = await setup()
  assert.equal(next.data.complete, true, JSON.stringify(next))
  assert.deepEqual([outer.isRunning(), pc.calls], [true, []])
  isHeld(inner)
})

test('two labs of one folder: the one that rests starts only through Kovo', async t => {
  const pc = apps(t)
  symlinkSync(join(pc.top, 'shop'), join(pc.top, 'by-link'))
  const [shop, linked] = await both(pc, 'shop', 'by-link')
  isReady(await shop.boot())
  isHeld(linked)
})

test('a lab that is not nested keeps its networks as they are', async t => {
  const pc = apps(t)
  const [web, desk] = await both(pc, 'mono/web', 'desk')
  const ask = pc.engine.docker
  const changed = []
  pc.engine.docker = async (args, ...rest) => {
    if (args.includes(NOT_THERE)) changed.push(args)
    return ask(args, ...rest)
  }
  for (const name of ['mono/api', 'other']) isReady(await pc.app(name).boot())
  assert.deepEqual(changed, [])
  for (const lab of [web, desk]) assert.equal(lab.startByHand().code, 0)
})

test('the outer lab does not start when Kovo cannot hold the resting one', async t => {
  const pc = apps(t)
  const [outer, inner] = await both(pc, 'shop', 'shop/api')
  // Somebody has made a network of that name.
  pc.networks.add(NOT_THERE)
  for (const start of ['boot', 'restore']) {
    const result = await outer[start]()
    assert.equal(result.kind, 'failed', JSON.stringify(result))
    for (const part of [inner.repo, inner.project, NOT_THERE, 'did not start this lab'])
      assert.ok(result.hint.includes(part), `${part} is not in: ${result.hint}`)
  }
  assert.deepEqual([outer.isRunning(), pc.calls], [false, []])
})

test('a lab does not start when Docker keeps it from starting', async t => {
  const pc = apps(t)
  const [outer, inner] = await both(pc, 'shop', 'shop/api')
  isReady(await outer.boot())
  outer.stops()
  pc.calls.length = 0
  const ask = pc.engine.docker
  pc.engine.docker = async (args, ...rest) =>
    args.includes('disconnect') && args.includes(NOT_THERE)
      ? { code: 1, stdout: '', stderr: 'Error response from daemon: no answer' }
      : ask(args, ...rest)
  const result = await inner.boot()
  assert.equal(result.kind, 'failed', JSON.stringify(result))
  assert.match(result.hint, /cannot start the lab's containers yet: .*no answer/)
  assert.deepEqual(pc.calls, [])
})

for (const policy of ['always', 'unless-stopped'])
  test(`kovo down with restart: ${policy}: Kovo's next start brings the lab back, and nothing else does`, async t => {
    const pc = apps(t)
    const lab = pc.app('shop')
    isReady(await lab.boot())
    lab.policy(policy)
    const down = await stopRunningLabs(clock, pc.engine, pc.home, true)
    const { repo } = lab
    assert.deepEqual(down.labs, [{ name: repo, repo, stop: { kind: 'stopped' } }])
    assert.ok(isStartedByUp(planOf({ now: Date.now, platform: 'linux' }, pc.home, repo)))
    isHeld(lab)
    assert.deepEqual(labsToBringBack(pc.home), [{ project: lab.project, repo: lab.repo }])
    // The start looks at the folder first: with another one there, the lab stays as it is.
    renameSync(lab.repo, `${lab.repo}-before`)
    pc.app('shop')
    assert.match((await lab.restore()).hint, /not the one the lab was started with/)
    isHeld(lab)
    rmSync(lab.repo, { recursive: true })
    renameSync(`${lab.repo}-before`, lab.repo)
    isReady(await lab.restore())
    assert.deepEqual([lab.isRunning(), policyOf(lab)], [true, policy])
  })

test('a lab that an older Kovo held with its restart policy has none once a lab beside it starts', async t => {
  const pc = apps(t)
  const [outer, inner] = await both(pc, 'shop', 'shop/api')
  inner.container().NetworkSettings.Networks[NOT_THERE] = { NetworkID: '' }
  inner.policy('always')
  isReady(await outer.boot())
  isHeld(inner)
  outer.stops()
  isReady(await inner.boot())
  assert.equal(policyOf(inner), 'always')
})

test('without a note of its swap limit, a container with a memory limit gets the one that Docker chooses', async t => {
  const pc = apps(t)
  const lab = pc.app('shop')
  isReady(await lab.boot())
  lab.limits(6e8, 6e8)
  await stopRunningLabs(clock, pc.engine, pc.home, true)
  rmSync(join(pc.home, 'labs', `${lab.project}.swaps`))
  isReady(await lab.boot())
  assert.equal(lab.container().HostConfig.MemorySwap, 12e8)
})

test('with a noted swap limit of 0, a container with a memory limit gets the one that Docker chooses', async t => {
  const pc = apps(t)
  const lab = pc.app('shop')
  isReady(await lab.boot())
  lab.limits(6e8, 0)
  await stopRunningLabs(clock, pc.engine, pc.home, true)
  const noted = JSON.parse(readFileSync(join(pc.home, 'labs', `${lab.project}.swaps`), 'utf8'))
  assert.deepEqual(noted, { [lab.container().Id]: 0 })
  isReady(await lab.boot())
  assert.equal(lab.container().HostConfig.MemorySwap, 12e8)
})

test('status says that a lab Kovo refused to bring back after kovo down stays off, and which command starts it', async t => {
  const pc = withCli(t)
  const first = await pc.lab('setup', '--skip-model-key', '--app-folder', pc.h.repo)
  assert.equal(first.data.complete, true, JSON.stringify(first))
  // Setup's lab, and one of another app.
  const labs = ['repo', 'other'].map(pc.app)
  for (const lab of labs) isReady(await lab.boot())
  const labLive = async () =>
    labs[0].isRunning() ? { kind: 'live' } : { kind: 'down', reason: 'it exited' }
  Object.assign(pc.h.setup, {
    labLive,
    labRestore: (at, input) => labRestore(at, { ...input, rpc: noProjects }),
  })
  const { homedir, home } = pc
  const ctx = createContext({
    ...clock,
    homedir,
    env: { KOVO_HOME: home },
    runner: async () => ok(),
  })
  /** What the next `kovo up` does with the labs. */
  const comeBack = async () =>
    assert.equal(
      (await startStoppedLabs(ctx, home, { ...jobDeps, ...pc.h.setup }, null)).starting.length,
      2,
    )
  const said = async () => {
    const { warnings } = await pc.lab('status')
    return warnings.filter(({ code }) => code === 'lab_stays_off').map(({ message }) => message)
  }

  await down(pc)()
  await comeBack()
  assert.deepEqual([labs.map(lab => lab.isRunning()), await said()], [[true, true], []])

  await down(pc)()
  const file = lab => join(lab.repo, LAB_COMPOSE_FILE)
  const good = readFileSync(file(labs[0]), 'utf8')
  for (const lab of labs) writeFileSync(file(lab), `${good}    env_file: ../../beside.env\n`)
  await comeBack()
  assert.deepEqual(labsToBringBack(home), [])
  for (const lab of labs) isHeld(lab)
  // Each time somebody asks, and once for each lab.
  for (const messages of [await said(), await said()]) {
    assert.equal(messages.length, 2, messages.join('\n'))
    for (const { repo } of labs) {
      const start =
        `Kovo could not bring back the lab of ${repo}, which stays off until it is started with ` +
        `\`kovo lab boot --repo ${repo} --json\`: Kovo refuses this lab file: `
      assert.equal(messages.filter(text => text.startsWith(start)).length, 1, messages.join('\n'))
    }
  }

  // That command starts the lab, and does not only tell the old failure.
  for (const lab of labs) writeFileSync(file(lab), good)
  const tasks = []
  const { spawnJob } = pc.h.setup
  pc.h.setup.spawnJob =
    (...port) =>
    (jobHome, name, task, startedAt) => {
      tasks.push(task.kind)
      return spawnJob(...port)(jobHome, name, task, startedAt)
    }
  pc.h.setup.labBoot = () => labs[1].boot()
  await pc.lab('lab', 'boot', '--repo', labs[1].repo)
  assert.deepEqual([tasks, labs[1].isRunning()], [['lab_boot'], true])
  const left = await said()
  assert.equal(left.length, 1, left.join('\n'))
  assert.ok(left[0].includes(labs[0].repo))
})
