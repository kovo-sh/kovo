/**
 * A lab that runs well keeps running while its app is worked on: an editor saves by renaming, a dev server writes logs, packages are
 * installed, a branch is checked out. While a file that Compose reads changes, Kovo looks again and says which one. The checks of
 * `lab-sees-only-the-app.test.mjs` hold meanwhile. The real boot, restore and liveness check run on a fake engine that keeps its
 * containers, and before and after each call to it something in the app's folder is saved, renamed and removed.
 * `lab-sees-only-the-app-docker.test.ts` does the same on a real engine.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import {
  appendFileSync,
  cpSync,
  mkdirSync,
  mkdtempSync,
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
import { labBoot, LAB_COMPOSE_FILE, labProjectName } from '../packages/cli/src/lab-boot.mjs'
import { labLive, labRestore } from '../packages/cli/src/lab-restore.mjs'
import { KOVO_STARTS_IT } from '../packages/cli/src/lab-stop.mjs'
import { noProjects, withEgressFakes } from './helpers/lab-egress-engine.ts'

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const KOVO_ID = 'kovo0000ca11'
const VOLUME = 'kovo-app-folder'
const NEVER = '0001-01-01T00:00:00Z'
/** Each wait takes a minute, so that a file that never stays the same uses up a start's time in a few looks. */
let minutes = 0
const clock = { now: () => minutes * 60_000, sleep: async () => void (minutes += 1) }
const LAB = 'services:\n  web:\n    image: a\n    env_file: ../conf/app.env\n'
const COMPLETED = 'service_completed_successfully'
/** `web` may write to a folder and `db` to one below it; one seed runs once for the lab's data, the other at each boot. */
const NESTED = { web: [['data', '/data']], db: [['data/in', '/in']] }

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

/**
 * A lab on an engine that keeps its containers. `meanwhile` runs before and after every call to the engine, `onRead` while Compose
 * reads the lab file. `calls`: what Compose and Docker were asked to do with the lab; `made`: every container that was made.
 */
function lab(t, { volumes = NESTED, isCopy = false } = {}) {
  const top = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-lab-calm-')))
  t.after(() => rmSync(top, { recursive: true, force: true }))
  const [repo, home, copy] = [join(top, 'app-a'), join(top, 'kovo-home'), join(top, 'copy')]
  const write = (rel, text, at = repo) => {
    mkdirSync(dirname(join(at, rel)), { recursive: true })
    writeFileSync(join(at, rel), text)
  }
  write('.kovo/lab.json', JSON.stringify({ externalServices: [] }))
  write(LAB_COMPOSE_FILE, LAB)
  write('conf/app.env', 'A=1\n')
  write('data/in/a', '')
  write('../beside/in/marker.txt', 'beside the app\n')
  write('../beside/app.env', 'MARK=1\n')
  const project = labProjectName(repo)
  const root = isCopy ? copy : repo
  const service = (name, more) => ({
    ...{ image: `${name}:1`, networks: { default: null } },
    volumes: (volumes[name] ?? []).map(([source, target, readOnly = false]) => ({
      ...{ type: 'bind', source: join(root, source), target, bind: {} },
      ...(readOnly ? { read_only: true } : {}),
    })),
    ...more,
  })
  const after = (name, condition) => ({ depends_on: { [name]: { condition, required: true } } })
  const db = service('db')
  db.volumes.push({ type: 'volume', source: 'db-data', target: '/var/lib/db', volume: {} })
  const model = {
    name: project,
    services: {
      db,
      fill: service('fill', after('db', 'service_started')),
      once: service('once', {
        ...after('db', 'service_started'),
        labels: { 'sh.kovo.one-shot': 'once' },
      }),
      web: service('web', { expose: ['3000'], ...after('fill', COMPLETED) }),
    },
    networks: { default: { name: `${project}_default` } },
    volumes: { 'db-data': { name: `${project}_db-data` } },
  }
  const state = {
    ...{ containers: new Map(), made: [], runs: [], calls: [], named: new Set() },
    ...{ meanwhile: () => {}, onRead: () => {}, onDocker: () => {} },
  }
  let seconds = 0
  const tick = () => new Date(Date.UTC(2026, 0, 1) + ++seconds * 1000).toISOString()
  const mountsOf = (own, held) =>
    own.volumes.map(({ type, source, target, read_only: readOnly }) => ({
      ...{ Type: type, Destination: target, RW: readOnly !== true },
      ...(type === 'bind' ? { Source: source } : { Name: held.volumes[source].name }),
    }))
  const end = (container, code) => {
    Object.assign(container.State, { Status: 'exited', ExitCode: code, FinishedAt: tick() })
  }
  const up = (args, held) => {
    const at = args.indexOf('--no-deps')
    const names = at === -1 ? Object.keys(held.services) : args.slice(at + 1)
    for (const name of names.filter(one => Object.hasOwn(held.services, one))) {
      const mounts = mountsOf(held.services[name], held)
      const old = state.containers.get(name)
      const isSame = JSON.stringify(old?.Mounts) === JSON.stringify(mounts)
      if (!isSame || args.includes('--force-recreate')) {
        state.made.push(name)
        state.containers.set(name, {
          ...{ Id: `${name}-${state.made.length}`, Created: tick(), Mounts: mounts },
          Config: {
            Labels: {
              'com.docker.compose.service': name,
              'com.docker.compose.project': project,
            },
          },
          HostConfig: {
            ...{ Memory: 0, MemorySwap: 0 },
            RestartPolicy: { Name: 'no', MaximumRetryCount: 0 },
          },
          NetworkSettings: { Networks: {} },
          State: { Status: 'created', ExitCode: 0, StartedAt: NEVER, FinishedAt: NEVER, Error: '' },
        })
        for (const { Name } of mounts) if (Name !== undefined) state.named.add(Name)
      }
      const container = state.containers.get(name)
      if (container.State.Status === 'running') continue
      if (Object.hasOwn(container.NetworkSettings.Networks, KOVO_STARTS_IT))
        return { code: 1, stdout: '', stderr: `network ${KOVO_STARTS_IT} not found` }
      state.runs.push(name)
      Object.assign(container.State, { Status: 'running', ExitCode: 0, StartedAt: tick() })
      if (['fill', 'once'].includes(name)) end(container, 0)
    }
    return ok()
  }
  const inner = withEgressFakes({
    kovoProject: 'kovo',
    compose: async args => {
      const file = args[args.indexOf('-f') + 1]
      const verb = ['config', 'up', 'ps', 'stop', 'down', 'logs'].find(one => args.includes(one))
      state.calls.push(verb)
      if (verb === 'config') {
        if (file.startsWith(join(root, '.kovo'))) state.onRead()
        return ok(JSON.stringify(model))
      }
      if (verb === 'up') return up(args, JSON.parse(readFileSync(file, 'utf8')))
      if (verb === 'stop')
        for (const name of args.slice(args.indexOf('stop') + 1))
          if (state.containers.get(name)?.State.Status === 'running')
            end(state.containers.get(name), 0)
      if (verb !== 'ps') return ok()
      const rows = [...state.containers].map(([Service, { Id, State }]) =>
        JSON.stringify({
          ID: Id,
          Service,
          State: State.Status,
          ExitCode: State.ExitCode,
          Health: '',
        }),
      )
      return ok(rows.join('\n'))
    },
    docker: async (args, options) => {
      state.onDocker(args, options?.input)
      const cmd = args.join(' ')
      const all = [...state.containers.values()]
      if (cmd.startsWith(`ps -aq --filter label=com.docker.compose.project=${project}`))
        return ok(all.map(({ Id }) => `${Id}\n`).join(''))
      if (cmd === `ps -q --filter label=com.docker.compose.project=${project}`)
        return ok(
          all.flatMap(({ Id, State }) => (State.Status === 'running' ? [`${Id}\n`] : [])).join(''),
        )
      if (cmd.startsWith('volume inspect'))
        return ok(
          JSON.stringify(args.slice(2).map(Name => ({ Name, Driver: 'local', Options: null }))),
        )
      if (cmd.startsWith('volume ls -q')) return ok([...state.named].join('\n'))
      if (cmd.startsWith('ps -q --filter')) return ok(`${KOVO_ID}\n`)
      if (args.at(-1) === KOVO_ID && cmd.includes('.Config.Env'))
        return ok('["KOVO_ALLOW_LOCAL_LAB=1"]\n')
      if (args.at(-1) === KOVO_ID && cmd.includes('.NetworkSettings.Networks'))
        return ok(`{"kovo_default":{},"${project}_default":{}}\n`)
      if (args[0] === 'inspect' || cmd.startsWith('container inspect')) {
        const format = args[args.indexOf('--format') + 1]
        const asked = all.filter(({ Id }) => args.includes(Id))
        return ok(asked.map(container => `${print(format, container)}\n`).join(''))
      }
      if (['start', 'restart'].includes(args[0])) state.calls.push(args[0])
      if (args[0] === 'stop') {
        state.calls.push('docker stop')
        for (const container of all)
          if (args.includes(container.Id) && container.State.Status === 'running') end(container, 0)
      }
      if (args[0] === 'update' && args[1] === '--memory-swap')
        for (const { Id, HostConfig } of all)
          if (args.includes(Id)) HostConfig.MemorySwap = Number(args[2])
      if (args[0] === 'network' && args.includes(KOVO_STARTS_IT))
        for (const { Id, NetworkSettings } of all)
          if (args.includes(Id)) {
            if (args[1] === 'connect') NetworkSettings.Networks[KOVO_STARTS_IT] = { NetworkID: '' }
            else delete NetworkSettings.Networks[KOVO_STARTS_IT]
          }
      if (args[0] === 'exec' && args[2] === 'node') return ok('200\n')
      if (args[0] === 'exec' && args[2] === 'id') return ok('10001\n')
      return ok()
    },
  })
  /** Kovo's look at the copy: its real script, on the copy. */
  const lookAtCopy = args => {
    const [, ...files] = JSON.parse(args.at(-1))
    return ok(
      execFileSync(process.execPath, ['-e', args.at(-2), JSON.stringify([copy, ...files])], {
        encoding: 'utf8',
      }),
    )
  }
  const between = call => async (args, options) => {
    state.meanwhile()
    const looks = isCopy && args.at(-1)?.startsWith?.('["/kovo/app"')
    const answer = looks ? lookAtCopy(args) : await call(args, options)
    state.meanwhile()
    return answer
  }
  const engine = { ...inner, docker: between(inner.docker), compose: between(inner.compose) }
  const labSource = async () => {
    if (!isCopy) return { kind: 'host', path: repo }
    cpSync(repo, copy, { recursive: true })
    return { kind: 'distro', path: copy }
  }
  const answers = {
    createProject: { id: '00000000-0000-4000-8000-0000000000ca' },
    registerLabVendorRoutes: { hosts: [] },
    workspaceData: { projects: [] },
  }
  const both = { repo, engine, home, labSource, onProgress: () => {} }
  const boot = () =>
    labBoot(
      { cwd: repo, ...clock, runner: async () => ok() },
      {
        ...{ ...both, composeFile: LAB_COMPOSE_FILE, service: 'web', port: 3000 },
        ...{ knownProjectId: null, learnBuildHosts: false, force: false },
        rpc: async method => answers[method] ?? assert.fail(method),
        enableLocalLab: async () => assert.fail('consent already given'),
      },
    )
  return {
    ...{ top, repo, copy, home, project, model, state, write, boot },
    restore: () => labRestore(clock, { ...both, rpc: noProjects }),
    live: () => labLive(clock, engine, home, repo, async () => true, 0),
    /** The computer restarts: what ran was killed. */
    reboot: () => {
      for (const container of state.containers.values())
        if (container.State.Status === 'running') end(container, 137)
    },
    running: () =>
      [...state.containers].flatMap(([name, { State }]) =>
        State.Status === 'running' ? [name] : [],
      ),
    /** What `kind` a service has at each place. */
    mounts: name =>
      state.containers
        .get(name)
        .Mounts.flatMap(({ Type, Name, Destination }) =>
          Type === 'bind' || Name.endsWith(VOLUME) ? [[Type, Destination]] : [],
        ),
  }
}
const isReady = result => assert.equal(result.kind, 'ready', JSON.stringify(result))
const starts = calls => calls.filter(call => ['up', 'start', 'restart'].includes(call))

/** An ordinary day in the app's folder: each call saves, renames and removes something in every folder on the way to what Kovo reads. */
function workday({ write, repo }, at = repo) {
  let n = 0
  return () => {
    n += 1
    write('logs/first.log', '', at)
    appendFileSync(join(at, 'logs/first.log'), `line ${n}\n`)
    renameSync(join(at, 'logs/first.log'), join(at, `logs/${n % 3}.log`))
    for (const folder of ['', 'conf/', '.kovo/', 'src/', 'data/', 'data/in/']) {
      write(`${folder}page.js.tmp`, `page ${n}`, at)
      renameSync(join(at, `${folder}page.js.tmp`), join(at, `${folder}page.js`))
      write(`${folder}4913`, '', at)
      rmSync(join(at, `${folder}4913`))
    }
    rmSync(join(at, 'node_modules'), { recursive: true, force: true })
    write(`node_modules/package-${n}/index.js`, '', at)
  }
}

for (const isCopy of [false, true])
  test(`a lab stays up and its seeds do not run again while the app is worked on${isCopy ? ', where the engine has a copy' : ''}`, async t => {
    const app = lab(t, { isCopy })
    const saves = [workday(app), ...(isCopy ? [workday(app, app.copy)] : [])]
    app.state.meanwhile = () => saves.forEach(save => save())
    const ran = seed => app.state.runs.filter(name => name === seed).length
    isReady(await app.boot())
    assert.deepEqual([ran('once'), ran('fill')], [1, 1])
    assert.deepEqual(await app.live(), { kind: 'live' })
    const made = ['db', 'fill', 'once', 'web']
    assert.deepEqual(app.state.made.toSorted(), made)

    isReady(await app.boot())
    assert.deepEqual(
      [ran('once'), ran('fill')],
      [1, 2],
      'a boot runs a seed that is not `once` again',
    )
    assert.deepEqual(await app.live(), { kind: 'live' })
    for (const before of [() => {}, app.reboot, app.reboot]) {
      before()
      const result = await app.restore()
      isReady(result)
      assert.deepEqual(
        result.warnings.filter(({ code }) => code.startsWith('lab_data')),
        [],
      )
      assert.deepEqual(await app.live(), { kind: 'live' })
    }
    assert.deepEqual([ran('once'), ran('fill')], [1, 2])
    assert.deepEqual(
      app.state.made.toSorted(),
      made,
      'every container is the one of the first start',
    )
    assert.deepEqual(app.running(), ['db', 'web'])
    assert.ok(!app.state.calls.includes('docker stop'))
  })

/** Another folder takes the place of a mounted one. */
const exchange = app => {
  rmSync(join(app.repo, 'data'), { recursive: true })
  symlinkSync('../beside', join(app.repo, 'data'))
}
/** The start under test, on a lab that already ran before it, but for the first. */
const STARTS = {
  'the first start': async app => app.boot,
  'a boot of a lab that runs': async app => (isReady(await app.boot()), app.boot),
  'a restore of a lab that runs': async app => (isReady(await app.boot()), app.restore),
  'a restore after the computer restarted': async app => {
    isReady(await app.boot())
    app.reboot()
    return app.restore
  },
}
for (const [what, prepare] of Object.entries(STARTS))
  for (const when of ['before it', 'while Compose reads', 'while Compose reads once more'])
    test(`while files are saved, an exchanged source of a mount is refused and the lab is stopped: ${what}, exchanged ${when}`, async t => {
      const app = lab(t)
      const save = workday(app)
      app.state.meanwhile = save
      const start = await prepare(app)
      let [reads, exchangeAt] = [0, { 'before it': 0, 'while Compose reads': 1 }[when] ?? 2]
      const now = () => {
        exchange(app)
        // The day goes on, in the folders that are still there.
        app.state.meanwhile = () => app.write('conf/other', String(reads))
      }
      if (exchangeAt === 0) now()
      app.state.onRead = () => {
        reads += 1
        // A change of a file that Compose reads is what makes Kovo look twice.
        if (reads === 1) app.write('conf/app.env', 'A=2\n')
        if (reads === exchangeAt) now()
      }
      Object.assign(app.state, { calls: [], runs: [] })
      const result = await start()
      assert.deepEqual([result.kind, result.stage], ['failed', 'validate'], JSON.stringify(result))
      assert.match(result.hint, /data.*outside|leads to .*beside/)
      assert.equal(reads, 2, 'Kovo looked twice')
      assert.deepEqual(
        starts(app.state.calls),
        [],
        'nothing of the lab starts between the looks, or later',
      )
      assert.deepEqual([app.running(), app.state.runs], [[], []])
    })

test('a file that Compose reads and that now leads out of the app is refused at the first look', async t => {
  const app = lab(t)
  isReady(await app.boot())
  for (const start of [app.boot, app.restore]) {
    let reads = 0
    app.state.onRead = () => {
      reads += 1
      rmSync(join(app.repo, 'conf/app.env'))
      symlinkSync('../../beside/app.env', join(app.repo, 'conf/app.env'))
    }
    Object.assign(app.state, { calls: [] })
    const result = await start()
    assert.deepEqual([result.kind, result.stage, reads], ['failed', 'validate', 1], result.hint)
    assert.match(result.hint, /env_file.*outside the app/)
    assert.deepEqual([starts(app.state.calls), app.running()], [[], []])
    app.state.onRead = () => {}
    rmSync(join(app.repo, 'conf/app.env'))
    app.write('conf/app.env', 'A=1\n')
    isReady(await start())
  }
})

/** How a file that Compose reads changes while it does, and how the message calls it. */
const EDITS = {
  'an editor that saves the lab file by renaming': [
    '.kovo/lab.compose.yml',
    (app, n) => {
      app.write('.kovo/new.yml', `${LAB}# ${n}\n`)
      renameSync(join(app.repo, '.kovo/new.yml'), join(app.repo, LAB_COMPOSE_FILE))
    },
  ],
  'an env file that is written in place': [
    'conf/app.env',
    (app, n) => app.write('conf/app.env', `A=${n + 1}\n`),
  ],
  'a checkout that makes the folder of an env file anew': [
    'conf/app.env',
    (app, n) => {
      rmSync(join(app.repo, 'conf'), { recursive: true })
      app.write('conf/app.env', `A=${n + 1}\n`)
    },
  ],
  'a folder that becomes a link to another one of the app': [
    'conf/app.env',
    (app, n) => {
      app.write(`conf-${n}/app.env`, `A=${n + 1}\n`)
      rmSync(join(app.repo, 'conf'), { recursive: true })
      symlinkSync(`conf-${n}`, join(app.repo, 'conf'))
    },
  ],
  "the app's own env file": ['.env', (app, n) => app.write('.env', `B=${n}\n`)],
}
for (const [what, [file, edit]] of Object.entries(EDITS))
  test(`Kovo looks again until the file stays the same, and the lab runs on when it never does: ${what}`, async t => {
    const app = lab(t)
    app.write('.env', 'B=0\n')
    isReady(await app.boot())
    for (const start of [app.boot, app.restore]) {
      let n = 0
      app.state.onRead = () => ++n === 1 && edit(app, n)
      app.state.calls = []
      isReady(await start())
      assert.equal(n, 2, 'read once more')
      assert.ok(!app.state.calls.includes('docker stop'))
      const [first, second] = app.state.calls.flatMap((call, i) => (call === 'config' ? [i] : []))
      assert.deepEqual(starts(app.state.calls.slice(first, second)), [])

      app.state.onRead = () => edit(app, ++n)
      Object.assign(app.state, { calls: [] })
      const before = app.running()
      const result = await start()
      assert.deepEqual([result.kind, result.fixBy], ['failed', 'this_computer'], result.hint)
      assert.ok(n > 4, 'more than two looks')
      assert.ok(result.hint.startsWith(`${file} kept changing while Kovo read it`), result.hint)
      assert.deepEqual([app.running(), starts(app.state.calls)], [before, []])
      assert.ok(before.length > 0 && !app.state.calls.includes('docker stop'))
      app.state.onRead = () => {}
      isReady(await start())
    }
  })

/** Mounts, and which of them go below the volume of the app at every start. */
const CHOICES = {
  'one writable folder below another': [NESTED, { web: ['/data'], db: ['/in'] }],
  'a folder that is only read below a writable one': [
    { web: [['data', '/data']], db: [['data/in', '/in', true]], fill: [['seed.sql', '/s', true]] },
    { web: [], db: ['/in'], fill: [] },
  ],
  // Where `/in` leads is up to `web`, so `db` may write to the folder of the seed file too.
  'a file beside a writable folder that leads anywhere in the app': [
    { web: [['data', '/data']], db: [['data/in', '/in']], fill: [['seed.sql', '/s', true]] },
    { web: ['/data'], db: ['/in'], fill: ['/s'] },
  ],
}
for (const [what, [volumes, below]] of Object.entries(CHOICES))
  test(`the next look at a lab expects the mounts that its start chose: ${what}`, async t => {
    const app = lab(t, { volumes })
    app.write('seed.sql', 'seed')
    const chosen = () =>
      Object.fromEntries(
        Object.keys(below).map(name => [
          name,
          app.mounts(name).flatMap(([type, target]) => (type === 'volume' ? [target] : [])),
        ]),
      )
    isReady(await app.boot())
    assert.deepEqual(chosen(), below)
    const { length } = app.state.made
    for (const start of [app.restore, app.boot, app.restore]) {
      assert.deepEqual(await app.live(), { kind: 'live' })
      isReady(await start())
      assert.deepEqual([chosen(), app.state.made.length], [below, length])
    }
  })

test('a mount stays below the volume when the lab file no longer lets anybody write around it', async t => {
  const app = lab(t, { volumes: { web: [['data', '/data']], db: [['data/in', '/in', true]] } })
  isReady(await app.boot())
  app.model.services.web.volumes[0].read_only = true
  isReady(await app.boot())
  const { length } = app.state.made
  for (const start of [app.restore, app.boot]) {
    assert.deepEqual(await app.live(), { kind: 'live' })
    isReady(await start())
    assert.deepEqual(app.mounts('db'), [['volume', '/in']])
    assert.equal(app.state.made.length, length)
  }
})

test('a file that is gone before Kovo copies the code is left out of the copy', async t => {
  const app = lab(t)
  const names = Array.from({ length: 5 }, (_, i) => `logs/${i}.log`)
  for (const name of names) app.write(name, '')
  let copied = null
  app.state.onDocker = (args, input) => {
    // Kovo asks for the owner of the copy between the list of the files and the copy itself.
    if (args[0] === 'exec' && args[2] === 'id') {
      rmSync(join(app.repo, names[0]), { force: true })
      rmSync(join(app.repo, names[1]), { force: true })
      symlinkSync('../../beside/app.env', join(app.repo, names[1]))
    }
    if (args[0] === 'cp') copied = input.toString('latin1')
  }
  isReady(await app.boot())
  assert.deepEqual(
    names.map(name => copied.includes(name)),
    [false, false, true, true, true],
  )
  assert.ok(!copied.includes('MARK=1'))
  assert.deepEqual(await app.live(), { kind: 'live' })
})
