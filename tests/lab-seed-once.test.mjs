/**
 * A seed labelled `sh.kovo.one-shot: once` runs once per lab data (`packages/cli/src/lab-seed-once.mjs`): many seed scripts stop on
 * a database that is filled already, and a boot runs every other one-shot again. The fake engine keeps containers and volumes, and
 * its seed exits 1 when the volume holds its rows, as such a script does. Real boots and restarts; no Docker, no network.
 * Which data the seed fills, and what Kovo does when it cannot tell whether that is there, are cases of their own below.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { LAB_COMPOSE_FILE, labBoot, labProjectName } from '../packages/cli/src/lab-boot.mjs'
import { labRestore } from '../packages/cli/src/lab-restore.mjs'
import { onceSeedProblem } from '../packages/cli/src/lab-seed-once.mjs'
import { noProjects, withEgressFakes } from './helpers/lab-egress-engine.ts'

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const fail = stderr => ({ code: 1, stdout: '', stderr })
const NET = { networks: { default: null } }
const needs = (service, condition) => ({ depends_on: { [service]: { condition, required: true } } })
const LABEL = value => ({ labels: { 'sh.kovo.one-shot': value } })
const DATA = [{ type: 'volume', source: 'data', target: '/var/lib/postgresql/data' }]
/** The app waits for the seed. */
const WAITED_ON = value => ({
  db: { image: 'postgres:16', volumes: DATA, ...NET },
  seed: { image: 'app-a', ...NET, ...needs('db', 'service_healthy'), ...LABEL(value) },
  web: {
    image: 'app-a',
    expose: ['3000'],
    ...NET,
    ...needs('seed', 'service_completed_successfully'),
  },
})
/** Nobody waits for the seed, which signs accounts up through the app. */
const THROUGH_THE_APP = value => ({
  db: { image: 'postgres:16', volumes: DATA, ...NET },
  seed: { image: 'app-a', ...NET, ...needs('web', 'service_started'), ...LABEL(value) },
  web: { image: 'app-a', expose: ['3000'], ...NET, ...needs('db', 'service_healthy') },
})

function computer(t, services) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-seed-once-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'app-a')
  mkdirSync(join(repo, '.kovo'), { recursive: true })
  writeFileSync(join(repo, LAB_COMPOSE_FILE), 'services:\n  web:\n    image: app-a\n')
  const project = labProjectName(repo)
  const model = {
    name: project,
    services,
    networks: { default: { name: `${project}_default` } },
    volumes: volumesOf(services, project),
  }
  /**
   * `rows`: the containers; `volumes`: each with the times it was seeded; `webExits`, `dbExits`: that one crashes at its start;
   * `fails`: whether the engine refuses this question about the lab, asked with `ps`, `volume ls` or `rm`; `ended`: how Kovo ended it.
   */
  const it = {
    ...{
      rows: new Map(),
      volumes: new Map(),
      seedRuns: 0,
      webExits: false,
      dbExits: false,
      ups: [],
    },
    ...{ fails: () => false, refusesProjects: () => false, ended: [] },
  }
  const run = name => {
    it.rows.set(name, { State: 'running', ExitCode: 0 })
    if ((name === 'web' && it.webExits) || (name === 'db' && it.dbExits))
      it.rows.set(name, { State: 'exited', ExitCode: 1 })
    if (name !== 'seed') return
    it.seedRuns++
    const own = (model.services.db?.volumes ?? []).findLast(mount => mount.source)
    // Without a volume the rows are in the container, which this fake keeps no count of.
    const volume = own === undefined ? null : `${project}_${own.source}`
    const filled = it.volumes.get(volume) ?? 0
    if (volume !== null) it.volumes.set(volume, filled + 1)
    it.rows.set(name, { State: 'exited', ExitCode: filled === 0 ? 0 : 1 })
  }
  const up = args => {
    it.ups.push(args)
    const at = args.indexOf('--no-deps')
    const known = Object.keys(model.services)
    const names = at === -1 ? known : args.slice(at + 1).filter(name => known.includes(name))
    for (const { name } of Object.values(model.volumes))
      if (!it.volumes.has(name)) it.volumes.set(name, 0)
    const others = known.filter(name => !['db', 'seed', 'web'].includes(name))
    for (const name of [...others, 'db', 'seed', 'web'].filter(n => names.includes(n))) {
      if (it.rows.get(name)?.State === 'running') continue
      const waits = Object.entries(model.services[name].depends_on ?? {})
      const stuck = waits.some(
        ([on, { condition }]) =>
          condition !== 'service_started' && names.includes(on) && it.rows.get(on)?.ExitCode !== 0,
      )
      // Compose leaves a container alone whose turn does not come.
      if (!stuck) run(name)
      else if (!it.rows.has(name)) it.rows.set(name, { State: 'created', ExitCode: 0 })
    }
    const failed = names.find(name => (it.rows.get(name)?.ExitCode ?? 0) !== 0)
    return failed === undefined ? ok() : fail(`container ${project}-${failed}-1 exited (1)`)
  }
  const engine = withEgressFakes({
    kovoProject: 'kovo',
    compose: async args => {
      if (args.includes('config')) return ok(JSON.stringify(model))
      if (args.includes('up')) return up(args.slice(args.indexOf('up')))
      if (args.includes('down')) it.rows.clear()
      if (args.includes('stop')) it.halt()
      if (args.includes('down') || args.includes('stop'))
        it.ended.push(args.includes('down') ? 'down' : 'stop')
      if (args.includes('logs')) return ok(`${args.at(-1)}: duplicate key value\n`)
      if (!args.includes('ps')) return ok()
      if (it.fails('ps')) return fail('ps broke')
      const rows = [...it.rows].map(([Service, row]) => ({
        ...{ Service, ID: `id-${Service}`, Health: '' },
        ...row,
      }))
      return ok(rows.map(row => JSON.stringify(row)).join('\n'))
    },
    docker: async args => {
      const cmd = args.join(' ')
      if (cmd.startsWith('volume ls -q')) {
        if (it.volumesFail || it.fails('volume ls')) return fail('volumes broke')
        return ok([...it.volumes.keys()].join('\n'))
      }
      if (cmd.startsWith('volume inspect ')) {
        const made = args.slice(2).map(Name => ({ Name, Driver: 'local', Options: null }))
        return ok(JSON.stringify(made))
      }
      if (cmd.startsWith('rm -f id-')) {
        if (it.fails('rm')) return fail('rm broke')
        it.rows.delete(args[2].slice('id-'.length))
        return ok()
      }
      if (cmd.startsWith('ps -q --filter')) return ok('kovo0000f00d\n')
      if (cmd.includes('.Config.Env')) return ok('["KOVO_ALLOW_LOCAL_LAB=1"]\n')
      if (cmd.includes('.NetworkSettings.Networks')) return ok('{}\n')
      if (args[0] === 'exec' && args[2] === 'node') return ok('200\n')
      if (args[0] === 'exec' && args[2] === 'id') return ok('10001\n')
      return ok()
    },
  })
  const clock = { now: () => 0, sleep: async () => {} }
  const labSource = async () => ({ kind: 'host', path: repo })
  const shared = { repo, labSource, engine, home: join(root, 'home'), onProgress: () => {} }
  const projects = () => {
    if (it.refusesProjects()) throw new Error('the server broke')
    return { projects: [] }
  }
  it.boot = () =>
    labBoot(
      { cwd: repo, ...clock, runner: async () => assert.fail('a plain folder never runs git') },
      {
        ...shared,
        ...{ composeFile: LAB_COMPOSE_FILE, service: 'web', port: 3000 },
        ...{ knownProjectId: null, learnBuildHosts: false },
        rpc: async name =>
          name === 'createProject'
            ? { id: '00000000-0000-4000-8000-0000000005ee' }
            : name === 'workspaceData'
              ? projects()
              : { hosts: [] },
      },
    )
  it.restart = () =>
    labRestore(
      { ...clock, platform: 'linux' },
      { ...shared, rpc: async name => ({ ...(await noProjects(name)), ...projects() }) },
    )
  /** The computer went down: nothing runs, and everything is there. */
  it.halt = () => {
    for (const [name, row] of it.rows)
      if (row.State === 'running') it.rows.set(name, { State: 'exited', ExitCode: 137 })
  }
  /** What `kovo lab down` deletes. */
  it.delete = () => {
    it.rows.clear()
    it.volumes.clear()
  }
  it.model = model
  it.record = join(root, 'home', 'labs', `${project}.seeded`)
  return it
}
/** The top-level `volumes` of a lab file, as compose names them. */
const volumesOf = (services, project) =>
  Object.fromEntries(
    Object.values(services)
      .flatMap(service => service.volumes ?? [])
      .filter(mount => mount.type === 'volume' && mount.source)
      .map(({ source }) => [source, { name: `${project}_${source}` }]),
  )
const isReady = result => assert.equal(result.kind, 'ready', JSON.stringify(result))

for (const [who, services] of Object.entries({
  'the app waits for': WAITED_ON,
  'nobody waits for': THROUGH_THE_APP,
}))
  test(`a seed ${who} runs once per lab data, and again after the data is deleted`, async t => {
    const lab = computer(t, services('once'))
    isReady(await lab.boot())
    isReady(await lab.boot())
    lab.halt()
    isReady(await lab.boot())
    lab.halt()
    isReady(await lab.restart())
    assert.equal(lab.seedRuns, 1)

    // Kovo itself can remove the containers of a lab and keep its volumes.
    lab.rows.clear()
    isReady(await lab.boot())
    lab.rows.clear()
    isReady(await lab.restart())
    assert.equal(lab.seedRuns, 1)
    // Whatever starts without the seed is named, Kovo's own services too: compose starts no other then.
    assert.ok(lab.ups.at(-2).includes('--no-deps') && lab.ups.at(-2).includes('kovo-ext'))

    lab.delete()
    isReady(await lab.boot())
    assert.equal(lab.seedRuns, 2)
  })

test('a seed that finished in a boot that failed later does not run again', async t => {
  const lab = computer(t, WAITED_ON('once'))
  lab.webExits = true
  const broken = await lab.boot()
  assert.equal(broken.kind, 'failed')
  assert.equal(lab.seedRuns, 1)
  lab.webExits = false
  isReady(await lab.boot())
  assert.equal(lab.seedRuns, 1)
})

test('a seed that failed runs again', async t => {
  const lab = computer(t, WAITED_ON('once'))
  lab.volumes.set(`${lab.model.name}_data`, 1)
  assert.equal((await lab.boot()).kind, 'failed')
  lab.volumes.set(`${lab.model.name}_data`, 0)
  isReady(await lab.boot())
  assert.equal(lab.seedRuns, 2)
})

test('without the label every boot runs the seed, and this one stops on its own rows', async t => {
  const lab = computer(t, WAITED_ON('true'))
  isReady(await lab.boot())
  lab.halt()
  const again = await lab.boot()
  assert.equal(again.kind, 'failed')
  assert.equal(lab.seedRuns, 2)
})

test('the label needs data in a named volume, and an engine that tells which volumes there are', async t => {
  const services = WAITED_ON('once')
  const lab = computer(t, { ...services, db: { image: 'postgres:16', ...NET } })
  const refused = await lab.boot()
  assert.equal(refused.kind, 'failed')
  assert.equal(refused.stage, 'validate')
  assert.match(
    refused.hint,
    /^seed is labelled `sh\.kovo\.one-shot: once`, but no service .* named volume/,
  )
  assert.equal(lab.seedRuns, 0)

  const silent = computer(t, services)
  isReady(await silent.boot())
  silent.volumesFail = true
  const unsure = await silent.boot()
  assert.equal(unsure.kind, 'failed')
  assert.match(unsure.hint, /could not list the lab's volumes: volumes broke/)
  assert.equal(silent.seedRuns, 1)
})

const HEALTHY = 'service_healthy'
const STARTED = 'service_started'
const volume = (source, target) => ({ type: 'volume', source, target })
const DB = { image: 'postgres:16', ...NET }
const UPLOADS = { image: 'minio', volumes: [volume('uploads', '/data')], ...NET }
const WEB = { image: 'app-a', expose: ['3000'], ...NET }
/** A seed that waits for these services, before or after the app starts. */
const seedAfter = (...services) => ({
  image: 'app-a',
  ...NET,
  ...LABEL('once'),
  depends_on: Object.assign({}, ...services.map(name => needs(name, STARTED).depends_on)),
})
const AFTER_SEED = needs('seed', 'service_completed_successfully')
const URL_OF_DB = { environment: { DATABASE_URL: 'postgres://app:lab@db:5432/app' } }
const FILLS = value => ({ labels: { 'sh.kovo.one-shot': 'once', 'sh.kovo.one-shot-data': value } })

for (const [what, services, blamed] of [
  [
    'a database without a volume beside uploads with one',
    { db: DB, uploads: UPLOADS, seed: seedAfter('db', 'uploads'), web: { ...WEB, ...AFTER_SEED } },
    'db',
  ],
  [
    'a database without a volume behind an app that keeps its uploads',
    {
      db: DB,
      web: { ...WEB, volumes: [volume('uploads', '/uploads')], ...needs('db', HEALTHY) },
      seed: seedAfter('web'),
    },
    'db',
  ],
  [
    'a database that is named like the app, which keeps its uploads',
    {
      db: { ...DB, environment: { POSTGRES_USER: 'web', POSTGRES_DB: 'web' } },
      web: { ...WEB, volumes: [volume('uploads', '/uploads')], ...needs('db', HEALTHY) },
      seed: seedAfter('web'),
    },
    'db',
  ],
  [
    'a database that only the address in the settings of the seed names',
    {
      db: DB,
      uploads: UPLOADS,
      seed: { ...seedAfter('uploads'), ...URL_OF_DB },
      web: { ...WEB, ...AFTER_SEED },
    },
    'db',
  ],
  [
    'a database that nothing in the lab file names',
    { db: DB, uploads: UPLOADS, seed: seedAfter('uploads'), web: { ...WEB, ...AFTER_SEED } },
    'db',
  ],
  [
    'a database in memory',
    {
      db: { ...DB, tmpfs: ['/var/lib/postgresql/data'] },
      uploads: UPLOADS,
      seed: seedAfter('db', 'uploads'),
      web: { ...WEB, ...AFTER_SEED },
    },
    'db',
  ],
  [
    'a database in memory whose settings are in a volume',
    {
      db: { ...DB, tmpfs: ['/var/lib/postgresql/data'], volumes: [volume('conf', '/etc/conf')] },
      seed: seedAfter('db'),
      web: { ...WEB, ...AFTER_SEED },
    },
    'db',
  ],
  [
    'a database whose data folder is a volume without a name',
    {
      db: {
        ...DB,
        volumes: [
          volume('conf', '/etc/conf'),
          { type: 'volume', target: '/var/lib/postgresql/data' },
        ],
      },
      seed: seedAfter('db'),
      web: { ...WEB, ...AFTER_SEED },
    },
    'db',
  ],
  [
    'an app that does not say where its data goes',
    { web: WEB, db: { ...DB, volumes: DATA }, seed: seedAfter('web') },
    'web',
  ],
])
  test(`a seed that may run once is refused with ${what}`, async t => {
    const lab = computer(t, services)
    const refused = await lab.boot()
    assert.equal(refused.kind, 'failed', JSON.stringify(refused))
    assert.equal(refused.stage, 'validate')
    assert.equal(refused.fixBy, 'compose_file')
    assert.match(refused.hint, new RegExp(`^seed is labelled .*: ${blamed} `))
    assert.match(refused.hint, /`sh\.kovo\.one-shot-data: '/)
    assert.equal(lab.seedRuns, 0)
  })

for (const [what, services] of [
  [
    'a mail catcher that only the app names',
    {
      ...WAITED_ON('once'),
      web: { ...WEB, environment: { SMTP_HOST: 'mail' }, ...AFTER_SEED },
      mail: { image: 'mailpit', ...NET },
    },
  ],
  [
    'an app that reaches the database through its migration',
    {
      db: { ...DB, volumes: DATA },
      migrate: { image: 'app-a', ...NET, ...needs('db', HEALTHY) },
      web: { ...WEB, ...needs('migrate', 'service_completed_successfully') },
      seed: seedAfter('web'),
    },
  ],
  [
    'an app that has only the address of the database',
    { db: { ...DB, volumes: DATA }, web: { ...WEB, ...URL_OF_DB }, seed: seedAfter('web') },
  ],
  [
    'a cache without a volume, when a label names the data',
    {
      db: { ...DB, volumes: DATA },
      cache: { image: 'redis', ...NET },
      web: { ...WEB, ...AFTER_SEED },
      seed: { ...seedAfter('db', 'cache'), ...FILLS('data') },
    },
  ],
])
  test(`a seed runs once beside ${what}`, async t => {
    const lab = computer(t, services)
    isReady(await lab.boot())
    lab.rows.clear()
    isReady(await lab.boot())
    lab.halt()
    isReady(await lab.restart())
    assert.equal(lab.seedRuns, 1)
  })

test('the label for the data of a seed takes only volumes that a service of the lab keeps data in', () => {
  const problem = (value, supabase = { kind: 'off' }) => {
    const seed = { ...seedAfter('db'), ...FILLS(value) }
    const memory = { image: 'app-a', volumes: [volume('ram', '/data')] }
    const services = { db: { ...DB, volumes: DATA }, uploads: UPLOADS, memory, seed }
    const volumes = {
      data: {},
      uploads: {},
      ram: { driver_opts: { type: 'tmpfs', device: 'tmpfs' } },
    }
    return onceSeedProblem('kovo-lab-a', { services, volumes }, supabase)
  }
  assert.equal(problem('data'), null)
  assert.equal(problem('data, uploads'), null)
  for (const wrong of ['dta', 'data, ram', ' '])
    assert.match(problem(wrong), /the lab has: data, uploads\)/)
  assert.match(problem('kovo-supabase-db'), /names kovo-supabase-db/)
  assert.equal(problem('kovo-supabase-db', { kind: 'on', names: ['a-supabase'] }), null)
})

test("Kovo's Supabase keeps what a seed writes there, and no other database's data", () => {
  const supabase = { kind: 'on', names: ['a-supabase'] }
  const problem = services => onceSeedProblem('kovo-lab-a', { services }, supabase)
  const app = { ...WEB, environment: { SUPABASE_URL: 'http://a-supabase:8000' } }
  assert.equal(problem({ seed: seedAfter(), web: { ...WEB, ...AFTER_SEED } }), null)
  assert.equal(problem({ web: app, seed: seedAfter('web') }), null)
  assert.match(problem({ web: app, db: DB, seed: seedAfter('web', 'db') }), /: db /)
})

for (const start of ['boot', 'restart'])
  test(`a ${start} runs the seed again when its data is gone and its container is not`, async t => {
    const lab = computer(t, WAITED_ON('once'))
    isReady(await lab.boot())
    lab.halt()
    lab.rows.delete('db')
    lab.volumes.clear()
    isReady(await lab[start]())
    assert.equal(lab.seedRuns, 2)
    isReady(await lab[start]())
    assert.equal(lab.seedRuns, 2)
  })

test('the old end of a seed says nothing about data that a failed start made anew', async t => {
  const lab = computer(t, WAITED_ON('once'))
  isReady(await lab.boot())
  lab.halt()
  lab.rows.delete('db')
  lab.volumes.clear()
  lab.dbExits = true
  assert.equal((await lab.boot()).kind, 'failed')
  assert.equal(lab.seedRuns, 1)
  lab.dbExits = false
  isReady(await lab.boot())
  assert.equal(lab.seedRuns, 2)
})

test('an old container of the seed that Kovo cannot remove stops the start', async t => {
  const lab = computer(t, WAITED_ON('once'))
  isReady(await lab.boot())
  lab.halt()
  lab.rows.delete('db')
  lab.volumes.clear()
  failNth(lab, 'rm', 1)
  const unsure = await lab.boot()
  assert.match(unsure.hint, /could not remove its old container: rm broke\. .*second try helps/)
  isReady(await lab.boot())
  assert.equal(lab.seedRuns, 2)
})

test('what a seed did before its label was taken away does not count when the label comes back', async t => {
  const lab = computer(t, WAITED_ON('once'))
  const { labels } = lab.model.services.seed
  isReady(await lab.boot())
  lab.delete()
  labels['sh.kovo.one-shot'] = 'true'
  lab.dbExits = true
  assert.equal((await lab.boot()).kind, 'failed')
  labels['sh.kovo.one-shot'] = 'once'
  lab.dbExits = false
  isReady(await lab.boot())
  assert.equal(lab.seedRuns, 2)
})

test('a seed runs again for a database that moved to another volume', async t => {
  const lab = computer(t, WAITED_ON('once'))
  isReady(await lab.boot())
  lab.model.services.db = { ...DB, volumes: [volume('data17', '/var/lib/postgresql')] }
  lab.model.volumes = volumesOf(lab.model.services, lab.model.name)
  lab.volumes.set(`${lab.model.name}_data`, 0)
  isReady(await lab.boot())
  assert.equal(lab.seedRuns, 2)
})

test('when only a part of what a seed filled is there, Kovo asks', async t => {
  const services = {
    ...{ db: { ...DB, volumes: DATA }, uploads: UPLOADS },
    ...{ seed: seedAfter('db', 'uploads'), web: { ...WEB, ...AFTER_SEED } },
  }
  const lab = computer(t, services)
  isReady(await lab.boot())
  lab.halt()
  lab.volumes.delete(`${lab.model.name}_uploads`)
  for (const start of [lab.boot, lab.restart]) {
    const asked = await start()
    assert.equal(asked.kind, 'failed')
    assert.match(asked.hint, /seed .*_data.*not .*_uploads.*kovo lab down --json/)
  }
  assert.equal(lab.seedRuns, 1)
  Object.assign(services.seed, FILLS('data'))
  isReady(await lab.boot())
  assert.equal(lab.seedRuns, 1)
})

test('a seed that finished in a start that failed is written down before its container can go', async t => {
  const lab = computer(t, WAITED_ON('once'))
  lab.webExits = true
  assert.equal((await lab.boot()).kind, 'failed')
  lab.rows.clear() // such as `docker container prune`
  lab.webExits = false
  isReady(await lab.boot())
  assert.equal(lab.seedRuns, 1)
})

/** The nth question of this kind fails, and with `on` every later one too. */
const failNth = (lab, what, nth, on = false) => {
  let asked = 0
  lab.fails = kind => kind === what && ++asked >= nth && (on || asked === nth)
  return () => asked
}

for (const [who, services] of Object.entries({
  'the app waits for': WAITED_ON,
  'nobody waits for': THROUGH_THE_APP,
}))
  for (const [what, ...ways] of [
    ['ps', false, true],
    ['volume ls', false],
  ])
    for (const on of ways)
      test(`a seed ${who} runs once when ${on ? 'every' : 'one'} \`${what}\` fails, from any point on`, async t => {
        let points = 0
        for (const before of ['nothing', 'a failed start', 'a computer restart'])
          for (const start of before === 'nothing' ? ['boot'] : ['boot', 'restart'])
            for (let nth = 1; ; nth++) {
              const lab = computer(t, services('once'))
              if (before !== 'nothing') isReady(await lab.boot())
              if (before === 'a failed start') {
                // The seed finished, the app did not start, and Kovo ended before it could write anything down.
                rmSync(lab.record)
                lab.rows.set('web', { State: 'exited', ExitCode: 1 })
              }
              if (before === 'a computer restart') lab.halt()
              const asked = failNth(lab, what, nth, on)
              const result = await lab[start]()
              if (asked() < nth) break
              points++
              if (result.kind !== 'ready') assert.equal(result.kind, 'failed')
              lab.fails = () => false
              isReady(await lab.boot())
              assert.equal(lab.seedRuns, 1, `${before}, ${start}, question ${nth}`)
            }
        assert.ok(points > 5, `${points} points`)
      })

test('a start that cannot tell whether the seed finished stops there, and says that a second try helps', async t => {
  for (const start of ['boot', 'restart']) {
    const lab = computer(t, WAITED_ON('once'))
    isReady(await lab.boot())
    rmSync(lab.record)
    lab.halt()
    const ups = lab.ups.length
    failNth(lab, 'ps', 1)
    const unsure = await lab[start]()
    assert.equal(unsure.kind, 'failed')
    assert.equal(unsure.fixBy, 'kovo')
    assert.match(unsure.hint, /whether seed has finished: ps broke\..*`kovo lab boot --json` again/)
    assert.equal(lab.ups.length, ups, 'nothing of the app started')
    isReady(await lab[start]())
    assert.equal(lab.seedRuns, 1)
  }
})

test('a lab that Kovo ends keeps its containers when they are the only proof that the seed finished', async t => {
  for (const [broken, how] of [
    [false, 'down'],
    [true, 'stop'],
  ]) {
    const lab = computer(t, WAITED_ON('once'))
    let asked = 0
    // The second time Kovo asks, the lab is up.
    lab.refusesProjects = () => ++asked === 2
    lab.fails = what => broken && what === 'ps' && lab.seedRuns > 0
    assert.equal((await lab.boot()).kind, 'failed')
    assert.deepEqual(lab.ended, [how])
    lab.fails = () => false
    isReady(await lab.boot())
    assert.equal(lab.seedRuns, 1)
  }
})

test('a record that Kovo cannot read is no reason to run the seed again', async t => {
  const lab = computer(t, WAITED_ON('once'))
  isReady(await lab.boot())
  writeFileSync(lab.record, '{"seed":')
  lab.halt()
  const unsure = await lab.boot()
  assert.equal(unsure.kind, 'failed')
  assert.match(unsure.hint, /could not read .*\.seeded.*kovo lab down --json/)
  assert.equal(lab.seedRuns, 1)
  lab.delete()
  isReady(await lab.boot())
  assert.equal(lab.seedRuns, 2)
})
