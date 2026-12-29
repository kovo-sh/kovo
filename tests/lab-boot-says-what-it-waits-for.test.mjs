/**
 * A lab start says what it waits for. An image that a service names itself is downloaded in a step of its own, with its size and
 * parts, and not without a word while "starting the lab" (`packages/cli/src/lab-service-images.mjs`). An old container that is slow
 * to stop is named. And after an update Kovo does not wait a minute for an app it cannot reach yet (`labLive`): its new container is
 * not on the lab's network, so the lab's job connects it first. Fake engine, clock and registry; no Docker, no network.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { LAB_COMPOSE_FILE, labBoot, labProjectName } from '../packages/cli/src/lab-boot.mjs'
import { registryRef } from '../packages/cli/src/lab-base-images.mjs'
import { labLive, labRestore } from '../packages/cli/src/lab-restore.mjs'
import { withEgressFakes } from './helpers/lab-egress-engine.ts'

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const failed = stderr => ({ code: 1, stdout: '', stderr })
const MB = 1024 * 1024
const PULL = [
  '16-alpine: Pulling from library/postgres',
  'a1b2c3d4e5f6: Pulling fs layer',
  'b1b2c3d4e5f6: Pulling fs layer',
  'a1b2c3d4e5f6: Pull complete',
  'b1b2c3d4e5f6: Pull complete',
]

/** Docker Hub, which knows one image of 150 MB. */
const registry = asked => async url => {
  asked.push(String(url))
  if (!String(url).includes('/library/postgres/')) return new Response('', { status: 404 })
  return Response.json({ config: { size: MB }, layers: [{ size: 100 * MB }, { size: 49 * MB }] })
}

/** A lab of `web` and `db`, with the images the engine `has`. `it.pulls`, `it.ups` and `it.labels` say what happened. */
function shop(t, { has = [], services = {}, env = '', pull = () => ok(), up = () => ok() } = {}) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-says-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'shop')
  mkdirSync(join(repo, '.kovo'), { recursive: true })
  writeFileSync(join(repo, LAB_COMPOSE_FILE), 'services:\n  db:\n    image: ${DB_IMAGE}\n')
  writeFileSync(join(repo, '.kovo/.env'), env)
  const project = labProjectName(repo)
  const NET = { networks: { default: null } }
  const model = {
    name: project,
    services: {
      web: { image: 'app-a', expose: ['3000'], ...NET },
      db: { image: 'postgres:16-alpine', ...NET },
      ...services,
    },
    networks: { default: { name: `${project}_default` } },
  }
  const it = {
    repo,
    project,
    home: join(root, 'home'),
    pulls: [],
    events: [],
    asked: [],
    labels: [],
  }
  it.networks = { kovo_default: {}, [`${project}_default`]: {} }
  it.now = 0
  const images = new Set(has)
  const inner = {
    kovoProject: 'kovo',
    compose: async (args, options) => {
      if (args.includes('config')) return ok(JSON.stringify(model))
      if (args.includes('up')) {
        it.events.push('up')
        return up(project, options)
      }
      if (!args.includes('ps')) return ok()
      const rows = Object.keys(model.services).map(Service => ({
        Service,
        State: 'running',
        Health: '',
      }))
      return ok(rows.map(row => JSON.stringify(row)).join('\n'))
    },
    docker: async args => {
      const cmd = args.join(' ')
      if (cmd.startsWith('ps -q --filter')) return ok('kovo0000f00d\n')
      if (cmd.includes('.Config.Env')) return ok('["KOVO_ALLOW_LOCAL_LAB=1"]\n')
      if (cmd.includes('.NetworkSettings.Networks')) return ok(JSON.stringify(it.networks))
      if (args[0] === 'network' && args[1] === 'connect') {
        it.events.push('connect')
        it.networks[args[2]] = {}
      }
      if (args[0] === 'exec' && args[2] === 'node') {
        it.events.push('ask')
        return `${project}_default` in it.networks ? ok('200\n') : failed('ENOTFOUND')
      }
      if (args[0] === 'exec' && args[2] === 'id') return ok('10001\n')
      return ok()
    },
  }
  const faked = withEgressFakes(inner, {
    baseImage: ref =>
      images.has(ref)
        ? ok('{"Id":"sha256:1"}\n')
        : failed(`Error response from daemon: No such image: ${ref}`),
  })
  it.engine = {
    ...faked,
    sandbox: { sleep: async () => {} },
    docker: async (args, options) => {
      if (args[0] !== 'pull') return faked.docker(args, options)
      it.pulls.push(args.slice(1))
      it.events.push('pull')
      for (const line of PULL) options?.onLine?.(line)
      const res = pull(args.at(-1))
      if (res.code === 0) images.add(args.at(-1))
      return res
    },
  }
  const clock = { now: () => it.now, sleep: async ms => void (it.now += ms), platform: 'linux' }
  const answers = {
    workspaceData: { projects: [] },
    createProject: { id: '00000000-0000-4000-8000-0000000000b1' },
    registerLabVendorRoutes: { hosts: [] },
  }
  const input = {
    ...{ repo, engine: it.engine, home: it.home, composeFile: LAB_COMPOSE_FILE },
    ...{ service: 'web', port: 3000, knownProjectId: null, learnBuildHosts: false, force: false },
    labSource: async () => ({ kind: 'host', path: repo }),
    rpc: async name => answers[name] ?? assert.fail(name),
    enableLocalLab: async () => assert.fail('consent given'),
    onProgress: p => it.labels.push(`${p.step}/${p.total} ${p.label}`),
    fetch: registry(it.asked),
  }
  it.boot = () =>
    labBoot({ cwd: repo, ...clock, runner: async () => assert.fail('never runs git') }, input)
  it.restore = () => labRestore(clock, input)
  it.live = () =>
    labLive(clock, it.engine, it.home, repo, async () => true, Number.POSITIVE_INFINITY)
  return it
}

test('an image that a service names is downloaded before the lab starts, with its size and parts', async t => {
  const lab = shop(t, { has: ['app-a'] })
  const result = await lab.boot()
  assert.equal(result.kind, 'ready', JSON.stringify(result))
  assert.deepEqual(lab.pulls, [['postgres:16-alpine']])
  assert.ok(lab.events.indexOf('pull') < lab.events.indexOf('up'))
  const what = '2/6 downloading the images of the lab'
  const unpacking = '2/6 unpacking the images of the lab (1 of 1, 150 MB)'
  assert.deepEqual(
    lab.labels.filter(label => /downloading|unpacking/.test(label)),
    [
      what,
      `${what} (1 of 1, 150 MB)`,
      `${what} (1 of 1, 150 MB, 0 of 1 parts here)`,
      `${what} (1 of 1, 150 MB, 0 of 2 parts here)`,
      `${what} (1 of 1, 150 MB, 1 of 2 parts here)`,
      unpacking,
    ],
  )
  assert.equal(
    lab.labels.indexOf('3/6 starting the lab') > lab.labels.lastIndexOf(unpacking),
    true,
  )
  assert.match(readFileSync(join(lab.home, 'pulled-images'), 'utf8'), /postgres:16-alpine/)
  lab.labels.length = 0
  await lab.boot()
  assert.equal(lab.pulls.length, 1, 'it is there now')
  assert.ok(lab.labels.every(label => !label.includes('downloading')))
})

test('one image of several services is downloaded once, and one that the service forbids to download is not', async t => {
  const NET = { networks: { default: null } }
  const lab = shop(t, {
    services: {
      other: { image: 'postgres:16-alpine', ...NET },
      arm: { image: 'app-b', platform: 'linux/arm64', ...NET },
      own: { image: 'app-c', pull_policy: 'never', ...NET },
    },
  })
  await lab.boot()
  assert.deepEqual(lab.pulls, [
    ['app-a'],
    ['postgres:16-alpine'],
    ['--platform', 'linux/arm64', 'app-b'],
  ])
  // A size nobody tells is left out.
  assert.ok(
    lab.labels.some(label => label.endsWith('(1 of 3)')),
    lab.labels.join('\n'),
  )
})

test('a download that fails names the service, and never starts the lab', async t => {
  const gone = shop(t, {
    has: ['app-a'],
    pull: () => failed('Error response from daemon: manifest unknown'),
  })
  const result = await gone.boot()
  assert.deepEqual(
    [result.stage, result.fixBy, gone.events.includes('up')],
    ['start', 'compose_file', false],
  )
  assert.match(
    result.hint,
    /^Downloading the image of db failed: .*manifest unknown.*lab\.compose\.yml/,
  )
  const cut = shop(t, { has: ['app-a'], pull: () => failed('read tcp: connection reset by peer') })
  assert.equal((await cut.boot()).fixBy, 'network')
})

test('an image named in .kovo/.env stays out of what Kovo says about its download, also in part', async t => {
  const lab = shop(t, {
    has: ['app-a'],
    env: 'DB_IMAGE=registry.example/plumorchid:lantern\n',
    services: { db: { image: 'registry.example/plumorchid:lantern', networks: { default: null } } },
    pull: () =>
      failed('pull access denied for registry.example/plumorchid, repository does not exist'),
  })
  const result = await lab.boot()
  const said = JSON.stringify([result, lab.labels])
  assert.ok(!/plumorchid|lantern/.test(said), 'the answer shows a part of the value')
  assert.match(
    result.hint,
    /image of db failed: pull access denied: .*held back.*\[DB_IMAGE from \.kovo\/\.env\]/,
  )
})

test("the reference to ask a registry about an image, with Docker Hub's own host", () => {
  const hub = 'registry-1.docker.io'
  for (const [ref, asked] of Object.entries({
    postgres: `${hub}/library/postgres:latest`,
    'postgres:16': `${hub}/library/postgres:16`,
    'docker.io/library/postgres:16': `${hub}/library/postgres:16`,
    'supabase/auth:v2': `${hub}/supabase/auth:v2`,
    'ghcr.io/shop/app': 'ghcr.io/shop/app:latest',
    'localhost:5000/app:1': 'localhost:5000/app:1',
    [`postgres@sha256:${'a'.repeat(64)}`]: null,
    'No Name': null,
  }))
    assert.equal(registryRef(ref), asked, ref)
})

test('an old container that is slow to stop is named while the lab waits for it', async t => {
  const up = (project, { onLine }) => {
    for (const line of [
      ` Container ${project}-kovo-egress-1 Running `,
      ` Container ${project}-db-1 Recreate `,
      ` Container ${project}-web-1 Recreate `,
      ` Container ${project}-db-1 Recreated `,
      ` Container ${project}-web-1 Recreated `,
    ])
      onLine(line)
    return ok()
  }
  const lab = shop(t, { has: ['app-a', 'postgres:16-alpine'], up })
  assert.equal((await lab.boot()).kind, 'ready')
  const starting = '2/5 starting the lab'
  const waits = names => `${starting}: waiting for the old container of ${names} to stop`
  assert.deepEqual(
    lab.labels.filter(label => label.startsWith(starting)),
    [starting, waits('db'), waits('db, web'), waits('web'), starting],
  )
  lab.labels.length = 0
  assert.equal((await lab.restore()).kind, 'ready')
  assert.ok(
    lab.labels.includes('1/3 restarting the lab: waiting for the old container of db to stop'),
  )
})

test('after an update Kovo does not wait for an app it cannot reach yet: it connects first, then asks', async t => {
  const lab = shop(t, { has: ['app-a', 'postgres:16-alpine'] })
  assert.equal((await lab.boot()).kind, 'ready')
  assert.deepEqual(await lab.live(), { kind: 'live' })
  // The new container of the updated Kovo.
  lab.networks = { kovo_default: {} }
  const before = lab.now
  const live = await lab.live()
  assert.equal(live.kind, 'down')
  assert.match(live.reason, /new and not on the lab's network yet/)
  assert.equal(lab.now, before, `it waited ${lab.now - before} ms`)
  Object.assign(lab, { events: [], labels: [] })
  assert.equal((await lab.restore()).kind, 'ready')
  assert.ok(lab.events.indexOf('connect') < lab.events.indexOf('ask'), lab.events.join())
  assert.deepEqual(lab.labels, [
    '1/3 restarting the lab',
    '2/3 reconnecting Kovo to the lab',
    '3/3 waiting for the app to answer',
  ])
  assert.deepEqual(await lab.live(), { kind: 'live' })
})

test('an app that is slow, with Kovo on its network, still gets its minute', async t => {
  const lab = shop(t, { has: ['app-a', 'postgres:16-alpine'] })
  await lab.boot()
  const slow = {
    ...lab.engine,
    docker: async (args, options) =>
      args[0] === 'exec' && args[2] === 'node' && lab.now < 20_000
        ? failed('ETIMEDOUT')
        : lab.engine.docker(args, options),
  }
  const clock = { now: () => lab.now, sleep: async ms => void (lab.now += ms), platform: 'linux' }
  const live = await labLive(
    clock,
    slow,
    lab.home,
    lab.repo,
    async () => true,
    Number.POSITIVE_INFINITY,
  )
  assert.deepEqual(live, { kind: 'live' })
  assert.ok(lab.now >= 20_000)
})
