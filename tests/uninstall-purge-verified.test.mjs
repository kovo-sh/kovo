// `kovo uninstall --purge` in a Docker the user already had: Kovo's database volume really goes although a lab still uses it,
// Docker is asked afterwards what is left, and nothing that is not Kovo's is touched. The engine is an in-memory fake that
// refuses what Docker refuses (a volume or an image in use) and, like Compose, exits 0 when it keeps a volume in use.
import assert from 'node:assert/strict'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  renameSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'

const SRC = resolve(import.meta.dirname, '..', 'packages', 'cli', 'src')
const load = file => import(pathToFileURL(join(SRC, file)).href)
const { runCli } = await load('cli.mjs')
const { uninstallLocal } = await load('uninstall.mjs')
const { createContext } = await load('util.mjs')
const { pulledImages, resolveStackConfig, runStackDocker } = await load('stack.mjs')
const { linuxPaths } = await load('runtime/linux.mjs')
const { initialSetupState, saveSetupState } = await load('setup-state.mjs')
const { emulatorService, getFirestoreEmulator } = await load('lab-firestore-emulator.mjs')
const { FIRESTORE_EMULATOR_SERVICE, FIRESTORE_EMULATOR_VOLUME } =
  await load('lab-firebase-names.mjs')

const PROJECT = 'com.docker.compose.project'
const DATA = 'kovo_kovo_data'
const LAB = 'kovo-lab-shop-0123abcd'
const PURGE = 'kovo uninstall --purge --json'
const BEFORE_KOVO = '2026-01-01T00:00:00Z'
const KOVO_START = '2026-06-01T00:00:00Z'
const LATER = '2026-06-02T00:00:00Z'

const container = (name, image, fields = {}) => ({
  id: `id-${name}`,
  name,
  image,
  labels: {},
  volumes: [],
  networks: [],
  running: true,
  ...fields,
})
const volume = (name, labels = {}) => ({ name, labels })
const image = (tag, fields = {}) => ({
  id: `sha256:${Buffer.from(tag).toString('hex').padEnd(64, '0').slice(0, 64)}`,
  tags: [tag],
  labels: {},
  layers: [],
  size: 100e6,
  tagged: LATER,
  ...fields,
})
const stackLabels = home => service => ({
  [PROJECT]: 'kovo',
  'com.docker.compose.service': service,
  'com.docker.compose.project.working_dir': home,
})
const stackVolume = key => ({ [PROJECT]: 'kovo', 'com.docker.compose.volume': key })

/** An in-memory Docker. `stuck`: things it never removes, with its reason; `down`: it does not answer. */
function fakeDocker({
  containers = [],
  volumes = [],
  networks = [],
  images = [],
  stuck = {},
} = {}) {
  const state = { containers, volumes, networks, images, down: false, calls: [] }
  const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
  const no = stderr => ({ code: 1, stdout: '', stderr })
  const lines = rows => ok(rows.map(row => `${row}\n`).join(''))
  const labelled = (rows, args) => {
    const filters = args.flatMap((arg, i) => (args[i - 1] === '--filter' ? [arg] : []))
    return rows.filter(row =>
      filters.every(filter => {
        const [, kind, rest] = /^([a-z]+)=(.*)$/.exec(filter)
        if (kind === 'label') {
          const [key, value] = rest.split('=')
          return key in row.labels && (value === undefined || row.labels[key] === value)
        }
        if (kind === 'name') return row.name.includes(rest)
        if (kind === 'volume') return row.volumes.includes(rest)
        return false
      }),
    )
  }
  const list = (rows, args, id) => {
    const format = args.includes('--format') ? args.at(-1) : null
    const shown = row =>
      format
        .replace(/\{\{\.Label "([^"]+)"\}\}/, (_, key) => row.labels[key] ?? '')
        .replace('{{.Names}}', row.name)
    return lines(labelled(rows, args).map(row => (format === null ? id(row) : shown(row))))
  }
  const same = (row, ref) => row.name === ref || row.id === ref
  const removeEach = (rows, refs, refuse) => {
    const errors = []
    for (const ref of refs) {
      const row = rows.find(r => same(r, ref))
      const reason = row === undefined ? `No such object: ${ref}` : (stuck[row.name] ?? refuse(row))
      if (reason) errors.push(`Error response from daemon: ${reason}`)
      else rows.splice(rows.indexOf(row), 1)
    }
    return errors.length > 0 ? no(errors.join('\n')) : ok()
  }
  const volumeInUse = v =>
    state.containers.some(c => c.volumes.includes(v.name))
      ? `remove ${v.name}: volume is in use`
      : null
  const compose = args => {
    const command = args.find(arg => ['stop', 'down', 'version'].includes(arg))
    const mine = state.containers.filter(c => c.labels[PROJECT] === 'kovo')
    if (command === 'stop') for (const c of mine) c.running = false
    if (command !== 'down') return ok()
    for (const c of mine) state.containers.splice(state.containers.indexOf(c), 1)
    state.networks = state.networks.filter(n => n.labels[PROJECT] !== 'kovo')
    if (args.includes('--volumes'))
      state.volumes = state.volumes.filter(
        v => v.labels[PROJECT] !== 'kovo' || volumeInUse(v) || stuck[v.name],
      )
    return ok()
  }
  const options = args => args.filter(arg => !arg.startsWith('-'))
  const docker = args => {
    const [group, verb] = args
    if (state.down) return no('Cannot connect to the Docker daemon at unix:///var/run/docker.sock.')
    if (group === 'compose') return compose(args)
    if (group === 'context') return ok('unix:///var/run/docker.sock\n')
    if (group === 'info') return ok('[]\n')
    if (group === 'version') return ok('29.0.0\n')
    if (group === 'system') return ok('Images=0B\n')
    if (group === 'ps')
      return list(
        args[1] === '-q' ? state.containers.filter(c => c.running) : state.containers,
        args,
        c => c.id,
      )
    if (group === 'rm') return removeEach(state.containers, options(args.slice(1)), () => null)
    if (group === 'inspect')
      return lines(
        args
          .slice(3)
          .map(ref =>
            JSON.stringify(
              state.containers
                .find(c => same(c, ref))
                .volumes.map(Name => ({ Type: 'volume', Name })),
            ),
          ),
      )
    if (group === 'buildx') return no('no builder')
    if (group === 'container' && verb === 'ls') return list(state.containers, args, c => c.id)
    if (group === 'container' && verb === 'inspect')
      return lines(
        args
          .slice(4)
          .map(ref => state.containers.find(c => same(c, ref)))
          .map(c =>
            JSON.stringify({
              Id: c.id,
              Name: `/${c.name}`,
              Image: state.images.find(i => i.tags.includes(c.image))?.id ?? '',
              Ref: c.image,
              Labels: c.labels,
              Created: KOVO_START,
              Mounts: c.volumes.map(Name => ({ Type: 'volume', Name })),
              Networks: Object.fromEntries(c.networks.map(n => [n, {}])),
            }),
          ),
      )
    if (group === 'container' && verb === 'stop') {
      for (const c of state.containers)
        if (args.slice(2).some(ref => same(c, ref))) c.running = false
      return ok()
    }
    if (group === 'container' && verb === 'rm')
      return removeEach(state.containers, options(args.slice(2)), () => null)
    if (group === 'volume' && verb === 'ls') return list(state.volumes, args, v => v.name)
    if (group === 'volume' && verb === 'inspect')
      return lines(
        state.volumes
          .filter(v => args.includes(v.name))
          .map(v => JSON.stringify({ Name: v.name, Labels: v.labels, CreatedAt: KOVO_START })),
      )
    if (group === 'volume' && verb === 'rm')
      return removeEach(state.volumes, options(args.slice(2)), volumeInUse)
    if (group === 'network' && verb === 'ls') return list(state.networks, args, n => n.name)
    if (group === 'network' && verb === 'inspect')
      return lines(
        state.networks
          .filter(n => args.includes(n.name))
          .map(n => JSON.stringify({ Name: n.name, Labels: n.labels })),
      )
    if (group === 'network' && verb === 'rm')
      return removeEach(state.networks, options(args.slice(2)), n =>
        state.containers.some(c => c.running && c.networks.includes(n.name))
          ? `network ${n.name} has active endpoints`
          : null,
      )
    if (group === 'image' && verb === 'ls') return lines(state.images.map(i => i.id))
    if (group === 'image' && verb === 'inspect')
      return lines(
        state.images
          .filter(i => args.includes(i.id))
          .map(i =>
            JSON.stringify({
              Id: i.id,
              RepoTags: i.tags,
              RepoDigests: [],
              Config: { Labels: i.labels },
              RootFS: { Layers: i.layers },
              Size: i.size,
              Metadata: { LastTagTime: i.tagged },
            }),
          ),
      )
    if (group === 'image' && verb === 'rm') {
      for (const ref of options(args.slice(2))) {
        const found = state.images.find(i => i.tags.includes(ref))
        if (stuck[ref]) return no(`Error response from daemon: ${stuck[ref]}`)
        if (state.containers.some(c => c.image === ref))
          return no(`Error response from daemon: conflict: ${ref} is being used`)
        state.images.splice(state.images.indexOf(found), 1)
      }
      return ok()
    }
    assert.fail(`unexpected docker ${args.join(' ')}`)
  }
  return {
    state,
    docker: args => {
      state.calls.push(args)
      return docker(args)
    },
    names: kind => state[kind].map(row => row.name ?? row.tags[0]).sort(),
  }
}

/** A temp home with an installed `kovo`. `stack`: Kovo was started here; `dockerCli`: there is a docker command. */
function installed(t, { stack = true, dockerCli = true } = {}) {
  const homedir = mkdtempSync(join(tmpdir(), 'kovo-purge-verified-'))
  t.after(() => rmSync(homedir, { recursive: true, force: true }))
  const home = join(homedir, '.kovo')
  const cli = join(home, 'cli', 'cli.mjs')
  mkdirSync(join(home, 'cli'), { recursive: true })
  writeFileSync(cli, '')
  if (stack) writeFileSync(join(home, 'docker-compose.yml'), '')
  const bin = join(homedir, 'bin')
  mkdirSync(bin)
  if (dockerCli) {
    writeFileSync(join(bin, 'docker'), '')
    chmodSync(join(bin, 'docker'), 0o755)
  }
  const options = engine => ({
    env: { PATH: bin },
    homedir,
    platform: 'linux',
    sleep: async () => {},
    runner: async (command, args) =>
      command === 'docker' ? engine.docker(args) : { code: 1, stdout: '', stderr: '' },
  })
  const kovo = async (engine, command = PURGE) => {
    let stdout = ''
    await runCli(command.split(' ').slice(1), {
      ...options(engine),
      stdout: s => (stdout += s),
      stderr: () => {},
    })
    return JSON.parse(stdout)
  }
  return { homedir, home, cli, options, kovo }
}

/** Kovo's stack, a lab whose container uses Kovo's data volume, a scan worker, and what the user has beside them. */
function reusedDocker(home, options = {}) {
  const labels = stackLabels(home)
  const kovoImage = 'ghcr.io/kovo-sh/kovo:v1.0.0'
  const lab = { [PROJECT]: LAB }
  const { containers = [], volumes = [], images = [], ...rest } = options
  return fakeDocker({
    ...rest,
    containers: [
      container('kovo-kovo-1', kovoImage, {
        labels: labels('kovo'),
        volumes: [DATA, 'kovo_scratch'],
        networks: ['kovo_default', `${LAB}_default`],
      }),
      container('kovo-docker-proxy-1', 'tecnativa/docker-socket-proxy:0.3', {
        labels: labels('docker-proxy'),
      }),
      container(`${LAB}-web-1`, `${LAB}-web:latest`, { labels: lab, networks: [`${LAB}_default`] }),
      container(`${LAB}-db-1`, 'postgres:17', { labels: lab, volumes: [`${LAB}_db`] }),
      container(`${LAB}-kovo-ext-1`, kovoImage, { labels: lab, volumes: [DATA] }),
      container('kovo-worker-1', 'ghcr.io/kovo-sh/kovo-worker:v1.0.0', {
        labels: { 'dev.kovo.run': 'r1' },
        volumes: ['kovo_scratch'],
      }),
      container('my-api', 'node:22', { labels: { [PROJECT]: 'my' }, volumes: ['my_data'] }),
      ...containers,
    ],
    volumes: [
      volume(DATA, stackVolume('kovo_data')),
      volume('kovo_scratch', stackVolume('kovo_scratch')),
      volume(`${LAB}_db`, lab),
      volume(`buildx_buildkit_${LAB}-build0_state`),
      volume('my_data', { [PROJECT]: 'my' }),
      volume('my_kovo_data', { [PROJECT]: 'my' }),
      ...volumes,
    ],
    networks: [
      volume('kovo_default', { [PROJECT]: 'kovo' }),
      volume(`${LAB}_default`, lab),
      volume('my_default', { [PROJECT]: 'my' }),
    ],
    images: [
      image(kovoImage, { size: 1.2e9, tagged: KOVO_START }),
      image('ghcr.io/kovo-sh/kovo-worker:v1.0.0'),
      image('ghcr.io/kovo-sh/kovo:v0.9.0'),
      image('tecnativa/docker-socket-proxy:0.3', { size: 25e6 }),
      image(`${LAB}-web:latest`, { labels: lab, layers: ['a', 'b', 'c'] }),
      image('python:3.13', { layers: ['a', 'b'], size: 410e6 }),
      image('postgres:17'),
      image('node:22', { layers: ['a'] }),
      image('redis:8'),
      image('debian:13', { layers: ['a'], tagged: BEFORE_KOVO }),
      ...images,
    ],
  })
}

const USERS = {
  containers: ['my-api'],
  volumes: ['my_data', 'my_kovo_data'],
  networks: ['my_default'],
}
const assertOnlyTheUsers = (engine, extra = {}) => {
  for (const [kind, names] of Object.entries(USERS))
    assert.deepEqual(engine.names(kind), [...names, ...(extra[kind] ?? [])].sort(), kind)
}

test('a lab that uses the data volume does not keep it: labs, stack, volumes and networks are gone, the rest is untouched', async t => {
  const kovo = installed(t)
  const engine = reusedDocker(kovo.home)
  const answer = await kovo.kovo(engine)
  assert.equal(answer.status, 'ok', JSON.stringify(answer))
  assert.match(answer.data.message, /^Kovo was uninstalled\./)
  assertOnlyTheUsers(engine)
  assert.ok(!existsSync(kovo.home))
})

test("images: Kovo's own go, ones the user may have pulled are named with their size, the others are not mentioned", async t => {
  const kovo = installed(t)
  const engine = reusedDocker(kovo.home)
  writeFileSync(join(kovo.home, 'pulled-images'), 'docker.io/library/golang:1.26\n')
  engine.state.images.push(image('golang:1.26', { size: 850e6 }))
  const { data } = await kovo.kovo(engine)
  const stay = [
    'debian:13',
    'golang:1.26',
    'node:22',
    'postgres:17',
    'python:3.13',
    'redis:8',
    'tecnativa/docker-socket-proxy:0.3',
  ]
  assert.deepEqual(engine.names('images'), stay)
  assert.deepEqual(data.keptImages.map(({ name, size }) => `${name} ${size}`).sort(), [
    'golang:1.26 850 MB',
    'postgres:17 100 MB',
    'python:3.13 410 MB',
    'tecnativa/docker-socket-proxy:0.3 25 MB',
  ])
  assert.match(data.message, /python:3\.13, 410 MB/)
  assert.match(data.message, /docker image rm [^`]*postgres:17/)
  // In use by the user's container, never used by a lab, there before Kovo.
  assert.doesNotMatch(data.message, /node:22|redis|debian/)
})

test("an image of Kovo's that cannot be removed fails the purge, by name and with the command", async t => {
  const kovo = installed(t)
  const name = 'ghcr.io/kovo-sh/kovo:v1.0.0'
  const engine = reusedDocker(kovo.home, { stuck: { [name]: 'layer is locked' } })
  const answer = await kovo.kovo(engine)
  assert.equal(answer.status, 'error')
  assert.match(
    answer.data.message,
    /ghcr\.io\/kovo-sh\/kovo:v1\.0\.0, 1\.2 GB \(.*layer is locked\)/,
  )
  assert.equal(answer.remediation[0].command, `docker image rm ${name}`)
})

test('a volume that cannot be removed: no success, its name, the command, and a kovo command that still works', async t => {
  const kovo = installed(t)
  const stuck = { [DATA]: 'permission denied' }
  const engine = reusedDocker(kovo.home, { stuck })
  const answer = await kovo.kovo(engine)
  assert.equal(answer.status, 'error', JSON.stringify(answer))
  assert.doesNotMatch(answer.data.message, /was uninstalled/)
  assert.match(answer.data.message, /the volume kovo_kovo_data \(.*permission denied\)/)
  assert.deepEqual(
    answer.remediation.map(r => r.command),
    [`docker volume rm ${DATA}`, PURGE],
  )
  assert.ok(existsSync(kovo.cli), 'the retry needs the CLI')

  delete stuck[DATA]
  const again = await kovo.kovo(engine, answer.remediation.at(-1).command)
  assert.equal(again.status, 'ok', JSON.stringify(again))
  assertOnlyTheUsers(engine)
})

test("the user's own container on Kovo's volume is not removed: the answer names both", async t => {
  const kovo = installed(t)
  const engine = reusedDocker(kovo.home, {
    containers: [container('my-backup', 'node:22', { volumes: [DATA] })],
  })
  const answer = await kovo.kovo(engine)
  assert.equal(answer.status, 'error')
  assert.match(
    answer.data.message,
    /kovo_kovo_data \(the container my-backup, which Kovo did not make, uses it\)/,
  )
  assert.match(answer.remediation[0].message, /First remove the container my-backup/)
  assertOnlyTheUsers(engine, { containers: ['my-backup'], volumes: [DATA] })
})

test("what carries Kovo's label but may be another Kovo's is named and left alone", async t => {
  const kovo = installed(t)
  const labels = { 'dev.kovo.run': 'other' }
  const engine = reusedDocker(kovo.home, {
    containers: [container('kovo-dev-db', 'postgres:17', { labels })],
    volumes: [volume('dev-db', labels)],
  })
  const answer = await kovo.kovo(engine)
  assert.equal(answer.status, 'error')
  assert.deepEqual(
    answer.remediation.map(r => r.command),
    ['docker rm -f -v kovo-dev-db', 'docker volume rm dev-db', PURGE],
  )
  assertOnlyTheUsers(engine, { containers: ['kovo-dev-db'], volumes: ['dev-db'] })
})

test('Docker does not answer: nothing is deleted, no success is claimed, and the answer says how to finish', async t => {
  for (const stack of [true, false]) {
    const kovo = installed(t, { stack })
    const engine = reusedDocker(kovo.home)
    engine.state.down = true
    const answer = await kovo.kovo(engine)
    assert.equal(answer.status, 'error', JSON.stringify(answer))
    assert.doesNotMatch(answer.data.message, /was uninstalled/)
    assert.match(answer.data.message, /may still be in that Docker: the volume kovo_kovo_data/)
    assert.match(
      answer.data.message,
      /Start that Docker, then run `kovo uninstall --purge --json` again/,
    )
    assert.ok(existsSync(kovo.cli))

    engine.state.down = false
    if (!stack) continue
    assert.equal((await kovo.kovo(engine)).status, 'ok')
    assertOnlyTheUsers(engine)
  }
})

/** What an uninstall of the old version left: the data volume, without any container. */
const oldLeftovers = () =>
  fakeDocker({
    volumes: [volume(DATA, stackVolume('kovo_data')), volume('my_data')],
    images: [image('ghcr.io/kovo-sh/kovo:v0.9.0')],
  })

test('a purge after a new install finds the volume an older uninstall left, also when Kovo was never started', async t => {
  const kovo = installed(t, { stack: false })
  const engine = oldLeftovers()
  const answer = await kovo.kovo(engine)
  assert.equal(answer.status, 'ok', JSON.stringify(answer))
  assert.deepEqual(engine.names('volumes'), ['my_data'])
  assert.deepEqual(engine.names('images'), [])
})

test('without a stack and without Docker there is nothing to check', async t => {
  const kovo = installed(t, { stack: false, dockerCli: false })
  const engine = fakeDocker()
  assert.equal((await kovo.kovo(engine)).status, 'ok')
  assert.deepEqual(engine.state.calls, [])
})

test("another Kovo's server in this computer's Docker keeps its data", async t => {
  const kovo = installed(t, { stack: false })
  const engine = reusedDocker('/src/kovo')
  const answer = await kovo.kovo(engine)
  assert.match(
    answer.data.message,
    /Another Kovo, from \/src\/kovo, uses the Docker on this computer/,
  )
  assert.ok(engine.names('volumes').includes(DATA))
  assert.ok(engine.names('containers').includes('kovo-kovo-1'))
})

/** What a purge must leave exactly as it was, running state included. */
const things = ({ state: { containers, volumes, networks, images } }) =>
  structuredClone({ containers, volumes, networks, images })
/** The calls that stop or remove something. */
const destructive = engine =>
  engine.state.calls.filter(args =>
    args.some(arg => ['stop', 'down', 'rm', 'disconnect'].includes(arg)),
  )

test('a started Kovo leaves everything of another Kovo with the same names in that Docker alone', async t => {
  // A container of the stack that does not say which folder it is from may be the other Kovo's too.
  for (const [folder, named] of [
    ['/src/kovo', '/src/kovo'],
    [undefined, 'kovo-kovo-1'],
  ]) {
    const kovo = installed(t)
    const engine = reusedDocker(folder)
    const before = things(engine)
    const answer = await kovo.kovo(engine)
    assert.equal(answer.status, 'ok', JSON.stringify(answer))
    assert.ok(
      answer.data.message.includes(`Another Kovo, from ${named}, uses the Docker on this computer`),
      answer.data.message,
    )
    assert.deepEqual(things(engine), before)
    assert.deepEqual(destructive(engine), [])
    assert.ok(!existsSync(kovo.home))
  }
})

test('a Kovo started through a link to its folder is the same Kovo, and so is one purged through a link', async t => {
  for (const startedThrough of ['link', 'real path']) {
    const kovo = installed(t)
    const other = join(kovo.homedir, 'elsewhere')
    if (startedThrough === 'link') symlinkSync(kovo.home, other)
    else {
      renameSync(kovo.home, other)
      symlinkSync(other, kovo.home)
    }
    const engine = reusedDocker(other)
    const answer = await kovo.kovo(engine)
    assert.equal(answer.status, 'ok', `${startedThrough}: ${JSON.stringify(answer)}`)
    assert.doesNotMatch(answer.data.message, /Another Kovo/, startedThrough)
    assertOnlyTheUsers(engine)
  }
})

test('a folder that is not on this computer is another Kovo, also when this one is behind a link', async t => {
  const kovo = installed(t)
  const real = join(kovo.homedir, 'elsewhere')
  renameSync(kovo.home, real)
  symlinkSync(real, kovo.home)
  const gone = join(kovo.homedir, 'gone', '.kovo')
  for (const folder of [gone, undefined]) {
    const engine = reusedDocker(folder)
    const before = things(engine)
    let stderr = ''
    const code = await runCli(['down', '--volumes', '--dir', kovo.home], {
      ...kovo.options(engine),
      stdout: () => {},
      stderr: s => (stderr += s),
    })
    assert.equal(code, 1, stderr)
    assert.ok(stderr.includes(`another one, from ${folder ?? 'kovo-kovo-1'}`), stderr)
    assert.deepEqual(things(engine), before)
    assert.deepEqual(destructive(engine), [])
  }
  const engine = reusedDocker(gone)
  const before = things(engine)
  const answer = await kovo.kovo(engine)
  assert.ok(answer.data.message.includes(`Another Kovo, from ${gone}`), answer.data.message)
  assert.deepEqual(things(engine), before)
  assert.deepEqual(destructive(engine), [])
})

test('a started Kovo removes nothing while Docker cannot say whose the containers are', async t => {
  const kovo = installed(t)
  const engine = reusedDocker('/src/kovo')
  const before = things(engine)
  const unreadable = {
    docker: args =>
      args[0] === 'container' && args[1] === 'inspect'
        ? { code: 1, stdout: '', stderr: 'Error response from daemon: permission denied' }
        : engine.docker(args),
  }
  const answer = await kovo.kovo(unreadable)
  assert.equal(answer.status, 'error', JSON.stringify(answer))
  assert.match(answer.data.message, /could not describe its containers: .*permission denied/)
  assert.deepEqual(things(engine), before)
  assert.deepEqual(destructive(engine), [])
  assert.ok(existsSync(kovo.cli), 'the retry needs the CLI')
})

test('the only Kovo in that Docker is fully removed, whether its stack files are there or not', async t => {
  for (const stack of [true, false]) {
    const kovo = installed(t, { stack })
    const engine = reusedDocker(kovo.home)
    const answer = await kovo.kovo(engine)
    assert.equal(answer.status, 'ok', JSON.stringify(answer))
    assertOnlyTheUsers(engine)
    const downs = engine.state.calls.filter(args => args[0] === 'compose' && args.includes('down'))
    assert.deepEqual(
      downs.map(args => args.slice(-2)),
      stack ? [['down', '--volumes']] : [],
    )
  }
})

/** A purge of a Kovo with its own rootless engine; `own` answers for that engine and `system` for the user's Docker. */
async function purgeOwnEngine(t, system) {
  const kovo = installed(t)
  const paths = linuxPaths(kovo.homedir)
  mkdirSync(join(paths.manifest, '..'), { recursive: true })
  writeFileSync(paths.manifest, '{}')
  saveSetupState(kovo.home, initialSetupState(0))
  const own = reusedDocker(kovo.home)
  const base = kovo.options(system)
  const ctx = {
    ...createContext({
      ...base,
      stderr: () => {},
      runner: async (command, args) =>
        command === 'own-docker' ? own.docker(args) : base.runner(command, args),
    }),
    stackRuntime: {
      kind: 'ready',
      engine: 'kovo-rootless-docker',
      dockerHost: null,
      dockerArgv: args => ['own-docker', ...args],
      composeArgv: args => ['own-docker', 'compose', ...args],
    },
  }
  const { result, docker } = await uninstallLocal(ctx, kovo.home, true)
  return { kovo, own, result, docker }
}

test("Kovo's own engine goes with its disk, and an older Kovo's data in the user's Docker goes too", async t => {
  const system = oldLeftovers()
  const { kovo, own, result } = await purgeOwnEngine(t, system)
  assert.equal(result.kind, 'uninstalled', JSON.stringify(result))
  assert.deepEqual(system.names('volumes'), ['my_data'])
  assert.ok(own.state.calls.some(args => args.includes('stop')))
  assert.ok(!own.state.calls.some(args => args[0] === 'image'), 'no image is removed one by one')
  assert.ok(!existsSync(kovo.home))
})

test("Kovo's own engine: a Docker that is off beside it does not stop the purge, and is mentioned", async t => {
  const system = oldLeftovers()
  system.state.down = true
  const { kovo, result, docker } = await purgeOwnEngine(t, system)
  assert.equal(result.kind, 'uninstalled', JSON.stringify(result))
  assert.match(
    docker.notes.join(' '),
    /did not answer.*Only if you used Kovo with that Docker.*docker volume rm kovo_kovo_data/,
  )
  assert.ok(!existsSync(kovo.home))
})

test('kovo down --volumes says that a lab still holds the data', async t => {
  const kovo = installed(t)
  let stderr = ''
  const engine = reusedDocker(kovo.home)
  const code = await runCli(['down', '--volumes', '--dir', kovo.home], {
    ...kovo.options(engine),
    stdout: () => {},
    stderr: s => (stderr += s),
  })
  assert.equal(code, 1)
  assert.match(stderr, /still in the volume kovo_kovo_data: .*kovo-ext-1/)
  assert.doesNotMatch(stderr, /all scan data deleted/)
})

test('a pull is remembered once, for the purge that names the images', async t => {
  const kovo = installed(t)
  const engine = fakeDocker()
  const ctx = createContext({
    ...kovo.options(engine),
    runner: async (_command, args) => ({
      code: args[1] === 'broken:1' ? 1 : 0,
      stdout: '',
      stderr: '',
    }),
  })
  for (const ref of ['golang:1.26', 'golang:1.26', 'broken:1'])
    await runStackDocker(ctx, resolveStackConfig(ctx, kovo.home), ['pull', ref])
  assert.deepEqual(pulledImages(kovo.home), ['golang:1.26'])
})

const OTHER_LAB = 'kovo-lab-blog-89abcdef'
/** Add a lab that this home has no record of, with a build cache and an image no container uses; record the lab `LAB`. */
function twoLabs(home, engine) {
  mkdirSync(join(home, 'labs'), { recursive: true })
  const record = { projectId: 'p1', origin: 'http://web:3000', restore: null, hostPorts: [] }
  writeFileSync(join(home, 'labs', `${LAB}.json`), JSON.stringify(record), { mode: 0o600 })
  const labels = { [PROJECT]: OTHER_LAB }
  const { containers, volumes, networks, images } = engine.state
  containers.push(
    container(`${OTHER_LAB}-web-1`, `${OTHER_LAB}-web:latest`, {
      labels,
      volumes: [`${OTHER_LAB}_db`],
      networks: [`${OTHER_LAB}_default`],
    }),
  )
  volumes.push(
    volume(`${OTHER_LAB}_db`, labels),
    volume(`buildx_buildkit_${OTHER_LAB}-build0_state`),
  )
  networks.push(volume(`${OTHER_LAB}_default`, labels))
  images.push(
    image(`${OTHER_LAB}-web:latest`, { labels }),
    image(`${OTHER_LAB}-job:latest`, { labels }),
  )
}
const namesWith = (engine, text) =>
  ['containers', 'volumes', 'networks', 'images'].flatMap(kind =>
    engine.names(kind).filter(name => name.includes(text)),
  )
const otherServer = (name, project, service) =>
  container(name, 'ghcr.io/kovo-sh/kovo:v1.1.0', {
    labels: { ...stackLabels('/src/kovo')(service), [PROJECT]: project },
  })

test("two Kovos in one Docker: a purge removes the recorded lab, and leaves and names the other Kovo's", async t => {
  for (const [other, status] of [
    [otherServer('kovo-2-kovo-1', 'kovo-2', 'kovo'), 'ok'],
    // Under the same project name the purge also names the other's container, as something it cannot tell apart.
    [otherServer('kovo-docker-proxy-2', 'kovo', 'docker-proxy'), 'error'],
  ]) {
    const kovo = installed(t)
    const engine = reusedDocker(kovo.home, { containers: [other] })
    twoLabs(kovo.home, engine)
    const theirs = namesWith(engine, OTHER_LAB)
    const answer = await kovo.kovo(engine)
    assert.equal(answer.status, status, JSON.stringify(answer))
    assert.deepEqual(namesWith(engine, LAB), [], other.name)
    assert.deepEqual(namesWith(engine, OTHER_LAB), theirs, other.name)
    assert.ok(engine.state.containers.find(c => c.name === other.name).running)
    assert.ok(engine.state.containers.find(c => c.name === `${OTHER_LAB}-web-1`).running)
    assert.ok(
      answer.data.message.includes(
        `Another Kovo, from /src/kovo, uses this Docker too, so the labs that this Kovo has no record of were left alone: ${OTHER_LAB}.`,
      ),
      answer.data.message,
    )
    assert.match(
      answer.data.message,
      /Lab images that may be the other Kovo's stay[^.]*blog-89abcdef-job/,
    )
    assert.ok(!answer.remediation?.some(r => r.command.includes(OTHER_LAB)))
  }
})

test('the only Kovo purges a lab with a record and one without', async t => {
  const kovo = installed(t)
  const engine = reusedDocker(kovo.home)
  twoLabs(kovo.home, engine)
  const answer = await kovo.kovo(engine)
  assert.equal(answer.status, 'ok', JSON.stringify(answer))
  assert.deepEqual(namesWith(engine, 'kovo-lab-'), [])
  assertOnlyTheUsers(engine)
})

/** The volume as a lab boot with `firebase.firestore` really makes it: from the arguments of its `docker volume create`. */
async function bootFirestoreLab(engine) {
  const docker = async args => {
    if (args[0] === 'volume' && args[1] === 'create') {
      const [key, value] = args[args.indexOf('--label') + 1].split('=')
      engine.state.volumes.push(volume(args.at(-1), { [key]: value }))
    }
    return { code: 0, stdout: args[0] === 'run' ? '{"kind":"downloaded"}' : 'id', stderr: '' }
  }
  const services = { [FIRESTORE_EMULATOR_SERVICE]: emulatorService({}, 'app-a') }
  const got = await getFirestoreEmulator({ docker }, JSON.stringify({ services }), () => {})
  assert.deepEqual(got, { kind: 'ready' })
  assert.ok(engine.names('volumes').includes(FIRESTORE_EMULATOR_VOLUME))
}

test('the volume with the Firestore emulator, which all labs share, goes with the only Kovo', async t => {
  const kovo = installed(t)
  const engine = reusedDocker(kovo.home)
  await bootFirestoreLab(engine)
  const answer = await kovo.kovo(engine)
  assert.equal(answer.status, 'ok', JSON.stringify(answer))
  assertOnlyTheUsers(engine)
  assert.ok(!existsSync(kovo.home))
})

test('a container that Kovo did not make keeps the shared volume, and the answer names both', async t => {
  const kovo = installed(t)
  const user = container('my-java', 'eclipse-temurin:25', { volumes: [FIRESTORE_EMULATOR_VOLUME] })
  const engine = reusedDocker(kovo.home, { containers: [user] })
  await bootFirestoreLab(engine)
  const answer = await kovo.kovo(engine)
  assert.equal(answer.status, 'error')
  assert.match(
    answer.data.message,
    /kovo-firestore-emulator \(the container my-java, which Kovo did/,
  )
  assertOnlyTheUsers(engine, {
    containers: ['my-java'],
    volumes: [FIRESTORE_EMULATOR_VOLUME],
  })
})

test('beside another Kovo the shared volume stays, is named, and does not fail the purge', async t => {
  const kovo = installed(t)
  const engine = reusedDocker(kovo.home, {
    containers: [otherServer('kovo-2-kovo-1', 'kovo-2', 'kovo')],
  })
  twoLabs(kovo.home, engine)
  await bootFirestoreLab(engine)
  const answer = await kovo.kovo(engine)
  assert.equal(answer.status, 'ok', JSON.stringify(answer))
  assert.ok(engine.names('volumes').includes(FIRESTORE_EMULATOR_VOLUME))
  assert.match(
    answer.data.message,
    /The volume kovo-firestore-emulator stays in Docker: the labs of/,
  )
  assert.ok(!existsSync(kovo.home))
})
