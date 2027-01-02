// The user's own compose project can be called `kovo` too (one in a folder of that name). No Kovo command removes, stops or
// starts using anything of it: a new install takes another project name, an existing one keeps its name and says what is not
// its own. The engine is an in-memory fake that, like Compose, goes by the project name alone: whatever Kovo does not check
// itself is lost here as it would be in Docker.
// Also here: a damaged `kovo-cli.json`, which held that name. Kovo then never starts a second, empty stack beside the one there is.
import assert from 'node:assert/strict'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'
import { harness } from './helpers/cli-setup-harness.ts'

const PACKAGE = resolve(import.meta.dirname, '..', 'packages', 'cli')
const load = file => import(pathToFileURL(join(PACKAGE, 'src', file)).href)
const { runCli } = await load('cli.mjs')
const { materializeStack, writeState } = await load('stack.mjs')

const PROJECT = 'com.docker.compose.project'
const SERVICE = 'com.docker.compose.service'
const FOLDER = 'com.docker.compose.project.working_dir'
const RELEASE = `v${JSON.parse(readFileSync(join(PACKAGE, 'package.json'), 'utf8')).version}`

const LOOK = 'run --rm --no-deps -T kovo node src/server/storage/store-before-migration.ts look'

const container = (project, service, folder, fields = {}) => ({
  id: `id-${project}-${service}`,
  name: `${project}-${service}-1`,
  image: `${service}:1`,
  labels: { [PROJECT]: project, [SERVICE]: service, [FOLDER]: folder },
  volumes: [],
  networks: [`${project}_default`],
  running: true,
  ...fields,
})
const network = (project, key) => ({
  name: `${project}_${key}`,
  labels: { [PROJECT]: project, 'com.docker.compose.network': key },
})
const volume = (project, key, name = `${project}_${key}`) => ({
  name,
  labels: { [PROJECT]: project, 'com.docker.compose.volume': key },
})

/** An in-memory Docker with Compose. `services`: those of the stack's files, `compose.override.yml` included. */
function fakeDocker({
  containers = [],
  networks = [],
  volumes = [],
  services = ['kovo', 'docker-proxy'],
} = {}) {
  const state = { containers, networks, volumes }
  const calls = []
  const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
  const no = stderr => ({ code: 1, stdout: '', stderr })
  const lines = rows => ok(rows.map(row => `${row}\n`).join(''))
  const drop = (kind, gone) => (state[kind] = state[kind].filter(row => !gone(row)))
  const usedBy = (kind, name, running) =>
    state.containers.some(c => c[kind].includes(name) && (!running || c.running))

  const compose = (args, env) => {
    if (args[0] === 'version') return ok('2.40.0\n')
    const project = args[args.indexOf('--project-name') + 1]
    const folder = args[args.indexOf('--project-directory') + 1]
    const command = args.slice(args.lastIndexOf('-f') + 2)
    const inProject = c => c.labels[PROJECT] === project
    const isMine = c => inProject(c) && services.includes(c.labels[SERVICE])
    const orphans = () => command.includes('--remove-orphans') && drop('containers', inProject)
    const scratch = env.KOVO_WORKER_SCRATCH_VOLUME ?? 'kovo_scratch'
    const own = {
      networks: ['default', 'docker_socket_net'].map(key => network(project, key)),
      volumes: [volume(project, 'kovo_data'), volume(project, 'kovo_scratch', scratch)],
    }
    if (command.includes('config')) return lines(services)
    if (command[0] === 'ps')
      return lines(
        command[1] === '-q'
          ? state.containers
              .filter(c => isMine(c) && c.labels[SERVICE] === command[2])
              .map(c => c.id)
          : [],
      )
    if (command[0] === 'stop') {
      for (const c of state.containers.filter(isMine)) c.running = false
      return ok()
    }
    if (command[0] === 'exec') return no('no local session')
    // Before a server that may be another one starts, the server's own program looks at the database. There is none here.
    if (command.join(' ') === LOOK) return ok('{"kind":"none"}\n')
    orphans()
    drop('containers', isMine)
    if (command[0] === 'up') {
      for (const kind of ['networks', 'volumes'])
        for (const row of own[kind])
          if (!state[kind].some(r => r.name === row.name)) state[kind].push(row)
      for (const service of services) {
        const volumes = service === 'kovo' ? own.volumes.map(v => v.name) : []
        const made = container(project, service, folder, { volumes })
        if (service === 'kovo')
          Object.assign(made, {
            port: env.KOVO_PORT,
            bind: env.KOVO_BIND_HOST,
            image: env.KOVO_IMAGE,
          })
        state.containers.push(made)
      }
      return ok()
    }
    assert.equal(command[0], 'down', `unexpected compose ${command.join(' ')}`)
    drop(
      'networks',
      n => own.networks.some(o => o.name === n.name) && !usedBy('networks', n.name, true),
    )
    if (command.includes('--volumes'))
      drop('volumes', v => own.volumes.some(o => o.name === v.name) && !usedBy('volumes', v.name))
    return ok()
  }

  const docker = (args, env) => {
    const [group, verb] = args
    const refs = args.slice(2).filter(arg => !arg.startsWith('-'))
    const isNamed = row => refs.includes(row.name) || refs.includes(row.id)
    if (group === 'compose') return compose(args.slice(1), env)
    if (group === 'context') return ok('unix:///var/run/docker.sock\n')
    if (group === 'info') return ok('[]\n')
    if (group === 'version')
      return ok(JSON.stringify({ Server: { Version: '29.0.0', ApiVersion: '1.52' } }))
    if (group === 'inspect')
      return ok(JSON.stringify({ 'org.opencontainers.image.version': RELEASE }))
    if (group === 'image')
      return ok(
        verb === 'inspect' ? JSON.stringify({ 'org.opencontainers.image.version': RELEASE }) : '',
      )
    if (group === 'buildx') return no('no builder')
    const labels = args.flatMap((arg, i) => (args[i - 1] === '--filter' ? [arg.split('=')] : []))
    const listed = rows =>
      rows.filter(row =>
        labels.every(
          ([kind, key, value]) =>
            kind === 'label' &&
            key in row.labels &&
            (value === undefined || row.labels[key] === value),
        ),
      )
    if (group === 'ps' || (group === 'container' && verb === 'ls'))
      return lines(listed(state.containers).map(c => c.id))
    if (group === 'rm') {
      drop('containers', isNamed)
      return ok()
    }
    if (group === 'container') {
      if (verb === 'stop') for (const c of state.containers.filter(isNamed)) c.running = false
      if (verb === 'rm') drop('containers', isNamed)
      if (verb !== 'inspect') return ok()
      if (args.some(arg => arg.includes('PortBindings')))
        return lines(
          state.containers
            .filter(isNamed)
            .map(({ bind, port }) =>
              JSON.stringify(
                port === undefined ? {} : { '8000/tcp': [{ HostIp: bind, HostPort: port }] },
              ),
            ),
        )
      const shown = c => ({
        Id: c.id,
        Name: `/${c.name}`,
        Image: '',
        Ref: c.image,
        Labels: c.labels,
        Created: '2026-06-01T00:00:00Z',
        Mounts: c.volumes.map(Name => ({ Type: 'volume', Name })),
        Networks: Object.fromEntries(c.networks.map(n => [n, {}])),
      })
      return lines(state.containers.filter(isNamed).map(c => JSON.stringify(shown(c))))
    }
    const kind = { volume: 'volumes', network: 'networks' }[group]
    assert.ok(kind, `unexpected docker ${args.join(' ')}`)
    if (verb === 'ls') return lines(listed(state[kind]).map(row => row.name))
    if (verb === 'inspect')
      return lines(
        state[kind]
          .filter(isNamed)
          .map(row => JSON.stringify({ Name: row.name, Labels: row.labels, CreatedAt: '' })),
      )
    assert.equal(verb, 'rm')
    const busy = state[kind]
      .filter(isNamed)
      .find(row => usedBy(kind, row.name, kind === 'networks'))
    if (busy) return no(`${busy.name} is in use`)
    drop(kind, isNamed)
    return ok()
  }
  return {
    state,
    calls,
    run: (args, env = {}) => {
      calls.push(args)
      return docker(args, env)
    },
    names: () =>
      Object.values(state)
        .flatMap(rows => rows.map(row => row.name))
        .sort(),
  }
}

/** A computer with a `docker` command. `project`: Kovo is installed and has run with this project name. */
function computer(t, engine, { project, env = {} } = {}) {
  const homedir = mkdtempSync(join(tmpdir(), 'kovo-namesake-'))
  t.after(() => rmSync(homedir, { recursive: true, force: true }))
  const home = join(homedir, '.kovo')
  const bin = join(homedir, 'bin')
  mkdirSync(bin)
  writeFileSync(join(bin, 'docker'), '')
  chmodSync(join(bin, 'docker'), 0o755)
  if (project !== undefined) {
    materializeStack(home)
    writeState(home, { project })
  }
  const kovo = async (command, more = {}) => {
    let stdout = ''
    let stderr = ''
    const code = await runCli(command.split(' '), {
      env: { PATH: bin, ...env, ...more },
      homedir,
      platform: 'linux',
      sleep: async () => {},
      request: async () => {
        throw Object.assign(new Error('connect ECONNREFUSED'), { code: 'ECONNREFUSED' })
      },
      // No AppArmor sysctl of this computer: Ubuntu 24.04 restricts user namespaces and the preflight refuses.
      readTextFile: path => {
        throw Object.assign(new Error(`ENOENT: ${path}`), { code: 'ENOENT' })
      },
      runner: async (cmd, args, options) =>
        cmd === 'docker' ? engine.run(args, options?.env) : { code: 1, stdout: '', stderr: '' },
      stdout: s => (stdout += s),
      stderr: s => (stderr += s),
    })
    return { code, stdout, stderr, said: `${stdout}${stderr}` }
  }
  const saved = () => JSON.parse(readFileSync(join(home, 'kovo-cli.json'), 'utf8')).project
  return { home, kovo, saved }
}

const UP = 'up --no-wait --json'
const UPGRADE = 'upgrade --no-wait --json'
// No server answers here, so an upgrade cannot ask a running Kovo for its scans.
const FORCED_UPGRADE = 'upgrade --force --no-wait --json'
const PURGE = 'uninstall --purge --json'

/** The user's project in a folder called `kovo`. */
const site = (fields = {}) =>
  container('kovo', 'site', '/home/me/kovo', { volumes: ['kovo_site-data'], ...fields })
const usersProject = () => ({
  containers: [site()],
  networks: [network('kovo', 'default')],
  volumes: [volume('kovo', 'site-data')],
})
/** The stack of the Kovo in `home`, as Compose makes it. */
const stackOf = (home, project = 'kovo') => [
  container(project, 'kovo', home, { volumes: [`${project}_kovo_data`, 'kovo_scratch'] }),
  container(project, 'docker-proxy', home),
]
const stackVolumes = () => [
  volume('kovo', 'kovo_data'),
  volume('kovo', 'kovo_scratch', 'kovo_scratch'),
]
/** `before`'s things are all there, exactly as they were. */
const assertUntouched = (engine, before) => {
  for (const [kind, rows] of Object.entries(before))
    for (const row of rows)
      assert.deepEqual(
        engine.state[kind].find(r => r.name === row.name),
        row,
        `${kind}: ${row.name}`,
      )
}

test('a new install beside a project of the user named kovo takes another name, says so and keeps it', async t => {
  const engine = fakeDocker(usersProject())
  const theirs = structuredClone(engine.state)
  const pc = computer(t, engine)
  const first = await pc.kovo(UP)
  assert.equal(first.code, 0, first.said)
  assertUntouched(engine, theirs)
  assert.equal(pc.saved(), 'kovo-2')
  assert.deepEqual(JSON.parse(first.stdout).warnings, [
    {
      code: 'docker_name_taken',
      message:
        "Docker already had something under the project name `kovo` that was not Kovo's, so Kovo took the name `kovo-2`.",
    },
  ])
  const ours = [
    'kovo-2-docker-proxy-1',
    'kovo-2-kovo-1',
    'kovo-2_default',
    'kovo-2_docker_socket_net',
    'kovo-2_kovo_data',
    'kovo-2_kovo_scratch',
  ]
  assert.deepEqual(
    engine.names(),
    [...ours, 'kovo-site-1', 'kovo_default', 'kovo_site-data'].sort(),
  )

  for (const again of [UP, FORCED_UPGRADE]) {
    const result = await pc.kovo(again)
    assert.equal(result.code, 0, result.said)
    assert.doesNotMatch(result.said, /that is not Kovo's|left alone/, 'said once')
    assertUntouched(engine, theirs)
  }
  assert.equal(
    JSON.parse((await pc.kovo('status --json --url http://127.0.0.1:1')).stdout).data.project,
    'kovo-2',
  )
  assert.match((await pc.kovo('status --url http://127.0.0.1:1')).stdout, /^Project {3}: kovo-2$/m)

  assert.equal((await pc.kovo('down')).code, 0)
  assertUntouched(engine, theirs)
  assert.deepEqual(engine.names(), [
    'kovo-2_kovo_data',
    'kovo-2_kovo_scratch',
    'kovo-site-1',
    'kovo_default',
    'kovo_site-data',
  ])

  // The name stays when the user's project is gone: the data is under it.
  for (const kind of Object.keys(theirs))
    engine.state[kind] = engine.state[kind].filter(row => row.name.startsWith('kovo-2'))
  assert.equal((await pc.kovo(UP)).code, 0)
  assert.equal(pc.saved(), 'kovo-2')
  assert.deepEqual(engine.names(), ours)

  const purged = await pc.kovo(PURGE)
  assert.equal(purged.code, 0, purged.said)
  assert.deepEqual(engine.names(), [])
})

test("any one thing of the user's under the name is enough for another name", async t => {
  const cases = {
    'a stopped project that only left a volume': { volumes: [volume('kovo', 'site-data')] },
    'a volume with the name of the scratch volume': {
      volumes: [volume('kovo', 'scratch', 'kovo_scratch')],
    },
    'a volume that does not say who made it': { volumes: [{ name: 'kovo_kovo_data', labels: {} }] },
    'a network made by hand': { networks: [{ name: 'kovo_default', labels: {} }] },
    'a container made by hand': {
      containers: [
        container('', '', '', { id: 'x', name: 'kovo-kovo-1', labels: {}, networks: [] }),
      ],
    },
    'a service that is also called kovo': {
      containers: [container('kovo', 'kovo', '/home/me/kovo')],
    },
    'another Kovo': { containers: stackOf('/src/kovo'), volumes: stackVolumes() },
  }
  for (const [what, things] of Object.entries(cases)) {
    const engine = fakeDocker(structuredClone(things))
    const pc = computer(t, engine)
    const result = await pc.kovo(UP)
    assert.equal(result.code, 0, `${what}: ${result.said}`)
    assert.equal(pc.saved(), 'kovo-2', what)
    assertUntouched(engine, things)
    assert.equal((await pc.kovo(PURGE)).code, 0, what)
    assertUntouched(engine, things)
    assert.ok(!engine.names().some(name => name.startsWith('kovo-2')), what)
  }
})

test('taken names are passed over until one is free', async t => {
  const engine = fakeDocker({
    containers: [site(), container('kovo-2', 'site', '/home/me/kovo-2')],
  })
  const pc = computer(t, engine)
  assert.equal((await pc.kovo(UP)).code, 0)
  assert.equal(pc.saved(), 'kovo-3')
})

test('without anything of the user under the name it is kovo, also on the data an earlier Kovo left', async t => {
  for (const volumes of [[], stackVolumes()]) {
    const engine = fakeDocker({ containers: [container('shop', 'web', '/home/me/shop')], volumes })
    const pc = computer(t, engine)
    const result = await pc.kovo(UP)
    assert.equal(result.code, 0, result.said)
    assert.equal(pc.saved(), 'kovo')
    assert.deepEqual(JSON.parse(result.stdout).warnings, [])
    assert.ok(engine.names().includes('kovo_scratch'))
  }
})

test('a project name the user chose is used as it is', async t => {
  const engine = fakeDocker(usersProject())
  const pc = computer(t, engine, { env: { KOVO_COMPOSE_PROJECT: 'mine' } })
  assert.equal((await pc.kovo(UP)).code, 0)
  assert.equal(pc.saved(), 'mine')
})

/** An existing Kovo that shares its name and its default network with the user's project, as an older version allowed. */
function besideNamesake(t) {
  const engine = fakeDocker(usersProject())
  const theirs = structuredClone(engine.state)
  const pc = computer(t, engine, { project: 'kovo' })
  engine.state.containers.push(...stackOf(pc.home))
  engine.state.networks.push(network('kovo', 'docker_socket_net'))
  engine.state.volumes.push(...stackVolumes())
  return { engine, theirs, pc }
}

test("an existing install keeps its name; a restart, an upgrade, down and a purge leave the user's project alone and name it", async t => {
  for (const command of [UP, FORCED_UPGRADE, 'down', 'down --volumes', PURGE]) {
    const { engine, theirs, pc } = besideNamesake(t)
    const result = await pc.kovo(command)
    assert.equal(result.code, 0, `${command}: ${result.said}`)
    assertUntouched(engine, theirs)
    assert.match(
      result.said,
      /left alone what is not its own.*the container kovo-site-1 \(from \/home\/me\/kovo\)/,
      command,
    )
    if (command === UP) {
      const [warning] = JSON.parse(result.stdout).warnings
      assert.equal(warning.code, 'docker_left_alone')
      assert.match(warning.message, /kovo-site-1/)
    }
    const kovos = engine.state.containers.filter(c => c.labels[FOLDER] === pc.home)
    assert.equal(kovos.length, command.startsWith('up') ? 2 : 0, command)
    const data = engine.names().includes('kovo_kovo_data')
    assert.equal(data, command !== 'down --volumes' && command !== PURGE, command)
    if (command === PURGE) assert.ok(!existsSync(pc.home))
    else assert.equal(pc.saved(), 'kovo')
  }
})

test("a network that only a stopped container of the user's is in stays: without it the container could not start", async t => {
  for (const command of ['down', PURGE]) {
    const { engine, pc } = besideNamesake(t)
    engine.state.containers.find(c => c.name === 'kovo-site-1').running = false
    const theirs = {
      containers: [site({ running: false })],
      networks: [network('kovo', 'default')],
    }
    assert.equal((await pc.kovo(command)).code, 0, command)
    assertUntouched(engine, theirs)
  }
})

test('an existing install does not start on what is not its own under one of its names, and says what it is', async t => {
  const cases = {
    'the container kovo-kovo-1 \\(from /home/me/kovo\\)': {
      containers: [container('kovo', 'kovo', '/home/me/kovo', { networks: [] })],
    },
    'the network kovo_default': { containers: [site()], networks: [network('kovo', 'default')] },
    'the volume kovo_scratch': { volumes: [volume('kovo', 'scratch', 'kovo_scratch')] },
    'the volume kovo_kovo_data': { volumes: [{ name: 'kovo_kovo_data', labels: {} }] },
  }
  for (const [named, things] of Object.entries(cases))
    for (const command of [UP, UPGRADE]) {
      const engine = fakeDocker(structuredClone(things))
      const pc = computer(t, engine, { project: 'kovo' })
      const result = await pc.kovo(command)
      assert.equal(result.code, 1, `${command}: ${result.said}`)
      assert.match(
        result.said,
        new RegExp(`Kovo did not start, because Docker has something of yours.*${named}`),
      )
      assert.deepEqual(
        engine.state,
        { containers: [], networks: [], volumes: [], ...things },
        'nothing changed',
      )
      assert.equal(pc.saved(), 'kovo')
    }
})

test("a stop of a Kovo whose container the user's own project replaced does not stop theirs", async t => {
  for (const command of ['down', PURGE]) {
    const engine = fakeDocker({
      containers: [container('kovo', 'kovo', '/home/me/kovo')],
      volumes: stackVolumes(),
    })
    const theirs = structuredClone({ containers: engine.state.containers })
    const pc = computer(t, engine, { project: 'kovo' })
    engine.state.containers.push(container('kovo', 'docker-proxy', pc.home))
    const result = await pc.kovo(command)
    assert.equal(result.code, 0, result.said)
    assertUntouched(engine, theirs)
    assert.ok(!engine.names().includes('kovo-docker-proxy-1'), command)
    assert.match(result.said, /the container kovo-kovo-1 \(from \/home\/me\/kovo\)/)
  }
})

test("a service an older Kovo had is removed, one of the user's compose.override.yml and an app in the Kovo folder are not", async t => {
  for (const command of [UP, FORCED_UPGRADE, 'down']) {
    const engine = fakeDocker({ services: ['kovo', 'docker-proxy', 'extra'] })
    const pc = computer(t, engine, { project: 'kovo' })
    const app = container('kovo', 'app', join(pc.home, 'apps', 'kovo'), { networks: [] })
    engine.state.containers.push(
      ...stackOf(pc.home),
      container('kovo', 'old-proxy', pc.home),
      container('kovo', 'extra', pc.home),
      app,
    )
    engine.state.volumes.push(...stackVolumes())
    const result = await pc.kovo(command)
    assert.equal(result.code, 0, result.said)
    const left = engine.state.containers.map(c => c.name).sort()
    const stack = ['kovo-app-1', 'kovo-docker-proxy-1', 'kovo-extra-1', 'kovo-kovo-1']
    assert.deepEqual(left, command === 'down' ? ['kovo-app-1'] : stack, command)
    assertUntouched(engine, { containers: [app] })
  }
})

/** Another Kovo with this one's project name; `services`: those of its containers that are there. */
const otherInstall = services => ({
  containers: stackOf('/src/kovo').filter(c => services.includes(c.labels[SERVICE])),
  networks: [network('kovo', 'default'), network('kovo', 'docker_socket_net')],
  volumes: stackVolumes(),
})

test('down does nothing when only another Kovo has containers under the name: it fails and names the folder', async t => {
  for (const services of [['kovo', 'docker-proxy'], ['docker-proxy']])
    for (const command of ['down', 'down --volumes']) {
      const engine = fakeDocker(otherInstall(services))
      const before = structuredClone(engine.state)
      const pc = computer(t, engine, { project: 'kovo' })
      const result = await pc.kovo(command)
      const what = `${command} beside ${services}: ${result.said}`
      assert.equal(result.code, 1, what)
      assert.match(result.said, /stopped and deleted nothing.*from \/src\/kovo/, what)
      assert.doesNotMatch(result.said, /all scan data deleted|Stack stopped/, what)
      assert.deepEqual(engine.state, before, what)
    }
})

test('an uninstall is not blocked by another Kovo under the name, and leaves it running', async t => {
  const engine = fakeDocker(otherInstall(['kovo', 'docker-proxy']))
  const before = structuredClone(engine.state)
  const pc = computer(t, engine, { project: 'kovo' })
  const result = await pc.kovo('uninstall --json')
  assert.equal(result.code, 0, result.said)
  assert.deepEqual(engine.state, before)
})

test('down beside a part of another Kovo removes only what this stack uses, and does not claim the rest', async t => {
  const engine = fakeDocker(otherInstall(['docker-proxy']))
  const before = structuredClone(engine.state)
  const pc = computer(t, engine, { project: 'kovo' })
  engine.state.containers.push(
    container('kovo', 'kovo', pc.home, { volumes: ['kovo_scratch'], networks: [] }),
  )
  const result = await pc.kovo('down --volumes')
  assert.equal(result.code, 1, result.said)
  assert.match(result.said, /the volume kovo_kovo_data is still there/)
  assert.doesNotMatch(result.said, /all scan data deleted/)
  assert.deepEqual(engine.state, {
    ...before,
    volumes: before.volumes.filter(v => v.name !== 'kovo_scratch'),
  })
})

test("down --volumes does not say that the data is deleted when the user's project holds it", async t => {
  const { engine, pc } = besideNamesake(t)
  engine.state.containers.find(c => c.name === 'kovo-site-1').volumes.push('kovo_kovo_data')
  const result = await pc.kovo('down --volumes')
  assert.equal(result.code, 1, result.said)
  assert.ok(engine.names().includes('kovo_kovo_data'))
  assert.doesNotMatch(result.said, /all scan data deleted/)
})

test('down --volumes of the only Kovo removes its containers, networks and volumes, also when it was stopped before', async t => {
  for (const commands of [['down --volumes'], ['down', 'down --volumes']]) {
    const engine = fakeDocker()
    const pc = computer(t, engine, { project: 'kovo' })
    engine.state.containers.push(...stackOf(pc.home))
    engine.state.networks.push(network('kovo', 'default'), network('kovo', 'docker_socket_net'))
    engine.state.volumes.push(...stackVolumes())
    let said = ''
    for (const command of commands) {
      const result = await pc.kovo(command)
      assert.equal(result.code, 0, result.said)
      said = result.said
    }
    assert.match(said, /all scan data deleted/)
    assert.deepEqual(engine.names(), [])
  }
})

test('no command goes on while Docker cannot say whose the containers are', async t => {
  for (const command of [UP, 'down', 'down --volumes', PURGE]) {
    const { engine, pc } = besideNamesake(t)
    const before = structuredClone(engine.state)
    const run = engine.run
    engine.run = (args, env) =>
      args[0] === 'container' && args[1] === 'inspect'
        ? { code: 1, stdout: '', stderr: 'permission denied' }
        : run(args, env)
    const result = await pc.kovo(command)
    assert.notEqual(result.code, 0, command)
    assert.match(result.said, /could not describe its containers: permission denied/, command)
    assert.deepEqual(engine.state, before, command)
  }
})

test('kovo setup tells the user about the other name', async t => {
  const h = harness(t)
  const note = 'Kovo uses the name `kovo-2`.'
  const config = { url: h.localUrl, origin: h.localUrl }
  const { data } = await h.cli(['setup', '--json'], {
    setup: { startStack: async () => ({ config, note }) },
  })
  assert.ok(data.message.includes(note), data.message)
})

// ---- A damaged kovo-cli.json

const DAMAGE = {
  'a cut file': file => writeFileSync(file, readFileSync(file, 'utf8').slice(0, 40)),
  'an empty file': file => writeFileSync(file, ''),
  'a file that holds no settings': file => writeFileSync(file, '[]'),
  'a file without rights': file => chmodSync(file, 0),
}
const damagedFile = pc => join(pc.home, 'kovo-cli.json')
const asideOf = pc => readdirSync(pc.home).filter(name => name.startsWith('kovo-cli.json.damaged-'))
/** Root reads a file without rights too. */
const isRoot = process.getuid?.() === 0

/** A Kovo that runs as `kovo-2` on port 8123, beside the user's project `kovo`; then its file is damaged. */
async function damagedKovo(t, damage) {
  const engine = fakeDocker(usersProject())
  const pc = computer(t, engine)
  const first = await pc.kovo(`${UP} --port 8123`)
  assert.equal(first.code, 0, first.said)
  assert.equal(pc.saved(), 'kovo-2')
  damage(damagedFile(pc))
  return { engine, pc, before: structuredClone(engine.state) }
}

test('kovo up puts a damaged file aside and goes on with the Kovo that is there', async t => {
  for (const [what, damage] of Object.entries(DAMAGE)) {
    if (isRoot && what === 'a file without rights') continue
    const { engine, pc, before } = await damagedKovo(t, damage)
    const names = engine.names()
    const again = await pc.kovo(UP)
    assert.equal(again.code, 0, `${what}: ${again.said}`)
    assert.deepEqual(engine.names(), names, `${what}: no second Kovo`)
    assertUntouched(engine, { ...usersProject(), containers: before.containers })
    const { project, port, bind, tag } = JSON.parse(readFileSync(damagedFile(pc), 'utf8'))
    assert.deepEqual(
      { project, port, bind, tag },
      { project: 'kovo-2', port: 8123, bind: '127.0.0.1', tag: RELEASE },
      what,
    )
    const [aside, ...others] = asideOf(pc)
    assert.deepEqual(others, [], what)
    const [warning] = JSON.parse(again.stdout).warnings
    assert.equal(warning.code, 'state_file_repaired', what)
    for (const said of [aside, '`kovo-2`', '8123'])
      assert.ok(warning.message.includes(said), warning.message)
    const once = await pc.kovo(UP)
    assert.deepEqual(JSON.parse(once.stdout).warnings, [], `${what}: said once`)
  }
})

test('every other command names the damaged file and the command that repairs it, and changes nothing', async t => {
  const { engine, pc, before } = await damagedKovo(t, DAMAGE['a cut file'])
  const damaged = readFileSync(damagedFile(pc), 'utf8')
  for (const command of [
    'status',
    'status --json',
    'logs',
    'login',
    'login --json',
    'down',
    'down --volumes',
    UPGRADE,
    PURGE,
  ]) {
    const { code, said } = await pc.kovo(command)
    assert.notEqual(code, 0, command)
    assert.match(
      said,
      /kovo-cli\.json is damaged \(.+?\)\. `kovo up --dir \S+` repairs it\./,
      command,
    )
    assert.deepEqual(engine.state, before, command)
    assert.equal(readFileSync(damagedFile(pc), 'utf8'), damaged, command)
  }
  const { remediation } = JSON.parse(
    (await pc.kovo('down --json')).stdout || (await pc.kovo('status --json')).stdout,
  )
  assert.ok(
    remediation.some(({ command }) => /^kovo up --dir \S+ --json$/.test(command)),
    JSON.stringify(remediation),
  )
})

test('kovo up asks when Docker does not say which Kovo it was, and starts none until it is told', async t => {
  const { engine, pc } = await damagedKovo(t, () => {})
  assert.equal((await pc.kovo('down')).code, 0)
  DAMAGE['an empty file'](damagedFile(pc))
  const before = structuredClone(engine.state)
  // Asked again, it does not take the file for one that is not there.
  for (const env of [{}, {}, { KOVO_COMPOSE_PROJECT: 'kovo-2' }]) {
    const asked = await pc.kovo(UP, env)
    const { status, data } = JSON.parse(asked.stdout)
    assert.equal(status, 'needs_human', asked.said)
    assert.match(data.message, /kovo-cli\.json is damaged \(it is empty\)/)
    assert.match(data.message, /KOVO_COMPOSE_PROJECT=kovo-2 kovo up .*--port/)
    assert.deepEqual(engine.state, before)
    assert.equal(readFileSync(damagedFile(pc), 'utf8'), '')
    assert.deepEqual(asideOf(pc), [])
  }
  const told = await pc.kovo(`${UP} --port 8123`, { KOVO_COMPOSE_PROJECT: 'kovo-2' })
  assert.equal(told.code, 0, told.said)
  assert.equal(pc.saved(), 'kovo-2')
  assertUntouched(engine, { volumes: before.volumes })
  assert.equal(engine.state.volumes.length, before.volumes.length)
})

test('while Docker does not answer, a damaged file stays where it is', async t => {
  const { engine, pc } = await damagedKovo(t, DAMAGE['an empty file'])
  engine.run = () => ({ code: 1, stdout: '', stderr: 'permission denied' })
  const { code, said } = await pc.kovo(UP)
  assert.notEqual(code, 0, said)
  assert.equal(readFileSync(damagedFile(pc), 'utf8'), '')
  assert.deepEqual(asideOf(pc), [])
})

test('kovo setup repairs a damaged file in its start step, tells the user, and asks when Docker does not say enough', async t => {
  const h = harness(t)
  const done = await h.cli(['setup', '--json', '--skip-model-key', '--app-current'])
  assert.equal(done.data.complete, true, done.stdout)
  const file = join(h.home, 'kovo-cli.json')
  writeFileSync(file, '{"port":')
  const lost = fakeDocker()
  const asked = await h.cli(['setup', '--json'], {
    runner: async (_cmd, args, options) => lost.run(args, options?.env),
  })
  assert.equal(asked.envelope.status, 'needs_human', asked.stdout)
  assert.match(asked.data.message, /kovo-cli\.json is damaged/)
  assert.equal(readFileSync(file, 'utf8'), '{"port":')

  const there = fakeDocker({ containers: stackOf(h.home, 'kovo-3') })
  Object.assign(there.state.containers[0], { port: '8123', bind: '127.0.0.1' })
  const runner = async (_cmd, args, options) => there.run(args, options?.env)
  const repaired = await h.cli(['setup', '--json'], { runner })
  assert.equal(repaired.data.complete, true, repaired.stdout)
  assert.match(repaired.data.message, /damaged.*`kovo-3`.*8123/)
  const { project, port } = JSON.parse(readFileSync(file, 'utf8'))
  assert.deepEqual({ project, port }, { project: 'kovo-3', port: 8123 })
})
