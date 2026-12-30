/**
 * A lab sees the app's folder and nothing beside it. The files that Compose reads itself (`env_file`, `include`, `extends`, the env
 * files) are files of the app, or of the repository the app is a folder of. After the check a boot and a restore give Compose the
 * checked model, and a path that a service of the lab can replace is mounted as a path below a volume of the app's folder. The real
 * boot and restore run on a fake engine; `lab-sees-only-the-app-docker.test.ts` does the same on a real one.
 */
import assert from 'node:assert/strict'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { homedir, tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import yaml from 'js-yaml'
import { labBoot, LAB_COMPOSE_FILE, labProjectName } from '../packages/cli/src/lab-boot.mjs'
import { markCopyDue } from '../packages/cli/src/lab-files.mjs'
import { readLabRecord, writeLabRecord } from '../packages/cli/src/lab-record.mjs'
import { labLive, labRestore } from '../packages/cli/src/lab-restore.mjs'
import { KOVO_STARTS_IT } from '../packages/cli/src/lab-stop.mjs'
import { stepsWithin } from '../packages/cli/src/path-containment.mjs'
import { noProjects, withEgressFakes } from './helpers/lab-egress-engine.ts'

const { asNotes, judgeLabReads, readBorder } =
  await import('../packages/cli/src/lab-file-reads.mjs')

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const KOVO_ID = 'kovo0000ebeb'
const LAB_ID = 'lab00000ebeb'
const VOLUME = 'kovo-app-folder'
/** Each wait takes a minute, so that a file that never stays the same uses up a start's time in a few looks. */
let minutes = 0
const clock = { now: () => minutes * 60_000, sleep: async () => void (minutes += 1) }

/** An app folder in a new folder, and `write` for files relative to the app. */
function folders(t) {
  const top = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-lab-sees-')))
  t.after(() => rmSync(top, { recursive: true, force: true }))
  const repo = join(top, 'app-a')
  const write = (rel, text) => {
    mkdirSync(dirname(join(repo, rel)), { recursive: true })
    writeFileSync(join(repo, rel), text)
  }
  write('.kovo/lab.json', JSON.stringify({ externalServices: [] }))
  write('../beside/marker.env', 'MARK=1\n')
  return { top, repo, write }
}

/**
 * A lab whose lab file Compose turns into `web` and `db` with these mounts. `calls`: what Compose was asked to do, each with the model
 * it read; `state.ran`: the containers of the last start, as `docker inspect` tells their mounts; `state.runs`: its one container. `copy`: where the engine has a copy
 * of the app, if it has; `kind`: what the source of the lab says it is, when the path does not tell.
 */
function lab(t, { volumes = {}, more = {}, text = 'services: {}\n', copy = null, kind = null }) {
  const at = folders(t)
  const { repo, write } = at
  const home = join(at.top, 'kovo-home')
  write(LAB_COMPOSE_FILE, text)
  const project = labProjectName(repo)
  const root = copy ?? repo
  const service = name => ({
    ...{ image: `${name}:1`, networks: { default: null }, expose: ['3000'] },
    volumes: (volumes[name] ?? []).map(([source, target, readOnly = false]) => ({
      ...{ type: 'bind', source: join(root, source), target, bind: {} },
      ...(readOnly ? { read_only: true } : {}),
    })),
    ...more[name],
  })
  const model = {
    ...{ name: project, services: { web: service('web'), db: service('db') } },
    networks: { default: { name: `${project}_default` } },
    ...more.top,
  }
  const calls = []
  const state = { ran: null, runs: null, asked: [], meanwhile: () => {} }
  const engine = withEgressFakes({
    kovoProject: 'kovo',
    compose: async args => {
      if (args.at(-1) === 'stop') return ok()
      const web = JSON.stringify({ Service: 'web', State: 'running', Health: '' })
      if (!args.includes('-f')) return ok(web)
      const file = args[args.indexOf('-f') + 1]
      const verb = ['config', 'build', 'up', 'ps', 'stop', 'down', 'logs'].find(v =>
        args.includes(v),
      )
      const isLabFile = file.startsWith(join(root, '.kovo'))
      calls.push({
        verb,
        args,
        isLabFile,
        read: isLabFile ? null : JSON.parse(readFileSync(file, 'utf8')),
      })
      if (verb === 'config') {
        state.meanwhile()
        return ok(JSON.stringify(model))
      }
      return ok(verb === 'ps' ? web : '')
    },
    docker: async args => {
      const cmd = args.join(' ')
      state.asked.push(args)
      const { runs } = state
      if (runs !== null && args[0] === 'ps' && cmd.endsWith(`project=${project}`))
        return ok(args[1] === '-aq' || runs.status === 'running' ? `${LAB_ID}\n` : '')
      if (runs !== null && cmd.startsWith('container inspect'))
        return ok(
          JSON.stringify({
            ...{ id: LAB_ID, policy: { Name: runs.policy, MaximumRetryCount: 0 }, mode: 'default' },
            state: { Status: runs.status },
            ...{ memory: 0, swap: runs.swap },
            networks: runs.isHeld ? { [KOVO_STARTS_IT]: { NetworkID: '' } } : {},
          }),
        )
      if (runs !== null && args.includes(LAB_ID)) {
        if (args[0] === 'update' && args[1] === '--restart') runs.policy = args[2]
        if (args[0] === 'update' && args[1] === '--memory-swap') runs.swap = Number(args[2])
        if (args[0] === 'stop') runs.status = 'exited'
        if (args[0] === 'network') runs.isHeld = args[1] === 'connect'
      }
      if (cmd.startsWith('ps -q --filter'))
        return ok(runs !== null && cmd.includes('kovo-lab-') ? '' : `${KOVO_ID}\n`)
      if (cmd.startsWith('ps -aq --filter') && cmd.endsWith(`project=${project}`))
        return ok(state.ran === null ? '' : `${LAB_ID}\n`)
      if (cmd.startsWith('inspect --type container') && cmd.includes('{{json .Mounts}}'))
        return ok(`${JSON.stringify(state.ran ?? ['web', []])}\n`)
      if (cmd === `inspect --format {{json .Config.Env}} ${KOVO_ID}`)
        return ok('["KOVO_ALLOW_LOCAL_LAB=1"]\n')
      if (cmd === `inspect --format {{json .NetworkSettings.Networks}} ${KOVO_ID}`)
        return ok('{"kovo_default":{}}\n')
      if (args[0] === 'exec' && args[2] === 'node') return ok('200\n')
      if (args[0] === 'exec' && args[2] === 'id') return ok('10001\n')
      return ok()
    },
  })
  const answers = {
    createProject: { id: '00000000-0000-4000-8000-0000000000eb' },
    registerLabVendorRoutes: { hosts: [] },
    workspaceData: { projects: [] },
  }
  const labSource = async () => ({ kind: kind ?? (copy === null ? 'host' : 'distro'), path: root })
  const both = { repo, engine, home, labSource, onProgress: () => {} }
  const boot = () =>
    labBoot(
      { cwd: repo, ...clock, runner: async () => ok() },
      {
        ...{
          ...both,
          composeFile: LAB_COMPOSE_FILE,
          service: 'web',
          port: 3000,
          knownProjectId: null,
        },
        rpc: async method => answers[method] ?? assert.fail(method),
        enableLocalLab: async () => assert.fail('consent already given'),
      },
    )
  const restore = () => labRestore(clock, { ...both, rpc: noProjects })
  /** The mounts Compose starts `service` with: `[type, source or path below the volume, target]`. */
  const started = service => {
    const { read } = calls.findLast(
      call => call.verb === 'up' && !call.args.includes('kovo-egress'),
    )
    return read.services[service].volumes.map(({ type, source, target, volume }) =>
      type === 'volume' && source === VOLUME
        ? ['app', volume.subpath ?? '', target]
        : [type, source.slice(root.length + 1), target],
    )
  }
  return { ...at, home, project, model, engine, calls, state, boot, restore, started }
}
const isReady = result => assert.equal(result.kind, 'ready', JSON.stringify(result))

test('what a service of the lab can replace is mounted below the volume of the app, at a boot and at a restore', async t => {
  const app = lab(t, {
    volumes: {
      web: [['', '/app']],
      db: [
        ['.kovo/seed.sql', '/seed.sql', true],
        ['data', '/data'],
      ],
    },
  })
  app.write('.kovo/seed.sql', 'seed')
  for (const start of [app.boot, app.restore]) {
    app.calls.length = 0
    isReady(await start())
    assert.deepEqual(
      app.started('web'),
      [['bind', '', '/app']],
      'nobody can replace the folder of the app itself',
    )
    assert.deepEqual(app.started('db'), [
      ['app', '.kovo/seed.sql', '/seed.sql'],
      ['app', 'data', '/data'],
    ])
    const { read } = app.calls.findLast(call => call.verb === 'up')
    assert.deepEqual(read.volumes[VOLUME], { external: true, name: `${app.project}_${VOLUME}` })
    assert.deepEqual(
      read.services.db.volumes.map(v => [v.read_only === true, v.volume.nocopy]),
      [
        [true, true],
        [false, true],
      ],
    )
  }
})

test('after the check Compose reads what Kovo keeps of the lab, and that is gone when the start is over', async t => {
  const app = lab(t, { volumes: { db: [['data', '/data']] } })
  app.write('.kovo/.env', 'NAME=first\n')
  for (const start of [app.boot, app.restore]) {
    app.calls.length = 0
    isReady(await start())
    const later = app.calls.filter(call => call.verb !== 'config')
    assert.ok(later.length > 0)
    for (const { verb, args, isLabFile } of later) {
      assert.equal(isLabFile, false, `${verb} reads the lab file again`)
      const envFiles = args.filter((_, i) => args[i - 1] === '--env-file')
      assert.ok(envFiles.length === 1 && envFiles[0].startsWith(app.home), `${verb}: ${envFiles}`)
    }
    assert.deepEqual(
      readdirSync(join(app.home, 'labs')).filter(name => name.includes('.checked-')),
      [],
    )
  }
})

/** Mounts of `web` and `db`, and which of those of `db` go through the volume. */
const PLANS = {
  'a lab where nobody writes above a mount stays as it is': [
    {
      web: [['data', '/data']],
      db: [
        ['data', '/data'],
        ['seed.sql', '/s'],
      ],
    },
    [],
  ],
  'a folder that is mounted read-only replaces nothing': [
    { web: [['', '/app', true]], db: [['data', '/data']] },
    [],
  ],
  'a writable folder beside the mount replaces nothing': [
    { web: [['data', '/data']], db: [['data-2', '/x']] },
    [],
  ],
  'a mount below a writable folder': [
    { web: [['data', '/data']], db: [['data/in', '/x']] },
    ['/x'],
  ],
  'a mount through a link in a writable folder': [
    { web: [['data', '/data']], db: [['data/link', '/x']] },
    ['/x'],
  ],
  'a mount through a link that nobody can replace': [
    { web: [['data', '/data']], db: [['link', '/x']] },
    [],
  ],
  'a mount of the service that writes itself': [
    {
      web: [],
      db: [
        ['', '/app'],
        ['seed.sql', '/s', true],
      ],
    },
    ['/s'],
  ],
}
for (const [what, [volumes, moved]] of Object.entries(PLANS))
  test(`which mounts go through the volume: ${what}`, async t => {
    const app = lab(t, { volumes })
    app.write('data/in/a', '')
    app.write('other/a', '')
    app.write('seed.sql', '')
    symlinkSync('../other', join(app.repo, 'data/link'))
    symlinkSync('other', join(app.repo, 'link'))
    isReady(await app.boot())
    assert.deepEqual(
      app.started('db').flatMap(([type, , target]) => (type === 'app' ? [target] : [])),
      moved,
    )
  })

test('a container of the last start counts too, and a restore makes the containers anew once', async t => {
  const app = lab(t, { volumes: { db: [['data', '/data']] } })
  isReady(await app.boot())
  assert.deepEqual(app.started('db'), [['bind', 'data', '/data']])
  const old = { Type: 'bind', Source: app.repo, Destination: '/app', RW: true }
  const isForced = () =>
    app.calls.findLast(call => call.verb === 'up').args.includes('--force-recreate')
  app.state.ran = [
    'db',
    [old, { Type: 'bind', Source: join(app.repo, 'data'), Destination: '/data', RW: true }],
  ]
  isReady(await app.restore())
  assert.deepEqual([app.started('db'), isForced()], [[['app', 'data', '/data']], true])
  app.state.ran = [
    'db',
    [old, { Type: 'volume', Name: `${app.project}_${VOLUME}`, Destination: '/data', RW: true }],
  ]
  isReady(await app.restore())
  assert.deepEqual([app.started('db'), isForced()], [[['app', 'data', '/data']], false])
})

test('files handed over as secrets and configs, and a volume that is a folder of the app', async t => {
  const app = lab(t, {
    volumes: { web: [['', '/app']] },
    more: {
      db: {
        ...{
          secrets: [{ source: 'key' }, { source: 'made' }],
          configs: [{ source: 'conf', target: '/etc/conf' }],
        },
        volumes: [{ type: 'volume', source: 'store', target: '/store', volume: {} }],
      },
    },
  })
  Object.assign(app.model, {
    secrets: { key: { file: join(app.repo, 'key.txt') }, made: { environment: 'A' } },
    configs: { conf: { file: join(app.repo, 'conf.txt') } },
    volumes: {
      store: {
        name: `${app.project}_store`,
        driver_opts: { type: 'none', o: 'bind,ro', device: join(app.repo, 'data') },
      },
    },
  })
  isReady(await app.boot())
  assert.deepEqual(app.started('db'), [
    ['app', 'data', '/store'],
    ['app', 'key.txt', '/run/secrets/key'],
    ['app', 'conf.txt', '/etc/conf'],
  ])
  const { db } = app.calls.findLast(call => call.verb === 'up').read.services
  assert.deepEqual([db.secrets, db.configs], [[{ source: 'made' }], []])
  assert.ok(db.volumes.every(volume => volume.read_only === true))
})

test('where the engine has a copy of the app every mount goes through the volume', async t => {
  const app = lab(t, {
    volumes: { web: [['data', '/data']], db: [['seed.sql', '/s', true]] },
    copy: '/var/lib/kovo/apps/app-a',
  })
  for (const start of [app.boot, app.restore]) {
    isReady(await start())
    assert.deepEqual(
      [app.started('web'), app.started('db')],
      [[['app', 'data', '/data']], [['app', 'seed.sql', '/s']]],
    )
  }
})

test('a copy at the same path as the app, as in the VM on a Mac, counts as one too', async t => {
  const volumes = { web: [['data', '/data', true]], db: [['seed.sql', '/s', true]] }
  const app = lab(t, { volumes, kind: 'vm' })
  for (const start of [app.boot, app.restore]) {
    isReady(await start())
    assert.deepEqual(
      [app.started('web'), app.started('db')],
      [[['app', 'data', '/data']], [['app', 'seed.sql', '/s']]],
    )
  }
  const { restore: spec, ...record } = readLabRecord(app.home, app.project)
  assert.equal(spec.copied, true)
  const live = () => labLive(clock, app.engine, app.home, app.repo, async () => true, 0)
  const bound = { Type: 'bind', Source: join(app.repo, 'data'), Destination: '/data', RW: false }
  app.state.ran = ['web', [bound]]
  assert.match((await live()).reason, /An older Kovo started the lab/)

  // The record of an older Kovo does not say it: the lab stays as it is until something asks where the engine reads the app.
  const { copied: _, ...older } = spec
  writeLabRecord(app.home, app.project, { ...record, restore: older })
  assert.deepEqual(await live(), { kind: 'live' })
  markCopyDue(app.home, app.project)
  isReady(await app.restore())
  assert.deepEqual(app.started('web'), [['app', 'data', '/data']])

  const own = lab(t, { volumes })
  isReady(await own.boot())
  assert.deepEqual(own.started('web'), [['bind', 'data', '/data']])
  assert.equal(readLabRecord(own.home, own.project).restore.copied, false)
})

test('a lab file may not use the name of the volume', async t => {
  const app = lab(t, { more: { top: { volumes: { [VOLUME]: null } } } })
  const result = await app.boot()
  assert.deepEqual([result.kind, result.stage], ['failed', 'validate'])
  assert.match(result.hint, /volumes\.kovo-app-folder.*Rename the volume/)
})

test('a boot and a restore read only files of the app, and start nothing otherwise', async t => {
  const app = lab(t, {})
  isReady(await app.boot())
  const refused = async (named, fixBy = 'compose_file') => {
    for (const start of [app.boot, app.restore]) {
      app.calls.length = 0
      const result = await start()
      assert.deepEqual(
        [result.kind, result.stage, result.fixBy],
        ['failed', 'validate', fixBy],
        JSON.stringify(result),
      )
      assert.match(result.hint, named)
      assert.deepEqual(
        app.calls.filter(({ verb }) => verb !== 'config'),
        [],
      )
    }
  }
  app.write(
    LAB_COMPOSE_FILE,
    'services:\n  web:\n    image: a\n    env_file: ../../beside/marker.env\n',
  )
  await refused(/lab\.compose\.yml line 4 \(services\.web\.env_file\).*Use a file inside/)
  app.write(LAB_COMPOSE_FILE, 'services: {}\n')
  symlinkSync('../beside/marker.env', join(app.repo, '.env'))
  // A restore gets the env files that were there at the boot.
  app.calls.length = 0
  const result = await app.boot()
  assert.match(result.hint, /\.env leads to .*outside the app/)
  assert.deepEqual(app.calls, [], 'Compose read nothing')
  rmSync(join(app.repo, '.env'))
  // A file that is replaced while Compose reads.
  let n = 0
  app.state.meanwhile = () =>
    app.write('.kovo/lab.compose.yml', `services: {} # ${++n}${'.'.repeat(n)}\n`)
  await refused(/^\.kovo\/lab\.compose\.yml kept changing while Kovo read it/, 'this_computer')
})

test('a lab that Kovo refuses is stopped, and does not come back by itself', async t => {
  const app = lab(t, {})
  isReady(await app.boot())
  for (const [text, hint] of [
    ['services:\n  web:\n    env_file: ../../beside/marker.env\n', /env_file/],
    ['services: {}\n', /privileged/],
  ]) {
    app.write(LAB_COMPOSE_FILE, text)
    if (hint.test('privileged')) app.model.services.web.privileged = true
    for (const start of [app.boot, app.restore]) {
      app.state.runs = { status: 'running', policy: 'on-failure', isHeld: false, swap: 0 }
      const result = await start()
      assert.equal(result.kind, 'failed')
      assert.match(result.hint, hint)
      assert.match(result.hint, /Kovo stopped the lab, which was still running; its data stays\.$/)
      assert.deepEqual(app.state.runs, { status: 'exited', policy: 'no', isHeld: true, swap: 1 })
    }
  }
  app.state.asked.length = 0
  assert.ok(!(await app.boot()).hint.includes('stopped the lab'), 'nothing ran')
  assert.deepEqual(
    app.state.asked.filter(args => ['update', 'stop'].includes(args[0])),
    [],
  )
})

test('a lab that runs with the mounts of an older Kovo is down, so that a restore mounts them anew', async t => {
  const app = lab(t, { volumes: { web: [['', '/app']], db: [['data', '/data']] } })
  isReady(await app.boot())
  const live = () => labLive(clock, app.engine, app.home, app.repo, async () => true, 0)
  const [whole, data] = [
    { Type: 'bind', Source: app.repo, Destination: '/app', RW: true },
    { Type: 'bind', Source: join(app.repo, 'data'), Destination: '/data', RW: true },
  ]
  app.state.ran = ['db', [whole, data]]
  assert.match((await live()).reason, /An older Kovo started the lab/)
  app.state.ran = [
    'db',
    [whole, { Type: 'volume', Name: `${app.project}_${VOLUME}`, Destination: '/data', RW: true }],
  ]
  assert.deepEqual(await live(), { kind: 'live' })
  app.state.ran = ['db', [data]]
  assert.deepEqual(await live(), { kind: 'live' })
})

const parseYaml = async text => {
  try {
    return ok(JSON.stringify(yaml.load(text)))
  } catch (error) {
    return { code: 1, stdout: '', stderr: String(error) }
  }
}
/** What Kovo says about these files, with the lab file `text`. */
async function judged(at, text) {
  at.write(LAB_COMPOSE_FILE, text)
  const composePath = join(at.repo, LAB_COMPOSE_FILE)
  return judgeLabReads(parseYaml, {
    repo: at.repo,
    border: await readBorder(at.repo),
    composePath,
    envFiles: [],
  })
}
const web = more => `services: { web: { image: a, ${more} } }\n`

test('the repository that the app is a folder of is the border', async t => {
  const at = folders(t)
  at.write('../shared/app.env', 'A=1\n')
  at.write('../shared/web.yml', web('env_file: app.env'))
  const files = [
    web('env_file: ../../shared/app.env'),
    'include: [../../shared/web.yml]\n',
    web('extends: { file: ../../shared/web.yml, service: web }'),
  ]
  for (const text of files) assert.equal((await judged(at, text)).kind, 'refused', text)
  mkdirSync(join(at.top, '.git'))
  for (const text of files) assert.equal((await judged(at, text)).kind, 'judged', text)
  symlinkSync('/etc/hostname', join(at.repo, 'linked.env'))
  assert.equal((await judged(at, web('env_file: ../linked.env'))).kind, 'refused')
  mkdirSync(join(at.repo, '.git'))
  for (const text of files)
    assert.equal((await judged(at, text)).kind, 'refused', 'the app is a repository of its own')
})

test('a repository that holds the whole home folder is no border', async t => {
  const at = folders(t)
  const before = process.env.HOME
  t.after(() => (process.env.HOME = before))
  mkdirSync(join(at.top, '.git'))
  assert.equal(await readBorder(at.repo), at.top)
  process.env.HOME = at.top
  assert.equal(homedir(), at.top)
  assert.equal(await readBorder(at.repo), at.repo)
})

test('every spelling of a file is judged, and what is not a file of the app is refused', async t => {
  const at = folders(t)
  at.write('../beside/more.yml', web('env_file: marker.env'))
  at.write('.kovo/loop.yml', 'include: [lab.compose.yml]\n')
  at.write('.kovo/$a.env', '')
  for (const text of [
    web('"env\\x5ffile": ../../beside/marker.env'),
    web('env_file: [{ path: ../../beside/marker.env, required: false }]'),
    web('label_file: ../../beside/marker.env'),
    web('env_file: ~/a.env'),
    `# a note\r\n---\r\n${web('env_file: ../../beside/marker.env')}`,
    `%YAML 1.2\n---\n${web('env_file: ../../beside/marker.env')}`,
    `x-a: 1\n--- # the second document\n${web('env_file: ../../beside/marker.env')}`,
    `x-a: 1\u0085${web('env_file: ../../beside/marker.env')}`,
    `x-a: 1\r${web('env_file: ../../beside/marker.env')}`,
    `x-a: &a { env_file: ../../beside/marker.env }\nservices: { web: { <<: *a, image: a } }\n`,
    'include: ["oci://registry.example/a"]\n',
    'include: [git@git.example:a/b]\n',
    'include: [github.com/a/b]\n',
    'include: [{ path: loop.yml, env_file: ../../beside/marker.env }]\n',
    'include: [{ path: loop.yml, project_directory: ../../beside, env_file: marker.env }]\ninclude2: 1\n'.replace(
      'marker.env }',
      '../../beside/x }',
    ),
  ])
    assert.equal((await judged(at, text)).kind, 'refused', JSON.stringify(text))
  for (const text of [
    'include: [loop.yml]\n',
    web('env_file: [.env, gone.env, /dev/null, "$$a.env"]'),
    'include: [{ path: loop.yml, env_file: /dev/null }]\n',
    web('command: "include extends env_file ../../beside"'),
  ])
    assert.equal((await judged(at, text)).kind, 'judged', text)
  assert.equal((await judged(at, 'include: [\n')).kind, 'unread')
})

test('a file that an included file names is judged from both folders that a Compose may start from', async t => {
  const at = folders(t)
  at.write('inc.yml', web('env_file: ../beside/marker.env'))
  at.write('.kovo/deep/beside/marker.env', '')
  at.write('.kovo/deep/er/a', '')
  const include = folder => `include: [{ path: ../inc.yml, project_directory: ${folder} }]\n`
  assert.equal(
    (await judged(at, include('deep/er'))).kind,
    'refused',
    'from its own folder it is beside the app',
  )
  at.write('inc.yml', web('env_file: beside/marker.env'))
  assert.equal((await judged(at, include('deep'))).kind, 'judged')
  assert.equal(
    (await judged(at, include('../..'))).kind,
    'refused',
    'from the project folder it is beside the app',
  )
})

test('a YAML text becomes one note for each of its documents', () => {
  const notes = text => {
    const { services, ...rest } = yaml.load(asNotes(text))
    assert.deepEqual(services, { kovo: { image: 'kovo' } })
    return Object.values(rest)
  }
  assert.deepEqual(notes('a: |\n  x\n\n  y\nb: 1\n'), [{ a: 'x\n\ny\n', b: 1 }])
  assert.deepEqual(notes('﻿%YAML 1.2\n# note\n---\na: 1\n...\n---\nb: 2\n'), [{ a: 1 }, { b: 2 }])
  assert.deepEqual(notes('services: { a: 1 }\nx-kovo-0: 2\n'), [
    { services: { a: 1 }, 'x-kovo-0': 2 },
  ])
})

test('the steps to a path are its folders, its links and what they lead to', t => {
  const { repo, write } = folders(t)
  write('real/deep/file', '')
  symlinkSync('real', join(repo, 'one'))
  symlinkSync('../one/deep', join(repo, 'real/two'))
  symlinkSync('loop', join(repo, 'loop'))
  const steps = path =>
    stepsWithin(repo, join(repo, path), process.platform)
      .map(step => step.slice(repo.length + 1))
      .sort()
  assert.deepEqual(steps('real/deep/file'), ['real', 'real/deep', 'real/deep/file'])
  assert.deepEqual(steps('one/deep/file'), ['one', 'real', 'real/deep', 'real/deep/file'])
  assert.deepEqual(steps('loop'), ['loop'])
  assert.deepEqual(steps(''), [])
  assert.ok(steps('real/two/file').includes('real/deep/file'))
  assert.ok(!existsSync(join(repo, 'gone')) && steps('gone/file').length === 2)
})
