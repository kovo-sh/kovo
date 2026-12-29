/**
 * What a lab file may set on a volume, a mount, a build folder and the like is a list: ordinary volumes, folders of the app and
 * `tmpfs` are allowed, and any other driver, type, option or key is refused by its name at the validate stage. A boot and a
 * restore judge the volumes that an earlier start made by the same list. Models have the shape of `docker compose config`; the
 * engine is a fake.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { labBoot, LAB_COMPOSE_FILE, labProjectName } from '../packages/cli/src/lab-boot.mjs'
import { validateLabCompose } from '../packages/cli/src/lab-compose-validate.mjs'
import { judgeKeptVolumes } from '../packages/cli/src/lab-kept-volumes.mjs'
import { labRestore } from '../packages/cli/src/lab-restore.mjs'
import { noProjects, withEgressFakes } from './helpers/lab-egress-engine.ts'

const PROJECT = 'kovo-lab-app-a-0123abcd'

/** An app folder with `data/` in it, and a folder beside it. */
function folders(t) {
  const top = mkdtempSync(join(tmpdir(), 'kovo-lab-volumes-'))
  t.after(() => rmSync(top, { recursive: true, force: true }))
  const [repo, beside] = [join(top, 'app-a'), join(top, 'beside')]
  mkdirSync(join(repo, 'data'), { recursive: true })
  mkdirSync(beside)
  return { repo, beside }
}

function validate(repo, { volume, service = {}, top = {}, text = '' }) {
  const model = {
    name: PROJECT,
    services: {
      web: {
        image: 'app-a',
        networks: { default: null },
        volumes: [{ type: 'volume', source: 'store', target: '/store', volume: {} }],
        ...service,
      },
    },
    networks: { default: { name: `${PROJECT}_default`, ipam: {} } },
    volumes: { store: volume === null ? null : { name: `${PROJECT}_store`, ...volume } },
    ...top,
  }
  const shown = '.kovo/lab.compose.yml'
  return validateLabCompose(model, { root: repo, hostRoot: repo, project: PROJECT, text, shown })
}

/** One problem, at this path, that names what is wrong and what to do. */
function refusedAt(verdict, path, named) {
  assert.equal(verdict.kind, 'refused', path)
  assert.equal(verdict.services.flatMap(s => s.logTail).length, 1, 'one problem, reported once')
  assert.ok(verdict.hint.includes(`(${path})`), verdict.hint)
  assert.ok(verdict.hint.includes(named), verdict.hint)
  assert.match(verdict.hint, /\. (?:Remove|Use|Write|Mount) /)
}
const allowed = verdict => assert.equal(verdict.kind, 'allowed', verdict.hint)

const opts = driver_opts => ({ volume: { driver_opts } })
const inApp = (repo, o = 'bind') => ({ type: 'none', o, device: join(repo, 'data') })
const mount = extra => ({ service: { volumes: [{ type: 'bind', target: '/data', ...extra }] } })
const built = build => ({ service: { build } })

/** What the lab file sets, the path the refusal names, and the name in it. `at`: the app folder, and the one beside it. */
const REFUSED = {
  'a type that is not listed': [
    () => opts({ type: 'overlay', o: 'a=b', device: 'overlay' }),
    'driver_opts.type',
    '`overlay`',
  ],
  'a second type that is not listed': [
    () => opts({ type: 'nfs', o: 'addr=192.0.2.1,ro', device: ':/a' }),
    'driver_opts.type',
    '`nfs`',
  ],
  'a third type that is not listed': [
    () => opts({ type: 'cifs', o: 'username=a', device: '//192.0.2.1/a' }),
    'driver_opts.type',
    '`cifs`',
  ],
  'a fourth type that is not listed': [
    () => opts({ type: 'ext4', device: '/dev/a' }),
    'driver_opts.type',
    '`ext4`',
  ],
  'another driver': [
    () => ({ volume: { driver: 'not-local', driver_opts: { a: 'b' } } }),
    'driver',
    '`not-local`',
  ],
  'an unknown driver option': [
    () => opts({ not_an_option: 'a' }),
    'driver_opts.not_an_option',
    '`not_an_option`',
  ],
  'a driver option in capitals': [() => opts({ TYPE: 'tmpfs' }), 'driver_opts.TYPE', '`TYPE`'],
  'an unknown key': [
    () => ({ volume: { not_a_key_yet: true } }),
    'not_a_key_yet',
    '`not_a_key_yet`',
  ],
  'an unknown key that is off': [
    () => ({ volume: { not_a_key_yet: false } }),
    'not_a_key_yet',
    '`not_a_key_yet`',
  ],
  'an unknown bind option': [
    at => opts(inApp(at.repo, 'bind,not_an_option=a')),
    'driver_opts.o',
    '`not_an_option`',
  ],
  'a bind option that is not listed': [
    at => opts(inApp(at.repo, 'bind,rshared')),
    'driver_opts.o',
    '`rshared`',
  ],
  'an option with a blank': [at => opts(inApp(at.repo, 'bind, ro')), 'driver_opts.o', '` ro`'],
  'a device without bind': [at => opts(inApp(at.repo, 'ro')), 'driver_opts', '`o: bind`'],
  'options without a type': [() => opts({ o: 'ro' }), 'driver_opts', '`o: bind`'],
  'a folder beside the app': [
    at => opts({ type: 'none', o: 'bind', device: at.beside }),
    '',
    'outside the repo',
  ],
  'a relative folder': [
    () => opts({ type: 'none', o: 'bind', device: 'data' }),
    '',
    'not an absolute path',
  ],
  'a bind of nothing': [() => opts({ type: 'none', o: 'bind' }), '', '(none)'],
  'an unknown tmpfs option': [
    () => opts({ type: 'tmpfs', o: 'size=1m,mpol=bind' }),
    'driver_opts.o',
    '`mpol`',
  ],
  'a tmpfs size that is none': [
    () => opts({ type: 'tmpfs', o: 'size=a' }),
    'driver_opts.o',
    '`size`',
  ],
  'a tmpfs that is a bind': [() => opts({ type: 'tmpfs', o: 'bind' }), 'driver_opts.o', '`bind`'],
  'a tmpfs with a device': [
    at => opts({ type: 'tmpfs', device: at.beside }),
    'driver_opts.device',
    '`tmpfs`',
  ],
}
for (const [what, [make, path, named]] of Object.entries(REFUSED))
  test(`a volume is refused by name: ${what}`, t => {
    const at = folders(t)
    refusedAt(validate(at.repo, make(at)), `volumes.store${path === '' ? '' : `.${path}`}`, named)
  })

test('the path of a volume is judged with its links followed', t => {
  const { repo, beside } = folders(t)
  const linked = to => {
    rmSync(join(repo, 'link'), { force: true })
    symlinkSync(to, join(repo, 'link'))
    return validate(repo, opts({ type: 'none', o: 'bind', device: join(repo, 'link') }))
  }
  refusedAt(linked(beside), 'volumes.store', 'follows a symlink')
  refusedAt(linked(join(repo, 'gone')), 'volumes.store', 'cannot be resolved')
  allowed(linked(join(repo, 'data')))
})

test('a refusal points at its line, and shows no value of an option', t => {
  const { repo } = folders(t)
  const text =
    'services: {}\nvolumes:\n  store:\n    driver_opts:\n      type: none\n      o: bind,password=hunter2\n'
  const verdict = validate(repo, { ...opts(inApp(repo, 'bind,password=hunter2')), text })
  assert.match(verdict.hint, /line 6 \(volumes\.store\.driver_opts\.o\).*`password`/)
  assert.ok(!JSON.stringify(verdict).includes('hunter2'))
})

const ORDINARY = {
  'only a name': () => ({ volume: {} }),
  'no settings at all': () => ({ volume: null }),
  'the local driver, labels and notes': () => ({
    volume: { driver: 'local', labels: { team: 'a' }, 'x-note': 1, external: false },
  }),
  'empty driver options': () => opts({}),
  'driver options with no text': () => opts({ type: '', o: '', device: '' }),
  'a folder of the app': at => opts(inApp(at.repo)),
  'a folder of the app with plain flags': at =>
    opts(inApp(at.repo, 'rbind,ro,nosuid,nodev,noexec,noatime')),
  'a folder of the app, with type bind': at => opts({ ...inApp(at.repo), type: 'bind' }),
  'a folder of the app that is not there yet': at =>
    opts({ ...inApp(at.repo), device: join(at.repo, 'new/data') }),
  'a tmpfs': () => opts({ type: 'tmpfs', device: 'tmpfs' }),
  'a tmpfs with size, owner and mode': () =>
    opts({ type: 'tmpfs', device: 'tmpfs', o: 'size=64m,uid=1000,gid=1000,mode=1777,nosuid' }),
}
for (const [what, make] of Object.entries(ORDINARY))
  test(`a volume is allowed: ${what}`, t => {
    const at = folders(t)
    allowed(validate(at.repo, make(at)))
  })

const IN_SERVICE = 'services.web.'
/** The same for the other places of the model that hold a path, a driver or an option. */
const REFUSED_BESIDE = {
  'an unknown type of mount': [
    () => mount({ type: 'cluster', source: 'a' }),
    `${IN_SERVICE}volumes`,
    '`cluster`',
  ],
  'a mount without a type': [
    () => mount({ type: undefined, source: 'a' }),
    `${IN_SERVICE}volumes`,
    '`(none)`',
  ],
  'an unknown key of a mount': [
    at => mount({ source: at.repo, not_a_key_yet: 1 }),
    `${IN_SERVICE}volumes.not_a_key_yet`,
    '`not_a_key_yet`',
  ],
  'a value of a mount option that is not listed': [
    at => mount({ source: at.repo, bind: { propagation: 'rshared' } }),
    `${IN_SERVICE}volumes.bind.propagation`,
    '`propagation: rshared`',
  ],
  'an unknown option of a mount': [
    () => mount({ type: 'volume', source: 'store', volume: { driver_config: { name: 'a' } } }),
    `${IN_SERVICE}volumes.volume.driver_config`,
    '`driver_config`',
  ],
  'a relative mount': [
    () => mount({ source: 'data' }),
    `${IN_SERVICE}volumes`,
    'not an absolute path',
  ],
  'an unknown tmpfs option of a service': [
    () => ({ service: { tmpfs: ['/run:size=1m,mpol=bind'] } }),
    `${IN_SERVICE}tmpfs`,
    '`mpol`',
  ],
  'a security option that is not listed': [
    () => ({ service: { security_opt: ['seccomp=/a/profile.json'] } }),
    `${IN_SERVICE}security_opt`,
    'seccomp=/a/profile.json',
  ],
  'a second security option that is not listed': [
    () => ({ service: { security_opt: ['not_an_option:a'] } }),
    `${IN_SERVICE}security_opt`,
    'not_an_option:a',
  ],
  'an unknown kind of build folder': [
    at => built({ context: `not-known://${at.repo}` }),
    `${IN_SERVICE}build.context`,
    'does not know',
  ],
  'an unknown kind of extra build folder': [
    at => built({ context: at.repo, additional_contexts: { base: `oci-layout://${at.beside}` } }),
    `${IN_SERVICE}build.additional_contexts.base`,
    'does not know',
  ],
  'a relative build folder': [
    () => built({ context: 'data' }),
    `${IN_SERVICE}build.context`,
    'does not know',
  ],
  'an address as the Dockerfile': [
    at => built({ context: at.repo, dockerfile: 'not-known://Dockerfile' }),
    `${IN_SERVICE}build.dockerfile`,
    'an address',
  ],
  'a driver of a secret': [
    () => ({ top: { secrets: { key: { driver: 'a', name: 'b' } } } }),
    'secrets.key.driver',
    '`driver`',
  ],
  'a template of a config': [
    () => ({ top: { configs: { conf: { content: 'a', template_driver: 'b' } } } }),
    'configs.conf.template_driver',
    '`template_driver`',
  ],
  'a config beside the app': [
    at => ({ top: { configs: { conf: { file: join(at.beside, 'a') } } } }),
    'configs.conf',
    'outside the repo',
  ],
}
for (const key of ['network', 'ssh', 'cache_from', 'cache_to', 'entitlements'])
  REFUSED_BESIDE[`build.${key}`] = [
    at => built({ context: at.repo, [key]: ['a'] }),
    `${IN_SERVICE}build.${key}`,
    `build.${key}`,
  ]
for (const key of [
  'develop',
  'extends',
  'provider',
  'models',
  'label_file',
  'credential_spec',
  'storage_opt',
])
  REFUSED_BESIDE[key] = [
    () => ({ service: { [key]: { a: 'b' } } }),
    `${IN_SERVICE}${key}`,
    `\`${key}\``,
  ]
for (const key of ['include', 'models'])
  REFUSED_BESIDE[`top-level ${key}`] = [() => ({ top: { [key]: { a: 'b' } } }), key, `\`${key}\``]
for (const [what, [make, path, named]] of Object.entries(REFUSED_BESIDE))
  test(`refused by name: ${what}`, t => {
    const at = folders(t)
    refusedAt(validate(at.repo, make(at)), path, named)
  })

test('ordinary mounts, build folders, configs and secrets of a service are allowed', t => {
  const { repo } = folders(t)
  writeFileSync(join(repo, 'data', 'key'), 'made-up')
  const data = join(repo, 'data')
  const service = {
    volumes: [
      {
        type: 'volume',
        source: 'store',
        target: '/a',
        read_only: true,
        bind: { selinux: 'z' },
        volume: { nocopy: true, subpath: 'a' },
      },
      { type: 'volume', target: '/anonymous', volume: {} },
      {
        type: 'bind',
        source: data,
        target: '/b',
        consistency: 'cached',
        bind: { selinux: 'Z', create_host_path: true },
      },
      { type: 'bind', source: data, target: '/c', bind: { propagation: 'rprivate' } },
      { type: 'tmpfs', target: '/d', tmpfs: { size: '67108864', mode: 448 } },
      { type: 'image', source: 'app-b', target: '/e', image: { subpath: 'a' } },
    ],
    tmpfs: ['/tmp', '/run:size=64m,mode=1777,uid=1000,noexec,nr_inodes=1k'],
    security_opt: ['no-new-privileges:true'],
    configs: [{ source: 'conf', target: '/conf' }],
    secrets: [{ source: 'key', target: '/run/secrets/key' }],
    build: {
      context: repo,
      dockerfile: 'Dockerfile',
      additional_contexts: {
        a: data,
        b: 'docker-image://app-b',
        c: 'service:web',
        d: 'https://example.com/a.git',
      },
      secrets: [{ source: 'key' }],
    },
  }
  const top = {
    configs: { conf: { name: `${PROJECT}_conf`, content: 'a' } },
    secrets: {
      key: { name: `${PROJECT}_key`, file: join(data, 'key') },
      other: { environment: 'OTHER' },
    },
  }
  allowed(validate(repo, { service, top }))
})

// Volumes that an earlier start made.

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const broken = { code: 1, stdout: '', stderr: 'engine broke' }
/** An engine with these volumes of the lab: name to driver and options. */
const volumeEngine = (volumes, { listed = null, inspected = null } = {}) => ({
  docker: async args => {
    if (args[1] === 'ls') return listed ?? ok(Object.keys(volumes).join('\n'))
    assert.deepEqual(args.slice(0, 2), ['volume', 'inspect'])
    return (
      inspected ??
      ok(
        JSON.stringify(
          args.slice(2).map(Name => ({ Name, Driver: 'local', Options: null, ...volumes[Name] })),
        ),
      )
    )
  },
})
const judge = (repo, engine, volumes = { store: { name: `${PROJECT}_store` } }) =>
  judgeKeptVolumes(engine, { project: PROJECT, model: { volumes }, root: repo, hostRoot: repo })
const OTHER = { Options: { type: 'overlay', o: 'a=b', device: 'overlay' } }

test('a volume of an earlier start is judged as the engine has it', async t => {
  const { repo, beside } = folders(t)
  const kept = made => judge(repo, volumeEngine({ [`${PROJECT}_store`]: made }))
  assert.deepEqual(await kept({}), { kind: 'allowed' })
  assert.deepEqual(await kept({ Options: inApp(repo) }), { kind: 'allowed' })
  for (const made of [
    OTHER,
    { Driver: 'not-local' },
    { Options: { ...inApp(repo), device: beside } },
  ]) {
    const verdict = await kept(made)
    assert.equal(verdict.kind, 'refused')
    assert.ok(
      verdict.reason.includes(`${PROJECT}_store was made by an earlier start`),
      verdict.reason,
    )
    assert.deepEqual(
      verdict.fixes.map(f => f.command),
      ['kovo lab down --json', 'kovo lab boot --json'],
    )
  }
})

test('a kept volume that the lab file no longer uses does not stop the lab', async t => {
  const { repo } = folders(t)
  const engine = volumeEngine({ [`${PROJECT}_old`]: OTHER })
  assert.deepEqual(await judge(repo, engine), { kind: 'allowed' })
  assert.deepEqual(await judge(repo, engine, {}), { kind: 'allowed' })
  assert.equal(
    (await judge(repo, engine, { old: null })).kind,
    'refused',
    'a volume without settings has the name Compose gives it',
  )
})

test('an engine that does not tell about the volumes stops the start', async t => {
  const { repo } = folders(t)
  const volumes = { [`${PROJECT}_store`]: {} }
  for (const [answer, reason] of [
    [{ listed: broken }, /could not list the lab's volumes: engine broke/],
    [{ inspected: broken }, /could not read the settings of the lab's volumes: engine broke/],
    [{ inspected: ok('no JSON') }, /could not read the settings of the lab's volumes: SyntaxError/],
  ]) {
    const verdict = await judge(repo, volumeEngine(volumes, answer))
    assert.equal(verdict.kind, 'refused')
    assert.match(verdict.reason, reason)
  }
})

const KOVO_ID = 'kovo0000ebeb'
const clock = { now: () => 0, sleep: async () => {} }
/** A lab with one volume on an engine that says `kept.made` about it; `verbs`: what compose was asked to do. */
function lab(t) {
  const { repo } = folders(t)
  mkdirSync(join(repo, '.kovo'))
  writeFileSync(join(repo, '.kovo', 'lab.compose.yml'), 'services:\n  web:\n    image: app-a\n')
  writeFileSync(join(repo, '.kovo', 'lab.json'), JSON.stringify({ externalServices: [] }))
  const project = labProjectName(repo)
  const name = `${project}_store`
  const model = {
    name: project,
    services: {
      web: {
        image: 'app-a:1',
        networks: { default: null },
        expose: ['3000'],
        volumes: [{ type: 'volume', source: 'store', target: '/store', volume: {} }],
      },
    },
    networks: { default: { name: `${project}_default` } },
    volumes: { store: { name } },
  }
  const kept = { made: {} }
  const verbs = []
  const engine = withEgressFakes({
    kovoProject: 'kovo',
    compose: async args => {
      let rest = args.slice(args.lastIndexOf('-f') + 2)
      while (rest[0] === '--env-file') rest = rest.slice(2)
      verbs.push(rest[0])
      if (rest[0] === 'config') return ok(JSON.stringify(model))
      if (rest[0] === 'ps')
        return ok(JSON.stringify({ Service: 'web', State: 'running', Health: '' }))
      return ok()
    },
    docker: async args => {
      const cmd = args.join(' ')
      if (cmd.startsWith('volume ls -q')) return ok(`${name}\n`)
      if (cmd === `volume inspect ${name}`)
        return ok(JSON.stringify([{ Name: name, Driver: 'local', Options: null, ...kept.made }]))
      if (cmd.startsWith('ps -q --filter')) return ok(`${KOVO_ID}\n`)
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
  const both = { repo, engine, home: join(repo, '..', 'kovo-home'), onProgress: () => {} }
  const boot = () =>
    labBoot(
      { cwd: repo, ...clock, runner: async () => assert.fail('a plain folder never runs git') },
      {
        ...both,
        labSource: async () => ({ kind: 'host', path: repo }),
        composeFile: LAB_COMPOSE_FILE,
        service: 'web',
        port: 3000,
        rpc: async method => answers[method] ?? assert.fail(method),
        enableLocalLab: async () => assert.fail('consent already given'),
        knownProjectId: null,
      },
    )
  return {
    boot,
    restore: () => labRestore(clock, { ...both, rpc: noProjects }),
    kept,
    verbs,
    model,
  }
}

test('a boot and a restore refuse a kept volume before anything starts, and start an ordinary one', async t => {
  const app = lab(t)
  const isReady = result => assert.equal(result.kind, 'ready', JSON.stringify(result))
  isReady(await app.boot())
  isReady(await app.restore())
  for (const edit of [
    () => (app.kept.made = OTHER),
    () => (app.model.volumes.store.driver_opts = OTHER.Options),
  ]) {
    edit()
    for (const start of [app.boot, app.restore]) {
      app.verbs.length = 0
      const result = await start()
      assert.deepEqual([result.kind, result.stage], ['failed', 'validate'], JSON.stringify(result))
      assert.match(result.hint, /`overlay`/)
      assert.deepEqual(
        app.verbs.filter(verb => verb !== 'config'),
        [],
        'nothing of the lab was built or started',
      )
    }
  }
})
