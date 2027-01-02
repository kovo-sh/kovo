/**
 * A lab on a real engine sees the app's folder and nothing beside it: what a service mounts stays inside the app at every start
 * and restart, also when another service changes the app's folder meanwhile, and Compose starts what Kovo checked. Ordinary labs
 * start as before. Every folder is new and made for the test; the files beside the app hold only a marker.
 *
 * Runs only under `KOVO_REQUIRE_DOCKER_TESTS=1`, and then fails when there is no engine. The containers run on the image of
 * Kovo's own lab helpers, which it pulls by its digest. `DOCKER_HOST` chooses the engine: a rootless one does the same.
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import {
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import test, { type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import { promisify } from 'node:util'
import yaml from 'js-yaml'
import { strangerOwned } from './helpers/owner-labels.ts'

const SRC = resolve(import.meta.dirname, '..', 'packages', 'cli', 'src')
const cli = (file: string) => import(pathToFileURL(join(SRC, file)).href)
const { validateLabCompose }: any = await cli('lab-compose-validate.mjs')
const { GATE_IMAGE }: any = await cli('node-image.mjs')
const { readLabFile, judgeCopiedReads }: any = await cli('lab-file-reads.mjs')
const { labBoot, labProjectName }: any = await cli('lab-boot.mjs')
const { labLive, labRestore }: any = await cli('lab-restore.mjs')
const { readLabRecord }: any = await cli('lab-record.mjs')
const { dropLabModel, holdLabModel, mountAppPaths }: any = await cli('lab-app-mounts.mjs')

const it = { skip: process.env['KOVO_REQUIRE_DOCKER_TESTS'] !== '1' }
const SHOWN = '.kovo/lab.compose.yml'
const MARKER = 'beside the app'
type Res = { code: number; stdout: string; stderr: string }
type Options = { input?: Buffer; env?: Record<string, string> }

const execFileAsync = promisify(execFile)
/** One docker command run to its end, whatever its exit code. */
async function docker(args: string[], { input, env = {} }: Options = {}): Promise<Res> {
  const running = execFileAsync('docker', args, {
    maxBuffer: Infinity,
    env: { ...process.env, ...env },
  })
  // A command that ends before it read all its input says why in its exit code and stderr.
  running.child.stdin?.on('error', () => {}).end(input)
  return running.then(
    ({ stdout, stderr }) => ({ code: 0, stdout, stderr }),
    error => ({ code: Number(error.code) || 1, stdout: error.stdout, stderr: error.stderr }),
  )
}
const engine = {
  kovoProject: 'kovo',
  docker,
  compose: (args: string[], options?: Options) => docker(['compose', ...args], options),
  sandbox: { homedir: tmpdir(), env: {}, sleep: async () => {}, now: Date.now },
}

/**
 * An app with these files, a folder beside it, and what a boot does with its lab file up to `compose up`. `reads`: what the engine
 * finds, a copy of the app in the Kovo VM and the `kovo` WSL distro.
 */
function appLab(
  t: TestContext,
  labFile: string,
  files: Record<string, string> = {},
  reads: 'the app' | 'a copy' = 'the app',
) {
  const top = mkdtempSync(join(tmpdir(), 'kovo-lab-sees-'))
  const [repo, beside, home] = [join(top, 'app'), join(top, 'beside'), join(top, 'home')]
  const project = `kovo-lab-sees-${randomBytes(4).toString('hex')}`
  const write = (rel: string, text: string | Buffer) => {
    mkdirSync(dirname(join(repo, rel)), { recursive: true })
    writeFileSync(join(repo, rel), text)
  }
  mkdirSync(join(home, 'labs'), { recursive: true })
  mkdirSync(beside)
  writeFileSync(join(beside, 'marker.txt'), MARKER)
  writeFileSync(join(beside, 'marker.env'), `MARK=${MARKER}\n`)
  write(SHOWN, labFile.replaceAll('IMAGE', GATE_IMAGE).replaceAll('BESIDE', beside))
  for (const [rel, text] of Object.entries(files)) write(rel, text)
  t.after(async () => {
    const all = ['--filter', `label=com.docker.compose.project=${project}`]
    const ids = async (...list: string[]) =>
      (await docker([...list, ...all])).stdout.split(/\s+/).filter(Boolean)
    const containers = await ids('ps', '-aq')
    if (containers.length > 0) await docker(['rm', '-f', '-v', ...containers])
    for (const kind of ['volume', 'network']) {
      const names = await ids(kind, 'ls', '-q')
      if (names.length > 0) await docker([kind, 'rm', ...names])
    }
    // What the containers wrote may belong to another user.
    const inTop = ['--network', 'none', '-v', `${top}:/top`, '--entrypoint', 'sh', GATE_IMAGE]
    await docker(['run', '--rm', ...inTop, '-c', 'rm -rf /top/*'])
    rmSync(top, { recursive: true, force: true })
  })
  const root = reads === 'the app' ? repo : join(top, 'copy')
  if (root !== repo) cpSync(repo, root, { recursive: true })
  const envArgs = ['.env', '.kovo/.env']
    .filter(file => existsSync(join(repo, file)))
    .flatMap(file => ['--env-file', join(root, file)])
  const args = ['-p', project, '-f', join(root, SHOWN), ...envArgs]
  const bound = { repo, project, args, env: {} }
  const onDownload = () => {}
  const check = async () => {
    const read = await readLabFile(engine, {
      ...{ home, bound, root, composeFile: SHOWN, onDownload },
      namesFor: () => ({}),
    })
    if (read.kind === 'refused') return read
    assert.equal(read.normalized.code, 0, read.normalized.stderr)
    const model = JSON.parse(read.normalized.stdout)
    const where = { root, hostRoot: repo, project, shown: SHOWN }
    const verdict = validateLabCompose(model, {
      ...where,
      text: readFileSync(join(repo, SHOWN), 'utf8'),
    })
    return verdict.kind === 'refused'
      ? verdict
      : { kind: 'allowed', model, envTexts: read.envTexts }
  }
  /** Up to where containers start. `meanwhile` runs between the check and the start. */
  const prepare = async (meanwhile = async () => {}) => {
    const checked = await check()
    assert.equal(checked.kind, 'allowed', checked.hint)
    const { model, envTexts } = checked
    const held = holdLabModel(engine, home, bound, { folder: join(root, '.kovo'), model, envTexts })
    await meanwhile()
    const mounted = await mountAppPaths(engine, held, {
      ...{ home, project, model, override: '{"services":{}}', composeFile: SHOWN, onDownload },
      place: { root, hostRoot: repo, platform: process.platform },
    })
    assert.equal(mounted.kind, 'mounted', mounted.reason)
    return { lab: held.lab, mounted }
  }
  const start = async (meanwhile?: () => Promise<void>): Promise<Res> => {
    const { lab, mounted } = await prepare(meanwhile)
    const up = ['-f', '-', 'up', '-d', '--no-build', '--wait']
    return lab(up, { input: Buffer.from(mounted.override) })
  }
  const container = (service: string) => `${project}-${service}-1`
  const says = async (service: string) => (await docker(['logs', container(service)])).stdout
  /** What a running service has said once it said `last`. */
  const saysUntil = async (service: string, last: string): Promise<string> => {
    const state = await docker(['inspect', '--format', '{{.State.Running}}', container(service)])
    const said = await says(service)
    if (said.endsWith(last)) return said
    // A line that is not finished stays with the engine, so every program here ends its line.
    assert.equal(state.stdout.trim(), 'true', `${service} ended and said: ${said}`)
    await new Promise(done => setTimeout(done, 50))
    return saysUntil(service, last)
  }
  const mountsOf = async (service: string) =>
    JSON.parse(
      (await docker(['inspect', '--format', '{{json .Mounts}}', container(service)])).stdout,
    )
  return {
    ...{
      repo,
      root,
      beside,
      home,
      project,
      write,
      check,
      prepare,
      start,
      container,
      says,
      saysUntil,
    },
    ...{ mountsOf, args, bound, onDownload },
  }
}

test('a service gets the secrets and configs that move and those that stay', it, async t => {
  const lab = appLab(
    t,
    `services:
  web:
    init: true
    image: IMAGE
    command: ['sleep', '600']
    volumes: ['../data:/data']
  db:
    init: true
    image: IMAGE
    command: ['sh', '-c', 'cat /run/secrets/in /run/secrets/out /in /etc/out && echo && sleep 600']
    secrets: [in, out]
    configs: [in, { source: out, target: /etc/out }]
secrets: { in: { file: ../data/key.txt }, out: { file: ../keys/key.txt } }
configs: { in: { file: ../data/conf.txt }, out: { file: ../keys/conf.txt } }
`,
    {
      ...{ 'data/key.txt': 'key in;', 'keys/key.txt': 'key out;' },
      ...{ 'data/conf.txt': 'conf in;', 'keys/conf.txt': 'conf out;' },
    },
  )
  const up = await lab.start()
  assert.equal(up.code, 0, up.stderr)
  const all = 'key in;key out;conf in;conf out;\n'
  assert.equal(await lab.saysUntil('db', all), all)
  const kinds = (await lab.mountsOf('db')).map((m: any) => `${m.Destination} ${m.Type}`).sort()
  assert.deepEqual(kinds, [
    ...['/etc/out bind', '/in volume', '/run/secrets/in volume', '/run/secrets/out bind'],
  ])
})

const RUN = `init: true
    image: IMAGE`
const HEALTHY = `healthcheck: { test: ['CMD', 'test', '-e', '/tmp/up'], interval: 1s, retries: 60 }`
/** Puts a link to the folder beside the app where `path` was. */
const relink = (path: string, to: string) =>
  `rm -rf ${path} && ln -s ${to} ${path} && touch /tmp/up && sleep 600`

test('a mounted folder is one of the app when its container starts', it, async t => {
  const lab = appLab(
    t,
    `services:
  web:
    ${RUN}
    command: ['sh', '-c', '${relink('/app/data', 'BESIDE')}']
    volumes: ['..:/app']
    ${HEALTHY}
  db:
    ${RUN}
    command: ['sh', '-c', 'cat /data/*; echo here > /data/written; sleep 600']
    volumes: ['../data:/data']
    depends_on: { web: { condition: service_healthy } }
`,
    { 'data/own.txt': 'of the app' },
  )
  const up = await lab.start()
  assert.notEqual(up.code, 0, 'db starts only on a folder of the app')
  assert.match(up.stderr, /escapes|outside/)
  assert.deepEqual(readdirSync(lab.beside).sort(), ['marker.env', 'marker.txt'])
  assert.ok(!(await lab.says('db')).includes(MARKER))
})

test('a restart by the engine mounts what the app has there, or nothing', it, async t => {
  const lab = appLab(
    t,
    `services:
  db:
    ${RUN}
    command: ['sh', '-c', 'cat /seed.sql /run/secrets/key /conf; echo; sleep 600']
    volumes: ['./seed.sql:/seed.sql:ro']
    secrets: [key]
    configs: [conf]
  web:
    ${RUN}
    command: ['sleep', '600']
    volumes: ['..:/app']
secrets: { key: { file: ./key.txt } }
configs: { conf: { file: ./conf.txt } }
`,
    { '.kovo/seed.sql': 'seed 1;', '.kovo/key.txt': 'key 1;', '.kovo/conf.txt': 'conf 1;' },
  )
  assert.equal((await lab.start()).code, 0)
  assert.equal(await lab.saysUntil('db', 'conf 1;\n'), 'seed 1;key 1;conf 1;\n')
  const inWeb = (script: string) => docker(['exec', lab.container('web'), 'sh', '-c', script])
  await inWeb('echo -n "seed 2;" > /app/.kovo/new && mv /app/.kovo/new /app/.kovo/seed.sql')
  assert.equal((await docker(['restart', '-t', '0', lab.container('db')])).code, 0)
  const again = 'seed 1;key 1;conf 1;\nseed 2;key 1;conf 1;\n'
  assert.equal(await lab.saysUntil('db', again), again)
  for (const file of ['seed.sql', 'key.txt', 'conf.txt']) {
    const before = readFileSync(join(lab.repo, '.kovo', file), 'utf8')
    await inWeb(`ln -sf ${lab.beside}/marker.txt /app/.kovo/${file}`)
    assert.notEqual((await docker(['restart', '-t', '0', lab.container('db')])).code, 0, file)
    await inWeb(`rm /app/.kovo/${file}`)
    lab.write(`.kovo/${file}`, before)
  }
  assert.ok(!(await lab.says('db')).includes(MARKER))
})

test('where the engine reads a copy, a lab keeps to that copy', it, async t => {
  const lab = appLab(
    t,
    `services:
  db:
    ${RUN}
    command: ['sh', '-c', 'cat /data/*; echo; sleep 600']
    volumes: ['../data:/data']
`,
    { 'data/own.txt': 'of the app' },
    'a copy',
  )
  assert.equal((await lab.start()).code, 0)
  assert.equal(await lab.saysUntil('db', '\n'), 'of the app\n')
  // As an earlier start may have left it: the check on this computer sees the app, not the copy.
  await docker(['stop', '-t', '0', lab.container('db')])
  rmSync(join(lab.root, 'data'), { recursive: true })
  symlinkSync(lab.beside, join(lab.root, 'data'))
  await assert.rejects(lab.start(), /data is a link that leads out of the app/)
  assert.ok(!(await lab.says('db')).includes(MARKER))
})

test(
  'Compose starts the lab that Kovo checked, whatever the lab file says by then',
  it,
  async t => {
    const lab = appLab(
      t,
      `services:
  web:
    ${RUN}
    command: ['sh', '-c', 'cat /x/*; echo "$$FROM_ENV"; sleep 600']
    environment: { FROM_ENV: '\${NAME}' }
    volumes: ['../data:/x:ro']
`,
      { 'data/own.txt': 'of the app;', '.env': 'NAME=first\n' },
    )
    const up = await lab.start(async () => {
      const text = readFileSync(join(lab.repo, SHOWN), 'utf8')
      lab.write(SHOWN, text.replace('../data:/x', `${lab.beside}:/x`))
      lab.write('.env', 'NAME=second\n')
    })
    assert.equal(up.code, 0, up.stderr)
    assert.equal(await lab.saysUntil('web', 'first\n'), 'of the app;first\n')
    await dropLabModel({}, lab.home, lab.project)
    assert.deepEqual(readdirSync(join(lab.home, 'labs')), [])
  },
)

test(
  'an ordinary lab with a mounted source folder and a seed file starts as before',
  it,
  async t => {
    const lab = appLab(
      t,
      `services:
  db:
    ${RUN}
    command: ['sh', '-c', 'cat /seed.sql && echo && touch /tmp/up && sleep 600']
    volumes: ['./seed.sql:/seed.sql:ro', 'db-data:/var/lib/db']
    ${HEALTHY}
  web:
    ${RUN}
    working_dir: /app
    command: ['sh', '-c', 'cat src/main.js && echo log > new.log && ls /app/uploads && echo listed && sleep 600']
    volumes: ['..:/app', '/app/node_modules', '../uploads:/up']
    depends_on: { db: { condition: service_healthy } }
volumes: { db-data: }
`,
      { 'src/main.js': 'main;', '.kovo/seed.sql': 'seed;', 'price in $.txt': 'x' },
    )
    const first = await lab.start()
    assert.equal(first.code, 0, first.stderr)
    assert.equal(await lab.saysUntil('db', '\n'), 'seed;\n')
    assert.equal(await lab.saysUntil('web', 'listed\n'), 'main;listed\n')
    assert.ok(existsSync(join(lab.repo, 'new.log')), 'web writes into the app')
    assert.ok(existsSync(join(lab.repo, 'uploads')), 'Docker made the missing folder before')
    const [seed] = (await lab.mountsOf('db')).filter((m: any) => m.Destination === '/seed.sql')
    assert.deepEqual([seed.Type, seed.RW], ['volume', false])
    const id = async (name: string) =>
      (await docker(['inspect', '--format', '{{.Id}}', name])).stdout
    const before = await Promise.all(['db', 'web'].map(service => id(lab.container(service))))
    const { mounted } = await lab.prepare()
    assert.equal(mounted.remade, false)
    assert.equal((await lab.start()).code, 0)
    const after = await Promise.all(['db', 'web'].map(service => id(lab.container(service))))
    assert.deepEqual(after, before, 'a second start keeps the containers')
    // As `kovo lab down` does it.
    await docker(['rm', '-f', '-v', lab.container('db'), lab.container('web')])
    assert.equal((await docker(['volume', 'rm', `${lab.project}_kovo-app-folder`])).code, 0)
    assert.equal(readFileSync(join(lab.repo, 'src/main.js'), 'utf8'), 'main;')
  },
)

test('a lab in which nobody can replace what is mounted keeps its containers', it, async t => {
  const lab = appLab(
    t,
    `services:
  web:
    ${RUN}
    command: ['sleep', '600']
    environment: { PRICE: 'a$$b', NAME: '\${NAME}', UNSET: }
    env_file: .env
    profiles: [extra]
    volumes: ['../data:/data', './seed.sql:/seed.sql:ro']
    deploy: { resources: { limits: { memory: 256M } } }
    healthcheck: { test: ['CMD-SHELL', 'test "$$NAME" = "a b"'], interval: 1s, retries: 30 }
`,
    {
      ...{ 'data/a': '', '.kovo/seed.sql': 'seed;', '.kovo/.env': 'KEY=x$$y\n' },
      '.env': 'NAME=a b\nCOMPOSE_PROFILES=extra\n',
    },
  )
  // As a Kovo before this one started it.
  const old = await engine.compose([...lab.args, 'up', '-d', '--wait'])
  assert.equal(old.code, 0, old.stderr)
  const id = async () =>
    (await docker(['inspect', '--format', '{{.Id}}', lab.container('web')])).stdout
  const before = await id()
  assert.equal((await lab.start()).code, 0)
  assert.equal(await id(), before)
  assert.deepEqual(
    (await lab.mountsOf('web')).map((m: any) => m.Type),
    ['bind', 'bind'],
  )
})

const pause = (ms: number) => new Promise<void>(done => setTimeout(done, ms))
const PROJECT_ID = '00000000-0000-4000-8000-0000000000eb'
/** What stands in for Kovo's server and its `kovo-ext`: a container with a data volume, and three open ports. */
const EXT = `for (const port of [8080, 8081, 2525]) process.getBuiltinModule('node:net').createServer(s => s.destroy()).listen(port)`

const WHOLE = `services:
  db:
    ${RUN}
    restart: always
    command: ['sh', '-c', 'cat /data/own.txt /seed.sql; echo; echo here >> /data/written; while [ ! -e /data/end ]; do sleep 0.1; done; exit 1']
    volumes: ['../data:/data', './seed.sql:/seed.sql:ro']
  web:
    ${RUN}
    command: ['node', '-e', 'require("http").createServer((q, a) => a.end("ok")).listen(3000)']
    expose: ['3000']
    volumes: ['..:/app']
    depends_on: [db]
`
const WHOLE_FILES: Record<string, string> = {
  'data/own.txt': 'data;',
  '.kovo/seed.sql': 'seed;',
  '.kovo/lab.json': '{}',
}

/**
 * A lab that the real boot, restore and liveness check of Kovo start and ask, with a stand-in for its server: `web` has the whole app
 * folder, `db` a folder and a file of it, and Docker starts `db` again whenever it ends. `inWeb` runs a line as the app's own code.
 */
async function wholeLab(
  t: TestContext,
  labFile = WHOLE,
  files = WHOLE_FILES,
  now: () => number = Date.now,
) {
  const lab = appLab(t, labFile, files)
  const { repo, home } = lab
  const project = labProjectName(repo)
  const server = `kovo-lab-sees-server-${randomBytes(4).toString('hex')}`
  t.after(async () => {
    const mine = async (...listing: string[]) =>
      (await docker([...listing, '--filter', `label=com.docker.compose.project=${project}`])).stdout
        .split(/\s+/)
        .filter(Boolean)
    const containers = [server, ...(await mine('ps', '-aq'))]
    await docker(['rm', '-f', '-v', ...containers])
    for (const kind of ['volume', 'network'])
      for (const name of await mine(kind, 'ls', '-q')) await docker([kind, 'rm', name])
    await docker(['volume', 'rm', server])
    await docker(['rmi', server])
  })
  const image = `FROM ${GATE_IMAGE}\nRUN mkdir -p /app/scripts && echo '${EXT.replaceAll("'", '"')}' > /app/scripts/lab-ext.ts\n`
  const built = await docker(['build', '-t', server, '-'], { input: Buffer.from(image) })
  assert.equal(built.code, 0, built.stderr)
  const labels = [`com.docker.compose.project=${server}`, 'com.docker.compose.service=kovo']
  const run = [
    'run',
    '-d',
    ...strangerOwned,
    '--init',
    '--name',
    server,
    ...labels.flatMap(label => ['--label', label]),
  ]
  const own = ['-e', 'KOVO_ALLOW_LOCAL_LAB=1', '-v', `${server}:/data`, server, 'sleep', '3600']
  assert.equal((await docker([...run, ...own])).code, 0)
  const answers: Record<string, unknown> = {
    ...{ createProject: { id: PROJECT_ID }, workspaceData: { projects: [] } },
    registerLabVendorRoutes: { hosts: [] },
  }
  const ctx = {
    ...{ cwd: repo, env: {}, platform: process.platform, now, sleep: pause },
    runner: async () => assert.fail('a plain folder never runs git'),
  }
  const withServer = { ...engine, kovoProject: server }
  const input = {
    ...{ repo, home, engine: withServer, composeFile: SHOWN, service: 'web', port: 3000 },
    ...{ knownProjectId: null, learnBuildHosts: false, force: false, onProgress: () => {} },
    labSource: async () => ({ kind: 'host', path: repo }),
    rpc: async (name: string) => answers[name] ?? {},
    enableLocalLab: async () => assert.fail('consent already given'),
    fetch,
  }
  const container = (service: string) => `${project}-${service}-1`
  const states = async () => {
    const all = ['ps', '-a', '--filter', `label=com.docker.compose.project=${project}`]
    const listed = await docker([
      ...all,
      '--format',
      '{{.Label "com.docker.compose.service"}} {{.State}}',
    ])
    return new Map(
      listed.stdout
        .trim()
        .split('\n')
        .filter(Boolean)
        .map(line => line.split(' ') as [string, string]),
    )
  }
  /** `data` and the seed file lead beside the app from now on, and `db` ends when `ends`. */
  const relinkAll = async (ends: boolean) => {
    const line = [
      ...['cd /app', 'mv data old', `ln -s ${lab.beside} data`, 'mv .kovo/seed.sql .kovo/old.sql'],
      ...[`ln -s ${lab.beside}/marker.txt .kovo/seed.sql`, ...(ends ? ['touch old/end'] : [])],
    ].join(' && ')
    const done = await docker(['exec', container('web'), 'sh', '-c', line])
    assert.equal(done.code, 0, done.stderr)
  }
  const putBack = () => {
    for (const path of ['data', '.kovo/seed.sql']) rmSync(join(repo, path))
    renameSync(join(repo, 'old'), join(repo, 'data'))
    renameSync(join(repo, '.kovo/old.sql'), join(repo, '.kovo/seed.sql'))
    rmSync(join(repo, 'data/end'), { force: true })
  }
  /** Nothing beside the app was read or changed. */
  const seesNothing = async () => {
    assert.deepEqual(
      readdirSync(lab.beside).sort(),
      ['marker.env', 'marker.txt'],
      'a file beside the app was made',
    )
    assert.ok(
      !(await docker(['logs', container('db')])).stdout.includes(MARKER),
      'a file beside the app was read',
    )
  }
  return {
    ...{ ...lab, project, container, states, relinkAll, putBack, seesNothing },
    boot: () => labBoot(ctx, input),
    restore: () => labRestore(ctx, input),
    live: () => labLive(ctx, withServer, home, repo, async () => true, Date.now()),
  }
}
const isReady = (result: any) => assert.equal(result.kind, 'ready', result.hint)
const running = (states: Map<string, string>) =>
  [...states].flatMap(([service, state]) =>
    state === 'running' || state === 'restarting' ? [service] : [],
  )

test('a whole lab: every way in which db starts again keeps to the app', it, async t => {
  const lab = await wholeLab(t)
  isReady(await lab.boot())
  assert.deepEqual(await lab.live(), { kind: 'live' })
  await lab.relinkAll(false)
  await docker(['restart', '-t', '0', lab.container('db')])
  await pause(1500)
  await lab.seesNothing()
  // The app did what it did, and Kovo restarts the lab, as after a restart of the computer.
  const refused = await lab.restore()
  assert.equal(refused.kind, 'failed')
  assert.deepEqual(running(await lab.states()), [], `the lab still runs after: ${refused.hint}`)
  await lab.seesNothing()
  lab.putBack()
  isReady(await lab.restore())
  assert.ok((await docker(['logs', lab.container('db')])).stdout.endsWith('data;seed;\n'))
  // Docker itself starts db again when it ends.
  await lab.relinkAll(true)
  await pause(3000)
  await lab.seesNothing()
  assert.notEqual((await lab.states()).get('db'), 'running')
})

test('a whole lab: a refused boot stops what an earlier start left running', it, async t => {
  const lab = await wholeLab(t)
  isReady(await lab.boot())
  const text = readFileSync(join(lab.repo, SHOWN), 'utf8')
  for (const more of ['    env_file: ../../beside/marker.env\n', '    privileged: true\n']) {
    lab.write(SHOWN, `${text}${more}`)
    const refused = await lab.boot()
    assert.deepEqual([refused.kind, refused.stage], ['failed', 'validate'], refused.hint)
    assert.deepEqual(running(await lab.states()), [], refused.hint)
    lab.write(SHOWN, text)
    isReady(await lab.boot())
  }
})

test(
  'a whole lab: a file that is saved all the time ends one start, and what runs goes on',
  it,
  async t => {
    let passed = 0
    const file = WHOLE.replace(
      "'./seed.sql:/seed.sql:ro']",
      "'./seed.sql:/seed.sql:ro', 'db-data:/db']",
    )
    const lab = await wholeLab(
      t,
      `${file.replace('echo here >> /data/written', 'echo row >> /db/rows')}volumes: { db-data: }\n`,
      WHOLE_FILES,
      () => Date.now() + passed,
    )
    isReady(await lab.boot())
    const web = async () =>
      (await docker(['inspect', '--format', '{{.Id}} {{.State.StartedAt}}', lab.container('web')]))
        .stdout
    const rows = async () => {
      const volume = ['-v', `${lab.project}_db-data:/db:ro`, '--entrypoint', 'cat', GATE_IMAGE]
      return (await docker(['run', '--rm', '--network', 'none', ...volume, '/db/rows'])).stdout
    }
    const [webBefore, rowsBefore] = [await web(), await rows()]
    assert.equal(rowsBefore, 'row\n')
    const seed = join(lab.repo, '.kovo/seed.sql')
    const save = () => {
      writeFileSync(`${seed}.new`, 'seed 2;')
      renameSync(`${seed}.new`, seed)
    }
    // The start sees a changed file, so it starts db again, and then the saves are faster than any engine mounts a file.
    save()
    const saving = setInterval(save, 2)
    // The time of the start is over while Docker still refuses.
    const late = setTimeout(() => (passed = 3_600_000), 20_000)
    let failed
    try {
      failed = await lab.boot()
    } finally {
      clearInterval(saving)
      clearTimeout(late)
    }
    assert.equal(failed.kind, 'failed')
    assert.match(failed.hint, /seed\.sql was saved again each time Docker started db/)
    assert.doesNotMatch(failed.hint, /Kovo stopped the lab/)
    assert.equal(await web(), webBefore, 'web was never stopped')
    assert.equal(await rows(), rowsBefore, 'the data is what it was')
    isReady(await lab.boot())
    assert.equal(await rows(), 'row\nrow\n')
  },
)

test(
  'a whole lab: one that an older Kovo started gets the mounts at its next start',
  it,
  async t => {
    const lab = await wholeLab(t)
    isReady(await lab.boot())
    const { args, override } = readLabRecord(lab.home, lab.project).restore
    const up = ['-f', '-', 'up', '-d', '--no-build', '--wait']
    const old = await engine.compose([...args, ...up], { input: Buffer.from(override) })
    assert.equal(old.code, 0, old.stderr)
    const kinds = async () => {
      const read = await docker(['inspect', '--format', '{{json .Mounts}}', lab.container('db')])
      return JSON.parse(read.stdout).map((mount: any) => mount.Type)
    }
    assert.deepEqual(await kinds(), ['bind', 'bind'])
    assert.equal((await lab.live()).kind, 'down')
    isReady(await lab.restore())
    assert.deepEqual(await kinds(), ['volume', 'volume'])
    assert.deepEqual(await lab.live(), { kind: 'live' })
  },
)

test(
  'a whole lab: a one-time seed that has finished keeps its container, and the lab is restored once',
  it,
  async t => {
    const lab = await wholeLab(
      t,
      WHOLE.replace(
        '  web:\n',
        `  seed:
    image: IMAGE
    command: ['sh', '-c', 'echo ran >> /db/seeded']
    labels: { sh.kovo.one-shot: once }
    volumes: ['../data:/data:ro', 'db-data:/db']
    depends_on: [db]
  web:
`,
      ).replace("'./seed.sql:/seed.sql:ro']", "'./seed.sql:/seed.sql:ro', 'db-data:/db']") +
        'volumes: { db-data: }\n',
    )
    isReady(await lab.boot())
    const { args, override } = readLabRecord(lab.home, lab.project).restore
    const up = ['-f', '-', 'up', '-d', '--no-build']
    const old = await engine.compose([...args, ...up], { input: Buffer.from(override) })
    assert.equal(old.code, 0, old.stderr)
    assert.equal((await docker(['wait', lab.container('seed')])).stdout.trim(), '0')
    const look = async (service: string) => {
      const format = '{{.Id}} {{range .Mounts}}{{.Type}}:{{.Destination}} {{end}}'
      return (await docker(['inspect', '--format', format, lab.container(service)])).stdout
    }
    const all = () => Promise.all(['db', 'seed', 'web'].map(look))
    const before = await all()
    assert.match(before[1], /bind:\/data/)
    assert.equal((await lab.live()).kind, 'down')
    isReady(await lab.restore())
    assert.deepEqual(await lab.live(), { kind: 'live' })
    const after = await all()
    assert.notEqual(after[0], before[0], 'db is mounted anew')
    assert.equal(after[1], before[1], 'the seed stays as it ended')
    isReady(await lab.restore())
    assert.deepEqual(await all(), after, 'the second restore makes no container anew')
    assert.deepEqual(await lab.live(), { kind: 'live' })
  },
)

/**
 * Another program that does `once(n)` in the app's folder over and over, until `stop`, which waits for the end of a turn. It counts
 * its turns, so a test can tell that it was at work.
 */
function allTheTime(t: TestContext, repo: string, once: string) {
  const script = `const fs = process.getBuiltinModule('node:fs')
    let on = true
    process.stdin.on('end', () => (on = false)).resume()
    const write = (path, text) => {
      fs.mkdirSync(process.getBuiltinModule('node:path').dirname(path), { recursive: true })
      fs.writeFileSync(path, text)
    }
    const turn = n => {
      if (!on) return console.log(n)
      ${once}
      setTimeout(turn, 1, n + 1)
    }
    turn(0)`
  const program = execFileAsync(process.execPath, ['-e', script], { cwd: repo })
  t.after(() => program.child.kill())
  return async () => {
    program.child.stdin?.end()
    const { stdout } = await program
    assert.ok(Number(stdout) > 10, `it was not at work: ${stdout}`)
  }
}
/** An editor that saves by renaming, a dev server that writes logs, and an install of packages, in these folders. */
const saves = (...folders: string[]) => `
  write('logs/dev.log', 'line ' + n)
  fs.renameSync('logs/dev.log', 'logs/' + (n % 3) + '.log')
  fs.rmSync('node_modules', { recursive: true, force: true })
  write('node_modules/package-' + n + '/index.js', '')
  for (const folder of ${JSON.stringify(folders)}) {
    write(folder + 'page.js.tmp', 'page ' + n)
    fs.renameSync(folder + 'page.js.tmp', folder + 'page.js')
    write(folder + '4913', '')
    fs.rmSync(folder + '4913')
  }`

test('a whole lab: it stays up and keeps its data while the app is worked on', it, async t => {
  const lab = await wholeLab(
    t,
    `services:
  db:
    ${RUN}
    command: ['sleep', '600']
    volumes: ['../data/in:/in', 'db-data:/db']
  once:
    image: IMAGE
    command: ['sh', '-c', 'echo ran >> /db/once']
    labels: { sh.kovo.one-shot: once }
    volumes: ['db-data:/db']
    depends_on: [db]
  fill:
    image: IMAGE
    command: ['sh', '-c', 'echo ran >> /db/fill']
    volumes: ['db-data:/db']
    depends_on: [db]
  web:
    ${RUN}
    command: ['node', '-e', 'const fs = require("fs"); setInterval(() => fs.appendFileSync("/data/web.log", "line"), 5); require("http").createServer((q, a) => a.end("ok")).listen(3000)']
    expose: ['3000']
    env_file: ../conf/app.env
    volumes: ['../data:/data']
    depends_on: { fill: { condition: service_completed_successfully } }
volumes: { db-data: }
`,
    { 'data/in/a': '', 'conf/app.env': 'A=1\n', '.kovo/lab.json': '{}' },
  )
  const ids = () =>
    Promise.all(
      ['db', 'once', 'fill', 'web'].map(
        async name =>
          (await docker(['inspect', '--format', '{{.Id}}', lab.container(name)])).stdout,
      ),
    )
  const ran = async (seed: string) =>
    (await docker(['exec', lab.container('db'), 'cat', `/db/${seed}`])).stdout.split('ran').length -
    1
  const isUp = async (what: string) => {
    assert.deepEqual(await lab.live(), { kind: 'live' }, what)
    const states = await lab.states()
    assert.deepEqual([states.get('db'), states.get('web')], ['running', 'running'], what)
  }
  const stop = allTheTime(t, lab.repo, saves('', 'conf/', '.kovo/', 'src/', 'data/', 'data/in/'))
  try {
    isReady(await lab.boot())
    await isUp('after the first start')
    const made = await ids()
    assert.deepEqual([await ran('once'), await ran('fill')], [1, 1])
    isReady(await lab.boot())
    await isUp('after another boot')
    assert.deepEqual([await ran('once'), await ran('fill')], [1, 2], 'a boot runs `fill` again')
    await docker(['restart', '-t', '0', lab.container('db'), lab.container('web')])
    isReady(await lab.restore())
    await isUp('after a restart by the engine')
    await docker(['kill', lab.container('db'), lab.container('web')])
    isReady(await lab.restore())
    await isUp('after a restart of the computer')
    assert.deepEqual([await ran('once'), await ran('fill')], [1, 2], 'no seed ran again')
    assert.deepEqual(await ids(), made, 'no container was made anew')
  } finally {
    await stop()
  }
})

test('a whole lab: an exchanged folder is refused while the app is worked on', it, async t => {
  const lab = await wholeLab(t)
  const stop = allTheTime(t, lab.repo, saves('', '.kovo/', 'src/'))
  const isRefused = async (result: any, what: string) => {
    assert.equal(result.kind, 'failed', what)
    assert.match(result.hint, /beside|outside/, what)
    assert.deepEqual(running(await lab.states()), [], `${what}: ${result.hint}`)
    if ((await lab.states()).has('db')) await lab.seesNothing()
  }
  try {
    const data = join(lab.repo, 'data')
    renameSync(data, join(lab.repo, 'old'))
    symlinkSync(lab.beside, data)
    await isRefused(await lab.boot(), 'the first start')
    rmSync(data)
    renameSync(join(lab.repo, 'old'), data)
    for (const [what, start] of [
      ['a restore', lab.restore],
      ['a boot', lab.boot],
    ] as const) {
      isReady(await lab.boot())
      await lab.relinkAll(false)
      await docker(['restart', '-t', '0', lab.container('db')])
      await pause(1500)
      await lab.seesNothing()
      assert.notEqual((await lab.states()).get('db'), 'running', 'a restart by the engine')
      await isRefused(await start(), what)
      lab.putBack()
      isReady(await start())
    }
  } finally {
    await stop()
  }
})

test(
  'a whole lab: a folder that is exchanged all the time never leads out of the app',
  it,
  async t => {
    const lab = await wholeLab(t)
    isReady(await lab.boot())
    const save = allTheTime(t, lab.repo, saves('', '.kovo/', 'src/'))
    // As a service that writes to the app's folder can do it.
    const swap = allTheTime(
      t,
      lab.repo,
      `fs.renameSync('data', 'old')
     fs.symlinkSync(${JSON.stringify(lab.beside)}, 'data')
     fs.rmSync('data')
     fs.renameSync('old', 'data')`,
    )
    try {
      for (const start of [lab.boot, lab.restore, lab.boot, lab.restore]) {
        // Ready or refused, as it happens. A folder that goes while Kovo looks at it ends the start, and nothing starts then.
        await start().catch((error: any) =>
          assert.match(String(error.code), /^(ENOENT|EINVAL)$/, error.stack),
        )
        await lab.seesNothing()
        await docker(['restart', '-t', '0', lab.container('db')])
        await lab.seesNothing()
      }
    } finally {
      await swap()
      await save()
    }
    isReady(await lab.restore())
    await lab.seesNothing()
  },
)

/** What Compose reads itself: the lab file, more files of the app, and how the refusal names it (null: it is read). */
const READS: Record<string, [string, Record<string, string>, RegExp | null]> = {
  'an env file beside the app': [
    `services: { web: { image: a, env_file: ['BESIDE/marker.env'] } }`,
    {},
    /\(services\.web\.env_file\)/,
  ],
  'an env file that is not needed, by a longer way': [
    `services: { web: { image: a, env_file: [{ path: ../src/../../beside/marker.env, required: false }] } }`,
    {},
    /\(services\.web\.env_file\)/,
  ],
  'an env file through a variable': [
    `services: { web: { image: a, env_file: '\${WHERE}/marker.env' } }`,
    { '.env': 'WHERE=../../beside\n' },
    /\(services\.web\.env_file\)/,
  ],
  'a key written in another way': [
    `services: { web: { image: a, "env\\u005ffile": ../../beside/marker.env } }`,
    {},
    /\(services\.web\.env_file\)/,
  ],
  'an included file beside the app': [
    `include: [../../beside/more.yml]\nservices: {}`,
    {},
    /\(include\)/,
  ],
  'an env file that an included file names': [
    `include: [{ path: more/lab.yml, project_directory: .. }]\nservices: {}`,
    { '.kovo/more/lab.yml': 'services: { web: { image: a, env_file: ../beside/marker.env } }' },
    /more\/lab\.yml.*\(services\.web\.env_file\)/,
  ],
  'the own env file of an included file': [
    `include: [{ path: more/lab.yml, env_file: ../../beside/marker.env }]\nservices: {}`,
    { '.kovo/more/lab.yml': 'services: { web: { image: a } }' },
    /\(include\)/,
  ],
  'a service of a file beside the app': [
    `services: { web: { extends: { file: ../../beside/more.yml, service: web } } }`,
    {},
    /\(services\.web\.extends\)/,
  ],
  'an address': [
    `include: ['https://git.example/a/b.git']\nservices: {}`,
    {},
    /not a path in the app/,
  ],
  'files of the app, in every way': [
    `---
include: [{ path: [more/lab.yml], project_directory: .. }]
services:
  web: { extends: { file: ../base/web.yml, service: base }, env_file: [.env, { path: gone.env, required: false }] }
`,
    {
      '.kovo/.env': 'OWN=1\n',
      '.kovo/more/lab.yml': 'services: { more: { image: a, env_file: "${CONF}/app.env" } }',
      'conf/app.env': 'INCLUDED=1\n',
      '.env': 'CONF=conf\n',
      'base/web.yml': 'services: { base: { image: a, env_file: near.env } }',
      'base/near.env': 'EXTENDED=1\n',
    },
    null,
  ],
}
for (const [what, [labFile, files, named]] of Object.entries(READS))
  test(`what Compose reads itself is a file of the app: ${what}`, it, async t => {
    const lab = appLab(t, labFile, files)
    writeFileSync(
      join(lab.beside, 'more.yml'),
      'services: { web: { image: a, env_file: marker.env } }',
    )
    const read = await lab.check()
    if (named !== null) {
      assert.equal(read.kind, 'refused')
      assert.match(read.hint, named)
      return
    }
    assert.equal(read.kind, 'allowed', read.hint)
    const { web, more } = read.model.services
    assert.deepEqual(web.environment, { EXTENDED: '1', OWN: '1' })
    assert.deepEqual(more.environment, { INCLUDED: '1' })
  })

const utf16 = (text: string) => Buffer.from(`\uFEFF${text}`, 'utf16le')
const INCLUDING =
  'include: [../more/lab.yml]\nservices: { web: { image: a, env_file: ../app.env } }\n'
const INCLUDED = 'services: { more: { image: b, environment: { FROM: more } } }\n'
/** The files of a lab, what Compose itself makes of them, and which one Kovo refuses (null: none). */
const TEXTS: Record<string, [Record<string, string | Buffer>, 'reads' | 'fails', string | null]> = {
  'UTF-8': [{}, 'reads', null],
  'UTF-8 with a byte-order mark': [
    {
      [SHOWN]: `\uFEFF${INCLUDING}`,
      'more/lab.yml': `\uFEFF${INCLUDED}`,
      'app.env': '\uFEFFMARK=1\n',
      '.env': '\uFEFFA=1\n',
    },
    'reads',
    null,
  ],
  'a lab file in UTF-16': [{ [SHOWN]: utf16(INCLUDING) }, 'reads', SHOWN],
  'a lab file in UTF-16 with the other byte order': [
    { [SHOWN]: utf16(INCLUDING).swap16() },
    'reads',
    SHOWN,
  ],
  'an included file in UTF-16': [{ 'more/lab.yml': utf16(INCLUDED) }, 'reads', 'more/lab.yml'],
  'the env file of a service in UTF-16': [{ 'app.env': utf16('MARK=1\n') }, 'fails', 'app.env'],
  'the env file of the lab in UTF-16': [{ '.env': utf16('A=1\n') }, 'fails', '.env'],
}
for (const [what, [files, itself, refused]] of Object.entries(TEXTS))
  test(`lab files must be UTF-8: ${what}`, it, async t => {
    const lab = appLab(t, INCLUDING, {
      ...{ 'more/lab.yml': INCLUDED, 'app.env': 'MARK=1\n', '.env': 'A=1\n' },
    })
    for (const [rel, text] of Object.entries(files)) lab.write(rel, text)
    const compose = await engine.compose([...lab.args, 'config', '--format', 'json'])
    assert.equal(compose.code === 0, itself === 'reads', compose.stderr)
    const expected = { web: { MARK: '1' }, more: { FROM: 'more' } }
    const environments = (model: any) =>
      Object.fromEntries(Object.entries(model.services).map(([k, v]: any) => [k, v.environment]))
    if (itself === 'reads') assert.deepEqual(environments(JSON.parse(compose.stdout)), expected)
    const read = await lab.check()
    if (refused === null) {
      assert.equal(read.kind, 'allowed', read.hint)
      assert.deepEqual(environments(read.model), expected)
      return
    }
    assert.equal(read.kind, 'refused')
    assert.ok(read.hint.includes(`: ${refused}: The file is not saved as UTF-8`), read.hint)
  })

for (const [reads, named] of [
  ['the app', 'relative'],
  ['a copy', 'relative'],
  ['the app', 'absolute'],
] as const)
  test(
    `Compose gets the files that Kovo judged while the app is worked on: ${reads}, by ${named} paths`,
    it,
    async t => {
      const labFile = `include: [{ path: ../more/lab.yml, project_directory: .. }]
services:
  web:
    image: a
    build: ../src
    env_file: ../conf/app.env
    environment: { OWN: '\${OWN}' }
    volumes: ['../data:/data', '..:/app']
`
      const files = {
        '.kovo/.env': 'OWN=1\n',
        'more/lab.yml': 'services: { more: { image: b, env_file: conf/app.env } }',
        'conf/app.env': 'MARK=a$$b\n',
      }
      const lab = appLab(t, labFile, files, reads)
      const { bound, onDownload, root, repo, home } = lab
      if (named === 'absolute') {
        const more = `services: { more: { image: b, env_file: ${repo}/conf/app.env } }`
        const extended = `{ image: c, extends: { file: ${repo}/conf/base.yml, service: base } }`
        lab.write(SHOWN, `${labFile.replaceAll('../', `${repo}/`)}  extended: ${extended}\n`)
        lab.write('more/lab.yml', more)
        const base = "services: { base: { environment: { IN: '${HERE}/x:${HERE}/y' } } }"
        lab.write('conf/base.yml', base)
        cpSync(join(repo, 'conf/base.yml'), join(lab.beside, 'base.yml'))
        lab.write('.kovo/.env', `OWN=1\nHERE=${repo}\n`)
      }
      const exchanged = { on: false, seen: 0 }
      /** While Compose reads the app, its folder `conf` is another one. Then it is back, and a file is saved in it. */
      const compose = async (args: string[], options?: Options) => {
        if (!exchanged.on) return engine.compose(args, options)
        const [conf, old] = [join(root, 'conf'), join(root, 'old')]
        renameSync(conf, old)
        symlinkSync(lab.beside, conf)
        const read = await engine.compose(args, options)
        if (read.stdout.includes(MARKER)) exchanged.seen += 1
        rmSync(conf)
        renameSync(old, conf)
        writeFileSync(join(conf, 'page.js'), '')
        return read
      }
      writeFileSync(join(lab.beside, 'app.env'), `MARK=${MARKER}\n`)
      const read = () =>
        readLabFile(
          { ...engine, compose },
          { home, bound, root, composeFile: SHOWN, onDownload, namesFor: () => ({}) },
        )
      const quiet = await read()
      exchanged.on = true
      const busy = await read()
      assert.deepEqual([quiet.kind, busy.kind], ['read', 'read'], busy.hint)
      assert.equal(exchanged.seen, 1, 'Compose read the other folder once')
      assert.deepEqual(JSON.parse(busy.normalized.stdout), JSON.parse(quiet.normalized.stdout))
      assert.equal(repo === root, reads === 'the app')
    },
  )

test('the files are judged in a copy of the app as well', it, async t => {
  const lab = appLab(t, 'services: {}', { '.kovo/.env': 'A=1\n' })
  const copy = join(dirname(lab.repo), 'copy')
  const inCopy = (rel: string) => join(copy, rel)
  mkdirSync(inCopy('.kovo'), { recursive: true })
  const text = readFileSync(join(lab.repo, SHOWN), 'utf8')
  writeFileSync(inCopy(SHOWN), text)
  writeFileSync(inCopy('.kovo/.env'), 'A=1\n')
  const { createHash } = await import('node:crypto')
  const sha256 = createHash('sha256').update(text).digest('hex')
  const [labFile, env] = [join(lab.repo, SHOWN), join(lab.repo, '.kovo/.env')]
  const files = { reads: [labFile, env, join(lab.repo, 'gone.env')], texts: { [labFile]: sha256 } }
  const judge = () => judgeCopiedReads(engine, { repo: lab.repo, root: copy, files })
  const before = await judge()
  assert.equal(before.kind, 'judged', before.reason)
  assert.equal((await judge()).stamp, before.stamp)
  writeFileSync(inCopy('.kovo/page.js'), '')
  mkdirSync(inCopy('.kovo/logs'))
  assert.equal((await judge()).stamp, before.stamp, 'other files may come and go')
  writeFileSync(inCopy('.kovo/.env'), 'A=2\n')
  const changed = await judge()
  assert.equal(changed.kind, 'judged', 'a lab may write its own env file')
  assert.notEqual(changed.stamp, before.stamp)
  rmSync(inCopy('.kovo/.env'))
  symlinkSync(join(lab.beside, 'marker.env'), inCopy('.kovo/.env'))
  assert.deepEqual([(await judge()).kind, (await judge()).where], ['refused', '.kovo/.env'])
  rmSync(inCopy('.kovo/.env'))
  writeFileSync(inCopy(SHOWN), 'services: { other: { image: a } }')
  assert.deepEqual([(await judge()).kind, (await judge()).where], ['refused', SHOWN])
})

const GUIDE = resolve(import.meta.dirname, '..', 'docs', 'llms-install')
test('the files that the lab files of the guide name are read', it, async t => {
  let labs = 0
  for (const page of readdirSync(GUIDE).filter(name => name.endsWith('.md'))) {
    const text = readFileSync(join(GUIDE, page), 'utf8')
    for (const [, block = ''] of text.matchAll(/^```ya?ml\n([\s\S]*?)^```/gm)) {
      const parsed = yaml.load(block) as { services?: Record<string, unknown> } | null
      if (typeof parsed?.services !== 'object') continue
      labs += 1
      const files = { Dockerfile: 'FROM scratch\n', '.kovo/.env': 'A=1\n' }
      const lab = appLab(t, block.replaceAll('IMAGE', 'image'), files)
      const { bound, onDownload, repo: root } = lab
      const read = await readLabFile(engine, {
        home: lab.home,
        bound,
        root,
        composeFile: SHOWN,
        onDownload,
        namesFor: () => ({}),
      })
      assert.equal(read.kind, 'read', `${page}: ${read.hint}`)
    }
  }
  assert.ok(labs > 0)
})
