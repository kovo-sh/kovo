/**
 * A resting nested lab starts only through Kovo, on a real engine and with the boot, the stop and the restore that the commands use:
 *
 * - while the other lab runs, and after that, `docker start` and `docker compose start` run nothing of the resting lab, whatever network
 *   a service has; that holds for the inner one and for the one around it, after `kovo lab stop` and after `kovo down`;
 * - its next start through Kovo has the same containers, rows, accounts, anonymous volume and files of the container's own;
 * - `kovo lab down` removes it like any other lab.
 *
 * Runs only under `KOVO_REQUIRE_DOCKER_TESTS=1`, and then fails when there is no engine. `DOCKER_HOST` chooses the engine. The
 * containers run on the image of Kovo's own lab helpers.
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import test, { type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { pathToFileURL } from 'node:url'
import { promisify } from 'node:util'
import { strangerOwned } from './helpers/owner-labels.ts'

const SRC = resolve(import.meta.dirname, '..', 'packages', 'cli', 'src')
const cli = (file: string) => import(pathToFileURL(join(SRC, file)).href)
const { labBoot, labDown, labProjectName }: any = await cli('lab-boot.mjs')
const { labRestore }: any = await cli('lab-restore.mjs')
const { labsToBringBack }: any = await cli('lab-folders.mjs')
const { isStartedByUp, planOf }: any = await cli('lab-now.mjs')
const { restLab, stopRunningLabs }: any = await cli('lab-stop.mjs')
const { GATE_IMAGE }: any = await cli('node-image.mjs')

const skip = process.env['KOVO_REQUIRE_DOCKER_TESTS'] !== '1' && 'set KOVO_REQUIRE_DOCKER_TESTS=1'
const SHOWN = '.kovo/lab.compose.yml'
type Res = { code: number; stdout: string; stderr: string }
type Options = { input?: Buffer; env?: Record<string, string> }

const execFileAsync = promisify(execFile)
/** One docker command run to its end, whatever its exit code. */
async function docker(args: string[], { input, env = {} }: Options = {}): Promise<Res> {
  const running = execFileAsync('docker', args, {
    maxBuffer: Infinity,
    env: { ...process.env, ...env },
  })
  running.child.stdin?.on('error', () => {}).end(input)
  return running.then(
    ({ stdout, stderr }) => ({ code: 0, stdout, stderr }),
    error => ({ code: Number(error.code) || 1, stdout: error.stdout, stderr: error.stderr }),
  )
}
async function ask(...args: string[]) {
  const res = await docker(args)
  assert.equal(res.code, 0, `docker ${args.slice(0, 3).join(' ')}: ${res.stderr}`)
  return res.stdout.trim()
}
const ofProject = (project: string) => ['--filter', `label=com.docker.compose.project=${project}`]

/** What stands in for Kovo's server and its `kovo-ext`: a container with a data volume, and three open ports. */
const EXT = `for (const port of [8080, 8081, 2525]) process.getBuiltinModule("node:net").createServer(s => s.destroy()).listen(port)`

/** Notes in the app's folder that it started. The first start leaves a file in the anonymous volume and one in the container itself. */
const START = `const fs = require('node:fs')
fs.appendFileSync('/app/starts', process.env.NAME + '\\n')
for (const dir of ['/anonymous', '/own'])
  if (!fs.existsSync(dir + '/kept')) { fs.mkdirSync(dir, { recursive: true }); fs.writeFileSync(dir + '/kept', String(Math.random())) }
`
/** Fails on a database that is filled already, as many a seed does. */
const SEED = `const { DatabaseSync } = require('node:sqlite')
const db = new DatabaseSync('/data/app.db')
db.exec("create table accounts (name text primary key); create table orders (id integer primary key, buyer text)")
for (const name of ['ada', 'bob']) { db.prepare('insert into accounts values (?)').run(name); db.prepare('insert into orders (buyer) values (?)').run(name) }
`
const WEB = `${START}require('node:http').createServer((_, a) => a.end('ok')).listen(3000)
`
const READ = `const fs = require('node:fs'), { DatabaseSync } = require('node:sqlite')
const db = new DatabaseSync('/data/app.db'), all = table => db.prepare('select * from ' + table).all()
console.log(JSON.stringify({ accounts: all('accounts'), orders: all('orders'), anonymous: fs.readFileSync('/anonymous/kept', 'utf8'), own: fs.readFileSync('/own/kept', 'utf8') }))
`
const service = (name: string, more: string) => `  ${name}:
    init: true
    image: ${GATE_IMAGE}
    environment: { NAME: ${name} }
${more}`
const INNER = `services:
${service(
  'seed',
  `    command: ['node', '/app/seed.cjs']
    volumes: ['..:/app', 'data:/data']
    labels: { sh.kovo.one-shot: once, sh.kovo.one-shot-data: data }
`,
)}${service(
  'web',
  `    command: ['node', '/app/web.cjs']
    expose: ['3000']
    volumes: ['..:/app', 'data:/data', '/anonymous']
    restart: unless-stopped
    depends_on: { seed: { condition: service_completed_successfully } }
`,
)}${service(
  'alone',
  `    command: ['node', '/app/idle.cjs']
    network_mode: none
    volumes: ['..:/app']
`,
)}${service(
  'beside',
  `    command: ['node', '/app/idle.cjs']
    network_mode: service:web
    volumes: ['..:/app']
`,
)}volumes: { data: {} }
`
const OUTER = `services:
${service(
  'web',
  `    command: ['node', '/app/web.cjs']
    expose: ['3000']
    volumes: ['..:/app']
`,
)}`
const FILES = {
  'web.cjs': WEB,
  'seed.cjs': SEED,
  'read.cjs': READ,
  'idle.cjs': `${START}setInterval(() => {}, 1000)\n`,
  '.kovo/lab.json': '{}',
}

/** A computer with a stand-in for Kovo's server, and the labs of the apps in `top`. */
async function computer(t: TestContext) {
  const top = mkdtempSync(join(tmpdir(), 'kovo-nested-by-hand-'))
  const home = join(top, 'home')
  mkdirSync(join(home, 'labs'), { recursive: true })
  const server = `kovo-nested-server-${randomBytes(4).toString('hex')}`
  const projects: string[] = []
  t.after(async () => {
    const list = async (project: string, ...listing: string[]) =>
      (await docker([...listing, ...ofProject(project)])).stdout.split(/\s+/).filter(Boolean)
    await docker(['rm', '-f', '-v', server])
    for (const project of projects) {
      const containers = await list(project, 'ps', '-aq')
      if (containers.length > 0) await docker(['rm', '-f', '-v', ...containers])
      for (const kind of ['volume', 'network'])
        for (const name of await list(project, kind, 'ls', '-q')) await docker([kind, 'rm', name])
    }
    await docker(['volume', 'rm', server])
    await docker(['rmi', server])
    // What the containers wrote may belong to another user.
    const inTop = ['--network', 'none', '-v', `${top}:/top`, '--entrypoint', 'sh', GATE_IMAGE]
    await docker(['run', '--rm', ...inTop, '-c', 'rm -rf /top/*'])
    rmSync(top, { recursive: true, force: true })
  })
  const image = `FROM ${GATE_IMAGE}\nRUN mkdir -p /app/scripts && echo '${EXT}' > /app/scripts/lab-ext.ts\n`
  const built = await docker(['build', '-t', server, '-'], { input: Buffer.from(image) })
  assert.equal(built.code, 0, built.stderr)
  const labels = [`com.docker.compose.project=${server}`, 'com.docker.compose.service=kovo']
  await ask(
    ...[
      'run',
      '-d',
      ...strangerOwned,
      '--init',
      '--name',
      server,
      ...labels.flatMap(label => ['--label', label]),
    ],
    ...['-e', 'KOVO_ALLOW_LOCAL_LAB=1', '-v', `${server}:/data`, server, 'sleep', '3600'],
  )
  const clock = { now: Date.now, sleep: (ms: number) => delay(ms) }
  const engine = {
    ...{ kovoProject: server, docker },
    compose: (args: string[], options?: Options) => docker(['compose', ...args], options),
    sandbox: {
      ...{ ...clock, homedir: join(top, 'user'), env: {}, err: () => {} },
      runner: async () => ({ code: 0, stdout: '', stderr: '' }),
    },
  }
  const answers: Record<string, unknown> = {
    createProject: { id: '00000000-0000-4000-8000-0000000000ec' },
    workspaceData: { projects: [], openRuns: [] },
    registerLabVendorRoutes: { hosts: [] },
    forgetLabSignIns: { sessions: 0 },
  }
  const app = (rel: string, labFile: string) => {
    const repo = join(top, rel)
    const project = labProjectName(repo)
    projects.push(project)
    for (const [file, text] of Object.entries({ ...FILES, [SHOWN]: labFile })) {
      mkdirSync(dirname(join(repo, file)), { recursive: true })
      writeFileSync(join(repo, file), text)
    }
    const ctx = { ...clock, cwd: repo, env: {}, platform: process.platform }
    const input = {
      ...{ repo, home, engine, composeFile: SHOWN, service: 'web', port: 3000 },
      ...{ knownProjectId: null, learnBuildHosts: false, force: false, onProgress: () => {} },
      labSource: async () => ({ kind: 'host', path: repo }),
      rpc: async (name: string) => answers[name] ?? {},
      enableLocalLab: async () => assert.fail('consent already given'),
      fetch,
    }
    const runner = async () => assert.fail('a plain folder never runs git')
    /** Every container of the lab by its service, Kovo's own ones too. */
    const containers = async () => {
      const format = '{{.Label "com.docker.compose.service"}} {{.ID}} {{.State}}'
      const listed = await ask('ps', '-a', '--no-trunc', ...ofProject(project), '--format', format)
      const rows = listed.split('\n').filter(Boolean).sort()
      return rows.map(row => row.split(' ') as [name: string, id: string, state: string])
    }
    return {
      ...{ repo, project, containers },
      boot: () => labBoot({ ...ctx, runner }, input),
      restore: () => labRestore({ ...ctx, runner }, input),
      stop: async () => {
        const stopped = await restLab(clock, engine, home, project, { stopped: 'by the test' })
        assert.deepEqual(stopped, { kind: 'stopped' })
      },
      /** `kovo down`, after which the next start of Kovo restores the lab. */
      kovoDown: async () => {
        const down = await stopRunningLabs(clock, engine, home, false)
        assert.deepEqual(down, {
          kind: 'done',
          labs: [{ name: repo, repo, stop: { kind: 'stopped' } }],
        })
        assert.ok(isStartedByUp(planOf({ ...clock, platform: 'linux' }, home, repo)))
        assert.deepEqual(labsToBringBack(home), [{ project, repo }])
      },
      down: () => labDown(engine, home, project, 'keep'),
      ids: async () => (await containers()).map(([name, id]) => `${name} ${id}`),
      starts: () => {
        const file = join(repo, 'starts')
        return existsSync(file) ? readFileSync(file, 'utf8').trim().split('\n').sort() : []
      },
      data: async () =>
        JSON.parse(await ask('exec', `${project}-web-1`, 'node', '/app/read.cjs')) as {
          accounts: unknown[]
          orders: unknown[]
        },
    }
  }
  return { app }
}
const isReady = (result: any) => assert.equal(result.kind, 'ready', result.hint ?? result.reason)

test('a resting nested lab starts only through Kovo, with all its data', { skip }, async t => {
  const pc = await computer(t)
  const [outer, inner] = [pc.app('shop', OUTER), pc.app('shop/api', INNER)]
  isReady(await inner.boot())
  const [ids, data] = [await inner.ids(), await inner.data()]
  assert.deepEqual([data.accounts.length, data.orders.length], [2, 2])
  /** Every container of the resting lab, by hand: one by one, and the whole project. */
  const isHeld = async (lab = inner) => {
    const before = lab.starts()
    assert.notEqual((await docker(['compose', '-p', lab.project, 'start'])).code, 0)
    for (const [name, id] of await lab.containers()) {
      const started = await docker(['start', id])
      assert.notEqual(started.code, 0, `${name} started`)
      const shares = name === 'beside'
      assert.match(started.stderr, shares ? /non running container/ : /Memoryswap limit/)
    }
    const states = (await lab.containers()).map(([, , state]) => state)
    assert.deepEqual([...new Set(states)], ['exited'])
    assert.deepEqual(lab.starts(), before)
  }
  for (const start of ['restore', 'boot'] as const) {
    await (start === 'restore' ? inner.kovoDown() : inner.stop())
    isReady(await outer.boot())
    await isHeld()
    await outer.stop()
    await isHeld()
    isReady(await inner[start]())
    await isHeld(outer)
    assert.deepEqual(await inner.data(), data, `after a ${start}`)
    assert.deepEqual(await inner.ids(), ids, `after a ${start}`)
    t.diagnostic(`${ids.length} containers held, and back after a ${start}`)
  }
  await inner.stop()
  isReady(await outer.boot())
  const down = await inner.down()
  assert.equal(down.kind, 'down', JSON.stringify(down))
  assert.deepEqual(await inner.containers(), [])
})
