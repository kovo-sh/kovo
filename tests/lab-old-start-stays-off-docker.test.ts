/**
 * A lab without a record of its last start, on a real engine and with the stop, the restore and the boot that the commands use, and rows in
 * a volume:
 *
 * - what Kovo brings back by itself starts no container of it, and its rows stay as they are, also when its path is a link now or it lies
 *   in the folder of another lab;
 * - setup does not boot a lab without any record while Docker has a volume of it;
 * - a start that somebody asks for runs it as the same project with the same rows, and from then on Kovo brings it back.
 *
 * Runs only under `KOVO_REQUIRE_DOCKER_TESTS=1`, and then fails when there is no engine. `DOCKER_HOST` chooses the engine. The
 * containers run on the image of Kovo's own lab helpers.
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  symlinkSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test, { type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { pathToFileURL } from 'node:url'
import { promisify } from 'node:util'
import { strangerOwned } from './helpers/owner-labels.ts'

const SRC = resolve(import.meta.dirname, '..', 'packages', 'cli', 'src')
const cli = (file: string) => import(pathToFileURL(join(SRC, file)).href)
const { labBoot, labProjectName }: any = await cli('lab-boot.mjs')
const { yesTo }: any = await cli('lab-folders.mjs')
const { labDown }: any = await cli('lab-down.mjs')
const { labRestore }: any = await cli('lab-restore.mjs')
const { isStartedByUp, planOf }: any = await cli('lab-now.mjs')
const { stopRunningLabs }: any = await cli('lab-stop.mjs')
const { startStoppedLabs }: any = await cli('setup-jobs.mjs')
const { setupLabTask }: any = await cli('setup-revival.mjs')
const { initialSetupState }: any = await cli('setup-state.mjs')
const { GATE_IMAGE }: any = await cli('node-image.mjs')

const skip = process.env['KOVO_REQUIRE_DOCKER_TESTS'] !== '1' && 'set KOVO_REQUIRE_DOCKER_TESTS=1'
const SHOWN = '.kovo/lab.compose.yml'
type Options = { input?: Buffer; env?: Record<string, string> }

const execFileAsync = promisify(execFile)
/** One docker command run to its end, whatever its exit code. */
async function docker(args: string[], { input, env = {} }: Options = {}) {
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
async function ask(...args: string[]): Promise<string> {
  const res = await docker(args)
  assert.equal(res.code, 0, `docker ${args.slice(0, 3).join(' ')}: ${res.stderr}`)
  return res.stdout.trim()
}
const ofProject = (project: string) => ['--filter', `label=com.docker.compose.project=${project}`]

/** What stands in for Kovo's server and its `kovo-ext`: a container with a data volume, and three open ports. */
const EXT = `for (const port of [8080, 8081, 2525]) process.getBuiltinModule("node:net").createServer(s => s.destroy()).listen(port)`

/** Each start of an app leaves a row with its name in the lab's volume. */
const web = (name: string) => `const { DatabaseSync } = require('node:sqlite')
const db = new DatabaseSync('/data/app.db')
db.exec('create table if not exists starts (app text)')
db.prepare('insert into starts values (?)').run('${name}')
db.close()
require('node:http').createServer((_, a) => a.end('${name}')).listen(3000)
`
const READ = `const { DatabaseSync } = require('node:sqlite')
console.log(JSON.stringify(new DatabaseSync('/data/app.db').prepare('select app from starts').all().map(row => row.app)))`
const LAB = `services:
  web:
    init: true
    image: ${GATE_IMAGE}
    command: ['node', '/app/web.cjs']
    expose: ['3000']
    volumes: ['..:/app', 'data:/data']
volumes: { data: {} }
`

function writeApp(repo: string, name: string) {
  mkdirSync(join(repo, '.kovo'), { recursive: true })
  for (const [file, text] of Object.entries({
    'web.cjs': web(name),
    [SHOWN]: LAB,
    '.kovo/lab.json': '{}',
  })) {
    writeFileSync(join(repo, file), text)
    // From before setup began: setup leaves a lab alone whose files changed since.
    utimesSync(join(repo, file), 1, 1)
  }
}

/** A computer with a stand-in for Kovo's server, and the labs of the apps in `top`. */
async function computer(t: TestContext) {
  const top = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-old-start-')))
  const home = join(top, 'home')
  const projects: string[] = []
  const server = `kovo-old-start-server-${randomBytes(4).toString('hex')}`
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
  mkdirSync(join(home, 'labs'), { recursive: true })
  writeApp(join(top, 'other'), 'other')
  const image = `FROM ${GATE_IMAGE}\nRUN mkdir -p /app/scripts && echo '${EXT}' > /app/scripts/lab-ext.ts\n`
  const built = await docker(['build', '-t', server, '-'], { input: Buffer.from(image) })
  assert.equal(built.code, 0, built.stderr)
  const labels = [`com.docker.compose.project=${server}`, 'com.docker.compose.service=kovo']
  await ask(
    ...['run', '-d', ...strangerOwned, '--init', '--name', server],
    ...labels.flatMap(label => ['--label', label]),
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
  const runner = async () => assert.fail('a plain folder never runs git')
  const ctx = { ...clock, cwd: top, env: {}, platform: process.platform, runner }
  const inputOf = (repo: string) => ({
    ...{ repo, home, engine, composeFile: SHOWN, service: 'web', port: 3000 },
    ...{ knownProjectId: null, learnBuildHosts: false, force: false, onProgress: () => {} },
    labSource: async () => ({ kind: 'host', path: repo }),
    rpc: async (name: string) => answers[name] ?? {},
    enableLocalLab: async () => assert.fail('consent already given'),
    fetch,
  })
  const app = (rel: string) => {
    const repo = join(top, rel)
    const project: string = labProjectName(repo)
    projects.push(project)
    writeApp(repo, rel)
    const started = join(home, 'labs', `${project}.started-in`)
    return {
      repo,
      boot: () => labBoot(ctx, inputOf(repo)),
      /** `kovo lab boot --same-app`, after the user's yes. */
      bootSameApp: () => labBoot(ctx, { ...inputOf(repo), sameApp: yesTo(repo) }),
      restore: () => labRestore(ctx, inputOf(repo)),
      recordedPlace: () =>
        existsSync(started) ? JSON.parse(readFileSync(started, 'utf8')).real : null,
      forgetStart: () => rmSync(started),
      /** What is left of a start that ended early: its volume, and no record. */
      leaveVolume: async () => {
        await ask('rm', '-f', ...(await ask('ps', '-aq', ...ofProject(project))).split('\n'))
        for (const file of [started, join(home, 'labs', `${project}.json`)]) rmSync(file)
      },
      /** What setup's lab step starts. */
      setupTask: () => {
        const state = { ...initialSetupState(Date.now()), app: { kind: 'repo', path: repo } }
        return setupLabTask(ctx, home, state, repo, { labEngine: () => engine })
      },
      remove: () => labDown(engine, home, project, 'keep'),
      isMarked: () => existsSync(join(home, 'labs', `${project}.stopped-by-down`)),
      running: () => ask('ps', '-q', ...ofProject(project)),
      containers: async () => (await ask('ps', '-aq', ...ofProject(project))).split('\n').sort(),
      /** The volume of the lab, and the rows in it. */
      data: async () => {
        const volume = await ask('volume', 'ls', '-q', ...ofProject(project))
        const at = ['--network', 'none', '-v', `${volume}:/data`, GATE_IMAGE]
        return { volume, rows: JSON.parse(await ask('run', '--rm', ...at, 'node', '-e', READ)) }
      },
    }
  }
  return {
    ...{ top, app },
    /** What `kovo down` does with the labs of this Kovo. */
    down: async (repo: string, returns: boolean) => {
      const { labs } = await stopRunningLabs(ctx, engine, home, false)
      assert.deepEqual(labs, [{ name: repo, repo, stop: { kind: 'stopped' } }])
      assert.equal(isStartedByUp(planOf(ctx, home, repo)), returns)
    },
    /** What `kovo up` and setup do with them: the restores that they start run to their end here. */
    bringBack: async () => {
      const results: any[] = []
      const spawnJob =
        () =>
        async (_home: string, _name: string, { repo }: { repo: string }) => {
          results.push(await labRestore(ctx, inputOf(repo)))
          return process.pid
        }
      const { off } = await startStoppedLabs(ctx, home, { spawnJob, labEngine: () => engine }, null)
      return { results, off: off.map(({ repo }: { repo: string }) => repo) }
    },
  }
}
const isReady = (result: any) =>
  assert.equal(result.kind, 'ready', result.hint ?? result.reason ?? JSON.stringify(result))

test(
  'a lab without a start record waits for a typed boot, and then comes back by itself with the same rows',
  { skip },
  async t => {
    const pc = await computer(t)
    const shop = pc.app('shop')
    isReady(await shop.boot())
    shop.forgetStart()
    await pc.down(shop.repo, false)
    const { volume, rows } = await shop.data()
    assert.deepEqual(rows, ['shop'])

    assert.deepEqual(await pc.bringBack(), { results: [], off: [shop.repo] })
    // Also a restore that has begun already.
    const refused = await shop.restore()
    assert.equal(refused.kind, 'failed')
    assert.match(
      refused.hint,
      /Kovo does not know whether the lab of \S+ still belongs to the folder/,
    )
    assert.deepEqual(
      [await shop.running(), await shop.data(), shop.isMarked(), shop.recordedPlace()],
      ['', { volume, rows }, true, null],
    )

    isReady(await shop.bootSameApp())
    assert.deepEqual(await shop.data(), { volume, rows: ['shop', 'shop'] })
    assert.equal(shop.recordedPlace(), shop.repo)
    await pc.down(shop.repo, true)
    const back = await pc.bringBack()
    assert.deepEqual([back.results.length, back.off], [1, []])
    isReady(back.results[0])
    assert.notEqual(await shop.running(), '')
    assert.deepEqual(await shop.data(), { volume, rows: ['shop', 'shop', 'shop'] })
  },
)

test(
  'of two nested labs without start records none starts by itself, with a link in place of the inner folder',
  { skip },
  async t => {
    const pc = await computer(t)
    const [outer, inner] = [pc.app('shop'), pc.app('shop/api')]
    // One after the other: Kovo runs one of the two at a time.
    for (const lab of [inner, outer]) {
      isReady(await lab.boot())
      await pc.down(lab.repo, true)
    }
    for (const lab of [inner, outer]) lab.forgetStart()
    const before = [await outer.data(), await inner.data()]
    const containers = [await outer.containers(), await inner.containers()]
    renameSync(inner.repo, `${inner.repo}-before`)
    symlinkSync(join(pc.top, 'other'), inner.repo)

    const { results, off } = await pc.bringBack()
    assert.deepEqual([results, new Set(off)], [[], new Set([outer.repo, inner.repo])])
    const refused = await inner.restore()
    assert.equal(refused.kind, 'failed')
    assert.ok(
      refused.hint.includes(`${inner.repo} is a link to ${join(pc.top, 'other')}`),
      refused.hint,
    )
    for (const [i, lab] of [outer, inner].entries()) {
      assert.deepEqual([await lab.running(), lab.isMarked(), lab.recordedPlace()], ['', true, null])
      assert.deepEqual(await lab.data(), before[i])
      assert.deepEqual(await lab.containers(), containers[i])
    }
  },
)

test(
  'setup leaves a lab without any record off while its volume is there, and a typed boot starts it with the same rows',
  { skip },
  async t => {
    const pc = await computer(t)
    const shop = pc.app('shop')
    assert.equal((await shop.setupTask()).kind, 'lab_boot')
    isReady(await shop.boot())
    await shop.leaveVolume()
    const { volume, rows } = await shop.data()
    assert.deepEqual(rows, ['shop'])

    const held = await shop.setupTask()
    assert.deepEqual(
      [held.kind, held.repo, held.off.kind, held.off.now],
      ['stopped', shop.repo, 'unfinished', shop.repo],
    )
    const refused = await shop.restore()
    assert.equal(refused.kind, 'failed')
    assert.match(
      refused.hint,
      /Kovo does not know whether the lab of \S+ still belongs to the folder/,
    )
    assert.deepEqual(
      [await shop.containers(), await shop.data(), shop.recordedPlace()],
      [[''], { volume, rows }, null],
    )

    isReady(await shop.boot())
    assert.deepEqual(await shop.data(), { volume, rows: ['shop', 'shop'] })
    assert.equal(shop.recordedPlace(), shop.repo)

    assert.equal((await shop.remove()).kind, 'down')
    assert.equal((await shop.setupTask()).kind, 'lab_boot')
  },
)

test(
  'a first boot through a link goes on, and one that finds the volume of an earlier start waits for the yes',
  { skip },
  async t => {
    const pc = await computer(t)
    mkdirSync(join(pc.top, 'disk'))
    symlinkSync(join(pc.top, 'disk'), join(pc.top, 'shop'))
    const shop = pc.app('shop')
    isReady(await shop.boot())
    assert.equal(shop.recordedPlace(), join(pc.top, 'disk'))
    await shop.leaveVolume()
    const before = await shop.data()

    await assert.rejects(shop.boot(), /whether the lab of \S+shop still belongs to the folder/)
    assert.deepEqual(
      [await shop.containers(), await shop.data(), shop.recordedPlace()],
      [[''], before, null],
    )

    isReady(await shop.bootSameApp())
    assert.deepEqual(await shop.data(), { ...before, rows: ['shop', 'shop'] })
    assert.equal(shop.recordedPlace(), join(pc.top, 'disk'))
  },
)
