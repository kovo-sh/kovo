/**
 * Background lab jobs are alive while their very process is, and a lab image build says what it is doing (hermetic:
 * temp dirs, a real child process, fake PowerShell / `ps` answers, a fake engine; no Docker or network):
 *   - a job of any age whose process runs stays `running`, keeps its record and never gets a second job beside it
 *   - a pid that now names another process instance reads `crashed`, even though the pid answers
 *   - an ended job's record is removed only while it is still that job's record
 *   - build progress names the image, the build step and the last output line, and masks build arg and env values
 */
import assert from 'node:assert/strict'
import fs, {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { syncBuiltinESMExports } from 'node:module'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { setTimeout } from 'node:timers/promises'
import { pathToFileURL } from 'node:url'
import { withEgressFakes } from './helpers/lab-egress-engine.ts'

const SRC = resolve(import.meta.dirname, '..', 'packages', 'cli', 'src')
const load = name => import(pathToFileURL(join(SRC, name)).href)
const jobs = await load('background-job.mjs')
const identities = await load('process-identity.mjs')
const progress = await load('lab-build-progress.mjs')
const lab = await load('lab-boot.mjs')
const { startDetachedNode } = await load('detached-process.mjs')
const { isPidAlive } = await load('openrouter-signin.mjs')
const { defaultRunner } = await load('util.mjs')
const { lockRecord } = await load('setup-lock.mjs')
const { THIS_KOVO } = await load('version.mjs')

const JOB = 'lab-shop'
const TWO_HOURS_MS = 2 * 60 * 60_000
const TASK = { kind: 'lab_boot', repo: '/shop' }

function tempDir(t) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-job-liveness-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** A real detached job process, started as production starts one, that runs until the test ends (or `stop`). */
function liveProcess(t) {
  const entry = join(tempDir(t), 'job.mjs')
  writeFileSync(entry, 'setInterval(() => {}, 1000)\n')
  const pid = startDetachedNode({ entry, payload: {}, env: process.env })
  const stop = async () => {
    if (isPidAlive(pid)) process.kill(pid, 'SIGKILL')
    while (isPidAlive(pid)) await setTimeout(5)
  }
  t.after(stop)
  return { pid, stop }
}

const running = (pid, identity, startedAt) => ({
  schema: jobs.JOB_SCHEMA,
  kind: 'running',
  pid,
  identity,
  task: TASK,
  startedAt,
  progress: { label: 'building image shop-app', step: 3, total: 8 },
})

/** One `awaitJob` call whose clock starts at `now` and moves only when it sleeps. */
function caller(
  home,
  now,
  {
    spawnJob = () => assert.fail('no job may be started'),
    onSleep = () => {},
    ticks = false,
    seenJobs,
  } = {},
) {
  let clock = now
  const ctx = {
    now: () => clock,
    seenJobs,
    sleep: async ms => {
      onSleep()
      if (ticks) await setTimeout(5)
      else clock += ms
    },
  }
  const options = {
    spawnJob,
    deadline: now + 2_000,
    yieldOn: () => false,
    keep: () => false,
    onRunning: 'wait',
  }
  return jobs.awaitJob(ctx, home, JOB, TASK, options)
}

test('a job two hours old whose process runs stays running, keeps its record and gets no second job', async t => {
  const home = tempDir(t)
  const { pid, stop } = liveProcess(t)
  const startedAt = Date.now()
  const record = running(pid, identities.identityOf(pid), startedAt)
  assert.equal(typeof record.identity, 'string')
  jobs.publishJob(home, JOB, record)
  const later = startedAt + TWO_HOURS_MS

  assert.equal(jobs.peekJob(home, JOB, later)?.kind, 'running')
  const polls = await Promise.all([caller(home, later), caller(home, later)])
  assert.deepEqual(
    polls.map(p => p.kind),
    ['running', 'running'],
  )
  assert.deepEqual(jobs.readJob(home, JOB), record)

  await stop()
  assert.equal(jobs.peekJob(home, JOB, later)?.kind, 'crashed')
  const crash = await caller(home, later)
  assert.equal(crash.kind, 'crashed')
  assert.match(crash.reason, /stopped before it finished \(it was building image shop-app\)/)
  assert.equal(jobs.readJob(home, JOB), null)
})

test('a job at work is found while its record is being replaced, also where a listing of the folder lacks it then', t => {
  const home = tempDir(t)
  const record = running(process.pid, null, Date.now())
  jobs.publishJob(home, JOB, record)
  const { readdirSync: list } = fs
  let looks = 0
  // As btrfs does it: the file that is replaced during a listing is in it neither as the old one nor as the new one.
  t.mock.method(fs, 'readdirSync', (...args) => {
    const names = list(...args)
    if (++looks > 1) return names
    jobs.publishJob(home, JOB, record)
    return names.filter(name => name !== `${JOB}.json`)
  })
  syncBuiltinESMExports()
  const found = jobs.runningJobs(home, Date.now())
  t.mock.restoreAll()
  syncBuiltinESMExports()
  assert.deepEqual([found, looks], [[JOB], 2])
})

test('a recycled pid reads crashed: the pid answers but names a process with another start', async t => {
  const home = tempDir(t)
  const now = Date.now()
  const { pid } = liveProcess(t)
  jobs.publishJob(home, JOB, running(pid, 'the start of the process that had this pid before', now))
  assert.equal(jobs.peekJob(home, JOB, now)?.kind, 'crashed')

  const signalled = []
  const stopped = jobs.stopAllJobs(
    home,
    { kill: p => signalled.push(p), isAlive: () => true },
    'by the test',
  )
  assert.deepEqual(
    [stopped, signalled],
    [{ stopped: [], unsure: [] }, []],
    'the unrelated process is never signalled',
  )
})

test('the end of a job of another version gives way to a new job, and its told mark hides no end of this one', async t => {
  const home = tempDir(t)
  const now = Date.now()
  const { pid, stop } = liveProcess(t)
  const file = join(home, 'run', `${JOB}.json`)
  const old = running(pid, identities.identityOf(pid), now)
  jobs.publishJob(home, JOB, old)
  const { version } = JSON.parse(readFileSync(file, 'utf8'))
  assert.equal(version, THIS_KOVO)

  // Without a version, at work: it is waited for, and nobody takes its place.
  writeFileSync(file, JSON.stringify(old))
  assert.equal((await caller(home, now)).kind, 'running')
  assert.equal(jobs.takeJob(home, JOB, TASK, now), false)
  assert.deepEqual([jobs.runningJobs(home, now), jobs.endedJobs(home)], [[JOB], []])

  // Killed: no crash of this Kovo's.
  await stop()
  const { mark } = jobs.endOf(JOB, old)
  assert.notEqual(mark, `running ${pid} ${now}`, 'the mark that an older Kovo left')
  assert.deepEqual(
    [jobs.peekJob(home, JOB, now), jobs.readJob(home, JOB), jobs.endedJobs(home)],
    [null, null, []],
  )
  assert.equal(jobs.takeJob(home, JOB, TASK, now), true)
  assert.equal(jobs.readJob(home, JOB).pid, process.pid)

  // While another caller holds the claim, a call out of time says that the job starts.
  writeFileSync(file, JSON.stringify(old))
  writeFileSync(join(home, 'run', `${JOB}.claim`), JSON.stringify(lockRecord(process.ppid, now)))
  assert.equal((await caller(home, now)).progress.label, 'starting')
  rmSync(join(home, 'run', `${JOB}.claim`))
  const spawnJob = async (_home, name, task, startedAt) => {
    const result = { kind: 'error', reason: 'its own', fixes: [] }
    jobs.publishJob(home, name, {
      ...old,
      pid: process.pid,
      task,
      startedAt,
      kind: 'finished',
      result,
    })
    return process.pid
  }
  assert.equal((await caller(home, now, { spawnJob })).result.reason, 'its own')

  writeFileSync(file, JSON.stringify(old))
  const port = {
    kill: () => assert.fail('it is gone'),
    isAlive: () => false,
    now: () => now,
    sleep: async () => {},
  }
  assert.deepEqual(await jobs.discardJob(home, JOB, port, 'by the test'), { kind: 'idle' })
  assert.equal(existsSync(file), false)
})

for (const [how, end] of Object.entries({
  'a change of the sandbox': (home, port) => jobs.discardJob(home, JOB, port, 'It was stopped.'),
  'an uninstall': async (home, port) => jobs.stopAllJobs(home, port, 'It was stopped.'),
}))
  test(`${how} ends a job: every call that waits for it says so and starts nothing, and the next call starts one`, async t => {
    const home = tempDir(t)
    const now = Date.now()
    const { pid } = liveProcess(t)
    jobs.publishJob(home, JOB, running(pid, identities.identityOf(pid), now))
    const port = {
      ...{ kill: target => process.kill(target, 'SIGKILL'), isAlive: isPidAlive },
      ...{ now: Date.now, sleep: setTimeout },
    }
    let [looks, ending] = [0, null]
    const onSleep = () => {
      looks += 1
      if (looks === 3) ending = end(home, port)
    }
    const waits = [1, 2, 3].map(() => caller(home, now, { onSleep, ticks: true }))
    for (const answer of await Promise.all(waits))
      assert.deepEqual(answer, {
        kind: 'finished',
        result: { kind: 'cancelled', reason: 'It was stopped.' },
      })
    await ending
    assert.deepEqual([jobs.readJob(home, JOB), jobs.peekJob(home, JOB, now)], [null, null])
    const spawned = []
    await caller(home, now, { spawnJob: async () => void spawned.push(1) ?? process.pid })
    assert.deepEqual(spawned, [1])
    assert.equal(jobs.readJob(home, JOB).pid, process.pid)
  })

test('a job whose process has just been ended counts as at work until that is written down, and never as crashed', async t => {
  const home = tempDir(t)
  const now = Date.now()
  const { pid, stop } = liveProcess(t)
  jobs.publishJob(home, JOB, running(pid, identities.identityOf(pid), now))
  let isSeenDead = false
  const between = []
  const port = {
    ...{ kill: () => {}, isAlive: () => !isSeenDead, now: () => now },
    sleep: async () => {
      await stop()
      between.push(jobs.peekJob(home, JOB, now).kind, (await caller(home, now)).kind)
      isSeenDead = true
    },
  }
  const ended = await jobs.endJob(home, JOB, port, () => 'It was stopped.', 'untold')
  assert.deepEqual([between, ended.kind], [['running', 'running'], 'ended'])
  assert.equal(jobs.readJob(home, JOB).result.reason, 'It was stopped.')
})

test('a command that ends the job it has waited for starts the next one', async t => {
  const home = tempDir(t)
  const now = Date.now()
  const { pid, stop } = liveProcess(t)
  jobs.publishJob(home, JOB, running(pid, identities.identityOf(pid), now))
  const seenJobs = new Set()
  assert.equal((await caller(home, now, { seenJobs })).kind, 'running')
  const port = { kill: () => {}, isAlive: isPidAlive, now: () => now, sleep: stop, seenJobs }
  await jobs.endJob(home, JOB, port, () => 'It was stopped.', 'told')
  const next = await caller(home, now, { seenJobs, spawnJob: async () => process.pid })
  assert.equal(next.kind, 'running')
})

test('a record without an identity counts by its pid, unless that process started after it was written', t => {
  const home = tempDir(t)
  const now = Date.now()
  jobs.publishJob(home, JOB, running(process.pid, null, now))
  assert.equal(jobs.peekJob(home, JOB, now)?.kind, 'running')
  jobs.publishJob(home, JOB, running(process.pid, null, 0))
  assert.equal(
    jobs.peekJob(home, JOB, now)?.kind,
    'running',
    'a job is made after its start is noted, so only the time of the record counts',
  )
  utimesSync(join(home, 'run', `${JOB}.json`), new Date(0), new Date(0))
  assert.equal(jobs.peekJob(home, JOB, now)?.kind, 'crashed')
})

test('a crash that was read stays one, also when its pid now names a program that began before it was read', t => {
  const home = tempDir(t)
  const now = Date.now()
  const file = join(home, 'run', `${JOB}.json`)
  jobs.publishJob(home, JOB, running(process.pid, null, 0))
  utimesSync(file, new Date(0), new Date(0))
  const crash = jobs.peekJob(home, JOB, now)
  assert.equal(crash?.kind, 'crashed')
  jobs.markRead({ now: () => now, namedEnds: [] }, home, JOB, () => true)
  assert.equal(jobs.readJob(home, JOB)?.read, true)
  assert.deepEqual(jobs.peekJob(home, JOB, now), crash)
  const signalled = []
  const port = { kill: pid => signalled.push(pid), isAlive: () => true }
  const none = { stopped: [], unsure: [] }
  assert.deepEqual([jobs.stopAllJobs(home, port, 'by the test'), signalled], [none, []])
})

test('a started job is recorded with the identity of its process', async t => {
  const home = tempDir(t)
  const { pid } = liveProcess(t)
  const poll = await caller(home, Date.now(), { spawnJob: async () => pid })
  assert.equal(poll.kind, 'running')
  assert.equal(jobs.readJob(home, JOB)?.identity, identities.identityOf(pid))
  assert.deepEqual(readdirSync(join(home, 'run')), [`${JOB}.json`])
})

test('an ended record another caller already replaced with a live job is left alone', async t => {
  const home = tempDir(t)
  const now = Date.now()
  const { pid } = liveProcess(t)
  const live = running(pid, identities.identityOf(pid), now + 1)
  jobs.publishJob(home, JOB, running(process.pid, 'gone', now))
  // Another caller holds the claim; it hands the end out and starts the next job before it lets go.
  const claim = join(home, 'run', `${JOB}.claim`)
  writeFileSync(
    claim,
    JSON.stringify({ pid: process.pid, step: null, startedAt: new Date(now).toISOString() }),
  )
  const onSleep = () => {
    jobs.publishJob(home, JOB, live)
    rmSync(claim, { force: true })
  }
  const poll = await caller(home, now, { onSleep })
  assert.equal(poll.kind, 'running')
  assert.deepEqual(jobs.readJob(home, JOB), live)
})

/** A spawned identity lookup answering `result`, recording its calls. */
function lookup(platform, result) {
  const calls = []
  const spawnSync = (command, args, options) => {
    calls.push({ command, args, options })
    return { status: 0, stdout: '', stderr: '', ...result }
  }
  return { calls, port: { platform, spawnSync, answers: () => true } }
}

/** Whether `pid` still is the instance a record names by `identity`. */
const isSame = (pid, identity, port) =>
  identities.isSameProcess({ pid, identity, startedAt: 0 }, () => assert.fail('not asked'), port)

test('Windows reads the WMI creation date of the pid; an unanswered lookup never declares a job dead', () => {
  const found = lookup('win32', { stdout: '638712345678901234\r\n' })
  assert.deepEqual(identities.readProcessIdentity(4321, found.port), {
    kind: 'running',
    identity: '638712345678901234',
  })
  const [{ command, args }] = found.calls
  assert.equal(command, 'powershell.exe')
  const script = Buffer.from(args.at(-1), 'base64').toString('utf16le')
  assert.match(script, /Win32_Process -Filter 'ProcessId = 4321'/)
  assert.match(script, /CreationDate\.ToUniversalTime\(\)\.Ticks/)

  assert.deepEqual(identities.readProcessIdentity(4321, lookup('win32', { stdout: 'gone' }).port), {
    kind: 'gone',
  })
  const down = lookup('win32', { status: 1, stderr: 'WMI is not available' })
  assert.deepEqual(identities.readProcessIdentity(4321, down.port), { kind: 'unknown' })
  assert.equal(isSame(4321, 'recorded', down.port), true)
  assert.equal(isSame(4321, 'recorded', found.port), false)
})

test('macOS reads the start time from ps in a fixed zone, and a matched instance is looked up once', () => {
  const started = 'Wed Dec 23 10:11:12 2026'
  const { calls, port } = lookup('darwin', { stdout: `${started}\n` })
  assert.equal(isSame(777, started, port), true)
  assert.equal(isSame(777, started, port), true)
  assert.equal(calls.length, 1)
  assert.deepEqual([calls[0].command, ...calls[0].args], ['ps', '-o', 'lstart=', '-p', '777'])
  assert.deepEqual([calls[0].options.env.TZ, calls[0].options.env.LC_ALL], ['UTC', 'C'])
  assert.equal(isSame(777, 'Wed Dec 23 09:00:00 2026', port), false)
  assert.deepEqual(identities.readProcessIdentity(777, lookup('darwin', { status: 1 }).port), {
    kind: 'gone',
  })
  const missing = lookup('darwin', { status: null, error: new Error('spawn ps ENOENT') })
  assert.deepEqual(identities.readProcessIdentity(777, missing.port), { kind: 'unknown' })
})

const APP_BUILD = {
  context: '/lab',
  dockerfile: 'docker/Dockerfile',
  args: { RAILS_ENV: 'production' },
}

test('the build label names the image and every service that runs it, not just the first one', () => {
  const named = {
    services: {
      seed: { image: 'shop-app', build: APP_BUILD },
      web: { image: 'shop-app', build: APP_BUILD },
      worker: { image: 'shop-app' },
      db: { image: 'postgres:16' },
    },
  }
  const subject = progress.buildSubject(named, 'seed', '/lab')
  assert.deepEqual(subject, {
    image: 'shop-app',
    dockerfile: 'docker/Dockerfile',
    services: ['seed', 'web', 'worker'],
  })
  assert.equal(progress.buildLabel(subject), 'building image shop-app for seed, web, worker')

  const unnamed = {
    services: {
      seed: { build: APP_BUILD },
      web: { build: APP_BUILD },
      api: { build: { context: '/lab/api' } },
    },
  }
  const label = name => progress.buildLabel(progress.buildSubject(unnamed, name, '/lab'))
  assert.equal(label('seed'), 'building the image from docker/Dockerfile for seed, web')
  assert.equal(label('api'), 'building the image from api/Dockerfile for api')
  const windows = {
    services: { web: { build: { context: 'C:\\lab', dockerfile: 'docker\\Dockerfile' } } },
  }
  assert.equal(progress.buildSubject(windows, 'web', 'C:\\lab').dockerfile, 'docker/Dockerfile')
})

test('build progress follows the step at work and its last line, and never shows a header with expanded args', () => {
  const follower = progress.buildFollower(line => line)
  assert.deepEqual(follower.activity(), { step: null, output: null })
  assert.equal(follower.read('#1 [internal] load build definition from Dockerfile'), false)
  assert.deepEqual(follower.activity(), { step: null, output: null })
  assert.equal(follower.read('#7 [builder 2/9] RUN echo expanded-arg && bundle install'), true)
  assert.deepEqual(follower.activity(), { step: 'builder 2/9', output: null })
  follower.read('#7 12.33 \u001b[32mInstalling nokogiri 1.16.0\u001b[0m')
  assert.deepEqual(follower.activity(), {
    step: 'builder 2/9',
    output: 'Installing nokogiri 1.16.0',
  })
  assert.equal(follower.read('#9 [web 3/4] COPY . /app'), true)
  assert.deepEqual(follower.activity(), { step: 'web 3/4', output: null })
  follower.read('#7 14.01 Installing pg 1.5.4')
  assert.deepEqual(follower.activity(), { step: 'builder 2/9', output: 'Installing pg 1.5.4' })
  assert.equal(follower.read('#7 [builder 2/9] RUN echo expanded-arg && bundle install'), false)
  follower.read('#7 DONE 61.2s')
  assert.deepEqual(follower.activity(), { step: 'builder 2/9', output: 'Installing pg 1.5.4' })
  // The image is saved once each stage's last step ended.
  follower.read('#8 [builder 9/9] RUN true')
  follower.read('#8 DONE 0.1s')
  follower.read('#10 [web 4/4] RUN true')
  follower.read('#10 DONE 0.1s')
  follower.read('#12 exporting to image')
  assert.deepEqual(follower.activity(), { step: 'saving the image', output: null })
})

test('build arg and env values are masked in build output, and a version number is not mistaken for one', () => {
  const model = {
    services: {
      web: {
        build: { args: { TOKEN: 'abc+(123)/xyz', EMPTY: null } },
        environment: { WORKERS: 1, DB_PASS: 'hunt3r', KEY: 'line-one-x\nline-two-y' },
      },
    },
  }
  const mask = progress.valueMask(progress.labModelValues(model))
  assert.equal(mask('using abc+(123)/xyz.'), 'using [hidden value].')
  assert.equal(mask('postgres://app:hunt3r@db'), 'postgres://app:[hidden value]@db')
  assert.equal(mask('read line-two-y'), 'read [hidden value]')
  assert.equal(mask('Installing nokogiri 1.16.0'), 'Installing nokogiri 1.16.0')
  assert.equal(mask('1 worker'), '[hidden value] worker')
  assert.equal(progress.valueMask([])('as is'), 'as is')
})

test('lab boot reports the image, step and last output line while it builds, with no arg or env value', async t => {
  const home = tempDir(t)
  const repo = join(home, 'shop')
  mkdirSync(join(repo, '.kovo'), { recursive: true })
  writeFileSync(join(repo, '.kovo', 'lab.compose.yml'), 'services: {}\n')
  const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
  const service = {
    image: 'shop-app',
    build: { context: repo, args: { BUILD_MARK: 'arg-value-123' } },
    environment: { APP_MARK: 'env-value-456' },
    expose: ['3000'],
    networks: { default: null },
  }
  const project = lab.labProjectName(repo)
  const model = {
    name: project,
    services: { seed: service, web: service },
    networks: { default: { name: `${project}_default` } },
  }
  const log = [
    '#7 [builder 2/9] RUN echo arg-value-123 && bundle install',
    '#7 12.33 Installing nokogiri 1.16.0 (arg-value-123, env-value-456)',
    '#8 [web 1/2] COPY . /app',
  ]
  const engine = {
    kovoProject: 'kovo',
    docker: async () => ok(),
    compose: async (args, options) => {
      if (args.includes('config')) return ok(JSON.stringify(model))
      assert.ok(args.includes('build'), args.join(' '))
      for (const line of log) options.onLine(line)
      return { code: 1, stdout: `${log.join('\n')}\n`, stderr: 'failed' }
    },
  }
  let clock = 0
  const reports = []
  const result = await lab.labBoot(
    {
      cwd: repo,
      now: () => (clock += 1),
      sleep: async () => {},
      platform: 'linux',
      runner: async () => assert.fail('no git'),
    },
    {
      repo,
      labSource: async () => ({ kind: 'host', path: repo }),
      composeFile: lab.LAB_COMPOSE_FILE,
      service: 'web',
      port: 3000,
      home,
      knownProjectId: null,
      engine: withEgressFakes(engine),
      rpc: async name => assert.fail(name),
      enableLocalLab: async () => assert.fail('not reached'),
      onProgress: p => reports.push(p),
    },
  )
  assert.equal(result.kind, 'failed')
  assert.equal(result.stage, 'build', result.hint)
  const builds = reports.filter(p => p.label.startsWith('building '))
  assert.equal(builds[0].label, 'building image shop-app for seed, web')
  const last = builds.at(-1)
  assert.deepEqual(last.build, {
    image: 'shop-app',
    dockerfile: 'Dockerfile',
    services: ['seed', 'web'],
    step: 'web 1/2',
    output: null,
  })
  assert.match(
    last.label,
    /^building image shop-app for seed, web \(under a minute so far; build step: web 1\/2\)$/,
  )
  assert.doesNotMatch(JSON.stringify(reports), /arg-value-123|env-value-456/)
})

const HEARTBEAT_SUBJECT = { image: 'shop-app', dockerfile: 'Dockerfile', services: ['seed', 'web'] }
const HEARTBEAT_OUTPUT = 'Installing nokogiri 1.16.0 with [hidden value]'

test('a record that was cut off while it was written does not make a call start the job over and over', async t => {
  const home = tempDir(t)
  mkdirSync(join(home, 'run'))
  writeFileSync(join(home, 'run', `${JOB}.json`), '')
  let now = 0
  const ctx = { now: () => now, sleep: async ms => void (now += ms) }
  const started = []
  const spawnJob = async () => {
    started.push(now)
    if (started.length > 1) throw new Error('a second job')
    return process.pid
  }
  const options = { spawnJob, deadline: 2_000, yieldOn: () => false, keep: () => false }
  const poll = await jobs.awaitJob(ctx, home, JOB, TASK, { ...options, onRunning: 'report' })
  assert.equal(poll.kind, 'running')
  assert.deepEqual([started, jobs.runningJobs(home, now)], [[0], [JOB]])
})

/** The progress a heartbeat reports 36 min into a build whose last output line arrived `printedAt` ms in. */
async function heartbeatAt36Min(printedAt) {
  const reports = []
  let now = 0
  let tick = () => {}
  const every = (_ms, fn) => {
    tick = fn
    return () => {}
  }
  const subject = HEARTBEAT_SUBJECT
  const base = { label: progress.buildLabel(subject), step: 4, total: 9 }
  const mask = progress.valueMask(['secret-value-1'])
  await progress.withBuildHeartbeat(
    { report: p => reports.push(p), base, emulate: false, now: () => now, subject, mask, every },
    async onLine => {
      onLine('#7 [builder 2/9] RUN bundle install')
      now = printedAt
      onLine('#7 12.33 Installing nokogiri 1.16.0 with secret-value-1')
      now = 36 * 60_000
      tick()
    },
  )
  return reports.at(-1)
}

test('a heartbeat carries the last output line in the label and the JSON progress, and says when output stalled', async () => {
  const stalled =
    'no new build output for 36 min: installs can print nothing for several minutes, so waiting is right; ' +
    'only as a last resort, run `kovo lab down --json`, then boot again ' +
    '(the build cache is kept, so finished steps are not repeated)'
  assert.deepEqual(await heartbeatAt36Min(0), {
    label:
      'building image shop-app for seed, web ' +
      `(36 min so far; build step: builder 2/9; last output: ${HEARTBEAT_OUTPUT}; ${stalled})`,
    step: 4,
    total: 9,
    build: { ...HEARTBEAT_SUBJECT, step: 'builder 2/9', output: HEARTBEAT_OUTPUT },
  })
})

test('a heartbeat of a long build that printed a line within the last minute has no stall hint', async () => {
  assert.deepEqual(await heartbeatAt36Min(36 * 60_000 - 59_000), {
    label: `building image shop-app for seed, web (36 min so far; build step: builder 2/9; last output: ${HEARTBEAT_OUTPUT})`,
    step: 4,
    total: 9,
    build: { ...HEARTBEAT_SUBJECT, step: 'builder 2/9', output: HEARTBEAT_OUTPUT },
  })
})

test('the command runner hands over whole lines of both streams and still returns the output', async () => {
  const script =
    'process.stdout.write("par"); setTimeout(() => { process.stdout.write("tial\\nlast"); console.error("err") }, 20)'
  const lines = []
  const result = await defaultRunner(process.execPath, ['-e', script], {
    onLine: line => lines.push(line),
  })
  assert.deepEqual(lines.sort(), ['err', 'last', 'partial'])
  assert.deepEqual(result, { code: 0, stdout: 'partial\nlast', stderr: 'err\n' })
})
