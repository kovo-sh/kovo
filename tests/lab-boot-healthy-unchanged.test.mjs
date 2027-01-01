/**
 * `kovo lab boot --json` is also how an agent follows a start. Asked once more about a healthy lab that nothing changed in,
 * it answers at once with what the finished start said; anything that changed, a lab that no longer runs, and `--force`
 * start the lab as before. The real command, job, boot and liveness code run over a stateful fake engine and a fake registry:
 * no Docker, no network.
 */
import assert from 'node:assert/strict'
import {
  mkdirSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmSync,
  symlinkSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { readJob, takeJob } from '../packages/cli/src/background-job.mjs'
import { markStoppedByDown } from '../packages/cli/src/lab-folders.mjs'
import { recordToldUser } from '../packages/cli/src/lab-clerk-events.mjs'
import { labBoot, LAB_COMPOSE_FILE, labProjectName } from '../packages/cli/src/lab-boot.mjs'
import { foundInFiles } from '../packages/cli/src/lab-found-again.mjs'
import { labLive, labRestore } from '../packages/cli/src/lab-restore.mjs'
import { runCli } from '../packages/cli/src/cli.mjs'
import {
  jobDeps,
  labJobName,
  runJobTask,
  startStoppedLabs,
} from '../packages/cli/src/setup-jobs.mjs'
import { cmdLabBoot } from '../packages/cli/src/setup-lab-commands.mjs'
import { createContext } from '../packages/cli/src/util.mjs'
import { harness } from './helpers/cli-setup-harness.ts'
import { fakeRegistry } from './helpers/fake-registry.mjs'
import { withEgressFakes } from './helpers/lab-egress-engine.ts'

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const failed = stderr => ({ code: 1, stdout: '', stderr })

/**
 * An app with a lab, and `boot(...flags)` on it. `lab.ups` counts the starts, `lab.states` is what each container does now
 * and `lab.answers` whether the app answers Kovo; `lab.hangs` is a helper of Kovo's that no longer answers its own check. The app is built; its database is not.
 */
function appLab(t) {
  const h = harness(t)
  const write = (rel, text) => {
    mkdirSync(dirname(join(h.repo, rel)), { recursive: true })
    writeFileSync(join(h.repo, rel), text)
  }
  write(LAB_COMPOSE_FILE, 'services:\n  web:\n    build: ..\n  db:\n    image: postgres:16\n')
  write('Dockerfile', 'FROM scratch\nCOPY . .\n')
  write('src/main.js', 'app 1')
  write('.env', 'GREETING=hi\n')
  const project = labProjectName(h.repo)
  const networks = { default: null }
  const services = {
    web: { build: { context: h.repo }, expose: ['3000', '4000'], networks },
    db: { image: 'postgres:16', networks },
  }
  const model = { name: project, services, networks: { default: { name: `${project}_default` } } }
  const lab = { ups: 0, states: {}, answers: true, install: null, midBuild: () => {} }
  Object.assign(lab, { helpers: {}, asked: [] })
  /** `stops`: whether Docker stops the app; `reachesHost`: whether a container of the lab reaches this computer. */
  Object.assign(lab, { stops: true, isRefused: false, reachesHost: false, hangs: null })
  const fake = {
    kovoProject: 'kovo',
    compose: async args => {
      if (args.includes('config')) return ok(JSON.stringify(model))
      if (args.includes('build')) lab.midBuild()
      if (args.includes('up') && !args.includes('kovo-egress')) {
        lab.ups += 1
        lab.states = { web: 'running', db: 'running', ...lab.helpers }
        lab.hangs = null
        lab.answers = true
        lab.isHalf = false
      }
      if (args.includes('down') && !lab.stops) return failed('cannot stop container web1')
      if (args.at(-1) === 'stop') lab.states.db = 'exited 0'
      if (!args.includes('ps')) return ok()
      const rows = Object.entries(lab.states).map(([Service, State]) => ({
        Service,
        Name: `${project}-${Service}-1`,
        State: State.split(' ')[0],
        ExitCode: Number(State.split(' ')[1] ?? 1),
        Health: '',
      }))
      return ok(rows.map(row => JSON.stringify(row)).join('\n'))
    },
    docker: async args => {
      const cmd = args.join(' ')
      if (lab.isRefused && args[0] === 'ps' && cmd.endsWith(`=${project}`)) return ok('web1\n')
      if (lab.isRefused && args[0] === 'container')
        return ok(
          '{"id":"web1","policy":{"Name":"always"},"state":{"Status":"running"},"networks":{}}',
        )
      if (cmd.includes('.State.Status}} web1')) return ok('web1 always running\n')
      if (args[0] === 'stop' && !lab.stops) {
        lab.states.db = 'exited 0'
        return failed('cannot stop container web1')
      }
      if (cmd.startsWith('ps -q --filter')) return ok('kovo0000f00d\n')
      if (args[0] === 'exec' && args[1].startsWith(project)) {
        lab.asked.push(args[1].slice(project.length + 1))
        return args[1] === `${project}-${lab.hangs}-1` ? failed('') : ok()
      }
      if (cmd.includes('.Config.Env')) return ok('["KOVO_ALLOW_LOCAL_LAB=1"]\n')
      if (cmd.includes('.NetworkSettings.Networks')) return ok('{"kovo_default":{}}')
      if (args[0] === 'exec' && args[2] === 'node')
        return lab.answers ? ok('200\n') : failed('ECONNREFUSED')
      if (args[0] === 'exec' && args[2] === 'id') return ok('10001\n')
      return ok()
    },
  }
  const reached = { kovoEgress: 'reached', phase: 'build', host: 'files.example', via: 'proxy' }
  const fakes = withEgressFakes(fake, { calls: [], buildLog: `${JSON.stringify(reached)}\n` })
  let now = Date.now()
  const clock = { now: () => now, sleep: async ms => void (now += ms), platform: 'linux' }
  const docker = async (args, options) => {
    const cmd = args.join(' ')
    if (lab.reachesHost && cmd.startsWith('run --rm --network'))
      return ok('{"gate":true,"open":["192.0.2.1"]}')
    // A restart of the computer starts the app again, and nothing that Kovo adds.
    if (lab.isHalf && cmd.startsWith('ps --filter label=') && cmd.includes('.Label'))
      return ok('web0 web\ndb0 db\n')
    return fakes.docker(args, options)
  }
  const engine = { ...fakes, docker }
  const answers = {
    workspaceData: { projects: [] },
    createProject: { id: '00000000-0000-4000-8000-0000000000b1' },
    registerLabVendorRoutes: { hosts: [] },
  }
  const setup = {
    labEngine: () => engine,
    labBoot: async (ctx, input) => {
      const rpc = async name => answers[name] ?? assert.fail(name)
      return labBoot(ctx, { ...input, rpc, fetch: fakeRegistry })
    },
    labRestore: async (ctx, input) => {
      const rpc = async name => answers[name] ?? assert.fail(name)
      return labRestore(ctx, { ...input, rpc, fetch: fakeRegistry })
    },
    labRpc: () => async name => answers[name] ?? assert.fail(name),
    labLive: (ctx, labEngine, home, repo) =>
      labLive(ctx, labEngine, home, repo, async () => true, ctx.now()),
  }
  const run = async (...flags) => {
    const before = lab.ups
    let stdout = ''
    const host = {
      ...{ env: {}, cwd: h.repo, homedir: dirname(h.home), platform: 'linux' },
      runner: async command => assert.fail(`Unexpected process ${command}`),
      request: async url => assert.fail(`Unexpected request ${url}`),
      stdout: chunk => (stdout += chunk),
      stderr: () => {},
    }
    const deps = { ...h.setup, ...setup }
    if (lab.install === null)
      await runCli(['lab', 'boot', '--json', '--repo', h.repo, ...flags], {
        ...{ ...host, ...(lab.isLeft ? clock : {}), setup: deps },
      })
    else {
      const ctx = { ...createContext(host), installSource: () => lab.install }
      await cmdLabBoot(ctx, { json: true, repo: h.repo }, deps)
    }
    return { ...JSON.parse(stdout), started: lab.ups > before }
  }
  /** What Kovo does after a restart of the computer. */
  const restore = () => {
    const labSource = async () => ({ kind: 'host', path: h.repo })
    const rpc = async name => answers[name] ?? assert.fail(name)
    const both = { repo: h.repo, engine, home: h.home, labSource, rpc, fetch: fakeRegistry }
    return labRestore(clock, { ...both, onProgress: () => {} })
  }
  const boot = async (...flags) => {
    const { status, data, started, warnings } = await run(...flags)
    assert.equal(status, 'ok', JSON.stringify(data))
    return { data, started, warnings }
  }
  /** A call that gives up before its boot ends. The boot goes on, and ends when the function it returns is called. */
  const leave = async (call = () => run(...ENTRY)) => {
    const { spawnJob } = h.setup
    let end = null
    lab.isLeft = true
    h.setup.spawnJob = (ctx, deps) => async (home, name, task, startedAt) => {
      if (task.repo === undefined) return spawnJob(ctx, deps)(home, name, task, startedAt)
      end = () => runJobTask(ctx, home, name, task, { ...deps, spawnJob }, startedAt)
      return process.pid
    }
    const left = await call(clock)
    Object.assign(h.setup, { spawnJob })
    lab.isLeft = false
    assert.equal(left.data.job?.kind, 'running', JSON.stringify(left.data))
    assert.notEqual(end, null)
    return end
  }
  return {
    ...h,
    lab,
    leave,
    write,
    run,
    boot,
    restore,
    project,
    rpcAnswers: answers,
    setupDeps: setup,
  }
}

const ENTRY = ['--service', 'web', '--port', '3000']
const factsOf = ({ message: _message, ...data }) => data

test('a healthy lab that nothing changed in is not started again, and the answer is the same', async t => {
  const { boot, repo, write } = appLab(t)
  const first = await boot(...ENTRY)
  assert.ok(first.started)
  // What Kovo wrote after the start had read the files, and what a scan writes, is no change of the lab.
  assert.deepEqual(first.data.buildHosts.learned, ['files.example'])
  assert.match(readFileSync(join(repo, '.kovo/lab.json'), 'utf8'), /files\.example/)
  write('.kovo/runs/run-1/report.md', 'findings')

  for (const flags of [[], ENTRY, []]) {
    const again = await boot(...flags)
    assert.equal(again.started, false, again.data.message)
    assert.deepEqual(factsOf(again.data), factsOf(first.data))
    assert.match(
      again.data.message,
      /^The lab is healthy and Kovo reaches it at http:.*nothing was started.*--force/,
    )
  }
})

test('the users that new data lacks are named again by later answers of boot and setup, until the app was told of each', async t => {
  const { boot, lab, home, project, cli, write, rpcAnswers, setupDeps } = appLab(t)
  const key = `pk_test_${Buffer.from('own-keys-34.clerk.accounts.dev$').toString('base64')}`
  const keys = `CLERK_SECRET_KEY=sk_test_MadeUpOwnKeysA1b2C3d4E5f6\nNEXT_PUBLIC_CLERK_PUBLISHABLE_KEY=${key}\n`
  write('.kovo/.env', keys)
  const clerk = {
    ...{ uses: ['users', 'webhooks'], use: 'test', decidedBy: 'user' },
    ...{ webhookSecretEnv: 'CLERK_WEBHOOK_SECRET', webhookUrl: 'http://web:3000/api/hook' },
  }
  write('.kovo/lab.json', JSON.stringify({ vendors: { clerk } }))
  const personas = ['ada', 'bob'].map(handle => ({
    ...{ id: `id-${handle}`, handle, authKind: 'login', roleLabel: '', tenantRef: 'org-a' },
    ...{ privilege: 'admin' },
    loginConfig: { adapter: 'browser_session', email: `${handle}+clerk_test@example.com` },
  }))
  Object.assign(rpcAnswers, {
    projectData: { assets: [], personas },
    registerLabSignInProvider: { id: 'p', origin: 'https://own-keys-34.clerk.accounts.dev' },
  })
  const said = ({ warnings }) => warnings.filter(w => w.code === 'clerk_users_not_in_app')
  for (const [starts, says] of [
    [true, /^The lab's data is new, .*no user for ada, bob, /],
    [false, / made anew at an earlier boot, .*no user for ada, bob, /],
  ]) {
    const { data, started, warnings } = await boot(...ENTRY)
    assert.equal(started, starts)
    const [{ message }, ...more] = said({ warnings })
    assert.deepEqual(more, [])
    assert.match(message, says)
    assert.doesNotMatch(data.message, /no user for/, 'once')
  }

  const setup = async (...flags) => {
    const { envelope } = await cli(['setup', '--json', ...flags], { setup: setupDeps })
    assert.equal(envelope.status, 'ok', JSON.stringify(envelope))
    return said(envelope).map(w => w.message)
  }
  await setup('--app-current')
  const starts = lab.ups
  const [again, ...more] = await setup()
  assert.deepEqual(more, [])
  assert.match(again, /no user for ada, bob, /)

  const taken = {
    webhooks: { deliveries: [{ type: 'user.created', state: 'delivered' }] },
  }
  const { projectData } = rpcAnswers
  recordToldUser(home, project, projectData, 'id-ada', taken)
  assert.match(said(await boot())[0].message, /no user for bob, /)
  assert.match((await setup())[0], /no user for bob, /)
  recordToldUser(home, project, projectData, 'id-bob', taken)
  assert.deepEqual(said(await boot()), [])
  assert.deepEqual(await setup(), [])
  assert.equal(lab.ups, starts)
})

/** Every code that the types in `lab-boot-result.mjs` have for the warnings of a boot, but the one with a test of its own above. */
const CODES = [
  ...[
    'lab_not_looked_at',
    'committed_vendor_key',
    'egress_log_unread',
    'build_redirect_followed',
    'old_better_auth',
  ],
  ...['google_sends_no_roles', 'auth0_sends_no_roles', 'lab_data_refilled', 'short_shutdown'],
  ...['lab_stand_in_data_lost', 'lab_firestore_empty', 'lab_firestore_older', 'other_folder'],
  ...['lab_firestore_not_saved', 'lab_copies_not_ready', 'lab_address_added', 'lab_stopped'],
  ...['lab_address_not_added', 'clerk_origin_not_set', 'kovo_variable_not_used'],
]

test('each warning of a boot is said once, to an agent and to a person', async t => {
  const { run, cli, setupDeps, lab } = appLab(t)
  const { labBoot: real } = setupDeps
  const told = CODES.map(code => ({ code, message: `What ${code} says.` }))
  setupDeps.labBoot = async (...args) => ({ ...(await real(...args)), warnings: told })
  const times = (text, message) => text.split(message).length - 1
  const answers = [await run(...ENTRY), await run()]
  const { stdout } = await cli(['lab', 'boot'], { setup: setupDeps })
  assert.equal(lab.ups, 1, 'the later answers are about the lab that stands')
  for (const envelope of answers) {
    assert.deepEqual(envelope.warnings, told)
    const all = JSON.stringify(envelope)
    for (const { message } of told) assert.equal(times(all, message), 1, `${message}\n${all}`)
  }
  for (const { message } of told) assert.equal(times(stdout, message), 1, stdout)
})

test('a change of anything the lab is made of starts it again, once', async t => {
  const app = appLab(t)
  const { boot, write, lab, repo } = app
  await boot(...ENTRY)
  const manifest = () => JSON.parse(readFileSync(join(repo, '.kovo/lab.json'), 'utf8'))
  const changes = {
    'the lab file': () =>
      write(LAB_COMPOSE_FILE, 'services:\n  web:\n    build: ..\n  db:\n    image: postgres:17\n'),
    'a new file in .kovo/': () => write('.kovo/seed.sql', 'insert 1;'),
    'the secrets': () => write('.kovo/.env', 'API_KEY=another\n'),
    'a build host the user added': () =>
      write(
        '.kovo/lab.json',
        JSON.stringify({ buildHosts: [...manifest().buildHosts, 'more.example'] }),
      ),
    'an app file': () => write('src/main.js', 'app 2'),
    'the env file of the app': () => write('.env', 'GREETING=hello\n'),
    'the Kovo version': () =>
      (lab.install = {
        kind: 'installed',
        ref: 'main',
        commit: 'a'.repeat(40),
        server: null,
        behind: null,
      }),
  }
  for (const [what, change] of Object.entries(changes)) {
    change()
    assert.equal((await boot()).started, true, what)
    assert.equal((await boot()).started, false, `${what}, asked again`)
  }
})

test('other options, a new choice of the entry and --force start the lab again', async t => {
  const { boot, cli, repo } = appLab(t)
  await boot(...ENTRY)
  assert.equal((await boot('--force')).started, true)
  assert.equal((await boot('--learn-build-hosts')).started, true)
  assert.equal((await boot()).started, false)
  const other = await boot('--service', 'web', '--port', '4000')
  assert.equal(other.started, true)
  assert.match(other.data.origin, /:4000$/)
  assert.equal((await boot()).started, false, 'later calls keep the choice')
  await cli(['lab', 'boot', '--plan', '--json', '--repo', repo, ...ENTRY])
  const planned = await boot()
  assert.equal(planned.started, true, 'a plan for another entry')
  assert.match(planned.data.origin, /:3000$/)
})

test('a lab that was healthy but does not run now is started again', async t => {
  const { boot, lab } = appLab(t)
  await boot(...ENTRY)
  const breaks = {
    'the app container died': () =>
      Object.assign(lab, { answers: false, states: { web: 'exited', db: 'running' } }),
    'the database died, and the app still answers': () => (lab.states.db = 'exited'),
    'a container is gone': () => delete lab.states.db,
    'the app runs and does not answer': () => (lab.answers = false),
  }
  for (const [what, broken] of Object.entries(breaks)) {
    broken()
    assert.equal((await boot()).started, true, what)
    assert.equal((await boot()).started, false, `${what}, asked again`)
  }
})

test("a helper of Kovo's that hangs is found at once, though Docker still calls it healthy", async t => {
  const { boot, lab } = appLab(t)
  lab.helpers = { 'kovo-egress': 'running', 'kovo-ext': 'running' }
  await boot(...ENTRY)
  assert.equal((await boot()).started, false)
  assert.deepEqual(lab.asked, ['kovo-egress-1', 'kovo-ext-1'], 'the app has no check of Kovo')
  lab.hangs = 'kovo-ext'
  assert.equal((await boot()).started, true)
  assert.equal((await boot()).started, false)
})

/** Every file Kovo keeps about its labs and jobs, and setup's state. */
const onRecord = home =>
  readdirSync(home, { recursive: true, withFileTypes: true })
    .filter(entry => entry.isFile())
    .map(entry => join(entry.parentPath, entry.name))
    .sort()
    .map(path => [path, readFileSync(path, 'utf8')])

test('a mistyped lab file is named with the one that is there, and changes nothing on record', async t => {
  const { run, boot, home, repo, write } = appLab(t)
  await boot(...ENTRY)
  await boot()
  const before = onRecord(home)
  const slip = await run('--compose-file', '.kovo/lab.compse.yml')
  assert.deepEqual([slip.status, slip.exitCode, slip.started], ['usage', 8, false])
  assert.ok(slip.data.message.includes(join(repo, '.kovo/lab.compse.yml')), slip.data.message)
  assert.match(
    slip.data.message,
    /is not there\. The lab file of this app is \.kovo\/lab\.compose\.yml\./,
  )
  assert.doesNotMatch(slip.data.message, /write its lab file/)
  assert.match(slip.remediation[0].command, /^kovo lab boot( --repo \S+)? --json( --repo \S+)?$/)
  assert.deepEqual(onRecord(home), before)
  assert.equal((await boot()).started, false, 'nothing changed')

  // The lab file has another name: that one is told.
  write('.kovo/other.yml', readFileSync(join(repo, LAB_COMPOSE_FILE), 'utf8'))
  await boot('--compose-file', '.kovo/other.yml')
  rmSync(join(repo, LAB_COMPOSE_FILE))
  const plain = await run()
  assert.match(
    plain.data.message,
    /lab\.compose\.yml is not there\. The lab file of this app is \.kovo\/other\.yml\./,
  )
  assert.match(plain.remediation[0].command, /--compose-file \.kovo\/other\.yml/)
})

test('an app without any lab file is still told to write one', async t => {
  const { run, repo } = appLab(t)
  rmSync(join(repo, LAB_COMPOSE_FILE))
  const first = await run()
  assert.equal(first.status, 'lab_file_needed')
  assert.match(first.data.message, /Next, write its lab file: .* does not exist yet/)
})

test('a boot that failed before it touched the lab leaves the healthy one as it stands', async t => {
  const { run, boot, write } = appLab(t)
  await boot(...ENTRY)
  write('.kovo/lab.json', '{ broken')
  const failed = await run()
  assert.deepEqual([failed.status, failed.started], ['lab_boot_failed', false])
  write('.kovo/lab.json', '{"buildHosts":["files.example"]}')
  await boot()
  write('.kovo/folder/keep', '')
  await boot()
  assert.equal((await run('--compose-file', '.kovo/folder')).status, 'lab_boot_failed')
  assert.equal((await boot()).started, false)
})

test('a lab that Kovo refused and could stop only in part does not stand as before', async t => {
  const { run, boot, write, lab } = appLab(t)
  const outside = 'services:\n  web:\n    image: a\n    env_file: ../../beside.env\n'
  write('.kovo/other.yml', outside)
  await boot(...ENTRY)
  Object.assign(lab, { isRefused: true, stops: false })
  const refused = await run('--compose-file', '.kovo/other.yml')
  assert.equal(refused.status, 'lab_boot_failed')
  assert.match(
    refused.data.message,
    /env_file.* could not stop the lab .*cannot stop container web1/,
  )
  Object.assign(lab, { isRefused: false, stops: true })
  assert.deepEqual([lab.states.web, lab.answers], ['running', true], 'the app still answers')
  assert.equal((await boot()).started, true)
  assert.equal((await boot()).started, false)
})

test('a lab that a restore refused and could not stop does not stand as before', async t => {
  const { boot, lab, restore } = appLab(t)
  await boot(...ENTRY)
  // Docker started the lab again with the computer.
  Object.assign(lab, { reachesHost: true, stops: false })
  const refused = await restore()
  assert.equal(refused.kind, 'failed')
  assert.match(refused.hint, /This computer answers on the lab network.* Kovo could not stop it/)
  Object.assign(lab, { reachesHost: false, stops: true })
  assert.deepEqual([lab.states.web, lab.answers], ['running', true], 'the app still answers')
  assert.equal((await boot()).started, true)
  assert.equal((await boot()).started, false)
})

test('a restore of the lab as it was leaves it as it stands, and so does one that starts nothing', async t => {
  const { boot, write, repo, restore } = appLab(t)
  await boot(...ENTRY)
  assert.equal((await restore()).kind, 'ready')
  assert.equal((await boot()).started, false)
  const manifest = readFileSync(join(repo, '.kovo/lab.json'), 'utf8')
  write('.kovo/lab.json', '{ broken')
  assert.equal((await restore()).kind, 'failed')
  write('.kovo/lab.json', manifest)
  assert.equal((await boot()).started, false)
})

test('an edit made while the lab was starting is a change that this start did not have', async t => {
  const { boot, lab, write } = appLab(t)
  lab.midBuild = () => write('src/main.js', 'edited meanwhile')
  assert.equal((await boot(...ENTRY)).started, true)
  lab.midBuild = () => {}
  assert.equal((await boot()).started, true)
  assert.equal((await boot()).started, false)
})

/** Replace `rel` in the app by a link to `target`. */
function link(repo, rel, target) {
  const path = join(repo, rel)
  mkdirSync(dirname(path), { recursive: true })
  rmSync(path, { recursive: true, force: true })
  symlinkSync(target, path)
}

// Each case: the links are made, the lab starts, then `change` edits what a link leads to and never the link itself.
for (const [what, make, change] of [
  [
    'an .env outside the app',
    ({ repo }) => link(repo, '.env', '../shared/app.env'),
    ({ write }) => write('../shared/app.env', 'GREETING=changed\n'),
  ],
  [
    'an .env outside the app that is replaced by a file of the same size',
    ({ repo }) => link(repo, '.env', '../shared/app.env'),
    ({ repo, write }) => {
      write('../shared/new.env', 'GREETING=ho\n')
      renameSync(join(repo, '../shared/new.env'), join(repo, '../shared/app.env'))
    },
  ],
  [
    'a link that leads to a link',
    ({ repo }) => {
      link(repo, '../shared/current.env', 'app.env')
      link(repo, '.env', '../shared/current.env')
    },
    ({ write }) => write('../shared/app.env', 'GREETING=changed\n'),
  ],
  [
    'a link in the middle that leads elsewhere',
    ({ repo, write }) => {
      write('../shared/other.env', 'GREETING=hi\n')
      link(repo, '../shared/current.env', 'app.env')
      link(repo, '.env', '../shared/current.env')
    },
    ({ repo }) => link(repo, '../shared/current.env', 'other.env'),
  ],
  [
    'a broken link whose file is there now',
    ({ repo }) => link(repo, '.env', '../shared/later.env'),
    ({ write }) => write('../shared/later.env', 'GREETING=hi\n'),
  ],
  [
    'a link whose file is gone',
    ({ repo }) => link(repo, 'extra.env', '../shared/app.env'),
    ({ repo }) => rmSync(join(repo, '../shared/app.env')),
  ],
  [
    'a loop of links that ends now',
    ({ repo }) => {
      link(repo, '../shared/a', 'b')
      link(repo, '../shared/b', 'a')
      link(repo, 'round', '../shared/a')
    },
    ({ repo }) => link(repo, '../shared/b', 'app.env'),
  ],
  [
    'a linked folder of the app',
    ({ repo, write }) => {
      write('packages/lib/index.js', 'lib 1')
      link(repo, 'src/lib', '../packages/lib')
    },
    ({ write }) => write('packages/lib/index.js', 'lib 2'),
  ],
  [
    'a linked folder that is not counted where it lies',
    ({ repo, write }) => {
      write('node_modules/lib/index.js', 'lib 1')
      link(repo, 'src/lib', '../node_modules/lib')
    },
    ({ write }) => write('node_modules/lib/index.js', 'lib 2'),
  ],
  [
    'a file that the lab file names in a linked folder outside the app',
    ({ repo, write }) => {
      link(repo, 'config', '../shared')
      const web = '  web:\n    build: ..\n    env_file: ["../config/app.env"]\n'
      write(LAB_COMPOSE_FILE, `services:\n${web}  db:\n    image: postgres:16\n`)
    },
    ({ write }) => write('../shared/app.env', 'GREETING=changed\n'),
  ],
  [
    'a file that an included file names in a linked folder outside the app',
    ({ repo, write }) => {
      link(repo, 'config', '../shared')
      write('../shared/web.yml', 'services:\n  web:\n    env_file:\n      - path: app.env\n')
      write(LAB_COMPOSE_FILE, 'include:\n  - ../config/web.yml\n')
    },
    ({ write }) => write('../shared/app.env', 'GREETING=changed\n'),
  ],
  [
    '.kovo/ itself, outside the app',
    ({ repo }) => {
      renameSync(join(repo, '.kovo'), join(repo, '../shared/lab'))
      link(repo, '.kovo', '../shared/lab')
    },
    ({ write }) => write('../shared/lab/seed.sql', 'insert 1;'),
  ],
]) {
  test(`a change behind a link starts the lab again, once: ${what}`, async t => {
    const app = appLab(t)
    const { boot, write } = app
    // The app is a folder of a repository that shares files with it.
    mkdirSync(join(app.repo, '../.git'))
    write('../shared/app.env', 'GREETING=hi\n')
    make(app)
    await boot(...ENTRY)
    assert.equal((await boot()).started, false, 'nothing changed yet')
    change(app)
    assert.equal((await boot()).started, true, what)
    assert.equal((await boot()).started, false, 'asked again')
  })
}

test('links that lead around, and what no start reads behind a link, do not start the lab again', async t => {
  const { boot, repo, write } = appLab(t)
  write('../shared/app.env', 'GREETING=hi\n')
  write('.kovo/runs/latest.md', 'findings 1')
  link(repo, 'src/app', '..')
  link(repo, 'src/self', 'self')
  link(repo, 'src/above', '../..')
  link(repo, 'config', '../shared')
  link(repo, 'report.md', '.kovo/runs/latest.md')
  link(repo, 'reports', '.kovo/runs')
  await boot(...ENTRY)
  assert.equal((await boot()).started, false)
  write('../shared/app.env', 'GREETING=changed\n')
  write('../shared/more/new.txt', 'nobody names this')
  write('.kovo/runs/latest.md', 'findings 2')
  assert.equal((await boot()).started, false)
})

test('.kovo/ linked to another folder of the app: what Kovo writes there is no change', async t => {
  const { boot, repo, write } = appLab(t)
  mkdirSync(join(repo, 'ops'))
  renameSync(join(repo, '.kovo'), join(repo, 'ops/lab'))
  link(repo, '.kovo', 'ops/lab')
  await boot(...ENTRY)
  write('.kovo/runs/run-1/report.md', 'findings')
  assert.equal((await boot()).started, false)
  write('.kovo/seed.sql', 'insert 1;')
  assert.equal((await boot()).started, true)
})

test('a boot that is already under way, such as one that setup began, says that it takes no entry from this call', async t => {
  const { run, home, repo, lab } = appLab(t)
  const task = { ...{ composeFile: LAB_COMPOSE_FILE, projectId: null, force: false }, repo }
  Object.assign(task, { learnBuildHosts: false, source: { kind: 'not_copied' }, kind: 'lab_boot' })
  assert.ok(takeJob(home, labJobName(repo), { ...task, service: null, port: null }, Date.now()))
  const asked = await run(...ENTRY)
  assert.match(asked.data.message, /in progress.*did not take --service and --port from this call/)
  assert.match(asked.data.message, /run this command again with both/)
  assert.doesNotMatch((await run()).data.message, /did not take/)
  assert.equal(lab.ups, 0)
})

test('a boot under way that has the entry already does not say that it was not taken', async t => {
  const { run, home, repo } = appLab(t)
  const task = { kind: 'lab_boot', repo, composeFile: LAB_COMPOSE_FILE, service: 'web', port: 3000 }
  assert.ok(takeJob(home, labJobName(repo), task, Date.now()))
  assert.doesNotMatch((await run(...ENTRY)).data.message, /did not take/)
})

const OLDER =
  /files changed after this start had read them, so the lab runs the app as it was before\./

test('a boot that ended while nobody waited answers the next call, unless the app changed since', async t => {
  const { run, boot, leave, write, lab } = appLab(t)
  await (
    await leave()
  )()
  const kept = await boot()
  assert.deepEqual([kept.started, lab.ups], [false, 1], 'nothing changed')
  assert.doesNotMatch(kept.data.message, OLDER)
  assert.equal((await boot()).started, false)

  const changes = [
    () => write('src/main.js', 'app 2'),
    () => write('src/new.js', 'more'),
    () => write('.kovo/.env', 'API_KEY=another\n'),
  ]
  for (const change of changes) {
    await (
      await leave(() => run('--force'))
    )()
    const before = lab.ups
    change()
    const anew = await boot()
    assert.deepEqual([anew.started, lab.ups], [true, before + 1], String(change))
    assert.doesNotMatch(anew.data.message, OLDER)
    assert.equal((await boot()).started, false, 'asked again')
  }
})

test('a boot during which the app changed says so, whoever reads its answer, and the next one has the change', async t => {
  const { run, boot, leave, write, lab } = appLab(t)
  lab.midBuild = () => write('src/main.js', 'edited meanwhile')
  const waited = await run(...ENTRY)
  const end = await leave(() => run('--force'))
  await end()
  lab.midBuild = () => {}
  // As a lab does that writes into the app folder all the time: its answer has to arrive.
  write('src/main.js', 'and once more')
  const later = await run()
  assert.equal(later.started, false)
  for (const { status, data, remediation } of [waited, later]) {
    assert.equal(status, 'ok')
    assert.match(data.message, OLDER)
    assert.match(data.message, /`kovo lab boot --repo \S+ --json` starts it with the changes\./)
    assert.match(remediation[0].command, /^kovo lab boot /)
  }
  const anew = await boot()
  assert.equal(anew.started, true)
  assert.doesNotMatch(anew.data.message, OLDER)
})

test('a failed boot that nobody read is told once, also when the lab file was repaired since', async t => {
  const { run, boot, leave, write, lab } = appLab(t)
  write('.kovo/lab.json', '{ broken')
  await (
    await leave()
  )()
  write('.kovo/lab.json', '{}')
  const failed = await run()
  assert.deepEqual([failed.status, failed.started], ['lab_boot_failed', false])
  assert.equal((await boot(...ENTRY)).started, true)
  assert.equal(lab.ups, 1)
})

test('kovo wait, status and setup hold the answer of such a boot to the same rule', async t => {
  const { cli, leave, write, lab, repo, setupDeps } = appLab(t)
  // From before setup started: it takes the lab file for finished.
  utimesSync(join(repo, LAB_COMPOSE_FILE), 1, 1)
  const call = async (args, more = {}) => {
    const { envelope } = await cli([...args, '--json'], { setup: setupDeps, ...more })
    assert.equal(envelope.status, 'ok', JSON.stringify(envelope))
    return envelope
  }
  const setup = more => call(['setup', '--skip-model-key', '--app-current'], more)
  await call(['lab', 'boot', '--plan', ...ENTRY])
  await (
    await leave(setup)
  )()
  assert.doesNotMatch((await call(['status'])).data.message, OLDER)
  write('src/main.js', 'app 2')
  for (const command of ['wait', 'status']) {
    const { data } = await call([command])
    assert.match(
      data.message,
      /^Starting the app in the lab is done\. The app's files changed after/,
    )
    assert.equal(data.message.match(/files changed after/g).length, 1, data.message)
    assert.match(data.next.command, /^kovo lab boot /)
  }
  assert.equal(lab.ups, 1)
  // A restore would bring the old code back.
  lab.midBuild = () => write('src/main.js', 'app 3')
  const done = await setup()
  assert.equal(lab.ups, 2)
  assert.equal(done.data.complete, true)
  const [{ message }] = done.warnings.filter(({ code }) => code === 'lab_runs_older_files')
  assert.match(message, OLDER)
  assert.match(message, /`kovo lab boot --repo \S+ --json` starts it with the changes\./)
})

// ---- What every start finds again ----

const silent = {
  ...{ env: {}, platform: 'linux', stdout: () => {}, stderr: () => {} },
  runner: async command => assert.fail(`Unexpected process ${command}`),
}
const LIVE_KEY = ['sk', 'live', 'a1B2c3D4e5F6g7H8i9J0k1L2'].join('_')

test('a boot warned of a live key in a committed file and nobody read it: each later start of the lab says it, until it is repaired', async t => {
  const { boot, run, leave, lab, home, repo, project, cli, write, setup, setupDeps } = appLab(t)
  write('.env', `GREETING=hi\nSTRIPE_SECRET_KEY=${LIVE_KEY}\n`)
  const command = async (...args) => {
    const { envelope, stdout } = await cli([...args, '--json'], { setup: setupDeps })
    assert.ok(!stdout.includes(LIVE_KEY), 'the value is never shown')
    assert.equal(envelope.status, 'ok', stdout)
    return envelope.warnings.filter(({ code }) => code === 'committed_vendor_key')
  }
  await boot(...ENTRY)
  await command('setup', '--app-current', '--skip-model-key')
  const isDown = () => {
    Object.assign(lab, { states: {}, answers: false })
    markStoppedByDown(home, project, repo)
  }
  const isRestarted = () => Object.assign(lab, { isHalf: true })
  const end = await leave(() => run('--force'))
  await end()
  const unread = readJob(home, labJobName(repo)).result.warnings
  assert.deepEqual(
    unread.map(({ code }) => code),
    ['committed_vendor_key'],
  )

  /** What `kovo up` does for the labs once Kovo runs; setup is the next to read how it ended. */
  const up = async () => {
    const host = { ...silent, homedir: dirname(home), cwd: repo }
    const deps = { ...jobDeps, ...setup, ...setupDeps }
    await startStoppedLabs(createContext(host), home, deps, null, 'all')
    assert.equal(readJob(home, labJobName(repo)).task.kind, 'lab_restore')
    return command('setup')
  }
  const starts = [
    ['kovo down, then kovo setup', isDown, () => command('setup')],
    ['kovo down, then kovo up', isDown, up],
    ['a restart of the computer', isRestarted, () => command('setup')],
  ]
  const said = async () => {
    const all = []
    for (const [what, stops, next] of starts) {
      stops()
      const { ups } = lab
      const found = await next()
      assert.equal(lab.ups, ups + 1, `${what} starts the lab once`)
      all.push(found.map(({ message }) => message.split(' to a value')[0]))
      assert.deepEqual(await command('setup'), [], `${what}: said once`)
    }
    return all
  }
  const named = ['.env:2 sets STRIPE_SECRET_KEY']
  assert.deepEqual(await said(), [named, named, named])
  write('.kovo/.env', 'STRIPE_SECRET_KEY=fake\n')
  assert.deepEqual(await said(), [[], [], []], 'the lab has another value')
  rmSync(join(repo, '.kovo/.env'))
  write('.env', 'GREETING=hi\n')
  assert.deepEqual(await said(), [[], [], []], 'the key is gone')
})

test("a restore finds the rest of what the app's files say as a boot does, and a git that fails is said and stops nothing", async t => {
  const { boot, restore, write, home } = appLab(t)
  write('yarn.lock', 'better-auth@^1.7.0:\n  version "1.7.12"\n')
  const booted = await boot(...ENTRY)
  const codes = ({ warnings }) => warnings.map(({ code }) => code)
  assert.deepEqual(codes(booted), ['old_better_auth'])
  assert.deepEqual(codes(await restore()), ['old_better_auth'])
  write('yarn.lock', 'better-auth@^1.7.0:\n  version "1.7.16"\n')
  assert.deepEqual(codes(await restore()), [])

  const repo = join(home, 'git-app')
  mkdirSync(join(repo, '.git'), { recursive: true })
  const account = { email: 'ada@app-a.test', roles: ['admin'], groups: [], provider: null }
  const signIn = { kind: 'on', providers: [{ kind: 'google' }], accounts: [account] }
  const neon = { entry: { warnings: (_on, form) => [{ code: `neon_${form}` }] }, on: {} }
  const found = await foundInFiles(async () => failed('detected dubious ownership'), {
    ...{ repo, model: {}, names: {}, form: 'plain' },
    ...{ signIn, signInServices: [neon] },
  })
  const [unread, ...rest] = found
  assert.equal(unread.code, 'lab_not_looked_at')
  assert.match(unread.message, /live key at this start of the lab: .*detected dubious ownership/)
  assert.deepEqual(codes({ warnings: rest }), ['google_sends_no_roles', 'neon_plain'])
})
