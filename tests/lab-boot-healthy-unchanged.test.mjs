/**
 * `kovo lab boot --json` is also how an agent follows a start. Asked once more about a healthy lab that nothing changed in,
 * it answers at once with what the finished start said; anything that changed, a lab that no longer runs, and `--force`
 * start the lab as before. The real command, job, boot and liveness code run over a stateful fake engine: no Docker.
 */
import assert from 'node:assert/strict'
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { labBoot, LAB_COMPOSE_FILE, labProjectName } from '../packages/cli/src/lab-boot.mjs'
import { labLive } from '../packages/cli/src/lab-restore.mjs'
import { runCli } from '../packages/cli/src/cli.mjs'
import { cmdLabBoot } from '../packages/cli/src/setup-lab-commands.mjs'
import { createContext } from '../packages/cli/src/util.mjs'
import { harness } from './helpers/cli-setup-harness.ts'
import { withEgressFakes } from './helpers/lab-egress-engine.ts'

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const failed = stderr => ({ code: 1, stdout: '', stderr })

/**
 * An app with a lab, and `boot(...flags)` on it. `lab.ups` counts the starts, `lab.states` is what each container does now
 * and `lab.answers` whether the app answers Kovo. The app is built; its database is not.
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
  const fake = {
    kovoProject: 'kovo',
    compose: async args => {
      if (args.includes('config')) return ok(JSON.stringify(model))
      if (args.includes('build')) lab.midBuild()
      if (args.includes('up') && !args.includes('kovo-egress')) {
        lab.ups += 1
        lab.states = { web: 'running', db: 'running' }
        lab.answers = true
      }
      if (!args.includes('ps')) return ok()
      const rows = Object.entries(lab.states).map(([Service, State]) => ({
        Service,
        State,
        Health: '',
      }))
      return ok(rows.map(row => JSON.stringify(row)).join('\n'))
    },
    docker: async args => {
      const cmd = args.join(' ')
      if (cmd.startsWith('ps -q --filter')) return ok('kovo0000f00d\n')
      if (cmd.includes('.Config.Env')) return ok('["KOVO_ALLOW_LOCAL_LAB=1"]\n')
      if (cmd.includes('.NetworkSettings.Networks')) return ok('{"kovo_default":{}}')
      if (args[0] === 'exec' && args[2] === 'node')
        return lab.answers ? ok('200\n') : failed('ECONNREFUSED')
      if (args[0] === 'exec' && args[2] === 'id') return ok('10001\n')
      return ok()
    },
  }
  const reached = { kovoEgress: 'reached', phase: 'build', host: 'files.example', via: 'proxy' }
  const engine = withEgressFakes(fake, { calls: [], buildLog: `${JSON.stringify(reached)}\n` })
  const answers = {
    workspaceData: { projects: [] },
    createProject: { id: '00000000-0000-4000-8000-0000000000b1' },
    registerLabVendorRoutes: { hosts: [] },
  }
  const setup = {
    labEngine: () => engine,
    labBoot: (ctx, input) =>
      labBoot(ctx, { ...input, rpc: async name => answers[name] ?? assert.fail(name) }),
    labLive: (ctx, labEngine, home, repo) =>
      labLive(ctx, labEngine, home, repo, async () => true, ctx.now()),
  }
  const boot = async (...flags) => {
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
      await runCli(['lab', 'boot', '--json', '--repo', h.repo, ...flags], { ...host, setup: deps })
    else {
      const ctx = { ...createContext(host), installSource: () => lab.install }
      await cmdLabBoot(ctx, { json: true, repo: h.repo }, deps)
    }
    const { status, data } = JSON.parse(stdout)
    assert.equal(status, 'ok', stdout)
    return { data, started: lab.ups > before }
  }
  return { ...h, lab, write, boot }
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

test('an edit made while the lab was starting is a change that this start did not have', async t => {
  const { boot, lab, write } = appLab(t)
  lab.midBuild = () => write('src/main.js', 'edited meanwhile')
  assert.equal((await boot(...ENTRY)).started, true)
  lab.midBuild = () => {}
  assert.equal((await boot()).started, true)
  assert.equal((await boot()).started, false)
})
