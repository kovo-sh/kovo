// What a review of Kovo's setup code found: a kept lab stays marked until it runs again, a container listing that fails starts
// nothing, the printed delete commands work on a half-built lab, `kovo upgrade` does not call an open update done, the first
// HTTPS page names the token it accepts, and the image check reads past flags without a value.
// Hermetic: temp homes, a fake Docker and GitHub, the real server on 127.0.0.1 and the real static check process.
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { request } from 'node:http'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { publishJob, readJob } from '../packages/cli/src/background-job.mjs'
import { labProjectName } from '../packages/cli/src/lab-engine.mjs'
import { isKeptByUninstall, markKeptByUninstall } from '../packages/cli/src/lab-folders.mjs'
import { labJobName } from '../packages/cli/src/setup-job-poll.mjs'
import { resolveStackConfig } from '../packages/cli/src/stack-engine.mjs'
import { cmdUpgrade } from '../packages/cli/src/stack-upgrade.mjs'
import { dockerPurge } from '../packages/cli/src/uninstall-docker.mjs'
import { createContext } from '../packages/cli/src/util.mjs'
import { createKovoLocalServer } from '../scripts/serve.ts'
import { harness } from './helpers/cli-setup-harness.ts'
import { listenOnFreePort } from './helpers/kovo-server.ts'
import { recordStartedLab } from './helpers/started-lab.mjs'

const ROOT = resolve(import.meta.dirname, '..')
const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const no = stderr => ({ code: 1, stdout: '', stderr })
const temp = t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-review-findings-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

// ---- A lab a plain uninstall kept ----

/** A new install beside a kept lab. `docker.listing`: what `docker ps` answers; `restores`: the restores that ended ready. */
function keptLab(t) {
  const h = harness(t)
  const project = labProjectName(h.repo)
  const restore = {
    ...{ args: ['-p', project], override: '{}', service: 'web', network: `${project}_default` },
    ...{ alias: 'web', root: h.repo, composeFile: '.kovo/lab.compose.yml' },
  }
  const record = { projectId: 'project-1', origin: 'http://web:3000', restore, hostPorts: [] }
  recordStartedLab(h.home, project, h.repo, record)
  markKeptByUninstall(h.home, project)
  const docker = { listing: ok('c0ffee\n') }
  const restores = []
  const ready = {
    ...{ kind: 'ready', origin: 'http://web:3000', projectId: 'project-1', vendors: [] },
    ...{ services: [{ name: 'web', healthy: true }], blockedHosts: [], baseImageRegistries: [] },
    ...{ warnings: [], buildHosts: { kind: 'not_built' } },
  }
  h.setup.labEngine = () => ({ docker: async () => docker.listing })
  h.setup.labRestore = async () => {
    restores.push(h.repo)
    return ready
  }
  const again = (options = {}) =>
    h.cli(['setup', '--json', '--skip-model-key', '--app-current'], options)
  const isKept = () => isKeptByUninstall(h.home, project)
  const booted = () => h.calls.includes('lab_boot')
  return { ...h, docker, restores, again, isKept, booted }
}

test('a restore that is killed is started again by the next setup call, and the seeds do not run again', async t => {
  const pc = keptLab(t)
  // The first restore hangs in a job that outlives the setup call.
  const { labRestore, spawnJob } = pc.setup
  const begun = Promise.withResolvers()
  pc.setup.labRestore = () => {
    begun.resolve()
    return new Promise(() => {})
  }
  pc.setup.spawnJob = (ctx, deps) => async (home, name, task, startedAt) => {
    const run = spawnJob(ctx, deps)(home, name, task, startedAt)
    await (task.kind === 'lab_restore' ? begun.promise : run)
    return process.pid
  }
  let now = Date.now()
  const first = await pc.again({ now: () => now, sleep: async ms => void (now += ms) })
  assert.equal(first.data.next.kind, 'running', first.stdout)

  const name = labJobName(pc.repo)
  const killed = spawnSync(process.execPath, ['-e', '']).pid
  publishJob(pc.home, name, { ...readJob(pc.home, name), pid: killed, identity: null })
  Object.assign(pc.setup, { labRestore, spawnJob })
  const done = await pc.again()
  assert.equal(done.data.complete, true, done.stdout)
  assert.deepEqual(pc.restores, [pc.repo])
  assert.ok(!pc.booted(), 'a boot would run the seeds again')
  assert.ok(!pc.isKept(), 'the restore ended ready')
})

test('a restore that fails keeps the mark, so the next setup call restores and does not boot', async t => {
  const pc = keptLab(t)
  const { labRestore } = pc.setup
  pc.setup.labRestore = async () => {
    throw new Error('the engine went away')
  }
  assert.equal((await pc.again()).envelope.status, 'lab_boot_failed')
  assert.ok(pc.isKept())
  pc.setup.labRestore = labRestore
  assert.equal((await pc.again()).data.complete, true)
  assert.deepEqual(pc.restores, [pc.repo])
  assert.ok(!pc.booted())
})

test('a boot the agent asks for replaces the kept lab', async t => {
  const pc = keptLab(t)
  pc.docker.listing = no('Cannot connect to the Docker daemon')
  await pc.again()
  assert.ok(pc.isKept())
  assert.equal((await pc.cli(['lab', 'boot', '--json'])).envelope.status, 'ok')
  assert.ok(pc.booted())
  assert.ok(!pc.isKept())
})

test('a container listing that fails is reported, and boots nothing', async t => {
  const pc = keptLab(t)
  pc.docker.listing = no('Cannot connect to the Docker daemon')
  const { envelope, data } = await pc.again()
  assert.equal(envelope.status, 'error')
  assert.match(data.message, /did not list its containers: Cannot connect to the Docker daemon/)
  assert.equal(data.complete, false)
  // `kovo lab boot` would run the seeds again.
  for (const { command } of [data.next, ...envelope.remediation])
    assert.equal(command, 'kovo setup --json')
  assert.ok(!pc.booted())
  assert.deepEqual(pc.restores, [])

  pc.docker.listing = ok('c0ffee\n')
  assert.equal((await pc.again()).data.complete, true)
  assert.deepEqual(pc.restores, [pc.repo])
  assert.ok(!pc.booted())
})

// ---- The printed delete commands ----

const PROJECT = 'com.docker.compose.project'
const BUILD = 'sh.kovo.lab-build'

/** A Docker of the user's with labs in it. Like the real one, it removes no volume or network a container uses. */
function usersDocker(lab, { finished }) {
  const state = { container: [], volume: [], network: [] }
  const add = (kind, name, labels, uses = {}) =>
    state[kind].push({ name, labels, volumes: [], networks: [], ...uses })
  const cache = `buildx_buildkit_${lab}-build0_state`
  const net = `${lab}_kovo-build`
  add('volume', cache, {})
  add('network', net, { [PROJECT]: lab, [BUILD]: lab })
  add('container', `buildx_buildkit_${lab}-build0`, {}, { volumes: [cache], networks: [net] })
  add('container', `${lab}-kovo-egress-build`, { [BUILD]: lab }, { networks: [net] })
  if (finished) {
    add('volume', `${lab}_db`, { [PROJECT]: lab })
    add('container', `${lab}-db-1`, { [PROJECT]: lab }, { volumes: [`${lab}_db`] })
  }
  add('volume', 'users-own', {})
  add('container', 'users-app', {}, { volumes: ['users-own'] })
  const shown = {
    container: c => ({
      ...{ Id: c.name, Name: `/${c.name}`, Image: '', Ref: 'app:1', Labels: c.labels, Created: '' },
      Mounts: c.volumes.map(Name => ({ Type: 'volume', Name })),
      Networks: Object.fromEntries(c.networks.map(n => [n, {}])),
      ...{ id: c.name, policy: { Name: 'no', MaximumRetryCount: 0 } },
      state: { Status: c.running ? 'running' : 'exited', ExitCode: 0, Error: '', StartedAt: '' },
    }),
    volume: v => ({ Name: v.name, Labels: v.labels, CreatedAt: '' }),
    network: n => ({ Name: n.name, Labels: n.labels }),
  }
  const list = (rows, args) => {
    const [, key, value] =
      /^label=([^=]+)(?:=(.*))?$/.exec(args[args.indexOf('--filter') + 1]) ?? []
    const label = /\{\{\.Label "([^"]+)"\}\}/.exec(args.at(-1))?.[1]
    const found = rows.filter(
      ({ labels }) =>
        key === undefined || (key in labels && (value === undefined || labels[key] === value)),
    )
    return ok(found.map(r => `${label === undefined ? r.name : r.labels[label]}\n`).join(''))
  }
  const remove = (kind, names) => {
    for (const name of names) {
      const user = state.container.find(c => c[`${kind}s`]?.includes(name))
      if (user !== undefined) return no(`${name} is in use - [${user.name}]`)
      state[kind] = state[kind].filter(row => row.name !== name)
    }
    return ok()
  }
  const run = args => {
    const [group, verb] = args
    const names = args.slice(2).filter(arg => !arg.startsWith('-'))
    // Everything here is stopped already.
    if (group === 'ps') return args.includes('-q') ? ok() : list(state.container, args)
    if (group === 'rm')
      return remove(
        'container',
        args.slice(1).filter(a => !a.startsWith('-')),
      )
    if (group === 'compose') {
      const isOf = row => row.labels[PROJECT] === args[args.indexOf('-p') + 1]
      state.container = state.container.filter(c => !isOf(c))
      // Compose finds a network by its own label too, which the build network does not have.
      return remove(
        'volume',
        state.volume.filter(isOf).map(v => v.name),
      )
    }
    assert.ok(group in shown, `unexpected docker ${args.join(' ')}`)
    if (verb === 'ls') return list(state[group], args)
    if (verb === 'rm') return remove(group, names)
    assert.equal(verb, 'inspect', `unexpected docker ${args.join(' ')}`)
    const rows = state[group].filter(row => args.includes(row.name))
    return ok(rows.map(row => `${JSON.stringify(shown[group](row))}\n`).join(''))
  }
  return { state, run }
}

for (const finished of [true, false]) {
  const what = finished
    ? 'a kept lab whose rebuild was cut off'
    : 'a lab whose first build was cut off'
  test(`the printed commands delete all of ${what}`, async t => {
    const homedir = temp(t)
    const home = join(homedir, '.kovo')
    const lab = 'kovo-lab-shop-0123abcd'
    const docker = usersDocker(lab, { finished })
    const ctx = createContext({
      ...{ env: {}, homedir, platform: 'linux', stdout: () => {}, stderr: () => {} },
      runner: async (_command, args) => docker.run(args),
    })
    const argv = prefix => args => [...prefix, ...args]
    ctx.stackRuntime = {
      ...{ kind: 'ready', engine: 'docker' },
      ...{ dockerArgv: argv(['docker']), composeArgv: argv(['docker', 'compose']) },
    }
    const config = resolveStackConfig(ctx, home)
    const purge = dockerPurge(ctx, { home, config, ownedRuntime: false })
    const step = await purge.keepLabs()
    assert.equal(step.kind, finished ? 'done' : 'skipped', JSON.stringify(step))
    // The answer prints these (`plain-uninstall-keeps-labs.test.mjs`).
    const note = JSON.stringify(purge.report)
    const commands = purge.report.kept.flatMap(({ remove }) => remove).map(([, ...args]) => args)
    assert.ok(commands.length >= 3, note)
    for (const args of commands) {
      const { code, stderr } = docker.run(args)
      assert.equal(code, 0, `docker ${args.join(' ')}: ${stderr}`)
    }
    const left = Object.values(docker.state).flatMap(rows => rows.map(row => row.name))
    assert.deepEqual(left, ['users-app', 'users-own'], note)
  })
}

// ---- kovo upgrade on a git install ----

test('kovo upgrade is `ok` only when the git install is current; with a newer commit it is open, with the line to run', async t => {
  const home = temp(t)
  const upgrade = async (newest, flags) => {
    let stdout = ''
    const ctx = createContext({
      ...{ env: {}, homedir: home, platform: 'linux', stderr: () => {} },
      runner: async () => assert.fail('no process starts'),
      request: async () => ({ status: 200, headers: {}, text: newest.repeat(40) }),
      stdout: text => (stdout += text),
    })
    const server = { kind: 'exact', imageTag: 'sha-aaaaaaa' }
    const source = { kind: 'installed', ref: 'main', commit: 'a'.repeat(40), server, behind: null }
    const code = await cmdUpgrade({ ...ctx, installSource: () => source }, { dir: home, ...flags })
    return { code, stdout }
  }
  const newer = await upgrade('b', { json: true })
  const open = JSON.parse(newer.stdout)
  assert.deepEqual([newer.code, open.status, open.exitCode], [4, 'env_missing', 4], newer.stdout)
  assert.equal(open.data.complete, false)
  assert.match(open.remediation[0].command, /^curl .*KOVO_INSTALL_REF=main sh -s -- --no-setup$/)
  assert.equal((await upgrade('b', {})).code, 4, 'the same exit code without --json')

  const current = await upgrade('a', { json: true })
  const done = JSON.parse(current.stdout)
  assert.deepEqual([current.code, done.status, done.remediation], [0, 'ok', []], current.stdout)
  assert.equal((await upgrade('a', {})).code, 0)
})

// ---- The first page of an HTTPS host ----

test('the first page of an HTTPS host names the start token it accepts, whoever started Kovo', async t => {
  const before = process.env.KOVO_STARTED_BY
  const setStarter = value => {
    if (value === undefined) delete process.env.KOVO_STARTED_BY
    else process.env.KOVO_STARTED_BY = value
  }
  t.after(() => setStarter(before))
  for (const starter of ['kovo-cli', undefined]) {
    setStarter(starter)
    const directory = temp(t)
    const { local, port } = await listenOnFreePort(at =>
      createKovoLocalServer({ app: { fetch: () => new Response('app') }, directory, port: at }),
    )
    t.after(() => local.server.close())
    const page = headers =>
      new Promise((done, fail) => {
        const req = request({ host: '127.0.0.1', port, path: '/', headers }, res => {
          let html = ''
          res
            .on('data', chunk => (html += chunk))
            .on('end', () => done({ status: res.statusCode, html }))
        })
        req.on('error', fail).end()
      })
    const first = await page({ host: 'kovo.example.com', 'x-forwarded-proto': 'https' })
    assert.equal(first.status, 401)
    assert.match(first.html, /will pin <code>https:\/\/kovo\.example\.com<\/code>/)
    assert.match(first.html, /<pre>docker compose exec kovo cat \/data\/bootstrap<\/pre>/)
    assert.match(first.html, /Paste the one-time setup token/)
    assert.doesNotMatch(first.html, /kovo login/)
    // On this computer `kovo login` works.
    const here = await page({ host: `127.0.0.1:${port}` })
    assert.equal(/<pre>kovo login<\/pre>/.test(here.html), starter === 'kovo-cli')
  }
})

// ---- The image check ----

test('the image check finds the image after flags with and without a value, tagged or not', t => {
  const root = temp(t)
  const file = join(root, 'packages/cli/src/a.mjs')
  mkdirSync(join(file, '..'), { recursive: true })
  const digest = `sha256:${'a'.repeat(64)}`
  const lines = [
    ["docker(['run', '--rm', 'tool-a:1'])", 'tool-a:1'],
    ["docker(['run', '--rm', 'tool-b'])", 'tool-b'],
    [
      "docker(['run', '-it', '-p80:80', '-e', 'MODE=x', '--name', 'box', 'tool-c', 'sh'])",
      'tool-c',
    ],
    ["docker(['create', '--read-only', '--user=node', ...mounts, 'tool-d', 'true'])", 'tool-d'],
    ["docker(['pull', '-q', 'tool-e'])", 'tool-e'],
    ["docker(['run', quiet ? '-d' : '-i', 'tool-f:1'])", 'tool-f:1'],
    ["docker(['docker', 'run', '--init', 'tool-g'])", 'tool-g'],
    // Values, the command of the container, a pinned image and one that is set elsewhere.
    [
      `docker(['run', '--rm', '--network', 'lab', '-v', 'data:/data', 'tool-h@${digest}', 'node:22'])`,
    ],
    ["docker(['run', '--rm', '--entrypoint', 'rm', image, '-rf', 'cache'])"],
    ["docker(['run', '--rm', image, 'sh', 'a:b'])"],
  ]
  writeFileSync(file, lines.map(([line]) => line).join('\n'))
  const args = ['scripts/check-repo-invariants.mts', '--root', root, '--only', 'cli-images-pinned']
  const { status, stdout, stderr } = spawnSync(process.execPath, args, {
    cwd: ROOT,
    encoding: 'utf8',
  })
  assert.equal(status, 1, stdout + stderr)
  const found = [...(stdout + stderr).matchAll(/a\.mjs:(\d+): the image (\S+)/g)]
  assert.deepEqual(
    found.map(([, line, image]) => [Number(line), image]),
    lines.flatMap(([, image], i) => (image === undefined ? [] : [[i + 1, image]])),
  )
})
