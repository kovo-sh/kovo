/**
 * A lab boot names the real fault and asks once (hermetic: fake engine and RPC, temp dirs, no Docker or network):
 *   - hosts the build gate blocked are `fixBy: build_hosts`, with the exact `.kovo/lab.json` `buildHosts` value
 *   - a broken registry connection (base image pull, build frontend, `compose up` pull) is `fixBy: network`, retry as is
 *   - the `--service/--port` choice is kept per lab, even when that boot fails, and dropped once it no longer fits
 *   - the candidate list is every declared port, whatever answered in time
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'
import { blockedLine, withEgressFakes } from './helpers/lab-egress-engine.ts'

const SRC = join(resolve(import.meta.dirname, '..'), 'packages', 'cli', 'src')
const load = file => import(pathToFileURL(join(SRC, file)).href)
const lab = await load('lab-boot.mjs')
const jobs = await load('setup-jobs.mjs')
const diagnostics = await load('lab-boot-diagnostics.mjs')

const KOVO_ID = 'kovo0000f00d'
const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const fail = stderr => ({ code: 1, stdout: '', stderr })
const RESET =
  'Error response from daemon: Get "https://registry-1.docker.io/v2/": read tcp 10.0.2.15:41022->44.208.254.194:443: read: connection reset by peer'

function fixture(t, { manifest, dockerfile } = {}) {
  const user = mkdtempSync(join(tmpdir(), 'kovo-lab-friction-'))
  t.after(() => rmSync(user, { recursive: true, force: true }))
  const repo = join(user, 'shop')
  mkdirSync(join(repo, '.kovo'), { recursive: true })
  writeFileSync(join(repo, '.kovo', 'lab.compose.yml'), 'services:\n  web:\n    build: ..\n')
  if (manifest) writeFileSync(join(repo, '.kovo', 'lab.json'), JSON.stringify(manifest))
  if (dockerfile) writeFileSync(join(repo, 'Dockerfile'), dockerfile)
  const project = lab.labProjectName(repo)
  const origin = (service, port) => `http://${lab.labAlias(project, service)}:${port}`
  return { repo, home: join(user, '.kovo-home'), project, origin }
}

const service = (...ports) => ({ image: 'app:1', expose: ports, networks: { default: null } })
const built = f => ({ ...service('3000'), image: undefined, build: { context: f.repo } })

/** Boot once on a fake engine; `answers(origin)` is the HTTP probe, `build` / `up` the compose results. */
function boot(f, services, { answers = () => ok('200\n'), build, up, flags, egress } = {}) {
  let clock = 0
  const model = {
    name: f.project,
    services,
    networks: { default: { name: `${f.project}_default` } },
  }
  const sleep = async ms => {
    clock += ms
  }
  const engine = {
    kovoProject: 'kovo',
    sandbox: { sleep },
    compose: async args => {
      let rest = args.slice(args.lastIndexOf('-f') + 2)
      while (rest[0] === '--env-file') rest = rest.slice(2)
      if (rest[0] === 'config') return ok(JSON.stringify(model))
      if (rest[0] === 'build') return build ?? ok()
      if (rest[0] === 'up') return up ?? ok()
      if (rest[0] === 'ps' && up) return ok()
      if (rest[0] === 'ps')
        return ok(
          Object.keys(services)
            .map(s => JSON.stringify({ Service: s, State: 'running', Health: '' }))
            .join('\n'),
        )
      if (rest[0] === 'logs') return ok()
      return assert.fail(`unexpected compose ${rest.join(' ')}`)
    },
    docker: async args => {
      const cmd = args.join(' ')
      if (cmd.startsWith('volume ls') || cmd.startsWith('ps -aq --filter')) return ok()
      if (cmd.startsWith('ps -q --filter')) return ok(`${KOVO_ID}\n`)
      if (cmd.includes('.Config.Env')) return ok('["KOVO_ALLOW_LOCAL_LAB=1"]\n')
      if (cmd.includes('.NetworkSettings.Networks')) return ok('{"kovo_default":{}}')
      if (args[0] === 'exec' && args[2] === 'node') return answers(args[5])
      if (args[0] === 'exec' && args[2] === 'id') return ok('10001\n')
      if (['network', 'cp', 'exec'].includes(args[0])) return ok()
      return assert.fail(`unexpected docker ${cmd}`)
    },
  }
  const rpc = async name => {
    if (name === 'workspaceData') return { projects: [] }
    if (name === 'projectData') return { assets: [] }
    if (name === 'createProject') return { id: 'project-new' }
    if (name === 'addProjectAsset') return { ok: true }
    if (name === 'registerLabVendorRoutes') return { hosts: [] }
    return assert.fail(name)
  }
  const ctx = {
    cwd: f.repo,
    now: () => clock,
    sleep,
    runner: async () => assert.fail('a plain folder never runs git'),
  }
  return lab.labBoot(ctx, {
    repo: f.repo,
    labSource: async () => ({ kind: 'host', path: f.repo }),
    composeFile: lab.LAB_COMPOSE_FILE,
    service: flags?.service ?? null,
    port: flags?.port ?? null,
    engine: withEgressFakes(engine, egress),
    rpc,
    home: f.home,
    enableLocalLab: async () => assert.fail('consent already given'),
    onProgress: () => {},
    knownProjectId: null,
  })
}

test('blocked build downloads: fixBy build_hosts, the hosts named, and the whole buildHosts value to set', async t => {
  const f = fixture(t, { manifest: { buildHosts: ['downloads.example.com'] } })
  const result = await boot(
    f,
    { web: built(f) },
    {
      build: fail(
        '#9 3.1 go: github.com/a/b@v1.0.0: Get "https://storage.googleapis.com/proxy-golang-org-prod/x.zip": Forbidden\n' +
          '#9 ERROR: process "/bin/sh -c go mod download" did not complete successfully: exit code: 1',
      ),
      egress: {
        buildLog:
          blockedLine('build', 'storage.googleapis.com') +
          blockedLine('build', 'cdn.alpinelinux.org'),
      },
    },
  )
  assert.equal(result.kind, 'failed')
  assert.equal(result.stage, 'build')
  assert.equal(result.fixBy, 'build_hosts')
  assert.ok(
    result.hint.includes(
      '`"buildHosts": ["cdn.alpinelinux.org","downloads.example.com","storage.googleapis.com"]` in .kovo/lab.json',
    ),
    result.hint,
  )
  assert.match(result.hint, /the build log names storage\.googleapis\.com\)/)
  assert.doesNotMatch(result.hint, /lab\.compose\.yml/)
  const [fix] = jobs.labBootFixes(result)
  assert.match(fix.text, /buildHosts/)
  assert.equal(fix.command, 'kovo lab boot --json')
})

test('a registry connection reset is a network fault to retry, at every place the engine pulls', async t => {
  const pulling = fixture(t)
  const up = await boot(pulling, { web: service('3000') }, { up: fail(RESET) })
  const basing = fixture(t, { dockerfile: 'FROM node:22\n' })
  const base = await boot(basing, { web: built(basing) }, { egress: { pull: () => fail(RESET) } })
  const building = fixture(t)
  const frontend = await boot(
    building,
    { web: built(building) },
    {
      build: fail(
        `#2 ERROR: failed to do request: Head "https://registry-1.docker.io/v2/": ${RESET}`,
      ),
    },
  )
  for (const [result, stage] of [
    [up, 'start'],
    [base, 'build'],
    [frontend, 'build'],
  ]) {
    assert.equal(result.kind, 'failed')
    assert.equal(result.stage, stage)
    assert.equal(result.fixBy, 'network', result.hint)
    assert.match(result.hint, /connection reset by peer/)
    assert.match(result.hint, /change nothing and run `kovo lab boot --json` again/)
    assert.match(jobs.labBootFixes(result)[0].text, /Retry unchanged/)
  }
})

test('other start and build failures stay the lab file: bad image, refused registry, a build step of its own', async t => {
  for (const stderr of [
    'Error response from daemon: pull access denied for nope, repository does not exist',
    'Error response from daemon: Get "http://localhost:5000/v2/": dial tcp 127.0.0.1:5000: connect: connection refused',
    'dependency failed to start: container web exited (1)',
  ]) {
    const result = await boot(fixture(t), { web: service('3000') }, { up: fail(stderr) })
    assert.equal(result.fixBy, 'compose_file', stderr)
  }
  const step =
    '#7 2.0 Error: connection reset by peer\n#7 ERROR: process "/bin/sh -c npm test" did not complete'
  const f = fixture(t)
  assert.equal((await boot(f, { web: built(f) }, { build: fail(step) })).fixBy, 'compose_file')
  const socket =
    'error during connect: read unix @->/run/docker.sock: read: connection reset by peer'
  assert.equal(diagnostics.diagnoseRegistryFault('Starting the lab', socket).kind, 'none')
  const busy = 'received unexpected HTTP status: 503 Service Unavailable'
  assert.equal(diagnostics.diagnoseRegistryFault('Starting the lab', busy).kind, 'network')
})

test('the --service/--port choice is remembered, even when that boot failed, until the lab file drops it', async t => {
  const f = fixture(t)
  const services = { api: service('8000'), web: service('3000') }
  const asked = await boot(f, services)
  assert.equal(asked.kind, 'needs_human')

  const failed = await boot(f, services, {
    flags: { service: 'web', port: 3000 },
    up: fail('dependency failed to start: container web exited (1)'),
  })
  assert.equal(failed.kind, 'failed')
  const plain = await boot(f, services)
  assert.equal(plain.kind, 'ready', JSON.stringify(plain))
  assert.equal(plain.origin, f.origin('web', 3000))

  // Flags win and replace the saved choice.
  assert.equal(
    (await boot(f, services, { flags: { service: 'api' } })).origin,
    f.origin('api', 8000),
  )
  assert.equal((await boot(f, services)).origin, f.origin('api', 8000))

  // The chosen port or service is gone from the lab file: ask again.
  const moved = { api: service('8001'), web: service('3000') }
  assert.equal((await boot(f, moved)).kind, 'needs_human')
  assert.equal((await boot(f, { web: service('3000'), www: service('80') })).kind, 'needs_human')
})

test('a choice settled by probing one service is remembered; an entry Kovo found alone is not', async t => {
  const f = fixture(t)
  const services = { api: service('8000'), web: service('3000', '9229') }
  const only = origin => ({
    answers: o => (o === origin ? ok('200\n') : fail('HPE_INVALID_CONSTANT')),
  })
  assert.equal((await boot(f, services, only(f.origin('api', 8000)))).kind, 'ready')
  assert.equal((await boot(f, services)).kind, 'needs_human', 'the probed entry was not a choice')
  const picked = await boot(f, services, {
    ...only(f.origin('web', 3000)),
    flags: { service: 'web' },
  })
  assert.equal(picked.origin, f.origin('web', 3000))
  assert.equal((await boot(f, services)).origin, f.origin('web', 3000))
})

test('candidates are every declared port in a fixed order, whichever answered in time', async t => {
  const services = { web: service('3000'), admin: service('3001'), api: service('8000') }
  const all = [
    { service: 'admin', port: 3001 },
    { service: 'api', port: 8000 },
    { service: 'web', port: 3000 },
  ]
  for (const slow of ['admin', 'api', 'web']) {
    const f = fixture(t)
    const result = await boot(f, services, {
      answers: o => (o.includes(`-${slow}:`) ? fail('ECONNREFUSED') : ok('200\n')),
    })
    assert.equal(result.kind, 'needs_human')
    assert.deepEqual(result.candidates, all)
  }
})
