/**
 * `kovo lab boot` names where the lab's data is, and says what a scan can prove there when it makes no private copy of it. The
 * scan's report repeats it under "Not tested". Whether there is a copy is the server's own answer, from the rule a run opens with.
 * The real command, job, boot, export and server handlers run over a fake engine and temp dirs: no Docker, no network.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { runCli } from '../packages/cli/src/cli.mjs'
import { labBoot, LAB_COMPOSE_FILE, labProjectName } from '../packages/cli/src/lab-boot.mjs'
import { readLabRecord, writeLabRecord } from '../packages/cli/src/lab-record.mjs'
import { exportRunToRepo } from '../packages/cli/src/run-export.mjs'
import { registerLabVendorRoutesSchema } from '../src/domain.ts'
import { createActionContext } from '../src/server/app/action-context.ts'
import { personasRpc } from '../src/server/app/rpc/personas.ts'
import { projectsRpc } from '../src/server/app/rpc/projects.ts'
import { harness } from './helpers/cli-setup-harness.ts'
import { fakeRegistry } from './helpers/fake-registry.mjs'
import { withEgressFakes } from './helpers/lab-egress-engine.ts'
import { booted, MANIFEST } from './helpers/lab-supabase-booted.mjs'
import { openPrimedStore } from './helpers/store-template.ts'
import { withEnv } from './helpers/with-env.ts'

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const RUN = '33333333-3333-4333-8333-333333333333'
const NO_COPY =
  /Kovo makes no private copy of it for a scan: .* only when the app shows that change in its answers\./

/** The Kovo server's own handlers over a real store; `answer` may change what `projectData` returns. */
function server(t, answer = detail => detail) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const dir = mkdtempSync(join(tmpdir(), 'kovo-says-database-'))
  const store = openPrimedStore(dir)
  t.after(() => {
    store.close()
    rmSync(dir, { recursive: true, force: true })
    env[Symbol.dispose]()
  })
  const execution = () => ({ isRunTrackedActive: () => false })
  const ctx = createActionContext({ store: () => store, execution })
  const handlers = { ...projectsRpc, ...personasRpc }
  const rpc = async (name, data) => {
    // This request passes its schema, as it does over the wire.
    const sent =
      name === 'registerLabVendorRoutes' ? registerLabVendorRoutesSchema.parse(data) : data
    const result = await handlers[name](ctx, sent)
    return name === 'projectData' ? answer(result) : result
  }
  return { rpc, store }
}

/** The app itself, built from the repo; `volumes`: the folders it keeps. */
const web = (volumes = []) => ({ service: { build: { context: '' } }, volumes })
const ready = (image, folder) => ({ service: { image }, volumes: [folder] })

/** The ready message, the report of a scan and the record of a lab with these services, by name. */
async function bootOf(t, services, { answer, sqlite = false, files = {} } = {}) {
  const h = harness(t)
  mkdirSync(join(h.repo, '.kovo'), { recursive: true })
  writeFileSync(join(h.repo, LAB_COMPOSE_FILE), 'services: {}\n')
  for (const [name, text] of Object.entries(files)) writeFileSync(join(h.repo, name), text)
  const project = labProjectName(h.repo)
  const networks = { default: null }
  const model = {
    name: project,
    services: Object.fromEntries(
      Object.entries(services).map(([name, { service }]) => [
        name,
        {
          ...service,
          ...(service.build ? { build: { context: h.repo }, expose: ['3000'] } : {}),
          networks,
        },
      ]),
    ),
    networks: { default: { name: `${project}_default` } },
  }
  writeFileSync(join(h.repo, 'Dockerfile'), 'FROM scratch\n')
  // An ended seed that runs the image of a database holds no data of the lab.
  const seed = ['id-seed', false, 'seed', '/', [{ Type: 'volume', RW: true, Destination: '/x' }]]
  model.services.seed = { image: 'postgres:16', networks }
  const inspected = Object.entries(services).map(([name, { volumes }]) => [
    `id-${name}`,
    true,
    name,
    '/app',
    volumes.map(Destination => ({ Type: 'volume', RW: true, Destination })),
  ])
  const containers = [...inspected, seed]
  const engine = withEgressFakes({
    kovoProject: 'kovo',
    compose: async args => {
      if (args.includes('config')) return ok(JSON.stringify(model))
      if (!args.includes('ps')) return ok()
      const rows = Object.keys(services).map(Service => ({ Service, State: 'running', Health: '' }))
      return ok(rows.map(row => JSON.stringify(row)).join('\n'))
    },
    docker: async args => {
      const cmd = args.join(' ')
      if (cmd === `ps -aq --filter label=com.docker.compose.project=${project}`)
        return ok(containers.map(([id]) => `${id}\n`).join(''))
      if (cmd.startsWith('ps -q --filter')) return ok('kovo0000f00d\n')
      if (cmd.startsWith('inspect --type container') && cmd.includes('.Config.WorkingDir'))
        return ok(containers.map(row => `${JSON.stringify(row)}\n`).join(''))
      if (args[0] === 'exec' && args[2] === 'find') {
        assert.equal(args[1], 'id-web', 'a ready-made database is not searched for SQLite files')
        // One folder its user may not read: `find` exits 1 and still prints what it read.
        return { ...ok(`plain text here.${sqlite ? 'SQLite format 3\0' : ''}`), code: 1 }
      }
      if (cmd.includes('.Config.Env')) return ok('["KOVO_ALLOW_LOCAL_LAB=1"]\n')
      if (cmd.includes('.NetworkSettings.Networks')) return ok('{"kovo_default":{}}')
      if (args[0] === 'exec' && args[2] === 'node') return ok('200\n')
      if (args[0] === 'exec' && args[2] === 'id') return ok('10001\n')
      return ok()
    },
  })
  const { rpc, store } = server(t, answer)
  let stdout = ''
  await runCli(['lab', 'boot', '--json', '--repo', h.repo, '--service', 'web', '--port', '3000'], {
    ...{ env: {}, cwd: h.repo, homedir: dirname(h.home), platform: 'linux' },
    runner: async command => assert.fail(`Unexpected process ${command}`),
    request: async url => assert.fail(`Unexpected request ${url}`),
    stdout: chunk => (stdout += chunk),
    stderr: () => {},
    setup: {
      ...h.setup,
      labEngine: () => engine,
      labBoot: (ctx, input) => labBoot(ctx, { ...input, rpc, fetch: fakeRegistry }),
    },
  })
  const { status, data, message, warnings } = JSON.parse(stdout)
  assert.equal(status, 'ok', stdout)
  const written = await exportRunToRepo({
    live: { kind: 'given', findings: [], sourceOnly: 0 },
    reproductions: { kind: 'given', found: [] },
    ...{ home: h.home, cwd: h.repo, nowMs: 0, endedAt: null, reportable: [], sarifContent: '{}' },
    ...{ repo: { kind: 'flag', repo: h.repo }, dashboardUrl: 'http://127.0.0.1:8000' },
    runData: { run: { id: RUN, projectId: data.projectId }, findings: [] },
  })
  const report = readFileSync(written.report, 'utf8')
  const said = message ?? data.message
  return { data, said, warnings, report, store, record: readLabRecord(h.home, project) }
}

const LABS = {
  Postgres: [
    { web: web(), db: ready('postgres:16', '/var/lib/postgresql/data') },
    'db (postgres:16)',
  ],
  MySQL: [{ web: web(), db: ready('mysql:8.4', '/var/lib/mysql') }, 'db (mysql:8.4)'],
  MongoDB: [{ web: web(), docs: ready('mongo:7@sha256:00', '/data/db') }, 'docs (mongo:7)'],
  SQLite: [{ web: web(['/data']) }, 'a SQLite file in web', { sqlite: true }],
  'Postgres and MongoDB': [
    {
      web: web(),
      db: ready('postgres:16', '/var/lib/postgresql/data'),
      docs: ready('mongo:7', '/data/db'),
    },
    'db (postgres:16) and docs (mongo:7)',
  ],
}

for (const [name, [services, where, more]] of Object.entries(LABS))
  test(`${name}: the ready message and the report name it, and say what a scan without a copy can prove`, async t => {
    const { said, report, data, warnings, record } = await bootOf(t, services, more)
    const sentence = `The lab's data is in ${where}. Kovo makes no private copy`
    assert.ok(said.includes(sentence), said)
    assert.match(said, NO_COPY)
    const [, notTested] = report.split('## Not tested\n')
    assert.ok(notTested?.includes(sentence), report)
    assert.match(notTested, NO_COPY)
    assert.equal(data.database.copies, 'none')
    assert.deepEqual(record.database, data.database)
    assert.deepEqual(warnings, [], 'it is no warning')
  })

test('a boot tells the server the places it names itself, for the facts of a scan', async t => {
  for (const [name, [services, , more]] of Object.entries(LABS)) {
    const { data, store } = await bootOf(t, services, more)
    const kept = store.boundaryRows.projectLabDataStores(data.projectId)
    assert.ok(kept.length > 0, name)
    assert.deepEqual(kept, data.database.places, name)
  }
  const { data, store } = await bootOf(t, { web: web(['/uploads']) })
  assert.deepEqual(store.boundaryRows.projectLabDataStores(data.projectId), [])
})

test('an app without a database gets no such sentence, also when it keeps other files', async t => {
  // The same start says that the app's own sign-in library is old, and is ready all the same.
  const files = { 'yarn.lock': 'better-auth@^1.7.0:\n  version "1.7.12"\n' }
  const { said, report, data, warnings } = await bootOf(
    t,
    { web: web(['/uploads']) },
    { files },
  )
  assert.deepEqual(
    warnings.filter(w => w.code === 'old_better_auth').map(w => w.message),
    [
      'This app has Better Auth 1.7.12. Security problems in it were repaired in 1.7.16. ' +
        'A finding may come from the library: update it first.',
    ],
  )
  assert.deepEqual(data.database, { kind: 'none' })
  assert.doesNotMatch(said, /data is in|private copy/)
  assert.doesNotMatch(report, /Not tested|private copy/)
})

test('a server that cannot say whether it copies holds nothing up, and nothing is claimed for it', async t => {
  const older = ({ neverForkedOrigins: _none, ...detail }) => detail
  // The boot itself asks the server for its project too, before the lab's data: only an answer about copies is refused.
  const broken = detail => ({
    ...detail,
    get neverForkedOrigins() {
      throw new Error('no answer')
    },
  })
  for (const answer of [older, broken]) {
    const { said, report, data } = await bootOf(t, LABS.Postgres[0], { answer })
    assert.equal(data.database.copies, 'unknown')
    assert.match(said, /The lab's data is in db \(postgres:16\)\./)
    assert.doesNotMatch(said, /private copy/)
    assert.doesNotMatch(report, /Not tested|private copy/)
  }
})

test('an origin whose scan decides on copies when it runs gets no such sentence', async t => {
  const { rpc } = server(t)
  const seeds = ['http://app-a-0123abcd-web:3000', 'http://127.0.0.1:3000']
  const { id } = await rpc('createProject', {
    ...{ requestId: 'request-1', name: 'app-a', seeds, environment: 'local-lab' },
  })
  const { neverForkedOrigins } = await rpc('projectData', { projectId: id })
  assert.deepEqual(neverForkedOrigins, [seeds[0]])

  const answer = detail => ({ ...detail, neverForkedOrigins: [] })
  const { said, report, data } = await bootOf(t, LABS.MySQL[0], { answer })
  assert.equal(data.database.copies, 'scan_decides')
  assert.match(said, /The lab's data is in db \(mysql:8\.4\)\./)
  assert.doesNotMatch(said + report, /private copy/)
})

test('a restart says what the boot said', async t => {
  const { restore, home, repo } = await booted(t, MANIFEST)
  const project = labProjectName(repo)
  const database = { kind: 'found', places: ['db (postgres:16)'], copies: 'none' }
  writeLabRecord(home, project, { ...readLabRecord(home, project), database })
  assert.deepEqual((await restore()).database, database)
  // A record of an older Kovo does not say.
  writeLabRecord(home, project, { ...readLabRecord(home, project), database: undefined })
  assert.deepEqual((await restore()).database, { kind: 'unread' })
})
