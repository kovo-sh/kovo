/**
 * `kovo lab boot` onboarding fixes (hermetic, fake engine / git / RPC, temp dirs only):
 *   - a lost lab record reuses the server's local-lab project already seeded with the lab origin (no duplicate)
 *   - several candidate ports (a database `expose` next to the app) settle on the one answering HTTP; two HTTP
 *     answers still ask the human
 *   - start / health failures name the named volumes this boot reused from an earlier boot of the repo
 *   - a probe failure leads with the entry container's exit and log line, not the listen address
 *   - the `kovo lab boot --json` envelope carries the hint as `data.message` and parses as a strict kovo.agent/v1
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'
import { withEgressFakes } from './helpers/lab-egress-engine.ts'
import { harness } from './helpers/cli-setup-harness.ts'
import { idleSandbox } from './helpers/idle-sandbox.ts'

const PKG_SRC = join(resolve(import.meta.dirname, '..'), 'packages', 'cli', 'src')
const lab: any = await import(pathToFileURL(join(PKG_SRC, 'lab-boot.mjs')).href)
const policy: any = await import(pathToFileURL(join(PKG_SRC, 'lab-compose-policy.mjs')).href)

const KOVO_ID = 'kovo0000c0ffee'
const NEW_ID = 'project-new'
type Res = { code: number; stdout: string; stderr: string }
const ok = (stdout = ''): Res => ({ code: 0, stdout, stderr: '' })
const fail = (stderr: string): Res => ({ code: 1, stdout: '', stderr })

function fixture(t: test.TestContext) {
  const user = mkdtempSync(join(tmpdir(), 'kovo-lab-macos-'))
  t.after(() => rmSync(user, { recursive: true, force: true }))
  const repo = join(user, 'shop')
  mkdirSync(join(repo, '.kovo'), { recursive: true })
  writeFileSync(join(repo, '.kovo', 'lab.compose.yml'), 'services:\n  web:\n    build: ..\n')
  const project = lab.labProjectName(repo)
  const origin = (service: string, port: number) =>
    `http://${lab.labAlias(project, service)}:${port}`
  return { repo, home: join(user, '.kovo-home'), project, origin }
}

type F = ReturnType<typeof fixture>
const model = (f: F, services: Record<string, unknown>) => ({
  name: f.project,
  services,
  networks: { default: { name: `${f.project}_default` } },
})
const web = (f: F) => ({
  build: { context: f.repo },
  expose: ['3000'],
  networks: { default: null },
})
const db = { image: 'db:1', expose: ['3306'], networks: { default: null } }

type Scenario = {
  model: unknown
  probe?: (origin: string, attempt: number) => Res
  up?: Res
  ps?: object[]
  logs?: Record<string, string>
  volumes?: string
  running?: (service: string) => boolean
  projects?: object[]
  forgetSessions?: () => object
}

/** Fake engine + RPC for one scenario; records the compose override, probes and RPC calls. */
function world(f: F, s: Scenario) {
  const rpcCalls: string[] = []
  const probes = new Map<string, number>()
  let override = ''
  let clock = 0
  const engine = {
    kovoProject: 'kovo',
    compose: async (args: string[], options?: { input?: Buffer }) => {
      let rest = args.slice(args.lastIndexOf('-f') + 2)
      if (args.includes('-')) override = options?.input?.toString() ?? ''
      while (rest[0] === '--env-file') rest = rest.slice(2)
      if (rest[0] === 'config') return ok(JSON.stringify(s.model))
      if (rest[0] === 'build') return ok()
      if (rest[0] === 'up') return s.up ?? ok()
      if (rest[0] === 'ps')
        return ok(
          (s.ps ?? [{ Service: 'web', State: 'running', Health: '' }])
            .map(r => JSON.stringify(r))
            .join('\n'),
        )
      if (rest[0] === 'logs') return ok(s.logs?.[rest.at(-1)!] ?? '')
      return assert.fail(`unexpected compose ${rest.join(' ')}`)
    },
    docker: async (args: string[]) => {
      const cmd = args.join(' ')
      if (cmd.startsWith('volume ls')) return ok(s.volumes ?? '')
      // The out-of-memory check: no lab container was killed for memory.
      if (cmd.startsWith('ps -aq --filter')) return ok('')
      if (cmd.startsWith('ps -q --filter')) {
        const service = args.at(-1)!.split('=').at(-1)!
        if (service === 'kovo') return ok(`${KOVO_ID}\n`)
        return ok((s.running ?? (() => true))(service) ? `${service}-id\n` : '')
      }
      if (cmd === `inspect --format {{json .Config.Env}} ${KOVO_ID}`)
        return ok('["KOVO_ALLOW_LOCAL_LAB=1"]\n')
      if (cmd.startsWith('inspect --format {{json .NetworkSettings.Networks}}')) {
        return ok(
          args.at(-1) === KOVO_ID
            ? '{"kovo_default":{}}'
            : JSON.stringify({ [`${f.project}_default`]: { IPAddress: '10.0.0.5' } }),
        )
      }
      if (args[0] === 'exec' && args[2] === 'node') {
        if (args[4].includes('node:dns')) return ok('["10.0.0.5"]\n')
        const attempt = (probes.get(args[5]) ?? 0) + 1
        probes.set(args[5], attempt)
        return s.probe ? s.probe(args[5], attempt) : ok('200\n')
      }
      if (args[0] === 'exec' && args[2] === 'id') return ok('10001\n')
      // No service was started again by its restart policy.
      if (cmd.includes('{{.RestartCount}}')) return ok('')
      if (args[0] === 'network' || args[0] === 'cp' || args[0] === 'exec') return ok()
      return assert.fail(`unexpected docker ${cmd}`)
    },
  }
  const rpc = async (name: string, data: any) => {
    rpcCalls.push(name)
    if (name === 'workspaceData') return { projects: s.projects ?? [], openRuns: [] }
    if (name === 'projectData') return { assets: [{ origin: f.origin('web', 3000) }] }
    if (name === 'createProject') return { id: NEW_ID }
    if (name === 'addProjectAsset') return { ok: data.projectId }
    if (name === 'registerLabVendorRoutes') return { hosts: [] }
    if (name === 'forgetLabSignIns' && s.forgetSessions) return s.forgetSessions()
    return assert.fail(name)
  }
  const boot = (service: string | null = null, port: number | null = null) =>
    lab.labBoot(
      {
        cwd: f.repo,
        now: () => clock,
        sleep: async (ms: number) => {
          clock += ms
        },
        runner: async () => assert.fail('a plain folder never runs git'),
      },
      {
        repo: f.repo,
        labSource: async () => ({ kind: 'host', path: f.repo }),
        composeFile: lab.LAB_COMPOSE_FILE,
        service,
        port,
        engine: withEgressFakes(engine),
        rpc,
        home: f.home,
        enableLocalLab: async () => assert.fail('consent already given'),
        onProgress: () => {},
        knownProjectId: null,
      },
    )
  return { boot, rpcCalls, probes, override: () => override }
}

test('a lost lab record reuses the oldest local-lab project seeded with the origin; never a public one', async t => {
  const f = fixture(t)
  const seeded = (id: string, createdAt: number, environment = 'local-lab') => ({
    id,
    createdAt,
    environment,
    seeds: [f.origin('web', 3000)],
  })
  const reuse = world(f, {
    model: model(f, { web: web(f) }),
    projects: [seeded('dup-later', 20), seeded('public-one', 1, 'public'), seeded('first', 10)],
  })
  const ready = await reuse.boot()
  assert.equal(ready.kind, 'ready')
  assert.equal(ready.projectId, 'first')
  assert.ok(!reuse.rpcCalls.includes('createProject'), 'no duplicate project')
  assert.deepEqual(lab.readLabRecord(f.home, f.project).projectId, 'first')

  const g = fixture(t)
  const fresh = world(g, {
    model: model(g, { web: web(g) }),
    projects: [seeded('other-origin', 1)],
  })
  const created = await fresh.boot()
  assert.equal(created.projectId, NEW_ID)
  // Whether the lab may run beside the running scans: before it starts, before Kovo joins it and after.
  const beside = ['workspaceData', 'workspaceData', 'workspaceData']
  const register = ['workspaceData', 'createProject', 'registerLabVendorRoutes']
  assert.deepEqual(fresh.rpcCalls, [...beside, ...register])
})

test('the first start after kovo lab down has the server forget the old sessions, and is not ready before', async t => {
  const f = fixture(t)
  let refuses = true
  const w = world(f, {
    model: model(f, { web: web(f) }),
    forgetSessions: () => {
      if (refuses) throw new Error('The database is busy.')
      return { sessions: 2 }
    },
  })
  assert.equal((await w.boot()).kind, 'ready')
  assert.ok(!w.rpcCalls.includes('forgetLabSignIns'), 'its data was never deleted')
  // The server does not run then, so nobody has told it.
  const empty = { docker: async () => ok(''), sandbox: idleSandbox(f.home) }
  assert.equal((await lab.labDown(empty, f.home, f.project, 'keep')).kind, 'down')

  const refused = await w.boot()
  assert.deepEqual([refused.kind, refused.stage, refused.fixBy], ['failed', 'register', 'kovo'])
  assert.match(refused.hint, /did not forget the sessions .*: The database is busy\./)
  refuses = false
  for (const calls of [1, 0]) {
    w.rpcCalls.length = 0
    assert.equal((await w.boot()).kind, 'ready')
    assert.equal(w.rpcCalls.filter(name => name === 'forgetLabSignIns').length, calls)
  }
})

test('several candidate ports: the one answering HTTP is the entry; a database port never is', async t => {
  const f = fixture(t)
  const m = model(f, { db, web: web(f) })
  const none = policy.chooseLabEntry(m, { service: null, port: 9999 })
  assert.equal(none.kind, 'ambiguous', 'no matching port is still a question, never probed')
  assert.deepEqual(policy.chooseLabEntry(m, { service: null, port: null }), {
    kind: 'probe',
    candidates: [
      { service: 'db', port: 3306 },
      { service: 'web', port: 3000 },
    ],
  })
  // The app refuses at first (still starting); the database accepts and answers in its own protocol.
  const w = world(f, {
    model: m,
    probe: (origin, attempt) =>
      origin === f.origin('db', 3306)
        ? fail('HPE_INVALID_CONSTANT')
        : attempt < 3
          ? fail('ECONNREFUSED')
          : ok('200\n'),
  })
  const ready = await w.boot()
  assert.equal(ready.kind, 'ready')
  assert.equal(ready.origin, f.origin('web', 3000))
  // The override is JSON plus compose's `!reset` / `!override` tags (`lab-egress.mjs`): drop the tags to read it.
  const overridden: Record<string, any> = JSON.parse(
    w.override().replace(/!(reset|override) /g, ''),
  ).services
  const aliased = Object.keys(overridden).filter(
    name => overridden[name].networks?.default?.aliases,
  )
  assert.deepEqual(
    aliased.sort(),
    ['db', 'kovo-ext', 'web'],
    "the candidates, and Kovo's own fakes",
  )
  assert.equal(lab.readLabRecord(f.home, f.project).restore.service, 'web')

  const both = await world(f, { model: m }).boot()
  assert.equal(both.kind, 'needs_human')
  assert.match(both.reason, /db:3306, web:3000 all answer HTTP/)
  assert.equal(both.candidates.length, 2)

  const pinned = world(f, { model: m })
  assert.equal((await pinned.boot('web', 3000)).origin, f.origin('web', 3000))
  assert.ok(
    !pinned.probes.has(f.origin('db', 3306)),
    '--service/--port never probes other candidates',
  )
})

test('start and health failures name the volumes reused from an earlier boot', async t => {
  const f = fixture(t)
  const volume = `${f.project}_dbdata`
  const up = {
    code: 1,
    stdout: '',
    stderr: 'dependency failed to start: container db is unhealthy',
  }
  const reused = await world(f, {
    model: model(f, { web: web(f) }),
    up,
    volumes: `${volume}\n`,
  }).boot()
  assert.equal(reused.kind, 'failed')
  assert.match(reused.hint, new RegExp(`reused the volume ${volume} from an earlier boot`))
  assert.match(reused.hint, /`kovo lab down --json` \(it deletes the lab volumes\)/)

  const first = await world(f, { model: model(f, { web: web(f) }), up }).boot()
  assert.doesNotMatch(first.hint, /reused/)
})

test('a probe failure leads with the stopped app and its log line, never the listen address', async t => {
  const f = fixture(t)
  const crashed = await world(f, {
    model: model(f, { web: web(f) }),
    probe: () => fail('ECONNREFUSED'),
    running: () => false,
    ps: [{ Service: 'web', State: 'exited', Health: '', ExitCode: 1 }],
    logs: { web: 'listening soon\nError: Access denied for user app (using password: YES)\n' },
    volumes: `${f.project}_dbdata\n`,
  }).boot()
  assert.equal(crashed.stage, 'health')
  assert.equal(crashed.fixBy, 'compose_file')
  assert.match(
    crashed.hint,
    /^web is not running \(exited, exit code 1\), so nothing answers at http:\/\//,
  )
  assert.match(
    crashed.hint,
    /Its log ends with "Error: Access denied for user app \(using password: YES\)"/,
  )
  assert.doesNotMatch(crashed.hint, /0\.0\.0\.0/)
  assert.match(crashed.hint, /reused the volume/)

  const silent = await world(f, {
    model: model(f, { web: web(f) }),
    probe: () => fail('ECONNREFUSED'),
    logs: { web: 'listening on 127.0.0.1:3000\n' },
  }).boot()
  assert.match(
    silent.hint,
    /^web's log ends with "listening on 127\.0\.0\.1:3000"\. Kovo cannot reach/,
  )
  assert.match(silent.hint, /listen on 0\.0\.0\.0:3000/)
})

test('kovo lab boot --json: the hint is data.message of a strict kovo.agent/v1 envelope', async t => {
  const h = harness(t)
  const hint =
    'web is not running (exited, exit code 1), so nothing answers at http://shop-web:3000.'
  const result = {
    kind: 'failed',
    stage: 'health',
    fixBy: 'compose_file',
    services: [{ name: 'web', healthy: false, logTail: ['Error: boom'] }],
    hint,
    blockedHosts: [],
    baseImageRegistries: [],
  }
  const failed = await h.cli(['lab', 'boot', '--json', '--repo', h.repo], {
    setup: { labBoot: async () => result },
  })
  assert.equal(failed.envelope?.status, 'lab_boot_failed')
  // Every lab boot message names the folder it booted.
  assert.equal(failed.data.message, `${hint} Lab folder: ${h.repo}.`)
  assert.ok(
    !('message' in (failed.envelope as object)),
    'message lives in data, never at the top level',
  )
  assert.deepEqual(failed.data.logs, [{ name: 'web', lines: ['Error: boom'] }])
  assert.ok(
    failed.envelope!.remediation.every(r => r.message.length > 0 && r.command?.includes('--json')),
  )

  const asks = {
    kind: 'needs_human',
    reason: 'db:3306, web:3000 all answer HTTP. Say which service and port Kovo should test.',
    candidates: [{ service: 'web', port: 3000 }],
  }
  const human = await h.cli(['lab', 'boot', '--json', '--repo', h.repo], {
    setup: { labBoot: async () => asks },
  })
  assert.equal(human.envelope?.status, 'needs_human')
  assert.equal(human.data.message, `${asks.reason} Lab folder: ${h.repo}.`)
  assert.equal(
    human.envelope!.remediation[0].command,
    `kovo lab boot --repo ${h.repo} --json --service web --port 3000`,
  )
})
