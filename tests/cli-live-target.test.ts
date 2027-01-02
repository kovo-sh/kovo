/**
 * Kovo scans only apps in a lab on this computer (hermetic: loopback fake Web-RPC server, temp dirs):
 *   - `kovo scan` refuses every other origin before it asks the server anything, and names `kovo lab boot`;
 *   - a lab Kovo booted is scanned with the standard defaults, also by its forwarded loopback port;
 *   - the commands and options for live apps are gone, and setup clears what an older Kovo saved about one;
 *   - the engine CLI refuses the removed `--local-lab`, and a scan without source code.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { createServer } from 'node:http'
import type { IncomingMessage, Server, ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'
import { formatCliHelp, parseCliArgs } from '../scripts/lib/cli-args.ts'
import { HARDENED_NODE_FLAGS } from './helpers/kovo-server.ts'
import {
  isLabProject,
  isScanTargetOrigin,
  newProject,
  newRun,
} from '../src/domain/project-inputs.ts'
import { isLocalLabAutoApprovalOrigin } from '../src/server/core/ports/floor-and-load.ts'

const ROOT = resolve(import.meta.dirname, '..')
const load = (rel: string): Promise<any> =>
  import(pathToFileURL(join(ROOT, 'packages', 'cli', rel)).href)
const { runCli } = await load('src/cli.mjs')
const wire = await load('src/wire.mjs')
const setupState = await load('src/setup-state.mjs')
const { isLabOrigin, isLabProject: isLabProjectRow } = await load('src/lab-origin.mjs')
const { resolveChoice } = await load('src/app-pick.mjs')
const { SCAN_MAX_RPS, takesChanges } = await load('src/scan-level.mjs')
const { registerRunningApp } = await load('src/setup-app.mjs')

const TOKEN = 'a'.repeat(64)
const PROJECT_ID = '11111111-1111-4111-8111-111111111111'
const RUN_ID = '22222222-2222-4222-8222-222222222222'
const STAGING = 'https://staging.app-a.test'
const LAB_ORIGIN = 'http://shop-0123abcd-web:3000'
type T = { after: (fn: () => unknown) => void }
type Call = { name: string; data: any }

async function fakeKovo(t: T) {
  const calls: Call[] = []
  const byId = new Map(
    Object.keys(wire.SERVER_FN_MODULES).map((name: string) => [wire.serverFnId(name), name]),
  )
  const handlers: Record<string, (data: any) => unknown> = {
    workspaceData: () => ({ recentRuns: [] }),
    createProject: () => ({ id: PROJECT_ID }),
    // Kovo has scanned it before: only a first scan asks for its budget.
    projectData: () => ({
      assets: [{ origin: LAB_ORIGIN, thirdParty: false }],
      runs: [{ id: RUN_ID }],
    }),
    createRun: () => ({ id: RUN_ID }),
    commandRun: () => ({ ok: true }),
    runData: () => ({
      run: { id: RUN_ID, projectId: PROJECT_ID, status: 'running', phase: 'testing' },
    }),
  }
  const server: Server = createServer((req: IncomingMessage, res: ServerResponse) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c))
    req.on('end', () => {
      const url = new URL(req.url ?? '/', 'http://x')
      const name = byId.get(/^\/_serverFn\/([0-9a-f]{64})$/.exec(url.pathname)?.[1] ?? '')
      const handler = name === undefined ? undefined : handlers[name]
      if (!handler) {
        res.writeHead(404)
        return res.end('{}')
      }
      const raw =
        req.method === 'GET'
          ? url.searchParams.get('payload')
          : Buffer.concat(chunks).toString('utf8')
      const data = wire.decodePayload(JSON.parse(raw ?? 'null')).data
      calls.push({ name: name as string, data })
      let body: unknown
      try {
        body = { result: handler(data) }
      } catch (error) {
        body = { error: { message: (error as Error).message } }
      }
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify(wire.encodePayload(body).t))
    })
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  t.after(
    () =>
      new Promise<void>(r => {
        server.closeAllConnections()
        server.close(() => r())
      }),
  )
  const fail = (name: string, message: string) => {
    handlers[name] = () => {
      throw new Error(message)
    }
  }
  const url = `http://127.0.0.1:${(server.address() as { port: number }).port}`
  return { url, calls, fail, handlers }
}

function home(t: T) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-live-target-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return join(dir, 'home')
}

async function cli(argv: string[]) {
  let stdout = ''
  let stderr = ''
  const code = await runCli(argv, {
    env: {},
    homedir: join(tmpdir(), 'kovo-live-target-nonexistent-home'),
    sleep: async () => {},
    pollMs: 1,
    now: () => Date.UTC(2026, 11, 1),
    stdout: (s: string) => (stdout += s),
    stderr: (s: string) => (stderr += s),
  })
  return { code, stdout, stderr }
}

const scan = (dir: string, url: string, origin: string, ...extra: string[]) =>
  cli([
    'scan',
    '--origin',
    origin,
    '--dir',
    dir,
    '--url',
    url,
    '--token',
    TOKEN,
    '--no-wait',
    '--json',
    ...extra,
  ])

/** The Kovo home has the lab of one app, whose port 3000 is forwarded to this computer. */
function withLab(dir: string) {
  mkdirSync(join(dir, 'labs'), { recursive: true })
  writeFileSync(
    join(dir, 'labs', 'kovo-lab-shop-0123abcd.json'),
    JSON.stringify({ projectId: PROJECT_ID, origin: LAB_ORIGIN, hostPorts: [3000] }),
  )
}

test('an origin outside the labs is a usage envelope that names the lab, and nothing reaches the server', async t => {
  const dir = home(t)
  withLab(dir)
  const fake = await fakeKovo(t)
  for (const origin of [
    STAGING,
    `${STAGING}/login`,
    'https://staging.app-a.test:8443',
    'http://staging.app-a.test',
    'http://10.0.0.5:8080',
    // A public name that starts like the one of the lab, and a loopback port that no lab forwards.
    'https://shop-0123abcd-web.example.com',
    'http://127.0.0.1:5173',
  ]) {
    const r = await scan(dir, fake.url, origin)
    assert.equal(r.code, 8, origin)
    const env = JSON.parse(r.stdout)
    assert.equal(env.status, 'usage')
    assert.ok(env.data.message.startsWith('Not in a lab that Kovo booted: '), env.data.message)
    assert.ok(env.data.message.includes(new URL(origin).origin), env.data.message)
    assert.deepEqual(
      env.remediation.map((fix: { command: string }) => fix.command),
      ['kovo lab boot --json'],
    )
  }
  assert.deepEqual(fake.calls, [])
})

test('a lab Kovo booted is scanned with the standard defaults, by its own or its forwarded address', async t => {
  const dir = home(t)
  withLab(dir)
  for (const origin of [LAB_ORIGIN, 'http://127.0.0.1:3000', 'http://localhost:3000/login']) {
    const fake = await fakeKovo(t)
    const r = await scan(dir, fake.url, origin)
    assert.equal(r.code, 0, r.stderr)
    const out = JSON.parse(r.stdout).data
    assert.deepEqual(out.target, { kind: 'local_lab' }, origin)
    assert.equal(out.budget.preset, 'standard')
    assert.equal(out.projectId, PROJECT_ID)
    const run = fake.calls.find(c => c.name === 'createRun')?.data
    assert.equal(run.projectId, PROJECT_ID, 'the scan reuses the lab project')
    assert.equal(run.capabilityTier, 3, 'without an account too')
    assert.equal(run.maxRpsPerOrigin, 5)
    assert.deepEqual(
      fake.calls.map(c => c.name).filter(n => n === 'createProject' || n === 'addProjectAsset'),
      [],
      `${origin} is the lab's own origin, never a new public project`,
    )
  }
  const other = await fakeKovo(t)
  const foreign = await scan(dir, other.url, 'http://127.0.0.1:3001')
  assert.equal(foreign.code, 8, 'a loopback port the lab does not forward is not the lab')
})

test('a scan starts like the recommended one of the dashboard, unless the user limits it, and says what it changes', async t => {
  const sheet = readFileSync(join(ROOT, 'src/components/project/ProjectNewRunSheet.tsx'), 'utf8')
  const [, rps] = /key: 'supervised',[^}]*?\brps: (\d+),/.exec(sheet) ?? []
  const [, level] = /scanMode === 'supervised'\) return (\d)/.exec(sheet) ?? []
  assert.deepEqual([Number(level), Number(rps)], [3, SCAN_MAX_RPS])

  const dir = home(t)
  withLab(dir)
  const fake = await fakeKovo(t)
  const started = async (...extra: string[]) => {
    fake.calls.length = 0
    const r = await scan(dir, fake.url, LAB_ORIGIN, ...extra)
    assert.equal(r.code, 0, r.stdout)
    const run = newRun.parse(fake.calls.find(c => c.name === 'createRun')?.data)
    return {
      sent: [run.capabilityTier, run.maxRpsPerOrigin],
      said: JSON.parse(r.stdout).data.changes,
    }
  }
  const usual = await started()
  assert.deepEqual(usual.sent, [3, 5])
  assert.match(
    usual.said,
    /changes data in the lab: it also edits, deletes.* the app may itself call a real service/,
  )
  const posts = await started('--tier', '2', '--max-rps', '7')
  assert.deepEqual(posts.sent, [2, 7])
  assert.match(
    posts.said,
    /changes data in the lab, but only with POST.* the app may itself call a real service/,
  )
  const reads = await started('--tier', '1')
  assert.deepEqual(reads.sent, [1, 5])
  assert.match(reads.said, /only sends requests that read: no POST/)

  // A person reads it in the first line.
  const typed = ['scan', '--origin', LAB_ORIGIN, '--dir', dir, '--url', fake.url, '--token', TOKEN]
  const person = await cli([...typed, '--no-wait'])
  assert.match(person.stderr, /^\[kovo\] This scan changes data in the lab: /)

  // The lab file gives a container a `*.localhost` name of its own.
  const assets = [LAB_ORIGIN, 'http://api.localhost:4000'].map(origin => ({
    origin,
    thirdParty: false,
  }))
  fake.handlers.projectData = () => ({ assets, runs: [{ id: RUN_ID }] })
  const inLab = ['--project', PROJECT_ID]
  assert.deepEqual((await started(...inLab)).sent, [2, 5])
  assert.deepEqual((await started(...inLab, '--tier', '3')).sent, [3, 5])
  // The user took that address out of the project's inventory, so the scan does not cover it.
  const project = { defaultScope: [LAB_ORIGIN] }
  fake.handlers.projectData = () => ({ assets, project, runs: [{ id: RUN_ID }] })
  assert.deepEqual((await started(...inLab)).sent, [3, 5])
})

test('every scan failure with --json is exactly one kovo.agent/v1 envelope', async t => {
  const dir = home(t)
  const fake = await fakeKovo(t)
  const cases: Array<[string[], number, string]> = [
    [['scan', '--json'], 8, 'usage'],
    [['scan', '--origin', STAGING, '--budget', 'huge', '--json'], 8, 'usage'],
    [['scan', '--origin', STAGING, '--budget', 'quick', '--budget-usd', '5', '--json'], 8, 'usage'],
    [['scan', '--origin', 'ftp://x.test', '--json'], 8, 'usage'],
    [['scan', '--bogus', '--json'], 8, 'usage'],
    [['runs', 'inspect', 'nope', '--json'], 8, 'usage'],
  ]
  for (const [argv, code, status] of cases) {
    const r = await cli([...argv, '--dir', dir, '--url', fake.url, '--token', TOKEN])
    assert.equal(r.code, code, argv.join(' '))
    const lines = r.stdout.trim().split('\n')
    assert.equal(lines.length, 1, `${argv.join(' ')}: one line on stdout`)
    const env = JSON.parse(lines[0])
    assert.equal(env.schemaVersion, 'kovo.agent/v1')
    assert.equal(env.status, status, argv.join(' '))
    assert.equal(env.exitCode, code)
  }

  withLab(dir)
  const failing = await fakeKovo(t)
  failing.fail('createRun', 'MODEL_REQUIRED: configure a model')
  const r = await scan(dir, failing.url, LAB_ORIGIN)
  assert.equal(r.code, 1)
  const env = JSON.parse(r.stdout)
  assert.equal(env.status, 'error')
  assert.equal(env.data.message, 'configure a model', 'no createRun: or MODEL_REQUIRED: prefix')
  assert.deepEqual(
    env.remediation.map((r: { command: string | null }) => r.command),
    ['kovo setup --json --model-key'],
  )
})

test('kovo runs list --json is an envelope, also when there are no runs', async t => {
  const dir = home(t)
  const fake = await fakeKovo(t)
  const r = await cli(['runs', 'list', '--dir', dir, '--url', fake.url, '--token', TOKEN, '--json'])
  assert.equal(r.code, 0, r.stderr)
  const env = JSON.parse(r.stdout)
  assert.equal(env.command, 'runs list')
  assert.deepEqual(env.data.runs, [])
  assert.match(env.data.message, /kovo scan/)
})

test('with no runs yet, a lab project with accounts is told the scan that names them', async t => {
  const dir = home(t)
  const fake = await fakeKovo(t)
  const at = ['--dir', dir, '--url', fake.url, '--token', TOKEN]
  const next = async (seed: string, handles: string[]) => {
    const personas = handles.map(handle => ({ id: `id-${handle}`, handle }))
    fake.handlers.projectData = () => ({ project: { seeds: [seed] }, personas, assets: [] })
    const { stdout } = await cli(['runs', 'list', '--project', PROJECT_ID, ...at, '--json'])
    return /`(kovo scan [^`]+)`/.exec(JSON.parse(stdout).data.message)?.[1]
  }
  const named = `kovo scan --project ${PROJECT_ID} --persona ada --persona bob --json`
  assert.equal(await next(LAB_ORIGIN, ['ada', 'bob']), named)
  const anyAddress = 'kovo scan --origin <url> --json'
  assert.equal(await next(LAB_ORIGIN, []), anyAddress)
  assert.equal(await next('https://app-a.example', ['ada']), anyAddress)
  fake.fail('projectData', 'Project not found.')
  const text = await cli(['runs', 'list', '--project', PROJECT_ID, ...at])
  assert.deepEqual([text.code, text.stdout.includes('kovo scan --origin <url>')], [0, true])
})

test('the commands and options for live apps are gone', async t => {
  const dir = home(t)
  const fake = await fakeKovo(t)
  const conn = ['--dir', dir, '--url', fake.url, '--token', TOKEN]
  for (const argv of [
    ['runs', 'approvals', RUN_ID],
    ['runs', 'approve', RUN_ID, RUN_ID],
    ['runs', 'deny', RUN_ID, RUN_ID],
    ['scan', '--origin', LAB_ORIGIN, '--repo', 'https://example.com/acme/app', ...conn],
    ['scan', '--origin', LAB_ORIGIN, '--name', 'x', ...conn],
  ])
    assert.equal((await cli([...argv, '--json'])).code, 8, argv.join(' '))
  const target = await cli(['target', 'show'])
  assert.equal(target.code, 1)
  assert.match(target.stderr, /Unknown command "target"/)
  assert.deepEqual(fake.calls, [])
  for (const command of ['scan', 'runs']) {
    const { stdout } = await cli([command, '--help'])
    assert.doesNotMatch(
      stdout,
      /live app|target confirm|approve\|deny|staging|production|--repo <url>/,
    )
  }
  // No page of the guide, and no other file of the CLI, names one of them.
  const src = join(ROOT, 'packages', 'cli', 'src')
  const guide = join(ROOT, 'docs', 'llms-install')
  const texts = [src, guide].flatMap(at =>
    readdirSync(at, { withFileTypes: true })
      .filter(entry => entry.isFile())
      .map(entry => readFileSync(join(at, entry.name), 'utf8')),
  )
  const gone = /kovo target |runs (?:approvals|approve|deny)|guide live-app|KOVO_ALLOW_LOCAL_LAB/
  for (const text of texts) assert.doesNotMatch(text, gone)
})

test('loading the setup state clears a saved live app, and keeps the steps before it', async t => {
  const dir = home(t)
  const { saveSetupState, loadSetupState, initialSetupState, setupStatePath, nextStep } = setupState
  const done = { status: 'done', at: '2026-11-01T00:00:00.000Z', details: {} }
  const stateOf = (url: string) => {
    const state = initialSetupState(0)
    for (const step of Object.keys(state.steps)) state.steps[step] = done
    return { ...state, app: { kind: 'url', url }, labBoots: { '/apps/a': done.at } }
  }
  const liveTarget = join(dir, 'live-target.json')
  const onDisk = () => JSON.parse(readFileSync(setupStatePath(dir), 'utf8'))

  saveSetupState(dir, stateOf(STAGING))
  writeFileSync(liveTarget, '{"kind":"staging"}')
  const migrated = loadSetupState(dir, 0)
  assert.equal(migrated.app, null)
  assert.equal(nextStep(migrated), 'app', 'setup asks for the app again')
  assert.deepEqual(migrated.steps.model_key, done)
  assert.deepEqual(migrated.labBoots, { '/apps/a': done.at })
  assert.deepEqual(onDisk(), migrated)
  assert.equal(existsSync(liveTarget), false)
  assert.deepEqual(loadSetupState(dir, 0), migrated, 'a second load changes nothing')

  // A named app that waits for its step is forgotten too; an app on this computer is none of this.
  const named = (url: string) => ({ kind: 'running_url', url, cwd: '/' })
  saveSetupState(dir, { ...initialSetupState(0), namedApp: named(STAGING) })
  assert.equal(loadSetupState(dir, 0).namedApp, undefined)
  const local = { ...stateOf('http://127.0.0.1:3000'), namedApp: named('http://localhost:3000') }
  saveSetupState(dir, local)
  assert.deepEqual(loadSetupState(dir, 0), local)

  // Without a state file there is still the confirmation to delete.
  rmSync(setupStatePath(dir))
  writeFileSync(liveTarget, '{}')
  loadSetupState(dir, 0)
  assert.equal(existsSync(liveTarget), false)
  assert.equal(existsSync(setupStatePath(dir)), false)
})

test('setup takes the URL of an app on this computer, and of no other', async () => {
  const pick = (url: string) => resolveChoice({}, { kind: 'running_url', url })
  assert.deepEqual(await pick('http://localhost:3000/login'), {
    kind: 'resolved',
    app: { kind: 'url', origin: 'http://localhost:3000' },
  })
  const refused = await pick(STAGING)
  assert.equal(refused.kind, 'invalid')
  assert.match(refused.reason, /is not on this computer, and Kovo tests no live app/)
})

test('the server takes the project of every running app that setup takes', async t => {
  const fake = await fakeKovo(t)
  const created: unknown[] = []
  // The validator of the real server function, so a request it refuses fails here too.
  fake.handlers.createProject = data => {
    const { seeds } = newProject.refine(isLabProject).parse(data)
    created.push({ seeds })
    return { id: PROJECT_ID }
  }
  const conn = { url: fake.url, origin: fake.url, token: TOKEN }
  const origins = [
    'http://localhost:3000',
    'http://127.0.0.1:8080',
    'https://127.0.0.1:8443',
    'http://[::1]:3000',
    'http://web.app-a.localhost:3000',
    'http://app-a-web:3000',
  ]
  for (const url of origins) {
    const choice = await resolveChoice({}, { kind: 'running_url', url })
    assert.equal(choice.kind, 'resolved', url)
    assert.deepEqual(
      await registerRunningApp({ env: {} }, conn, choice.app.origin),
      { kind: 'registered', projectId: PROJECT_ID },
      url,
    )
  }
  assert.deepEqual(
    created,
    origins.map(origin => ({ seeds: [origin] })),
  )
})

test('a run may scan loopback and lab names, with no environment switch, and nothing else; the CLI has the same rule', () => {
  assert.notEqual(process.env.KOVO_ALLOW_LOCAL_LAB, '1')
  for (const origin of [
    'http://localhost:3000',
    'http://127.0.0.1:8080',
    'https://127.8.9.1',
    'http://[::1]:3000',
    'http://web.app-a-0123abcd.localhost:3000',
    'http://app-a-0123abcd-web:3000',
  ])
    assert.deepEqual([isScanTargetOrigin(origin), isLabOrigin(origin)], [true, true], origin)
  // At one of these addresses the server refuses every change of a level 3 scan, so `kovo scan` starts at 2 there.
  for (const [origin, changes] of [
    ['http://localhost:3000', true],
    ['http://127.0.0.1:8080', true],
    ['http://[::1]:3000', true],
    [LAB_ORIGIN, true],
    ['http://web.app-a-0123abcd.localhost:3000', true],
    ['http://api.localhost:4000', false],
    ['http://api.app-a.localhost:4000', false],
  ] as const)
    assert.deepEqual(
      [isScanTargetOrigin(origin), isLocalLabAutoApprovalOrigin(origin), takesChanges(origin)],
      [true, changes, changes],
      origin,
    )
  for (const origin of [
    'https://app-a.example',
    'http://staging.app-a.example:8080',
    'http://10.0.0.5:8080',
    'http://172.16.0.1',
    'http://192.168.1.1',
    'http://169.254.169.254',
    'http://metadata',
    'http://93.184.216.34',
    'http://user:pw@localhost',
    'http://localhost:3000/login',
    'http://a_b',
    'ftp://localhost',
  ])
    assert.deepEqual([isScanTargetOrigin(origin), isLabOrigin(origin)], [false, false], origin)
  for (const [seeds, lab] of [
    [[], true],
    [[LAB_ORIGIN], true],
    [['https://app-a.example'], false],
    [[LAB_ORIGIN, 'https://app-a.example'], false],
  ] as const)
    assert.deepEqual(
      [isLabProject({ seeds }), isLabProjectRow({ seeds })],
      [lab, lab],
      seeds.join(),
    )
})

test('the engine CLI refuses the removed --local-lab, and a scan without source', () => {
  const scanOf = ['scan', '--origin', 'http://127.0.0.1:3000']
  assert.throws(() => parseCliArgs([...scanOf, '--local-lab']), /Unknown CLI flag: "--local-lab"/)
  assert.doesNotMatch(formatCliHelp(), /--local-lab|KOVO_ALLOW_LOCAL_LAB/)

  const out = mkdtempSync(join(tmpdir(), 'kovo-no-source-'))
  const run = spawnSync(
    process.execPath,
    [...HARDENED_NODE_FLAGS, 'scripts/cli.ts', ...scanOf, '--output-dir', join(out, 'run')],
    { cwd: ROOT, encoding: 'utf8', timeout: 60_000 },
  )
  const made = existsSync(join(out, 'run'))
  rmSync(out, { recursive: true, force: true })
  assert.equal(run.status, 1, run.stderr)
  assert.match(run.stderr, /A scan needs the source code of the app: pass --repo <path>/)
  assert.equal(made, false, 'nothing was set up for it')
})
