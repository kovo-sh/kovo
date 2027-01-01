/**
 * `kovo scan` against a live staging or production app (hermetic: loopback fake Web-RPC server, temp dirs):
 *   - the first scan of a live origin stops with one `needs_human` question and starts nothing on the server;
 *   - `kovo target confirm` records the user's answer explicitly; confirming another URL clears the old one;
 *   - live scans default to the server's registered rate default and the quick spend preset; flags still win;
 *   - production needs the user's reason why staging is unavailable and runs read-only (strict policy, no tier 3);
 *   - a lab Kovo booted is a `local_lab` target and needs no confirmation.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { IncomingMessage, Server, ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'
import { defaultMaxRpsPerOrigin } from '../src/domain/primitives.ts'
import { formatCliHelp, parseCliArgs } from '../scripts/lib/cli-args.ts'
import { isScanTargetOrigin, parseSeedOrigin } from '../src/domain/project-inputs.ts'

const ROOT = resolve(import.meta.dirname, '..')
const load = (rel: string): Promise<any> =>
  import(pathToFileURL(join(ROOT, 'packages', 'cli', rel)).href)
const { runCli } = await load('src/cli.mjs')
const wire = await load('src/wire.mjs')
const liveTarget = await load('src/live-target.mjs')

const TOKEN = 'a'.repeat(64)
const PROJECT_ID = '11111111-1111-4111-8111-111111111111'
const RUN_ID = '22222222-2222-4222-8222-222222222222'
const STAGING = 'https://staging.app-a.test'
const PROD = 'https://app-a.test'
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
const confirm = (dir: string, origin: string, ...extra: string[]) =>
  cli(['target', 'confirm', origin, '--dir', dir, '--json', ...extra])
/** A confirm with the user's approvals answer (`review` unless the test passes `--approvals`). */
const confirmWith = (dir: string, origin: string, ...extra: string[]) =>
  confirm(
    dir,
    origin,
    ...(extra.includes('--approvals') ? [] : ['--approvals', 'review']),
    ...extra,
  )

test('first scan of a live app returns needs_human with the full question and starts nothing', async t => {
  const dir = home(t)
  const fake = await fakeKovo(t)
  const r = await scan(dir, fake.url, `${STAGING}/login`)
  assert.equal(r.code, 3, r.stderr)
  const env = JSON.parse(r.stdout)
  assert.equal(env.schemaVersion, 'kovo.agent/v1')
  assert.equal(env.status, 'needs_human')
  assert.deepEqual(env.data.target, {
    kind: 'needs_confirmation',
    origin: STAGING,
    previousOrigin: null,
  })
  for (const part of [
    STAGING,
    'Is it staging or production?',
    'Do you own or have written permission to test this app?',
    'at most 10 requests per second',
    'test accounts',
    'spend at most $10',
    'may create and change test data',
    'why staging is not available',
    'Should Kovo ask you about every risky request (review all), or approve the low-risk ones itself and ask you ' +
      'only about the rest (auto)?',
    'delete data, send email or text messages, make a payment, or change an account, role or permission',
  ])
    assert.ok(env.data.question.includes(part), `question includes ${part}`)
  assert.deepEqual(
    env.remediation.map((fix: { command: string }) => fix.command),
    [
      `kovo target confirm ${STAGING} --environment staging --owner-confirmed --approvals review --json`,
      `kovo target confirm ${STAGING} --environment production --owner-confirmed --approvals review ` +
        `--staging-unavailable "<the user's reason>" --json`,
      `kovo target confirm ${STAGING} --environment staging --owner-confirmed --approvals auto --json`,
      `kovo target confirm ${STAGING} --environment production --owner-confirmed --approvals auto ` +
        `--staging-unavailable "<the user's reason>" --json`,
    ],
  )
  assert.equal(
    env.remediation[0].message.startsWith('Only after the user says it is staging'),
    true,
  )
  assert.match(env.remediation[2].message, /chose auto/)
  assert.ok(env.remediation.every((fix: object) => !('text' in fix)))
  assert.deepEqual(
    fake.calls.map(c => c.name),
    [],
    'no project or run is created before the confirmation',
  )
})

test('a staging confirmation lets the scan start with the live defaults; explicit flags still win', async t => {
  const dir = home(t)
  const fake = await fakeKovo(t)
  const ok = await confirmWith(dir, STAGING, '--environment', 'staging', '--owner-confirmed')
  assert.equal(ok.code, 0, ok.stdout)
  const recorded = JSON.parse(ok.stdout).data.target
  assert.equal(recorded.kind, 'staging')
  assert.equal(recorded.ownerConfirmed, true)
  if (process.platform !== 'win32')
    assert.equal(statSync(join(dir, 'live-target.json')).mode & 0o777, 0o600)

  const r = await scan(dir, fake.url, STAGING)
  assert.equal(r.code, 0, r.stderr)
  const out = JSON.parse(r.stdout).data
  assert.deepEqual(out.target, {
    kind: 'live',
    environment: 'staging',
    origin: STAGING,
    approvals: 'review',
  })
  assert.deepEqual(out.budget, { kind: 'preset', preset: 'quick', usd: 10 })
  const run = fake.calls.find(c => c.name === 'createRun')?.data
  assert.equal(run.maxRpsPerOrigin, 10)
  assert.equal(run.budgetUsd, 10)
  assert.equal(run.approvalPolicy, 'strict', 'review all maps to the strict policy')

  const flagged = await fakeKovo(t)
  assert.equal(
    (await scan(dir, flagged.url, STAGING, '--max-rps', '4', '--budget', 'standard')).code,
    0,
  )
  const run2 = flagged.calls.find(c => c.name === 'createRun')?.data
  assert.equal(run2.maxRpsPerOrigin, 4)
  assert.equal(run2.budgetUsd, 25)
})

test('a live scan covers only the address the user confirmed, whatever the server recommends', async t => {
  const dir = home(t)
  const fake = await fakeKovo(t)
  await confirmWith(dir, STAGING, '--environment', 'staging', '--owner-confirmed')
  const [own, beside] = ['asset-1', 'asset-2']
  const api = 'https://api.app-a.test'
  fake.handlers.runData = () => ({
    run: {
      ...{ id: RUN_ID, projectId: PROJECT_ID, status: 'waiting', phase: 'review' },
      ...{ scopeRevision: 0, approved: [] },
      candidates: [
        { id: own, origin: STAGING, thirdParty: false },
        { id: beside, origin: api, thirdParty: false },
      ],
    },
    project: { defaultScope: [STAGING, api] },
    recommendedScopeAssetIds: [own, beside],
  })
  const r = await scan(dir, fake.url, STAGING)
  assert.equal(r.code, 0, r.stdout)
  assert.deepEqual(fake.calls.find(c => c.name === 'commandRun')?.data.assetIds, [own])
  const { target, message } = JSON.parse(r.stdout).data
  assert.deepEqual(target.covers, [STAGING])
  assert.deepEqual(target.notCovered, [
    { origin: api, reason: 'it was not approved for this scan' },
  ])
  assert.doesNotMatch(message, /Not covered/)
})

test('a public address whose name starts like a lab is a live app', async t => {
  const dir = home(t)
  mkdirSync(join(dir, 'labs'), { recursive: true })
  const record = { projectId: PROJECT_ID, origin: LAB_ORIGIN, hostPorts: [] }
  writeFileSync(join(dir, 'labs', 'kovo-lab-shop-0123abcd.json'), JSON.stringify(record))
  const fake = await fakeKovo(t)
  const r = await scan(dir, fake.url, 'https://shop-0123abcd-web.example.com')
  assert.equal(JSON.parse(r.stdout).status, 'needs_human', r.stdout)
  assert.deepEqual(fake.calls, [])
})

test('changing the URL clears the confirmation', async t => {
  const dir = home(t)
  const fake = await fakeKovo(t)
  assert.equal(
    (await confirmWith(dir, STAGING, '--environment', 'staging', '--owner-confirmed')).code,
    0,
  )
  const other = 'https://staging-2.app-a.test'
  const asked = await scan(dir, fake.url, other)
  assert.equal(asked.code, 3)
  assert.equal(JSON.parse(asked.stdout).data.target.previousOrigin, STAGING)

  const replaced = await confirmWith(dir, other, '--environment', 'staging', '--owner-confirmed')
  assert.match(
    JSON.parse(replaced.stdout).data.message,
    new RegExp(`replaces the confirmation for ${STAGING}`),
  )
  assert.equal((await scan(dir, fake.url, STAGING)).code, 3, 'the old URL must be confirmed again')
  assert.deepEqual(
    fake.calls.map(c => c.name),
    [],
  )

  const cleared = await cli(['target', 'clear', '--dir', dir, '--json'])
  assert.equal(cleared.code, 0)
  assert.equal(
    JSON.parse((await cli(['target', 'show', '--dir', dir, '--json'])).stdout).data.target,
    null,
  )
})

test('production needs the reason staging is unavailable and runs read-only', async t => {
  const dir = home(t)
  const noReason = await confirmWith(dir, PROD, '--environment', 'production', '--owner-confirmed')
  assert.equal(noReason.code, 8)
  assert.equal(JSON.parse(noReason.stdout).status, 'usage')
  assert.match(JSON.parse(noReason.stdout).data.message, /why staging is not available/)
  const blank = await confirmWith(
    dir,
    PROD,
    '--environment',
    'production',
    '--owner-confirmed',
    '--staging-unavailable',
    '  ',
  )
  assert.equal(blank.code, 8)

  const reason = 'We have no staging environment yet.'
  const ok = await confirmWith(
    dir,
    PROD,
    '--environment',
    'production',
    '--owner-confirmed',
    '--staging-unavailable',
    reason,
  )
  assert.equal(ok.code, 0, ok.stdout)
  assert.equal(
    JSON.parse(readFileSync(join(dir, 'live-target.json'), 'utf8')).stagingUnavailableReason,
    reason,
  )

  const fake = await fakeKovo(t)
  const r = await scan(dir, fake.url, PROD)
  assert.equal(r.code, 0, r.stderr)
  assert.equal(fake.calls.find(c => c.name === 'createRun')?.data.approvalPolicy, 'strict')
  assert.equal(
    fake.calls.find(c => c.name === 'commandRun')?.data.approvalPolicy,
    undefined,
    'review phase not reached',
  )

  const tier3 = await fakeKovo(t)
  const refused = await cli([
    'scan',
    '--origin',
    PROD,
    '--dir',
    dir,
    '--url',
    tier3.url,
    '--token',
    TOKEN,
    '--tier',
    '3',
  ])
  assert.equal(refused.code, 8)
  assert.match(refused.stderr, /read-only/)
  const refusedJson = await cli([
    'scan',
    '--origin',
    PROD,
    '--dir',
    dir,
    '--url',
    tier3.url,
    '--token',
    TOKEN,
    '--tier',
    '3',
    '--json',
  ])
  assert.equal(JSON.parse(refusedJson.stdout).status, 'usage')
  assert.deepEqual(
    tier3.calls.map(c => c.name),
    [],
  )
})

test('confirmation is never inferred: --owner-confirmed and a known environment are required', async t => {
  const dir = home(t)
  const missing = await confirmWith(dir, STAGING, '--environment', 'staging')
  assert.equal(missing.code, 8)
  assert.match(JSON.parse(missing.stdout).data.message, /never assume it/)
  assert.equal(
    (await confirmWith(dir, STAGING, '--environment', 'prod', '--owner-confirmed')).code,
    8,
  )
  const stagingReason = await confirmWith(
    dir,
    STAGING,
    '--environment',
    'staging',
    '--owner-confirmed',
    '--staging-unavailable',
    'x',
  )
  assert.equal(stagingReason.code, 8)
  assert.equal(
    JSON.parse((await cli(['target', 'show', '--dir', dir, '--json'])).stdout).data.target,
    null,
  )
})

test('a lab Kovo booted is a local_lab target: no confirmation and the standard defaults', async t => {
  const dir = home(t)
  mkdirSync(join(dir, 'labs'), { recursive: true })
  writeFileSync(
    join(dir, 'labs', 'shop-0123abcd.json'),
    JSON.stringify({ projectId: PROJECT_ID, origin: LAB_ORIGIN, hostPorts: [3000] }),
  )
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
    assert.equal(run.maxRpsPerOrigin, undefined)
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

test('a live origin the server refuses is a usage envelope before the permission question', async t => {
  const dir = home(t)
  const fake = await fakeKovo(t)
  for (const origin of [
    'http://127.0.0.1:5173',
    'http://staging.app-a.test',
    'https://staging.app-a.test:8443',
  ]) {
    const refused = await confirmWith(dir, origin, '--environment', 'staging', '--owner-confirmed')
    assert.equal(refused.code, 8, origin)
    assert.match(JSON.parse(refused.stdout).data.message, /public HTTPS name without a port/)
    const r = await scan(dir, fake.url, origin)
    assert.equal(r.code, 8, origin)
    const env = JSON.parse(r.stdout)
    assert.equal(env.status, 'usage')
    assert.match(env.data.message, /kovo lab boot --json/)
    assert.deepEqual(
      env.remediation.map((fix: { command: string }) => fix.command),
      ['kovo lab boot --json'],
    )
  }
  assert.deepEqual(fake.calls, [], 'nothing reaches the server')
})

test('the CLI live-origin rule matches the server public seed rule', async t => {
  const dir = home(t)
  const origins = [
    'https://staging.app-a.test',
    'https://APP-A.test/x',
    'https://localhost',
    'https://10.0.0.1',
    'https://app-a.test:443',
    'https://app-a.test:8443',
    'http://app-a.test',
    'https://[::1]',
    'https://xn--bcher-kva.test',
    'https://a_b.test',
  ]
  for (const origin of origins) {
    const r = await confirmWith(dir, origin, '--environment', 'staging', '--owner-confirmed')
    const server = parseSeedOrigin(new URL(origin).origin, 'public') !== null
    assert.equal(r.code === 0, server, `${origin}: CLI ${r.code === 0}, server ${server}`)
  }
})

test("the production placeholder reason is refused; it must be the user's own words", async t => {
  const dir = home(t)
  const r = await confirmWith(
    dir,
    PROD,
    '--environment',
    'production',
    '--owner-confirmed',
    '--staging-unavailable',
    "<the user's reason>",
  )
  assert.equal(r.code, 8)
  assert.match(JSON.parse(r.stdout).data.message, /Replace/)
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

  assert.equal(
    (await confirmWith(dir, STAGING, '--environment', 'staging', '--owner-confirmed')).code,
    0,
  )
  const failing = await fakeKovo(t)
  failing.fail('createProject', 'MODEL_REQUIRED: configure a model')
  const r = await scan(dir, failing.url, STAGING)
  assert.equal(r.code, 1)
  const env = JSON.parse(r.stdout)
  assert.equal(env.status, 'error')
  assert.equal(env.data.message, 'configure a model', 'no createProject: or MODEL_REQUIRED: prefix')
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
  const next = async (environment: string, handles: string[]) => {
    const personas = handles.map(handle => ({ id: `id-${handle}`, handle }))
    fake.handlers.projectData = () => ({ project: { environment }, personas, assets: [] })
    const { stdout } = await cli(['runs', 'list', '--project', PROJECT_ID, ...at, '--json'])
    return /`(kovo scan [^`]+)`/.exec(JSON.parse(stdout).data.message)?.[1]
  }
  const named = `kovo scan --project ${PROJECT_ID} --persona ada --persona bob --json`
  assert.equal(await next('local-lab', ['ada', 'bob']), named)
  const anyAddress = 'kovo scan --origin <url> --json'
  assert.equal(await next('local-lab', []), anyAddress)
  assert.equal(await next('staging', ['ada']), anyAddress)
  fake.fail('projectData', 'Project not found.')
  const text = await cli(['runs', 'list', '--project', PROJECT_ID, ...at])
  assert.deepEqual([text.code, text.stdout.includes('kovo scan --origin <url>')], [0, true])
})

test('live defaults mirror the registered server budget and the guide teaches the ladder', () => {
  assert.equal(liveTarget.LIVE_DEFAULT_MAX_RPS, defaultMaxRpsPerOrigin)
  assert.equal(liveTarget.LIVE_DEFAULT_BUDGET_PRESET, 'quick')
  const core = readFileSync(join(ROOT, 'docs', 'llms-install', 'guide.md'), 'utf8')
  assert.ok(
    core.includes('Before you pass `--app-url`, read'),
    'the core sends the agent to the live-app page',
  )
  const guide = readFileSync(join(ROOT, 'docs', 'llms-install', 'live-app.md'), 'utf8')
  for (const pin of [
    '# Testing a live app, last resort',
    'Propose step 3 only after you tried steps 1 and 2 and they failed',
    'Write that question to the user word for word',
    'kovo target confirm <url> --environment staging --owner-confirmed --approvals review|auto --json',
    '--staging-unavailable',
    'Should Kovo ask you about every risky request (review all), or approve the low-risk ones itself and ask you only\n' +
      '> about the rest (auto)?',
    'Never pick review or auto yourself',
    'never approve a step or raise a budget on your own',
    '--scope route --json',
    'data.autoApproved',
  ])
    assert.ok(guide.includes(pin), `guide pins ${pin}`)
})

test('confirm records the approvals answer; a missing or unknown answer is refused, never defaulted', async t => {
  const dir = home(t)
  for (const approvals of [[], ['--approvals', 'yolo'], ['--approvals', '']]) {
    const r = await confirm(
      dir,
      STAGING,
      '--environment',
      'staging',
      '--owner-confirmed',
      ...approvals,
    )
    assert.equal(r.code, 8, approvals.join(' '))
    const env = JSON.parse(r.stdout)
    assert.equal(env.status, 'usage')
    assert.match(env.data.message, /--approvals must be review or auto/)
    assert.match(env.data.message, /never pick it yourself/)
  }
  assert.equal(
    JSON.parse((await cli(['target', 'show', '--dir', dir, '--json'])).stdout).data.target,
    null,
  )

  const ok = await confirm(
    dir,
    STAGING,
    '--environment',
    'staging',
    '--owner-confirmed',
    '--approvals',
    'auto',
  )
  assert.equal(ok.code, 0, ok.stdout)
  const data = JSON.parse(ok.stdout).data
  assert.equal(data.target.approvals, 'auto')
  assert.equal(data.approvalPolicy, 'auto_review')
  assert.match(data.message, /kovo runs inspect <run-id> --json/)
  assert.equal(JSON.parse(readFileSync(join(dir, 'live-target.json'), 'utf8')).approvals, 'auto')
})

test('a confirmation recorded without the approvals answer asks the user again', async t => {
  const dir = home(t)
  mkdirSync(dir, { recursive: true })
  writeFileSync(
    join(dir, 'live-target.json'),
    JSON.stringify({
      kind: 'staging',
      origin: STAGING,
      confirmedAt: '2026-11-01T00:00:00.000Z',
      ownerConfirmed: true,
    }),
  )
  const fake = await fakeKovo(t)
  const r = await scan(dir, fake.url, STAGING)
  assert.equal(r.code, 3, r.stderr)
  const env = JSON.parse(r.stdout)
  assert.equal(env.status, 'needs_human')
  assert.deepEqual(env.data.target, {
    kind: 'needs_confirmation',
    origin: STAGING,
    previousOrigin: STAGING,
  })
  assert.match(env.data.question, /\(review all\), or approve the low-risk ones itself/)
  assert.deepEqual(fake.calls, [], 'nothing reaches the server')
  const shown = JSON.parse((await cli(['target', 'show', '--dir', dir, '--json'])).stdout).data
  assert.equal(shown.target, null)
  assert.match(shown.message, /before Kovo asked about approvals/)
})

test('review runs the strict policy and auto runs auto_review, never yolo, on staging and production', async t => {
  const cases: Array<[string, string[], string]> = [
    [STAGING, ['--environment', 'staging', '--approvals', 'review'], 'strict'],
    [STAGING, ['--environment', 'staging', '--approvals', 'auto'], 'auto_review'],
    [
      PROD,
      ['--environment', 'production', '--approvals', 'review', '--staging-unavailable', 'none'],
      'strict',
    ],
    [
      PROD,
      ['--environment', 'production', '--approvals', 'auto', '--staging-unavailable', 'none'],
      'auto_review',
    ],
  ]
  for (const [origin, flags, policy] of cases) {
    const dir = home(t)
    const ok = await confirm(dir, origin, '--owner-confirmed', ...flags)
    assert.equal(ok.code, 0, ok.stdout)
    const fake = await fakeKovo(t)
    const r = await scan(dir, fake.url, origin)
    assert.equal(r.code, 0, r.stderr)
    assert.equal(JSON.parse(r.stdout).data.target.approvals, flags[3])
    const run = fake.calls.find(c => c.name === 'createRun')?.data
    assert.equal(run.approvalPolicy, policy, flags.join(' '))
  }
})

test('a run may scan loopback and lab names, with no environment switch, and nothing else', () => {
  assert.notEqual(process.env.KOVO_ALLOW_LOCAL_LAB, '1')
  for (const origin of [
    'http://localhost:3000',
    'http://127.0.0.1:8080',
    'https://127.8.9.1',
    'http://[::1]:3000',
    'http://web.app-a-0123abcd.localhost:3000',
    'http://app-a-0123abcd-web:3000',
  ])
    assert.equal(isScanTargetOrigin(origin), true, origin)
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
  ])
    assert.equal(isScanTargetOrigin(origin), false, origin)
})

test('the engine CLI takes --local-lab as a no-op with a warning', t => {
  const warned = t.mock.method(console, 'error', () => {})
  const argv = ['scan', '--origin', 'http://127.0.0.1:3000', '--output-dir', 'out']
  const plain = parseCliArgs(argv)
  assert.equal(warned.mock.callCount(), 0)
  assert.equal(plain.localLab, true)
  assert.deepEqual(parseCliArgs([...argv, '--local-lab']), plain)
  assert.equal(warned.mock.callCount(), 1)
  assert.match(String(warned.mock.calls[0]?.arguments[0]), /--local-lab is deprecated/)
  assert.match(formatCliHelp(), /--local-lab +Deprecated/)
  assert.doesNotMatch(formatCliHelp(), /KOVO_ALLOW_LOCAL_LAB/)
})
