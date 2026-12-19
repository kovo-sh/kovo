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
type T = { after: (fn: () => unknown) => void }
type Call = { name: string; data: any }

async function fakeKovo(t: T) {
  const calls: Call[] = []
  const byId = new Map(
    Object.keys(wire.SERVER_FN_MODULES).map((name: string) => [wire.serverFnId(name), name]),
  )
  const handlers: Record<string, (data: any) => unknown> = {
    createProject: () => ({ id: PROJECT_ID }),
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
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify(wire.encodePayload({ result: handler(data) }).t))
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
  return { url: `http://127.0.0.1:${(server.address() as { port: number }).port}`, calls }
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
  ])
    assert.ok(env.data.question.includes(part), `question includes ${part}`)
  assert.equal(
    env.remediation[0].command,
    `kovo target confirm ${STAGING} --environment staging --owner-confirmed --json`,
  )
  assert.match(env.remediation[1].text, /--staging-unavailable/)
  assert.deepEqual(
    fake.calls.map(c => c.name),
    [],
    'no project or run is created before the confirmation',
  )
})

test('a staging confirmation lets the scan start with the live defaults; explicit flags still win', async t => {
  const dir = home(t)
  const fake = await fakeKovo(t)
  const ok = await confirm(dir, STAGING, '--environment', 'staging', '--owner-confirmed')
  assert.equal(ok.code, 0, ok.stdout)
  const recorded = JSON.parse(ok.stdout).data.target
  assert.equal(recorded.kind, 'staging')
  assert.equal(recorded.ownerConfirmed, true)
  if (process.platform !== 'win32')
    assert.equal(statSync(join(dir, 'live-target.json')).mode & 0o777, 0o600)

  const r = await scan(dir, fake.url, STAGING)
  assert.equal(r.code, 0, r.stderr)
  const out = JSON.parse(r.stdout)
  assert.deepEqual(out.target, { kind: 'live', environment: 'staging', origin: STAGING })
  assert.deepEqual(out.budget, { kind: 'preset', preset: 'quick', usd: 10 })
  const run = fake.calls.find(c => c.name === 'createRun')?.data
  assert.equal(run.maxRpsPerOrigin, 10)
  assert.equal(run.budgetUsd, 10)
  assert.equal(run.approvalPolicy, undefined, 'staging keeps the server default policy')

  const flagged = await fakeKovo(t)
  assert.equal(
    (await scan(dir, flagged.url, STAGING, '--max-rps', '4', '--budget', 'standard')).code,
    0,
  )
  const run2 = flagged.calls.find(c => c.name === 'createRun')?.data
  assert.equal(run2.maxRpsPerOrigin, 4)
  assert.equal(run2.budgetUsd, 25)
})

test('changing the URL clears the confirmation', async t => {
  const dir = home(t)
  const fake = await fakeKovo(t)
  assert.equal(
    (await confirm(dir, STAGING, '--environment', 'staging', '--owner-confirmed')).code,
    0,
  )
  const other = 'https://staging-2.app-a.test'
  const asked = await scan(dir, fake.url, other)
  assert.equal(asked.code, 3)
  assert.equal(JSON.parse(asked.stdout).data.target.previousOrigin, STAGING)

  const replaced = await confirm(dir, other, '--environment', 'staging', '--owner-confirmed')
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
  const noReason = await confirm(dir, PROD, '--environment', 'production', '--owner-confirmed')
  assert.equal(noReason.code, 8)
  assert.equal(JSON.parse(noReason.stdout).status, 'usage')
  assert.match(JSON.parse(noReason.stdout).data.message, /why staging is not available/)
  const blank = await confirm(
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
  const ok = await confirm(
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
  assert.deepEqual(
    tier3.calls.map(c => c.name),
    [],
  )
})

test('confirmation is never inferred: --owner-confirmed and a known environment are required', async t => {
  const dir = home(t)
  const missing = await confirm(dir, STAGING, '--environment', 'staging')
  assert.equal(missing.code, 8)
  assert.match(JSON.parse(missing.stdout).data.message, /never assume it/)
  assert.equal((await confirm(dir, STAGING, '--environment', 'prod', '--owner-confirmed')).code, 8)
  const stagingReason = await confirm(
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
    JSON.stringify({ projectId: PROJECT_ID, origin: 'http://shop-0123abcd-web:3000' }),
  )
  const fake = await fakeKovo(t)
  const r = await scan(dir, fake.url, 'http://shop-0123abcd-web:3000')
  assert.equal(r.code, 0, r.stderr)
  const out = JSON.parse(r.stdout)
  assert.deepEqual(out.target, { kind: 'local_lab' })
  assert.equal(out.budget.preset, 'standard')
  assert.equal(fake.calls.find(c => c.name === 'createRun')?.data.maxRpsPerOrigin, undefined)
})

test('live defaults mirror the registered server budget and the guide teaches the ladder', () => {
  assert.equal(liveTarget.LIVE_DEFAULT_MAX_RPS, defaultMaxRpsPerOrigin)
  assert.equal(liveTarget.LIVE_DEFAULT_BUDGET_PRESET, 'quick')
  const guide = readFileSync(join(ROOT, 'docs', 'llms-install.md'), 'utf8')
  for (const pin of [
    '### Testing a live app (last resort)',
    'Propose step 3 only after you tried steps 1 and 2 and they failed',
    'Write that question to the user word for word',
    'kovo target confirm <url> --environment staging --owner-confirmed --json',
    '--staging-unavailable',
  ])
    assert.ok(guide.includes(pin), `guide pins ${pin}`)
})
