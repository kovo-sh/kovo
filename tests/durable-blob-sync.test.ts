/**
 * scripts/durable-blob-sync.mts + scripts/lib/azure-blob-client.mts against a `$0` loopback mock of the Azure Blob
 * REST surface (`http.createServer` on 127.0.0.1; zero live Azure calls or credentials). Covers write-only SAS
 * `Put Blob`, `Get Blob`, transient-503 backoff, append-only (no DELETE, history kept), the 60s lease lifecycle with
 * split-brain refusal, the structural secret deny-list, and `--dry-run` — the CLI cases spawn the real script.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import {
  existsSync,
  mkdirSync,
  linkSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  acquireLease,
  type BlobContainer,
  checkSasPermissions,
  describeFailure,
  getBlob,
  type LeaseId,
  listBlobs,
  putBlob,
  releaseLease,
  renewLease,
  type SasToken,
} from '../scripts/lib/azure-blob-client.mts'
import {
  assertNotDeniedSecretPath,
  DeniedSecretPathError,
  type DenyRule,
} from '../scripts/durable-blob-sync.mts'
import { listenDisposable, spawnDisposable } from './helpers/disposable.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(ROOT, 'scripts/durable-blob-sync.mts')
const WRITE_SAS = 'sv=2023-11-03&sp=cw&sr=c&sig=TESTSIGwrite'
const READ_SAS = 'sv=2023-11-03&sp=r&sr=c&sig=TESTSIGread'
const LEASE_BLOB = 'pino-control-plane.lease'

type Req = {
  method: string
  blob: string
  comp: string
  sp: string
  headers: IncomingMessage['headers']
}
type MockBlob = { versions: Buffer[]; lease: { id: string; expiresAt: number } | null }

function errorReply(res: ServerResponse, status: number, errorCode: string): void {
  res.writeHead(status, { 'x-ms-error-code': errorCode }).end()
}

/** In-memory Azure Blob container: versioned BlockBlobs + 60s leases + per-blob injected 503s. */
async function startMock(t: TestContext) {
  const blobs = new Map<string, MockBlob>()
  const log: Req[] = []
  const transient503 = new Map<string, number>()
  const handle = (req: IncomingMessage, body: Buffer, res: ServerResponse): void => {
    const url = new URL(req.url ?? '/', 'http://mock')
    const blob = decodeURIComponent(url.pathname.replace(/^\/durable\//, ''))
    const comp = url.searchParams.get('comp') ?? ''
    const sp = url.searchParams.get('sp') ?? ''
    log.push({ method: req.method ?? '', blob, comp, sp, headers: req.headers })
    if (!url.searchParams.get('sig')) return errorReply(res, 403, 'AuthenticationFailed')
    const pending = transient503.get(blob) ?? 0
    if (pending > 0) {
      transient503.set(blob, pending - 1)
      return errorReply(res, 503, 'ServerBusy')
    }
    const now = Date.now()
    const entry = blobs.get(blob)
    const activeLease = entry?.lease && entry.lease.expiresAt > now ? entry.lease : null
    if (req.method === 'PUT' && comp === 'lease') {
      if (!sp.includes('w')) return errorReply(res, 403, 'AuthorizationPermissionMismatch')
      if (!entry) return errorReply(res, 404, 'BlobNotFound')
      const action = req.headers['x-ms-lease-action']
      if (action === 'acquire') {
        const proposed = String(req.headers['x-ms-proposed-lease-id'])
        if (activeLease && activeLease.id !== proposed)
          return errorReply(res, 409, 'LeaseAlreadyPresent')
        const seconds = Number(req.headers['x-ms-lease-duration'])
        entry.lease = { id: proposed, expiresAt: now + seconds * 1000 }
        return void res.writeHead(201, { 'x-ms-lease-id': proposed }).end()
      }
      const id = String(req.headers['x-ms-lease-id'])
      if (!activeLease || activeLease.id !== id)
        return errorReply(res, 409, 'LeaseIdMismatchWithLeaseOperation')
      if (action === 'renew') {
        activeLease.expiresAt = now + 60_000
        return void res.writeHead(200, { 'x-ms-lease-id': id }).end()
      }
      entry.lease = null
      return void res.writeHead(200).end()
    }
    if (req.method === 'PUT') {
      if (!sp.includes('w') && !sp.includes('c'))
        return errorReply(res, 403, 'AuthorizationPermissionMismatch')
      if (req.headers['x-ms-blob-type'] !== 'BlockBlob')
        return errorReply(res, 400, 'MissingRequiredHeader')
      if (req.headers['if-none-match'] === '*' && entry)
        return errorReply(res, 409, 'BlobAlreadyExists')
      if (activeLease && req.headers['x-ms-lease-id'] !== activeLease.id)
        return errorReply(res, 412, 'LeaseIdMissing')
      const target = entry ?? { versions: [], lease: null }
      target.versions.push(body)
      blobs.set(blob, target)
      return void res.writeHead(201, { etag: `"v${target.versions.length}"` }).end()
    }
    if (req.method === 'GET') {
      if (!sp.includes('r')) return errorReply(res, 403, 'AuthorizationPermissionMismatch')
      if (!entry) return errorReply(res, 404, 'BlobNotFound')
      return void res.writeHead(200).end(entry.versions[entry.versions.length - 1])
    }
    return errorReply(res, 405, 'UnsupportedHttpVerb')
  }
  const listener = await listenDisposable(t, (req, res) => {
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c))
    req.on('end', () => handle(req, Buffer.concat(chunks), res))
  })
  return { url: `${listener.origin}/durable`, blobs, log, transient503 }
}

const containerOf = (url: string, sas: string, deadlineMs = 2_000): BlobContainer => ({
  url: new URL(url),
  sas: sas as SasToken,
  retry: { baseDelayMs: 1, deadlineMs },
})

type CliRun = { exitCode: number | null; stdout: string; stderr: string }
function runCli(
  t: TestContext,
  args: readonly string[],
  env: Record<string, string> = {},
): Promise<CliRun> {
  return new Promise(done => {
    const { child } = spawnDisposable(
      t,
      process.execPath,
      [SCRIPT, '--retry-base-ms', '1', ...args],
      {
        env: { PATH: process.env['PATH'] ?? '', ...env },
        stdio: ['ignore', 'pipe', 'pipe'],
      },
    )
    let stdout = ''
    let stderr = ''
    child.stdout?.on('data', (c: Buffer) => (stdout += c))
    child.stderr?.on('data', (c: Buffer) => (stderr += c))
    child.on('close', exitCode => done({ exitCode, stdout, stderr }))
  })
}
const lastJson = (out: string): Record<string, unknown> =>
  JSON.parse(out.trim().split('\n').at(-1) ?? '{}')

/** A fixture home with Tier-1 / Tier-2 artifacts and secrets planted inside the synced roots. */
function fixtureHome(t: TestContext): string {
  const home = mkdtempSync(join(tmpdir(), 'durable-blob-sync-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const put = (rel: string, body: string) => {
    mkdirSync(dirname(join(home, rel)), { recursive: true })
    writeFileSync(join(home, rel), body)
  }
  put('.config/kovo/pino-rooms.json', '{"rooms":[]}')
  put('.config/kovo/merge-train-queue.json', '[]')
  put('.config/kovo/anthropic-cyber.env', 'SECRET=1') // not selected by name (control-plane dir is shallow)
  put('.config/kovo/pino-secrets.json', '{"k":"v"}')
  put('.config/kovo/worker-logs/huge.log', 'x')
  put('.config/kovo/advisory-drafts/a1.md', '# draft')
  put('runs/durable-archive/feasibility/SCORECARD.md', '# score')
  put('runs/durable-archive/leak.env', 'TOKEN=1')
  put('runs/durable-archive/gh.pat', 'ghp_x')
  put('runs/durable-archive/credentials/profile-1', 'sk-x')
  put('runs/r1/kovo.sqlite', 'SQLITE')
  put('runs/r1/report.json', '{"findings":[]}')
  put('runs/r1/noise.txt', 'not tier 2')
  put('.gemini/oauth_creds.json', '{"t":1}')
  put('.config/guardian-git/token', 'ghp_y')
  symlinkSync(
    join(home, '.gemini/oauth_creds.json'),
    join(home, 'runs/durable-archive/innocent.json'),
  )
  symlinkSync(join(home, '.config/guardian-git'), join(home, 'runs/durable-archive/linked-dir'))
  return home
}

test('SAS check: the sync token must be write-only and signed', () => {
  assert.equal(checkSasPermissions(WRITE_SAS, 'cw', 'w').kind, 'accepted')
  assert.equal(checkSasPermissions(`?${WRITE_SAS}`, 'cw', 'w').kind, 'accepted')
  assert.equal(checkSasPermissions('sv=1&sp=racwdl&sig=x', 'cw', 'w').kind, 'rejected')
  assert.equal(checkSasPermissions('sv=1&sp=cw', 'cw', 'w').kind, 'rejected')
  assert.equal(checkSasPermissions('sv=1&sp=c&sig=x', 'cw', 'w').kind, 'rejected')
})

test('Put Blob (sp=cw) + Get Blob round trip, with exponential retry on transient 503', async t => {
  const mock = await startMock(t)
  mock.transient503.set('n1/a.txt', 2)
  const put = await putBlob(
    containerOf(mock.url, WRITE_SAS),
    'n1/a.txt',
    { kind: 'bytes', bytes: Buffer.from('hello') },
    false,
  )
  assert.equal(put.kind, 'stored')
  const puts = mock.log.filter(r => r.method === 'PUT' && r.blob === 'n1/a.txt')
  assert.equal(puts.length, 3, 'two 503s then success')
  assert.ok(puts.every(r => r.sp === 'cw' && r.headers['x-ms-blob-type'] === 'BlockBlob'))

  const denied = await getBlob(containerOf(mock.url, WRITE_SAS), 'n1/a.txt')
  assert.equal(denied.kind, 'error', 'the write-only token cannot read')
  const got = await getBlob(containerOf(mock.url, READ_SAS), 'n1/a.txt')
  assert.equal(got.kind === 'found' && got.body.toString(), 'hello')
  assert.equal((await getBlob(containerOf(mock.url, READ_SAS), 'n1/missing')).kind, 'not_found')

  mock.transient503.set('n1/busy', 1_000)
  const exhausted = await putBlob(
    containerOf(mock.url, WRITE_SAS, 20),
    'n1/busy',
    { kind: 'bytes', bytes: Buffer.from('x') },
    false,
  )
  assert.equal(exhausted.kind, 'error')
  assert.ok(
    exhausted.kind === 'error' &&
      exhausted.failure.kind === 'http' &&
      exhausted.failure.status === 503,
  )
  assert.ok(
    exhausted.kind === 'error' &&
      exhausted.failure.kind === 'http' &&
      exhausted.failure.attempts > 1,
  )
})

test('60s lease: acquire / renew / release, and a second writer is refused (409 split-brain)', async t => {
  const mock = await startMock(t)
  const c = containerOf(mock.url, WRITE_SAS)
  assert.equal(
    (await putBlob(c, LEASE_BLOB, { kind: 'bytes', bytes: new Uint8Array() }, true)).kind,
    'stored',
  )
  const a = 'aaaaaaaa-0000-4000-8000-000000000001' as LeaseId
  const b = 'bbbbbbbb-0000-4000-8000-000000000002' as LeaseId
  assert.deepEqual(await acquireLease(c, LEASE_BLOB, a), { kind: 'acquired', leaseId: a })
  const acquireReq = mock.log.find(
    r => r.comp === 'lease' && r.headers['x-ms-lease-action'] === 'acquire',
  )
  assert.equal(acquireReq?.headers['x-ms-lease-duration'], '60')
  assert.equal(acquireReq?.headers['x-ms-proposed-lease-id'], a)

  const split = await acquireLease(c, LEASE_BLOB, b)
  assert.equal(split.kind, 'conflict')
  assert.equal(split.kind === 'conflict' && split.status, 409)
  assert.equal(
    (await renewLease(c, LEASE_BLOB, b)).kind,
    'conflict',
    'renewing a foreign lease is refused',
  )
  assert.deepEqual(await renewLease(c, LEASE_BLOB, a), { kind: 'acquired', leaseId: a })
  const blocked = await putBlob(c, LEASE_BLOB, { kind: 'bytes', bytes: Buffer.from('x') }, false)
  assert.equal(
    blocked.kind === 'conflict' && blocked.status,
    412,
    'a leased blob refuses writes without the lease id',
  )

  assert.equal((await releaseLease(c, LEASE_BLOB, b)).kind, 'conflict')
  assert.deepEqual(await releaseLease(c, LEASE_BLOB, a), { kind: 'released' })
  assert.deepEqual(await acquireLease(c, LEASE_BLOB, b), { kind: 'acquired', leaseId: b })
})

test('structural secret deny-list: lexical, nested, relative traversal and symlinked paths', t => {
  const home = fixtureHome(t)
  const refused = (path: string, rule: DenyRule) =>
    assert.throws(
      () => assertNotDeniedSecretPath(path, home),
      (err: unknown) => err instanceof DeniedSecretPathError && err.rule === rule,
      `${path} should be refused as ${rule}`,
    )
  refused('~/.gemini', 'gemini_dir')
  refused('$HOME/.gemini/oauth_creds.json', 'gemini_dir')
  refused(`${home}/.codex/auth.json`, 'codex_auth')
  refused('~/runs/durable-archive/gh.pat', 'pat_file')
  refused('~/runs/durable-archive/leak.env', 'env_file')
  refused('~/project/.env', 'env_file')
  refused('~/.config/guardian-git/token', 'guardian_git')
  refused('~/guardian-data/credentials/profile-1', 'credentials_dir')
  refused('~/runs/durable-archive/credentials', 'credentials_dir')
  refused('~/runs/../.gemini/settings.json', 'gemini_dir')
  refused(`${home}/runs/durable-archive/feasibility/../../../.codex/auth.json`, 'codex_auth')
  refused('~/runs/durable-archive/innocent.json', 'gemini_dir') // symlink into ~/.gemini
  refused('~/runs/durable-archive/linked-dir/token', 'guardian_git') // symlinked dir
  refused('~/.config/kovo/pino-secrets.json', 'pino_secret_store')
  const ok = assertNotDeniedSecretPath('~/runs/durable-archive/feasibility/SCORECARD.md', home)
  assert.equal(ok, join(home, 'runs/durable-archive/feasibility/SCORECARD.md'))
  assert.equal(
    assertNotDeniedSecretPath('~/.codex/config.toml', home),
    join(home, '.codex/config.toml'),
  )
})

test('CLI: --dry-run prints the manifest (incl. durable-archive/) and makes zero requests', async t => {
  const home = fixtureHome(t)
  const mock = await startMock(t)
  const run = await runCli(t, [
    '--dry-run',
    '--tier',
    'all',
    '--home',
    home,
    '--node',
    'n1',
    '--endpoint',
    mock.url,
  ])
  assert.equal(run.exitCode, 0, run.stderr)
  const plan = lastJson(run.stdout) as {
    uploads: { blob: string; tier: number }[]
    refused: { path: string }[]
  }
  const blobs = plan.uploads.map(u => u.blob).sort()
  assert.deepEqual(blobs, [
    'n1/kovo-state/advisory-drafts/a1.md',
    'n1/kovo-state/merge-train-queue.json',
    'n1/kovo-state/pino-rooms.json',
    'n1/runs/durable-archive/feasibility/SCORECARD.md',
    'n1/runs/r1/kovo.sqlite',
    'n1/runs/r1/report.json',
  ])
  const refused = plan.refused.map(r => r.path).sort()
  assert.deepEqual(refused, [
    'kovo-state/pino-secrets.json',
    'runs/durable-archive/credentials/profile-1',
    'runs/durable-archive/gh.pat',
    'runs/durable-archive/innocent.json',
    'runs/durable-archive/leak.env',
    'runs/durable-archive/linked-dir', // symlinked dir into ~/.config/guardian-git
  ])
  assert.equal(mock.log.length, 0, 'dry-run must not touch the endpoint')
})

test('CLI: push is append-only (no DELETE, history kept), skips unchanged files and retries 503', async t => {
  const home = fixtureHome(t)
  const mock = await startMock(t)
  const env = { KOVO_BLOB_SAS: WRITE_SAS }
  mock.transient503.set('n1/runs/r1/kovo.sqlite', 1)
  const first = await runCli(t, ['--home', home, '--node', 'n1', '--endpoint', mock.url], env)
  assert.equal(first.exitCode, 0, first.stderr + first.stdout)
  assert.equal(lastJson(first.stdout)['stored'], 6)
  assert.ok(
    !first.stdout.includes('TESTSIG') && !first.stderr.includes('TESTSIG'),
    'the SAS is never printed',
  )
  for (const blob of mock.blobs.keys())
    assert.ok(!/\.env$|\.pat$|gemini|credentials|secrets|guardian-git/.test(blob), blob)
  assert.equal(mock.blobs.get(LEASE_BLOB)?.lease, null, 'an owned lease is released after the run')

  rmSync(join(home, 'runs/durable-archive/feasibility/SCORECARD.md'))
  writeFileSync(join(home, 'runs/r1/report.json'), '{"findings":[1]}')
  utimesSync(join(home, 'runs/r1/report.json'), new Date(), new Date(Date.now() + 5_000))
  const second = await runCli(t, ['--home', home, '--node', 'n1', '--endpoint', mock.url], env)
  assert.equal(second.exitCode, 0, second.stderr + second.stdout)
  assert.equal(lastJson(second.stdout)['stored'], 1)
  assert.equal(lastJson(second.stdout)['unchanged'], 4)
  assert.ok(
    mock.blobs.has('n1/runs/durable-archive/feasibility/SCORECARD.md'),
    'a locally deleted file stays remote',
  )
  assert.deepEqual(
    mock.blobs.get('n1/runs/r1/report.json')?.versions.map(v => v.toString()),
    ['{"findings":[]}', '{"findings":[1]}'],
  )
  assert.equal(mock.log.filter(r => r.method === 'DELETE').length, 0)

  const readCapable = await runCli(t, ['--home', home, '--node', 'n1', '--endpoint', mock.url], {
    KOVO_BLOB_SAS: 'sv=1&sp=racwd&sig=TESTSIGall',
  })
  assert.equal(
    readCapable.exitCode,
    2,
    'a SAS that can delete or read is refused before any request',
  )

  const pulled = join(home, 'restore/report.json')
  const pull = await runCli(
    t,
    ['--home', home, '--endpoint', mock.url, '--pull', 'n1/runs/r1/report.json', '--out', pulled],
    {
      KOVO_BLOB_READ_SAS: READ_SAS,
    },
  )
  assert.equal(pull.exitCode, 0, pull.stderr + pull.stdout)
  assert.equal(readFileSync(pulled, 'utf8'), '{"findings":[1]}')
})

test('CLI: a held lease (second writer) refuses the push with exit 3 and zero data writes', async t => {
  const home = fixtureHome(t)
  const mock = await startMock(t)
  const env = { KOVO_BLOB_SAS: WRITE_SAS }
  const c = containerOf(mock.url, WRITE_SAS)
  await putBlob(c, LEASE_BLOB, { kind: 'bytes', bytes: new Uint8Array() }, true)
  const other = 'cccccccc-0000-4000-8000-000000000003' as LeaseId
  assert.equal((await acquireLease(c, LEASE_BLOB, other)).kind, 'acquired')

  const push = await runCli(
    t,
    ['--tier', '1', '--home', home, '--node', 'n2', '--endpoint', mock.url],
    env,
  )
  assert.equal(push.exitCode, 3, push.stderr + push.stdout)
  assert.equal(lastJson(push.stdout)['result'], 'lease_conflict')
  assert.deepEqual(
    [...mock.blobs.keys()],
    [LEASE_BLOB],
    'no data blob written under a foreign lease',
  )
  const acquire = await runCli(t, ['--lease', 'acquire', '--endpoint', mock.url], env)
  assert.equal(acquire.exitCode, 3)

  assert.equal((await releaseLease(c, LEASE_BLOB, other)).kind, 'released')
  const mine = await runCli(t, ['--lease', 'acquire', '--endpoint', mock.url], env)
  assert.equal(mine.exitCode, 0, mine.stderr + mine.stdout)
  const leaseId = String(lastJson(mine.stdout)['leaseId'])
  const held = await runCli(
    t,
    ['--tier', '1', '--home', home, '--node', 'n2', '--endpoint', mock.url, '--lease-id', leaseId],
    env,
  )
  assert.equal(held.exitCode, 0, held.stderr + held.stdout)
  assert.equal(lastJson(held.stdout)['stored'], 4)
  assert.equal(
    mock.blobs.get(LEASE_BLOB)?.lease?.id,
    leaseId,
    'a caller-held lease is renewed, not released',
  )
  const release = await runCli(
    t,
    ['--lease', 'release', '--lease-id', leaseId, '--endpoint', mock.url],
    env,
  )
  assert.equal(release.exitCode, 0, release.stderr + release.stdout)
  assert.equal(mock.blobs.get(LEASE_BLOB)?.lease, null)
})

const ROOM = '0f8e2a4c-1b3d-4e5f-8a9b-0c1d2e3f4a5b'
const OAUTH = 'ya29.TOKEN-NEVER-SYNCED'

/** A fixture home with the recall-loop control plane and an Antigravity brain full of allowlist bait. */
function brainHome(t: TestContext): string {
  const home = mkdtempSync(join(tmpdir(), 'durable-blob-sync-brain-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const put = (rel: string, body: string) => {
    mkdirSync(dirname(join(home, rel)), { recursive: true })
    writeFileSync(join(home, rel), body)
  }
  for (const f of [
    'main-landing-hooks.json',
    'recall-flywheel-state.json',
    'recall-funnel-latest.json',
    'coord-backlog.jsonl',
  ])
    put(`.config/kovo/${f}`, '{}')
  const room = `.gemini/antigravity-cli/brain/${ROOM}`
  put(`${room}/architecture.md`, '# arch')
  put(`${room}/.system_generated/logs/transcript.jsonl`, '{"turn":1}\n')
  put('.gemini/antigravity-oauth-token', OAUTH)
  put('.gemini/other-file.json', OAUTH)
  put('.gemini/antigravity-cli/settings.json', OAUTH)
  put('.gemini/antigravity-cli/brain/top-level.md', OAUTH)
  for (const bait of [
    'scratch/secret.txt',
    'scratch/notes.md',
    'nested/foo.md',
    'settings.md',
    'credentials.md',
    'hooks.md',
    'antigravity-oauth-token.md',
    '.hidden.md',
    'server.key',
    'tls.pem',
    'prod.env',
    'state.sqlite',
    'state.sqlite-wal',
    'transcript.jsonl', // .jsonl only under .system_generated/logs/
    '.system_generated/other.jsonl',
    '.system_generated/logs/deep/t.jsonl',
    '.system_generated/logs/x.md',
  ])
    put(`${room}/${bait}`, OAUTH)
  put('.gemini/antigravity-cli/brain/not-a-uuid/readme.md', OAUTH)
  // Symlinks / hard links aliasing a secret into allowlisted names, rooms and log dirs.
  symlinkSync(join(home, '.gemini/antigravity-oauth-token'), join(home, `${room}/link.md`))
  linkSync(join(home, '.gemini/antigravity-oauth-token'), join(home, `${room}/hardlink.md`))
  const room2 = '1a2b3c4d-0000-4000-8000-000000000002'
  symlinkSync(join(home, room), join(home, `.gemini/antigravity-cli/brain/${room2}`))
  const room3 = `.gemini/antigravity-cli/brain/2a2b3c4d-0000-4000-8000-000000000003`
  put('outside/logs/leak.jsonl', OAUTH)
  mkdirSync(join(home, room3), { recursive: true })
  symlinkSync(join(home, 'outside'), join(home, `${room3}/.system_generated`))
  mkdirSync(join(home, 'runs/durable-archive'), { recursive: true })
  symlinkSync(join(home, `${room}/architecture.md`), join(home, 'runs/durable-archive/alias.md'))
  return home
}

test('brain allowlist: only <uuid>/*.md and <uuid>/.system_generated/logs/*.jsonl escape the .gemini deny', t => {
  const home = brainHome(t)
  const room = `~/.gemini/antigravity-cli/brain/${ROOM}`
  assert.equal(
    assertNotDeniedSecretPath(`${room}/architecture.md`, home),
    join(home, `.gemini/antigravity-cli/brain/${ROOM}/architecture.md`),
  )
  assertNotDeniedSecretPath(`${room}/.system_generated/logs/transcript.jsonl`, home)
  assertNotDeniedSecretPath(`${room}/restored.md`, home) // a not-yet-existing --pull target
  for (const path of [
    '~/.gemini/antigravity-oauth-token',
    '~/.gemini/other-file.json',
    '~/.gemini/antigravity-cli/settings.json',
    '~/.gemini/antigravity-cli/brain/top-level.md',
    '~/.gemini/antigravity-cli/brain/not-a-uuid/readme.md',
    `${room}/scratch/secret.txt`,
    `${room}/scratch/notes.md`,
    `${room}/nested/foo.md`,
    `${room}/settings.md`,
    `${room}/credentials.md`,
    `${room}/hooks.md`,
    `${room}/antigravity-oauth-token.md`,
    `${room}/.hidden.md`,
    `${room}/server.key`,
    `${room}/tls.pem`,
    `${room}/state.sqlite`,
    `${room}/transcript.jsonl`,
    `${room}/.system_generated/logs/deep/t.jsonl`,
    `${room}/link.md`, // symlink to the oauth token
    `${room}/hardlink.md`, // hard link to the oauth token
    `~/.gemini/antigravity-cli/brain/1a2b3c4d-0000-4000-8000-000000000002/architecture.md`, // symlinked room
    `~/.gemini/antigravity-cli/brain/2a2b3c4d-0000-4000-8000-000000000003/.system_generated/logs/leak.jsonl`,
    `~/runs/durable-archive/alias.md`, // symlink from outside into the brain
    `${room}/../../../antigravity-oauth-token`,
  ])
    assert.throws(
      () => assertNotDeniedSecretPath(path, home),
      (err: unknown) => err instanceof DeniedSecretPathError && err.rule === 'gemini_dir',
      `${path} must stay refused`,
    )
  assert.throws(
    () => assertNotDeniedSecretPath(`${room}/prod.env`, home),
    (err: unknown) => err instanceof DeniedSecretPathError,
  )
})

test('CLI: control-plane recall state + brain allowlist sync, zero .gemini leaks', async t => {
  const home = brainHome(t)
  const mock = await startMock(t)
  const brain = `n1/.gemini/antigravity-cli/brain/${ROOM}`
  const expected = [
    `${brain}/.system_generated/logs/transcript.jsonl`,
    `${brain}/architecture.md`,
    'n1/kovo-state/coord-backlog.jsonl',
    'n1/kovo-state/main-landing-hooks.json',
    'n1/kovo-state/recall-flywheel-state.json',
    'n1/kovo-state/recall-funnel-latest.json',
  ]
  const dry = await runCli(t, ['--dry-run', '--home', home, '--node', 'n1'])
  assert.equal(dry.exitCode, 0, dry.stderr)
  const plan = lastJson(dry.stdout) as { uploads: { blob: string; tier: number }[] }
  assert.deepEqual(plan.uploads.map(u => u.blob).sort(), expected)
  assert.ok(plan.uploads.every(u => u.tier === 1))

  const push = await runCli(t, ['--home', home, '--node', 'n1', '--endpoint', mock.url], {
    KOVO_BLOB_SAS: WRITE_SAS,
  })
  assert.equal(push.exitCode, 0, push.stderr + push.stdout)
  const result = lastJson(push.stdout) as { stored: number; refused: { path: string }[] }
  assert.equal(result.stored, expected.length)
  assert.deepEqual([...mock.blobs.keys()].filter(b => b !== LEASE_BLOB).sort(), expected)
  for (const [blob, { versions }] of mock.blobs)
    assert.ok(!versions.some(v => v.toString().includes(OAUTH)), `${blob} leaked a secret`)
  const refused = result.refused.map(r => r.path).sort()
  assert.deepEqual(refused, [
    `.gemini/antigravity-cli/brain/${ROOM}/hardlink.md`,
    `.gemini/antigravity-cli/brain/${ROOM}/link.md`,
    '.gemini/antigravity-cli/brain/2a2b3c4d-0000-4000-8000-000000000003/.system_generated/logs/leak.jsonl',
    'runs/durable-archive/alias.md', // a symlink from a synced root into the brain
  ])
})

// ── Cold-DR `--pull-prefix` restore ─────────────────────────────────────────────────────────────────────────────────

const LIST_SAS = 'sv=2023-11-03&sp=rl&sr=c&sig=TESTSIGlist'
const xmlEscape = (s: string): string =>
  s.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;')

/** Loopback `List Blobs` (+ `Get Blob`) mock: `pageSize` names per page, opaque `NextMarker`s, optional loop fault. */
async function startListMock(t: TestContext, pageSize: number) {
  const blobs = new Map<string, string>()
  const log: { method: string; path: string; comp: string; marker: string }[] = []
  const faults = { repeatMarker: false }
  const listener = await listenDisposable(t, (req, res) => {
    const url = new URL(req.url ?? '/', 'http://mock')
    const sp = url.searchParams.get('sp') ?? ''
    const comp = url.searchParams.get('comp') ?? ''
    const marker = url.searchParams.get('marker') ?? ''
    log.push({ method: req.method ?? '', path: url.pathname, comp, marker })
    if (!url.searchParams.get('sig')) return errorReply(res, 403, 'AuthenticationFailed')
    if (comp === 'list' && url.searchParams.get('restype') === 'container') {
      if (!sp.includes('l')) return errorReply(res, 403, 'AuthorizationPermissionMismatch')
      const prefix = url.searchParams.get('prefix') ?? ''
      const names = [...blobs.keys()].filter(n => n.startsWith(prefix)).sort()
      const start = marker ? Number(marker.slice(1)) : 0
      const page = names.slice(start, start + pageSize)
      const next = start + pageSize < names.length ? `m${start + pageSize}` : ''
      const nextMarker = faults.repeatMarker ? 'm0' : next
      const body =
        `<?xml version="1.0" encoding="utf-8"?><EnumerationResults ContainerName="durable">` +
        `<Prefix>${xmlEscape(prefix)}</Prefix><Blobs>` +
        page.map(n => `<Blob><Name>${xmlEscape(n)}</Name><Properties /></Blob>`).join('') +
        `</Blobs><NextMarker>${nextMarker}</NextMarker></EnumerationResults>`
      return void res.writeHead(200, { 'content-type': 'application/xml' }).end(body)
    }
    if (req.method === 'GET') {
      if (!sp.includes('r')) return errorReply(res, 403, 'AuthorizationPermissionMismatch')
      const body = blobs.get(decodeURIComponent(url.pathname.replace(/^\/durable\//, '')))
      if (body === undefined) return errorReply(res, 404, 'BlobNotFound')
      return void res.writeHead(200).end(body)
    }
    return errorReply(res, 405, 'UnsupportedHttpVerb')
  })
  return { url: `${listener.origin}/durable`, blobs, log, faults }
}

function tempDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'durable-pull-prefix-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

test('List Blobs follows NextMarker pages, decodes XML names, and fails closed on a repeating marker', async t => {
  const mock = await startListMock(t, 2)
  for (const n of ['p/a', 'p/b&c', 'p/d', 'p/e', 'p/f', 'q/x']) mock.blobs.set(n, n)
  const listed = await listBlobs(containerOf(mock.url, LIST_SAS), 'p/')
  assert.deepEqual(listed, {
    kind: 'listed',
    names: ['p/a', 'p/b&c', 'p/d', 'p/e', 'p/f'],
    pages: 3,
  })
  assert.deepEqual(
    mock.log.map(r => r.marker),
    ['', 'm2', 'm4'],
  )
  mock.faults.repeatMarker = true
  const looped = await listBlobs(containerOf(mock.url, LIST_SAS), 'p/')
  assert.equal(looped.kind, 'error')
  assert.match(
    looped.kind === 'error' ? describeFailure(looped.failure) : '',
    /NextMarker repeated/,
  )
})

test('CLI: --pull-prefix restores Tier-1 blobs atomically across pages and never lands secret-denied blobs', async t => {
  const mock = await startListMock(t, 2)
  const home = tempDir(t)
  mock.blobs.set('primary/kovo-state/merge-train-queue.json', '[]')
  mock.blobs.set('primary/kovo-state/pino-rooms.json', '{"rooms":[]}')
  mock.blobs.set('primary/runs/durable-archive/feasibility/SCORECARD.md', '# score')
  mock.blobs.set('primary/kovo-state/pino-secrets.json', '{"k":"v"}')
  mock.blobs.set('primary/runs/durable-archive/gh.pat', 'ghp_x')
  mock.blobs.set('primary/.codex/auth.json', '{"t":1}')
  mock.blobs.set('other/kovo-state/merge-train-queue.json', 'NOT MINE')
  const outDir = join(home, 'restore')
  const run = await runCli(
    t,
    ['--home', home, '--endpoint', mock.url, '--pull-prefix', 'primary/', '--out-dir', outDir],
    { KOVO_BLOB_READ_SAS: LIST_SAS },
  )
  assert.equal(run.exitCode, 0, run.stderr + run.stdout)
  const summary = lastJson(run.stdout)
  assert.equal(summary['result'], 'restored')
  assert.equal(summary['pulled'], 3)
  assert.equal(summary['denied'], 3)
  assert.equal(summary['pages'], 3)
  assert.equal(summary['prefix'], 'primary/')
  assert.equal(summary['outDir'], outDir)
  assert.deepEqual((summary['deniedBlobs'] as { rule: string }[]).map(d => d.rule).sort(), [
    'codex_auth',
    'pat_file',
    'pino_secret_store',
  ])
  assert.equal(readFileSync(join(outDir, 'kovo-state/merge-train-queue.json'), 'utf8'), '[]')
  assert.equal(
    readFileSync(join(outDir, 'runs/durable-archive/feasibility/SCORECARD.md'), 'utf8'),
    '# score',
  )
  assert.equal(statSync(join(outDir, 'kovo-state/pino-rooms.json')).mode & 0o777, 0o600)
  assert.equal(statSync(join(outDir, 'kovo-state')).mode & 0o777, 0o700)
  for (const secret of ['kovo-state/pino-secrets.json', 'runs/durable-archive/gh.pat', '.codex'])
    assert.equal(existsSync(join(outDir, secret)), false, secret)
  const gets = mock.log.filter(r => r.comp === '').map(r => r.path)
  assert.ok(!gets.some(p => /secrets|\.pat|codex|other/.test(p)), gets.join(','))
  assert.deepEqual(
    readdirSync(join(outDir, 'kovo-state')).filter(f => f.endsWith('.tmp')),
    [],
    'no temp file survives the atomic rename',
  )
})

test('CLI: --pull-prefix refuses traversal names and symlink escapes before any download', async t => {
  const outside = tempDir(t)
  for (const [bad, expect] of [
    ['primary/../escape.txt', /".." segment/],
    ['primary/a/../../escape.txt', /".." segment/],
    ['primary//etc/escape.txt', /absolute|"" segment/],
    ['primary/link/escape.txt', /escapes the out dir through a symlink/],
  ] as const) {
    const mock = await startListMock(t, 5)
    const home = tempDir(t)
    const outDir = join(home, 'restore')
    mkdirSync(outDir)
    symlinkSync(outside, join(outDir, 'link'))
    mock.blobs.set('primary/kovo-state/ok.json', '{}')
    mock.blobs.set(bad, 'PWNED')
    const run = await runCli(
      t,
      ['--home', home, '--endpoint', mock.url, '--pull-prefix', 'primary/', '--out-dir', outDir],
      { KOVO_BLOB_READ_SAS: LIST_SAS },
    )
    assert.equal(run.exitCode, 2, `${bad}: ${run.stderr}${run.stdout}`)
    const summary = lastJson(run.stdout)
    assert.equal(summary['result'], 'unsafe')
    assert.match((summary['unsafe'] as { reason: string }[]).map(u => u.reason).join(), expect)
    assert.equal(mock.log.filter(r => r.comp === '').length, 0, `${bad}: zero Get Blob calls`)
    assert.deepEqual(readdirSync(outside), [], `${bad}: nothing written outside --out-dir`)
    assert.equal(existsSync(join(outDir, 'kovo-state/ok.json')), false)
    assert.equal(existsSync(join(home, 'escape.txt')), false)
  }
})

test('CLI: --pull-prefix usage + empty prefix + list-less SAS all fail closed', async t => {
  const mock = await startListMock(t, 5)
  const home = tempDir(t)
  const outDir = join(home, 'restore')
  const pull = (prefix: string, sas: string) =>
    runCli(
      t,
      ['--home', home, '--endpoint', mock.url, '--pull-prefix', prefix, '--out-dir', outDir],
      { KOVO_BLOB_READ_SAS: sas },
    )
  assert.equal((await pull('primary', LIST_SAS)).exitCode, 2, 'prefix must end in "/"')
  assert.equal((await pull('primary/', READ_SAS)).exitCode, 2, 'sp=r (no list) is refused')
  assert.equal(mock.log.length, 0)
  const empty = await pull('primary/', LIST_SAS)
  assert.equal(empty.exitCode, 1, empty.stderr)
  assert.equal(lastJson(empty.stdout)['result'], 'empty')
  const noOut = await runCli(t, ['--endpoint', mock.url, '--pull-prefix', 'primary/'], {
    KOVO_BLOB_READ_SAS: LIST_SAS,
  })
  assert.equal(noOut.exitCode, 2)
})
