/**
 * scripts/pino-failover.sh end to end (real bash process -> real scripts/durable-blob-sync.mts -> real
 * scripts/lib/azure-blob-client.mts) against `$0` loopback boundaries: an in-memory Azure Blob mock (versioned
 * BlockBlobs + 60s leases) and a primary health server on 127.0.0.1. PATH shims replace the manager and Tailscale.
 * The transient unit shim runs the real guardian, including readiness, renewal, and ExecStopPost.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import type { ChildProcess } from 'node:child_process'
import { once } from 'node:events'
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { hostname, tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { listenDisposable, spawnDisposable } from './helpers/disposable.ts'
import { fakeBashTool } from './helpers/fake-tool.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(ROOT, 'scripts/pino-failover.sh')
const LEASE_BLOB = 'pino-control-plane.lease'
const BUNDLE_BLOB = 'pino/tier1-bundle.tar'
const SERVE_TARGET = 'http://127.0.0.1:8787'
const PRIORITIES = 'kovo-priorities.service'
const MERGE_DAEMON = 'kovo-merge-queue-daemon.service'
const DRAINER = 'kovo-coord-backlog-drainer.service'
const TIER1_PREFIX = 'primary/'
/** For the cases that really promote or fail back; `--dry-run` never reaches the action lock. */
const LINUX_ONLY = {
  skip:
    process.platform !== 'linux' &&
    'pino-failover.sh takes its action lock with bash 4.1 and flock',
}

type BlobReq = { readonly method: string; readonly blob: string; readonly leaseAction: string }
type MockBlob = { versions: Buffer[]; lease: { id: string; expiresAt: number } | null }

function errorReply(res: ServerResponse, status: number, errorCode: string): void {
  res.writeHead(status, { 'x-ms-error-code': errorCode }).end()
}

/** In-memory Azure Blob container: versioned BlockBlobs and 60s leases (the subset durable-blob-sync speaks). */
async function startBlobMock(t: TestContext) {
  const blobs = new Map<string, MockBlob>()
  const log: BlobReq[] = []
  const handle = (req: IncomingMessage, body: Buffer, res: ServerResponse): void => {
    const url = new URL(req.url ?? '/', 'http://mock')
    const blob = decodeURIComponent(url.pathname.replace(/^\/durable\//, ''))
    const comp = url.searchParams.get('comp') ?? ''
    const sp = url.searchParams.get('sp') ?? ''
    const action = String(req.headers['x-ms-lease-action'] ?? '')
    log.push({ method: req.method ?? '', blob, leaseAction: action })
    if (!url.searchParams.get('sig')) return errorReply(res, 403, 'AuthenticationFailed')
    if (req.method === 'GET' && comp === 'list') {
      if (!sp.includes('l')) return errorReply(res, 403, 'AuthorizationPermissionMismatch')
      const prefix = url.searchParams.get('prefix') ?? ''
      const names = [...blobs.keys()].filter(n => n.startsWith(prefix)).sort()
      const items = names.map(n => `<Blob><Name>${n}</Name><Properties /></Blob>`).join('')
      const xml = `<EnumerationResults><Blobs>${items}</Blobs><NextMarker /></EnumerationResults>`
      return void res.writeHead(200).end(xml)
    }
    const now = Date.now()
    const entry = blobs.get(blob)
    const activeLease = entry?.lease && entry.lease.expiresAt > now ? entry.lease : null
    if (req.method === 'PUT' && comp === 'lease') {
      if (!sp.includes('w')) return errorReply(res, 403, 'AuthorizationPermissionMismatch')
      if (!entry) return errorReply(res, 404, 'BlobNotFound')
      if (action === 'acquire') {
        const proposed = String(req.headers['x-ms-proposed-lease-id'])
        if (activeLease && activeLease.id !== proposed)
          return errorReply(res, 409, 'LeaseAlreadyPresent')
        entry.lease = {
          id: proposed,
          expiresAt: now + Number(req.headers['x-ms-lease-duration']) * 1000,
        }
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
      return void res.writeHead(200).end(entry.versions.at(-1))
    }
    return errorReply(res, 405, 'UnsupportedHttpVerb')
  }
  const listener = await listenDisposable(t, (req, res) => {
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c))
    req.on('end', () => handle(req, Buffer.concat(chunks), res))
  })
  blobs.set(BUNDLE_BLOB, { versions: [Buffer.from('tier1-bundle-bytes')], lease: null })
  return { url: `${listener.origin}/durable`, blobs, log }
}

/** A live primary (answers every probe 200) and a dead one (a port that was bound, then closed: ECONNREFUSED). */
async function startPrimaries(t: TestContext) {
  let hits = 0
  const live = await listenDisposable(t, (_req, res) => {
    hits += 1
    res.writeHead(200).end('ok')
  })
  const closed = await listenDisposable(t, (_req, res) => res.writeHead(500).end())
  await closed.close()
  return {
    up: `${live.origin}/health`,
    down: `${closed.origin}/health`,
    hits: () => hits,
  }
}

type Fixture = {
  readonly home: string
  readonly stateDir: string
  readonly shimLog: string
  readonly env: Record<string, string>
  readonly tick: () => Promise<'renewed' | 'stopped'>
}

/** A user-manager substitute. Notifications and the renewal clock use loopback to make each tick deterministic. */
async function startManager(t: TestContext, env: Record<string, string>, home: string) {
  const credentials = join(home, 'credentials')
  mkdirSync(credentials)
  let startup: ServerResponse | undefined
  let sleep: ServerResponse | undefined
  let heartbeat: ((result: 'renewed' | 'stopped') => void) | undefined
  let wake: ((res: ServerResponse) => void) | undefined
  let active: { name: string; child: ChildProcess; done: Promise<void> } | undefined

  const stopGuardian = async (signal: NodeJS.Signals = 'SIGTERM') => {
    const unit = active
    if (!unit) return
    unit.child.kill(signal)
    sleep?.writeHead(410).end()
    sleep = undefined
    await unit.done
  }
  const manager = await listenDisposable(t, (req, res) => {
    switch (req.url) {
      case '/start': {
        const chunks: Buffer[] = []
        req.on('data', (c: Buffer) => chunks.push(c))
        req.on('end', () => {
          const args = Buffer.concat(chunks).toString().split('\0').slice(0, -1)
          const option = (prefix: string) =>
            args.find(a => a.startsWith(prefix))?.slice(prefix.length)
          const unitEnv = Object.fromEntries(
            args
              .filter(a => a.startsWith('--setenv='))
              .map(arg => {
                const assignment = arg.slice('--setenv='.length)
                const equals = assignment.indexOf('=')
                return [assignment.slice(0, equals), assignment.slice(equals + 1)]
              }),
          )
          const name = option('--unit=')!
          const command = args.slice(args.indexOf('--') + 1)
          const [program, ...argv] = command
          const post = option('--property=ExecStopPost=')!
            .split(' ')
            .map(a => (a === '${PINO_FAILOVER_SCRIPT}' ? unitEnv.PINO_FAILOVER_SCRIPT! : a))
          const credential = option('--property=LoadCredential=blob-sas:')!
          copyFileSync(credential, join(credentials, 'blob-sas'))
          assert.ok(args.includes('--property=Type=notify'))
          assert.ok(args.includes('--property=WatchdogSec=30s'))
          assert.ok(!args.some(a => a.includes('TESTSIGwrite')))
          const { KOVO_BLOB_SAS: _, ...systemdEnv } = env
          const opts = {
            env: { ...systemdEnv, ...unitEnv, CREDENTIALS_DIRECTORY: credentials },
            stdio: 'ignore' as const,
          }
          startup = res
          const { child } = spawnDisposable(t, program!, argv, opts)
          const done = once(child, 'close').then(async () => {
            const { child: cleanup } = spawnDisposable(t, post[0]!, post.slice(1), opts)
            await once(cleanup, 'close')
            active = undefined
            heartbeat?.('stopped')
            heartbeat = undefined
            startup?.writeHead(500).end()
            startup = undefined
          })
          active = { name, child, done }
        })
        return
      }
      case '/--ready':
        startup?.end()
        startup = undefined
        break
      case '/WATCHDOG=1':
        heartbeat?.('renewed')
        heartbeat = undefined
        break
      case '/sleep':
        if (!active || active.child.killed) return void res.writeHead(410).end()
        if (wake) {
          wake(res)
          wake = undefined
        } else {
          sleep = res
        }
        return
      default: {
        const [, action, unit] = (req.url ?? '').split('/')
        const loaded = active?.name === unit
        if (action === 'stop' && loaded) {
          void stopGuardian().then(() => res.end())
          return
        }
        if (action === 'show') return void res.end(loaded ? 'loaded\n' : 'not-found\n')
        if (action === 'is-active') return void res.end(loaded ? 'active\n' : 'inactive\n')
        res.writeHead(404)
      }
    }
    res.end()
  })
  return {
    origin: manager.origin,
    stopGuardian,
    tick: () =>
      new Promise<'renewed' | 'stopped'>(resolve => {
        heartbeat = resolve
        if (sleep) {
          sleep.end()
          sleep = undefined
        } else {
          wake = response => response.end()
        }
      }),
  }
}

/** Temp home with shims for the manager, writer units, Tailscale and the renewal sleep. */
async function fixture(t: TestContext, blobUrl: string): Promise<Fixture> {
  const home = mkdtempSync(join(tmpdir(), 'pino-failover-'))
  const bin = join(home, 'bin')
  const shimLog = join(home, 'shim.log')
  mkdirSync(bin)
  function shim(name: string, ...body: string[]) {
    fakeBashTool(join(bin, name), [...body, ''].join('\n'))
  }
  for (const name of ['systemctl', 'tailscale']) {
    shim(
      name,
      'if [[ "${!#}" == kovo-pino-failover-*.service ]]; then exec curl -fsS "$SHIM_MANAGER/$2/${!#}"; fi',
      `echo "${name} $*" >> "$SHIM_LOG"`,
      'if [[ -n "${SHIM_FAIL:-}" && "$*" == *"$SHIM_FAIL"* ]]; then exit 1; fi',
      'if [[ "$1" == "--user" && "$2" == "is-active" ]]; then echo active; fi',
    )
  }
  shim('systemd-run', 'printf "%s\\0" "$@" | curl -fsS --data-binary @- "$SHIM_MANAGER/start"')
  shim('systemd-notify', 'exec curl -fsS "$SHIM_MANAGER/$1"')
  shim('sleep', '[[ "$*" == 20 ]] || exit 2', 'exec curl -fsS "$SHIM_MANAGER/sleep"')
  // The guardian caps each renewal (`timeout 5s node durable-blob-sync`) and each writer stop (`timeout 10s`). A Node
  // cold start on a contended gate host can outlast 5s, so the shim lifts both caps to a contention-safe 30s.
  // Production caps are untouched.
  shim(
    'timeout',
    'if [[ "$2" == 5s || "$2" == 10s ]]; then set -- "$1" 30s "${@:3}"; fi',
    'exec /usr/bin/timeout "$@"',
  )
  // The dry run of `--failback` lists the units through GNU `tac`, which macOS lacks; its `tail -r` prints the same.
  if (process.platform !== 'linux') shim('tac', 'exec tail -r')
  const stateDir = join(home, '.cache/kovo/pino-failover')
  const env = {
    HOME: home,
    PATH: [bin, dirname(process.execPath), '/usr/bin', '/bin'].join(':'),
    SHIM_LOG: shimLog,
    KOVO_STATE_DIR: join(home, '.config/kovo'),
    KOVO_BLOB_CONTAINER_URL: blobUrl,
    KOVO_BLOB_SAS: 'sv=2023-11-03&sp=cw&sr=c&sig=TESTSIGwrite',
    KOVO_BLOB_READ_SAS: 'sv=2023-11-03&sp=rl&sr=c&sig=TESTSIGread',
    PINO_FAILOVER_BUNDLE_BLOB: BUNDLE_BLOB,
    PINO_FAILOVER_SERVE_TARGET: SERVE_TARGET,
    // Probes end on a refused port, a live 200, or the test answering a held probe; never on this budget.
    PINO_FAILOVER_PROBE_TIMEOUT_S: '30',
  }
  const manager = await startManager(t, env, home)
  Object.assign(env, { SHIM_MANAGER: manager.origin })
  t.after(async () => {
    await manager.stopGuardian()
    rmSync(home, { recursive: true, force: true })
  })
  return {
    home,
    stateDir,
    shimLog,
    env,
    tick: manager.tick,
  }
}

type Run = { readonly exitCode: number | null; readonly stdout: string; readonly stderr: string }

function runFailover(
  t: TestContext,
  fx: Fixture,
  args: readonly string[],
  extraEnv: Record<string, string> = {},
): Promise<Run> {
  return runProcess(t, '/bin/bash', [SCRIPT, ...args], { ...fx.env, ...extraEnv })
}

function runProcess(
  t: TestContext,
  program: string,
  args: readonly string[],
  env: Record<string, string>,
): Promise<Run> {
  return new Promise(done => {
    const { child } = spawnDisposable(t, program, args, {
      env,
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    let stdout = ''
    let stderr = ''
    child.stdout?.on('data', (c: Buffer) => (stdout += c))
    child.stderr?.on('data', (c: Buffer) => (stderr += c))
    child.on('close', exitCode => done({ exitCode, stdout, stderr }))
  })
}

const shimCalls = (fx: Fixture): string[] =>
  existsSync(fx.shimLog) ? readFileSync(fx.shimLog, 'utf8').trim().split('\n') : []
const leaseOps = (log: readonly BlobReq[]): string[] =>
  log.filter(r => r.blob === LEASE_BLOB).map(r => r.leaseAction || r.method)
const PROMOTE_CALLS = [
  `systemctl --user start ${PRIORITIES}`,
  `systemctl --user start ${MERGE_DAEMON}`,
  `systemctl --user start ${DRAINER}`,
  `tailscale serve --bg ${SERVE_TARGET}`,
]
const STOP_CALLS = [
  `systemctl --user stop ${DRAINER} ${MERGE_DAEMON} ${PRIORITIES}`,
  'tailscale serve reset',
]
const trainHostFile = (fx: Fixture): string => join(fx.home, '.config/kovo/merge-train-host.json')
const THIS_HOST_RECORD = { host: hostname(), ssh: hostname(), repo: ROOT }
// Hang watchdog for the guardian cases, never a pass/fail clock: every step waits on an event (a child exit, a
// loopback notification), so a healthy case finishes in seconds. Sized past the shimmed 30s renewal/stop caps so a
// contended gate host (4 overlapping cases under CPU oversubscription) never cancels a healthy case.
const GUARDIAN_CASE_TIMEOUT_MS = 60_000

// Every case owns its blob mock, primaries, temp HOME (state dir + action lock), shims and manager, so the cases
// share nothing and overlap (each spends most of its time waiting on bash / node children).
describe('pino-failover.sh', { concurrency: 4 }, () => {
  test(
    'renewal conflict shuts down writers and leaves the foreign lease alone',
    { ...LINUX_ONLY, timeout: GUARDIAN_CASE_TIMEOUT_MS },
    async t => {
      const blob = await startBlobMock(t)
      const primary = await startPrimaries(t)
      const fx = await fixture(t, blob.url)
      const run = await runFailover(t, fx, ['--promote', '--primary-url', primary.down])
      assert.equal(run.exitCode, 0, run.stderr)
      const foreign = { id: 'foreign-lease', expiresAt: Date.now() + 60_000 }
      blob.blobs.get(LEASE_BLOB)!.lease = foreign
      assert.equal(await fx.tick(), 'stopped')
      assert.deepEqual(shimCalls(fx), [...PROMOTE_CALLS, ...STOP_CALLS])
      assert.equal(blob.blobs.get(LEASE_BLOB)?.lease, foreign)
      assert.ok(!leaseOps(blob.log).includes('release'))
    },
  )

  test(
    'concurrent failback cannot enter while promotion owns the action lock',
    { ...LINUX_ONLY, timeout: GUARDIAN_CASE_TIMEOUT_MS },
    async t => {
      const blob = await startBlobMock(t)
      const fx = await fixture(t, blob.url)
      const probing = Promise.withResolvers<ServerResponse>()
      const primary = await listenDisposable(t, (_req, res) => probing.resolve(res))
      const promote = runFailover(t, fx, ['--promote', '--primary-url', primary.origin])
      const probe = await probing.promise
      try {
        const back = await runFailover(t, fx, ['--failback', '--primary-url', primary.origin])
        assert.equal(back.exitCode, 1, back.stdout)
        assert.match(back.stderr, /another promotion or failback is in progress/)
      } finally {
        probe.writeHead(200).end()
      }
      assert.equal((await promote).exitCode, 4)
      assert.deepEqual(blob.log, [])
    },
  )

  test(
    'split-brain: --promote refuses (exit 4, zero Blob calls, zero services) while the primary answers',
    LINUX_ONLY,
    async t => {
      const blob = await startBlobMock(t)
      const primary = await startPrimaries(t)
      const fx = await fixture(t, blob.url)
      const run = await runFailover(t, fx, ['--promote', '--primary-url', primary.up])
      assert.equal(run.exitCode, 4, run.stdout)
      assert.ok(run.stderr.includes('refusing promotion (split-brain)'), run.stderr)
      assert.deepEqual(shimCalls(fx), [])
      assert.deepEqual(blob.log, [])
      assert.equal(primary.hits(), 1)
      assert.equal(existsSync(join(fx.stateDir, 'lease.json')), false)
    },
  )

  test(
    'split-brain: --promote refuses (exit 3, no bundle pull, zero services) on a lease 409',
    LINUX_ONLY,
    async t => {
      const blob = await startBlobMock(t)
      const primary = await startPrimaries(t)
      const fx = await fixture(t, blob.url)
      const foreign = { id: 'primary-held-lease', expiresAt: Date.now() + 60_000 }
      blob.blobs.set(LEASE_BLOB, { versions: [Buffer.alloc(0)], lease: foreign })
      const run = await runFailover(t, fx, ['--promote', '--primary-url', primary.down])
      assert.equal(run.exitCode, 3, run.stderr)
      assert.ok(run.stderr.includes('LeaseAlreadyPresent'), run.stderr)
      assert.deepEqual(shimCalls(fx), [])
      assert.equal(blob.log.filter(r => r.method === 'GET').length, 0)
      assert.equal(blob.blobs.get(LEASE_BLOB)?.lease?.id, foreign.id)
      assert.equal(existsSync(join(fx.stateDir, 'lease.json')), false)
    },
  )

  test('--dry-run prints the exact actions with zero network calls and zero mutations', async t => {
    const blob = await startBlobMock(t)
    const primary = await startPrimaries(t)
    const fx = await fixture(t, blob.url)
    for (const action of ['--promote', '--failback']) {
      const run = await runFailover(t, fx, [action, '--dry-run', '--primary-url', primary.up])
      assert.equal(run.exitCode, 0, run.stderr)
      const want =
        action === '--promote'
          ? [`systemctl --user start ${MERGE_DAEMON}`, `tailscale serve --bg ${SERVE_TARGET}`]
          : [`systemctl --user stop ${DRAINER} ${MERGE_DAEMON} ${PRIORITIES}`, '--lease release']
      for (const line of want) assert.ok(run.stdout.includes(line), run.stdout)
    }
    assert.deepEqual(shimCalls(fx), [])
    assert.deepEqual(blob.log, [])
    assert.equal(primary.hits(), 0)
    assert.equal(existsSync(fx.stateDir), false)
    assert.equal(existsSync(trainHostFile(fx)), false)
    const usage = await runFailover(t, fx, ['--promote', '--primary-url', primary.down], {
      PINO_FAILOVER_BUNDLE_BLOB: '',
    })
    assert.equal(usage.exitCode, 2, usage.stdout)
  })

  /** Seed the primary's Tier-1 blobs (plus a secret-named one that must never land) and a prior train-host record. */
  function seedColdDr(fx: Fixture, blob: Awaited<ReturnType<typeof startBlobMock>>) {
    blob.blobs.set(`${TIER1_PREFIX}kovo-state/merge-train-queue.json`, {
      versions: [Buffer.from('[1]')],
      lease: null,
    })
    blob.blobs.set(`${TIER1_PREFIX}runs/durable-archive/a.md`, {
      versions: [Buffer.from('# a')],
      lease: null,
    })
    blob.blobs.set(`${TIER1_PREFIX}kovo-state/pino-secrets.json`, {
      versions: [Buffer.from('{}')],
      lease: null,
    })
    mkdirSync(dirname(trainHostFile(fx)), { recursive: true })
    const prior = `${JSON.stringify({ host: 'old-primary', ssh: 'old-primary', repo: '/srv/kovo' })}\n`
    writeFileSync(trainHostFile(fx), prior)
    return prior
  }

  test(
    '--promote restores Tier-1 blobs via --pull-prefix (bundle still pulled), rewrites the train-host record atomically, --failback restores it',
    LINUX_ONLY,
    async t => {
      const blob = await startBlobMock(t)
      const primary = await startPrimaries(t)
      const fx = await fixture(t, blob.url)
      const prior = seedColdDr(fx, blob)
      const priorInode = statSync(trainHostFile(fx)).ino
      const run = await runFailover(t, fx, [
        '--promote',
        '--primary-url',
        primary.down,
        '--tier1-prefix',
        TIER1_PREFIX,
      ])
      assert.equal(run.exitCode, 0, run.stderr)
      assert.deepEqual(shimCalls(fx), PROMOTE_CALLS)
      assert.equal(
        readFileSync(join(fx.stateDir, 'bundle/tier1-bundle.tar'), 'utf8'),
        'tier1-bundle-bytes',
      )
      const restored = join(fx.stateDir, 'tier1')
      assert.equal(readFileSync(join(restored, 'kovo-state/merge-train-queue.json'), 'utf8'), '[1]')
      assert.equal(readFileSync(join(restored, 'runs/durable-archive/a.md'), 'utf8'), '# a')
      assert.equal(existsSync(join(restored, 'kovo-state/pino-secrets.json')), false)
      assert.ok(!blob.log.some(r => r.method === 'GET' && r.blob.includes('pino-secrets')))
      assert.match(run.stdout, /"pulled":2,"denied":1/)

      assert.deepEqual(JSON.parse(readFileSync(trainHostFile(fx), 'utf8')), THIS_HOST_RECORD)
      assert.notEqual(
        statSync(trainHostFile(fx)).ino,
        priorInode,
        'temp file + mv, never an in-place write',
      )
      assert.deepEqual(
        readdirSync(dirname(trainHostFile(fx))),
        ['merge-train-host.json'],
        'no temp file left',
      )

      const back = await runFailover(t, fx, ['--failback', '--primary-url', primary.up])
      assert.equal(back.exitCode, 0, back.stderr)
      assert.equal(readFileSync(trainHostFile(fx), 'utf8'), prior)
    },
  )

  test(
    '--promote --tier1-prefix without a bundle: an unsafe blob name aborts before services, lease released, record kept',
    LINUX_ONLY,
    async t => {
      const blob = await startBlobMock(t)
      const primary = await startPrimaries(t)
      const fx = await fixture(t, blob.url)
      const prior = seedColdDr(fx, blob)
      blob.blobs.set(`${TIER1_PREFIX}../escape.json`, { versions: [Buffer.from('x')], lease: null })
      const args = ['--promote', '--primary-url', primary.down, '--tier1-prefix', TIER1_PREFIX]
      const run = await runFailover(t, fx, args, { PINO_FAILOVER_BUNDLE_BLOB: '' })
      assert.equal(run.exitCode, 1, run.stdout)
      assert.match(run.stderr, /Tier-1 prefix restore failed \(rc=2: .*"result":"unsafe"/)
      assert.deepEqual(shimCalls(fx), [])
      assert.equal(blob.log.filter(r => r.method === 'GET' && !r.blob.startsWith('/')).length, 0)
      assert.equal(blob.blobs.get(LEASE_BLOB)?.lease, null)
      assert.equal(readFileSync(trainHostFile(fx), 'utf8'), prior)
      assert.equal(existsSync(join(fx.stateDir, 'tier1/kovo-state')), false)

      const dry = await runFailover(t, fx, [...args, '--dry-run'], {
        PINO_FAILOVER_BUNDLE_BLOB: '',
      })
      assert.equal(dry.exitCode, 0, dry.stderr)
      assert.match(dry.stdout, /--pull-prefix primary\/ --out-dir \S+\/tier1/)
      assert.doesNotMatch(dry.stdout, /would pull bundle/)
      assert.match(dry.stdout, new RegExp(`systemctl --user start ${DRAINER}`))
    },
  )
})
