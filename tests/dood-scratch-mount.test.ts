/**
 * DooD-safe private worker mounts: `/kovo-scratch` (RW, caller-provisioned via `prepareStickyScratchDir`) and
 * `/kovo-shared` (RO, the run-shared plane) translated into the real Docker CLI argv of a dedicated REPL lease (PATH `docker` shim, no
 * daemon), the security rejections of `resolveScratchMountArgs`, and the pool's dedicated-lease lifecycle.
 */
import assert from 'node:assert/strict'
import { channel } from 'node:diagnostics_channel'
import {
  chmodSync,
  chownSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import type { RuntimeSandboxPort } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { WorkerScratch } from '../src/server/engine/coding-swarm/run-artifacts.ts'
import {
  createLocalLoopbackReplBackend,
  createSandboxReplPool,
} from '../src/server/engine/sandbox-repl.ts'
import {
  LinuxWorkerBackend,
  resolveWorkerSharedGid,
  workerContainerCreateArgs,
} from '../src/server/runtime/sandbox/worker-backend.ts'
import {
  prepareStickyScratchDir,
  resolveScratchMountArgs,
} from '../src/server/runtime/sandbox/worker-backend-mounts.ts'
import type { ExploreRpcServer } from '../src/server/verify/rpc/explore-rpc.ts'
import { withEnv } from './helpers/with-env.ts'

function fixture(t: test.TestContext) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-dood-scratch-')))
  t.after(() => rm(root, { recursive: true, force: true }))
  const env = { KOVO_CONTAINER_SCRATCH_DIR: root, KOVO_HOST_SCRATCH_DIR: '/var/lib/kovo/scratch' }
  return { root, env }
}

function argv(env: NodeJS.ProcessEnv, scratchDir?: string, sharedDir?: string) {
  return workerContainerCreateArgs({
    name: 'kovo-test',
    image: 'kovo-worker:test',
    assignmentId: 'test',
    runLabel: 'test',
    options: {
      ...(scratchDir !== undefined ? { scratchDir } : {}),
      ...(sharedDir !== undefined ? { sharedDir } : {}),
    },
    env,
  })
}

function rpcServer(hostDir: string): ExploreRpcServer {
  const server = {
    hostDir,
    async start() {
      mkdirSync(hostDir, { mode: 0o700 })
    },
    async close() {
      await rm(hostDir, { recursive: true, force: true })
    },
  }
  return server as unknown as ExploreRpcServer
}

/** A private (no world bits) run-shared plane readable by the worker UID / shared group. */
function makeSharedDir(root: string, env: NodeJS.ProcessEnv) {
  const dir = join(root, 'shared')
  mkdirSync(dir, { mode: 0o700 })
  const group = resolveWorkerSharedGid(env)
  if (group !== null) chmodSync(dir, 0o750)
  else if (process.getuid?.() === 0) chownSync(dir, 10001, 10001)
  return dir
}

const okSession = (onClose: () => void) => ({
  async verifyScript() {
    return { exitCode: 0, result: null, stdout: '', stderr: '', durationMs: 0, timedOut: false }
  },
  async close() {
    onClose()
  },
})

test('a dedicated REPL lease sends DooD-translated private mounts through the real Docker CLI argv', async t => {
  const { root, env } = fixture(t)
  const shimDir = join(root, 'bin')
  const captures = join(root, 'captures')
  mkdirSync(shimDir)
  mkdirSync(captures)
  const baseEnv = { ...env, KOVO_WORKER_SHARED_GID: undefined }
  const sharedDir = makeSharedDir(root, baseEnv)
  const sharedGid = resolveWorkerSharedGid(baseEnv)
  const quoted = "'" + captures.replaceAll("'", "'\"'\"'") + "'"
  // Record each `container create` argv; keep the attached bridge alive until close ends its stdin.
  writeFileSync(
    join(shimDir, 'docker'),
    [
      '#!/bin/sh',
      'case "$1 $2" in',
      `  "container create") printf "%s\\000" "$@" > ${quoted}/$$.argv ;;`,
      '  "container start") cat >/dev/null ;;',
      '  "container ls"|"container rm") ;;',
      '  *) exit 1 ;;',
      'esac',
    ].join('\n'),
    { mode: 0o700 },
  )
  using _env = withEnv({
    ...baseEnv,
    KOVO_WORKER_SCRATCH_VOLUME: undefined,
    KOVO_WARM_WORKERS: '1',
    KOVO_WORKER_AUTO_PULL: '0',
    DOCKER_HOST: 'tcp://docker-proxy:2375',
    PATH: `${shimDir}:${process.env.PATH}`,
  })
  const metric = channel('sandbox.dood_scratch_mounted')
  let mounted = 0
  const count = (delta: unknown) => {
    mounted += Number(delta)
  }
  metric.subscribe(count)
  t.after(() => metric.unsubscribe(count))
  const backend = new LinuxWorkerBackend({ runId: 'run-dedicated' })
  const pool = createSandboxReplPool({
    backend,
    assignmentId: 'a',
    runId: 'run-dedicated',
    capacity: 1,
    createServer: slot => rpcServer(join(root, `rpc-${slot}`)),
  })
  const first = prepareStickyScratchDir(process.env)
  const second = prepareStickyScratchDir(process.env)
  const signal = AbortSignal.timeout(4_000)
  try {
    const lane = await pool.acquire(signal, { scratchDir: first.scratchDir, sharedDir })
    const [file] = readdirSync(captures)
    const args = readFileSync(join(captures, file!), 'utf8').split('\0').filter(Boolean)
    const mounts = args.flatMap((arg, i) => (arg === '--mount' ? [args[i + 1]!] : []))
    const scratchRel = first.scratchDir.slice(root.length + 1)
    assert.ok(!args.includes('-v'), 'legacy -v bind syntax would auto-create a missing source')
    assert.deepEqual(mounts.slice(-2), [
      `type=bind,source=/var/lib/kovo/scratch/${scratchRel},target=/kovo-scratch`,
      'type=bind,source=/var/lib/kovo/scratch/shared,target=/kovo-shared,readonly',
    ])
    assert.equal(args[args.indexOf('--network') + 1], 'none')
    assert.equal(args[args.indexOf('--user') + 1], '10001:10001')
    assert.equal(args[args.indexOf('--cap-drop') + 1], 'ALL')
    assert.ok(args.includes('--read-only'))
    assert.match(args[args.indexOf('--tmpfs') + 1]!, /^\/tmp:rw,nosuid,nodev,noexec,/)
    assert.ok(args.includes('KOVO_SCRATCH=/kovo-scratch'))
    assert.ok(args.includes('KOVO_SHARED=/kovo-shared'))
    if (sharedGid !== null) assert.equal(args[args.indexOf('--group-add') + 1], String(sharedGid))
    assert.equal(statSync(first.scratchDir).mode & 0o777, sharedGid === null ? 0o700 : 0o770)
    assert.equal(mounted, 1)
    // Dedicated leases sit outside capacity: a second lane opens while the first is still held.
    const other = await pool.acquire(signal, { scratchDir: second.scratchDir })
    assert.equal(pool.stats().dedicated, 2)
    writeFileSync(join(first.scratchDir, 'marker'), 'first', { mode: 0o600 })
    assert.equal(existsSync(join(second.scratchDir, 'marker')), false)
    await lane.release()
    // Releasing disposes the container; the caller owns (and here keeps) the scratch until its own cleanup.
    assert.equal(readFileSync(join(first.scratchDir, 'marker'), 'utf8'), 'first')
    first.cleanup()
    assert.equal(existsSync(first.scratchDir), false)
    await pool.close()
    assert.equal(pool.stats().dedicated, 0)
    await other.release()
  } finally {
    await pool.close()
    first.cleanup()
    second.cleanup()
  }
  assert.equal(existsSync(sharedDir), true)
})

test('mount translation fails closed on tmpdir, world-writable, traversal, overlap and TCP without scratch config', async t => {
  const { root } = fixture(t)
  const env = { KOVO_CONTAINER_SCRATCH_DIR: root, KOVO_WORKER_SCRATCH_VOLUME: 'kovo_scratch' }
  using _env = withEnv({
    ...env,
    KOVO_HOST_SCRATCH_DIR: undefined,
    KOVO_WORKER_SHARED_GID: undefined,
  })
  const sharedDir = makeSharedDir(root, env)
  const scratch = prepareStickyScratchDir(process.env)
  t.after(() => scratch.cleanup())
  const metric = channel('sandbox.dood_scratch_mounted')
  const counts: unknown[] = []
  const count = (delta: unknown) => void counts.push(delta)
  metric.subscribe(count)
  t.after(() => metric.unsubscribe(count))

  const worldWritable = join(root, 'public')
  mkdirSync(worldWritable)
  chmodSync(worldWritable, 0o777)
  assert.throws(() => argv(env, worldWritable), /private permissions/)
  chmodSync(worldWritable, 0o755)
  assert.throws(() => argv(env, undefined, worldWritable), /private permissions/)
  assert.throws(() => argv({}, tmpdir()), /private subdirectory/)
  assert.throws(
    () => argv(env, `${root}/shared/../public`),
    /Invalid worker scratch or shared mount path/,
  )
  assert.throws(() => argv(env, 'relative/scratch'), /Invalid worker scratch or shared mount path/)
  assert.throws(() => argv(env, scratch.scratchDir, scratch.scratchDir), /must not overlap/)
  assert.throws(
    () => argv({ DOCKER_HOST: 'tcp://docker-proxy:2375' }, scratch.scratchDir),
    /TCP Docker scratch mounts require/,
  )
  assert.deepEqual(counts, [], 'a refused mount never counts as mounted')

  const args = argv(env, scratch.scratchDir, sharedDir)
  const rel = scratch.scratchDir.slice(root.length + 1)
  assert.ok(
    args.includes(`type=volume,source=kovo_scratch,target=/kovo-scratch,volume-subpath=${rel}`),
  )
  assert.ok(
    args.includes(
      'type=volume,source=kovo_scratch,target=/kovo-shared,volume-subpath=shared,readonly',
    ),
  )
  assert.ok(
    argv({}, scratch.scratchDir).includes(
      `type=bind,source=${scratch.scratchDir},target=/kovo-scratch`,
    ),
  )
  assert.deepEqual(counts, [1])
  // Static shape: every private mount is long-syntax `--mount type=bind|volume,...`, never `-v src:dst:rw`.
  const shared = resolveWorkerSharedGid(env)
  for (const mountEnv of [env, {}]) {
    const out = resolveScratchMountArgs(
      { scratchDir: scratch.scratchDir, sharedDir },
      mountEnv,
      shared,
    )
    assert.ok(!out.includes('-v'))
    out.forEach((arg, i) => {
      if (arg.startsWith('type=')) assert.equal(out[i - 1], '--mount')
      if (arg === '--mount')
        assert.match(out[i + 1]!, /^type=(?:bind|volume),source=[^,]+,target=\//)
    })
    assert.equal(out.filter(a => a === '--mount').length, 2)
  }
})

/** What UID 10001 (primary group 10001 + the shared worker group, if any) can read, from a host `stat`. */
function workerCanRead(st: { uid: number; gid: number; mode: number }, mountGid: number): boolean {
  if (st.uid === 10001) return (st.mode & 0o400) !== 0
  if (st.gid === 10001 || st.gid === mountGid) return (st.mode & 0o040) !== 0
  return (st.mode & 0o004) !== 0
}

test('host-written scratch files (last-run.out, outputs/turn-N spills, explore archive) are workerCanRead under umask 077', async () => {
  const uid = process.getuid?.()
  // Exercise a real chgrp when the host user has a supplementary group; else the shared group is the primary gid.
  const alt = process.getgroups?.().find(g => g > 0 && g !== process.getgid?.())
  using _env = withEnv({
    KOVO_CONTAINER_SCRATCH_DIR: undefined,
    KOVO_HOST_SCRATCH_DIR: undefined,
    KOVO_WORKER_SCRATCH_VOLUME: undefined,
    KOVO_WORKER_SHARED_GID: alt === undefined ? undefined : String(alt),
  })
  const previous = process.umask(0o077)
  const scratch = prepareStickyScratchDir(process.env)
  try {
    const mountGid = statSync(scratch.scratchDir).gid
    if (uid !== 0 && uid !== 10001) assert.equal(mountGid, resolveWorkerSharedGid(process.env))
    const seen: string[] = []
    const sandbox: RuntimeSandboxPort = {
      async execBash({ command }) {
        seen.push(command)
        return { exitCode: 0, stdout: 'filtered', stderr: '' }
      },
    }
    const workspace = {
      scratchDir: scratch.scratchDir,
      mountedAt: '/kovo-scratch',
      shared: { hostDir: '/host/run/shared', mountedAt: '/kovo-shared' },
      sandbox,
      release: async () => {},
    }
    const ws = new WorkerScratch(scratch.scratchDir, workspace)
    const piped = await ws.pipeBuiltin('builtin output', ['jq', '.'], sandbox, true)
    assert.deepEqual(piped, { exitCode: 0, text: 'filtered' })
    assert.equal(seen[0], "cat '/kovo-scratch/last-run.out' | 'jq' '.'")
    // A turn-N spill nested under `outputs/` (written by the host exactly as `shapeOutput` does).
    const outputs = join(scratch.scratchDir, 'outputs')
    const spill = join(outputs, 'turn-1.txt')
    writeFileSync(spill, 'spilled')
    ws.shareWithWorker(outputs, spill)
    // An explore archive round: files written at 0640 (the archive writer's mode) and cited by container path.
    const exchanges = join(scratch.scratchDir, 'exchanges')
    for (const f of ['x1-e1.body', 'x1-e1.meta.json'])
      writeFileSync(join(exchanges, f), '{}', { mode: 0o640 })
    const archive = {
      artifact: '/kovo-scratch/exchanges/x1-e1.body',
      meta: '/kovo-scratch/exchanges/x1-e1.meta.json',
    }
    const ex = {
      exchangeId: 'e1',
      persona: 'p',
      method: 'GET',
      path: '/',
      status: 200,
      bytes: 2,
      preview: '',
    }
    ws.shareExploreArchive([
      {
        ...ex,
        archive: {
          ...archive,
          contentType: '',
          bodyBytes: 2,
          bodyDigest: '',
          bodyTruncated: false,
        },
      },
    ])
    const files = [
      'last-run.out',
      'outputs/turn-1.txt',
      'exchanges/x1-e1.body',
      'exchanges/x1-e1.meta.json',
    ]
    for (const rel of files) {
      const st = statSync(join(scratch.scratchDir, rel))
      assert.ok(
        workerCanRead(st, mountGid),
        `${rel} mode ${(st.mode & 0o7777).toString(8)} gid ${st.gid}`,
      )
      assert.equal(st.mode & 0o7, 0, `${rel} never widens other bits`)
    }
    for (const dir of [scratch.scratchDir, outputs, exchanges]) {
      const st = statSync(dir)
      assert.ok(workerCanRead(st, mountGid) && (st.mode & 0o7) === 0, dir)
    }
    // The mount still passes the private-permission check (setgid on the precreated dirs is compatible).
    const gidEnv = { KOVO_WORKER_SHARED_GID: process.env.KOVO_WORKER_SHARED_GID }
    assert.equal(
      statSync(scratch.scratchDir).mode & 0o2000,
      uid === 0 || uid === 10001 ? 0 : 0o2000,
    )
    assert.ok(
      argv(gidEnv, scratch.scratchDir).includes(
        `type=bind,source=${scratch.scratchDir},target=/kovo-scratch`,
      ),
    )
    // Archive refs outside the exchanges dir and symlinked paths fail closed instead of being chowned.
    assert.throws(
      () =>
        ws.shareExploreArchive([
          {
            ...ex,
            archive: {
              ...archive,
              artifact: '/kovo-scratch/../etc/x',
              contentType: '',
              bodyBytes: 0,
              bodyDigest: '',
              bodyTruncated: false,
            },
          },
        ]),
      /outside/,
    )
    symlinkSync(join(scratch.scratchDir, 'last-run.out'), join(outputs, 'link'))
    assert.throws(() => ws.shareWithWorker(join(outputs, 'link')), /ELOOP|symbolic/)
    // Unmounted scratch is host-only: sharing is a no-op.
    new WorkerScratch(scratch.scratchDir, undefined).shareWithWorker(join(outputs, 'link'))
  } finally {
    process.umask(previous)
    scratch.cleanup()
  }
})

test('pipeBuiltin turns a sandbox exec failure into a model-visible bash error instead of throwing', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-pipe-sandbox-error-'))
  t.after(() => rm(dir, { recursive: true, force: true }))
  const sandbox: RuntimeSandboxPort = {
    async execBash() {
      throw Object.assign(new Error('lease broken'), { status: 503 })
    },
  }
  const ws = new WorkerScratch(dir, undefined)
  assert.deepEqual(await ws.pipeBuiltin('out', ['jq', '.'], sandbox, false), {
    exitCode: 1,
    text: 'bash: sandbox error: Error (status 503): lease broken',
  })
})

test('dedicated leases never wait on shared capacity, dispose on release, and are released by pool.close', async t => {
  const { root } = fixture(t)
  let closed = 0
  const seen: { scratchDir?: string; sharedDir?: string }[] = []
  const pool = createSandboxReplPool({
    assignmentId: 'capacity',
    runId: 'run-capacity',
    capacity: 1,
    createServer: slot => rpcServer(join(root, `rpc-${slot}`)),
    backend: {
      async openSession(_id, _signal, options) {
        seen.push({
          ...(options.scratchDir ? { scratchDir: options.scratchDir } : {}),
          ...(options.sharedDir ? { sharedDir: options.sharedDir } : {}),
        })
        return okSession(() => void closed++)
      },
    },
  })
  const signal = AbortSignal.timeout(3_000)
  const shared = await pool.acquire(signal)
  const lane = await pool.acquire(signal, { scratchDir: '/host/scratch/w1' })
  const parked = await pool.acquire(signal, { scratchDir: '/host/scratch/w2' })
  assert.deepEqual(seen, [
    {},
    { scratchDir: '/host/scratch/w1' },
    { scratchDir: '/host/scratch/w2' },
  ])
  assert.equal(pool.stats().waiting, 0)
  await lane.release()
  await lane.release()
  assert.equal(
    closed,
    1,
    'a dedicated lease is disposed exactly once, never returned to the idle pool',
  )
  await shared.release()
  assert.equal(pool.stats().idle, 1)
  await pool.close()
  assert.equal(
    closed,
    3,
    'pool.close disposes the idle shared session and the still-held dedicated lease',
  )
  assert.deepEqual(pool.stats(), { live: 0, idle: 0, waiting: 0, created: 3, dedicated: 0 })
  await parked.release()
  await assert.rejects(pool.acquire(signal, { scratchDir: '/host/scratch/w3' }), /pool is closed/)
})

test('the host-process loopback REPL backend refuses private scratch / shared mounts', async () => {
  const backend = createLocalLoopbackReplBackend()
  const signal = AbortSignal.timeout(1_000)
  for (const mount of [{ scratchDir: '/x/scratch' }, { sharedDir: '/x/shared' }]) {
    await assert.rejects(
      backend.openSession('a', signal, { rpcMountDir: '/x/rpc', ...mount }),
      /require the Docker worker backend/,
    )
  }
})
