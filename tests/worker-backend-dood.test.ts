import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import {
  LinuxWorkerBackend,
  dockerCliRunner,
  dockerEnv,
  dockerHost,
  ensureWorkerImageAvailable,
  prepareReposMount,
  prepareSessionScratchDir,
  resolveDoodMountArg,
  resolveDoodScratchConfig,
  workerAutoPullEnabled,
  workerContainerCreateArgs,
} from '../src/server/runtime/sandbox/worker-backend.ts'
import { withEnv } from './helpers/with-env.ts'

function withTempDir(t: test.TestContext, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function extractMounts(args: string[]): string[] {
  const mounts: string[] = []
  for (let i = 0; i < args.length; i += 1) {
    if (args[i] === '--mount' && args[i + 1]) {
      mounts.push(args[i + 1]!)
    }
  }
  return mounts
}

test('host-native mode: resolveDoodScratchConfig returns null and host bind behavior is unchanged', t => {
  const root = withTempDir(t, 'kovo-dood-native-')
  const ipcDir = join(root, 'ipc')
  const reposDir = join(root, 'repos')
  mkdirSync(ipcDir, { mode: 0o755 })
  mkdirSync(reposDir, { mode: 0o755 })
  writeFileSync(join(reposDir, 'app.ts'), 'export const ok = 1\n', { mode: 0o644 })

  const env: NodeJS.ProcessEnv = {}
  assert.equal(resolveDoodScratchConfig(env), null)
  assert.equal(workerAutoPullEnabled(env), false)

  const args = workerContainerCreateArgs({
    image: 'kovo-worker:v4',
    name: 'kovo-' + randomUUID(),
    assignmentId: randomUUID(),
    runLabel: 'native-test',
    ipcDir,
    options: { reposDir },
    env,
  })
  const mounts = extractMounts(args)
  assert.deepEqual(mounts, [
    `type=bind,source=${realpathSync(reposDir)},target=/repos,readonly`,
    `type=bind,source=${realpathSync(ipcDir)},target=/kovo-ipc`,
  ])
})

test('KOVO_HOST_SCRATCH_DIR translates per-session container paths without exposing root scratch', t => {
  const scratchRoot = realpathSync(withTempDir(t, 'kovo-dood-bind-'))
  const env: NodeJS.ProcessEnv = {
    KOVO_CONTAINER_SCRATCH_DIR: scratchRoot,
    KOVO_HOST_SCRATCH_DIR: '/var/lib/kovo/scratch',
  }

  const config = resolveDoodScratchConfig(env)
  assert.deepEqual(config, {
    mode: 'host_bind',
    containerScratchDir: realpathSync(scratchRoot),
    hostScratchDir: '/var/lib/kovo/scratch',
  })

  const ipcDir = prepareSessionScratchDir('sess-alpha', 'ipc', env)
  const reposDir = prepareSessionScratchDir('sess-alpha', 'repos', env)
  const rpcDir = prepareSessionScratchDir('sess-alpha', 'rpc', env)
  writeFileSync(join(reposDir, 'index.ts'), 'export const a = 1\n', { mode: 0o644 })
  writeFileSync(join(rpcDir, 'token'), 'tok\n', { mode: 0o444 })
  writeFileSync(join(rpcDir, 'context.json'), '{}', { mode: 0o444 })

  const args = workerContainerCreateArgs({
    image: 'ghcr.io/kovo-sh/kovo-worker:latest',
    name: 'kovo-' + randomUUID(),
    assignmentId: randomUUID(),
    runLabel: 'dood-bind',
    ipcDir,
    options: { reposDir, rpcMountDir: rpcDir },
    env,
  })

  const mounts = extractMounts(args)
  assert.deepEqual(mounts, [
    'type=bind,source=/var/lib/kovo/scratch/sess-alpha/repos,target=/repos,readonly',
    'type=bind,source=/var/lib/kovo/scratch/sess-alpha/rpc,target=/kovo-rpc,readonly',
    'type=bind,source=/var/lib/kovo/scratch/sess-alpha/ipc,target=/kovo-ipc',
  ])
})

test('KOVO_WORKER_SCRATCH_VOLUME emits per-session volume-subpath mounts', t => {
  const scratchRoot = realpathSync(withTempDir(t, 'kovo-dood-vol-'))
  const env: NodeJS.ProcessEnv = {
    KOVO_CONTAINER_SCRATCH_DIR: scratchRoot,
    KOVO_WORKER_SCRATCH_VOLUME: 'kovo_scratch',
  }

  const config = resolveDoodScratchConfig(env)
  assert.deepEqual(config, {
    mode: 'volume_subpath',
    containerScratchDir: realpathSync(scratchRoot),
    volumeName: 'kovo_scratch',
  })

  const ipcDir = prepareSessionScratchDir('sess-beta', 'ipc', env)
  const reposDir = prepareSessionScratchDir('sess-beta', 'repos', env)
  writeFileSync(join(reposDir, 'main.py'), 'print(1)\n', { mode: 0o644 })

  const args = workerContainerCreateArgs({
    image: 'ghcr.io/kovo-sh/kovo-worker:latest',
    name: 'kovo-' + randomUUID(),
    assignmentId: randomUUID(),
    runLabel: 'dood-vol',
    ipcDir,
    options: { reposDir },
    env,
  })

  const mounts = extractMounts(args)
  assert.deepEqual(mounts, [
    'type=volume,source=kovo_scratch,target=/repos,volume-subpath=sess-beta/repos,readonly',
    'type=volume,source=kovo_scratch,target=/kovo-ipc,volume-subpath=sess-beta/ipc',
  ])
})

test('path-traversal, root-scratch mount, outside path, and symlink escape are rejected', t => {
  const scratchRoot = withTempDir(t, 'kovo-dood-sec-')
  const outsideDir = withTempDir(t, 'kovo-dood-outside-')
  writeFileSync(join(outsideDir, 'secret.txt'), 'nope\n')

  const env: NodeJS.ProcessEnv = {
    KOVO_CONTAINER_SCRATCH_DIR: scratchRoot,
    KOVO_HOST_SCRATCH_DIR: '/host/scratch',
  }

  // Root scratch directory itself must NEVER be mounted into a worker.
  assert.throws(
    () => resolveDoodMountArg(scratchRoot, '/kovo-ipc', { env }),
    /per-session subdirectory/i,
  )

  // `..` traversal must be rejected.
  assert.throws(
    () => resolveDoodMountArg(`${scratchRoot}/sess-1/../../etc`, '/kovo-ipc', { env }),
    /Invalid worker scratch mount path/i,
  )
  assert.throws(
    () => resolveDoodMountArg(`${scratchRoot}/../${scratchRoot.split('/').at(-1)}/sess-1`, '/kovo-ipc', { env }),
    /Invalid worker scratch mount path/i,
  )

  // Path outside KOVO_CONTAINER_SCRATCH_DIR must be rejected.
  assert.throws(
    () => resolveDoodMountArg(outsideDir, '/kovo-ipc', { env }),
    /per-session subdirectory/i,
  )

  // Symlink inside scratch pointing outside scratch must be rejected.
  const symlinkEscape = join(scratchRoot, 'sess-symlink-escape')
  symlinkSync(outsideDir, symlinkEscape)
  assert.throws(
    () => resolveDoodMountArg(symlinkEscape, '/kovo-ipc', { env }),
    /per-session subdirectory/i,
  )

  // Comma injection in mount path must be rejected.
  assert.throws(
    () => resolveDoodMountArg(`${scratchRoot}/sess-1,readonly=false`, '/kovo-ipc', { env }),
    /Invalid worker scratch mount path/i,
  )

  // Invalid session identifiers and env configs must be rejected.
  assert.throws(() => prepareSessionScratchDir('../escape', 'ipc', env), /Invalid worker scratch session identifier/i)
  assert.throws(() => prepareSessionScratchDir('sess/nested', 'ipc', env), /Invalid worker scratch session identifier/i)
  assert.throws(
    () => resolveDoodScratchConfig({ KOVO_HOST_SCRATCH_DIR: 'relative/path' }),
    /absolute host path/i,
  )
  assert.throws(
    () => resolveDoodScratchConfig({ KOVO_HOST_SCRATCH_DIR: '/host/../etc' }),
    /Invalid KOVO_HOST_SCRATCH_DIR/i,
  )
  assert.throws(
    () => resolveDoodScratchConfig({ KOVO_WORKER_SCRATCH_VOLUME: 'bad,volume=name' }),
    /Invalid KOVO_WORKER_SCRATCH_VOLUME/i,
  )
})

test('LinuxWorkerBackend.run stages repos & IPC in isolated per-session scratch subdirs and cleans up', async t => {
  const scratchRoot = withTempDir(t, 'kovo-dood-run-scratch-')
  const externalRepos = withTempDir(t, 'kovo-dood-src-repo-')
  mkdirSync(join(externalRepos, 'app'), { mode: 0o700 })
  writeFileSync(join(externalRepos, 'app', 'server.ts'), 'export const x = 1\n', { mode: 0o600 })
  writeFileSync(join(externalRepos, 'app', '.env'), 'SECRET=123\n', { mode: 0o600 })

  const env = withEnv({
    KOVO_CONTAINER_SCRATCH_DIR: scratchRoot,
    KOVO_WORKER_SCRATCH_VOLUME: 'kovo_scratch',
    KOVO_HOST_SCRATCH_DIR: undefined,
    KOVO_WARM_WORKERS: '0',
  })
  t.after(() => env[Symbol.dispose]())

  const createCalls: string[][] = []
  const backend = new LinuxWorkerBackend({
    dockerRunner: async args => {
      if (args[0] === 'container' && args[1] === 'create') {
        createCalls.push(args)
        // While container create runs, staged per-session dirs exist under scratchRoot.
        const sessionDirs = readdirSync(scratchRoot)
        assert.equal(sessionDirs.length, 1)
        const stagedRepoDir = join(scratchRoot, sessionDirs[0]!, 'repos')
        assert.equal(existsSync(join(stagedRepoDir, 'app', 'server.ts')), true)
        assert.equal(existsSync(join(stagedRepoDir, 'app', '.env')), false, 'sensitive .env must still be excluded')
        return 'created'
      }
      if (args[0] === 'container' && args[1] === 'start') {
        return JSON.stringify({ exitCode: 0, stdout: 'ok', stderr: '', outputs: {} })
      }
      return ''
    },
  })

  const res = await backend.run(
    { assignmentId: randomUUID(), files: [], command: 'echo ok', outputs: [] },
    AbortSignal.timeout(5_000),
    { reposDir: externalRepos },
  )
  assert.equal(res.exitCode, 0)
  assert.equal(createCalls.length, 1)
  const mounts = extractMounts(createCalls[0]!)
  assert.equal(mounts.length, 2)
  assert.match(mounts[0]!, /^type=volume,source=kovo_scratch,target=\/repos,volume-subpath=run-[a-f0-9-]+\/repos,readonly$/)
  assert.match(mounts[1]!, /^type=volume,source=kovo_scratch,target=\/kovo-ipc,volume-subpath=run-[a-f0-9-]+\/ipc$/)

  // Verify cleanup removed all per-session directories after run().
  assert.deepEqual(readdirSync(scratchRoot), [])

  // Also test prepareReposMount cleans up in DooD mode.
  const prep = prepareReposMount(externalRepos, { sessionId: 'unit-prep' })
  assert.ok(prep && prep.staged)
  assert.equal(existsSync(join(scratchRoot, 'unit-prep', 'repos', 'app', 'server.ts')), true)
  prep!.cleanup()
  assert.equal(existsSync(join(scratchRoot, 'unit-prep')), false)
})

test('DOCKER_HOST is preserved for socket-proxy TCP and preserved when spawning docker CLI', async t => {
  assert.equal(dockerHost({}), 'unix:///var/run/docker.sock')
  assert.equal(dockerHost({ DOCKER_HOST: 'tcp://docker-proxy:2375' }), 'tcp://docker-proxy:2375')
  assert.equal(
    dockerHost({
      DOCKER_HOST: 'tcp://custom-socket-proxy:2375',
      KOVO_WORKER_SCRATCH_VOLUME: 'kovo_scratch',
    }),
    'tcp://custom-socket-proxy:2375',
  )
  assert.throws(
    () => dockerHost({ DOCKER_HOST: 'tcp://docker.example:2376' }),
    /local Docker Unix socket/,
  )

  const envResult = dockerEnv({
    PATH: '/usr/bin',
    DOCKER_HOST: 'tcp://docker-proxy:2375',
    XDG_RUNTIME_DIR: '/run/user/1000',
  })
  assert.equal(envResult.DOCKER_HOST, 'tcp://docker-proxy:2375')

  // Spawn real `dockerCliRunner` against a shim `docker` binary on PATH to verify subprocess env.
  const shimDir = withTempDir(t, 'kovo-docker-shim-')
  const shimBin = join(shimDir, 'docker')
  writeFileSync(
    shimBin,
    '#!/usr/bin/env sh\nprintf "%s" "$DOCKER_HOST"\n',
    { mode: 0o755 },
  )
  chmodSync(shimBin, 0o755)

  const env = withEnv({
    PATH: `${shimDir}:${process.env.PATH ?? ''}`,
    DOCKER_HOST: 'tcp://docker-proxy:2375',
  })
  t.after(() => env[Symbol.dispose]())
  const observed = await dockerCliRunner(['version'], AbortSignal.timeout(5_000))
  assert.equal(observed, 'tcp://docker-proxy:2375')
})

test('KOVO_WORKER_AUTO_PULL=1 inspects first, deduplicates concurrent pulls, and reports errors clearly', async () => {
  const image = 'ghcr.io/kovo-sh/kovo-worker:sha-1234567'

  // 1. Disabled by default: zero docker calls.
  let disabledCalls = 0
  await ensureWorkerImageAvailable(
    image,
    async () => { disabledCalls += 1; return '' },
    AbortSignal.timeout(5_000),
    { env: {} },
  )
  assert.equal(disabledCalls, 0)

  // 2. Enabled + image already present locally: inspect succeeds, pull NOT called.
  const presentCalls: string[][] = []
  await ensureWorkerImageAvailable(
    image,
    async args => { presentCalls.push(args); return '[{ "Id": "sha256:abc" }]' },
    AbortSignal.timeout(5_000),
    { env: { KOVO_WORKER_AUTO_PULL: '1' } },
  )
  assert.deepEqual(presentCalls, [['image', 'inspect', image]])

  // 3. Enabled + missing locally + 5 concurrent calls: inspect ONCE, pull ONCE!
  let inspectCount = 0
  let pullCount = 0
  let releasePull!: () => void
  const pullGate = new Promise<void>(resolve => { releasePull = resolve })
  const pullStarted = Promise.withResolvers<void>()
  const sharedRunner = async (args: string[]) => {
    if (args[0] === 'image' && args[1] === 'inspect') {
      inspectCount += 1
      throw new Error('No such image')
    }
    if (args[0] === 'pull') {
      pullCount += 1
      pullStarted.resolve()
      await pullGate
      return 'Pulled'
    }
    return ''
  }

  const waiters = Array.from({ length: 5 }, () =>
    ensureWorkerImageAvailable(image, sharedRunner, AbortSignal.timeout(5_000), {
      env: { KOVO_WORKER_AUTO_PULL: '1' },
    }),
  )
  // All 5 callers join (or bypass) the shared task synchronously on call; wait for the single pull
  // to be in flight (held by the gate) before completing it.
  // (Racing the callers: if they all settle without pulling, the assertions fail instead of hanging.)
  await Promise.race([pullStarted.promise, Promise.allSettled(waiters)])
  assert.equal(inspectCount, 1)
  assert.equal(pullCount, 1)
  releasePull()
  await Promise.all(waiters)
  // Final counts: any caller that bypassed the shared task would have run its own inspect + pull.
  assert.equal(inspectCount, 1)
  assert.equal(pullCount, 1)

  // 4. Failed pull reports clear error and allows retry after recovery.
  let shouldFail = true
  const retryRunner = async (args: string[]) => {
    if (args[0] === 'image' && args[1] === 'inspect') throw new Error('missing')
    if (args[0] === 'pull') {
      if (shouldFail) throw new Error('registry 503')
      return 'Pulled'
    }
    return ''
  }
  await assert.rejects(
    () => ensureWorkerImageAvailable(image, retryRunner, AbortSignal.timeout(5_000), {
      env: { KOVO_WORKER_AUTO_PULL: '1' },
    }),
    /Failed to pull worker image "ghcr\.io\/kovo-sh\/kovo-worker:sha-1234567".*registry 503/,
  )
  shouldFail = false
  await ensureWorkerImageAvailable(image, retryRunner, AbortSignal.timeout(5_000), {
    env: { KOVO_WORKER_AUTO_PULL: '1' },
  })
})

test('LinuxWorkerBackend uses KOVO_WORKER_IMAGE env and deduplicates auto-pull across concurrent runs', async t => {
  const env = withEnv({
    KOVO_WORKER_IMAGE: 'ghcr.io/kovo-sh/kovo-worker:v1.2.3',
    KOVO_WORKER_AUTO_PULL: '1',
    KOVO_WARM_WORKERS: '0',
  })
  t.after(() => env[Symbol.dispose]())
  const imagesSeen: string[] = []
  let inspectCount = 0
  let pullCount = 0
  // Holds the shared pull in flight until both concurrent runs have entered the image check.
  const pullGate = Promise.withResolvers<void>()
  const backend = new LinuxWorkerBackend({
    dockerRunner: async args => {
      if (args[0] === 'image' && args[1] === 'inspect') {
        inspectCount += 1
        throw new Error('not found')
      }
      if (args[0] === 'pull') {
        pullCount += 1
        await pullGate.promise
        return 'Pulled'
      }
      if (args[0] === 'container' && args[1] === 'create') {
        imagesSeen.push(args.at(-1)!)
        return 'created'
      }
      if (args[0] === 'container' && args[1] === 'start') {
        return JSON.stringify({ exitCode: 0, stdout: '', stderr: '', outputs: {} })
      }
      return ''
    },
  })
  const runs = Promise.all([
    backend.run({ assignmentId: randomUUID(), files: [], command: 'true', outputs: [] }, AbortSignal.timeout(5_000)),
    backend.run({ assignmentId: randomUUID(), files: [], command: 'true', outputs: [] }, AbortSignal.timeout(5_000)),
  ])
  // Both runs have now entered the image check (synchronously on call); let the shared pull finish.
  pullGate.resolve()
  await runs
  assert.equal(inspectCount, 1)
  assert.equal(pullCount, 1)
  assert.deepEqual(imagesSeen, [
    'ghcr.io/kovo-sh/kovo-worker:v1.2.3',
    'ghcr.io/kovo-sh/kovo-worker:v1.2.3',
  ])
})
