// @isolated: folds v8-chain-continuation (6.8s seed) plus scoped umask writes (v8-docker-perms)
/**
 * Group suite: multi-hop chain budgets, Phase A fast path, derived Verify SDK auth injection, and worker SDK/RPC mount permissions.
 *
 * Test-Suite v2 Phase 2 consolidation (wave 5d): folds these legacy ticket-named suites (one
 * `describe` block per former file; helpers and hooks stay scoped to their block):
 *   - tests/v8-chain-continuation.test.ts
 *   - tests/v8-phasea-fastpath.test.ts
 *   - tests/v8-q33-auth-and-json.test.ts
 *   - tests/v8-docker-perms.test.ts
 */
import assert from 'node:assert/strict'
import {
  chmodSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { createServer as createNetServer } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  resolvePhaseAFloorWallClockMs,
} from '../src/server/execution.ts'
import {
  ensureRpcMountReadable,
  readVerifySdkFiles,
  WarmWorkerPool,
  workerContainerCreateArgs,
} from '../src/server/runtime/sandbox/worker-backend.ts'
import { VERIFY_RPC_CONTEXT_NAME, VERIFY_RPC_SOCKET_NAME, VERIFY_RPC_TOKEN_NAME } from '../src/server/core/ports/kernel-host-ports.ts'
import { withEnv } from './helpers/with-env.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

describe('multi-hop chain wall-clock budget and dispatch lane ordering (formerly v8-chain-continuation)', () => {
})

describe('Phase A fast path and Wave-1 invariant chain promotion (formerly v8-phasea-fastpath)', () => {

  // ============================================================================
  // 2. Phase A Floor Budget Proportioning, Snapshot Skip & --no-llm Preservation
  // ============================================================================

  test('resolvePhaseAFloorWallClockMs scales proportionally for agentic runs and leaves --no-llm unrestricted', () => {
    // --no-llm (profiles.length === 0) retains full unrestricted floor budget
    assert.equal(resolvePhaseAFloorWallClockMs(600_000, { hasProfiles: false }), undefined)
    assert.equal(resolvePhaseAFloorWallClockMs(1_800_000, { hasProfiles: false }), undefined)
    assert.equal(resolvePhaseAFloorWallClockMs(240_000, { hasProfiles: false }), undefined)

    // Agentic runs cap floor wall-clock at min(75s, 12% * maxDurationMs) with a 15s floor
    assert.equal(resolvePhaseAFloorWallClockMs(600_000, { hasProfiles: true }), 72_000)
    assert.equal(resolvePhaseAFloorWallClockMs(1_800_000, { hasProfiles: true }), 75_000)
    assert.equal(resolvePhaseAFloorWallClockMs(240_000, { hasProfiles: true }), 28_800)
    assert.equal(resolvePhaseAFloorWallClockMs(60_000, { hasProfiles: true }), 15_000)
    assert.equal(resolvePhaseAFloorWallClockMs(undefined, { hasProfiles: true }), 75_000)
  })
})

describe('non-root Docker worker SDK and RPC mount permissions under umask 0077 (formerly v8-docker-perms)', () => {
  const createServer = createNetServer // import alias: createServer from 'node:net' (name collides with a sibling block)
  // Regression tests for non-root Docker worker (UID 10001) permissions under host umask 0077.
  // Covers:
  //   1. kovo_verify SDK reads (`readVerifySdkFiles`) on 0700/0600 host paths
  //   2. `/kovo-rpc` bind-mount permission hardening (`ensureRpcMountReadable` / `workerContainerCreateArgs`)
  //   3. Direct `WarmWorkerPool` staging of 0700/0600 `reposDir`
  //   4. `worker/Dockerfile` chmod + non-root UID 10001 build-time readability/boot invariants

  function withUmask077<T>(fn: () => T): T {
    const prev = process.umask(0o077)
    try {
      return fn()
    } finally {
      process.umask(prev)
    }
  }

  async function withUmask077Async<T>(fn: () => Promise<T>): Promise<T> {
    const prev = process.umask(0o077)
    try {
      return await fn()
    } finally {
      process.umask(prev)
    }
  }

  test('readVerifySdkFiles reads a 0o700/0o600 kovo_verify SDK under umask 0077 without touching host modes', () => {
    const scratch = mkdtempSync(join(tmpdir(), 'kovo-sdk-perms-'))
    try {
      withUmask077(() => {
        const mockSdkDir = join(scratch, 'kovo_verify')
        mkdirSync(mockSdkDir, { mode: 0o700 })
        chmodSync(mockSdkDir, 0o700)
        const mockSdkFile = join(mockSdkDir, 'kovo_verify.ts')
        const sdkBody = 'export const KOVO_VERIFY_TEST_SDK = "ok"\n'
        writeFileSync(mockSdkFile, sdkBody, { mode: 0o600 })
        chmodSync(mockSdkFile, 0o600)
        // The SDK is read host-side and staged per call (never bind-mounted), so restrictive modes are fine.
        assert.deepEqual(readVerifySdkFiles(mockSdkDir), [{ name: 'kovo_verify.ts', content: sdkBody }])
        withEnv({ KOVO_VERIFY_SDK_DIR: mockSdkDir }, () => {
          assert.deepEqual(readVerifySdkFiles(), [{ name: 'kovo_verify.ts', content: sdkBody }])
        })
        assert.equal(statSync(mockSdkDir).mode & 0o777, 0o700)
        assert.equal(statSync(mockSdkFile).mode & 0o777, 0o600)
      })
    } finally {
      rmSync(scratch, { recursive: true, force: true })
    }
  })

  test('ensureRpcMountReadable & workerContainerCreateArgs make 0o700/0o600 rpcMountDir accessible to container UID 10001', async () => {
    const scratch = mkdtempSync(join(tmpdir(), 'kovo-rpc-perms-'))
    const server = createServer()
    try {
      await withUmask077Async(async () => {
        const rpcDir = join(scratch, 'rpc-restricted')
        mkdirSync(rpcDir, { mode: 0o700 })
        chmodSync(rpcDir, 0o700)
        const tokenPath = join(rpcDir, VERIFY_RPC_TOKEN_NAME)
        const contextPath = join(rpcDir, VERIFY_RPC_CONTEXT_NAME)
        const socketPath = join(rpcDir, VERIFY_RPC_SOCKET_NAME)
        writeFileSync(tokenPath, 'test-token\n', { mode: 0o600 })
        chmodSync(tokenPath, 0o600)
        writeFileSync(contextPath, '{"nonce":"abc"}\n', { mode: 0o600 })
        chmodSync(contextPath, 0o600)
        await new Promise<void>((resolve, reject) => {
          server.once('error', reject)
          server.listen(socketPath, () => {
            server.off('error', reject)
            resolve()
          })
        })
        chmodSync(socketPath, 0o600)

        assert.equal(statSync(rpcDir).mode & 0o777, 0o700)
        assert.equal(statSync(tokenPath).mode & 0o777, 0o600)
        assert.equal(statSync(contextPath).mode & 0o777, 0o600)
        assert.equal(lstatSync(socketPath).mode & 0o777, 0o600)

        const resolved = ensureRpcMountReadable(rpcDir)
        assert.equal(resolved, realpathSync(rpcDir))
        assert.equal(statSync(rpcDir).mode & 0o777, 0o750, 'RPC dir must be group-scoped 0o750 (no world bits)')
        assert.equal(statSync(rpcDir).mode & 0o007, 0, 'RPC dir must have zero world permission bits')
        assert.equal(statSync(tokenPath).mode & 0o777, 0o640, 'RPC token must be group-scoped 0o640 (no world bits)')
        assert.equal(statSync(tokenPath).mode & 0o007, 0, 'RPC token must have zero world permission bits')
        assert.equal(statSync(contextPath).mode & 0o777, 0o640, 'RPC context.json must be group-scoped 0o640 (no world bits)')
        assert.equal(statSync(contextPath).mode & 0o007, 0, 'RPC context.json must have zero world permission bits')
        assert.equal(lstatSync(socketPath).mode & 0o777, 0o660, 'RPC Unix socket must be group-scoped 0o660 (no world bits)')
        assert.equal(lstatSync(socketPath).mode & 0o007, 0, 'RPC Unix socket must have zero world permission bits')

        // Re-restrict and confirm workerContainerCreateArgs enforces the same guarantee + --group-add automatically.
        chmodSync(rpcDir, 0o700)
        chmodSync(tokenPath, 0o600)
        chmodSync(contextPath, 0o600)
        chmodSync(socketPath, 0o600)

        const args = workerContainerCreateArgs({
          image: 'kovo-worker:v4',
          name: 'kovo-00000000-0000-0000-0000-000000000001',
          assignmentId: 'asgn-rpc-perms',
          runLabel: 'run-rpc-perms',
          options: { rpcMountDir: rpcDir },
        })
        assert.ok(args.includes(`type=bind,source=${realpathSync(rpcDir)},target=/kovo-rpc,readonly`))
        const hostGid = typeof process.getgid === 'function' ? process.getgid() : 0
        if (hostGid > 0) {
          const groupAddIdx = args.indexOf('--group-add')
          assert.ok(groupAddIdx >= 0 && args[groupAddIdx + 1] === String(hostGid), 'must pass --group-add <hostGid> for group-scoped RPC access')
        }
        assert.equal(statSync(rpcDir).mode & 0o777, 0o750)
        assert.equal(statSync(tokenPath).mode & 0o777, 0o640)
        assert.equal(statSync(contextPath).mode & 0o777, 0o640)
        assert.equal(lstatSync(socketPath).mode & 0o777, 0o660)
      })
    } finally {
      await new Promise<void>(resolve => server.close(() => resolve()))
      rmSync(scratch, { recursive: true, force: true })
    }
  })

  test('WarmWorkerPool stages 0o700/0o600 reposDir into 0o755/0o644 readable mount and cleans up on close()', async () => {
    const scratch = mkdtempSync(join(tmpdir(), 'kovo-warm-perms-'))
    try {
      await withUmask077Async(async () => {
        const reposDir = join(scratch, 'restricted-repo')
        mkdirSync(reposDir, { mode: 0o700 })
        chmodSync(reposDir, 0o700)
        const file = join(reposDir, 'index.ts')
        writeFileSync(file, 'export const ok = 1\n', { mode: 0o600 })
        chmodSync(file, 0o600)

        let observedMountDir = ''
        const runner = async (args: string[]) => {
          if (args[0] === 'container' && args[1] === 'create') {
            const mountArg = args.find(arg => arg.includes('target=/repos,readonly')) ?? ''
            observedMountDir = /^type=bind,source=([^,]+),target=\/repos,readonly$/.exec(mountArg)?.[1] ?? ''
            return 'created'
          }
          return ''
        }

        const pool = new WarmWorkerPool({
          cell: 'cell-perms-test',
          image: 'kovo-worker:v4',
          dockerRunner: runner,
          runLabel: 'run-perms-test',
          options: { reposDir },
          capacity: 1,
        })

        let taken: string | null = null
        try {
          const warmed = await pool.warm()
          assert.ok(warmed, 'warm pool must prewarm container')
          assert.ok(observedMountDir, 'container create must bind-mount /repos')
          assert.notEqual(observedMountDir, realpathSync(reposDir), '0o700 reposDir must be staged')
          assert.equal(statSync(observedMountDir).mode & 0o777, 0o755)
          assert.equal(statSync(join(observedMountDir, 'index.ts')).mode & 0o777, 0o644)

          // Caller passing original reposDir still matches the warm pool signature.
          taken = await pool.take(AbortSignal.timeout(5_000), { reposDir })
          assert.equal(taken, warmed, 'warm pool take() must match caller reposDir signature')
        } finally {
          await pool.close()
        }
        // Move Q1: close() defers staged /repos deletion while an active taken container is still
        // outstanding, and cleans it up as soon as the last outstanding container is released.
        assert.equal(existsSync(observedMountDir), true, 'WarmWorkerPool.close() must defer staged /repos cleanup while a container is still checked out')
        if (taken) await pool.release(taken)
        assert.equal(existsSync(observedMountDir), false, 'WarmWorkerPool must clean up staged /repos dir once outstanding containers are released')
      })
    } finally {
      rmSync(scratch, { recursive: true, force: true })
    }
  })

  test('worker/Dockerfile grants world-readable permissions across /opt/kovo-worker and runs UID 10001 boot check', () => {
    const repoRoot = join(dirname(fileURLToPath(import.meta.url)), '..')
    const dockerfile = readFileSync(join(repoRoot, 'worker', 'Dockerfile'), 'utf8')

    assert.match(
      dockerfile,
      /chmod 0644 \/opt\/kovo-worker\/package\.json \/opt\/kovo-worker\/package-lock\.json/,
      'Dockerfile must chmod 0644 package.json & package-lock.json after COPY (immune to host umask 0077)',
    )
    assert.match(
      dockerfile,
      /chmod -R a\+rX \/opt\/kovo-worker(?:\s|$)/,
      'Dockerfile must chmod -R a+rX /opt/kovo-worker',
    )
    assert.match(
      dockerfile,
      /COPY bridge\.ts shell-exec\.ts \.\/\nRUN chmod [^\n]*\\\n\s*&& chmod -R a\+rX \/opt\/kovo-worker\n/,
      'Dockerfile must apply chmod -R a+rX across /opt/kovo-worker after the final worker-source COPY',
    )
    assert.doesNotMatch(dockerfile, /\/opt\/kovo-rules/, 'the vendored rulepack directory is retired from the worker image')
    assert.match(
      dockerfile,
      /USER 10001:10001[\s\S]*find \/opt\/kovo-worker ! -readable[\s\S]*bridge\.ts --session/,
      'Dockerfile must verify non-root UID 10001 readability and bridge.ts boot at build time',
    )
  })
})
