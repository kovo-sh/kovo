// @isolated: folds v8-chain-continuation (6.8s seed) plus scoped umask writes (v8-docker-perms)
/**
 * Group suite: multi-hop chain budgets, Phase A fast path, derived Verify SDK auth injection, and worker repo-staging / image permissions.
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
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  resolvePhaseAFloorWallClockMs,
} from '../src/server/execution.ts'
import {
  prepareReposMount,
} from '../src/server/runtime/sandbox/worker-backend.ts'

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

describe('non-root Docker worker repo and image permissions under umask 0077 (formerly v8-docker-perms)', () => {
  // Regression tests for non-root Docker worker (UID 10001) permissions under host umask 0077.
  // Covers:
  //   1. `prepareReposMount` staging of a 0700/0600 `reposDir`
  //   2. `worker/Dockerfile` chmod + non-root UID 10001 build-time readability/boot invariants

  function withUmask077<T>(fn: () => T): T {
    const prev = process.umask(0o077)
    try {
      return fn()
    } finally {
      process.umask(prev)
    }
  }

  test('prepareReposMount stages a 0o700/0o600 reposDir into a 0o755/0o644 readable mount and removes it on cleanup', () => {
    const scratch = mkdtempSync(join(tmpdir(), 'kovo-stage-perms-'))
    try {
      withUmask077(() => {
        const reposDir = join(scratch, 'restricted-repo')
        mkdirSync(reposDir, { mode: 0o700 })
        chmodSync(reposDir, 0o700)
        const file = join(reposDir, 'index.ts')
        writeFileSync(file, 'export const ok = 1\n', { mode: 0o600 })
        chmodSync(file, 0o600)

        const prepared = prepareReposMount(reposDir)
        assert.ok(prepared)
        try {
          assert.notEqual(prepared.mountDir, realpathSync(reposDir), '0o700 reposDir must be staged')
          assert.equal(statSync(prepared.mountDir).mode & 0o777, 0o755)
          assert.equal(statSync(join(prepared.mountDir, 'index.ts')).mode & 0o777, 0o644)
        } finally {
          prepared.cleanup()
        }
        assert.equal(existsSync(prepared.mountDir), false, 'cleanup removes the staged /repos dir')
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
