/**
 * Real-process suite for `scripts/lib/forbid-local-heavy.mts`: the fail-closed local-compute choke point refuses a
 * heavy entrypoint (exit 75, `LOCAL_DISABLED_FORBID_HEAVY`) on a host whose compute-pool registry parks `local`, and
 * the wired entrypoints (run-fast-tests.sh, the clean-twin fuzzer) refuse before doing any work.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const GUARD = join(REPO, 'scripts', 'lib', 'forbid-local-heavy.mts')
const dirs: string[] = []
after(() => dirs.forEach(d => rmSync(d, { recursive: true, force: true })))

/** A state dir whose compute-pool.json parks (or keeps) `local`, plus a remote node so the pool is never empty. */
function stateDir(localDisabled: boolean): string {
  const dir = mkdtempSync(join(process.env.KOVO_TMPDIR ?? tmpdir(), 'forbid-local-heavy-'))
  dirs.push(dir)
  const nodes = [{ name: 'local', disabled: localDisabled }, { name: 'kovo-worker-1' }]
  writeFileSync(join(dir, 'compute-pool.json'), JSON.stringify({ nodes }))
  return dir
}

/** The process env minus every allow switch the guard honors, pointed at `state`'s registry. */
function env(state: string, extra: Record<string, string> = {}): NodeJS.ProcessEnv {
  const e: NodeJS.ProcessEnv = { ...process.env, KOVO_STATE_DIR: state, ...extra }
  for (const k of [
    'NODE_TEST_CONTEXT',
    'KOVO_POOL_REMOTE',
    'KOVO_ALLOW_LOCAL_HEAVY',
    'KOVO_COMPUTE_POOL',
    'KOVO_POOL_OFF',
    'CI',
  ])
    if (!(k in extra)) delete e[k]
  return e
}

const run = (cmd: string, args: string[], e: NodeJS.ProcessEnv) =>
  spawnSync(cmd, args, { cwd: REPO, env: e, encoding: 'utf8', timeout: 60_000 })

describe('forbid-local-heavy CLI', () => {
  test('local disabled, no allow switch: exit 75 with LOCAL_DISABLED_FORBID_HEAVY', () => {
    const r = run(process.execPath, [GUARD, 'worker-gate.sh'], env(stateDir(true)))
    assert.equal(r.status, 75, r.stderr)
    assert.match(r.stderr, /^LOCAL_DISABLED_FORBID_HEAVY script=worker-gate\.sh: /m)
  })

  test('KOVO_POOL_REMOTE=1 (a placed pool job): exit 0', () => {
    const r = run(
      process.execPath,
      [GUARD, 'worker-gate.sh'],
      env(stateDir(true), { KOVO_POOL_REMOTE: '1' }),
    )
    assert.equal(r.status, 0, r.stderr)
  })

  test('KOVO_ALLOW_LOCAL_HEAVY=1 break-glass and introspection flags: exit 0', () => {
    const state = stateDir(true)
    assert.equal(run(process.execPath, [GUARD, 'x', '--print-plan'], env(state)).status, 0)
    assert.equal(run(process.execPath, [GUARD, 'x', '--help'], env(state)).status, 0)
    assert.equal(
      run(process.execPath, [GUARD, 'x'], env(state, { KOVO_ALLOW_LOCAL_HEAVY: '1' })).status,
      0,
    )
  })

  test('local enabled: exit 0', () => {
    const r = run(process.execPath, [GUARD, 'worker-gate.sh'], env(stateDir(false)))
    assert.equal(r.status, 0, r.stderr)
  })

  test('a malformed registry refuses (fail closed), never runs locally', () => {
    const state = stateDir(true)
    writeFileSync(join(state, 'compute-pool.json'), '{not json')
    const r = run(process.execPath, [GUARD, 'worker-gate.sh'], env(state))
    assert.equal(r.status, 75)
    assert.match(
      r.stderr,
      /LOCAL_DISABLED_FORBID_HEAVY script=worker-gate\.sh: compute-pool registry unreadable/,
    )
  })
})

describe('wired entrypoints refuse before any work', () => {
  test('run-fast-tests.sh exits 75 where the pool parks local', () => {
    const r = run(
      'bash',
      ['scripts/run-fast-tests.sh', '--suites-only', '--file', 'tests/none.test.ts'],
      env(stateDir(true)),
    )
    assert.equal(r.status, 75, r.stderr)
    assert.match(r.stderr, /LOCAL_DISABLED_FORBID_HEAVY script=run-fast-tests\.sh/)
  })

  test('worker-gate.sh exits 75 where the pool parks local', () => {
    const r = run('bash', ['scripts/worker-gate.sh', '--preflight'], env(stateDir(true)))
    assert.equal(r.status, 75, r.stderr)
    assert.match(r.stderr, /LOCAL_DISABLED_FORBID_HEAVY script=worker-gate\.sh/)
  })

  test('kernel-clean-twin-fuzzer exits 75 where the pool parks local', () => {
    const r = run(process.execPath, ['scripts/kernel-clean-twin-fuzzer.mts'], env(stateDir(true)))
    assert.equal(r.status, 75, r.stderr)
    assert.match(r.stderr, /LOCAL_DISABLED_FORBID_HEAVY script=kernel-clean-twin-fuzzer/)
  })

  test('c103-recall-killer-fuzzer exits 75 where the pool parks local', () => {
    const r = run(process.execPath, ['scripts/c103-recall-killer-fuzzer.mts'], env(stateDir(true)))
    assert.equal(r.status, 75, r.stderr)
    assert.match(r.stderr, /LOCAL_DISABLED_FORBID_HEAVY script=c103-recall-killer-fuzzer/)
  })

  test('test-impact-repo-guards CLI exits 75 where the pool parks local', () => {
    // Its `--derive` child is not an entrypoint (the cold half of in-process test selection) and stays unguarded.
    const r = run(
      process.execPath,
      ['scripts/lib/test-impact-repo-guards.mts'],
      env(stateDir(true)),
    )
    assert.equal(r.status, 75, r.stderr)
    assert.match(r.stderr, /LOCAL_DISABLED_FORBID_HEAVY script=test-impact-repo-guards: /)
  })
})
