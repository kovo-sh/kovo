/**
 * No static ratchet / kernel fast guard / pre-R3-05 check runs on a host whose compute-pool registry parks `local`
 * (pre-enqueue-static-ratchets `localHeavyDeferral`): each entry point defers (inconclusive / fault / exit 75) without
 * spawning anything, and the pool-off override (`KOVO_POOL_OFF=1`) never re-opens it. A placed pool node
 * (`KOVO_POOL_REMOTE=1`) still runs.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'

import { runPreR305StaticGate } from '../scripts/lib/kovo-dispatch-pre-r305-static-gate.mts'
import { conclusive } from '../scripts/lib/merge-infra-verdict.mts'
import type { PreEnqueueResult } from '../scripts/lib/pre-enqueue-check.mts'
import {
  localHeavyDeferral,
  runKernelFastGuard,
} from '../scripts/lib/pre-enqueue-static-ratchets.mts'
import { memoCheckMergedTree } from '../scripts/lib/pre-enqueue-tree-memo.mts'

const PARKED_POOL = JSON.stringify({ nodes: [{ name: 'local', disabled: true }, 'kovo-worker-1'] })
const OPEN_POOL = JSON.stringify({ nodes: ['local', 'kovo-worker-1'] })
const TAG = /LOCAL_DISABLED_FORBID_HEAVY/

/** The train host: `local` parked, not a placed pool node, with the pool-off override that used to re-open it. */
function hostEnv(pool = PARKED_POOL): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = { ...process.env, KOVO_COMPUTE_POOL: pool, KOVO_POOL_OFF: '1' }
  for (const k of ['NODE_TEST_CONTEXT', 'KOVO_POOL_REMOTE', 'KOVO_ALLOW_LOCAL_HEAVY', 'CI'])
    delete env[k]
  return env
}

/** A checkout carrying an (empty) gate registry script, so the entry points get past their not-applicable check. */
function gateTree(t: TestContext): string {
  const wt = mkdtempSync(join(tmpdir(), 'kovo-local-heavy-'))
  t.after(() => rmSync(wt, { recursive: true, force: true }))
  mkdirSync(join(wt, 'scripts'), { recursive: true })
  writeFileSync(join(wt, 'scripts', 'worker-gate.sh'), '#!/usr/bin/env bash\nexit 0\n')
  const git = (...args: string[]) =>
    assert.equal(spawnSync('git', args, { cwd: wt, encoding: 'utf8' }).status, 0, args.join(' '))
  git('init', '-q', '-b', 'main')
  git('add', '.')
  git('-c', 'user.name=t', '-c', 'user.email=t@t', 'commit', '-qm', 'init')
  return wt
}

test('localHeavyDeferral: parked registry refuses even under KOVO_POOL_OFF=1; a placed pool node or open local runs', () => {
  assert.match(localHeavyDeferral('x', hostEnv()) ?? '', TAG)
  assert.equal(localHeavyDeferral('x', { ...hostEnv(), KOVO_POOL_REMOTE: '1' }), null)
  assert.equal(localHeavyDeferral('x', hostEnv(OPEN_POOL)), null)
})

test('memoCheckMergedTree on a parked host: no tree check, no static ratchets, inconclusive setup', () => {
  const calls = { open: 0, check: 0, statics: 0 }
  const pass: PreEnqueueResult = {
    ok: true,
    tsc: 'ok',
    elapsedMs: 1,
    selected: 0,
    deferredBuild: 0,
    selection: 'x',
  }
  const seams = {
    open: () => (calls.open++, null),
    check: () => (calls.check++, conclusive(pass)),
    statics: () => (calls.statics++, conclusive(null)),
  } as unknown as NonNullable<Parameters<typeof memoCheckMergedTree>[4]>
  const stats = (selected: number, deferredBuild: number, selection: string) => ({
    elapsedMs: 0,
    selected,
    deferredBuild,
    selection,
  })
  const deps = { git: () => ({ code: 0, stdout: '' }), env: hostEnv(), tests: [] }
  const r = memoCheckMergedTree(
    '/wt',
    { main: 'a'.repeat(40), changedFiles: [] },
    stats,
    deps,
    seams,
  )
  assert.deepEqual(calls, { open: 0, check: 0, statics: 0 })
  assert.equal(r.kind, 'inconclusive')
  assert.equal(r.kind === 'inconclusive' && r.fault, 'setup')
  assert.match(r.kind === 'inconclusive' ? r.detail : '', TAG)
  // A placed pool node (tree mode) is unchanged: the check runs.
  const node = memoCheckMergedTree(
    '/wt',
    { main: 'a'.repeat(40), changedFiles: [] },
    stats,
    {
      ...deps,
      env: { ...hostEnv(), KOVO_POOL_REMOTE: '1' },
    },
    seams,
  )
  assert.equal(calls.check, 1)
  assert.equal(node.kind, 'conclusive')
})

test('runKernelFastGuard on a parked host: spawns nothing, fault', t => {
  const wt = gateTree(t)
  let spawned = 0
  const spawn = (() => {
    spawned++
    return { status: 0, stdout: '', stderr: '', pid: 0, output: [], signal: null }
  }) as unknown as Parameters<typeof runKernelFastGuard>[3]
  const v = runKernelFastGuard(wt, 'main', hostEnv(), spawn)
  assert.equal(spawned, 0)
  assert.equal(v.kind, 'fault')
  assert.match(v.kind === 'fault' ? v.detail : '', TAG)
})

test('runPreR305StaticGate on a parked host: spawns nothing, fault', async t => {
  const wt = gateTree(t)
  let spawned = 0
  const spawn = ((...args: unknown[]) => {
    spawned++
    throw new Error(`unexpected spawn ${JSON.stringify(args[1])}`)
  }) as unknown as Parameters<typeof runPreR305StaticGate>[3]
  const v = await runPreR305StaticGate(wt, 'main', hostEnv(), spawn)
  assert.equal(spawned, 0)
  assert.equal(v.kind, 'fault')
  assert.match(v.kind === 'fault' ? v.detail : '', TAG)
})

test('static-ratchets self-check CLI on a parked host: INCONCLUSIVE exit 75, no run-static-checks lane', t => {
  const wt = gateTree(t)
  const cli = (env: NodeJS.ProcessEnv) =>
    spawnSync(
      process.execPath,
      ['scripts/lib/pre-enqueue-static-ratchets.mts', '--root', wt, '--base', 'main'],
      { encoding: 'utf8', env },
    )
  const parked = cli(hostEnv())
  assert.equal(parked.status, 75, parked.stdout + parked.stderr)
  assert.match(
    parked.stdout,
    /static ratchets: INCONCLUSIVE \(setup\): LOCAL_DISABLED_FORBID_HEAVY/,
  )
  // A placed pool node still runs the ratchets (this fixture's registry is empty: PASS).
  const node = cli({ ...hostEnv(), KOVO_POOL_REMOTE: '1' })
  assert.equal(node.status, 0, node.stdout + node.stderr)
  assert.match(node.stdout, /static ratchets: PASS/)
})
