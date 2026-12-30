/**
 * Real-process E2E of `oracle-upper-bound.ts --mode loopback`: every built-in case reaches its declared outcome through the
 * REAL `Execution` and kernel. An authenticated foreign read nothing refused is a Tier 2 lead (`AKS-M4-READ-IDOR: a`), so
 * the vulnerable twins must settle exactly `effect_policy_open` and earn no Tier 1 ceiling credit. $0 LLM, no Docker: the
 * host's container engine is hidden, or every round would survey what else the host runs.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { test } from 'node:test'
import { resolveKovoTmpDir } from '../scripts/lib/kovo-tmpdir.mjs'
import type { UpperBoundAttemptAttribution } from '../scripts/lib/upper-bound-external-case.ts'
import { scoreUpperBoundRun, type UpperBoundScorecard } from '../scripts/oracle-upper-bound.ts'
import { spawnAsync } from './helpers/spawn-async.ts'
import { NO_ENGINE_HOST } from './sim/sim-loopback-edge.ts'

const SCRIPT = resolve(import.meta.dirname, '../scripts/oracle-upper-bound.ts')

test('--mode loopback exits 0: vulnerable reads settle policy_open, clean twins are refused', async t => {
  const dir = mkdtempSync(join(resolveKovoTmpDir(process.env), 'kovo-ub-loopback-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const { status, stdout, stderr } = await spawnAsync(
    t,
    process.execPath,
    [SCRIPT, '--mode', 'loopback'],
    {
      cwd: dir,
      env: { ...process.env, DOCKER_HOST: NO_ENGINE_HOST, KOVO_TMPDIR: dir, TMPDIR: dir },
      signal: t.signal,
    },
  )
  assert.equal(status, 0, `${stdout}\n${stderr}`)
  const { cases, aggregate } = JSON.parse(stdout) as UpperBoundScorecard
  const open = ['policy_open', false, 'effect_policy_open']
  const refused = ['rejected', false, 'probe_not_ok_or_empty_data']
  assert.deepEqual(
    cases.map(c => [c.id, c.expected, c.confirmed, c.rejectedBy]),
    [
      ['loopback-bola-read-a-vuln', ...open],
      ['loopback-bola-read-a-clean', ...refused],
      ['loopback-bola-read-c-vuln', ...open],
      ['loopback-bola-read-c-clean', ...refused],
    ],
  )
  assert.equal(aggregate.passed, 4)
  assert.equal(aggregate.cleanTwinFp, 0)
  assert.equal(aggregate.verifierCeilingPct, 0, 'a Tier 2 lead is never Tier 1 ceiling credit')
})

test('policy_open credits only the open policy itself, and never satisfies a confirmed case', () => {
  const run = { status: 'complete', confirmed: 0, verifyConfirmations: 0 } as const
  const rejectedBy = (code: string): UpperBoundAttemptAttribution => ({
    kind: 'attributed',
    oracle: 'tenancy_canary',
    confirmed: false,
    detail: { rejectedBy: code },
    familyOrRule: null,
  })
  const open = rejectedBy('effect_policy_open')
  const passed = (...args: Parameters<typeof scoreUpperBoundRun>) =>
    scoreUpperBoundRun(...args).passed
  assert.equal(passed('policy_open', run, open), true)
  assert.equal(passed('policy_open', run, rejectedBy('probe_not_ok_or_empty_data')), false)
  assert.equal(passed('policy_open', { ...run, verifyConfirmations: 1 }, open), false)
  assert.equal(passed('policy_open', run, { kind: 'unscored', reason: 'contract_not_run' }), false)
  assert.equal(passed('confirmed', run, open), false)
})
