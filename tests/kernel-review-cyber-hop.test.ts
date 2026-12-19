/**
 * R3-05 reviewer exit-42 hop decision (scripts/lib/kernel-review-cyber-hop.mts), fast unit level: the reviewer hops to
 * opus-cyber ONLY through the shared Tier-1.5 rule (a fresh genuine safety-stop record + cyber custody file) and never
 * after the stopped session committed. The end-to-end chain lives in kovo-dispatch-kernel-review-cyber-hop.test.ts.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { reviewerCyberHop } from '../scripts/lib/kernel-review-cyber-hop.mts'

const SAFETY = { stopKind: 'safety_stop', safetyStops: 1, modelMismatch: 0 }

function setup(t: TestContext, record: Record<string, unknown> | null, cyber = true) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-krv-hop-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const cyberEnv = join(root, 'anthropic-cyber.env')
  if (cyber) writeFileSync(cyberEnv, 'ANTHROPIC_BASE_URL=http://127.0.0.1:9\n')
  const at = new Date().toISOString()
  const full = { schemaVersion: 2, fallbackCredit: null, createdAt: at, ...record }
  if (record) writeFileSync(join(root, '.kovo-handoff.json'), JSON.stringify(full))
  return (over: { committed?: boolean; startedAt?: number } = {}) =>
    reviewerCyberHop({
      job: { stream: 'feat', localWorktree: root },
      startedAt: over.startedAt ?? Date.now() - 1000,
      committed: over.committed ?? false,
      env: { KOVO_CYBER_ENV_FILE: cyberEnv },
    })
}

describe('reviewerCyberHop (shared Tier-1.5 policy for the R3-05 reviewer)', () => {
  test('a fresh pre-commit genuine safety stop with cyber custody hops to opus-cyber', t => {
    const hop = setup(t, SAFETY)()
    assert.equal(hop.kind, 'hop')
    assert.equal(hop.kind === 'hop' && hop.model, 'opus-cyber')
  })

  test('every other exit-42 shape is refused (fail closed)', t => {
    const cases: [string, Record<string, unknown> | null, boolean, RegExp][] = [
      [
        'downgrade',
        { stopKind: 'model_downgrade', safetyStops: 0, modelMismatch: 1 },
        true,
        /verdict=not-synthetic/,
      ],
      [
        'credit',
        { stopKind: 'fallback_credit', safetyStops: 0, modelMismatch: 0, fallbackCredit: 1 },
        true,
        /fallback-credit/,
      ],
      ['no record', null, true, /verdict=no-handoff/],
      ['legacy v1', { ...SAFETY, schemaVersion: undefined }, true, /verdict=invalid-handoff/],
      ['no cyber custody', SAFETY, false, /refused=no-cyber-hop verdict=genuine-safety-stop/],
      [
        'post-commit record',
        { ...SAFETY, postCommit: { head: 'b', commits: 1 } },
        true,
        /refused=post-commit/,
      ],
    ]
    for (const [label, record, cyber, line] of cases) {
      const hop = setup(t, record, cyber)()
      assert.equal(hop.kind, 'refused', label)
      assert.match(hop.line, line, label)
    }
  })

  test('the branch head moving under the session refuses even a clean safety-stop record', t => {
    const hop = setup(t, SAFETY)({ committed: true })
    assert.equal(hop.kind === 'refused' && hop.reason, 'post-commit')
  })

  test('a stale record from before the session never hops', t => {
    const hop = setup(t, SAFETY)({ startedAt: Date.now() + 60_000 })
    assert.equal(hop.kind === 'refused' && hop.reason, 'no-cyber-hop')
    assert.match(hop.line, /verdict=no-handoff/)
  })
})
