/**
 * The orphan-repair brief quotes the merge-log tail, the log path and the recorded reason through `redact`
 * (scripts/lib/log-redact.mts): a devbox home-worktree path no longer makes the dispatcher's brief lint
 * (`hardcoded-home-repo-path`, scripts/check-worker-brief.mjs `lintWorkerBrief`) refuse the repair job, and a
 * secret-shaped token in the log never reaches the worker prompt.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import {
  buildOrphanRepairBrief,
  orphanRepairLogTail,
} from '../scripts/lib/merge-train-orphan-brief.mts'
import type { QueueEntry } from '../scripts/lib/merge-train-orphan-sweep.mts'

const { lintWorkerBrief } = (await import('../scripts/check-worker-brief.mjs' as string)) as {
  lintWorkerBrief(text: string): { findings: Array<{ id: string }> }
}

// Assembled at runtime so this file never itself quotes a literal devbox home path.
const HOME_WT = ['', 'home', 'devbox-user', 'guardian', '.worktrees', 'agents-x'].join('/')
const TOKEN = `ghp_${'A1b2C3d4E5'.repeat(3)}`
const homePathFindings = (brief: string) =>
  lintWorkerBrief(brief).findings.filter(f => f.id === 'hardcoded-home-repo-path')

describe('orphan-repair brief redaction', () => {
  it('masks home paths and secrets in the log tail, log path and reason', t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-orphan-redact-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const logPath = join(dir, 'merge.log')
    writeFileSync(
      logPath,
      [
        'running tests',
        `    at run (${HOME_WT}/scripts/lib/x.mts:12:3)`,
        `fatal: push rejected with token ${TOKEN}`,
        'not ok 1 - tests/foo.test.ts',
      ].join('\n'),
    )
    const tail = orphanRepairLogTail(logPath)
    assert.ok(!tail.includes(TOKEN), tail)
    assert.ok(tail.includes('[redacted]'), tail)
    assert.ok(tail.includes('~/guardian/.worktrees/agents-x/scripts/lib/x.mts'), tail)

    const entry: QueueEntry = {
      branch: 'agents/x',
      sha: 'a'.repeat(40),
      stream: 'x',
      state: 'failed',
      status: 'gate_failed',
      reason: `merge failed in ${HOME_WT} (${TOKEN})`,
      logPath: `${HOME_WT}/merge.log`,
      updatedAt: '2026-01-01T00:00:00Z',
    }
    const unredacted = `merge log: ${entry.logPath}\n${HOME_WT}/scripts/lib/x.mts`
    assert.ok(
      homePathFindings(unredacted).length > 0,
      'fixture must trip the home-path rule unredacted',
    )

    const brief = buildOrphanRepairBrief(entry, { tail, kernelFiles: [], preEnqueue: null })
    assert.deepEqual(homePathFindings(brief), [])
    assert.ok(!brief.includes(TOKEN), brief)
    assert.ok(!brief.includes('/home/'), brief)
    assert.match(brief, /merge log: ~\/guardian\/\.worktrees\/agents-x\/merge\.log/)
  })
})
