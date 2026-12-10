/**
 * Lab exclusivity lease (Verify-Fix retests never replay against an in-flight Gate-6 patch trial) and
 * CRLF-preserving unified-diff application on the sanitized lab repo.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import '../src/server/remediation/patch-workflow.ts'
import { patchWorkflowHost } from '../src/server/remediation/patch-workflow-types.ts'
import { LabRunner } from '../src/server/lab-runner.ts'
import type { ContainerSupervisor } from '../src/server/runtime/sandbox/container-supervisor.ts'
import {
  isPatchTrialActive,
  withLabExclusiveLease,
} from '../src/server/runtime/lab/lab-exclusive-lease.ts'
import { applyUnifiedDiffToDirectory } from '../src/server/runtime/lab/lab-runner-repo-sandbox.ts'

function deferred(): { promise: Promise<void>; resolve: () => void } {
  let resolve!: () => void
  const promise = new Promise<void>(r => (resolve = r))
  return { promise, resolve }
}

const tick = () => new Promise<void>(r => setImmediate(r))

describe('per-run lab exclusivity lease', () => {
  test('Verify-Fix retest waits for the patch trial through rollback and observes the unpatched lab', async () => {
    const runId = 'run-lease-trial'
    let labServes: 'original' | 'trial_patch' = 'original'
    const rollbackGate = deferred()
    const trial = patchWorkflowHost().withGate6RunLock(runId, async () => {
      labServes = 'trial_patch'
      assert.equal(isPatchTrialActive(runId), true)
      await rollbackGate.promise
      labServes = 'original' // rollback completes inside the lease
    })
    await tick()
    assert.equal(isPatchTrialActive(runId), true)

    let retestSaw: string | null = null
    const retest = withLabExclusiveLease(runId, 'verify_fix_retest', async () => {
      retestSaw = labServes
      assert.equal(isPatchTrialActive(runId), false)
    })
    await tick()
    assert.equal(retestSaw, null, 'retest must not replay while the trial patch is live')

    rollbackGate.resolve()
    await Promise.all([trial, retest])
    assert.equal(retestSaw, 'original')
    assert.equal(isPatchTrialActive(runId), false)
  })

  test('patch trial queues behind an in-flight Verify-Fix retest', async () => {
    const runId = 'run-lease-retest-first'
    const order: string[] = []
    const retestGate = deferred()
    const retest = withLabExclusiveLease(runId, 'verify_fix_retest', async () => {
      order.push('retest:start')
      await retestGate.promise
      order.push('retest:end')
    })
    await tick()
    const trial = patchWorkflowHost().withGate6RunLock(runId, async () => {
      order.push('trial')
    })
    await tick()
    assert.deepEqual(order, ['retest:start'])
    retestGate.resolve()
    await Promise.all([retest, trial])
    assert.deepEqual(order, ['retest:start', 'retest:end', 'trial'])
  })

  test('reentrant inside the holder; distinct runs never block each other', async () => {
    const gate = deferred()
    let nested = false
    let otherRan = false
    const outer = withLabExclusiveLease('run-a', 'patch_trial', async () => {
      await withLabExclusiveLease('run-a', 'patch_trial', async () => {
        nested = true
      })
      await gate.promise
    })
    await withLabExclusiveLease('run-b', 'verify_fix_retest', async () => {
      otherRan = true
    })
    assert.equal(nested, true)
    assert.equal(otherRan, true)
    gate.resolve()
    await outer
  })

  test('aborted waiter never runs and does not let its successor jump the holder', async () => {
    const runId = 'run-lease-abort'
    const holderGate = deferred()
    let holderDone = false
    const holder = withLabExclusiveLease(runId, 'patch_trial', async () => {
      await holderGate.promise
      holderDone = true
    })
    const ac = new AbortController()
    let abortedRan = false
    const aborted = withLabExclusiveLease(
      runId,
      'verify_fix_retest',
      async () => {
        abortedRan = true
      },
      ac.signal,
    )
    let successorSawHolderDone: boolean | null = null
    const successor = withLabExclusiveLease(runId, 'verify_fix_retest', async () => {
      successorSawHolderDone = holderDone
    })
    ac.abort(new Error('retest cancelled'))
    await assert.rejects(aborted, /retest cancelled/)
    await tick()
    assert.equal(successorSawHolderDone, null)
    holderGate.resolve()
    await Promise.all([holder, successor])
    assert.equal(abortedRan, false)
    assert.equal(successorSawHolderDone, true)
  })

  test('LabRunner.rebuildWithPatch queues behind a Verify-Fix retest lease', async () => {
    const prev = process.env.KOVO_ALLOW_LOCAL_LAB
    process.env.KOVO_ALLOW_LOCAL_LAB = '1'
    try {
      const runId = 'run-lease-rebuild'
      let lookedUp = false
      const supervisor = {
        getActiveRun: () => {
          lookedUp = true
          return undefined
        },
      } as unknown as ContainerSupervisor
      const runner = new LabRunner({ supervisor })
      const retestGate = deferred()
      const retest = withLabExclusiveLease(runId, 'verify_fix_retest', () => retestGate.promise)
      const rebuild = runner.rebuildWithPatch(runId, '--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\n')
      await tick()
      assert.equal(lookedUp, false, 'rebuild must not touch the lab while a retest holds the lease')
      retestGate.resolve()
      await retest
      await assert.rejects(rebuild, /No active local-lab target/)
      assert.equal(lookedUp, true)
    } finally {
      if (prev === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
      else process.env.KOVO_ALLOW_LOCAL_LAB = prev
    }
  })

  test('Verify-Fix retest job replays under the lab lease', () => {
    const src = readFileSync(
      new URL('../src/server/verify/inline/exec-verify-replay.ts', import.meta.url),
      'utf8',
    )
    assert.match(
      src,
      /withLabExclusiveLease\(\s*run\.id,\s*'verify_fix_retest',[\s\S]{0,200}?executeCompiledVerifyFixPredicate[\s\S]{0,120}?retestReplaySpec/,
    )
  })
})

describe('unified diff application preserves line endings', () => {
  function withRepo(files: Record<string, string>, fn: (root: string) => void): void {
    const root = mkdtempSync(join(tmpdir(), 'kovo-crlf-patch-'))
    try {
      for (const [name, body] of Object.entries(files)) writeFileSync(join(root, name), body)
      fn(root)
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  }

  const diff = (name: string) =>
    `--- a/${name}\n+++ b/${name}\n@@ -1,3 +1,4 @@\n one\n-two\n+TWO\n+two-and-a-half\n three\n`

  test('LF-normalized diff applies to a CRLF file and keeps CRLF', () => {
    withRepo({ 'win.txt': 'one\r\ntwo\r\nthree\r\n' }, root => {
      applyUnifiedDiffToDirectory(root, diff('win.txt'))
      assert.equal(
        readFileSync(join(root, 'win.txt'), 'utf8'),
        'one\r\nTWO\r\ntwo-and-a-half\r\nthree\r\n',
      )
    })
  })

  test('LF files stay LF', () => {
    withRepo({ 'unix.txt': 'one\ntwo\nthree\n' }, root => {
      applyUnifiedDiffToDirectory(root, diff('unix.txt'))
      assert.equal(
        readFileSync(join(root, 'unix.txt'), 'utf8'),
        'one\nTWO\ntwo-and-a-half\nthree\n',
      )
    })
  })

  test('mixed endings: context lines keep their own terminator', () => {
    withRepo({ 'mixed.txt': 'one\ntwo\r\nthree\r\n' }, root => {
      applyUnifiedDiffToDirectory(root, diff('mixed.txt'))
      assert.equal(
        readFileSync(join(root, 'mixed.txt'), 'utf8'),
        'one\nTWO\r\ntwo-and-a-half\r\nthree\r\n',
      )
    })
  })

  test('CRLF-carrying diff text matches too', () => {
    withRepo({ 'win.txt': 'one\r\ntwo\r\nthree\r\n' }, root => {
      applyUnifiedDiffToDirectory(root, diff('win.txt').replace(/\n/g, '\r\n'))
      assert.equal(
        readFileSync(join(root, 'win.txt'), 'utf8'),
        'one\r\nTWO\r\ntwo-and-a-half\r\nthree\r\n',
      )
    })
  })

  test('mismatched content still fails closed and leaves the file untouched', () => {
    withRepo({ 'win.txt': 'one\r\nother\r\nthree\r\n' }, root => {
      assert.throws(
        () => applyUnifiedDiffToDirectory(root, diff('win.txt')),
        /failed to apply cleanly/,
      )
      assert.equal(readFileSync(join(root, 'win.txt'), 'utf8'), 'one\r\nother\r\nthree\r\n')
    })
  })
})
