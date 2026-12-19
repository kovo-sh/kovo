/**
 * Merge-train tooling hardening: state is never committed before the fallible step, nor checked without a re-check.
 *   - scripts/lib/pid-claim.mts: two reclaimers of one dead holder -> exactly one wins; a claim file is never
 *     observable empty while it is published.
 *   - scripts/lib/merge-train-speculative.mts: a speculate() throw while the head gate runs never becomes an
 *     unhandledRejection; the consumer settles, logs SPECULATE_FAILED and releases the speculative claims.
 *   - scripts/lib/merge-train-orphan-sweep.mts: a failed dispatch spawn leaves no attempt marker, is retried by the
 *     next sweep, and lands an ORPHAN_REPAIR_FAILED record in the `--status` silent-failure ledger.
 */
import { after, describe, test } from 'node:test'
import assert from 'node:assert/strict'
import fs, {
  existsSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { syncBuiltinESMExports } from 'node:module'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const LIB = join(REPO_ROOT, 'scripts', 'lib')
const lib = (name: string) => import(pathToFileURL(join(LIB, name)).href)
const claim = await lib('pid-claim.mts')
const spec = await lib('merge-train-speculative.mts')
const sweep = await lib('merge-train-orphan-sweep.mts')
const q = await lib('merge-train-queue.mjs')
const silent = await lib('merge-queue-silent-failures.mts')
const { DEFAULT_SHARD_REQUEST } = await lib('merge-batch-shard-request.mts')

const roots: string[] = []
after(() => {
  for (const r of roots) rmSync(r, { recursive: true, force: true })
})
const tmp = (prefix: string) => {
  const d = mkdtempSync(join(tmpdir(), prefix))
  roots.push(d)
  return d
}
const lockPaths = () => {
  const stateDir = tmp('kovo-pid-claim-')
  return { stateDir, pidFile: join(stateDir, 'heal.pid') }
}

describe('pid-claim: atomic publish + verified reclaim', () => {
  test('two reclaimers of one dead holder -> exactly one wins', () => {
    const paths = lockPaths()
    writeFileSync(paths.pidFile, '999\n')
    const results: Record<string, boolean> = {}
    // B runs its whole acquire after A has read the dead holder but before A reclaims it (A's isAlive hook).
    const aliveFor = (who: number) => (pid: number) => pid === who
    results.a = claim.acquirePidLock(paths, {
      pid: 111,
      isAlive: (pid: number) => {
        if (pid === 999 && !('b' in results))
          results.b = claim.acquirePidLock(paths, { pid: 222, isAlive: aliveFor(111) })
        return pid === 222
      },
    })
    assert.equal(results.b, true, 'the first complete reclaimer wins')
    assert.equal(results.a, false, 'the late reclaimer must not steal the fresh claim')
    assert.equal(claim.readPidLockHolder(paths.pidFile), 222)
    assert.deepEqual(readdirSync(paths.stateDir), ['heal.pid'], 'no tmp / tombstone files left')
  })

  test('a reader during claim publication or transfer never sees an empty claim file', () => {
    const paths = lockPaths()
    const seen: string[] = []
    const probe = () => {
      if (existsSync(paths.pidFile)) seen.push(readFileSync(paths.pidFile, 'utf8'))
    }
    const names = [
      'openSync',
      'writeFileSync',
      'writeSync',
      'closeSync',
      'linkSync',
      'renameSync',
    ] as const
    const real = Object.fromEntries(names.map(n => [n, fs[n]])) as Record<string, unknown>
    for (const n of names) {
      const orig = real[n] as (...a: unknown[]) => unknown
      ;(fs as unknown as Record<string, unknown>)[n] = (...a: unknown[]) => {
        try {
          return orig(...a)
        } finally {
          probe()
        }
      }
    }
    syncBuiltinESMExports()
    try {
      assert.equal(claim.acquirePidLock(paths, { pid: 111, isAlive: () => false }), true)
      assert.equal(claim.transferPidLock(paths, { from: 111, to: 333 }), true)
      writeFileSync(paths.pidFile, '444\n') // a dead holder, reclaimed through the tombstone path
      assert.equal(claim.acquirePidLock(paths, { pid: 555, isAlive: () => false }), true)
    } finally {
      Object.assign(fs, real)
      syncBuiltinESMExports()
    }
    assert.ok(seen.length > 0, 'the probe observed the claim file')
    for (const text of seen)
      assert.match(text, /^\d+\n$/, `torn claim observed: ${JSON.stringify(text)}`)
    assert.equal(claim.readPidLockHolder(paths.pidFile), 555)
    assert.deepEqual(readdirSync(paths.stateDir), ['heal.pid'])
  })
})

describe('merge-train speculative: a speculate() throw never kills the consumer', () => {
  test('buildTip throws during the head gate -> no unhandledRejection, claims released, SPECULATE_FAILED', async () => {
    const unhandled: unknown[] = []
    const onUnhandled = (err: unknown) => unhandled.push(err)
    process.on('unhandledRejection', onUnhandled)
    try {
      const head = [{ branch: 'agents/head', sha: 'a'.repeat(40) }]
      const late = [{ branch: 'agents/late', sha: 'b'.repeat(40) }]
      const batches = [head, late]
      const released: string[] = []
      const logs: string[] = []
      const result = await spec.runSpeculativeBatches(
        { repo: '/nonexistent', base: 'main' },
        {},
        {},
        {
          runMergeBatch: async (
            _o: unknown,
            deps: { wrapGate: (g: unknown) => (r: object) => Promise<object> },
          ) => {
            const gate = deps.wrapGate(async () => {
              await new Promise(r => setTimeout(r, 30)) // speculation throws well before the head gate settles
              return { ok: true }
            })
            await gate({
              baseSha: 'c'.repeat(40),
              tipSha: 'd'.repeat(40),
              label: 'h',
              hint: 'any',
              branches: [],
              shardRequest: DEFAULT_SHARD_REQUEST,
            })
            const results = head.map(c => ({ branch: c.branch, status: 'MERGED' }))
            return {
              base: 'main',
              baseSha: 'd'.repeat(40),
              gateCalls: 1,
              landings: 1,
              elapsedMs: 1,
              results,
              merged: [],
              failed: [],
            }
          },
          gate: async () => ({ ok: true }),
          buildTip: () => {
            throw new Error('commit-tree failed')
          },
          revParse: () => 'd'.repeat(40),
          treeOf: () => 'e'.repeat(40),
          queue: {
            dequeueReadyBatch: () => batches.shift() ?? [],
            claimableCount: () => batches.length,
            criticalClaimable: () => false,
            passRate: (lane: string) => ({ lane, p: null, samples: 0 }),
            releaseClaims: (cs: { branch: string }[]) => released.push(...cs.map(c => c.branch)),
            applyBatchResults: () => ({ landed: [], requeued: [], failed: [], stale: [] }),
          },
          redLockPath: join(tmp('kovo-spec-red-'), 'main-red.lock'),
          recordCriticalLane: () => {},
          pollMs: 1,
          sleep: () => Promise.resolve(),
          log: (l: string) => logs.push(l),
        },
      )
      await new Promise(r => setImmediate(r))
      assert.deepEqual(unhandled, [])
      assert.ok(result, 'the head pass settled')
      assert.equal(
        result.queue.dequeued,
        1,
        'one settled pass (pmr-dfbe52e07ff2: no hollow speculative block)',
      )
      assert.equal('speculative' in result, false)
      assert.deepEqual(released, ['agents/late'], 'the failed speculation released its claims')
      assert.ok(
        logs.some(l => l.startsWith('SPECULATE_FAILED reason="commit-tree failed" gate=2')),
        logs.join('\n'),
      )
    } finally {
      process.off('unhandledRejection', onUnhandled)
    }
  })
})

describe('merge-train orphan sweep: marker only after a confirmed spawn', () => {
  test('spawn throws -> marker not set, ledger line written, next sweep retries and promotes', () => {
    const state = tmp('kovo-orphan-harden-')
    const file = join(state, 'merge-train-queue.json')
    const sha = 'f'.repeat(40)
    q.enqueueBranch({ branch: 'agents/lonely', sha, lease: ['docs/**'] }, { file })
    q.markFailed('agents/lonely', sha, {
      file,
      status: 'GATE_FAILED',
      reason: 'tests red',
      mainSha: '9'.repeat(40),
    })
    const logPath = join(state, 'gate.log') // one failing test file: a bounded-repair round
    writeFileSync(logPath, 'FAIL tests/lonely-fixture.test.ts\n')
    q.withQueue(file, ({ entries }: { entries: { logPath: string }[] }) => {
      entries[0]!.logPath = logPath
    })
    const says: string[] = []
    let spawnFails = true
    const nowMs = Date.now() + 120_000
    const run = () =>
      sweep.sweepOrphanRepairs({
        file,
        env: { KOVO_STATE_DIR: state, KOVO_GATE_STATE_DIR: state },
        repo: state,
        intervalMs: 60_000,
        now: () => nowMs,
        say: (l: string) => says.push(l),
        processTable: () => [],
        acquireClaim: () => ({ release() {} }),
        kernelDiff: () => [],
        spawnDispatch: () => {
          if (spawnFails) throw new Error('spawn EAGAIN')
          return 4242
        },
      })
    assert.deepEqual(run(), [])
    let e = q.readQueue(file).entries[0]
    assert.equal(e.orphanRepairSha, undefined, 'no attempt marker after a failed spawn')
    assert.equal(e.orphanRepairPendingSha, undefined, 'pending marker cleared')
    assert.ok(
      says.some(l => l.includes('ORPHAN_REPAIR_FAILED branch=agents/lonely reason="spawn EAGAIN"')),
    )
    const ledger = silent.readDispatchRejections(state, nowMs).list
    assert.equal(ledger.length, 1)
    assert.equal(ledger[0].record.reason, 'ORPHAN_REPAIR_FAILED')
    assert.equal(ledger[0].record.stream, 'lonely')
    assert.equal(ledger[0].record.branch, 'agents/lonely')
    assert.ok(
      silent
        .silentFailureLines({ ...emptySilent(), dispatchRejections: ledger })
        .some((l: string) => l.includes('lonely:ORPHAN_REPAIR_FAILED')),
    )

    spawnFails = false
    const out = run()
    assert.equal(out.length, 1, 'the next sweep retries')
    assert.equal(out[0].pid, 4242)
    e = q.readQueue(file).entries[0]
    assert.equal(e.orphanRepairSha, sha, 'promoted after the confirmed spawn')
    assert.equal(e.orphanRepairPendingSha, undefined)
    assert.deepEqual(run(), [], 'one dispatch per (branch, sha)')
  })
})

function emptySilent() {
  return {
    dispatchRejections: [],
    dispatchRejectionsMalformed: 0,
    unownedFailed: [],
    unpushedMain: [],
    postMergeReviewGaps: [],
    postMergeLedgerMalformed: 0,
    postMergeReviewBlind: null,
    strayConsumers: [],
    jobDoneHookFailures: [],
    jobDoneHookFailuresMalformed: 0,
    silentFailureCount: 0,
  }
}
