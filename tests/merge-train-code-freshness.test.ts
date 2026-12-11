import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { cpSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  CONSUMER_CODE_STALE_EXIT,
  createCodeFreshness,
  gitBlobId,
  mergeTrainCodeFingerprint,
  mergeTrainCodePaths,
} from '../scripts/lib/merge-train-code-freshness.mts'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
// Partial .d.mts: load the consumer surface untyped, like the other merge-train suites.
const q = await import(pathToFileURL(join(ROOT, 'scripts/lib/merge-train-queue.mjs')).href)

function tmp(t: { after(fn: () => void): void }, prefix: string) {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** drainRollingTrain harness: injected fingerprint reader, cycle runner and lock that records holds. */
function harness(
  t: { after(fn: () => void): void },
  fingerprints: string[],
  cyclesWithWork: number,
) {
  const dir = tmp(t, 'mt-fresh-')
  const logs: string[] = []
  let reads = 0
  const read = () => fingerprints[Math.min(reads++, fingerprints.length - 1)]!
  const lock = { held: 0, acquired: 0 }
  let ran = 0
  const deps = {
    file: join(dir, 'q.json'),
    lockPath: join(dir, 'l'),
    redLock: join(dir, 'main-red.lock'),
    stopped: () => false,
    coalesce: async () => null,
    sweepOrphans: async () => {},
    codeFreshness: createCodeFreshness(read, m => logs.push(m)),
    acquireLock: () => {
      lock.held += 1
      lock.acquired += 1
      return { release: () => (lock.held -= 1) }
    },
    runCycle: async () => {
      assert.equal(lock.held, 1, 'cycles run under the consumer flock')
      ran += 1
      return ran <= cyclesWithWork
        ? { dequeued: 1, merged: [`b${ran}`], queue: { settled: { failed: [] } } }
        : { dequeued: 0 }
    },
  }
  return { deps, logs, lock, ran: () => ran }
}

describe('merge-train consumer code freshness', () => {
  test('fingerprint covers the merge-train code set and matches git blob ids', () => {
    const paths = mergeTrainCodePaths()
    for (const p of [
      'scripts/merge-batch.mjs',
      'scripts/pool-scheduler.mjs',
      'scripts/merge-queue-daemon.mjs',
      'scripts/lib/merge-train-queue.mjs',
      'scripts/lib/merge-train-speculative.mts',
      'scripts/lib/pool-leases.mjs',
      'scripts/lib/post-merge-p0-dispatch.mts',
      'scripts/lib/post-merge-review.mts',
    ])
      assert.ok(paths.includes(p), p)
    assert.ok(paths.every(p => /\.m[jt]s$/.test(p)))
    const rel = 'scripts/merge-batch.mjs'
    const viaGit = spawnSync('git', ['hash-object', rel], { cwd: ROOT, encoding: 'utf8' })
    assert.equal(gitBlobId(readFileSync(join(ROOT, rel))), viaGit.stdout.trim())
    assert.match(mergeTrainCodeFingerprint(), /^[0-9a-f]{40}$/)
  })

  test('unchanged code keeps cycling until the queue drains', async t => {
    const h = harness(t, ['aaaa'], 3)
    const r = await q.drainRollingTrain({ base: 'main' }, h.deps)
    assert.equal(r.status, 'DRAINED')
    assert.equal(r.cycles.length, 3)
    assert.equal(h.ran(), 4)
    assert.deepEqual(h.logs, [])
  })

  test('code changed after a cycle: stop before the next claim, flock released', async t => {
    // baseline read, check before cycle 1 (same), check before cycle 2 (changed)
    const h = harness(t, ['a'.repeat(40), 'a'.repeat(40), 'b'.repeat(40)], 5)
    const r = await q.drainRollingTrain({ base: 'main' }, h.deps)
    assert.equal(r.status, 'CODE_STALE')
    assert.equal(r.cycles.length, 1, 'the settled cycle is reported, no further claim made')
    assert.equal(h.ran(), 1)
    assert.equal(h.lock.acquired, 1)
    assert.equal(h.lock.held, 0, 'consumer flock released')
    assert.deepEqual(r.codeStale, { old: 'a'.repeat(12), new: 'b'.repeat(12) })
    assert.deepEqual(h.logs, [`CONSUMER_CODE_STALE old=${'a'.repeat(12)} new=${'b'.repeat(12)}`])
  })

  test('--once / --drain sweeps exit 0 on CODE_STALE, leaving tickets for the next consumer', async t => {
    for (const mode of ['once', 'drain']) {
      const h = harness(t, ['a'.repeat(40), 'b'.repeat(40)], 5)
      const rc = await q.runRollingTrain({ mode, push: false, json: true, interval: 60 }, h.deps)
      assert.equal(rc, 0, mode)
      assert.equal(h.ran(), 0, mode)
    }
  })

  test('an unreadable tree counts as stale (fail closed)', () => {
    let n = 0
    const logs: string[] = []
    const f = createCodeFreshness(
      () => {
        if (n++ > 0) throw new Error('ENOENT')
        return 'c'.repeat(40)
      },
      m => logs.push(m),
    )
    assert.deepEqual(f.check(), { stale: true, old: 'c'.repeat(12), new: 'unreadable' })
    assert.match(logs.join('\n'), /CONSUMER_CODE_STALE old=c{12} new=unreadable/)
  })

  test(
    '--daemon exits 75 on stale merge-train code after a real cycle',
    { timeout: 4500 },
    async t => {
      // Run the real daemon from a copied scripts/ tree whose gate edits merge-train code mid-cycle.
      const root = tmp(t, 'mt-fresh-proc-')
      cpSync(join(ROOT, 'scripts'), join(root, 'scripts'), { recursive: true })
      for (const link of ['node_modules', 'src', 'package.json'])
        symlinkSync(join(ROOT, link), join(root, link))
      const repo = join(root, 'repo')
      const env = Object.fromEntries(
        Object.entries(process.env).filter(([k]) => !/^(?:_?KOVO_|GIT_|NODE_TEST_CONTEXT)/.test(k)),
      )
      const git = (...args: string[]) =>
        execFileSync('git', ['-c', 'user.name=f', '-c', 'user.email=f@example.com', ...args], {
          cwd: repo,
          env,
          encoding: 'utf8',
        }).trim()
      execFileSync('git', ['init', '-q', '-b', 'main', repo])
      writeFileSync(join(repo, 'a.txt'), 'a\n')
      git('add', '-A')
      git('commit', '-qm', 'base')
      git('checkout', '-qb', 'agents/one')
      writeFileSync(join(repo, 'b.txt'), 'b\n')
      git('add', '-A')
      git('commit', '-qm', 'one')
      git('switch', '-q', 'main')
      const touched = join(root, 'scripts/lib/merge-train-stall.mts')
      const gate = join(root, 'gate.sh')
      writeFileSync(
        gate,
        `#!/usr/bin/env bash\necho '// fix landed' >> ${JSON.stringify(touched)}\n`,
      )
      const state = join(root, 'state')
      const daemonEnv = {
        ...env,
        KOVO_GATE_STATE_DIR: state,
        KOVO_STATE_DIR: state,
        KOVO_TMPDIR: join(root, 'tmp'),
        KOVO_POOL_LEASES_PATH: join(root, 'pool-leases.json'),
        KOVO_GATE_CACHE_BYPASS: '1',
        KOVO_MERGE_AUTO_PUSH: '0',
        KOVO_MERGE_AUTO_SYNC_FARM: '0',
        KOVO_MERGE_BATCH_GATE_CMD: `bash ${JSON.stringify(gate)}`,
        KOVO_MERGE_REMOTE_GATE: 'local',
        KOVO_MERGE_COALESCE_MS: '0',
        KOVO_NO_OPUS_REVIEW: '1',
      }
      const queueScript = join(root, 'scripts/lib/merge-train-queue.mjs')
      execFileSync(
        process.execPath,
        [
          queueScript,
          'enqueue',
          '--branch',
          'agents/one',
          '--skip-preflight-review',
          '--skip-check',
        ],
        { cwd: repo, env: daemonEnv },
      )
      // The daemon exits on its own after the first settled cycle; the timeout bounds a regression.
      const run = spawnSync(
        process.execPath,
        [join(root, 'scripts/merge-queue-daemon.mjs'), '--daemon'],
        {
          cwd: repo,
          env: daemonEnv,
          encoding: 'utf8',
          timeout: 4000,
          killSignal: 'SIGKILL',
        },
      )
      const { status: code, stderr } = run
      assert.equal(code, CONSUMER_CODE_STALE_EXIT, stderr)
      assert.match(stderr, /CONSUMER_CODE_STALE old=[0-9a-f]{12} new=[0-9a-f]{12}/)
      const tickets = q.readQueue(join(state, 'merge-train-queue.json')).entries
      assert.deepEqual(
        tickets.map((e: { state: string }) => e.state),
        ['landed'],
        'the cycle settled before the stale exit',
      )
      // The consumer flock is free again: a fresh consumer can take it immediately.
      const lock = q.acquireQueueLock(join(state, 'merge-queue.lock'), 0)
      assert.ok(lock, 'consumer flock released')
      lock.release()
    },
  )
})
