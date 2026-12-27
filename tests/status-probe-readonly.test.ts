/**
 * "Is it held?" never takes the lock (QA d69101ac3): the real `merge-queue-daemon.mjs --status` reports the consumer
 * queue lock and a failed stream's repair claim as held through the read-only `/proc/locks` probe (`flockHeld`), and
 * the holder keeps both: no `.owner` rewrite or unlink, and the flocks stay held. The negative control releases the
 * claim: the failed ticket then reads as unowned. Hermetic: tmp git repo + state dir, real flock(1), no network.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import ts from 'typescript-v6'
import { acquireRepairClaim, repairClaimPath } from '../scripts/lib/kovo-dispatch-repair-claim.mts'
import { invariant } from '../scripts/static-invariants/no-lock-acquire-as-probe.mts'

const { acquireQueueLock } = (await import('../scripts/lib/merge-train-queue-store.mts')) as {
  acquireQueueLock(p: string, w: number): { release(): void } | null
}

const DAEMON = fileURLToPath(new URL('../scripts/merge-queue-daemon.mjs', import.meta.url))
const STREAM = 'status-probe-stream'

interface Status {
  queueLockHeld: boolean
  queueLockOwner: string | null
  unownedFailed: { stream: string }[]
}

/** Exit 75 = another process holds the flock (the holder kept it). */
const heldElsewhere = (path: string): boolean =>
  spawnSync('flock', ['-n', '-E', '75', path, 'true']).status === 75

test('--status reports the consumer lock and a repair claim held, and the holder keeps both', t => {
  const dir = mkdtempSync(join(tmpdir(), 'status-probe-readonly-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repo = join(dir, 'repo')
  const state = join(dir, 'state')
  mkdirSync(repo)
  mkdirSync(state)
  // flock(1) shim on the status child's PATH: logs every lock attempt (the probe must make none, held or free).
  const realFlock = spawnSync('sh', ['-c', 'command -v flock'], { encoding: 'utf8' }).stdout.trim()
  const shimDir = join(dir, 'bin')
  const shimLog = join(dir, 'flock.log')
  mkdirSync(shimDir)
  writeFileSync(
    join(shimDir, 'flock'),
    `#!/bin/sh\necho "$*" >> '${shimLog}'\nexec '${realFlock}' "$@"\n`,
  )
  chmodSync(join(shimDir, 'flock'), 0o755)
  const flockCalls = () => (existsSync(shimLog) ? readFileSync(shimLog, 'utf8').trim() : '')
  const env: NodeJS.ProcessEnv = {
    ...Object.fromEntries(
      Object.entries(process.env).filter(([k]) => !/^(?:_?KOVO_|GIT_)/.test(k)),
    ),
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    KOVO_TMPDIR: join(dir, 'tmp'),
    KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
  }
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, env, encoding: 'utf8' })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  git('init', '-q', '-b', 'main')
  git('-c', 'user.name=t', '-c', 'user.email=t@t', 'commit', '-q', '--allow-empty', '-m', 'base')
  const sha = git('rev-parse', 'HEAD')
  const updatedAt = new Date().toISOString()
  writeFileSync(
    join(state, 'merge-train-queue.json'),
    JSON.stringify({
      schema: 'kovo.merge-train-queue/v1',
      updatedAt,
      entries: [
        {
          branch: `agents/${STREAM}`,
          stream: STREAM,
          sha,
          state: 'failed',
          status: 'gate_failed',
          updatedAt,
        },
      ],
    }),
  )
  const status = (): Status => {
    const r = spawnSync(process.execPath, [DAEMON, '--status', '--json', '--repo', repo], {
      cwd: repo,
      env: { ...env, PATH: `${shimDir}:${env.PATH ?? ''}` },
      encoding: 'utf8',
    })
    assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
    return JSON.parse(r.stdout.trim().split('\n').at(-1) ?? '') as Status
  }

  const queueLock = join(state, 'merge-queue.lock')
  const claimPath = repairClaimPath(STREAM, env)
  const consumer = acquireQueueLock(queueLock, 0)
  assert.ok(consumer, 'the holder takes the consumer lock')
  const claim = acquireRepairClaim(STREAM, { env })
  assert.ok(claim, 'the holder takes the repair claim')
  try {
    const queueOwner = readFileSync(`${queueLock}.owner`, 'utf8')
    const claimOwner = readFileSync(`${claimPath}.owner`, 'utf8')
    const claimHolder = readFileSync(`${claimPath}.holder`, 'utf8')

    const s = status()
    assert.equal(s.queueLockHeld, true, 'consumer lock reported held')
    assert.match(s.queueLockOwner ?? '', new RegExp(`^pid=${process.pid}$`, 'm'))
    assert.doesNotMatch(s.queueLockOwner ?? '', /nonce=/, 'the hand-off nonce is never published')
    assert.deepEqual(s.unownedFailed, [], 'the held repair claim owns the failed ticket')
    assert.equal(flockCalls(), '', 'status never attempts the consumer lock or the claim flock')

    assert.equal(
      readFileSync(`${queueLock}.owner`, 'utf8'),
      queueOwner,
      'consumer .owner untouched',
    )
    assert.equal(readFileSync(`${claimPath}.owner`, 'utf8'), claimOwner, 'claim .owner untouched')
    assert.equal(
      readFileSync(`${claimPath}.holder`, 'utf8'),
      claimHolder,
      'claim .holder untouched',
    )
    assert.ok(heldElsewhere(queueLock), 'the holder still holds the consumer lock')
    assert.ok(heldElsewhere(claimPath), 'the holder still holds the repair claim')

    // Negative control: a released claim leaves the failed ticket unowned; status still never takes either lock.
    claim.release()
    consumer.release()
    const free = status()
    assert.equal(free.queueLockHeld, false)
    assert.deepEqual(
      free.unownedFailed.map(u => u.stream),
      [STREAM],
    )
    assert.equal(flockCalls(), '', 'a free lock is probed, never taken and released')
    assert.equal(existsSync(`${queueLock}.owner`), false, 'status never writes a consumer .owner')
    assert.equal(existsSync(`${claimPath}.owner`), false, 'status never writes a claim .owner')
  } finally {
    claim.release()
    consumer.release()
  }
})

test('no-lock-acquire-as-probe: the violating fixture fails, the clean fixture passes', () => {
  const run = (files: Readonly<Record<string, string>>) =>
    invariant.check({
      files: () => Object.keys(files),
      read: (rel: string) => files[rel] ?? '',
      sourceFile: (rel: string) =>
        ts.createSourceFile(rel, files[rel] ?? '', ts.ScriptTarget.Latest, true),
    } as never)
  assert.equal(run(invariant.fixtures.violating).length, 2)
  assert.deepEqual(run(invariant.fixtures.clean), [])
})
