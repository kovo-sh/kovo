/**
 * createDagMergeTrain `enqueue` (kovo-dispatch executePlan.settle and the repair / red-main `remerge` both land
 * through it): a queue flock that stays busy past withQueue's wait (a holder frozen mid-mutation) is a transient
 * `busy` attempt, retried on the landing wait's poll cadence within its lock budget, never a final node failure that
 * DAG_SKIPs every dependent and writes no ticket; only a spent budget settles (LOCK_TIMEOUT). Real child process with
 * a PATH `flock` shim that reports busy (exit 75), < 5s.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'

const MOD = pathToFileURL(
  join(import.meta.dirname, '..', 'scripts', 'lib', 'merge-train-queue.mjs'),
).href
const FLOCK = execFileSync('sh', ['-c', 'command -v flock'], { encoding: 'utf8' }).trim()
const BRANCH = 'agents/busy-x'

/** `busyCalls` flock calls report busy, then the real flock(1) runs. */
function setup(t: TestContext, busyCalls: number) {
  const dir = mkdtempSync(join(tmpdir(), 'enqueue-lock-busy-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repo = join(dir, 'repo')
  const git = (...a: string[]) => execFileSync('git', ['-C', repo, ...a], { encoding: 'utf8' })
  mkdirSync(repo)
  git('init', '-q', '-b', 'main')
  git('-c', 'user.email=t@t', '-c', 'user.name=t', 'commit', '-q', '--allow-empty', '-m', 'base')
  git('branch', BRANCH)
  const bin = join(dir, 'bin')
  mkdirSync(bin)
  const count = join(dir, 'flock-calls')
  writeFileSync(
    join(bin, 'flock'),
    `#!/bin/sh\necho x >> ${count}\n[ "$(wc -l < ${count})" -le ${busyCalls} ] && exit 75\nexec ${FLOCK} "$@"\n`,
    { mode: 0o755 },
  )
  const state = join(dir, 'state')
  const run = (lockTimeoutMs: number) => {
    const src = `
      const { createDagMergeTrain } = await import(${JSON.stringify(MOD)})
      const say = line => {
        process.stderr.write(line + '\\n')
        if (line.includes('MERGE_ENQUEUED')) { console.log('ENQUEUED'); process.exit(0) }
      }
      const train = createDagMergeTrain({ repo: ${JSON.stringify(repo)}, env: process.env, say,
        lockTimeoutMs: ${lockTimeoutMs}, lockPollMs: 10 })
      const m = await train.enqueue(${JSON.stringify(BRANCH)}, { stream: 'busy-x' })
      console.log(m.status)`
    return spawnSync(process.execPath, ['--input-type=module', '-e', src], {
      cwd: repo,
      encoding: 'utf8',
      timeout: 4_000,
      env: {
        ...process.env,
        PATH: `${bin}:${process.env.PATH}`,
        KOVO_STATE_DIR: seedThisHostTrainRecord(state),
      },
    })
  }
  const ticket = () => {
    const file = join(state, 'merge-train-queue.json')
    if (!existsSync(file)) return undefined
    const q = JSON.parse(readFileSync(file, 'utf8')) as {
      entries: { branch: string; state: string }[]
    }
    return q.entries.find(e => e.branch === BRANCH)
  }
  return { run, ticket }
}

test('a busy queue flock at enqueue is retried, and the ticket is written once the lock frees', t => {
  const f = setup(t, 2)
  const r = f.run(60_000)
  assert.equal(r.stdout.trim(), 'ENQUEUED', r.stderr)
  assert.equal((r.stderr.match(/MERGE_QUEUE_LOCK_BUSY job=busy-x/g) ?? []).length, 2)
  assert.equal(f.ticket()?.state, 'queued')
})

test('a queue flock busy past the lock budget settles LOCK_TIMEOUT, never a thrown node failure', t => {
  const f = setup(t, 1_000)
  const r = f.run(0)
  assert.equal(r.status, 0, r.stderr)
  assert.equal(r.stdout.trim(), 'LOCK_TIMEOUT', r.stderr)
  assert.equal(f.ticket(), undefined)
})
