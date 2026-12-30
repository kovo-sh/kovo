/**
 * A queued ticket is not claimed while a live `enqueue` of another head of its branch is at work
 * (merge-train-superseded-claim.mts `oneGateHold`; 2026-12-30: an old head was gated, and failed the tickets batched and
 * stacked with it, while its repair was in its pre-enqueue check). Hermetic: temp repo and queue dir. The enqueues are
 * the real CLI, parked in their first check by a `git` shim on PATH.
 */
import { test, type TestContext } from 'node:test'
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
import { delimiter, join } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'
import { bootIdentity } from '../scripts/lib/boot-safe-lock.mts'
import {
  enqueueBranch,
  queuePath,
  readQueue,
  whileEnqueueAtWork,
  withQueue,
} from '../scripts/lib/merge-train-queue-store.mts'
import { beginEnqueue } from '../scripts/lib/merge-train-superseded-claim.mts'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const CLI = fileURLToPath(new URL('../scripts/lib/merge-train-queue.mjs', import.meta.url))
const { claimableTickets, dequeueReadyBatch, fitsNextBatch } = await import(CLI)
const BRANCH = 'agents/repaired'
const OTHER = 'agents/other'
const OTHER_SHA = 'b'.repeat(40)

/** BRANCH has commits `old`, `mid` and `tip`; it is queued at `old`, beside OTHER. */
function fixture(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-enqueue-at-work-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const [repo, state, bin] = ['repo', 'state', 'bin'].map(d => join(root, d)) as [
    string,
    string,
    string,
  ]
  for (const d of [repo, state, bin]) mkdirSync(d)
  const env: Record<string, string | undefined> = {
    ...Object.fromEntries(
      Object.entries(process.env).filter(([k]) => !/^(?:_?KOVO_|GIT_)/.test(k)),
    ),
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_AUTHOR_NAME: 't',
    GIT_AUTHOR_EMAIL: 't@example.test',
    GIT_COMMITTER_NAME: 't',
    GIT_COMMITTER_EMAIL: 't@example.test',
    KOVO_STATE_DIR: seedThisHostTrainRecord(state),
    KOVO_GATE_STATE_DIR: state,
  }
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (m: string) => {
    git('commit', '-q', '--allow-empty', '-m', m)
    return git('rev-parse', 'HEAD')
  }
  git('init', '-q', '-b', 'main')
  commit('base')
  git('checkout', '-q', '-b', BRANCH)
  const [old, mid, tip] = [commit('old'), commit('mid'), commit('tip')]
  // The kernel-lane diff is the first check of an enqueue: it waits for `<sha>.go`, whose text is its exit code.
  const realGit = spawnSync('sh', ['-c', 'command -v git'], { encoding: 'utf8' }).stdout.trim()
  const shim = `#!/bin/sh
for a in "$@"; do case "$a" in *...*)
  at="${root}/\${a##*...}"
  echo "$PPID" > "$at.tmp" && mv "$at.tmp" "$at.up"
  while [ ! -s "$at.go" ]; do [ -d "${root}" ] || exit 1; sleep 0.02; done
  rc=$(cat "$at.go"); [ "$rc" = 0 ] || exit "$rc"
esac; done
exec "${realGit}" "$@"
`
  writeFileSync(join(bin, 'git'), shim)
  chmodSync(join(bin, 'git'), 0o755)
  const file = queuePath(env)
  enqueueBranch({ branch: BRANCH, sha: old, nonKernel: true }, { file, env })
  enqueueBranch({ branch: OTHER, sha: OTHER_SHA, nonKernel: true }, { file, env })

  /** The real `enqueue` of `sha`, returned once it is inside its first check. */
  const enqueue = async (sha: string) => {
    const args = [CLI, 'enqueue', '--repo', repo, '--branch', BRANCH, '--sha', sha, '--skip-check']
    const ended = spawnAsync(t, process.execPath, args, {
      cwd: repo,
      env: { ...env, PATH: `${bin}${delimiter}${env.PATH}` },
      signal: t.signal,
    })
    let early: string | null = null
    void ended.then(r => (early = r.stderr))
    const up = join(root, `${sha}.up`)
    while (!existsSync(up)) {
      assert.equal(early, null, 'the enqueue ended before its check')
      await delay(10, undefined, { signal: t.signal })
    }
    return { pid: Number(readFileSync(up, 'utf8')), ended }
  }
  type Enqueue = Awaited<ReturnType<typeof enqueue>>
  /** Let the check of `sha` go on (`rc` 0) or fail, and wait for the command's exit code. */
  const finish = async (child: Enqueue, sha: string, rc: number) => {
    writeFileSync(join(root, `${sha}.go`), String(rc))
    return (await child.ended).status
  }
  const claimable = () => (claimableTickets(file) as { branch: string }[]).map(e => e.branch).sort()
  return { file, env, old, mid, tip, enqueue, finish, claimable }
}

/** One claim: the claimed heads by branch, and the lines it logged. */
function claim(t: TestContext, f: { file: string; env: Record<string, string | undefined> }) {
  const lines: string[] = []
  const write = t.mock.method(process.stderr, 'write', (s: string) => (lines.push(s), true))
  try {
    const holdFacts = null
    const got = dequeueReadyBatch({ file: f.file, env: f.env, soloSlots: 16, holdFacts })
    const heads = got.map((e: { branch: string; sha: string }) => [e.branch, e.sha])
    return { heads: Object.fromEntries(heads), lines }
  } finally {
    write.mock.restore()
  }
}

test('while a newer head is being enqueued only the other tickets are claimed; taken, the new head is', async t => {
  const f = fixture(t)
  const child = await f.enqueue(f.tip)
  assert.deepEqual(f.claimable(), [OTHER])
  assert.equal(fitsNextBatch({ file: f.file, env: f.env, soloSlots: 16 }), true)
  const during = claim(t, f)
  assert.deepEqual(during.heads, { [OTHER]: OTHER_SHA })
  const held = during.lines.filter(l => l.includes('CLAIM_HELD'))
  const s = (sha: string) => sha.slice(0, 12)
  assert.deepEqual(held, [
    `merge-train-queue: CLAIM_HELD reason=newer_head_enqueue_at_work branch=${BRANCH} sha=${s(f.old)} ` +
      `new_sha=${s(f.tip)} pid=${child.pid} (left queued)\n`,
  ])
  assert.equal(await f.finish(child, f.tip, 0), 0)
  assert.equal(readQueue(f.file).enqueues, undefined)
  assert.deepEqual(claim(t, f).heads, { [BRANCH]: f.tip })
})

test('a refused enqueue gives the old ticket back to the next claim', async t => {
  const f = fixture(t)
  const child = await f.enqueue(f.tip)
  assert.deepEqual(f.claimable(), [OTHER])
  assert.notEqual(await f.finish(child, f.tip, 128), 0)
  assert.deepEqual(f.claimable(), [OTHER, BRANCH])
  assert.deepEqual(claim(t, f).heads, { [BRANCH]: f.old, [OTHER]: OTHER_SHA })
})

test('an enqueue that throws ends its hold too', async t => {
  const f = fixture(t)
  const boom = async () => {
    assert.deepEqual(f.claimable(), [OTHER])
    throw new Error('boom')
  }
  await assert.rejects(whileEnqueueAtWork({ branch: BRANCH, sha: f.tip }, boom, f.file), /boom/)
  assert.deepEqual(f.claimable(), [OTHER, BRANCH])
})

test('a killed enqueue, or one whose pid was reused, holds nothing', async t => {
  const f = fixture(t)
  const child = await f.enqueue(f.tip)
  assert.deepEqual(f.claimable(), [OTHER])
  process.kill(child.pid, 'SIGKILL')
  assert.equal((await child.ended).signal, 'SIGKILL')
  assert.equal(readQueue(f.file).enqueues?.length, 1, 'the killed process left its record')
  assert.deepEqual(f.claimable(), [OTHER, BRANCH])
  const live = bootIdentity(process.ppid)
  const owner = { ...live, pidStart: `${live.pidStart}1` }
  const since = new Date().toISOString()
  withQueue(f.file, q =>
    beginEnqueue(q, { branch: BRANCH, sha: f.mid, pid: process.ppid, owner, since }),
  )
  const after = claim(t, f)
  assert.deepEqual(after.heads, { [BRANCH]: f.old, [OTHER]: OTHER_SHA })
  assert.equal(after.lines.filter(l => l.includes('ENQUEUE_AT_WORK_ENDED')).length, 2)
  assert.equal(readQueue(f.file).enqueues, undefined)
})

test('an enqueue at the head of the ticket holds nothing, and a ticket in flight is not touched', async t => {
  const f = fixture(t)
  const same = await f.enqueue(f.old)
  assert.equal(readQueue(f.file).enqueues?.length, 1)
  assert.deepEqual(claim(t, f).heads, { [BRANCH]: f.old, [OTHER]: OTHER_SHA })
  const ticket = () => readQueue(f.file).entries.find(e => e.branch === BRANCH)
  const before = ticket()
  const newer = await f.enqueue(f.tip)
  const during = claim(t, f)
  assert.deepEqual(during.heads, {})
  assert.deepEqual(
    during.lines.filter(l => l.includes('CLAIM_HELD')),
    [],
  )
  assert.deepEqual(ticket(), before)
  await Promise.all([f.finish(same, f.old, 0), f.finish(newer, f.tip, 128)])
})

test('of two enqueues of one branch, each holds the ticket while it lives', async t => {
  const f = fixture(t)
  const [first, second] = await Promise.all([f.enqueue(f.mid), f.enqueue(f.tip)])
  assert.deepEqual(f.claimable(), [OTHER])
  assert.equal(await f.finish(first, f.mid, 0), 0) // taken: the ticket is at `mid`, `tip` still in its check
  assert.deepEqual(claim(t, f).heads, { [OTHER]: OTHER_SHA })
  assert.notEqual(await f.finish(second, f.tip, 128), 0)
  assert.deepEqual(claim(t, f).heads, { [BRANCH]: f.mid })
})

test('a dead claim whose branch is being enqueued at a newer head is not claimable either', async t => {
  const f = fixture(t)
  withQueue(f.file, q => {
    const e = q.entries.find(x => x.branch === BRANCH)!
    const owner = { ...bootIdentity(process.ppid), pidStart: '1' }
    Object.assign(e, {
      state: 'in_flight',
      claimedBy: process.ppid,
      claimOwner: owner,
      attempts: 1,
    })
  })
  assert.deepEqual(f.claimable(), [OTHER, BRANCH])
  const child = await f.enqueue(f.tip)
  assert.deepEqual(f.claimable(), [OTHER])
  assert.deepEqual(claim(t, f).heads, { [OTHER]: OTHER_SHA })
  await f.finish(child, f.tip, 128)
})
