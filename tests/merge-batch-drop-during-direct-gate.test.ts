/**
 * Direct `merge-batch.mjs <branch> --pin <branch>=<sha>` runs (not a rolling-train cycle) re-read the merge-train
 * queue before publishing, so an operator drop / hold issued WHILE the gate runs never lands:
 *   (a) red fix-forward (`defaultRedFixForwardDeps` -> `runWaivingMergeBatch --train-queue <queue>`): the emergency
 *       ticket dropped mid-gate is not published (PUBLISH_SKIPPED_DROPPED) and the waived main-red.lock stays;
 *       held mid-gate it is not published either, and is `queued` again under its hold, not failed;
 *   (b) operator fast lane (`defaultFastLaneDeps` -> `merge-batch --admission-queue <queue>`): a hold set mid-gate
 *       (after fastLaneSkip already passed) is re-checked before the publish: nothing lands, the ticket stays queued;
 *   (c) clean twins: no drop / hold -> both land (the fix-forward clears its lock).
 * Hermetic: temp git repo, real merge-batch.mjs children whose gate command (KOVO_MERGE_BATCH_GATE_CMD) is a node
 * script that applies the operator verb to the fixture queue and exits 0 (no network, no pool, no LLM).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { test, type TestContext } from 'node:test'
import { readRedLock, stampRedLock } from '../scripts/lib/main-red-lock-ownership.mts'
import { enqueueBranch, queuePath, readQueue } from '../scripts/lib/merge-train-queue-store.mts'
import {
  attemptRedFixForward,
  defaultRedFixForwardDeps,
} from '../scripts/lib/merge-train-red-fix-forward.mts'
import { defaultFastLaneDeps, runFastLane } from '../scripts/lib/merge-train-stall.mts'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'

const QUEUE_LIB = pathToFileURL(
  join(import.meta.dirname, '..', 'scripts', 'lib', 'merge-train-queue-store.mts'),
).href
const ENV_KEYS = [
  'KOVO_STATE_DIR',
  'KOVO_GATE_STATE_DIR',
  'KOVO_TMPDIR',
  'KOVO_POOL_LEASES_PATH',
  'KOVO_MERGE_BATCH_GATE_CMD',
  'KOVO_MERGE_NO_PUSH',
  'KOVO_NO_OPUS_REVIEW',
  'GIT_CONFIG_GLOBAL',
  'GIT_CONFIG_NOSYSTEM',
  'GIT_AUTHOR_NAME',
  'GIT_AUTHOR_EMAIL',
  'GIT_COMMITTER_NAME',
  'GIT_COMMITTER_EMAIL',
]
/** Hermetic git identity (the fast lane's merge-batch child inherits process.env). */
const GIT_ID = {
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@t',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@t',
}

/** `verb`: the operator action the gate command applies to `branch` mid-gate (`none`: a plain passing gate). */
function fixture(t: TestContext, verb: 'drop' | 'hold' | 'none', branchName: string) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-drop-direct-gate-'))
  const repo = join(root, 'repo')
  const state = join(root, 'state')
  mkdirSync(repo)
  seedThisHostTrainRecord(state)
  const saved = Object.fromEntries(ENV_KEYS.map(k => [k, process.env[k]]))
  t.after(() => {
    for (const [k, v] of Object.entries(saved))
      if (v === undefined) delete process.env[k]
      else process.env[k] = v
    rmSync(root, { recursive: true, force: true })
  })
  const file = join(state, 'merge-train-queue.json')
  const act = join(root, 'gate-act.mjs')
  writeFileSync(
    act,
    `const q = await import(${JSON.stringify(QUEUE_LIB)})\n` +
      `const [verb, branch, file] = process.argv.slice(2)\n` +
      `if (verb === 'drop') q.dropBranch(branch, 'operator drop mid-gate', file)\n` +
      `if (verb === 'hold') q.setHold(branch, 'agents/other', 'operator hold mid-gate', file)\n`,
  )
  Object.assign(process.env, {
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    KOVO_TMPDIR: join(root, 'tmp'),
    KOVO_POOL_LEASES_PATH: join(root, 'pool-leases.json'),
    KOVO_MERGE_BATCH_GATE_CMD: `node ${JSON.stringify(act)} ${verb} ${branchName} ${JSON.stringify(file)}`,
    KOVO_MERGE_NO_PUSH: '1',
    KOVO_NO_OPUS_REVIEW: '1',
  })
  assert.equal(queuePath(process.env), file)
  Object.assign(process.env, GIT_ID)
  const env: NodeJS.ProcessEnv = { ...process.env }
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, env, encoding: 'utf8' })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'base.txt'), 'base\n')
  git('add', '.')
  git('commit', '-q', '-m', 'base')
  git('checkout', '-q', '-b', branchName, 'main')
  writeFileSync(join(repo, 'change.md'), `${branchName}\n`)
  git('add', '.')
  git('commit', '-q', '-m', branchName)
  const sha = git('rev-parse', 'HEAD')
  git('checkout', '-q', 'main')
  return { repo, state, file, env, git, sha, lockFile: join(state, 'main-red.lock') }
}

type F = ReturnType<typeof fixture>
const ticketOf = (f: F, branch: string) => readQueue(f.file).entries.find(e => e.branch === branch)

async function fixForward(f: F) {
  const red = f.git('rev-parse', 'main') // the lock's stamp is its verdict on main's current head
  const body = `source=merge_batch_main_red\nsha=${red}\nfailed_tests=tests/x.test.ts\n`
  assert.equal(stampRedLock(f.lockFile, body, 'create').outcome, 'created')
  const token = readRedLock(f.lockFile)!.token
  enqueueBranch(
    { branch: 'agents/fix-a', sha: f.sha, priority: 'critical', nonKernel: true },
    { file: f.file },
  )
  const lines: string[] = []
  const d = defaultRedFixForwardDeps(
    { repo: f.repo, base: 'main', remoteGate: 'local', push: false },
    {
      lockFile: f.lockFile,
      stateDir: f.state,
      queueFile: f.file,
      env: f.env,
      acquireLock: () => ({ release() {} }),
      log: l => lines.push(l),
      abortSignal: new AbortController().signal,
    },
  )
  const mainBefore = f.git('rev-parse', 'main')
  const r = await attemptRedFixForward(d)
  assert.equal(r.kind, 'attempted', lines.join('\n'))
  return { r, token, mainBefore, lines }
}

test('(a) a fix-forward ticket dropped mid-gate is not published and the red lock stays', async t => {
  const f = fixture(t, 'drop', 'agents/fix-a')
  const { r, token, mainBefore, lines } = await fixForward(f)
  const ctx = lines.join('\n')
  assert.equal(r.kind === 'attempted' && r.record.status, 'DROPPED', ctx)
  assert.equal(f.git('rev-parse', 'main'), mainBefore, 'the dropped ticket never landed')
  assert.equal(readRedLock(f.lockFile)?.token, token, 'no landing: the waived lock stays')
  assert.equal(ticketOf(f, 'agents/fix-a')?.state, 'superseded')
})

test('(a) a fix-forward ticket held mid-gate is not published and goes back to the queue', async t => {
  const f = fixture(t, 'hold', 'agents/fix-a')
  const { r, token, mainBefore, lines } = await fixForward(f)
  assert.equal(r.kind === 'attempted' && r.record.outcome, 'requeued', lines.join('\n'))
  assert.equal(f.git('rev-parse', 'main'), mainBefore, 'the held ticket never landed')
  assert.equal(readRedLock(f.lockFile)?.token, token, 'no landing: the waived lock stays')
  const e = ticketOf(f, 'agents/fix-a')
  assert.deepEqual([e?.state, e?.attempts, e?.failure], ['queued', 0, null])
})

test('(c) clean twin: an undropped fix-forward lands and clears its lock', async t => {
  const f = fixture(t, 'none', 'agents/fix-a')
  const { r, lines } = await fixForward(f)
  assert.equal(r.kind === 'attempted' && r.record.outcome, 'landed', lines.join('\n'))
  assert.equal(f.git('rev-parse', 'main'), f.sha)
  assert.equal(existsSync(f.lockFile), false)
})

async function fastLane(f: F) {
  enqueueBranch({ branch: 'agents/docs-a', sha: f.sha, nonKernel: true }, { file: f.file })
  const logs: string[] = []
  const real = defaultFastLaneDeps(
    { repo: f.repo, base: 'main', remoteGate: 'local', push: false },
    {
      lockPath: join(f.state, 'merge-queue.lock'),
      redLock: f.lockFile,
      stateDir: f.state,
      log: l => logs.push(l),
      persist: () => {},
    },
  )
  const mainBefore = f.git('rev-parse', 'main')
  const code = await runFastLane(['agents/docs-a'], {
    ...real,
    acquireLock: () => ({ release() {} }),
    onBase: () => null,
  })
  return { code, mainBefore, logs }
}

test('(b) a fast-lane branch held mid-gate does not land; its ticket stays queued', async t => {
  const f = fixture(t, 'hold', 'agents/docs-a')
  const { code, mainBefore, logs } = await fastLane(f)
  const ctx = logs.join('\n')
  assert.equal(code, 1, ctx)
  assert.ok(
    logs.some(l => /FAST_LANE branch=agents\/docs-a status=DROPPED /.test(l)),
    ctx,
  )
  assert.equal(f.git('rev-parse', 'main'), mainBefore, 'the held branch never landed')
  assert.equal(ticketOf(f, 'agents/docs-a')?.state, 'queued')
})

test('(c) clean twin: an unheld fast-lane branch lands and settles its ticket', async t => {
  const f = fixture(t, 'none', 'agents/docs-a')
  const { code, logs } = await fastLane(f)
  assert.equal(code, 0, logs.join('\n'))
  assert.equal(f.git('rev-parse', 'main'), f.sha)
  assert.equal(ticketOf(f, 'agents/docs-a')?.state, 'landed')
})
