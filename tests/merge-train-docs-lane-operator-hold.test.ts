/**
 * Proof (P1 candidate `hold-drop-bypass`): a docs-only enqueue auto-launches the operator fast lane
 * (merge-batch-docs-lane.mts `launchDocsLane` -> merge-train-stall.mts `runFastLane`). Operator holds and drops live
 * in the queue file (merge-train-operator.mts), but only `dequeueReadyBatch` consults them. The fast lane, built from
 * its PRODUCTION deps (`defaultFastLaneDeps`: real queue file, real settle CAS), must never start a merge-batch for:
 *   1. a branch with an active `hold --until-landed <other>` whose target has not landed;
 *   2. a branch an operator dropped while the fast lane waited out a busy consumer flock.
 * Only the git/merge probes are stubbed (no merge-batch child, no real flock): the spy records any landing attempt.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import {
  dropBranch,
  enqueueBranch,
  queuePath,
  readQueue,
  setHold,
} from '../scripts/lib/merge-train-queue-store.mts'
import { activeHold } from '../scripts/lib/merge-train-operator.mts'
import {
  defaultFastLaneDeps,
  type FastLaneDeps,
  runFastLane,
} from '../scripts/lib/merge-train-stall.mts'

const HELD = 'agents/x'
const TARGET = 'agents/y'
const SHA = 'b'.repeat(40)

function fixture(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'docs-lane-hold-'))
  const state = join(dir, 'state')
  const repo = join(dir, 'repo')
  mkdirSync(state)
  mkdirSync(repo)
  const saved = { state: process.env.KOVO_STATE_DIR, gate: process.env.KOVO_GATE_STATE_DIR }
  // defaultFastLaneDeps settles through queuePath(process.env): point it at this fixture's queue.
  process.env.KOVO_STATE_DIR = state
  process.env.KOVO_GATE_STATE_DIR = state
  t.after(() => {
    for (const [k, v] of [
      ['KOVO_STATE_DIR', saved.state],
      ['KOVO_GATE_STATE_DIR', saved.gate],
    ] as const)
      if (v === undefined) delete process.env[k]
      else process.env[k] = v
    rmSync(dir, { recursive: true, force: true })
  })
  assert.equal(spawnSync('git', ['init', '-q', '-b', 'main', repo]).status, 0)
  const file = queuePath(process.env)
  assert.equal(file, join(state, 'merge-train-queue.json'))
  return { state, repo, file }
}

/** Production fast-lane deps over the fixture queue; only lock / git / merge-batch probes are stubbed. */
function fastLane(f: ReturnType<typeof fixture>, over: Partial<FastLaneDeps>) {
  const landed: string[] = []
  const logs: string[] = []
  const real = defaultFastLaneDeps(
    { repo: f.repo, base: 'main', remoteGate: 'local', push: false },
    {
      lockPath: join(f.state, 'merge-queue.lock'),
      redLock: join(f.state, 'main-red.lock'),
      stateDir: f.state,
      log: l => logs.push(l),
      persist: () => {},
    },
  )
  const deps: FastLaneDeps = {
    ...real,
    acquireLock: () => ({ release: () => {} }),
    lockOwnerPid: () => null,
    announceWait: () => {},
    endWait: () => {},
    redLocked: () => false,
    onBase: () => null,
    branchHead: () => SHA,
    runMergeBatch: branch => (landed.push(branch), { status: 'MERGED', sha: 'c'.repeat(40) }),
    sleep: async () => {},
    ...over,
  }
  return { deps, landed, logs }
}

test('a docs-only fast lane never lands a branch held until another branch lands', async t => {
  const f = fixture(t)
  // Operator holds x behind y BEFORE x is enqueued (the hold-sweep contract), then x arrives as docs-only.
  setHold(HELD, TARGET, 'land y first', f.file)
  const r = enqueueBranch(
    { branch: HELD, sha: SHA, docsOnly: true, gateLane: 'scoped' },
    { file: f.file },
  )
  assert.equal(
    r.enqueued,
    true,
    'enqueue admits the held docs-only ticket (cli then launches the fast lane)',
  )
  assert.ok(activeHold(readQueue(f.file), HELD), 'the hold on x is active: y has not landed')

  const lane = fastLane(f, {})
  await runFastLane([HELD], lane.deps)
  assert.deepEqual(
    lane.landed,
    [],
    `fast lane started merge-batch for held ${HELD} before ${TARGET} landed\n${lane.logs.join('\n')}`,
  )
  const ticket = readQueue(f.file).entries.find(e => e.branch === HELD)
  assert.notEqual(ticket?.state, 'landed', 'the held ticket must not settle landed')
})

test('a branch dropped while the fast lane waits for the consumer flock is never landed', async t => {
  const f = fixture(t)
  enqueueBranch({ branch: HELD, sha: SHA, docsOnly: true, gateLane: 'scoped' }, { file: f.file })
  let probes = 0
  const lane = fastLane(f, {
    // First probe: a batch holds the flock. The operator drops x during the wait; the next probe takes the flock.
    acquireLock: () => (probes++ === 0 ? null : { release: () => {} }),
    sleep: async () => {
      dropBranch(HELD, 'superseded by agents/x-v2', f.file)
    },
  })
  await runFastLane([HELD], lane.deps)
  const ticket = readQueue(f.file).entries.find(e => e.branch === HELD)
  assert.equal(ticket?.status, 'DROPPED', 'the operator drop settled the ticket')
  assert.deepEqual(
    lane.landed,
    [],
    `fast lane started merge-batch for dropped ${HELD}\n${lane.logs.join('\n')}`,
  )
})
