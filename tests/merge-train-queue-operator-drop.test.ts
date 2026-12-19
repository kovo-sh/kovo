/**
 * Operator drop (scripts/lib/merge-train-queue.mjs `drop`): a superseded branch's non-landed tickets settle as
 * `superseded` / DROPPED, so the orphan sweep (failed tickets only) can never re-dispatch a repair for them.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const q = await import(pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-queue.mjs')).href)
const sweep = await import(
  pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-orphan-sweep.mts')).href
)

test('drop settles only the branch’s non-landed tickets and clears its hold', t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-mtq-drop-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const file = join(dir, 'queue.json')
  const old = '2026-12-13T00:00:00.000Z'
  const entry = (branch: string, state: string, status: string) => ({
    branch,
    sha: 'a'.repeat(40),
    stream: branch,
    state,
    status,
    updatedAt: old,
  })
  writeFileSync(
    file,
    JSON.stringify({
      schema: q.QUEUE_SCHEMA,
      updatedAt: null,
      entries: [
        entry('agents/r2', 'landed', 'LANDED'),
        entry('agents/r2', 'failed', 'CONFLICT_DEFERRED'),
        entry('agents/other', 'failed', 'GATE_FAILED'),
      ],
      holds: [{ branch: 'agents/r2', untilLanded: 'agents/x', reason: '', at: old }],
    }),
  )
  assert.equal(q.dropBranch('agents/r2', 'superseded by 00a3229a9', file), 1)
  const after = q.readQueue(file)
  assert.deepEqual(
    after.entries.map((e: { state: string; status: string }) => `${e.state}/${e.status}`),
    ['landed/LANDED', 'superseded/DROPPED', 'failed/GATE_FAILED'],
  )
  assert.deepEqual(after.holds, [])
  const cands = sweep.orphanCandidates(after, { intervalMs: 1, nowMs: Date.parse(old) + 3_600_000 })
  assert.deepEqual(
    cands.map((e: { branch: string }) => e.branch),
    ['agents/other'],
  )
  assert.equal(q.dropBranch('agents/missing', 'x', file), 0)
})

test('settle is a CAS: a dropped in-flight claim is never landed or released back, and the skip is logged', t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-mtq-drop-cas-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const file = join(dir, 'queue.json')
  const sha = 'd'.repeat(40)
  q.enqueueBranch({ branch: 'agents/z', sha }, { file })
  const claimed = q.dequeueReadyBatch({ file, soloSlots: 4 })
  assert.equal(q.dropBranch('agents/z', 'superseded', file), 1)
  const logs: string[] = []
  const write = process.stderr.write
  process.stderr.write = ((s: string) => (logs.push(String(s)), true)) as typeof write
  try {
    assert.equal(q.markLanded('agents/z', sha, { file, landedSha: 'e'.repeat(40) }), false)
    q.releaseClaims(claimed, { file })
  } finally {
    process.stderr.write = write
  }
  const e = q.readQueue(file).entries[0]
  assert.equal(`${e.state}/${e.status}`, 'superseded/DROPPED')
  assert.equal(q.dequeueReadyBatch({ file, soloSlots: 4 }).length, 0)
  assert.equal(
    logs.filter(l => /SETTLE_SKIPPED branch=agents\/z state=superseded/.test(l)).length,
    2,
  )
})

test('hold / status / release / drop CLI verbs run end to end on the real queue script (pmr-0677f79e4ab2)', t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-mtq-operator-cli-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const env = {
    ...process.env,
    KOVO_STATE_DIR: seedThisHostTrainRecord(dir),
    KOVO_GATE_STATE_DIR: dir,
  }
  const run = (...args: string[]) =>
    spawnSync(process.execPath, [join(ROOT, 'scripts', 'lib', 'merge-train-queue.mjs'), ...args], {
      env,
      encoding: 'utf8',
      timeout: 10_000,
    })
  const at = new Date().toISOString()
  const queued = (branch: string) => ({
    branch,
    sha: 'b'.repeat(40),
    stream: branch,
    state: 'queued',
    enqueuedAt: at,
  })
  writeFileSync(
    join(dir, 'merge-train-queue.json'),
    JSON.stringify({
      schema: q.QUEUE_SCHEMA,
      updatedAt: null,
      entries: [queued('agents/held'), queued('agents/t')],
    }),
  )
  const hold = run(
    'hold',
    '--branch',
    'agents/held',
    '--until-landed',
    'agents/t',
    '--reason',
    'race fix first',
  )
  assert.equal(hold.status, 0, hold.stderr)
  assert.match(
    hold.stderr,
    /HOLD branch=agents\/held until-landed=agents\/t since=\S+ reason=race fix first/,
  )
  const status = run('status')
  assert.equal(status.status, 0, status.stderr)
  assert.match(
    status.stderr,
    /HELD branch=agents\/held until-landed=agents\/t since=\S+ reason=race fix first/,
  )
  assert.equal(run('hold', '--branch', 'agents/held').status, 2)
  const release = run('release', '--branch', 'agents/held')
  assert.equal(release.status, 0, release.stderr)
  assert.match(release.stderr, /HOLD_RELEASED agents\/held/)
  assert.doesNotMatch(run('status').stderr, /HELD branch=agents\/held/)
  assert.equal(run('drop', '--branch', 'agents/held').status, 2)
  const drop = run('drop', '--branch', 'agents/held', '--reason', 'superseded')
  assert.equal(drop.status, 0, drop.stderr)
  assert.match(drop.stderr, /DROPPED agents\/held tickets=1 reason=superseded/)
  assert.equal(run('drop', '--branch', 'agents/held', '--reason', 'again').status, 1)
  const after = q.readQueue(join(dir, 'merge-train-queue.json'))
  assert.equal(
    after.entries.find((e: { branch: string }) => e.branch === 'agents/held').status,
    'DROPPED',
  )
})

test('a claim pass names every held ticket with its reason instead of skipping it silently (pmr-5b44eb9af4e5)', t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-mtq-held-line-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const file = join(dir, 'queue.json')
  q.enqueueBranch({ branch: 'agents/held', sha: 'c'.repeat(40) }, { file })
  q.setHold('agents/held', 'agents/p0-fix', 'race fix first', file)
  const logs: string[] = []
  const write = process.stderr.write
  process.stderr.write = ((s: string) => (logs.push(String(s)), true)) as typeof write
  try {
    assert.equal(q.dequeueReadyBatch({ file, soloSlots: 4 }).length, 0)
  } finally {
    process.stderr.write = write
  }
  assert.ok(
    logs.some(l =>
      /HELD branch=agents\/held until-landed=agents\/p0-fix since=\S+ reason=race fix first \(left queued\)/.test(
        l,
      ),
    ),
    logs.join(''),
  )
})
