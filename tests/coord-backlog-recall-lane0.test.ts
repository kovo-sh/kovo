/**
 * ENCODE-RECALL-LOOP (b): Lane 0 (recall). The backlog CLI ranks open track=recall p0/p1 rows ahead of c60 / systemic
 * at any priority, and the drainer plans recall-room approved waves + recall p0/p1 rows first, alone, before every
 * other lane. Real CLIs over hermetic state (ssh shim = one healthy remote probe; no Docker, no network).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import type { TestContext } from 'node:test'
import { generatedBrief, writeFileAtomic } from '../scripts/lib/coord-backlog.mts'
import type { BacklogItem } from '../scripts/lib/coord-backlog.mts'
import { suiteStateEnv } from '../scripts/lib/kovo-state-dir.mts'

const ROOT = join(import.meta.dirname, '..')
const BACKLOG_CLI = join(ROOT, 'scripts/coord-backlog.mts')
const DRAINER = join(ROOT, 'scripts/coord-backlog-drainer.mts')
const LEDGER_CLI = join(ROOT, 'scripts/wave-ledger.mts')
const T0 = '2026-12-14T00:00:00.000Z'
const GB_KB = 1024 * 1024

const item = (id: string, options: Partial<BacklogItem> = {}): BacklogItem => ({
  id,
  source: 'defensive-qa',
  track: 'c60',
  priority: 'p0',
  urgency: 'pull',
  summary: 'Check the fixture contracts.',
  files: [`notes/${id}.md`],
  status: 'open',
  createdAt: T0,
  updatedAt: T0,
  ...options,
})

function fixture(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'recall-lane0-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const bin = join(dir, 'bin')
  mkdirSync(bin)
  const probe = `echo "0.1 0.1 16 ${64 * GB_KB} ${56 * GB_KB} 1 1"`
  writeFileSync(join(bin, 'ssh'), `#!/bin/sh\n${probe}\n`, { mode: 0o700 })
  const env: Record<string, string> = {}
  for (const [key, value] of Object.entries(process.env))
    if (!key.startsWith('KOVO_') && value !== undefined) env[key] = value
  Object.assign(env, {
    ...suiteStateEnv(dir),
    PATH: `${bin}:${process.env.PATH}`,
    HOME: dir,
    TMPDIR: dir,
    KOVO_TMPDIR: dir,
    KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
    KOVO_COMPUTE_POOL: JSON.stringify([{ name: 'kovo-worker-1', host: 'recall-lane0-fixture' }]),
    // Fixture wave streams never exist on this repo's HEAD, so they resolve as unlanded.
    KOVO_WAVE_LEDGER_MAIN_REF: 'HEAD',
  })
  const run = (script: string, args: string[]) =>
    spawnSync(process.execPath, [script, ...args], {
      env,
      encoding: 'utf8',
      timeout: 10_000,
      killSignal: 'SIGKILL',
    })
  /** Register + approve a one-stream wave in `room` through the real wave-ledger CLI. */
  const approveWave = (wave: string, room: string, stream: string) => {
    const lease = [`notes/${stream}.md`]
    const brief = join(dir, `${stream}.md`)
    writeFileSync(brief, generatedBrief(item(stream, { files: lease })))
    const register = run(LEDGER_CLI, [
      'register',
      '--wave',
      wave,
      '--room',
      room,
      '--streams',
      stream,
    ])
    assert.equal(register.status, 0, register.stderr)
    const plan = join(dir, `${wave}.plan.json`)
    const job = { brief, lease, model: 'opus', allowKernel: false }
    writeFileSync(plan, JSON.stringify({ deps: [], jobs: { [stream]: job } }))
    const approve = run(LEDGER_CLI, ['approve', '--wave', wave, '--plan', plan, '--by', 'op'])
    assert.equal(approve.status, 0, approve.stderr)
  }
  const drain = (args: string[]) => {
    const r = run(DRAINER, ['--once', '--json', '--dry-run', ...args])
    assert.equal(r.error, undefined, `drainer did not exit: ${r.error?.message}`)
    assert.equal(r.status, 0, r.stderr)
    return r.stdout
      .trim()
      .split('\n')
      .map(line => JSON.parse(line) as Record<string, unknown>)
  }
  return { dir, run, approveWave, drain }
}

test('real CLI: next ranks recall p0/p1 ahead of c60 and systemic at equal or higher priority', t => {
  const { dir, run } = fixture(t)
  const file = join(dir, 'b.jsonl')
  const add = (id: string, track: string, priority: string, files: string) => {
    const r = run(BACKLOG_CLI, [
      'add',
      '--id',
      id,
      '--source',
      'council',
      '--track',
      track,
      '--priority',
      priority,
      '--urgency',
      'pull',
      '--files',
      files,
      '--summary',
      id,
      '--file',
      file,
    ])
    assert.equal(r.status, 0, r.stderr)
    assert.equal(r.stdout, `added ${id} (${priority}/pull ${track})\n`)
  }
  add('c60-p0', 'c60', 'p0', 'lib/a.ts')
  add('systemic-p0', 'systemic', 'p0', 'lib/b.ts')
  add('recall-p1', 'recall', 'p1', 'lib/c.ts')
  add('recall-p2', 'recall', 'p2', 'lib/d.ts')
  add('c60-p0-overlap', 'c60', 'p0', 'lib/c.ts')
  add('recall-p0', 'recall', 'p0', 'lib/e.ts')
  const next = (...args: string[]) => {
    const r = run(BACKLOG_CLI, ['next', '--json', '--file', file, ...args])
    assert.equal(r.status, 0, r.stderr)
    return (JSON.parse(r.stdout) as BacklogItem[]).map(i => i.id)
  }
  // Lane 0 (recall p0, p1) first; a lower lane never takes a Lane 0 file; recall p2 ranks with everything else.
  assert.deepEqual(next(), ['recall-p0', 'recall-p1', 'c60-p0', 'systemic-p0', 'recall-p2'])
  assert.deepEqual(next('--limit', '1'), ['recall-p0'])
  assert.deepEqual(next('--limit', '3'), ['recall-p0', 'recall-p1', 'c60-p0'])
  // A track filter without recall rows keeps the plain ranking (the overlap row is free again).
  assert.deepEqual(next('--track', 'c60'), ['c60-p0', 'c60-p0-overlap'])
})

test('real drainer: Lane 0 plans recall waves and recall p0/p1 rows ahead of other waves and c60', t => {
  const { dir, approveWave, drain } = fixture(t)
  writeAtomicBacklog(dir, [
    item('c60-row'),
    item('recall-row', { track: 'recall', priority: 'p1' }),
  ])
  approveWave('w-plain', 'r', 'plain-stream')
  approveWave('w-recall', 'recall-council', 'recall-stream')

  const [lane0, rest, ...extra] = drain([])
  assert.deepEqual(extra, [])
  assert.equal(lane0?.status, 'planned')
  assert.equal(lane0?.recallLane, true)
  assert.deepEqual(lane0?.ids, ['recall-stream', 'recall-row'])
  assert.deepEqual(lane0?.waveLaunches, ['w-recall/recall-stream'])
  assert.equal(rest?.status, 'planned')
  assert.equal(rest?.recallLane, false)
  assert.deepEqual(rest?.ids, ['plain-stream', 'c60-row'])
  // The later pass plans against a fleet already reserving Lane 0's two streams.
  assert.equal((rest?.saturation as { liveWip: number }).liveWip, 4)
})

test('real drainer: with headroom for two jobs, Lane 0 takes both slots and the other lanes wait', t => {
  const { dir, approveWave, drain } = fixture(t)
  writeAtomicBacklog(dir, [
    item('c60-row'),
    item('recall-row', { track: 'recall', priority: 'p1' }),
    item('recall-interrupt', { track: 'recall', urgency: 'interrupt' }),
  ])
  approveWave('w-plain', 'r', 'plain-stream')
  approveWave('w-recall', 'recall', 'recall-stream')

  const events = drain(['--max-wip', '2'])
  assert.deepEqual(
    events.map(e => [e.status, e.reason ?? e.recallLane]),
    [
      ['planned', true],
      ['blocked', 'max-wip'],
    ],
  )
  assert.deepEqual(events[0]?.ids, ['recall-stream', 'recall-row'])
})

test('real drainer: an inadmissible Lane 0 reports itself and falls through to the other lanes', t => {
  const { dir, drain } = fixture(t)
  // The dispatcher's brief lint rejects this brief, so Lane 0 has nothing admissible this tick.
  const bad = join(dir, 'bad.md')
  writeFileSync(bad, '# Stream\n\nRun curl against the fixture with the payload.\n')
  writeAtomicBacklog(dir, [
    item('c60-row'),
    item('recall-row', { track: 'recall', priority: 'p1', briefPath: bad }),
  ])
  const [lane0, rest, ...extra] = drain([])
  assert.deepEqual(extra, [])
  assert.equal(lane0?.status, 'recall-lane-blocked')
  assert.equal(lane0?.reason, 'no-eligible-items')
  assert.deepEqual(
    (lane0?.skippedBriefLint as { id: string }[]).map(s => s.id),
    ['recall-row'],
  )
  assert.equal(rest?.status, 'planned')
  assert.equal(rest?.recallLane, false)
  assert.deepEqual(rest?.ids, ['c60-row'])
})

function writeAtomicBacklog(dir: string, items: BacklogItem[]) {
  writeFileAtomic(
    join(dir, 'coord-backlog.jsonl'),
    items.map(i => `${JSON.stringify(i)}\n`).join(''),
  )
}

test('real CLI: QA friction intake on systemic/p2 auto-routes to recall/p0 and ranks first', t => {
  const { dir, run } = fixture(t)
  const file = join(dir, 'b.jsonl')
  const add = (
    id: string,
    track: string,
    priority: string,
    summary: string,
    extra: string[] = [],
  ) => {
    const r = run(BACKLOG_CLI, [
      'add',
      ...['--id', id, '--source', 'qa', '--track', track, '--priority', priority],
      ...['--urgency', 'pull', '--files', `lib/${id}.ts`, '--summary', summary, '--file', file],
      ...extra,
    ])
    assert.equal(r.status, 0, r.stderr)
    return r.stdout
  }
  assert.equal(add('c60-p1', 'c60', 'p1', 'c60 hygiene'), 'added c60-p1 (p1/pull c60)\n')
  add('sys-p1', 'systemic', 'p1', 'merge failure class: lint drift')
  add('slow', 'systemic', 'p2', 'slow-test-coord-backlog takes 9s')
  add('flake', 'systemic', 'p2', 'flake-test-drainer intermittent timeout')
  add('c60-friction', 'c60', 'p1', 'QA friction [reject:missing_role_restriction_premise x3]')
  const promoted = add(
    'friction',
    'systemic',
    'p2',
    'QA friction census [reject:missing_role_restriction_premise x4]',
  )
  assert.equal(promoted, 'added friction (p0/pull recall)\n')
  assert.equal(
    add('prove', 'systemic', 'p2', 'friction-census row [proveResult:unbound_handle]'),
    'added prove (p0/pull recall)\n',
  )
  assert.equal(
    add('kept', 'systemic', 'p2', 'QA friction [reject:x]', ['--keep-track']),
    'added kept (p2/pull systemic)\n',
  )
  const r = run(BACKLOG_CLI, ['next', '--json', '--file', file])
  assert.equal(r.status, 0, r.stderr)
  const ranked = JSON.parse(r.stdout) as BacklogItem[]
  assert.deepEqual(
    ranked.slice(0, 3).map(i => i.id),
    ['friction', 'prove', 'c60-p1'],
  )
  const byId = new Map(ranked.map(i => [i.id, i]))
  for (const id of ['sys-p1', 'slow', 'flake', 'kept'])
    assert.equal(byId.get(id)?.track, 'systemic', id)
  assert.equal(byId.get('c60-friction')?.track, 'c60')
})
