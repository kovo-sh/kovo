/**
 * QA shift-left n13: a sweep-mark read that names no answer (an unreadable, corrupt or off-contract host-owned mark
 * file) is a typed `error`, never "no mark", and the landing hook fails closed on it: the sweep is ledgered as owed in
 * the ONE merge-train state dir. Only a missing file (ENOENT) is `none`. Real files under a temp `gate` state dir.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fastForward } from '../scripts/lib/merge-batch-landing.mts'
import {
  readSweepMark,
  SCOPED_GATE_LANE,
  writeSweepMark,
} from '../scripts/lib/post-merge-full-sweep-mark.mts'

const ENV_KEYS = ['KOVO_GATE_STATE_DIR', 'KOVO_TMPDIR'] as const

/** The landing hook as the train reaches it: a published tip's `follow` stage ledgers the sweep on entry. */
const landed = (repo: string, sha: string) =>
  fastForward(repo, 'main', sha, sha, 'sweep mark', '', null, 'follow')

function fixture(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'sweep-mark-fault-'))
  const repo = join(dir, 'repo')
  const gateState = join(dir, 'gate-state')
  mkdirSync(repo, { recursive: true })
  mkdirSync(gateState, { recursive: true })
  const saved = Object.fromEntries(ENV_KEYS.map(k => [k, process.env[k]]))
  process.env.KOVO_GATE_STATE_DIR = gateState
  process.env.KOVO_TMPDIR = join(dir, 'tmp')
  t.after(() => {
    for (const k of ENV_KEYS) {
      if (saved[k] === undefined) delete process.env[k]
      else process.env[k] = saved[k]
    }
    rmSync(dir, { recursive: true, force: true })
  })
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8' })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  git('init', '-q', '-b', 'main')
  git('-c', 'user.name=t', '-c', 'user.email=t@t', 'commit', '-q', '--allow-empty', '-m', 'base')
  const sha = git('rev-parse', 'HEAD')
  const markFile = join(gateState, 'full-sweep-marks', `${sha}.json`)
  /** Plant `text` as the tip's mark file. */
  const plant = (text: string) => {
    mkdirSync(join(markFile, '..'), { recursive: true })
    writeFileSync(markFile, text)
  }
  /** A directory where the mark file belongs: the read fails with EISDIR (for root too, unlike a mode). */
  const unreadable = () => mkdirSync(markFile, { recursive: true })
  return { repo, gateState, sha, plant, unreadable }
}

test('no mark file for the tip (ENOENT) is none: an unmarked tip owes nothing', t => {
  const f = fixture(t)
  assert.deepEqual(readSweepMark(f.repo, f.sha), { kind: 'none' })
})

test('a written mark reads back as the mark', t => {
  const f = fixture(t)
  const mark = {
    lane: SCOPED_GATE_LANE,
    stateDir: f.gateState,
    baseSha: f.sha,
    fastLane: 'graph',
  } as const
  assert.deepEqual(writeSweepMark(f.repo, f.sha, mark), { ok: true })
  assert.deepEqual(readSweepMark(f.repo, f.sha), { kind: 'mark', mark })
})

test('a corrupt or off-contract mark file is a typed error, never none', t => {
  const f = fixture(t)
  for (const [text, detail] of [
    ['', /JSON/],
    ['{"lane":"SCOPED_GATE","sta', /JSON/],
    ['null', /off-contract/],
    [JSON.stringify({ lane: 'OTHER', stateDir: f.gateState, baseSha: f.sha }), /off-contract/],
    [JSON.stringify({ lane: SCOPED_GATE_LANE, baseSha: f.sha, fastLane: 'x' }), /off-contract/],
  ] as const) {
    f.plant(text)
    const r = readSweepMark(f.repo, f.sha)
    assert.equal(r.kind, 'error', `${text}: ${JSON.stringify(r)}`)
    assert.match(r.kind === 'error' ? r.detail : '', detail)
  }
})

test('an unreadable mark file is a typed error, never none', t => {
  const f = fixture(t)
  f.unreadable()
  const r = readSweepMark(f.repo, f.sha)
  assert.equal(r.kind, 'error', JSON.stringify(r))
  assert.match(r.kind === 'error' ? r.detail : '', /EISDIR/)
})

for (const [what, fault] of [
  ['unreadable', (f: ReturnType<typeof fixture>) => f.unreadable()],
  ['corrupt', (f: ReturnType<typeof fixture>) => f.plant('{')],
] as const) {
  test(`a landing whose mark is ${what} ledgers its sweep as owed (fail closed)`, t => {
    const f = fixture(t)
    fault(f)
    landed(f.repo, f.sha)
    const ledger = join(f.gateState, 'post-merge-full-sweep.jsonl')
    assert.ok(existsSync(ledger), 'the owed sweep is ledgered in the gate state dir')
    const rows = readFileSync(ledger, 'utf8')
      .trim()
      .split('\n')
      .map(l => JSON.parse(l))
    assert.ok(
      rows.some(r => r.sha === f.sha && r.event === 'scheduled' && r.base === 'main'),
      JSON.stringify(rows),
    )
  })
}

test('an unmarked landing ledgers nothing', t => {
  const f = fixture(t)
  landed(f.repo, f.sha)
  assert.equal(existsSync(join(f.gateState, 'post-merge-full-sweep.jsonl')), false)
})
