/**
 * QA shift-left n13: a sweep-mark read that names no answer (an unreadable, corrupt or off-contract host-owned mark
 * file) is a typed `error`, never "no mark", and the landing hook fails closed on it: the sweep is ledgered as owed in
 * the ONE merge-train state dir. Only a missing file (ENOENT) is `none`. Real files under a temp `gate` state dir.
 *
 * Host custody: a git note an agent worktree forges or deletes (`refs/notes/fast-impact-p0`,
 * `refs/notes/gate-unit-skips`) changes no read, no owed sweep and no cache disagreement (a real git worktree, the real
 * `merge-stream-sweep-mark.mts` CLI).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { readConsultLatch } from '../scripts/lib/gate-unit-cache-latch.mts'
import { fastForward } from '../scripts/lib/merge-batch-landing.mts'
import {
  latchOnSkippedUnitDisagreement,
  readSweepMark,
  recordGateUnitSkips,
  SCOPED_GATE_LANE,
  writeSweepMark,
} from '../scripts/lib/post-merge-full-sweep-mark.mts'
import { commitCheckout } from './helpers/gate-unit-store-fixture.ts'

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

const CLI = fileURLToPath(new URL('../scripts/lib/merge-stream-sweep-mark.mts', import.meta.url))
const MARKS_REF = 'refs/notes/fast-impact-p0'
const SKIPS_REF = 'refs/notes/gate-unit-skips'
const FILE = 'tests/u.test.ts'

function custodyFixture(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'sweep-custody-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repo = join(dir, 'repo')
  const { sha } = commitCheckout(repo, { 'README.md': 'app-a\n' })
  const git = (cwd: string, ...args: string[]) => {
    const id = ['-c', 'user.name=t', '-c', 'user.email=t@t']
    const r = spawnSync('git', [...id, ...args], { cwd, encoding: 'utf8' })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const worktree = join(dir, 'agent-wt')
  git(repo, 'worktree', 'add', '--quiet', '--detach', worktree, sha)
  const gateState = join(dir, 'gate-state')
  const env = {
    ...process.env,
    KOVO_GATE_STATE_DIR: gateState,
    KOVO_DATA_DIR: join(dir, 'data'),
    KOVO_TMPDIR: join(dir, 'tmp'),
  }
  const forge = (ref: string, note: object) =>
    git(worktree, 'notes', `--ref=${ref}`, 'add', '-f', '-m', JSON.stringify(note), sha)
  const cli = (...args: string[]) =>
    spawnSync(process.execPath, [CLI, ...args], { cwd: repo, env, encoding: 'utf8' })
  const land = () => cli('landed', '--repo', repo, '--base-ref', 'main', '--sha', sha)
  const owed = (stateDir = gateState) => {
    const ledger = join(stateDir, 'post-merge-full-sweep.jsonl')
    if (!existsSync(ledger)) return []
    const rows = readFileSync(ledger, 'utf8').trim().split('\n')
    return rows.map(l => (JSON.parse(l) as { event: string; sha: string }).sha)
  }
  const gateLog = join(dir, 'gate.log')
  writeFileSync(
    gateLog,
    `worker-gate: FAST_LANE=graph\nGATE_UNIT test:${FILE} outcome=hit entry=abc producer=merge/r cpu_ms_saved=1\n`,
  )
  const lines: string[] = []
  const disagrees = () =>
    latchOnSkippedUnitDisagreement({
      repo,
      sha,
      failing: [FILE],
      tips: () => [],
      env,
      log: l => lines.push(l),
    })
  const mark = { lane: SCOPED_GATE_LANE, stateDir: gateState, baseSha: sha, fastLane: 'graph' }
  return {
    ...{ dir, repo, worktree, sha, gateState, env, git, forge, cli, land, owed },
    ...{ gateLog, lines, disagrees, mark },
  }
}

test('a mark note forged in a worktree is not a mark: the read is none and the landing owes nothing', t => {
  const f = custodyFixture(t)
  const elsewhere = join(f.dir, 'elsewhere')
  f.forge(MARKS_REF, { ...f.mark, stateDir: elsewhere })
  assert.deepEqual(readSweepMark(f.repo, f.sha, f.env), { kind: 'none' })
  assert.equal(f.land().status, 0)
  assert.deepEqual([f.owed(), f.owed(elsewhere)], [[], []])
})

test('forged, then deleted notes never suppress or redirect the sweep a marked tip owes', t => {
  const f = custodyFixture(t)
  const at = ['--repo', f.repo, '--tip', f.sha, '--base', f.sha, '--state-dir', f.gateState]
  const marked = f.cli('mark', ...at, '--log', f.gateLog)
  assert.equal(marked.status, 0, marked.stderr)
  assert.equal(f.git(f.repo, 'for-each-ref', 'refs/notes'), '', 'the gate writes no git note')
  const want = { kind: 'mark', mark: { ...f.mark, fastLane: 'graph,unit_cache_hit' } }

  const elsewhere = join(f.dir, 'elsewhere')
  f.forge(MARKS_REF, { ...f.mark, stateDir: elsewhere })
  f.forge(SKIPS_REF, { kind: 'skipped', files: [] })
  assert.deepEqual(readSweepMark(f.repo, f.sha, f.env), want)
  f.git(f.worktree, 'update-ref', '-d', MARKS_REF)
  f.git(f.worktree, 'update-ref', '-d', SKIPS_REF)
  assert.deepEqual(readSweepMark(f.repo, f.sha, f.env), want)

  assert.equal(f.land().status, 0)
  assert.deepEqual([f.owed(), f.owed(elsewhere)], [[f.sha], []])
  assert.equal(f.disagrees(), true, 'the skipped unit is still on record')
  assert.match(f.lines[0]!, new RegExp(`skipped_failing=\\["${FILE}@`))
})

test('a skips note forged in a worktree never latches the consult; an emptied one never hides a skip', t => {
  const f = custodyFixture(t)
  f.forge(SKIPS_REF, { kind: 'skipped', files: [FILE] })
  assert.equal(f.disagrees(), false)
  assert.deepEqual(readConsultLatch(f.env), { kind: 'open' })

  const at = { repo: f.repo, tipSha: f.sha, logPath: f.gateLog, env: f.env }
  assert.equal(recordGateUnitSkips(at).ok, true)
  f.forge(SKIPS_REF, { kind: 'skipped', files: [] })
  assert.equal(f.disagrees(), true)
})

test('a corrupt, off-contract or unreadable host record fails closed', t => {
  const f = custodyFixture(t)
  const file = (dir: string) => join(f.gateState, dir, `${f.sha}.json`)
  for (const dir of ['full-sweep-marks', 'gate-unit-skips'])
    mkdirSync(join(f.gateState, dir), { recursive: true })
  for (const text of ['', '{', 'null', '{"kind":"skipped","files":[1]}']) {
    writeFileSync(file('full-sweep-marks'), text)
    writeFileSync(file('gate-unit-skips'), text)
    assert.equal(readSweepMark(f.repo, f.sha, f.env).kind, 'error', text)
    assert.equal(f.disagrees(), true, `unknown skips latch: ${text}`)
    assert.match(f.lines.at(-2)!, /skipped_failing=\["unknown@/)
  }
  assert.equal(f.land().status, 0)
  assert.deepEqual(f.owed(), [f.sha], 'a corrupt mark reads as owed')

  for (const dir of ['full-sweep-marks', 'gate-unit-skips']) {
    rmSync(file(dir))
    mkdirSync(file(dir))
  }
  assert.equal(readSweepMark(f.repo, f.sha, f.env).kind, 'error')
  assert.equal(f.disagrees(), true)
  // The records cannot be replaced either: the write names the fault and the PASS is unusable.
  const at = ['--repo', f.repo, '--tip', f.sha, '--base', f.sha, '--state-dir', f.gateState]
  assert.equal(f.cli('mark', ...at, '--log', f.gateLog).status, 75)
})

test('records are private files; a non-sha or a state dir inside the repo is refused', t => {
  const f = custodyFixture(t)
  const mark = { ...f.mark, lane: SCOPED_GATE_LANE } as const
  assert.deepEqual(writeSweepMark(f.repo, f.sha, mark, f.env), { ok: true })
  const dir = join(f.gateState, 'full-sweep-marks')
  assert.deepEqual(readdirSync(dir), [`${f.sha}.json`], 'no tmp file is left')
  assert.equal(statSync(dir).mode & 0o777, 0o700)
  assert.equal(statSync(join(dir, `${f.sha}.json`)).mode & 0o777, 0o600)

  for (const bad of [
    '',
    'HEAD',
    '../../x',
    `../${f.sha}`,
    f.sha.slice(1),
    f.sha.toUpperCase() + 'A',
    `${f.sha}\n`,
  ]) {
    assert.equal(writeSweepMark(f.repo, bad, mark, f.env).ok, false, JSON.stringify(bad))
    assert.equal(readSweepMark(f.repo, bad, f.env).kind, 'error', JSON.stringify(bad))
  }
  const inside = { ...f.env, KOVO_GATE_STATE_DIR: join(f.repo, 'state') }
  assert.equal(writeSweepMark(f.repo, f.sha, mark, inside).ok, false)
  assert.equal(readSweepMark(f.repo, f.sha, inside).kind, 'error')
  assert.equal(existsSync(join(f.repo, 'state')), false)
})
