/**
 * Host custody of the post-merge sweep records: the sweep mark and the skipped-unit record live under the `gate` state
 * dir, never in the repo's shared `.git`. A git note an agent worktree forges or deletes (`refs/notes/fast-impact-p0`,
 * `refs/notes/gate-unit-skips`) changes no read, no owed sweep and no cache disagreement; a corrupt or unreadable host
 * record fails closed. Real git worktree on a temp repo, the real `merge-stream-sweep-mark.mts` CLI, real files.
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
import {
  latchOnSkippedUnitDisagreement,
  readSweepMark,
  recordGateUnitSkips,
  SCOPED_GATE_LANE,
  writeSweepMark,
} from '../scripts/lib/post-merge-full-sweep-mark.mts'
import { commitCheckout } from './helpers/gate-unit-store-fixture.ts'

const CLI = fileURLToPath(new URL('../scripts/lib/merge-stream-sweep-mark.mts', import.meta.url))
const MARKS_REF = 'refs/notes/fast-impact-p0'
const SKIPS_REF = 'refs/notes/gate-unit-skips'
const FILE = 'tests/u.test.ts'

function fixture(t: TestContext) {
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
  const f = fixture(t)
  const elsewhere = join(f.dir, 'elsewhere')
  f.forge(MARKS_REF, { ...f.mark, stateDir: elsewhere })
  assert.deepEqual(readSweepMark(f.repo, f.sha, f.env), { kind: 'none' })
  assert.equal(f.land().status, 0)
  assert.deepEqual([f.owed(), f.owed(elsewhere)], [[], []])
})

test('forged, then deleted notes never suppress or redirect the sweep a marked tip owes', t => {
  const f = fixture(t)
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
  const f = fixture(t)
  f.forge(SKIPS_REF, { kind: 'skipped', files: [FILE] })
  assert.equal(f.disagrees(), false)
  assert.deepEqual(readConsultLatch(f.env), { kind: 'open' })

  const at = { repo: f.repo, tipSha: f.sha, logPath: f.gateLog, env: f.env }
  assert.equal(recordGateUnitSkips(at).ok, true)
  f.forge(SKIPS_REF, { kind: 'skipped', files: [] })
  assert.equal(f.disagrees(), true)
})

test('a corrupt, off-contract or unreadable host record fails closed', t => {
  const f = fixture(t)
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
  const f = fixture(t)
  const mark = { ...f.mark, lane: SCOPED_GATE_LANE } as const
  assert.deepEqual(writeSweepMark(f.repo, f.sha, mark, f.env), { ok: true })
  const dir = join(f.gateState, 'full-sweep-marks')
  assert.deepEqual(readdirSync(dir), [`${f.sha}.json`], 'no tmp file is left')
  assert.equal(statSync(dir).mode & 0o777, 0o700)
  assert.equal(statSync(join(dir, `${f.sha}.json`)).mode & 0o777, 0o600)

  for (const bad of ['', 'HEAD', '../../x', `../${f.sha}`, f.sha.slice(1), f.sha.toUpperCase() + 'A', `${f.sha}\n`]) {
    assert.equal(writeSweepMark(f.repo, bad, mark, f.env).ok, false, JSON.stringify(bad))
    assert.equal(readSweepMark(f.repo, bad, f.env).kind, 'error', JSON.stringify(bad))
  }
  const inside = { ...f.env, KOVO_GATE_STATE_DIR: join(f.repo, 'state') }
  assert.equal(writeSweepMark(f.repo, f.sha, mark, inside).ok, false)
  assert.equal(readSweepMark(f.repo, f.sha, inside).kind, 'error')
  assert.equal(existsSync(join(f.repo, 'state')), false)
})
