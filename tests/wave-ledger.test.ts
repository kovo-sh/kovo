/**
 * wave-ledger: cross-room wave-completion ledger. Pure ledger functions over an injected stream-lookup stub + temp
 * ledger file (partial wave pending, full wave WAVE_COMPLETE with shas, mark-replied clears the ready list, atomic
 * persistence survives reload), then the real CLI end to end against a temp git repo whose `origin/main` carries
 * merge-subject, ancestry, and zero-commit (must stay pending) streams.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  applyEvaluations,
  emptyLedger,
  evaluateLedger,
  formatEvaluation,
  loadLedger,
  markReplied,
  parseStreamsCsv,
  readyWaves,
  registerWave,
  saveLedger,
  subjectLandsStream,
  updateLedger,
  type StreamLookup,
} from '../scripts/wave-ledger.mts'

const SCRIPT = join(
  resolve(dirname(fileURLToPath(import.meta.url)), '..'),
  'scripts',
  'wave-ledger.mts',
)
const SHA_A = 'a'.repeat(40)
const SHA_B = 'b'.repeat(40)
const T0 = '2026-12-12T00:00:00.000Z'
const T1 = '2026-12-12T00:05:00.000Z'

function tempDir(t: TestContext, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

const stubLookup =
  (landed: Record<string, string>): StreamLookup =>
  stream =>
    landed[stream]
      ? { stream, landed: true, sha: landed[stream], via: 'merge_subject' }
      : { stream, landed: false }

describe('wave-ledger pure ledger', () => {
  test('a partially landed wave stays pending with the missing streams', () => {
    const ledger = registerWave(
      emptyLedger(),
      { wave: 'w1', room: 'room-a', streams: ['s1', 's2'] },
      T0,
    )
    const [ev] = evaluateLedger(ledger, stubLookup({ s1: SHA_A }))
    assert.equal(ev.kind, 'pending')
    assert.equal(formatEvaluation(ev), 'WAVE_PENDING w1 landed=1/2 room=room-a missing=s2')
    const after = applyEvaluations(ledger, [ev], T1)
    assert.equal(after.waves.w1.completedAt, null)
    assert.deepEqual(readyWaves(after), [])
  })

  test('all streams landed emits WAVE_COMPLETE with shas in stream order', () => {
    const ledger = registerWave(
      emptyLedger(),
      { wave: 'w1', room: 'room-a', streams: ['s1', 's2'] },
      T0,
    )
    const evs = evaluateLedger(ledger, stubLookup({ s2: SHA_B, s1: SHA_A }))
    assert.equal(formatEvaluation(evs[0]), `WAVE_COMPLETE w1 room=room-a shas=${SHA_A},${SHA_B}`)
    const after = applyEvaluations(ledger, evs, T1)
    assert.equal(after.waves.w1.completedAt, T1)
    assert.deepEqual(after.waves.w1.shas, [SHA_A, SHA_B])
    assert.deepEqual(
      readyWaves(after).map(w => w.wave),
      ['w1'],
    )
  })

  test('mark-replied clears the ready list, never re-alerts, and refuses incomplete waves', () => {
    let ledger = registerWave(emptyLedger(), { wave: 'w1', room: 'r', streams: ['s1'] }, T0)
    assert.throws(() => markReplied(ledger, 'w1', T1), /WAVE_LEDGER_NOT_COMPLETE/)
    assert.throws(() => markReplied(ledger, 'nope', T1), /WAVE_LEDGER_UNKNOWN_WAVE/)
    ledger = applyEvaluations(ledger, evaluateLedger(ledger, stubLookup({ s1: SHA_A })), T1)
    ledger = markReplied(ledger, 'w1', T1)
    assert.deepEqual(readyWaves(ledger), [])
    const [ev] = evaluateLedger(ledger, stubLookup({ s1: SHA_A }))
    assert.equal(ev.kind, 'replied')
    assert.equal(formatEvaluation(ev), null)
    // Idempotent re-register with the same streams keeps the reply; a changed stream list re-arms the wave.
    assert.equal(
      registerWave(ledger, { wave: 'w1', room: 'r', streams: ['s1'] }, T1).waves.w1.repliedAt,
      T1,
    )
    const rearmed = registerWave(ledger, { wave: 'w1', room: 'r', streams: ['s1', 's3'] }, T1).waves
      .w1
    assert.deepEqual(
      [rearmed.repliedAt, rearmed.completedAt, rearmed.registeredAt],
      [null, null, T0],
    )
  })

  test('a stale evaluation never completes a re-registered wave', () => {
    const v1 = registerWave(emptyLedger(), { wave: 'w1', room: 'r', streams: ['s1'] }, T0)
    const stale = evaluateLedger(v1, stubLookup({ s1: SHA_A }))
    const v2 = registerWave(v1, { wave: 'w1', room: 'r', streams: ['s1', 's2'] }, T1)
    assert.equal(applyEvaluations(v2, stale, T1).waves.w1.completedAt, null)
  })

  test('atomic persistence survives reload (mode 0600, no temp leftovers, corrupt file fails closed)', t => {
    const dir = tempDir(t, 'wave-ledger-unit-')
    const path = join(dir, 'state', 'wave-ledger.json')
    assert.deepEqual(loadLedger(path), emptyLedger())
    updateLedger(path, fresh =>
      registerWave(fresh, { wave: 'w1', room: 'r', streams: ['s1'], note: 'n' }, T0),
    )
    updateLedger(path, fresh => registerWave(fresh, { wave: 'w2', room: 'r', streams: ['s2'] }, T1))
    const reloaded = loadLedger(path)
    assert.deepEqual(Object.keys(reloaded.waves).sort(), ['w1', 'w2'])
    assert.equal(reloaded.waves.w1.note, 'n')
    assert.equal(statSync(path).mode & 0o777, 0o600)
    assert.deepEqual(readdirSync(dirname(path)), ['wave-ledger.json'])
    saveLedger(path, reloaded)
    assert.deepEqual(loadLedger(path), reloaded)
    writeFileSync(path, '{"version":1,"waves":{"w1":{"wave":"other"}}}')
    assert.throws(() => loadLedger(path), /WAVE_LEDGER_MALFORMED/)
  })

  test('stream CSV and merge-subject matching are exact', () => {
    assert.deepEqual(parseStreamsCsv(' a, agents/b ,a,,'), ['a', 'b'])
    assert.throws(() => parseStreamsCsv(' , '), /WAVE_LEDGER_NO_STREAMS/)
    assert.throws(() => parseStreamsCsv('--upload-pack=x'), /WAVE_LEDGER_BAD_ID/)
    assert.ok(subjectLandsStream('Merge agents/foo (merge batch)', 'foo'))
    assert.ok(subjectLandsStream("Merge branch 'agents/foo' into main", 'foo'))
    assert.ok(!subjectLandsStream('Merge agents/foo-bar (merge batch)', 'foo'))
    assert.ok(!subjectLandsStream("Merge branch 'main' into agents/foo", 'foo'))
  })
})

describe('wave-ledger CLI (real process, temp git repo)', () => {
  const GIT_ENV = {
    GIT_AUTHOR_NAME: 'wave-ledger-test',
    GIT_AUTHOR_EMAIL: 'wave-ledger@example.invalid',
    GIT_COMMITTER_NAME: 'wave-ledger-test',
    GIT_COMMITTER_EMAIL: 'wave-ledger@example.invalid',
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_CONFIG_GLOBAL: '/dev/null',
  }

  function git(repo: string, ...args: string[]): string {
    const r = spawnSync(
      'git',
      ['-c', 'commit.gpgsign=false', '-c', 'core.hooksPath=/dev/null', ...args],
      {
        cwd: repo,
        encoding: 'utf8',
        env: { ...process.env, ...GIT_ENV },
      },
    )
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }

  function cli(args: string[], env: Record<string, string> = {}) {
    const base = { ...process.env }
    delete base.KOVO_STATE_DIR
    return spawnSync(process.execPath, [SCRIPT, ...args], {
      encoding: 'utf8',
      timeout: 20_000,
      env: { ...base, ...env },
    })
  }

  /** main: root → merge(agents/s1, subject) → merge(agents/s2, unrelated subject); agents/s3 = zero-commit branch. */
  function buildRepo(t: TestContext): { repo: string; s1Merge: string; s2Merge: string } {
    const repo = tempDir(t, 'wave-ledger-repo-')
    git(repo, 'init', '-q', '-b', 'main')
    git(repo, 'commit', '-q', '--allow-empty', '-m', 'root')
    git(repo, 'branch', 'agents/s3')
    for (const s of ['s1', 's2']) {
      git(repo, 'checkout', '-q', '-b', `agents/${s}`, 'main')
      git(repo, 'commit', '-q', '--allow-empty', '-m', `work ${s}`)
      git(repo, 'checkout', '-q', 'main')
      const msg = s === 's1' ? 'Merge agents/s1 (merge batch)' : 'integrate peer work'
      git(repo, 'merge', '-q', '--no-ff', '-m', msg, `agents/${s}`)
    }
    const s2Merge = git(repo, 'rev-parse', 'HEAD')
    const s1Merge = git(repo, 'rev-parse', 'HEAD~1')
    git(repo, 'update-ref', 'refs/remotes/origin/main', 'main')
    return { repo, s1Merge, s2Merge }
  }

  test('register → check → mark-replied end to end, defaulting the ledger under KOVO_STATE_DIR', t => {
    const { repo, s1Merge, s2Merge } = buildRepo(t)
    const stateDir = tempDir(t, 'wave-ledger-state-')
    const env = { KOVO_STATE_DIR: stateDir }
    const ledgerPath = join(stateDir, 'wave-ledger.json')

    let r = cli(['register', '--wave', 'wave-done', '--room', 'room-a', '--streams', 's1,s2'], env)
    assert.equal(r.status, 0, r.stderr)
    assert.match(r.stdout, /^WAVE_REGISTERED wave-done room=room-a streams=s1,s2$/m)
    r = cli(
      ['register', '--wave', 'wave-open', '--room', 'room-b', '--streams', 's1,s3', '--note', 'x'],
      env,
    )
    assert.equal(r.status, 0, r.stderr)
    assert.equal(statSync(ledgerPath).mode & 0o777, 0o600)

    r = cli(['status', '--repo', repo], env)
    assert.equal(r.status, 0, r.stderr)
    assert.equal(
      r.stdout,
      `WAVE_COMPLETE wave-done room=room-a shas=${s1Merge},${s2Merge}\n` +
        'WAVE_PENDING wave-open landed=1/2 room=room-b missing=s3\n',
    )
    assert.equal(loadLedger(ledgerPath).waves['wave-done'].completedAt, null, 'status is read-only')

    r = cli(['check', '--repo', repo, '--json'], env)
    assert.equal(r.status, 0, r.stderr)
    const report = JSON.parse(r.stdout)
    assert.deepEqual(
      report.ready[0].landings.map((l: { via: string }) => l.via),
      ['merge_subject', 'ancestry'],
    )
    assert.deepEqual(loadLedger(ledgerPath).waves['wave-done'].shas, [s1Merge, s2Merge])

    r = cli(['mark-replied', '--wave', 'wave-open', '--repo', repo], env)
    assert.equal(r.status, 1)
    assert.match(r.stderr, /WAVE_LEDGER_NOT_COMPLETE/)

    r = cli(['mark-replied', '--wave', 'wave-done', '--repo', repo], env)
    assert.equal(r.status, 0, r.stderr)
    assert.match(r.stdout, /^WAVE_REPLIED wave-done room=room-a/m)
    r = cli(['check', '--repo', repo], env)
    assert.equal(r.stdout, 'WAVE_PENDING wave-open landed=1/2 room=room-b missing=s3\n')
  })

  test('explicit --state path, usage errors, and git read failures fail closed', t => {
    const dir = tempDir(t, 'wave-ledger-cli-')
    const state = join(dir, 'ledger.json')
    let r = cli(['register', '--state', state, '--wave', 'w', '--room', 'r', '--streams', 's1'])
    assert.equal(r.status, 0, r.stderr)
    assert.deepEqual(Object.keys(JSON.parse(readFileSync(state, 'utf8')).waves), ['w'])
    r = cli(['register', '--state', state, '--wave', 'w'])
    assert.equal(r.status, 2)
    r = cli(['bogus', '--state', state])
    assert.equal(r.status, 2)
    r = cli(['check', '--state', state, '--repo', dir])
    assert.equal(r.status, 1)
    assert.match(r.stderr, /git read failed/)
  })
})
