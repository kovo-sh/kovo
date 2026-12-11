/**
 * kovo-dispatch pre-spawn rejections are never silent: a lint-failing `--dry-run` exits 2 (still printing the plan),
 * and every real pre-spawn rejection appends one `<state>/dispatch-rejections.jsonl` line (no prompt text) that
 * `merge-queue-daemon.mjs --status` reports. All cases spawn the real scripts against a temp repo + temp state dir.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { argvSummary, streamsFromArgv } from '../scripts/lib/dispatch-rejections.mts'
import { DISPATCH_REJECTIONS_FILE } from '../scripts/lib/merge-queue-silent-failures.mts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const DISPATCH = join(REPO_ROOT, 'scripts/kovo-dispatch.mjs')
const DAEMON = join(REPO_ROOT, 'scripts/merge-queue-daemon.mjs')
const FAILING_LINE = 'The attacker sends a request to the other tenant.'
const FAILING_BRIEF = `Implement the contract check.\n${FAILING_LINE}\n`
const CLEAN_BRIEF =
  'Implement the contract check as principal_a against a canary owned by principal_b.\n'

function fixture(t: { after: (fn: () => void) => void }) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'dispatch-rejections-')))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const state = join(root, 'state')
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  const git = (...args: string[]) =>
    execFileSync('git', ['-C', repo, '-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
      encoding: 'utf8',
    })
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'scripts', 'kovo-dispatch.mjs'), '// stub\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'init')
  writeFileSync(join(root, 'bad.md'), FAILING_BRIEF)
  writeFileSync(join(root, 'clean.md'), CLEAN_BRIEF)
  const env = {
    ...process.env,
    KOVO_POOL_OFF: '',
    CI: '',
    KOVO_GATE_STATE_DIR: state,
    KOVO_STATE_DIR: state,
  }
  const run = (script: string, args: string[]) =>
    spawnSync(process.execPath, [script, ...args], {
      cwd: repo,
      encoding: 'utf8',
      env,
      timeout: 20_000,
    })
  const ledger = join(state, DISPATCH_REJECTIONS_FILE)
  const lines = () =>
    existsSync(ledger) ? readFileSync(ledger, 'utf8').split('\n').filter(Boolean) : []
  return { root, repo, bad: join(root, 'bad.md'), clean: join(root, 'clean.md'), run, lines }
}

describe('kovo-dispatch rejection ledger', () => {
  test('lint-failing --dry-run exits 2 with the plan JSON and records nothing', t => {
    const f = fixture(t)
    const r = f.run(DISPATCH, [
      '--stream',
      'rej-dry',
      '--prompt-file',
      f.bad,
      '--pool',
      'local',
      '--dry-run',
    ])
    assert.equal(r.status, 2, r.stderr)
    const plan = JSON.parse(r.stdout)
    assert.equal(plan.briefLint.ok, false)
    assert.ok(Array.isArray(plan.jobs))
    assert.deepEqual(f.lines(), [])
  })

  test('clean --dry-run exits 0 and records nothing', t => {
    const f = fixture(t)
    const r = f.run(DISPATCH, [
      '--stream',
      'rej-clean',
      '--prompt-file',
      f.clean,
      '--pool',
      'local',
      '--dry-run',
    ])
    assert.equal(r.status, 0, r.stderr)
    assert.equal(JSON.parse(r.stdout).briefLint.ok, true)
    assert.deepEqual(f.lines(), [])
  })

  test('real brief-lint rejection: exit 2, one ledger line, no prompt text, reported by --status', t => {
    const f = fixture(t)
    const r = f.run(DISPATCH, ['--stream', 'rej-lint', '--prompt-file', f.bad, '--pool', 'local'])
    assert.equal(r.status, 2, r.stderr)
    assert.match(r.stderr, /\[kovo-dispatch\] DISPATCH_REJECTED stream=rej-lint reason=brief_lint/)
    const lines = f.lines()
    assert.equal(lines.length, 1)
    assert.ok(!lines[0]!.includes(FAILING_LINE), 'ledger must never carry prompt text')
    const rec = JSON.parse(lines[0]!)
    assert.equal(rec.stream, 'rej-lint')
    assert.equal(rec.reason, 'brief_lint')
    assert.ok(rec.ruleIds.includes('actor-offensive-principal'), lines[0])
    assert.deepEqual(rec.promptFiles, [f.bad])
    assert.equal(rec.argvSummary, '--stream --prompt-file --pool')
    assert.ok(Number.isInteger(rec.pid) && rec.cwd === f.repo && !Number.isNaN(Date.parse(rec.ts)))

    const status = f.run(DAEMON, ['--status', '--json', '--repo', f.repo])
    assert.equal(status.status, 0, status.stderr)
    const s = JSON.parse(status.stdout.trim().split('\n').at(-1) ?? '{}')
    assert.deepEqual(
      s.dispatchRejections.map((x: { record: { stream: string; reason: string } }) => [
        x.record.stream,
        x.record.reason,
      ]),
      [['rej-lint', 'brief_lint']],
    )
    const text = f.run(DAEMON, ['--status', '--repo', f.repo])
    assert.match(text.stdout, /SILENT dispatch_rejections\(24h\): 1 — rej-lint:brief_lint@/)
  })

  test('usage error records a usage rejection with the streams named on argv', t => {
    const f = fixture(t)
    const r = f.run(DISPATCH, ['--stream', 'rej-usage', '--pool', 'local'])
    assert.equal(r.status, 2, r.stderr)
    assert.match(r.stderr, /DISPATCH_REJECTED stream=rej-usage reason=usage/)
    const recs = f.lines().map(l => JSON.parse(l))
    assert.equal(recs.length, 1)
    assert.equal(recs[0].reason, 'usage')
    assert.equal(recs[0].stream, 'rej-usage')
    assert.match(recs[0].message, /--prompt-file/)
    const dry = f.run(DISPATCH, ['--stream', 'rej-usage', '--pool', 'local', '--dry-run'])
    assert.equal(dry.status, 2, dry.stderr)
    assert.equal(
      f.lines().length,
      1,
      'a dry-run usage error is a pre-check, not a dispatch rejection',
    )
  })

  test('unreadable prompt file records a plan rejection', t => {
    const f = fixture(t)
    const missing = join(f.root, 'missing.md')
    const r = f.run(DISPATCH, [
      '--stream',
      'rej-missing',
      '--prompt-file',
      missing,
      '--pool',
      'local',
    ])
    assert.equal(r.status, 2, r.stderr)
    const recs = f.lines().map(l => JSON.parse(l))
    assert.deepEqual(
      recs.map(x => [x.stream, x.reason]),
      [['rej-missing', 'plan_rejected']],
    )
    assert.ok(String(recs[0].message).includes(missing))
  })
})

test('argv helpers keep flag names only and recover streams', () => {
  assert.equal(
    argvSummary(['--stream', 's', '--model=opus', '--dry-run']),
    '--stream --model --dry-run',
  )
  assert.deepEqual(streamsFromArgv(['--stream', 'a', '--stream=b', '--stream']), ['a', 'b'])
})
