/**
 * post-merge-full-sweep runner custody (real `node scripts/lib/post-merge-full-sweep.mts run` process, hermetic repo):
 *   - an inconclusive sweep leaves its landing pending and still re-checks the base: a newer landing that coalesced
 *     into the runner meanwhile is swept in the same run, and a fault on the only head never spins;
 *   - a pending obligation is settled only by a conclusive sweep (the next runner covers the inconclusive head);
 *   - a landing published on origin whose local follow lost to another writer (diverged heads) is swept on origin.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  appendFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

const RUNNER = join(import.meta.dirname, '..', 'scripts', 'lib', 'post-merge-full-sweep.mts')

function fixture(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'post-merge-sweep-recheck-'))
  const repo = join(dir, 'repo')
  const stateDir = join(dir, 'state')
  mkdirSync(repo, { recursive: true })
  mkdirSync(stateDir, { recursive: true })
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8' })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  git('init', '-q', '-b', 'main')
  git('config', 'user.name', 't')
  git('config', 'user.email', 't@t')
  git('config', 'commit.gpgsign', 'false')
  const commit = (file: string) => {
    writeFileSync(join(repo, file), `${file}\n`)
    git('add', '-A')
    git('commit', '-qm', file)
    return git('rev-parse', 'HEAD')
  }
  const base = commit('README.md')
  const tip = commit('leaf.txt')
  const newer = commit('newer.txt') // a later landing on top of `tip`
  git('checkout', '-q', '--detach', base)
  const other = commit('other.txt') // another writer's local landing, diverged from `tip`
  git('checkout', '-q', '--detach', tip)
  const ledgerFile = join(stateDir, 'post-merge-full-sweep.jsonl')
  const schedule = (sha: string) =>
    appendFileSync(
      ledgerFile,
      `${JSON.stringify({ at: 'x', sha, event: 'scheduled', base: 'main' })}\n`,
    )
  const ledger = () =>
    existsSync(ledgerFile)
      ? readFileSync(ledgerFile, 'utf8')
          .trim()
          .split('\n')
          .map(l => JSON.parse(l) as { event: string; sha: string })
      : []
  const run = (cmd: string, env: Record<string, string> = {}) =>
    spawnSync(
      process.execPath,
      [RUNNER, 'run', '--repo', repo, '--base', 'main', '--state-dir', stateDir],
      {
        encoding: 'utf8',
        env: {
          ...process.env,
          KOVO_TMPDIR: join(dir, 'tmp'),
          KOVO_POST_MERGE_SWEEP_CMD: cmd,
          ...env,
        },
      },
    )
  const started = () =>
    ledger()
      .filter(r => r.event === 'started')
      .map(r => r.sha)
  return {
    repo,
    stateDir,
    base,
    tip,
    newer,
    other,
    git,
    schedule,
    ledger,
    run,
    started,
    ledgerFile,
  }
}

test('an inconclusive sweep still re-checks: a newer landing that coalesced meanwhile is swept in the same run', t => {
  const fx = fixture(t)
  fx.git('update-ref', 'refs/heads/main', fx.tip)
  fx.schedule(fx.tip)
  // While `tip` sweeps, another landing moves main to `newer` (its runner would coalesce on the held lock), then the
  // sweep of `tip` dies (SIGTERM => inconclusive).
  const row = JSON.stringify({ at: 'x', sha: fx.newer, event: 'scheduled', base: 'main' })
  const cmd = [
    'if [ "$KOVO_GATE_BASE_REF" = "$FX_TIP" ]; then',
    '  git update-ref refs/heads/main "$FX_NEWER" || exit 9',
    `  printf '%s\\n' '${row}' >> "$FX_LEDGER"`,
    '  kill -TERM $$',
    'fi',
    'true',
  ].join('\n')
  const r = fx.run(cmd, { FX_TIP: fx.tip, FX_NEWER: fx.newer, FX_LEDGER: fx.ledgerFile })
  assert.equal(r.status, 0, r.stderr)
  assert.deepEqual(
    fx
      .ledger()
      .map(x => `${x.event}:${x.sha === fx.tip ? 'tip' : x.sha === fx.newer ? 'newer' : x.sha}`),
    [
      'scheduled:tip',
      'started:tip',
      'scheduled:newer',
      'inconclusive:tip',
      'started:newer',
      'passed:newer',
    ],
  )
  assert.ok(!existsSync(join(fx.stateDir, 'post-merge-full-sweep.lock')), 'lock released')
})

test('an inconclusive head with no newer landing is swept once, stays pending, and the next runner settles it', t => {
  const fx = fixture(t)
  fx.git('update-ref', 'refs/heads/main', fx.tip)
  fx.schedule(fx.tip)
  const faulted = fx.run('kill -TERM $$')
  assert.equal(faulted.status, 75, faulted.stderr)
  assert.deepEqual(fx.started(), [fx.tip], 'no spin on a faulting head')
  assert.equal(fx.ledger().at(-1)?.event, 'inconclusive')
  const next = fx.run('true')
  assert.equal(next.status, 0, next.stderr)
  assert.deepEqual(fx.started(), [fx.tip, fx.tip], 'inconclusive did not settle the obligation')
  assert.equal(fx.ledger().at(-1)?.event, 'passed')
  assert.equal(fx.run('true').status, 0)
  assert.equal(fx.started().length, 2, 'a conclusive sweep settles it: idle')
})

test('a landing on origin whose local base diverged (another writer) is swept on the origin head', t => {
  const fx = fixture(t)
  fx.git('update-ref', 'refs/heads/main', fx.other)
  fx.git('update-ref', 'refs/remotes/origin/main', fx.tip)
  fx.schedule(fx.tip)
  const r = fx.run('true')
  assert.equal(r.status, 0, r.stderr)
  assert.deepEqual(fx.started(), [fx.tip])
  assert.equal(fx.ledger().at(-1)?.event, 'passed')
})
