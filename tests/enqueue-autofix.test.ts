// Enqueue autofix (scripts/lib/enqueue-autofix.mts): before the pre-enqueue checks, a non-canonical new file is
// oxfmt'd and committed as ONE `style(autofix)` bot commit (the branch ref moves by CAS), kernel files format like
// any file through the ONE shared drift-fix primitive PRE_GATE_OXFMT also uses (pmr-28b285592574), a clean branch is
// untouched and a moved branch is never clobbered (generated JSON is never written here:
// tests/enqueue-autofix-attested-tree.test.ts). Real git repos, the real oxfmt gate script, and one real-process
// `merge-train-queue.mjs enqueue` run whose ticket takes the fixed sha.
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  ENQUEUE_AUTOFIX_SUBJECT,
  runEnqueueAutofix,
  type EnqueueAutofixResult,
} from '../scripts/lib/enqueue-autofix.mts'
import { PASSING_TEST, preEnqueueRepo, REPO_ROOT } from './helpers/pre-enqueue-fixture.ts'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'

const UNFORMATTED = 'import test from "node:test"\ntest("fmt",()=>{})\n'
const FORMATTED = "import test from 'node:test'\ntest('fmt', () => {})\n"
const KERNEL_FILE = 'src/server/kernel/autofix-probe.ts'

const repo = preEnqueueRepo()
after(() => repo.dispose())

const git = (cwd: string, ...args: string[]) =>
  spawnSync('git', ['-C', cwd, ...args], { encoding: 'utf8' })
const gitDep = (cwd: string, args: string[]) => {
  const r = git(cwd, ...args)
  return { code: r.status ?? 1, stdout: (r.stdout ?? '').trim() }
}

/** `agents/<name>` forked from main with `files` committed; main stays checked out. Returns the tip sha. */
function branch(name: string, files: Record<string, string>, on = repo): string {
  on.git('checkout', '-q', '-b', `agents/${name}`, 'main')
  const tip = on.commit(files)
  on.git('checkout', '-q', 'main')
  return tip
}

function autofix(
  name: string,
  opts: { sha?: string; root?: string; env?: Record<string, string> } = {},
) {
  const lines: string[] = []
  const r = runEnqueueAutofix({
    repoRoot: opts.root ?? repo.repo,
    branch: `agents/${name}`,
    sha: opts.sha ?? null,
    git: gitDep,
    env: { ...process.env, ...opts.env },
    say: l => lines.push(l),
  })
  return { r, lines }
}

const head = (name: string, root = repo.repo) =>
  gitDep(root, ['rev-parse', `agents/${name}`]).stdout
const show = (rev: string, path: string, root = repo.repo) =>
  execFileSync('git', ['-C', root, 'show', `${rev}:${path}`], { encoding: 'utf8' })
const committed = (r: EnqueueAutofixResult) => {
  assert.equal(r.kind, 'committed', JSON.stringify(r))
  return r as Extract<EnqueueAutofixResult, { kind: 'committed' }>
}

describe('enqueue autofix', { concurrency: 1 }, () => {
  it('formats a non-canonical new test file as one bot commit and moves the branch by CAS', () => {
    const tip = branch('fmt', { 'tests/fmt.test.ts': UNFORMATTED })
    const { r, lines } = autofix('fmt')
    const c = committed(r)
    assert.equal(c.oldSha, tip)
    assert.deepEqual(c.files, ['tests/fmt.test.ts'])
    assert.equal(head('fmt'), c.sha, 'the branch ref moved to the bot commit')
    assert.equal(
      gitDep(repo.repo, ['rev-parse', `${c.sha}^`]).stdout,
      tip,
      'one commit on top of the tip',
    )
    assert.equal(show(c.sha, 'tests/fmt.test.ts'), FORMATTED)
    const msg = gitDep(repo.repo, ['log', '-1', '--format=%B', c.sha]).stdout
    assert.match(
      msg,
      new RegExp(`^${ENQUEUE_AUTOFIX_SUBJECT.replace(/[()]/g, '\\$&')}: oxfmt 1 file`),
    )
    assert.match(msg, /\nCo-Authored-By: Claude Opus 5\.5 <noreply@anthropic\.com>$/)
    assert.match(lines.join('\n'), /^ENQUEUE_AUTOFIX branch=agents\/fmt result=committed sha=/m)
  })

  it('formats a kernel file like any file: one kernel policy shared with PRE_GATE_OXFMT', () => {
    branch('kernel', {
      [KERNEL_FILE]: 'export const probe = {a:1}\n',
      'tests/fmt.test.ts': UNFORMATTED,
    })
    const { r, lines } = autofix('kernel')
    const c = committed(r)
    assert.deepEqual(c.files, [KERNEL_FILE, 'tests/fmt.test.ts'])
    assert.equal(show(c.sha, KERNEL_FILE), 'export const probe = { a: 1 }\n')
    assert.doesNotMatch(lines.join('\n'), /kernel_unformatted/)
  })

  it('drift detection + write is the shared primitive, not a second copy', () => {
    const src = (rel: string) => readFileSync(join(REPO_ROOT, rel), 'utf8')
    for (const rel of [
      'scripts/lib/enqueue-autofix.mts',
      'scripts/lib/kovo-dispatch-results.mjs',
    ]) {
      const text = src(rel)
      assert.ok(text.includes("from './oxfmt-drift-fix.mts'"), `${rel} uses the shared primitive`)
      assert.ok(!text.includes('check-oxfmt-changed.mjs'), `${rel} spawns no oxfmt checker itself`)
    }
  })

  it('leaves a clean branch untouched', () => {
    const tip = branch('clean', { 'tests/ok.test.ts': PASSING_TEST })
    const { r, lines } = autofix('clean')
    assert.deepEqual(r, { kind: 'clean', sha: tip })
    assert.equal(head('clean'), tip)
    assert.match(lines[0]!, /result=clean/)
  })

  it('fails the ref CAS safely when the branch moved past the checked sha', () => {
    const old = branch('moved', { 'tests/fmt.test.ts': UNFORMATTED })
    repo.git('checkout', '-q', 'agents/moved')
    const moved = repo.commit({ 'tests/later.test.ts': PASSING_TEST }, 'later work')
    repo.git('checkout', '-q', 'main')
    const { r, lines } = autofix('moved', { sha: old })
    assert.equal(r.kind, 'skipped')
    assert.equal(r.sha, old, 'the check continues on the sha it was given')
    assert.match(lines[0]!, /result=skipped .*reason="ref-moved"/)
    assert.equal(head('moved'), moved, 'the moved branch is never clobbered')
  })

  it('carries a clean checkout of the branch to the bot commit', t => {
    branch('checked-out', { 'tests/fmt.test.ts': UNFORMATTED })
    const wt = join(repo.root, 'wt-checked-out')
    repo.git('worktree', 'add', '-q', wt, 'agents/checked-out')
    t.after(() => repo.git('worktree', 'remove', '--force', wt))
    const c = committed(autofix('checked-out').r)
    assert.equal(gitDep(wt, ['rev-parse', 'HEAD']).stdout, c.sha)
    assert.equal(gitDep(wt, ['status', '--porcelain']).stdout, '', 'checkout follows the ref')
    assert.equal(readFileSync(join(wt, 'tests/fmt.test.ts'), 'utf8'), FORMATTED)
  })
})

describe('merge-train-queue enqueue (real process)', () => {
  it('enqueues the autofixed sha after the pre-enqueue check passes on it', t => {
    const old = branch('enqueue', { 'tests/fmt.test.ts': UNFORMATTED })
    const state = mkdtempSync(join(tmpdir(), 'kovo-enqueue-autofix-state-'))
    t.after(() => rmSync(state, { recursive: true, force: true }))
    const env = {
      ...process.env,
      KOVO_STATE_DIR: seedThisHostTrainRecord(state),
      KOVO_POOL_OFF: '1',
      KOVO_NO_FLAKE_RETRY: '1',
      KOVO_FAST_TEST_TIMINGS: '0',
      // Static-only pre-enqueue (the documented opt-out): this case pins that the ticket takes the autofixed sha,
      // not the impacted-suite phase (tests/pre-enqueue-*.test.ts). The nested run-fast-tests.sh is ~75% of the
      // child's wall in a chain of sequential spawns that host run-queue latency multiplies past the file timeout.
      KOVO_PRE_ENQUEUE_RUN_TESTS: '0',
    }
    const script = join(REPO_ROOT, 'scripts/lib/merge-train-queue.mjs')
    const args = [script, 'enqueue', '--branch', 'agents/enqueue', '--repo', repo.repo]
    const r = spawnSync(process.execPath, args, { cwd: repo.repo, env, encoding: 'utf8' })
    assert.equal(r.status, 0, r.stderr)
    const fixed = head('enqueue')
    assert.notEqual(fixed, old)
    assert.match(r.stderr, /ENQUEUE_AUTOFIX branch=agents\/enqueue result=committed/)
    assert.match(
      r.stderr,
      new RegExp(`PRE_ENQUEUE_CHECK branch=agents/enqueue sha=${fixed.slice(0, 12)} ok=1`),
    )
    const ticket = JSON.parse(readFileSync(join(state, 'merge-train-queue.json'), 'utf8')).entries
    assert.equal(ticket.find((e: { branch: string }) => e.branch === 'agents/enqueue').sha, fixed)
  })
})
