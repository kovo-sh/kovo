/**
 * Gate-slot scratch checkouts self-heal a killed `git worktree add` and never fail silently
 * (scripts/lib/with-scratch-worktree.mts):
 *   1. a slot whose registration is `locked: initializing` with the path missing (what a SIGKILLed `worktree add`
 *      leaves, refused by `add --force`) is cleared under the slot lock and re-taken;
 *   2. a git refusal returns `{ ok: false, failed: 'worktree-add' }` with git's exit code + stderr tail, and the
 *      `ENQUEUE_AUTOFIX` line and the pre-enqueue `infra-inconclusive` skip reason print it.
 * Real git in a temp repo; no network, no sleeps.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { resolveKovoTmpDir } from '../scripts/lib/kovo-tmpdir.mjs'
import {
  formatWorktreeAddFailure,
  withScratchWorktree,
} from '../scripts/lib/with-scratch-worktree.mts'
import { runEnqueueAutofix } from '../scripts/lib/enqueue-autofix.mts'
import { formatPreEnqueueLine, runPreEnqueueCheck } from '../scripts/lib/pre-enqueue-check.mts'

type GitOut = { code: number; stdout: string; stderr: string }
type Git = (cwd: string, args: string[], timeout?: number) => GitOut

const GIT_ENV = {
  GIT_AUTHOR_NAME: 'slot-test',
  GIT_AUTHOR_EMAIL: 'slot@test.local',
  GIT_COMMITTER_NAME: 'slot-test',
  GIT_COMMITTER_EMAIL: 'slot@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}

const realGit: Git = (cwd, args) => {
  const r = spawnSync('git', ['-C', cwd, ...args], {
    encoding: 'utf8',
    env: { ...process.env, ...GIT_ENV },
  })
  return { code: r.status ?? 1, stdout: (r.stdout ?? '').trim(), stderr: (r.stderr ?? '').trim() }
}

const SIMULATED = 'fatal: simulated worktree refusal'
/** Real git, except every `worktree add` is refused with a known stderr. */
const refusingAdd: Git = (cwd, args) =>
  args[0] === 'worktree' && args[1] === 'add'
    ? { code: 128, stdout: '', stderr: `${SIMULATED}\nhint: second line` }
    : realGit(cwd, args)

function fixture(t: TestContext) {
  const dir = mkdtempSync(join(resolveKovoTmpDir(), 'scratch-locked-slot-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repo = join(dir, 'repo')
  const tmp = join(dir, 'tmp')
  mkdirSync(repo)
  const sh = (...args: string[]) =>
    execFileSync('git', args, { cwd: repo, encoding: 'utf8', env: { ...process.env, ...GIT_ENV } })
      .toString()
      .trim()
  sh('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'a.txt'), 'one\n')
  sh('add', '-A')
  sh('commit', '-q', '-m', 'one')
  const sha = sh('rev-parse', 'HEAD')
  const env = { ...process.env, ...GIT_ENV, KOVO_TMPDIR: tmp, KOVO_PRE_ENQUEUE_STATIC_CHECKS: '0' }
  const registrations = () =>
    sh('worktree', 'list', '--porcelain')
      .split('\n')
      .filter(l => l.startsWith('worktree ')).length
  return { repo, tmp, sha, env, sh, registrations }
}

describe('withScratchWorktree: locked stale slot registrations and git failure text', () => {
  test('a slot registration locked `initializing` with its path missing is reclaimed', t => {
    const { repo, tmp, sha, env, sh, registrations } = fixture(t)
    const slot = join(tmp, 'gate-slot-0', 'wt')
    // What a SIGKILLed `worktree add` into slot 0 leaves behind: a locked registration, no checkout.
    sh('worktree', 'add', '-q', '--detach', slot, sha)
    sh('worktree', 'lock', '--reason', 'initializing', slot)
    rmSync(slot, { recursive: true, force: true })
    const refused = realGit(repo, ['worktree', 'add', '--force', '--quiet', '--detach', slot, sha])
    assert.notEqual(
      refused.code,
      0,
      'precondition: `add --force` refuses a missing-but-locked slot',
    )
    assert.match(refused.stderr, /missing but locked/)

    const seen = withScratchWorktree(
      { repoRoot: repo, sha, env, git: realGit, prefix: 'kovo-test-' },
      wt => [wt, existsSync(join(wt, 'a.txt'))] as const,
    )
    assert.deepEqual(seen, [slot, true])
    assert.equal(registrations(), 1, 'the stale registration and the run checkout are both gone')
    assert.equal(existsSync(join(tmp, 'gate-slot-0.lock')), false, 'the slot lock is released')
    // The healed slot keeps working on the next run.
    const again = withScratchWorktree(
      { repoRoot: repo, sha, env, git: realGit, prefix: 'kovo-test-' },
      wt => wt,
    )
    assert.equal(again, slot)
  })

  test("a git refusal carries git's exit code and stderr tail", t => {
    const { repo, env } = fixture(t)
    const missing = '0123456789abcdef0123456789abcdef01234567'
    let ran = false
    const r = withScratchWorktree(
      { repoRoot: repo, sha: missing, env, git: realGit, prefix: 'kovo-test-' },
      () => (ran = true),
    )
    assert.equal(ran, false)
    assert.ok(typeof r === 'object' && 'failed' in r, JSON.stringify(r))
    assert.equal(r.failed, 'worktree-add')
    assert.equal(r.exitCode, 128)
    assert.match(r.stderr, /fatal: invalid reference/)
    assert.match(
      formatWorktreeAddFailure(r),
      /^worktree-add exit=128 stderr="fatal: invalid reference/,
    )
    // A runner that captures no stderr says so, never an empty reason.
    const bare = withScratchWorktree(
      {
        repoRoot: repo,
        sha: missing,
        env,
        git: (cwd, args) => ({ code: realGit(cwd, args).code }),
        prefix: 'kovo-test-',
      },
      () => true,
    )
    assert.ok(typeof bare === 'object' && 'failed' in bare)
    assert.equal(bare.stderr, '(no stderr captured)')
  })

  test('the ENQUEUE_AUTOFIX line and the pre-enqueue skip reason name git stderr', t => {
    const { repo, env, sh } = fixture(t)
    sh('checkout', '-q', '-b', 'agents/feat')
    writeFileSync(join(repo, 'b.md'), 'b\n')
    sh('add', '-A')
    sh('commit', '-q', '-m', 'docs: add b')
    sh('checkout', '-q', 'main')
    const lines: string[] = []
    const say = (l: string) => lines.push(l)
    const fixed = runEnqueueAutofix({
      repoRoot: repo,
      branch: 'agents/feat',
      sha: null,
      git: refusingAdd,
      env,
      say,
    })
    assert.equal(fixed.kind, 'skipped')
    assert.match(
      lines.join('\n'),
      /ENQUEUE_AUTOFIX branch=agents\/feat result=skipped .*reason="worktree-add exit=128 stderr='fatal: simulated worktree refusal \| hint: second line'"/,
    )

    const r = runPreEnqueueCheck(
      { repoRoot: repo, branch: 'agents/feat', skip: false },
      { git: refusingAdd, env },
    )
    assert.ok(r.ok, JSON.stringify(r))
    assert.match(r.skipped ?? '', /^infra-inconclusive:setup /)
    const line = formatPreEnqueueLine('job=feat', r)
    assert.match(line, /^PRE_ENQUEUE_INCONCLUSIVE job=feat .*worktree-add exit=128 stderr=/)
    assert.ok(line.includes(SIMULATED), line)
  })
})
