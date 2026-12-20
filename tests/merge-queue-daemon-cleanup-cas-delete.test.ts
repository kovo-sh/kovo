/**
 * QA bug hunt cb8f4abf8: `cleanupMerged` checked that branch tip S is contained in the base, then ran an unconditional
 * `git branch -D`; a writer that moved the ref after the check lost its unmerged commits. The delete is now a CAS bound
 * to S (`git update-ref -d refs/heads/<b> <S>`). Real process: `merge-queue-daemon.mjs --once --cleanup-worktrees` on a
 * temp repo, a fake merge command that fast-forwards `main`, and a PATH `git` shim acting on the `update-ref -d` run.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'

const DAEMON = fileURLToPath(new URL('../scripts/merge-queue-daemon.mjs', import.meta.url))
const REAL_GIT = spawnSync('sh', ['-c', 'command -v git'], { encoding: 'utf8' }).stdout.trim()
const BRANCH = 'agents/cas-x'

/** What the shim does right before the daemon's `git update-ref -d`: nothing, move the ref, or exit 128 (a fault). */
type OnDelete = 'none' | 'move' | 'fault'

function cleanupPass(t: TestContext, onDelete: OnDelete) {
  const dir = mkdtempSync(join(tmpdir(), 'mq-cas-delete-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repo = join(dir, 'repo')
  const state = join(dir, 'state')
  const bin = join(dir, 'bin')
  for (const d of [repo, state, bin]) mkdirSync(d)
  const env: NodeJS.ProcessEnv = {
    ...Object.fromEntries(
      Object.entries(process.env).filter(([k]) => !/^(?:_?KOVO_|GIT_)/.test(k)),
    ),
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    KOVO_TMPDIR: join(dir, 'tmp'),
    KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_AUTHOR_NAME: 't',
    GIT_AUTHOR_EMAIL: 't@t',
    GIT_COMMITTER_NAME: 't',
    GIT_COMMITTER_EMAIL: 't@t',
  }
  const git = (...args: string[]) => {
    const r = spawnSync(REAL_GIT, args, { cwd: repo, env, encoding: 'utf8' })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  git('init', '-q', '-b', 'main')
  git('commit', '-q', '--allow-empty', '-m', 'base')
  git('branch', BRANCH)
  git('checkout', '-q', BRANCH)
  git('commit', '-q', '--allow-empty', '-m', 'work')
  const checked = git('rev-parse', 'HEAD')
  // The commit another writer lands on the branch after the containment check (never merged into main).
  const late = git('commit-tree', `${checked}^{tree}`, '-p', checked, '-m', 'late unmerged work')
  git('checkout', '-q', 'main')

  const mergeCmd = join(bin, 'fake-merge.sh')
  writeFileSync(
    mergeCmd,
    [
      '#!/bin/sh',
      '# argv: --train <branch> --remote-gate auto',
      `${REAL_GIT} merge -q --ff-only "$2" || exit 1`,
      'echo "TRAIN_MERGED=$2 TRAIN_FAILED= TRAIN_CONFLICT= TRAIN_SKIP_KERNEL="',
      '',
    ].join('\n'),
  )
  const act =
    onDelete === 'move'
      ? `${REAL_GIT} -C '${repo}' update-ref refs/heads/${BRANCH} ${late}`
      : onDelete === 'fault'
        ? 'exit 128'
        : ':'
  writeFileSync(
    join(bin, 'git'),
    [
      '#!/bin/sh',
      'del=0; d=0',
      'for a in "$@"; do [ "$a" = update-ref ] && del=1; [ "$a" = -d ] && d=1; done',
      `if [ $del = 1 ] && [ $d = 1 ]; then ${act}; fi`,
      `exec ${REAL_GIT} "$@"`,
      '',
    ].join('\n'),
  )
  chmodSync(mergeCmd, 0o755)
  chmodSync(join(bin, 'git'), 0o755)

  const r = spawnSync(
    process.execPath,
    [
      DAEMON,
      '--once',
      '--branches',
      BRANCH,
      '--cleanup-worktrees',
      '--no-push',
      '--json',
      '--repo',
      repo,
      '--merge-cmd',
      mergeCmd,
    ],
    {
      cwd: repo,
      env: { ...env, PATH: `${bin}:${env.PATH ?? ''}` },
      encoding: 'utf8',
      timeout: 30_000,
    },
  )
  const out = JSON.parse(r.stdout.trim().split('\n').pop() ?? 'null')
  const tip = spawnSync(REAL_GIT, ['rev-parse', '--verify', '--quiet', `refs/heads/${BRANCH}`], {
    cwd: repo,
    env,
    encoding: 'utf8',
  })
  const reachable = (sha: string) =>
    spawnSync(REAL_GIT, ['cat-file', '-e', `${sha}^{commit}`], { cwd: repo, env }).status === 0
  return {
    code: r.status,
    stderr: r.stderr,
    cleanup: out?.train?.cleanup as Array<Record<string, unknown>>,
    tip: tip.status === 0 ? tip.stdout.trim() : null,
    checked,
    late,
    reachable,
  }
}

const casMissLines = (stderr: string) => stderr.split('\n').filter(l => l.includes('(CAS miss)'))

test('tip unchanged since the containment check: the branch is deleted', t => {
  const p = cleanupPass(t, 'none')
  assert.equal(p.code, 0, p.stderr)
  assert.deepEqual(p.cleanup, [
    { branch: BRANCH, ok: true, action: 'branch-removed', worktree: null },
  ])
  assert.equal(p.tip, null)
  assert.deepEqual(casMissLines(p.stderr), [])
})

test('tip moved after the containment check: the branch is kept with its new commit, one CAS-miss line', t => {
  const p = cleanupPass(t, 'move')
  assert.equal(p.code, 1, p.stderr)
  assert.equal(p.cleanup.length, 1)
  assert.equal(p.cleanup[0]?.ok, false)
  assert.equal(p.cleanup[0]?.action, 'skipped')
  assert.equal(p.tip, p.late)
  assert.ok(p.reachable(p.late))
  const lines = casMissLines(p.stderr)
  assert.equal(lines.length, 1, p.stderr)
  assert.ok(
    lines[0]?.includes(BRANCH) && lines[0].includes(p.checked) && lines[0].includes(p.late),
    lines[0],
  )
})

test('a git fault on the delete is a typed infra fault and the branch is kept', t => {
  const p = cleanupPass(t, 'fault')
  assert.equal(p.code, 1, p.stderr)
  assert.equal(p.cleanup[0]?.ok, false)
  assert.match(String(p.cleanup[0]?.reason), /^infra_fault=no_verdict: git update-ref -d /)
  assert.equal(p.tip, p.checked)
  assert.deepEqual(casMissLines(p.stderr), [])
})
