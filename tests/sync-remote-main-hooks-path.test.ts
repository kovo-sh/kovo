/**
 * Pool/warm-farm mirror syncs vs. the R3-01 main-guard hook (`.githooks/reference-transaction`).
 *
 * A node checkout that still has `core.hooksPath=.githooks` (e.g. a repurposed devbox) must accept the host-managed
 * mirror of already-gated `main`: bundle syncs never carry `refs/notes/merge-gate`, so the apply ref updates run with
 * `git -c core.hooksPath=/dev/null` (no audit-override, no hook weakening). Each case first proves the negative
 * control: a plain `git reset --hard` in the same guarded checkout IS refused by the real hook.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { type TestContext, describe, test } from 'node:test'
import { pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(import.meta.dirname, '..')
const HOOK_SRC = join(REPO_ROOT, '.githooks/reference-transaction')
const SYNC_WARM_FARM = join(REPO_ROOT, 'scripts/sync-warm-farm.sh')
const { buildApplyScript, LOCK_FILES } = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts/sync-remote-main.mjs')).href
)) as {
  buildApplyScript: (o: Record<string, unknown>) => string
  LOCK_FILES: readonly string[]
}

const NO_HOOKS = '-c core.hooksPath=/dev/null'

function tempDir(t: TestContext, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** Local repo (2 commits on main) + a guarded clone left at the first commit, hooksPath=.githooks, no notes. */
function guardedFixture(t: TestContext) {
  const root = tempDir(t, 'kovo-sync-hooks-')
  const [local, remote, stateDir, home] = ['local', 'remote', 'state', 'home'].map(d =>
    join(root, d),
  ) as [string, string, string, string]
  for (const d of [local, stateDir, home]) mkdirSync(d, { recursive: true })
  const env: Record<string, string | undefined> = {
    ...process.env,
    GIT_AUTHOR_NAME: 'sync-test',
    GIT_AUTHOR_EMAIL: 'sync-test@example.invalid',
    GIT_COMMITTER_NAME: 'sync-test',
    GIT_COMMITTER_EMAIL: 'sync-test@example.invalid',
    GIT_CONFIG_NOSYSTEM: '1',
    KOVO_GATE_STATE_DIR: stateDir,
    KOVO_MAIN_GUARD_OVERRIDE: undefined,
  }
  const git = (cwd: string, ...args: string[]) => {
    const r = spawnSync('git', args, { cwd, encoding: 'utf8', env })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  git(local, 'init', '-q', '-b', 'main')
  mkdirSync(join(local, '.githooks'))
  copyFileSync(HOOK_SRC, join(local, '.githooks/reference-transaction'))
  writeFileSync(join(local, 'app.txt'), 'v1\n')
  git(local, 'add', '-A')
  git(local, 'commit', '-q', '-m', 'v1')
  const oldSha = git(local, 'rev-parse', 'HEAD')
  git(root, 'clone', '-q', local, remote)
  git(remote, 'config', 'core.hooksPath', '.githooks')
  writeFileSync(join(local, 'app.txt'), 'v2\n')
  git(local, 'commit', '-q', '-am', 'v2')
  const targetSha = git(local, 'rev-parse', 'HEAD')
  const overrideLog = join(stateDir, 'main-guard-overrides.log')

  // Negative control: the real hook refuses an un-noted main update in this checkout.
  git(remote, 'fetch', '-q', local, 'main:refs/remotes/local-sync/main')
  const plain = spawnSync('git', ['reset', '-q', '--hard', targetSha], {
    cwd: remote,
    encoding: 'utf8',
    env,
  })
  assert.notEqual(plain.status, 0, 'main-guard must refuse a plain reset')
  assert.match(plain.stderr, /main-guard: REFUSED/)
  assert.equal(git(remote, 'rev-parse', 'refs/heads/main'), oldSha)
  // The refused reset still moved the work tree (the reported stale-ref symptom): restore it to main (old == new).
  git(remote, 'reset', '-q', '--hard', 'HEAD')
  return { root, local, remote, home, env, git, oldSha, targetSha, overrideLog }
}

describe('buildApplyScript: mirror ref updates skip repo hooks', () => {
  const base = {
    repoDir: '/srv/repo',
    branch: 'main',
    remoteBundle: null,
    bundleRef: 'refs/heads/main',
    oldSha: 'a'.repeat(40),
    targetSha: 'b'.repeat(40),
    drift: LOCK_FILES.map(() => false),
    stamp: LOCK_FILES.map(() => 'none'),
  }

  test('attached (reset --hard) and detached (checkout -B) paths both pass -c core.hooksPath=/dev/null', () => {
    const attached = buildApplyScript({ ...base, checkedOut: 'refs/heads/main' })
    assert.ok(attached.includes(`$LP git ${NO_HOOKS} reset -q --hard `), attached)
    const detached = buildApplyScript({ ...base, checkedOut: 'detached' })
    assert.ok(detached.includes(`$LP git ${NO_HOOKS} checkout -q -B 'main' `), detached)
  })

  for (const mode of ['attached', 'detached'] as const) {
    test(`${mode}: apply script advances refs/heads/main in a main-guarded checkout without an override`, t => {
      const f = guardedFixture(t)
      if (mode === 'detached') f.git(f.remote, 'checkout', '-q', '--detach', 'HEAD')
      const script = buildApplyScript({
        repoDir: f.remote,
        branch: 'main',
        remoteBundle: null,
        bundleRef: 'refs/heads/main',
        oldSha: f.oldSha,
        targetSha: f.targetSha,
        checkedOut: mode === 'attached' ? 'refs/heads/main' : 'detached',
        drift: LOCK_FILES.map(() => false),
        stamp: LOCK_FILES.map(() => 'none'),
      })
      const r = spawnSync('sh', ['-c', script], {
        cwd: f.root,
        encoding: 'utf8',
        env: { ...f.env, HOME: f.home },
      })
      assert.equal(r.status, 0, `apply failed: ${r.stderr}`)
      assert.match(r.stdout, /NPM=skipped/)
      assert.doesNotMatch(r.stderr, /main-guard/)
      assert.equal(f.git(f.remote, 'rev-parse', 'refs/heads/main'), f.targetSha)
      assert.equal(f.git(f.remote, 'symbolic-ref', 'HEAD'), 'refs/heads/main')
      assert.equal(existsSync(f.overrideLog), false, 'no main-guard override audit entry')
    })
  }
})

describe('sync-warm-farm.sh: APPLY ref updates skip repo hooks', () => {
  test('both APPLY arms (bare update-ref, non-bare reset --hard) pass -c core.hooksPath=/dev/null', () => {
    const src = readFileSync(SYNC_WARM_FARM, 'utf8')
    const applies = src.split('\n').filter(l => /^\s*APPLY="/.test(l))
    assert.equal(applies.length, 2, applies.join('\n'))
    assert.ok(
      applies.some(l => l.includes(`APPLY="git ${NO_HOOKS} update-ref HEAD `)),
      applies.join('\n'),
    )
    assert.ok(
      applies.some(l => l.includes(`APPLY="git ${NO_HOOKS} reset -q --hard `)),
      applies.join('\n'),
    )
  })

  test('end to end over an ssh shim: a main-guarded node checkout is SYNCED to the local main', t => {
    const f = guardedFixture(t)
    const bin = join(f.root, 'bin')
    mkdirSync(bin)
    writeFileSync(
      join(bin, 'ssh'),
      [
        '#!/usr/bin/env bash',
        'while [[ $# -gt 0 ]]; do case "$1" in -o) shift 2 ;; --) shift; break ;; -*) shift ;; *) break ;; esac; done',
        'shift',
        'cd "$FAKE_HOME" && HOME="$FAKE_HOME" exec bash -c "$*"',
        '',
      ].join('\n'),
      { mode: 0o755 },
    )
    const scratch = join(f.root, 'scratch')
    const r = spawnSync('bash', [SYNC_WARM_FARM, '--host', 'node-a', '--remote-repo', f.remote], {
      cwd: f.local,
      encoding: 'utf8',
      env: { ...f.env, KOVO_SSH_BIN: join(bin, 'ssh'), FAKE_HOME: f.home, KOVO_TMPDIR: scratch },
      timeout: 20_000,
    })
    assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
    assert.match(r.stdout, /sync-warm-farm: SYNCED host=node-a /)
    assert.doesNotMatch(r.stderr, /main-guard/)
    assert.equal(f.git(f.remote, 'rev-parse', 'refs/heads/main'), f.targetSha)
    assert.equal(existsSync(f.overrideLog), false, 'no main-guard override audit entry')
  })
})
