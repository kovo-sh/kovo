/**
 * Post-merge review `spawn-error: ENOENT` (kovo-devbox 2026-12-15, rv-279a68165b-0f9f9a1faf et al.): the local
 * reviewer `claude` resolves at spawn time through the PATH symlink the auto-updater rewrites, every spawn failure
 * names its `cmd` / resolved binary / `cwd`, and a transport failure re-runs the range once instead of leaving a
 * permanent review_error.
 *
 * Hermetic: temp git repo + state dir, PATH shims and a KOVO_OPUS_REVIEW_CMD stub (never real `claude`),
 * KOVO_POOL_OFF=1, real `opus-diff-review.mjs` and `post-merge-review.mts run` child processes.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, dirname, join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import * as ledger from '../scripts/lib/post-merge-review-ledger.mts'
import { resolveSpawnCommand, runReviewDriver } from '../scripts/lib/reviewer-spawn.mts'
import { withReviewHostUnit } from './helpers/review-host-unit.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const OPUS = join(ROOT, 'scripts', 'opus-diff-review.mjs')
const PMR = join(ROOT, 'scripts', 'lib', 'post-merge-review.mts')

const tmp = (t: TestContext, prefix: string) => {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** The host PATH minus every dir that holds a real `claude` (the test controls which one is found). */
const pathWithoutClaude = () =>
  String(process.env.PATH)
    .split(delimiter)
    .filter(d => d && !existsSync(join(d, 'claude')))
    .join(delimiter)

/** `bin/claude` -> `versions/<v>` symlink, like the native installer; `versions/<v>` absent = mid-update. */
function installerLayout(t: TestContext, { present }: { present: boolean }) {
  const home = tmp(t, 'kovo-enoent-home-')
  const bin = join(home, 'bin')
  const target = join(home, 'versions', '9.9.9')
  mkdirSync(bin)
  mkdirSync(dirname(target))
  if (present) writeFileSync(target, '#!/bin/sh\nexit 0\n', { mode: 0o755 })
  symlinkSync(target, join(bin, 'claude'))
  return { bin, target }
}

const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'enoent-test',
  GIT_AUTHOR_EMAIL: 'enoent@test.local',
  GIT_COMMITTER_NAME: 'enoent-test',
  GIT_COMMITTER_EMAIL: 'enoent@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}

function repoWithBranch(t: TestContext) {
  const repo = tmp(t, 'kovo-enoent-repo-')
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (file: string, body: string, msg: string) => {
    mkdirSync(dirname(join(repo, file)), { recursive: true })
    writeFileSync(join(repo, file), body)
    git('add', '-A')
    git('commit', '-q', '-m', msg)
  }
  git('init', '-q', '-b', 'main')
  commit('src/base.ts', 'export {}\n', 'base')
  const base = git('rev-parse', 'HEAD')
  git('checkout', '-q', '-b', 'agents/x')
  commit('src/x.ts', 'export const x = 1\n', 'work')
  const head = git('rev-parse', 'HEAD')
  git('checkout', '-q', 'main')
  return { repo, base, head, git }
}

describe('resolveSpawnCommand: spawn-time resolution through the updater symlink', () => {
  test('a live symlink resolves to the real versioned binary', t => {
    const { bin, target } = installerLayout(t, { present: true })
    assert.deepEqual(resolveSpawnCommand('claude', { PATH: bin }, '/'), {
      ok: true,
      path: realpathSync(target),
    })
  })

  test('a dangling PATH hit is named; a later usable PATH dir still wins', t => {
    const dangling = installerLayout(t, { present: false })
    const live = installerLayout(t, { present: true })
    const miss = resolveSpawnCommand('claude', { PATH: dangling.bin }, '/')
    assert.equal(miss.ok, false)
    assert.match(
      miss.ok ? '' : miss.reason,
      new RegExp(
        `claude not found on PATH=.*${join(dangling.bin, 'claude')} -> .*9\\.9\\.9 \\(dangling symlink\\): ENOENT`,
      ),
    )
    const hit = resolveSpawnCommand(
      'claude',
      { PATH: `${dangling.bin}${delimiter}${live.bin}` },
      '/',
    )
    assert.deepEqual(hit, { ok: true, path: realpathSync(live.target) })
  })

  test('a non-executable hit is unusable, never silently spawned', t => {
    const dir = tmp(t, 'kovo-enoent-noexec-')
    writeFileSync(join(dir, 'claude'), 'not a binary\n', { mode: 0o644 })
    const r = resolveSpawnCommand('claude', { PATH: dir }, '/')
    assert.equal(r.ok, false)
    assert.match(r.ok ? '' : r.reason, /EACCES/)
  })
})

describe('spawn failures name their own cmd and cwd', () => {
  test('runReviewDriver in a removed worktree: transportError + cwd (missing) in the reason', async t => {
    const gone = join(tmp(t, 'kovo-enoent-cwd-'), 'removed-worktree')
    const r = await runReviewDriver(['-e', '0'], {
      cwd: gone,
      env: process.env,
      backstopMs: 10_000,
    })
    assert.equal(r.code, null)
    assert.equal(r.transportError, true)
    assert.equal(r.reason, `spawn-error: ENOENT cmd=${process.execPath} cwd=${gone} (missing)`)
  })

  test('opus-diff-review CLI: a mid-update `claude` symlink degrades with a self-describing transport error', t => {
    const { repo, base, head } = repoWithBranch(t)
    const dangling = installerLayout(t, { present: false })
    const queueFile = join(tmp(t, 'kovo-enoent-q-'), 'q.json')
    const r = spawnSync(
      process.execPath,
      [OPUS, '--base', base, '--head', head, '--cwd', repo, '--queue-file', queueFile, '--json'],
      {
        cwd: repo,
        encoding: 'utf8',
        timeout: 30_000,
        env: {
          ...GIT_ENV,
          PATH: `${dangling.bin}${delimiter}${pathWithoutClaude()}`,
          KOVO_OPUS_REVIEW_CMD: '',
          KOVO_OPUS_REVIEW_LOCAL: '1',
          KOVO_OPUS_REVIEW_CACHE_DIR: tmp(t, 'kovo-enoent-cache-'),
        },
      },
    )
    assert.equal(r.status, 0, r.stderr)
    const out = JSON.parse(r.stdout.trim()) as Record<string, unknown>
    assert.equal(out.verdict, 'DEGRADED_ASYNC')
    assert.equal(out.transportError, true)
    assert.equal(out.authMissing, undefined)
    assert.match(String(out.reason), new RegExp(`^spawn-error: ENOENT cmd=claude cwd=${repo} \\(`))
    assert.match(String(out.reason), /\(dangling symlink\): ENOENT/)
  })
})

describe('post-merge review child re-runs a transport failure once (real process)', () => {
  function runChild(t: TestContext, failures: number) {
    const { repo, base, head } = repoWithBranch(t)
    const stateDir = tmp(t, 'kovo-enoent-state-')
    const calls = join(stateDir, 'stub-calls')
    // Fails silently (no output, non-zero exit = transport) for the first `failures` calls, then passes.
    const stub =
      `echo x >> ${JSON.stringify(calls)}; ` +
      `[ "$(wc -l < ${JSON.stringify(calls)})" -gt ${failures} ] || exit 3; ` +
      `echo '{"verdict":"PASS","findings":[]}'`
    const r = spawnSync(
      process.execPath,
      [
        PMR,
        'run',
        ...['--repo', repo, '--base', base, '--head', head, '--state-dir', stateDir],
        ...['--queue-file', join(stateDir, 'q.json'), '--branch', `agents/x=${head}`],
      ],
      {
        cwd: repo,
        encoding: 'utf8',
        timeout: 60_000,
        env: withReviewHostUnit(t, {
          ...GIT_ENV,
          KOVO_POOL_OFF: '1',
          KOVO_TMPDIR: tmp(t, 'kovo-enoent-tmpdir-'),
          KOVO_OPUS_REVIEW_CACHE_DIR: tmp(t, 'kovo-enoent-cache-'),
          KOVO_OPUS_REVIEW_CMD: stub,
        }),
      },
    )
    const records = ledger.readLedger(ledger.ledgerPath(stateDir)).records
    const stubCalls = readFileSync(calls, 'utf8').split('\n').filter(Boolean).length
    return { r, records, stubCalls }
  }

  test('first attempt never ran -> POST_MERGE_REVIEW_RETRY -> review_done, no review_error', t => {
    const { r, records, stubCalls } = runChild(t, 1)
    assert.equal(r.status, 0, r.stderr)
    assert.match(r.stdout, /POST_MERGE_REVIEW_RETRY id=\S+ tier=opus reason=reviewer exit 3/)
    assert.equal(stubCalls, 2)
    assert.deepEqual(
      records.map(x => x.kind),
      ['review_done'],
    )
    assert.equal(records[0]!.kind === 'review_done' && records[0]!.verdict, 'PASS')
  })

  test('a second transport failure is ledgered once as transport_failed, naming the retry (two attempts)', t => {
    const { r, records, stubCalls } = runChild(t, 2)
    assert.equal(r.status, 0, r.stderr)
    assert.equal(stubCalls, 2)
    const errors = records.filter(x => x.kind === 'review_error')
    assert.equal(records.length, 1)
    assert.equal(errors.length, 1)
    const [e] = errors
    assert.equal(e!.kind === 'review_error' && e!.errorClass, 'transport_failed')
    assert.equal(
      e!.kind === 'review_error' && e!.reason,
      'retried after transport error (reviewer exit 3); reviewer exit 3',
    )
  })
})
