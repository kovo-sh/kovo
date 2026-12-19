/**
 * scripts/merge-batch.mjs --push against a remote that accepts the connection and never answers: the per-landing
 * push, its follow-up fetch and the end-of-run catch-up push are bounded by the registered landing timeout, so a
 * stalled origin can never wedge the merge train (which holds the merge + queue locks while it pushes). The
 * timed-out push is a `transport` landing incident: the landing is refused (local main untouched) and the failure
 * is loud (`LANDING_PUSH_BLOCKED reason=transport` + an FF_FAILED row). Real `git` processes: the
 * remote is an ssh URL whose `core.sshCommand` execs a long `sleep` (no network).
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { checkPerfBudget } from './helpers/perf-budget.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const mb = await import(pathToFileURL(join(REPO_ROOT, 'scripts', 'merge-batch.mjs')).href)
const pub = await import(
  pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', 'merge-batch-publish.mts')).href
)

const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'hang-test',
  GIT_AUTHOR_EMAIL: 'hang@test.local',
  GIT_COMMITTER_NAME: 'hang-test',
  GIT_COMMITTER_EMAIL: 'hang@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
const HANG_SEC = 60

/** Temp repo with branch `b1`; `origin` is an ssh remote whose transport never answers. */
function hungOriginRepo(t: TestContext) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-hang-repo-'))
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-hang-state-'))
  t.after(() => [repo, stateDir].forEach(d => rmSync(d, { recursive: true, force: true })))
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  git('init', '-q', '-b', 'main')
  git('config', 'maintenance.auto', 'false')
  writeFileSync(join(repo, 'README.md'), 'base\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  git('checkout', '-q', '-b', 'b1')
  writeFileSync(join(repo, 'b1.txt'), 'b1\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'b1')
  git('checkout', '-q', 'main')
  git('remote', 'add', 'origin', 'ssh://stalled-remote.invalid/origin.git')
  git('config', 'core.sshCommand', `exec sleep ${HANG_SEC} #`)
  return { repo, stateDir, git }
}

describe('merge-batch landing push against a stalled origin', () => {
  test(
    'pushLanding through the real child-process hook times out and reports failed',
    { timeout: 20_000 },
    t => {
      const env = hungOriginRepo(t)
      const sha = env.git('rev-parse', 'b1')
      const t0 = Date.now()
      const r = pub.pushLanding(env.repo, 'main', sha, {
        run: pub.defaultRunHook,
        timeoutMs: 500,
        revParse: () => '',
        isAncestor: () => false,
      })
      assert.equal(r.kind, 'failed')
      assert.match(r.reason, /git push origin main timed out after 500ms/)
      assert.match(r.reason, /fetch timed out after 500ms/)
      checkPerfBudget({
        file: import.meta.filename,
        name: 'stalled-push-landing',
        ms: Date.now() - t0,
        budgetMs: 10_000,
      })
    },
  )

  test(
    'a --push batch is refused as a transport incident and returns instead of wedging the train',
    { timeout: 20_000 },
    async t => {
      const env = hungOriginRepo(t)
      const warnings: string[] = []
      const err = process.stderr.write.bind(process.stderr)
      process.stderr.write = ((s: string) => (
        warnings.push(String(s)),
        true
      )) as typeof process.stderr.write
      let s
      try {
        s = await mb.runMergeBatch(
          {
            repo: env.repo,
            base: 'main',
            remoteGate: 'off',
            stateDir: env.stateDir,
            branches: ['b1'],
            push: true,
            opusReview: false,
          },
          {
            gate: async () => ({ ok: true }),
            kernelReview: () => ({ ok: true }),
            landingChecks: async () => ({ ok: true }),
            landingGitTimeoutMs: 500,
            skipSync: true,
          },
        )
      } finally {
        process.stderr.write = err
      }
      const before = env.git('rev-parse', 'main~0')
      assert.deepEqual(s.merged, [])
      assert.equal(s.results[0].status, 'FF_FAILED')
      assert.match(s.results[0].note, /git push origin main timed out after 500ms/)
      assert.equal(s.baseSha, before)
      assert.notEqual(before, env.git('rev-parse', 'b1'), 'the gated landing never landed locally')
      assert.match(warnings.join(''), /^LANDING_PUSH_BLOCKED reason=transport base=main /m)
    },
  )

  test('the registered landing timeouts are finite and bounded', () => {
    assert.equal(pub.LANDING_GIT_TIMEOUT_MS, 120_000)
    assert.ok(pub.WARM_FARM_SYNC_TIMEOUT_MS > 0 && Number.isFinite(pub.WARM_FARM_SYNC_TIMEOUT_MS))
  })
})
