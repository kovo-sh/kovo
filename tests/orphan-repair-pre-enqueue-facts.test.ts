/**
 * The orphan-repair brief of a head its pre-queue check refused lists that check's facts: the failing files, the first
 * error with its values, and the output tail or log path. They come from the head's one ledgered verdict row. Driven
 * through the real sweep, queue and ledger; the retry test runs a real `node --test` in a throwaway repo.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { hostname, tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { retryPreEnqueueFlake } from '../scripts/lib/kovo-dispatch-auto-merge.mts'
import { sweepOrphanRepairs } from '../scripts/lib/merge-train-orphan-sweep.mts'
import { firstNodeTestFailure } from '../scripts/lib/node-test-first-failure.mts'
import type { PreEnqueueFailure, PreEnqueueResult } from '../scripts/lib/pre-enqueue-check.mts'
import {
  preEnqueueStanding,
  recordPreEnqueueVerdict,
} from '../scripts/lib/pre-enqueue-deferral.mts'

const q = {
  ...(await import(new URL('../scripts/lib/merge-train-queue-store.mts', import.meta.url).href)),
  ...(await import(new URL('../scripts/lib/merge-train-settlement.mts', import.meta.url).href)),
}
const BRANCH = 'agents/app-a-feature'
const FILE = 'tests/adds.test.mjs'
const TOKEN = `ghp_${'A1b2C3d4E5'.repeat(3)}`
const REASON = 'ENQUEUE_REFUSED_PRE_ENQUEUE_FAIL branch=x reason=fast-test'

const failed = (f: Partial<PreEnqueueFailure>): Extract<PreEnqueueResult, { ok: false }> => ({
  ok: false,
  reason: 'fast-test',
  detail: `  FAIL ${FILE} (unlisted)\n    - [unlisted] adds up`,
  failedFiles: [FILE],
  firstError: '- [unlisted] adds up — AssertionError: 3 !== 4',
  elapsedMs: 1,
  selected: 1,
  deferredBuild: 0,
  selection: 'test',
  ...f,
})

function fixture(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-orphan-pre-enqueue-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const state = join(root, 'state')
  const file = join(state, 'merge-train-queue.json')
  const env: Record<string, string | undefined> = {
    ...Object.fromEntries(
      Object.entries(process.env).filter(([k]) => !/^(?:_?KOVO_|GIT_DIR|GIT_INDEX)/.test(k)),
    ),
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_AUTHOR_NAME: 'Fixture',
    GIT_AUTHOR_EMAIL: 'fixture@example.test',
    GIT_COMMITTER_NAME: 'Fixture',
    GIT_COMMITTER_EMAIL: 'fixture@example.test',
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
  }
  const git = (...args: string[]) =>
    execFileSync('git', ['-C', repo, ...args], { encoding: 'utf8', env }).trim()
  const commit = (path: string, body: string) => {
    mkdirSync(dirname(join(repo, path)), { recursive: true })
    writeFileSync(join(repo, path), body)
    git('add', '-A')
    git('commit', '-q', '-m', path)
    return git('rev-parse', 'HEAD')
  }
  mkdirSync(repo, { recursive: true })
  mkdirSync(state, { recursive: true })
  git('init', '-q', '-b', 'main')
  const main = commit(
    FILE,
    "import test from 'node:test'\nimport assert from 'node:assert/strict'\n" +
      "test('no Error here', () => {})\ntest('adds up', () => assert.equal(3, 4))\n",
  )
  git('checkout', '-q', '-b', BRANCH)
  const older = commit('src/a.ts', 'export const a = 1\n')
  const sha = commit('src/a.ts', 'export const a = 2\n')
  git('checkout', '-q', 'main')
  writeFileSync(join(state, 'merge-train-host.json'), JSON.stringify({ host: hostname(), repo }))
  const record = (result: PreEnqueueResult, at = sha) =>
    recordPreEnqueueVerdict(state, {
      branch: BRANCH,
      sha: at,
      result: { ...result, testedMain: main },
      askedAt: new Date().toISOString(),
    })
  /** Fail the ticket (default: as the train refuses the head), sweep, and read the dispatched brief. */
  const brief = (ticket: { status?: string; reason?: string } = {}) => {
    const standing = preEnqueueStanding(state, BRANCH, sha)
    const refusal = standing.kind === 'refused' ? standing.line : REASON
    const lease = { kind: 'owner', globs: ['src/**'], allowLedgers: false }
    const verdicts = join(state, 'pre-enqueue-verdicts')
    // Enqueued before the check failed: the ticket is admitted, then refused in the queue.
    const hidden = join(root, 'hidden')
    spawnSync('mv', [verdicts, hidden])
    q.enqueueBranch({ branch: BRANCH, sha, stream: 'app-a-feature', lease }, { file, env })
    spawnSync('mv', [hidden, verdicts])
    const { status = 'STATIC_COLLISION', reason = refusal } = ticket
    q.markFailed(BRANCH, sha, { file, status, reason, mainSha: main })
    const says: string[] = []
    const [job] = sweepOrphanRepairs({
      repo,
      intervalMs: 0,
      env,
      file,
      say: l => says.push(l),
      processTable: () => [],
      acquireClaim: () => ({ release: () => {}, handOff: spawn => spawn() }),
      kernelDiff: () => [],
      spawnDispatch: () => 9001,
    })
    assert.ok(job, says.join('\n'))
    return readFileSync(job.promptFile, 'utf8')
  }
  return { repo, state, env, git, main, older, sha, record, brief }
}

const NO_FACTS = /Merge log tail:\n```\n\(no log captured\)\n```/

test('a failed fast-test: the brief names the file, the assertion and the output tail, secrets masked', t => {
  const fx = fixture(t)
  fx.record(failed({ detail: `  FAIL ${FILE} (unlisted)\n    token ${TOKEN}` }))
  const brief = fx.brief()
  assert.match(brief, /Failing checks:\n- fast-test\n/)
  assert.match(brief, new RegExp(`Failing tests:\n- ${FILE}\n`))
  assert.match(brief, /First error:\n```\n- \[unlisted\] adds up — AssertionError: 3 !== 4\n```/)
  assert.match(brief, /Pre-queue check log tail:\n```\nFAIL tests\/adds\.test\.mjs/)
  assert.doesNotMatch(brief, /no log captured/)
  assert.ok(!brief.includes(TOKEN))
})

test('the isolated retry that fails again puts its actual and expected values in the brief', t => {
  const fx = fixture(t)
  const pre = failed({})
  fx.record(pre)
  const lines: string[] = []
  const verdict = retryPreEnqueueFlake(
    { stream: 'app-a-feature', branch: BRANCH, baseSha: fx.main },
    pre,
    {
      repoRoot: fx.repo,
      git: (cwd, args) => {
        const r = spawnSync('git', ['-C', cwd, ...args], { encoding: 'utf8', env: fx.env })
        return { code: r.status ?? 1, stdout: r.stdout.trim() }
      },
      env: fx.env,
      say: l => lines.push(l),
      queueDir: fx.state,
    },
    {
      place: spec => ({
        where: 'local',
        route: 'local_enabled',
        result: spec.runLocal(spec.argv, spec.cwd),
      }),
      say: l => lines.push(l),
    },
  )
  assert.equal(verdict.kind, 'still-failing', lines.join('\n'))
  const brief = fx.brief()
  assert.match(brief, /First error:\n```\ntest at .*adds\.test\.mjs:4:1\n✖ adds up/)
  assert.match(brief, /\n {2}3 !== 4\n/)
  assert.match(brief, /actual: 3,\n\s+expected: 4,/)
})

test('a static failure without files: its error and log path, no failing-test list', t => {
  const fx = fixture(t)
  const firstError = 'check-unwired: new export `x` has no caller'
  const log = 'log=/var/tmp/app-a/merge-logs/check.log'
  fx.record(failed({ reason: 'static', failedFiles: [], firstError, detail: firstError, log }))
  const brief = fx.brief()
  assert.match(brief, /Failing checks:\n- static\n/)
  assert.doesNotMatch(brief, /Failing tests:/)
  assert.ok(brief.includes(`First error:\n\`\`\`\n${firstError}\n`), brief)
  assert.match(brief, /Pre-queue check log: \/var\/tmp\/app-a\/merge-logs\/check\.log/)
})

test('no verdict, or only one of an older head: the brief is unchanged', t => {
  const none = fixture(t).brief()
  assert.match(none, NO_FACTS)
  assert.doesNotMatch(none, /First error|Failing tests|Pre-queue/)
  const fx = fixture(t)
  fx.record(failed({}), fx.older)
  const stale = fx.brief()
  assert.match(stale, NO_FACTS)
  assert.ok(!stale.includes(FILE), stale)
})

test('a verdict row written before the new fields still lists its files', t => {
  const fx = fixture(t)
  fx.record(failed({}))
  const path = join(
    fx.state,
    'pre-enqueue-verdicts',
    `${encodeURIComponent(BRANCH)}@${fx.sha}.json`,
  )
  const row = JSON.parse(readFileSync(path, 'utf8'))
  row.verdict = { kind: 'failed', reason: 'fast-test', failedFiles: [FILE] }
  writeFileSync(path, JSON.stringify(row))
  const brief = fx.brief()
  assert.match(brief, new RegExp(`Failing tests:\n- ${FILE}\n`))
  assert.match(brief, NO_FACTS)
  assert.doesNotMatch(brief, /First error|undefined/)
})

test('a ticket that failed for another reason never shows the verdict of its head', t => {
  for (const ticket of [
    { reason: 'typecheck collides with a landed sibling' },
    { status: 'CONFLICT_DEFERRED', reason: 'Merge conflict in src/a.ts' },
    { status: 'REVERTED_RED', reason: 'reverted off a red main' },
  ]) {
    const fx = fixture(t)
    fx.record(failed({}))
    const brief = fx.brief(ticket)
    assert.match(brief, NO_FACTS)
    assert.ok(!brief.includes(FILE), brief)
  }
  const fx = fixture(t)
  fx.record(failed({ reason: 'conflict', failedFiles: ['src/a.ts'], firstError: 'conflict' }))
  assert.doesNotMatch(fx.brief({ status: 'CONFLICT_DEFERRED' }), /Failing tests|First error/)
})

test('firstNodeTestFailure reads a TAP block, and names nothing in a killed run', () => {
  const tap =
    'ok 1 - Error free\nnot ok 2 - adds\n  ---\n  expected: 4\n  actual: 3\n  ...\nnot ok 3 - b'
  assert.equal(firstNodeTestFailure(tap), 'not ok 2 - adds\n  ---\n  expected: 4\n  actual: 3')
  assert.equal(firstNodeTestFailure('✔ handles an Error (1ms)\n'), null)
})
