/**
 * systemic-883fe5cd5a P2-2: a first-try `fast-test` FAIL row is anchored to the main the check tested (M1). The flake
 * recheck compares against that row's tested main, never the live train main: when the train lands M2 during the
 * minutes-long recheck, the recovered / load-flake outcome is still ledgered against M1. Real git over a throwaway
 * repo holding the queue dir (the train-main anchor resolves from it).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import type { PreEnqueueResult } from '../scripts/lib/pre-enqueue-check.mts'
import {
  preEnqueueStanding,
  recordFlakeRecheckOutcome,
  recordPreEnqueueVerdict,
} from '../scripts/lib/pre-enqueue-deferral.mts'

const FILE = 'tests/flaky.test.ts'
const HEAD = { branch: 'agents/feat', sha: 'c'.repeat(40) }

function fixture(t: TestContext) {
  const repo = mkdtempSync(join(tmpdir(), 'pre-enqueue-flake-tested-main-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  const { GIT_DIR: _d, GIT_WORK_TREE: _w, ...env } = process.env
  const git = (...args: string[]) => {
    const r = spawnSync('git', ['-C', repo, ...args], {
      encoding: 'utf8',
      env: { ...env, GIT_CONFIG_GLOBAL: '/dev/null' },
    })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (body: string) => {
    writeFileSync(join(repo, 'a.txt'), body)
    git('add', '-A')
    const id = ['-c', 'user.name=t', '-c', 'user.email=t@t', '-c', 'commit.gpgsign=false']
    git(...id, 'commit', '-qm', body)
    return git('rev-parse', 'HEAD')
  }
  git('init', '-q', '-b', 'main')
  const m1 = commit('m1')
  const queueDir = join(repo, 'state')
  mkdirSync(queueDir)
  const failed: PreEnqueueResult = {
    ok: false,
    reason: 'fast-test',
    detail: `FAIL ${FILE}`,
    failedFiles: [FILE],
    firstError: `FAIL ${FILE}`,
    elapsedMs: 1,
    selected: 1,
    deferredBuild: 0,
    selection: 'scoped: 1 file(s)',
    testedMain: m1,
  }
  recordPreEnqueueVerdict(queueDir, { ...HEAD, result: failed })
  assert.equal(preEnqueueStanding(queueDir, HEAD.branch, HEAD.sha).kind, 'refused')
  // The train lands M2 while the recheck runs.
  const m2 = commit('m2')
  assert.notEqual(m2, m1)
  const row = () => {
    const dir = join(queueDir, 'pre-enqueue-verdicts')
    const [f] = readdirSync(dir)
    return JSON.parse(readFileSync(join(dir, f!), 'utf8')) as {
      main: { kind: string; sha?: string }
      verdict: { kind: string }
    }
  }
  return { queueDir, m1, row }
}

test('a recovered recheck is ledgered against the tested main after main moved', t => {
  const { queueDir, m1, row } = fixture(t)
  const out = recordFlakeRecheckOutcome(queueDir, HEAD, { files: [FILE] }, { kind: 'passed' })
  assert.deepEqual(out, { kind: 'ledgered' })
  assert.deepEqual(row().main, { kind: 'main', sha: m1 })
  assert.equal(row().verdict.kind, 'passed')
  assert.deepEqual(preEnqueueStanding(queueDir, HEAD.branch, HEAD.sha), {
    kind: 'admitted',
    fact: { kind: 'verified' },
  })
})

test('a load-flake recheck is ledgered against the tested main after main moved', t => {
  const { queueDir, m1, row } = fixture(t)
  const final = { kind: 'inconclusive' as const, diagnostic: 'load flake' }
  assert.deepEqual(recordFlakeRecheckOutcome(queueDir, HEAD, { files: [FILE] }, final), {
    kind: 'ledgered',
  })
  assert.deepEqual(row().main, { kind: 'main', sha: m1 })
  assert.equal(row().verdict.kind, 'inconclusive')
  assert.deepEqual(preEnqueueStanding(queueDir, HEAD.branch, HEAD.sha), {
    kind: 'admitted',
    fact: { kind: 'unverified', diagnostic: 'load flake' },
  })
})
