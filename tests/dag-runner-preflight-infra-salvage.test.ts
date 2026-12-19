/**
 * `--dag` salvage of a transient post-agent `preflight-infra-fault` (dag-runner.mts): a worker that exited 0 with own
 * commits on a pulled branch, whose job-done preflight gate faulted on pool saturation / `remote wait deadline`, gets
 * the ONE bounded landing (`land()`: re-enqueue of the unchanged tip, so the merge train re-runs preflight + the
 * merged-tree gate), never a second LLM coding session. Every preflight VERDICT and a zero-commit branch fail closed.
 *
 * Hermetic: a temp git repo (real `commitsAhead` from git) + a temp KOVO_STATE_DIR (no live `--dag` runs).
 */
import { describe, it, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  DAG_EARLY_FAILURES_FILE,
  onDagNodeFailed,
  salvageDecision,
  type NodeFailure,
} from '../scripts/lib/dag-runner.mts'
import type { GitRun } from '../scripts/lib/landed-on-main.mts'

const INFRA = 'preflight-infra-fault'
const land = async () => ({ exit: 0, detail: null })

describe('salvageDecision: preflight-infra-fault', () => {
  it('retries a no-verdict preflight fault on a branch with own commits', () => {
    assert.deepEqual(salvageDecision({ detail: INFRA, land }, 2), {
      kind: 'retry',
      reason: 'transient:preflight-infra-fault',
    })
  })
  it('fails closed on zero commits, an unknown count, or nothing to land', () => {
    assert.deepEqual(salvageDecision({ detail: INFRA, land }, 0), {
      kind: 'skip',
      reason: 'no-own-commits',
    })
    assert.equal(salvageDecision({ detail: INFRA, land }, null).kind, 'skip')
    assert.equal(salvageDecision({ detail: INFRA, land: null }, 3).kind, 'skip')
  })
  it('never salvages a genuine preflight / contract verdict', () => {
    for (const detail of [
      'preflight-review-failed',
      'preflight-gate-failed',
      'premerge-head-unattested',
      'kernel-review-failed',
      'NON_REPRO_FP_GUARD',
    ]) {
      assert.deepEqual(salvageDecision({ detail, land }, 4), {
        kind: 'skip',
        reason: `not-transient:${detail}`,
      })
    }
  })
})

function fixture(t: TestContext, ownCommits: number) {
  const root = mkdtempSync(join(tmpdir(), 'dag-preflight-salvage-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const env = { KOVO_STATE_DIR: join(root, 'state'), HOME: root }
  const git: GitRun = args => {
    const r = spawnSync('git', ['-C', repo, ...args], { encoding: 'utf8' })
    return { status: r.status, stdout: r.stdout, stderr: r.stderr }
  }
  const must = (args: string[]) => {
    const r = git(args)
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  spawnSync('git', ['init', '-q', '-b', 'main', repo])
  const id = ['-c', 'user.name=t', '-c', 'user.email=t@t', '-c', 'commit.gpgsign=false']
  must([...id, 'commit', '-q', '--allow-empty', '-m', 'base'])
  const baseSha = must(['rev-parse', 'HEAD'])
  must(['checkout', '-q', '-b', 'agents/s1'])
  for (let i = 0; i < ownCommits; i++)
    must([...id, 'commit', '-q', '--allow-empty', '-m', `wip ${i}`])
  const lines: string[] = []
  const landings: number[] = []
  const failure = (detail: string): NodeFailure => ({
    exit: 1,
    detail,
    branch: 'agents/s1',
    baseSha,
    landedOnMainline: false,
    verdict: null,
    land: async () => {
      landings.push(Date.now())
      return { exit: 0, detail: null }
    },
  })
  const deps = {
    nodes: [
      { id: 's1', dependsOn: [] },
      { id: 's2', dependsOn: ['s1'] },
    ],
    runId: () => 'run-1',
    git,
    env,
    say: (l: string) => lines.push(l),
  }
  return { env, lines, landings, failure, deps }
}

describe('onDagNodeFailed: preflight-infra-fault salvage', () => {
  it('re-lands the pulled tip once (no LLM session) and turns the node ok', async t => {
    const fx = fixture(t, 2)
    const out = await onDagNodeFailed('s1', fx.failure(INFRA), fx.deps)
    assert.deepEqual(out, { exit: 0, detail: null, salvaged: true })
    assert.equal(fx.landings.length, 1)
    const log = fx.lines.join('\n')
    assert.match(log, /salvage=retry:transient:preflight-infra-fault/)
    assert.match(log, /PREFLIGHT_INFRA_SALVAGE_RETRY id=s1 branch=agents\/s1 sha=[0-9a-f]{12} commits_ahead=2/)
    const ledger = readFileSync(join(fx.env.KOVO_STATE_DIR, DAG_EARLY_FAILURES_FILE), 'utf8')
    assert.equal(JSON.parse(ledger.trim()).reason, INFRA)
  })
  it('keeps the node failed when the retried landing is red', async t => {
    const fx = fixture(t, 1)
    const red = { ...fx.failure(INFRA), land: async () => ({ exit: 1, detail: 'merge-failed' }) }
    const out = await onDagNodeFailed('s1', red, fx.deps)
    assert.deepEqual(out, { exit: 1, detail: INFRA, salvaged: false })
  })
  it('a zero-commit branch is never salvaged (fail closed)', async t => {
    const fx = fixture(t, 0)
    const out = await onDagNodeFailed('s1', fx.failure(INFRA), fx.deps)
    assert.deepEqual(out, { exit: 1, detail: INFRA, salvaged: false })
    assert.equal(fx.landings.length, 0)
    assert.match(fx.lines.join('\n'), /salvage=skip:no-own-commits/)
    assert.doesNotMatch(fx.lines.join('\n'), /PREFLIGHT_INFRA_SALVAGE_RETRY/)
  })
  it('a genuine preflight-review failure is never salvaged', async t => {
    const fx = fixture(t, 3)
    const out = await onDagNodeFailed('s1', fx.failure('preflight-review-failed'), fx.deps)
    assert.deepEqual(out, { exit: 1, detail: 'preflight-review-failed', salvaged: false })
    assert.equal(fx.landings.length, 0)
    assert.match(fx.lines.join('\n'), /salvage=skip:not-transient:preflight-review-failed/)
  })
})
