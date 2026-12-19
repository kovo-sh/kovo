/**
 * PRE_R305_STATIC_FAIL_FAST contract: the fast static / custody / contract-change / prose checks run before the R3-05
 * overlap spawns a reviewer or the merged-tree pre-enqueue child. A failure becomes the auto-repairable merge-failed
 * row with no review started. Faults and inapplicable trees never block a review. A review that already passed keeps
 * its memo across a non-kernel repair.
 *  - real process: the gate CLI end to end over a hermetic fixture tree (fake gate registry + checks + suites);
 *  - overlap: the real `runKernelReviewOverlap` with an injected gate verdict;
 *  - memo: the real kernel-review memo over a temp git repo (non-kernel repair commit = hit, kernel edit = miss).
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  PRE_R305_STATIC_SUITES,
  preR305StaticGate,
  reviewMemoPreservedLine,
} from '../scripts/lib/kovo-dispatch-pre-r305-static-gate.mts'
import { runKernelReviewOverlap } from '../scripts/lib/kovo-dispatch-kernel-overlap.mts'
import {
  lookupKernelReviewMemo,
  recordKernelReviewPass,
} from '../scripts/lib/kernel-review-memo.mts'
import type { PreEnqueueResult } from '../scripts/lib/pre-enqueue-check.mts'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const GATE_CLI = join(ROOT, 'scripts/lib/kovo-dispatch-pre-r305-static-gate.mts')
const { NODE_TEST_CONTEXT: _ctx, ...CLEAN_ENV } = process.env
const GIT_ENV = {
  ...CLEAN_ENV,
  GIT_AUTHOR_NAME: 'r305-gate-test',
  GIT_AUTHOR_EMAIL: 'gate@test.local',
  GIT_COMMITTER_NAME: 'r305-gate-test',
  GIT_COMMITTER_EMAIL: 'gate@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}

function tmp(t: TestContext, prefix: string): string {
  const d = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(d, { recursive: true, force: true }))
  return d
}
function put(root: string, rel: string, text: string): void {
  mkdirSync(dirname(join(root, rel)), { recursive: true })
  writeFileSync(join(root, rel), text)
}
/** A check script failing (exit 1, `message` on stderr) while the marker file exists in its cwd. */
const markerCheck = (marker: string, message: string) =>
  `import { existsSync } from 'node:fs'\n` +
  `if (existsSync('${marker}')) { console.error('${message}'); process.exit(1) }\n` +
  `console.log('ok')\n`
const markerSuite = (marker: string) =>
  `import { test } from 'node:test'\nimport assert from 'node:assert/strict'\n` +
  `import { existsSync } from 'node:fs'\n` +
  `test('ratchet holds', () => assert.equal(existsSync('${marker}'), false, 'ratchet grew'))\n`

/** Fixture tree: a gate registry printing the two gate specs (plus an unrelated one), the checks, and both suites. */
function gateTree(t: TestContext): string {
  const wt = tmp(t, 'kovo-r305-gate-tree-')
  const tsv = [
    'layer boundary DAG ratchet\tnode\tscripts/check-layer-boundaries.ts',
    'unrelated slow check\tnode\tscripts/check-unrelated.ts',
    'contract-change trailer lint\tnode\tscripts/check-contract-change.ts\t--base\t$KOVO_GATE_BASE_REF',
  ].join('\\n')
  put(wt, 'scripts/worker-gate.sh', `#!/usr/bin/env bash\nprintf "${tsv}\\n"\n`)
  chmodSync(join(wt, 'scripts/worker-gate.sh'), 0o755)
  put(
    wt,
    'scripts/check-layer-boundaries.ts',
    markerCheck('FAIL_LAYER', 'layer violation: kernel -> engine'),
  )
  put(
    wt,
    'scripts/check-contract-change.ts',
    markerCheck('FAIL_CONTRACT', 'contract-change [x]: FAIL (ID-1)'),
  )
  put(wt, 'scripts/check-unrelated.ts', `console.error('must never run'); process.exit(1)\n`)
  put(wt, PRE_R305_STATIC_SUITES[0]!, markerSuite('FAIL_CUSTODY'))
  put(wt, PRE_R305_STATIC_SUITES[1]!, markerSuite('FAIL_PROSE'))
  return wt
}
function runCli(wt: string) {
  const r = spawnSync(process.execPath, [GATE_CLI, '--root', wt, '--base', 'main'], {
    cwd: wt,
    env: CLEAN_ENV,
    encoding: 'utf8',
    timeout: 30_000,
  })
  const last = (r.stdout ?? '').trim().split('\n').pop() ?? ''
  return { status: r.status, verdict: JSON.parse(last), stderr: r.stderr }
}

describe('pre-R3-05 static gate CLI (real process)', () => {
  test('all four checks pass; an unrelated registry check never runs', t => {
    const { status, verdict, stderr } = runCli(gateTree(t))
    assert.equal(status, 0, stderr)
    assert.deepEqual(verdict, { kind: 'pass', steps: 4 })
  })

  test('layer + prose failures: static reason first, the failing suite named, both outputs kept', t => {
    const wt = gateTree(t)
    put(wt, 'FAIL_LAYER', '')
    put(wt, 'FAIL_PROSE', '')
    const { status, verdict } = runCli(wt)
    assert.equal(status, 1)
    assert.equal(verdict.kind, 'fail')
    assert.equal(verdict.failure.reason, 'static')
    assert.deepEqual(verdict.failure.failedFiles, ['tests/coaching-prose-ratchet.test.ts'])
    assert.ok(verdict.failure.firstError.includes('layer violation: kernel -> engine'))
    assert.ok(verdict.failure.detail.includes('== tests/coaching-prose-ratchet.test.ts'))
  })

  test('contract-change trailer failure outranks a custody suite failure', t => {
    const wt = gateTree(t)
    put(wt, 'FAIL_CONTRACT', '')
    put(wt, 'FAIL_CUSTODY', '')
    const { verdict } = runCli(wt)
    assert.equal(verdict.failure.reason, 'contract-change')
    assert.deepEqual(verdict.failure.failedFiles, [
      'tests/kernel-custody-view-body-read-guard.test.ts',
    ])
  })

  test('a suite that registers no test is a fault (never a pass); no registry is not-applicable', t => {
    const wt = gateTree(t)
    put(wt, PRE_R305_STATIC_SUITES[1]!, 'export {}\n')
    assert.equal(runCli(wt).verdict.kind, 'fault')
    const bare = tmp(t, 'kovo-r305-gate-bare-')
    assert.deepEqual(runCli(bare).verdict, { kind: 'not-applicable', why: 'no gate registry' })
  })
})

const stats = { elapsedMs: 1, selected: 0, deferredBuild: 0, selection: 'scoped' }
const PASS: PreEnqueueResult = { ...stats, ok: true, tsc: 'ok' }
const STATIC_FAIL = {
  ...stats,
  ok: false as const,
  reason: 'static' as const,
  detail: '== layer boundary DAG ratchet',
  failedFiles: [],
  firstError: 'layer boundary DAG ratchet: layer violation',
}
const HEAD = 'a'.repeat(40)

function overlapDeps(gate: () => Promise<typeof STATIC_FAIL | null>, recovered = false) {
  const calls = { review: 0, pre: 0, lines: [] as string[] }
  const deps = {
    runReview: () => (calls.review++, { ok: true }),
    startPreEnqueue: async () => {
      calls.pre++
      return { pre: PASS, headStart: HEAD, headEnd: HEAD, startedAt: 0, finishedAt: 1 }
    },
    preR305StaticGate: gate,
    preReviewGuard: () => null,
    recheckFlake: () =>
      recovered
        ? { kind: 'recovered' as const, files: ['x'] }
        : { kind: 'ineligible' as const, why: 'static' },
    reviewFailureDetail: 'kernel-review-failed',
    git: () => ({ code: 0, stdout: HEAD, stderr: '' }),
    repoRoot: '/nonexistent',
    say: (l: string) => void calls.lines.push(l),
  }
  return { calls, deps }
}
const JOB = { stream: 's1', branch: 'agents/s1' } as Parameters<typeof runKernelReviewOverlap>[0]

describe('R3-05 overlap: the static gate runs before the reviewer and the pre-enqueue child', () => {
  test('a kept failure aborts before both are spawned; the failure is the merge-failed row', async () => {
    const { calls, deps } = overlapDeps(async () => STATIC_FAIL)
    const out = await runKernelReviewOverlap(JOB, deps as never)
    assert.equal(calls.review, 0)
    assert.equal(calls.pre, 0)
    assert.equal(out.preReview.kind, 'failed')
    assert.deepEqual(out.pre, STATIC_FAIL)
    assert.equal(out.review.ok, false)
    assert.ok(calls.lines.some(l => l.includes('PRE_R305_STATIC_ABORT job=s1 reason=static')))
  })

  test('a flake-recovered failure and a clean gate both proceed to the review', async () => {
    for (const { calls, deps } of [
      overlapDeps(async () => STATIC_FAIL, true),
      overlapDeps(async () => null),
    ]) {
      const out = await runKernelReviewOverlap(JOB, deps as never)
      assert.equal(calls.review, 1)
      assert.equal(calls.pre, 1)
      assert.equal(out.review.ok, true)
      assert.deepEqual(out.pre, PASS)
    }
  })

  test('the job wrapper skips (null) without a clean local worktree at the head', async () => {
    const lines: string[] = []
    const git = () => ({ code: 0, stdout: '' })
    const deps = {
      git,
      repoRoot: '/nonexistent',
      say: (l: string) => void lines.push(l),
      env: CLEAN_ENV,
    }
    assert.equal(await preR305StaticGate({ stream: 's2', localWorktree: null }, deps, HEAD), null)
    assert.ok(
      lines[0]?.includes('PRE_R305_STATIC_FAIL_FAST job=s2') && lines[0].includes('skipped='),
    )
  })
})

describe('a passed R3-05 review keeps its memo across a non-kernel repair', () => {
  test('memo-preserved line only for a passed review with a failed pre-enqueue check', () => {
    assert.ok(
      reviewMemoPreservedLine('s', { ok: true }, STATIC_FAIL)?.includes(
        'pre_enqueue_reason=static',
      ),
    )
    assert.equal(reviewMemoPreservedLine('s', { ok: false }, STATIC_FAIL), null)
    assert.equal(reviewMemoPreservedLine('s', { ok: true }, PASS), null)
    assert.equal(reviewMemoPreservedLine('s', { ok: true }, null), null)
  })

  test('non-kernel repair commit = memo hit (no re-review); a kernel edit = miss', t => {
    const repo = tmp(t, 'kovo-r305-memo-repo-')
    const state = tmp(t, 'kovo-r305-memo-state-')
    const git = (...args: string[]) => {
      const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
      assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    }
    const kernelFile = 'src/server/kernel/verdict.ts'
    git('init', '-q', '-b', 'main')
    put(repo, 'scripts/kernel-manifest.json', JSON.stringify({ files: [kernelFile] }))
    put(repo, kernelFile, 'export const v = 1\n')
    put(repo, 'src/other.ts', 'export const o = 1\n')
    git('add', '-A')
    git('commit', '-qm', 'base')
    git('switch', '-qc', 'agents/k')
    put(repo, kernelFile, 'export const v = 2\n')
    git('commit', '-qam', 'kernel change\n\nReviewed-by: claude-opus-5-5')
    const ctx = {
      repoRoot: repo,
      branch: 'agents/k',
      base: 'main',
      env: { KOVO_GATE_STATE_DIR: state },
      spawnSync,
      kernel: new Set([kernelFile]),
    }
    const recorded = recordKernelReviewPass(ctx, undefined, () => {})
    assert.equal(recorded.kind, 'recorded')
    put(repo, 'src/other.ts', 'export const o = 2\n') // the auto-repair fixes a non-kernel check
    git('commit', '-qam', 'repair: non-kernel soft check')
    assert.equal(lookupKernelReviewMemo(ctx).kind, 'hit')
    put(repo, kernelFile, 'export const v = 3\n')
    git('commit', '-qam', 'repair touched the kernel')
    assert.equal(lookupKernelReviewMemo(ctx).kind, 'miss')
  })
})
