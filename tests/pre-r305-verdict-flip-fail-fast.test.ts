/**
 * DEVEX-FRICTION-FIX b: the kernel lane's ~seconds pre-R3-05 static gate (kovo-dispatch-pre-r305-static-gate.mts)
 * runs the verdict-flip trailer guard beside contract-change, so a deterministic verdict-flip rejection fails before
 * the R3-05 review and the merged-tree pre-enqueue check (its test shards) are ever started.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { runKernelReviewOverlap } from '../scripts/lib/kovo-dispatch-kernel-overlap.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const GATE_CLI = join(ROOT, 'scripts/lib/kovo-dispatch-pre-r305-static-gate.mts')

/** A checkout whose gate registry declares the three checks; `flip` decides whether verdict-flip fails. */
function checkout(t: { after: (fn: () => void) => void }, flip: boolean): string {
  const wt = mkdtempSync(join(tmpdir(), 'pre-r305-flip-'))
  t.after(() => rmSync(wt, { recursive: true, force: true }))
  mkdirSync(join(wt, 'scripts'))
  const specs = [
    ['layer DAG ratchet', 'node', 'scripts/check-layer-boundaries.ts'],
    ['contract-change trailer lint', 'node', 'scripts/check-contract-change.ts', '--base', 'main'],
    ['verdict-flip & gate-repair guard', 'node', 'scripts/check-verdict-flip.ts', '--base', 'main'],
  ]
  const tsv = specs.map(s => s.join('\t')).join('\n')
  writeFileSync(
    join(wt, 'scripts/worker-gate.sh'),
    `#!/usr/bin/env bash\nprintf '%s\\n' '${tsv}'\n`,
  )
  chmodSync(join(wt, 'scripts/worker-gate.sh'), 0o755)
  writeFileSync(join(wt, 'scripts/check-layer-boundaries.ts'), 'process.exit(0)\n')
  writeFileSync(join(wt, 'scripts/check-contract-change.ts'), 'process.exit(0)\n')
  const flipBody = flip
    ? "console.log('verdict-flip guard: FAIL\\n  - abc1234 flips a pinned verdict without a Verdict-flip: trailer')\nprocess.exit(1)\n"
    : 'process.exit(0)\n'
  writeFileSync(join(wt, 'scripts/check-verdict-flip.ts'), flipBody)
  return wt
}

const runGate = (wt: string) => {
  const env: NodeJS.ProcessEnv = { ...process.env }
  delete env.NODE_TEST_CONTEXT
  const r = spawnSync(process.execPath, [GATE_CLI, '--root', wt, '--base', 'main'], {
    cwd: ROOT,
    env,
    encoding: 'utf8',
  })
  return { status: r.status, verdict: JSON.parse(r.stdout.trim()) as Record<string, any> }
}

test('real process: a verdict-flip trailer failure is a pre-R3-05 static verdict', t => {
  const failing = runGate(checkout(t, true))
  assert.equal(failing.status, 1)
  assert.equal(failing.verdict.kind, 'fail')
  assert.equal(failing.verdict.failure.reason, 'verdict-flip')
  assert.match(failing.verdict.failure.firstError, /^verdict-flip & gate-repair guard: .*FAIL/)
  assert.match(
    failing.verdict.failure.detail,
    /flips a pinned verdict without a Verdict-flip: trailer/,
  )
  const clean = runGate(checkout(t, false))
  assert.deepEqual([clean.status, clean.verdict], [0, { kind: 'pass', steps: 3 }])
})

test('a pre-R3-05 verdict-flip failure short-circuits before the review and the pre-enqueue shards', async () => {
  const head = 'b'.repeat(40)
  const failure = {
    ok: false as const,
    reason: 'verdict-flip' as const,
    detail: '== verdict-flip & gate-repair guard\n  - abc1234 flips a pinned verdict',
    failedFiles: [],
    firstError: 'verdict-flip & gate-repair guard: FAIL',
    elapsedMs: 900,
    selected: 0,
    deferredBuild: 0,
    selection: 'pre-r305-static-gate',
  }
  const started: string[] = []
  const lines: string[] = []
  const out = await runKernelReviewOverlap(
    { stream: 'kernel-fix', branch: 'agents/kernel-fix' },
    {
      startReview: () => {
        started.push('review')
        return { done: Promise.resolve({ ok: true }), cancel: async () => {} }
      },
      startPreEnqueue: () => {
        started.push('pre-enqueue')
        return { done: new Promise(() => {}), cancel: async () => {} }
      },
      preR305StaticGate: async h => (h === head ? failure : null),
      preReviewGuard: () => null,
      rechecks: {
        now: () => ({ kind: 'ineligible', why: 'not-fast-test' }),
        beside: () => assert.fail('nothing runs beside the static gate'),
        guard: () => assert.fail('no guard ran'),
      },
      reviewFailureDetail: 'kernel review failed',
      git: () => ({ code: 0, stdout: head, stderr: '' }),
      repoRoot: ROOT,
      env: process.env,
      say: line => void lines.push(line),
    },
  )
  assert.deepEqual(
    started,
    [],
    'neither the R3-05 review nor the pre-enqueue check (shards) started',
  )
  assert.equal(out.preReview.kind, 'failed')
  assert.equal(out.pre && !out.pre.ok ? out.pre.reason : null, 'verdict-flip')
  assert.ok(lines.some(l => /PRE_R305_STATIC_ABORT job=kernel-fix reason=verdict-flip/.test(l)))
})
