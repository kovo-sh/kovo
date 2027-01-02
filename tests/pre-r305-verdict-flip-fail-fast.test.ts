/**
 * DEVEX-FRICTION-FIX b: the kernel fast guard runs the verdict-flip trailer guard beside contract-change, so a
 * deterministic verdict-flip rejection ends the R3-05 review early. The job-done side of it (the review is cancelled, the
 * reason is kept) is tests/red-check-stops-review.test.ts.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const GATE_CLI = join(ROOT, 'scripts/lib/kovo-dispatch-kernel-overlap.mts')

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
  const r = spawnSync(process.execPath, [GATE_CLI, '--kernel-fast-guard-child', '--base', 'main'], {
    cwd: wt,
    env,
    encoding: 'utf8',
  })
  return { status: r.status, verdict: JSON.parse(r.stdout.trim()) as Record<string, any> }
}

test('real process: a verdict-flip trailer failure is a kernel fast guard verdict', t => {
  const failing = runGate(checkout(t, true))
  assert.equal(failing.status, 0)
  assert.equal(failing.verdict.kind, 'fail')
  assert.equal(failing.verdict.failure.reason, 'verdict-flip')
  assert.match(failing.verdict.failure.firstError, /^verdict-flip & gate-repair guard: .*FAIL/)
  assert.match(
    failing.verdict.failure.detail,
    /flips a pinned verdict without a Verdict-flip: trailer/,
  )
  const clean = runGate(checkout(t, false))
  assert.deepEqual([clean.status, clean.verdict], [0, { kind: 'pass', checks: 3, suites: 0 }])
})
