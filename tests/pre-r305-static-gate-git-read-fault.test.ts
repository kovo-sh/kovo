/**
 * Proof (P1 candidate 5, infra-fault-as-verdict): the kernel fast guard must treat a governance guard's
 * GATE_GIT_READ_FAILED_EXIT (3: a verdict-bearing git read failed, no verdict on the branch) as a `fault`, never a
 * branch `fail`. The guard stub runs the real `runGateFailingClosedOnGitRead` + `gateGitRead` primitive in a
 * checkout with no git repo, so its exit 3 comes from the production code path. The twin (exit 1, a real
 * trailer violation) must stay a `fail`.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const GATE_CLI = join(ROOT, 'scripts/lib/kovo-dispatch-kernel-overlap.mts')
const GATE_GIT = pathToFileURL(join(ROOT, 'scripts/lib/gate-git.mts')).href

/** A non-git checkout whose contract-change guard either hits a git-read failure or reports a violation. */
function checkout(
  t: { after: (fn: () => void) => void },
  mode: 'git-read-fault' | 'violation',
): string {
  const wt = mkdtempSync(join(tmpdir(), 'pre-r305-gitread-'))
  t.after(() => rmSync(wt, { recursive: true, force: true }))
  mkdirSync(join(wt, 'scripts'))
  const specs = [
    ['layer DAG ratchet', 'node', 'scripts/check-layer-boundaries.ts'],
    ['contract-change trailer lint', 'node', 'scripts/check-contract-change.mts', '--base', 'main'],
  ]
  const tsv = specs.map(s => s.join('\t')).join('\n')
  writeFileSync(
    join(wt, 'scripts/worker-gate.sh'),
    `#!/usr/bin/env bash\nprintf '%s\\n' '${tsv}'\n`,
  )
  chmodSync(join(wt, 'scripts/worker-gate.sh'), 0o755)
  writeFileSync(join(wt, 'scripts/check-layer-boundaries.ts'), 'process.exit(0)\n')
  const body =
    mode === 'git-read-fault'
      ? `import { gateGitRead, runGateFailingClosedOnGitRead } from ${JSON.stringify(GATE_GIT)}\n` +
        "process.exit(runGateFailingClosedOnGitRead('contract-change', false, () => " +
        "(gateGitRead(process.cwd(), ['diff', '--name-only', 'main...HEAD']), 0)))\n"
      : "console.log('contract-change [main...HEAD]: FAIL (K-1)')\nprocess.exit(1)\n"
  writeFileSync(join(wt, 'scripts/check-contract-change.mts'), body)
  return wt
}

const runGate = (wt: string) => {
  const env: NodeJS.ProcessEnv = { ...process.env, GIT_CEILING_DIRECTORIES: dirname(wt) }
  delete env.NODE_TEST_CONTEXT
  const r = spawnSync(process.execPath, [GATE_CLI, '--kernel-fast-guard-child', '--base', 'main'], {
    cwd: wt,
    env,
    encoding: 'utf8',
  })
  return { status: r.status, verdict: JSON.parse(r.stdout.trim()) as Record<string, any> }
}

test('real process: a contract-change git-read failure (exit 3) is a pre-R3-05 fault, not a branch fail', t => {
  const r = runGate(checkout(t, 'git-read-fault'))
  assert.match(JSON.stringify(r.verdict), /git read failed/, 'the guard took the real exit-3 path')
  assert.equal(
    r.verdict.kind,
    'fault',
    `exit 3 carries no verdict; got ${JSON.stringify(r.verdict)}`,
  )
  assert.equal(r.status, 0)
})

test('clean twin: a contract-change violation (exit 1) stays a pre-R3-05 fail', t => {
  const r = runGate(checkout(t, 'violation'))
  assert.equal(r.status, 0)
  assert.equal(r.verdict.kind, 'fail')
  assert.equal(r.verdict.failure.reason, 'contract-change')
})
