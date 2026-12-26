/**
 * ENCODE-LANDING-SPEED c: scripts/worker-self-check.sh runs the three ~0.1-1s merge-enqueue rejections locally, so a
 * worker fixes them in one turn instead of bouncing after a 20+ minute queue wait:
 *   - STALE_REVERT (the real scripts/lib/stale-revert-guard.mts CLI, exit 75 = INCONCLUSIVE, never a pass);
 *   - the per-commit Parity-case / Contract-change trailer (the real scripts/self-check-kernel-parity.sh -> the real
 *     scripts/check-contract-change.ts, always run: the checker alone decides kernel membership) and, in the same step,
 *     the TP-twin rule (stubbed here; the real one runs in self-check-tp-twins.test.ts);
 *   - the zero-contention registries / generated-index ratchet, run with `--base <fork point>`.
 * The real self-check runs in a temp git checkout; only tsc, oxfmt, test selection, the static ratchets and the
 * kernel purity / manifest freshness and the zero-contention checker are stubs (its own behavior is pinned by its suites; here: wiring + base + failure surfacing).
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { SELF_CHECK_RUN, SELF_CHECK_SELECT, selectionStub } from './helpers/self-check-checkout.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const REAL = [
  'scripts/worker-self-check.sh',
  'scripts/self-check-kernel-parity.sh',
  'scripts/check-contract-change.ts',
  'scripts/kernel-manifest-membership.ts',
  'scripts/lib/gate-git.mts',
  'scripts/lib/git-commit-trailers.mts',
  'scripts/lib/kernel-post-review.ts',
  'scripts/lib/stale-revert-guard.mts',
  'scripts/lib/merge-infra-spawn-sync.mts',
  'scripts/lib/merge-infra-verdict.mts',
]
const KERNEL_FILE = 'src/server/kernel/k.ts'
const stub = (lines: readonly string[], code: number) =>
  `${lines.map(l => `console.log(${JSON.stringify(l)})`).join('\n')}\nprocess.exit(${code})\n`
/** The zero-contention stub echoes its argv and exits $ZC_RC (default 0). */
const ZC_STUB =
  'console.log("zero-contention argv: " + process.argv.slice(2).join(" "))\n' +
  'if (process.env.ZC_RC === "1") console.log("FAIL oracle-modules x.ts is stale")\n' +
  'process.exit(Number(process.env.ZC_RC ?? 0))\n'

/** The review-gate stub echoes its argv and fails with the rule's message when $TWIN_RC is 1. */
const TWIN_STUB =
  'console.log("twin argv: " + process.argv.slice(2).join(" "))\n' +
  'if (process.env.TWIN_RC === "1") console.error("  - Rejecting FP pin \\"veto-fp\\" has no confirming TP twin")\n' +
  'process.exit(Number(process.env.TWIN_RC ?? 0))\n'

function checkout(t: { after(fn: () => void): void }) {
  const dir = mkdtempSync(join(tmpdir(), 'self-check-hygiene-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const put = (rel: string, body: string) => {
    mkdirSync(dirname(join(dir, rel)), { recursive: true })
    writeFileSync(join(dir, rel), body)
  }
  for (const rel of REAL) {
    mkdirSync(dirname(join(dir, rel)), { recursive: true })
    copyFileSync(join(ROOT, rel), join(dir, rel))
  }
  put('scripts/lib/prefer-mise-node.sh', 'prefer_mise_node() { :; }\n')
  put('scripts/check-oxfmt-changed.mjs', stub(['oxfmt-changed: OK'], 0))
  put('scripts/lib/pre-enqueue-static-ratchets.mts', stub(['static ratchets: PASS'], 0))
  put('scripts/check-zero-contention-registries.ts', ZC_STUB)
  put('scripts/check-kernel-review.ts', TWIN_STUB)
  put('node_modules/typescript/bin/tsc', stub([], 0))
  put(SELF_CHECK_SELECT, selectionStub([]))
  put(SELF_CHECK_RUN, '')
  put('scripts/check-kernel-purity.ts', stub(['kernel purity: OK'], 0))
  put('scripts/gen-kernel-manifest.ts', stub(['kernel manifest: fresh'], 0))
  put('scripts/kernel-manifest.json', JSON.stringify({ version: 1, files: [KERNEL_FILE] }))
  put(KERNEL_FILE, 'export const k = 1\n')
  put('tests/x.test.ts', 'v1\n')
  put('.gitignore', 'node_modules/\n')
  const git = (...args: string[]) =>
    execFileSync('git', ['-c', 'user.email=t@example.test', '-c', 'user.name=t', ...args], {
      cwd: dir,
      encoding: 'utf8',
    }).trim()
  git('init', '-q', '-b', 'main')
  git('add', '-A')
  git('commit', '-q', '-m', 'root')
  // A first-parent landing on main that supersedes tests/x.test.ts v1.
  put('tests/x.test.ts', 'v2\n')
  git('commit', '-qam', 'land: x v2')
  git('checkout', '-q', '-b', 'agents/w')
  const commit = (files: Record<string, string>, msg: string) => {
    for (const [rel, body] of Object.entries(files)) put(rel, body)
    git('add', '-A')
    git('commit', '-q', '-m', msg)
  }
  return { dir, commit }
}

const selfCheck = (dir: string, env: NodeJS.ProcessEnv = {}) => {
  const e: NodeJS.ProcessEnv = { ...process.env, TMPDIR: dir, ...env }
  delete e.NODE_TEST_CONTEXT
  delete e.KOVO_WORKER_BRIEF
  delete e.KOVO_GATE_BASE_REF
  return spawnSync('bash', ['scripts/worker-self-check.sh', '--base', 'main'], {
    cwd: dir,
    env: e,
    encoding: 'utf8',
  })
}
const failedSteps = (out: string) => /^worker-self-check: FAILED_STEPS=(.*)$/m.exec(out)?.[1] ?? ''
const HYGIENE = 'merge-enqueue hygiene (stale-revert, zero-contention registries)'
const TRAILERS = 'per-commit Parity-case / Contract-change trailers + TP twins'

test('real process: a clean branch passes all three hygiene guards (zero-contention gets the fork point)', t => {
  const { dir, commit } = checkout(t)
  commit({ 'src/a.ts': 'export const a = 1\n' }, 'feat: a')
  const r = selfCheck(dir)
  assert.equal(r.status, 0, r.stdout + r.stderr)
  assert.match(r.stdout, /^stale-revert: PASS \(no superseded content restored vs main\)$/m)
  assert.match(r.stdout, /^contract-change \[.*\]: PASS \(no confirmation-kernel files changed/m)
  assert.match(r.stdout, /^zero-contention argv: --root .+ --base [0-9a-f]{40}$/m)
  assert.match(r.stdout, /worker-self-check: OK in \d+s\s*$/)
})

test('real process: restoring superseded content fails the hygiene step with STALE_REVERT + remediation', t => {
  const { dir, commit } = checkout(t)
  commit({ 'tests/x.test.ts': 'v1\n' }, 'oops: stale copy')
  const r = selfCheck(dir)
  assert.equal(r.status, 1, r.stdout + r.stderr)
  assert.equal(failedSteps(r.stdout), HYGIENE)
  assert.match(
    r.stdout,
    /^STALE_REVERT tests\/x\.test\.ts \(reintroduces [0-9a-f]{12} content, superseded by /m,
  )
  assert.match(r.stdout, /add `Revert-of: [0-9a-f]{12}` to a branch commit/)
  assert.match(r.stdout, /git checkout main -- tests\/x\.test\.ts/)
})

test('real process: an explicit Revert-of trailer exempts the restore', t => {
  const { dir, commit } = checkout(t)
  const landing = execFileSync('git', ['rev-parse', 'main'], { cwd: dir, encoding: 'utf8' }).trim()
  commit({ 'tests/x.test.ts': 'v1\n' }, `revert x v2\n\nRevert-of: ${landing}`)
  const r = selfCheck(dir)
  assert.equal(r.status, 0, r.stdout + r.stderr)
  assert.match(r.stdout, /^stale-revert: PASS/m)
})

test('real process: a kernel commit without a trailer fails the trailer step with the exact requirement', t => {
  const { dir, commit } = checkout(t)
  commit({ [KERNEL_FILE]: 'export const k = 2\n' }, 'feat: kernel tweak')
  const r = selfCheck(dir)
  assert.equal(r.status, 1, r.stdout + r.stderr)
  assert.equal(failedSteps(r.stdout), TRAILERS)
  assert.match(r.stdout, /"Contract-change: <id> <reason>" commit trailer/)
})

test('real process: a missing TP twin fails the trailer step on a non-kernel branch, message in the summary', t => {
  const { dir, commit } = checkout(t)
  commit({ 'src/a.ts': 'export const a = 1\n' }, 'feat: a')
  const r = selfCheck(dir, { TWIN_RC: '1' })
  assert.equal(r.status, 1, r.stdout + r.stderr)
  assert.equal(failedSteps(r.stdout), TRAILERS)
  assert.match(r.stdout, /^twin argv: --tp-twins-only --root .+ --base [0-9a-f]{40}$/m)
  assert.match(r.stdout, /^ {3}\| .*"veto-fp" has no confirming TP twin$/m)
})

test('real process: a Contract-change trailer satisfies the trailer step', t => {
  const { dir, commit } = checkout(t)
  commit({ [KERNEL_FILE]: 'export const k = 2\n' }, 'feat: kernel\n\nContract-change: C-1 widen k')
  const r = selfCheck(dir)
  assert.equal(r.status, 0, r.stdout + r.stderr)
  assert.match(r.stdout, /^contract-change \[.*\]: PASS \(1 confirmation-kernel file\(s\) covered/m)
})

test('real process: a zero-contention registry failure is surfaced in the hygiene step', t => {
  const { dir, commit } = checkout(t)
  commit({ 'src/a.ts': 'export const a = 1\n' }, 'feat: a')
  const r = selfCheck(dir, { ZC_RC: '1' })
  assert.equal(r.status, 1, r.stdout + r.stderr)
  assert.equal(failedSteps(r.stdout), HYGIENE)
  assert.match(r.stdout, /^ {3}\| FAIL oracle-modules x\.ts is stale$/m)
})

test('real process: a stale-revert exit 75 is INCONCLUSIVE in the self-check, never OK nor FAILED', t => {
  const { dir, commit } = checkout(t)
  commit({ 'src/a.ts': 'export const a = 1\n' }, 'feat: a')
  writeFileSync(
    join(dir, 'scripts/lib/stale-revert-guard.mts'),
    stub(['stale-revert: INCONCLUSIVE'], 75),
  )
  const r = selfCheck(dir)
  assert.equal(r.status, 0, r.stdout + r.stderr)
  assert.match(
    r.stdout,
    new RegExp(`^worker-self-check: INCONCLUSIVE_STEPS=${HYGIENE.replace(/[()]/g, '\\$&')}`, 'm'),
  )
  assert.doesNotMatch(r.stdout, /FAILED/)
  assert.match(r.stdout, /worker-self-check: INCONCLUSIVE in \d+s\s*$/)
})

test('real process: the stale-revert CLI is INCONCLUSIVE (exit 75) when the guard has no verdict', t => {
  const { dir } = checkout(t)
  execFileSync('git', ['checkout', '-q', '--orphan', 'orphan'], { cwd: dir })
  execFileSync(
    'git',
    ['-c', 'user.email=t@example.test', '-c', 'user.name=t', 'commit', '-q', '-m', 'orphan'],
    { cwd: dir },
  )
  const env: NodeJS.ProcessEnv = { ...process.env }
  delete env.NODE_TEST_CONTEXT
  const r = spawnSync(
    process.execPath,
    ['scripts/lib/stale-revert-guard.mts', '--repo', dir, '--target', 'agents/w'],
    { cwd: dir, env, encoding: 'utf8' },
  )
  assert.equal(r.status, 75, r.stdout + r.stderr)
  assert.match(r.stdout, /^stale-revert: INCONCLUSIVE /m)
})

test('real process: a file the run creates at the worktree root fails the root-hygiene step by name', t => {
  const { dir, commit } = checkout(t)
  commit({ 'src/a.ts': 'export const a = 1\n' }, 'feat: a')
  // An untracked root file present BEFORE the run is the worker's own, never reported.
  writeFileSync(join(dir, 'notes.txt'), 'mine\n')
  // A step (here the tsc stub) that treats argv words as file names in its cwd, like a leaky engine shim.
  writeFileSync(
    join(dir, 'node_modules/typescript/bin/tsc'),
    'require("node:fs").writeFileSync("-c", "")\nrequire("node:fs").writeFileSync("import os, stat\\nx", "")\n',
  )
  const r = selfCheck(dir)
  assert.equal(r.status, 1, r.stdout + r.stderr)
  assert.equal(failedSteps(r.stdout), 'worktree-root hygiene (no files created by the run)')
  assert.match(r.stdout, /created 2 untracked file\(s\) at the worktree root/)
  assert.match(r.stdout, /^ {3}- -c$/m)
  assert.match(r.stdout, /^ {3}- \$'import os, stat\\nx'$/m)
  assert.doesNotMatch(r.stdout, /notes\.txt/)
})

test('real process: a run that writes nothing at the root passes the root-hygiene step', t => {
  const { dir, commit } = checkout(t)
  commit({ 'src/a.ts': 'export const a = 1\n' }, 'feat: a')
  writeFileSync(join(dir, 'notes.txt'), 'mine\n')
  const r = selfCheck(dir)
  assert.equal(r.status, 0, r.stdout + r.stderr)
  assert.match(r.stdout, /^no new untracked files at the worktree root$/m)
})
