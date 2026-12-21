/**
 * QA 9bbe1d4c0 (infra faults graded as branch failures, third cycle): worker-gate's static-lane rc classifier graded a
 * gate shell status with `childVerdict(shellExit(rc), 'static lane', code => code === 0)`, so a check's usage /
 * top-level-catch exit 2 printed FAIL and blamed the branch. Pins (1) the real `merge-gate-phases.mts static-rc` CLI
 * grades through the static checks' declared exits (2 is INFRA), (2) gate-exit-verdict-allowlist flags a gate-exit
 * predicate in childVerdict's parse slot but never a parse that reads the run, and (3) gate-grader-base-pinned follows
 * a `for ... of` binding to the guard list's script literals. Real process + synthetic trees, <2s.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { createRepoContext, type RepoInvariant } from '../scripts/check-repo-invariants.mts'
import { invariant as exitAllowlist } from '../scripts/static-invariants/gate-exit-verdict-allowlist.mts'
import { invariant as basePinned } from '../scripts/static-invariants/gate-grader-base-pinned.mts'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const CLI = join(ROOT, 'scripts', 'lib', 'merge-gate-phases.mts')

function check(rule: RepoInvariant, files: Readonly<Record<string, string>>): readonly string[] {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-exit-allowlist-'))
  try {
    for (const [rel, text] of Object.entries(files)) {
      mkdirSync(dirname(join(dir, rel)), { recursive: true })
      writeFileSync(join(dir, rel), text)
    }
    return rule.check(createRepoContext(dir))
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

test('static-rc grades a static lane through its declared exits: a usage exit 2 is INFRA, never FAIL', () => {
  const tokens = ['0', '1', '2', '75', '124', '127', '137', 'ABORTED', 'CRASHED']
  const { NODE_TEST_CONTEXT: _ctx, ...env } = process.env
  const r = spawnSync(process.execPath, [CLI, 'static-rc', ...tokens], { encoding: 'utf8', env })
  assert.equal(r.status, 0, r.stderr)
  assert.deepEqual(r.stdout.trim().split('\n'), [
    'PASS',
    'FAIL',
    'INFRA',
    'INFRA',
    'INFRA',
    'INFRA',
    'INFRA',
    'ABORTED',
    'INFRA',
  ])
})

test('a gate-exit predicate grading a shell status is flagged; a parse that reads the run is not', () => {
  const head = "import { childVerdict, closeExit, shellExit } from './merge-infra-verdict.mts'\n"
  const flagged = (body: string) => check(exitAllowlist, { 'scripts/lib/x.mts': head + body })
  assert.equal(
    flagged("export const f = rc => childVerdict(shellExit(rc), 'lane', code => code === 0)\n")
      .length,
    1,
  )
  assert.equal(
    flagged("export const f = rc => childVerdict(shellExit(rc), 'lane', code => code)\n").length,
    1,
  )
  assert.equal(
    flagged(
      "export function f(rc) {\n  const exit = shellExit(rc)\n  return childVerdict(exit, 'l', () => true)\n}\n",
    ).length,
    1,
  )
  assert.deepEqual(
    flagged("export const f = (rc, o) => childVerdict(shellExit(rc), 'l', c => (c ? null : o))\n"),
    [],
  )
  assert.deepEqual(
    flagged("export const f = rc => childVerdict(shellExit(rc), 'l', () => null)\n"),
    [],
  )
  assert.deepEqual(
    flagged(
      "export const f = r => childVerdict(closeExit(r.status, r.signal, ''), 'git', c => c === 0)\n",
    ),
    [],
  )
})

test('a closed predicate grading a ChildExit-typed parameter is flagged; a tool probe local is not', () => {
  const head =
    "import { childVerdict, closeExit, type ChildExit } from './merge-infra-verdict.mts'\n"
  const flagged = (body: string) => check(exitAllowlist, { 'scripts/lib/x.mts': head + body })
  // QA 0c835546a: the replay child's crash exit 1 / 2 graded as a review outcome.
  assert.equal(
    flagged(
      "export function f(id: string, exit: ChildExit) {\n  return childVerdict(exit, 'replay child', code => code)\n}\n",
    ).length,
    1,
  )
  assert.equal(
    flagged("export const f = (exit: ChildExit) => childVerdict(exit, 'c', () => true)\n").length,
    1,
  )
  assert.deepEqual(
    flagged(
      "export function f(exit: ChildExit) {\n  return childVerdict(exit, 'c', code => (code === 0 ? code : null))\n}\n",
    ),
    [],
  )
  assert.deepEqual(
    flagged(
      "export function f(r) {\n  const exit: ChildExit = closeExit(r.status, r.signal, '')\n  return childVerdict(exit, 'git', c => c === 0)\n}\n",
    ),
    [],
  )
})

test('the live tree: no gate grades a shell status with a predicate; no gate runs a for-of guard from the candidate', () => {
  const ctx = createRepoContext(ROOT)
  assert.deepEqual(exitAllowlist.check(ctx), [])
  assert.deepEqual(basePinned.check(ctx), [])
})

test('gate-grader-base-pinned follows a for-of binding to the guard list script literal', () => {
  const src = [
    "import { spawnSync } from 'node:child_process'",
    "import { join } from 'node:path'",
    "const GUARDS = [{ script: 'scripts/check-contract-change.ts' }]",
    'export function run(wt) {',
    '  for (const g of GUARDS) spawnSync(process.execPath, [join(wt, g.script)], { cwd: wt })',
    '}',
    '',
  ].join('\n')
  assert.equal(check(basePinned, { 'scripts/lib/pre-enqueue-fixture.mts': src }).length, 1)
})
