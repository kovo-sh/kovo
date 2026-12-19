/**
 * BL-FACTORY-SPEEDUP a (gate-speed-3cb7c5289c):
 *  - the gate graph selector scopes a BRAND-NEW kernel-named / kernel-tagged test (absent from the base tree): the
 *    new test + `tests/kernel-parity-pin.test.ts` + the changed files' import closure, never the FULL inventory;
 *  - a modified or deleted existing kernel test, or an unresolvable base ref, still fails closed to FULL;
 *  - the R3-05 reviewer's pin-only delta (parity corpus / pin signatures / a new top-level test) maps to the pinned
 *    fast check, while any src/** edit in the review delta forces the full KERNEL_REVIEW_OVERLAP_RERUN.
 * Hermetic temp git repos; the real `worker-gate.sh --print-plan` process drives the end-to-end case.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  realpathSync,
  rmSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { selectMergeGateTests } from '../scripts/lib/gate-graph-select.mts'
import {
  defaultGit,
  pinOnlyReviewDelta,
  reviewDelta,
} from '../scripts/lib/kovo-dispatch-kernel-overlap.mts'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const PIN = 'tests/kernel-parity-pin.test.ts'
const NEW_KERNEL_TEST = 'tests/kernel-foo.test.ts'

function scratch(t: TestContext, prefix: string): string {
  const base = join(homedir(), '.cache', 'kovo', 'tmp')
  mkdirSync(base, { recursive: true })
  const dir = realpathSync(mkdtempSync(join(base, prefix)))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** main (base) + `batch` checked out; src/m.ts has importer alpha, beta is unrelated, two kernel tests exist. */
function graphRepo(t: TestContext) {
  const repo = scratch(t, 'gate-new-kernel-test-')
  const git = (...args: string[]) =>
    execFileSync('git', args, { cwd: repo, encoding: 'utf8' }).trim()
  const put = (path: string, content: string) => {
    mkdirSync(dirname(join(repo, path)), { recursive: true })
    writeFileSync(join(repo, path), content)
  }
  git('init', '-q', '-b', 'main')
  git('config', 'user.name', 'Gate Test')
  git('config', 'user.email', 'gate-test@example.invalid')
  put('.gitignore', '/node_modules/\n/.kovo/\n')
  put('src/m.ts', 'export const m = 1\n')
  put('src/other.ts', 'export const other = 2\n')
  put('tests/alpha.test.ts', "import { m } from '../src/m.ts'\nvoid m\n")
  put('tests/beta.test.ts', "import { other } from '../src/other.ts'\nvoid other\n")
  put(PIN, 'export {}\n')
  put('tests/kernel-existing.test.ts', 'export {}\n')
  mkdirSync(join(repo, 'scripts/lib'), { recursive: true })
  copyFileSync(join(ROOT, 'scripts/worker-gate.sh'), join(repo, 'scripts/worker-gate.sh'))
  symlinkSync(
    join(ROOT, 'scripts/lib/gate-graph-select.mts'),
    join(repo, 'scripts/lib/gate-graph-select.mts'),
  )
  for (const name of ['gen-kernel-manifest.ts', 'test-tiers.ts'])
    symlinkSync(join(ROOT, 'scripts', name), join(repo, 'scripts', name))
  put('scripts/kernel-manifest.json', '{"version":1,"files":["scripts/protected.mts"]}\n')
  put('scripts/protected.mts', 'export {}\n')
  git('add', '-A')
  git('commit', '-qm', 'base')
  git('checkout', '-qb', 'batch')
  return { repo, git, put }
}

test('brand-new kernel test (A) scopes to itself + parity pin + closure, not FULL', t => {
  const { repo, put } = graphRepo(t)
  put('src/m.ts', 'export const m = 10\n')
  put(NEW_KERNEL_TEST, "import { m } from '../src/m.ts'\nvoid m\n")
  const sel = selectMergeGateTests(repo, ['src/m.ts', NEW_KERNEL_TEST], 'main')
  assert.equal(sel.kind, 'graph', sel.reason)
  if (sel.kind !== 'graph') return
  for (const f of [NEW_KERNEL_TEST, PIN, 'tests/alpha.test.ts'])
    assert.ok(sel.selectedTests.includes(f), `${f} selected: ${sel.selectedTests}`)
  assert.ok(!sel.selectedTests.includes('tests/beta.test.ts'), 'beta sits outside the closure')
  assert.ok(sel.selectedTests.length < sel.fastTestCount, 'not the full inventory')
  assert.match(sel.reason, /brand-new kernel test\(s\) scoped: tests\/kernel-foo\.test\.ts/)

  // A brand-new kernel-TAGGED test (non-kernel name) is scoped the same way.
  put('tests/gamma.test.ts', '// @kernel\nexport {}\n')
  const tagged = selectMergeGateTests(repo, ['src/m.ts', 'tests/gamma.test.ts'], 'main')
  assert.equal(tagged.kind, 'graph', tagged.reason)
  if (tagged.kind === 'graph') assert.ok(tagged.selectedTests.includes('tests/gamma.test.ts'))
})

test('modified (M) or deleted (D) existing kernel tests and bad base refs still fail closed to FULL', t => {
  const { repo, put } = graphRepo(t)
  put('src/m.ts', 'export const m = 10\n')
  put(PIN, 'export {}\n// edited\n')
  assert.deepEqual(selectMergeGateTests(repo, ['src/m.ts', PIN], 'main'), {
    kind: 'full',
    reason: `touches protected test: ${PIN}`,
  })
  unlinkSync(join(repo, 'tests/kernel-existing.test.ts'))
  const deleted = selectMergeGateTests(repo, ['src/m.ts', 'tests/kernel-existing.test.ts'], 'main')
  assert.deepEqual(deleted, {
    kind: 'full',
    reason: 'touches protected test: tests/kernel-existing.test.ts',
  })
  // An existing test that gains a kernel tag is a modification, not a new file.
  put('tests/beta.test.ts', "// @kernel\nimport { other } from '../src/other.ts'\nvoid other\n")
  const tagged = selectMergeGateTests(repo, ['src/m.ts', 'tests/beta.test.ts'], 'main')
  assert.deepEqual(tagged, {
    kind: 'full',
    reason: 'touches kernel-tagged test: tests/beta.test.ts',
  })
  // An unresolvable base ref never reads as "absent from base".
  put(NEW_KERNEL_TEST, 'export {}\n')
  const badBase = selectMergeGateTests(repo, ['src/m.ts', NEW_KERNEL_TEST], 'no-such-ref')
  assert.equal(badBase.kind, 'full')
  assert.match(badBase.reason, /graph selection error \(fail-closed\)/)
})

test('worker-gate.sh --print-plan takes the graph lane for a committed brand-new kernel test', t => {
  const { repo, git, put } = graphRepo(t)
  put('src/m.ts', 'export const m = 10\n')
  put(NEW_KERNEL_TEST, "import { m } from '../src/m.ts'\nvoid m\n")
  git('add', '-A')
  git('commit', '-qm', 'feat: new kernel test')
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    KOVO_GATE_FULL: '0',
    KOVO_GATE_SLICED: '1',
    KOVO_GATE_SHARD_NODES: '0',
    KOVO_GATE_BASE_REF: 'main',
    KOVO_MERGE_STREAM_BASE: 'main',
  }
  delete env.NODE_TEST_CONTEXT
  const r = spawnSync('bash', ['scripts/worker-gate.sh', '--print-plan'], {
    cwd: repo,
    env,
    timeout: 4_000,
    encoding: 'utf8',
  })
  assert.equal(r.status, 0, `${r.stdout}${r.stderr}`)
  const plan = JSON.parse(r.stdout) as { mode: string; scopedTestFiles: string[] }
  assert.equal(plan.mode, 'graph')
  for (const f of [NEW_KERNEL_TEST, PIN, 'tests/alpha.test.ts'])
    assert.ok(plan.scopedTestFiles.includes(f), `${f} in ${plan.scopedTestFiles}`)
  assert.ok(!plan.scopedTestFiles.includes('tests/beta.test.ts'))
})

test('R3-05 pin-only review delta skips the full overlap rerun; a src/** review edit forces it', t => {
  const { repo, git, put } = graphRepo(t)
  const head0 = git('rev-parse', 'HEAD')
  put('tests/parity/corpus/r305-x.json', '{}\n')
  put('tests/parity/pin-signatures/r305-x.json', '{}\n')
  put('tests/kernel-review-pin.test.ts', 'export {}\n')
  git('add', '-A')
  git('commit', '-qm', 'review: pin fp case')
  const pinHead = git('rev-parse', 'HEAD')
  const pinned = pinOnlyReviewDelta(reviewDelta(defaultGit, repo, head0, pinHead))
  assert.ok(pinned, 'pin-only delta takes the pinned fast check')
  for (const f of [PIN, 'tests/kernel-review-pin.test.ts'])
    assert.ok(pinned.includes(f), `${f} in ${pinned}`)

  put('src/m.ts', 'export const m = 11\n')
  git('commit', '-qam', 'review: src edit')
  const srcHead = git('rev-parse', 'HEAD')
  assert.equal(pinOnlyReviewDelta(reviewDelta(defaultGit, repo, head0, srcHead)), null)
  assert.equal(pinOnlyReviewDelta(reviewDelta(defaultGit, repo, pinHead, srcHead)), null)
  assert.equal(pinOnlyReviewDelta(reviewDelta(defaultGit, repo, head0, 'no-such-ref')), null)
})
