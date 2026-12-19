/**
 * CPU-RADICAL-EFFICIENCY: a — a confirmation-kernel diff no longer forces every fast suite. `worker-gate.sh` (the
 * non-preflight graph lanes) selects `computeImpactedTests(..., { kernelScope: 'kernel-core' })`:
 *
 *   the changed files' reverse-import closure (+ always-on spine and opaque suites)
 *   ∪ every test importing ANY `scripts/kernel-manifest.json` file (directly or through tests/** helpers)
 *   ∪ every kernel/parity/contract/invariant/r305-named, kernel-critical, or `@kernel`-tagged suite.
 *
 * It fails closed to FULL for KOVO_GATE_FORCE_FULL=1 / KOVO_GATE_FULL=1, gate tooling / package / tsconfig changes,
 * an opaque (unresolvable dynamic import) or deleted changed test, a missing safety-core anchor suite, and a kernel
 * manifest failing strict verification (checked by gate-graph-select before the lane is chosen). Covered here through
 * the real `worker-gate.sh` over a fixture repo; tests/test-impact-kernel-closure-real-repo.test.ts covers the same
 * lane on the real repo graph.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, before, beforeEach, describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const ANCHORS = [
  'tests/kernel-parity-pin.test.ts',
  'tests/sys-contract-canary.test.ts',
  'tests/verification-lead-lattice-and-admission.test.ts',
]

/**
 * ONE fixture repo per file, shared by every case: `reset` restores the committed base tree (tracked edits, staged
 * deletions, untracked files) between cases, so each case starts from the same `batch` checkout a fresh build gives.
 */
function scratchRepoDir(): string {
  const base = join(homedir(), '.cache', 'kovo', 'tmp')
  mkdirSync(base, { recursive: true })
  return realpathSync(mkdtempSync(join(base, 'kernel-core-')))
}

function fixtureRepo(repo: string) {
  const git = (...args: string[]) => execFileSync('git', args, { cwd: repo, encoding: 'utf8' })
  const put = (path: string, content: string) => {
    mkdirSync(dirname(join(repo, path)), { recursive: true })
    writeFileSync(join(repo, path), content)
  }
  git('init', '-q', '-b', 'main')
  git('config', 'user.name', 'Gate Test')
  git('config', 'user.email', 'gate-test@example.invalid')
  put('.gitignore', '/node_modules/\n/.kovo/\n')
  put('src/server/kernel/oracle.ts', 'export const k = 1\n')
  put('src/server/kernel/other.ts', 'export const o = 1\n')
  put('src/server/discovery/topo.ts', 'export const topo = 1\n')
  put(
    'scripts/kernel-manifest.json',
    '{"version":1,"files":["src/server/kernel/oracle.ts","src/server/kernel/other.ts"]}\n',
  )
  put('tests/oracle.test.ts', "import { k } from '../src/server/kernel/oracle.ts'\nvoid k\n")
  put('tests/helpers/other-helper.ts', "export { o } from '../../src/server/kernel/other.ts'\n")
  put('tests/other-via-helper.test.ts', "import { o } from './helpers/other-helper.ts'\nvoid o\n")
  put('tests/tagged.test.ts', '// @kernel\nexport {}\n')
  put('tests/api-contract-shape.test.ts', 'export {}\n')
  put('tests/topo.test.ts', "import { topo } from '../src/server/discovery/topo.ts'\nvoid topo\n")
  put('tests/ui-unrelated.test.ts', 'export {}\n')
  for (const anchor of ANCHORS) put(anchor, 'export {}\n')
  mkdirSync(join(repo, 'scripts/lib'), { recursive: true })
  copyFileSync(join(ROOT, 'scripts/worker-gate.sh'), join(repo, 'scripts/worker-gate.sh'))
  for (const name of [
    'lib/gate-graph-select.mts',
    'lib/test-impact.ts',
    'gen-kernel-manifest.ts',
    'test-tiers.ts',
  ])
    symlinkSync(join(ROOT, 'scripts', name), join(repo, 'scripts', name))
  git('add', '-A')
  git('commit', '-qm', 'base')
  git('checkout', '-qb', 'batch')
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    KOVO_GATE_FULL: '0',
    KOVO_GATE_FORCE_FULL: '0',
    KOVO_GATE_SLICED: '1',
    KOVO_GATE_SHARD_NODES: '0',
    KOVO_GATE_BASE_REF: 'main',
    KOVO_MERGE_STREAM_BASE: '',
  }
  delete env.NODE_TEST_CONTEXT
  const plan = (extra: NodeJS.ProcessEnv = {}, flags: string[] = []) => {
    const r = spawnSync('bash', ['scripts/worker-gate.sh', '--print-plan', ...flags], {
      cwd: repo,
      env: { ...env, ...extra },
      // Hang guard only, not a speed assertion: a --print-plan is CPU-bound node + git work whose wall time scales
      // with gate load, so a tight budget (formerly 4s) failed under concurrency while passing isolated.
      timeout: 45_000,
      encoding: 'utf8',
    })
    assert.equal(
      r.status,
      0,
      `status=${r.status} signal=${r.signal} ${r.error ?? ''}\n${r.stdout}${r.stderr}`,
    )
    return JSON.parse(r.stdout) as {
      mode: string
      reason: string
      fastTestMode: string
      scopedTestFiles: string[]
    }
  }
  const reset = () => {
    git('reset', '-q', '--hard', 'HEAD')
    git('clean', '-fdq')
  }
  return { git, put, plan, reset }
}

describe('worker-gate.sh kernel-core lane (real process)', () => {
  let repo = ''
  let fixture: ReturnType<typeof fixtureRepo>
  before(() => {
    repo = scratchRepoDir()
    fixture = fixtureRepo(repo)
  })
  after(() => {
    if (repo) rmSync(repo, { recursive: true, force: true })
  })
  beforeEach(() => fixture.reset())

  test('a kernel edit takes the scoped graph lane with closure + kernel core; unrelated suites drop', () => {
    const { put, plan } = fixture
    put('src/server/kernel/oracle.ts', 'export const k = 10\n')
    const merge = plan({ KOVO_MERGE_STREAM_BASE: 'main' })
    assert.equal(merge.mode, 'graph', merge.reason)
    assert.equal(merge.fastTestMode, 'scoped')
    assert.match(
      merge.reason,
      /^merge gate kernel-core \(1 kernel file\(s\)\), graph-scoped: 7\/9 fast tests/,
    )
    // other-via-helper reaches a DIFFERENT kernel file through a tests/** helper: outside the changed file's closure.
    assert.deepEqual(merge.scopedTestFiles, [
      'tests/api-contract-shape.test.ts',
      'tests/kernel-parity-pin.test.ts',
      'tests/oracle.test.ts',
      'tests/other-via-helper.test.ts',
      'tests/sys-contract-canary.test.ts',
      'tests/tagged.test.ts',
      'tests/verification-lead-lattice-and-admission.test.ts',
    ])
    for (const out of ['tests/topo.test.ts', 'tests/ui-unrelated.test.ts'])
      assert.ok(!merge.scopedTestFiles.includes(out), `${out} dropped`)
    assert.equal(plan().mode, 'graph', 'standalone gate scopes too')
    assert.equal(plan({}, ['--preflight']).mode, 'full', 'preflight keeps its own selector')
  })

  test('force-full, gate tooling, deleted test, missing anchor, and a broken manifest fail closed to FULL', () => {
    const { git, put, plan } = fixture
    put('src/server/kernel/oracle.ts', 'export const k = 10\n')
    const kernelWhy = /touches confirmation-kernel file: src\/server\/kernel\/oracle\.ts$/
    const forced = plan({ KOVO_GATE_FORCE_FULL: '1' })
    assert.equal(forced.mode, 'full')
    assert.match(forced.reason, /^forced full gate/)

    put('scripts/worker-gate.sh', `${git('show', 'HEAD:scripts/worker-gate.sh')}\n`)
    assert.match(plan().reason, /hard-protected/)
    git('checkout', '-q', '--', 'scripts/worker-gate.sh')

    git('rm', '-q', 'tests/topo.test.ts')
    const deleted = plan()
    assert.equal(deleted.mode, 'full')
    assert.match(
      deleted.reason,
      /kernel-core lane fails closed .*: tests\/topo\.test\.ts; touches confirmation-kernel/,
    )
    git('reset', '-q', 'HEAD', '--', 'tests/topo.test.ts')
    git('checkout', '-q', '--', 'tests/topo.test.ts')

    put('tests/dyn.test.ts', "const name = process.argv[2] ?? ''\nawait import(name)\n")
    const opaque = plan()
    assert.equal(opaque.mode, 'full')
    assert.match(
      opaque.reason,
      /kernel-core lane fails closed .*: tests\/dyn\.test\.ts; touches confirmation-kernel/,
    )
    git('clean', '-fq', '--', 'tests/dyn.test.ts')

    git('rm', '-q', 'tests/sys-contract-canary.test.ts')
    const anchor = plan()
    assert.equal(anchor.mode, 'full')
    assert.match(anchor.reason, /missing safety anchor\): tests\/sys-contract-canary\.test\.ts; /)
    assert.match(anchor.reason, kernelWhy)
    git('reset', '-q', 'HEAD', '--', 'tests/sys-contract-canary.test.ts')
    git('checkout', '-q', '--', 'tests/sys-contract-canary.test.ts')

    put('scripts/kernel-manifest.json', '{"version":1,"files":[]}\n')
    const broken = plan()
    assert.equal(broken.mode, 'full', broken.reason)
    assert.equal(broken.fastTestMode, 'full')
    assert.match(broken.reason, /graph selection error \(fail-closed\): .*kernel-manifest/)
  })
})
