/**
 * Rung-1 (<5s) guard for the gate's graph lane on ordinary `src/**` code (TRAIN-SPEED b), over the real
 * `worker-gate.sh --print-plan` / scope banner in a scratch repo and the real repo graph:
 *   - a `src/server/discovery/**` edit takes the graph lane in merge AND standalone gates with exactly its dependent
 *     suites + the always-on spine, even when that closure is a large share of the fast suite (no ratio fallback),
 *     and `FAST_LANE=graph` names the lane reason;
 *   - a confirmation-kernel edit keeps the full lane (fail closed), an unresolvable import makes only its file opaque;
 *     preflight is unchanged;
 *   - a `src/server/boundary/**` edit takes the graph lane (its importer, not an unrelated suite), while an edit to the
 *     gate's own selection machinery (`scripts/worker-gate.sh`) keeps the full lane;
 *   - a scoped npm package template path (`` require.resolve(`@scope/pkg/${name}`) ``) is not an opaque repo import.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  appendFileSync,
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
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { selectMergeGateTests } from '../scripts/lib/gate-graph-select.mts'
import { scanSource } from '../scripts/lib/test-impact.ts'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const DISCOVERY = 'src/server/discovery/topo.ts'
const KERNEL_SRC = 'src/server/kernel/oracle.ts'
const LOADER = 'src/server/discovery/loader.ts'
const BOUNDARY = 'src/server/boundary/auth.ts'

function fixtureRepo(t: TestContext) {
  const base = join(homedir(), '.cache', 'kovo', 'tmp')
  mkdirSync(base, { recursive: true })
  const repo = realpathSync(mkdtempSync(join(base, 'gate-graph-src-')))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  const git = (...args: string[]) => execFileSync('git', args, { cwd: repo, encoding: 'utf8' })
  const put = (path: string, content: string) => {
    mkdirSync(dirname(join(repo, path)), { recursive: true })
    writeFileSync(join(repo, path), content)
  }
  git('init', '-q', '-b', 'main')
  git('config', 'user.name', 'Gate Test')
  git('config', 'user.email', 'gate-test@example.invalid')
  put('.gitignore', '/node_modules/\n/.kovo/\n')
  put(DISCOVERY, 'export const topo = 1\n')
  put('src/server/app.ts', "import { topo } from './discovery/topo.ts'\nexport const app = topo\n")
  put(LOADER, 'export const load = 1\n')
  put(KERNEL_SRC, 'export const k = 1\n')
  put(BOUNDARY, 'export const auth = 1\n')
  put('tests/boundary-auth.test.ts', `import { auth } from '../${BOUNDARY}'\nvoid auth\n`)
  put('src/other.ts', 'export const other = 2\n')
  put(
    'tests/discovery-topo.test.ts',
    "import { topo } from '../src/server/discovery/topo.ts'\nvoid topo\n",
  )
  put('tests/app-a.test.ts', "import { app } from '../src/server/app.ts'\nvoid app\n")
  put('tests/app-b.test.ts', "import { app } from '../src/server/app.ts'\nvoid app\n")
  put(
    'tests/loader.test.ts',
    "import { load } from '../src/server/discovery/loader.ts'\nvoid load\n",
  )
  put('tests/oracle.test.ts', "import { k } from '../src/server/kernel/oracle.ts'\nvoid k\n")
  put('tests/unrelated.test.ts', "import { other } from '../src/other.ts'\nvoid other\n")
  put('tests/kernel-parity-pin.test.ts', 'export {}\n')
  put('scripts/kernel-manifest.json', `{"version":1,"files":["${KERNEL_SRC}"]}\n`)
  mkdirSync(join(repo, 'scripts/lib'), { recursive: true })
  copyFileSync(join(ROOT, 'scripts/worker-gate.sh'), join(repo, 'scripts/worker-gate.sh'))
  for (const name of [
    'lib/gate-graph-select.mts',
    'lib/gate-lane-plan.mts',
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
    KOVO_GATE_SLICED: '1',
    KOVO_GATE_SHARD_NODES: '0',
    KOVO_GATE_BASE_REF: 'main',
    KOVO_MERGE_STREAM_BASE: '',
  }
  delete env.NODE_TEST_CONTEXT
  const gate = (flags: string[], extra: NodeJS.ProcessEnv = {}) =>
    spawnSync('bash', ['scripts/worker-gate.sh', ...flags], {
      cwd: repo,
      env: { ...env, ...extra },
      timeout: 4_000,
      encoding: 'utf8',
    })
  const plan = (extra: NodeJS.ProcessEnv = {}, flags: string[] = []) => {
    const r = gate(['--print-plan', ...flags], extra)
    assert.equal(r.status, 0, `${r.stdout}${r.stderr}`)
    return JSON.parse(r.stdout) as { mode: string; reason: string; scopedTestFiles: string[] }
  }
  return { repo, git, put, gate, plan }
}

test('a discovery edit takes the graph lane with its dependents; kernel / unresolved import / preflight stay full', t => {
  const { repo, git, put, gate, plan } = fixtureRepo(t)
  put(DISCOVERY, 'export const topo = 10\n')
  const dependents = [
    'tests/app-a.test.ts',
    'tests/app-b.test.ts',
    'tests/discovery-topo.test.ts',
    'tests/kernel-parity-pin.test.ts',
  ]
  // 3 of 8 fast suites (38%) are impacted: above the old 40% closure-share fallback, still the graph lane.
  const standalone = plan()
  assert.equal(standalone.mode, 'graph', standalone.reason)
  assert.deepEqual(standalone.scopedTestFiles, dependents)
  assert.match(standalone.reason, /^gate graph-scoped: 4\/8 fast tests/)
  const merge = plan({ KOVO_MERGE_STREAM_BASE: 'main' })
  assert.equal(merge.mode, 'graph', merge.reason)
  assert.deepEqual(merge.scopedTestFiles, dependents)
  assert.match(merge.reason, /^merge gate graph-scoped: 4\/8 fast tests/)
  assert.equal(plan({}, ['--preflight']).mode, 'full', 'preflight selects its own affected suites')

  // The scope banner names the graph lane's reason (stop right after it: a scratch root in a foreign tree exits 75).
  const foreign = join(repo, '.kovo', 'foreign')
  mkdirSync(foreign, { recursive: true })
  execFileSync('git', ['init', '-q'], { cwd: foreign })
  const banner = gate([], { KOVO_TMPDIR: foreign })
  assert.equal(banner.status, 75, `${banner.stdout}${banner.stderr}`)
  assert.ok(
    banner.stdout.includes(
      'worker-gate: FAST_LANE=graph (files=1, tests=4/8; gate graph-scoped: 4/8 fast tests',
    ),
    banner.stdout,
  )

  put(KERNEL_SRC, 'export const k = 10\n')
  const kernel = plan({ KOVO_MERGE_STREAM_BASE: 'main' })
  assert.equal(kernel.mode, 'full')
  assert.match(kernel.reason, /touches confirmation-kernel file: src\/server\/kernel\/oracle\.ts$/)
  assert.equal(plan().mode, 'full', 'standalone gate keeps the kernel full too')
  git('checkout', '-q', '--', KERNEL_SRC)

  // An unresolved import makes only the loader opaque: its suite joins the selection, the lane stays graph.
  put(LOADER, "import { gone } from './gone.ts'\nexport const load = gone\n")
  const unresolved = plan()
  assert.equal(unresolved.mode, 'graph', unresolved.reason)
  assert.ok(unresolved.scopedTestFiles.includes('tests/loader.test.ts'), unresolved.reason)
  assert.ok(!unresolved.scopedTestFiles.includes('tests/unrelated.test.ts'))
})

test('a boundary-layer edit takes the graph lane; a gate machinery edit keeps the full lane', t => {
  const { repo, git, put, plan } = fixtureRepo(t)
  put(BOUNDARY, 'export const auth = 2\n')
  const merge = plan({ KOVO_MERGE_STREAM_BASE: 'main' })
  assert.equal(merge.mode, 'graph', merge.reason)
  assert.deepEqual(merge.scopedTestFiles, [
    'tests/boundary-auth.test.ts',
    'tests/kernel-parity-pin.test.ts',
  ])
  git('checkout', '-q', '--', BOUNDARY)

  appendFileSync(join(repo, 'scripts/worker-gate.sh'), '\n# machinery edit\n')
  const machinery = plan({ KOVO_MERGE_STREAM_BASE: 'main' })
  assert.equal(machinery.mode, 'full')
  assert.match(
    machinery.reason,
    /^touches code\/config path: scripts\/worker-gate\.sh \(hard-protected\)/,
  )
})

test('real repo: a discovery module selects its graph closure, not the full fast suite', () => {
  const sel = selectMergeGateTests(ROOT, ['src/server/discovery/repo-topology.ts'], 'HEAD')
  assert.equal(sel.kind, 'graph', sel.reason)
  if (sel.kind !== 'graph') return
  assert.ok(sel.selectedTests.length < sel.fastTestCount, sel.reason)
  assert.ok(
    sel.selectedTests.includes('tests/coding-prove-decoupled-support.test.ts'),
    'direct importer selected',
  )
})

test('a scoped npm package template path is external, an unscoped one stays a (fail-closed) dynamic prefix', () => {
  const scoped = scanSource('const p = require.resolve(`@scope/pkg/wasm/${name}.wasm`)\n', false)
  assert.deepEqual([scoped.dirPrefixes, scoped.unknownCalls], [[], []])
  const unscoped = scanSource('const m = import(`pkg/${name}.js`)\n', false)
  assert.equal(unscoped.dirPrefixes.length, 1)
})
