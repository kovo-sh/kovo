/**
 * Rung-1 (<5s) guard: the merge gate's lane decision (real `worker-gate.sh --print-plan` in a scratch repo) reads the
 * one `SCRIPTS_JSON_TEST_ROUTING` table. A registered `scripts/*.json` plus a src file takes the graph lane (merge
 * and non-merge gates) with the route's guard suites selected and the routed JSON named in the lane reason; a
 * kernel src file, an unregistered `scripts/foo.json` (hard-protected), and preflight keep the full lane.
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
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { SCRIPTS_JSON_TEST_ROUTING } from '../scripts/lib/test-impact.ts'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const PENDING = 'scripts/evidence-view-pending.json'
const SIZE = 'scripts/size-baseline.json'
const KERNEL_SRC = 'src/server/kernel/core.ts'

function routeTests(file: string): readonly string[] {
  const route = SCRIPTS_JSON_TEST_ROUTING[file]
  assert.ok(route && route.mode !== 'full', `${file} has a scoped route`)
  return route.tests
}

function fixtureRepo(t: TestContext) {
  const base = join(homedir(), '.cache', 'kovo', 'tmp')
  mkdirSync(base, { recursive: true })
  const repo = realpathSync(mkdtempSync(join(base, 'merge-gate-json-')))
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
  put(KERNEL_SRC, 'export const k = 1\n')
  put('src/other.ts', 'export const other = 2\n')
  put('tests/alpha.test.ts', "import { k } from '../src/server/kernel/core.ts'\nvoid k\n")
  put('tests/beta.test.ts', "import { other } from '../src/other.ts'\nvoid other\n")
  for (const name of ['gamma', 'delta', 'eps', 'zeta']) put(`tests/${name}.test.ts`, 'export {}\n')
  for (const file of [...routeTests(PENDING), ...routeTests(SIZE)]) put(file, 'export {}\n')
  put(PENDING, '{"pending":[]}\n')
  put(SIZE, '{"files":{}}\n')
  put('scripts/foo.json', '{}\n')
  put('scripts/kernel-manifest.json', `{"version":1,"files":["${KERNEL_SRC}"]}\n`)
  mkdirSync(join(repo, 'scripts/lib'), { recursive: true })
  copyFileSync(join(ROOT, 'scripts/worker-gate.sh'), join(repo, 'scripts/worker-gate.sh'))
  for (const name of [
    'lib/gate-graph-select.mts',
    'lib/gate-lane-plan.mts',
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
    KOVO_GATE_SLICED: '1',
    KOVO_GATE_SHARD_NODES: '0',
    KOVO_GATE_BASE_REF: 'main',
    KOVO_MERGE_STREAM_BASE: 'main',
  }
  delete env.NODE_TEST_CONTEXT
  const plan = (extra: NodeJS.ProcessEnv = {}, flags: string[] = []) => {
    const r = spawnSync('bash', ['scripts/worker-gate.sh', '--print-plan', ...flags], {
      cwd: repo,
      env: { ...env, ...extra },
      timeout: 4_000,
      encoding: 'utf8',
    })
    assert.equal(r.status, 0, `${r.stdout}${r.stderr}`)
    return JSON.parse(r.stdout) as { mode: string; reason: string; scopedTestFiles?: string[] }
  }
  return { put, git, plan }
}

test('gate: routed scripts JSON + src -> graph lane with the route suites; kernel src / foo.json -> full', t => {
  const { put, git, plan } = fixtureRepo(t)
  put(PENDING, '{"pending":["x"]}\n')
  put('src/other.ts', 'export const other = 20\n')
  const merge = plan()
  assert.equal(merge.mode, 'graph', merge.reason)
  for (const test of [...routeTests(PENDING), 'tests/beta.test.ts'])
    assert.ok(merge.scopedTestFiles?.includes(test), `${test} selected: ${merge.scopedTestFiles}`)
  assert.ok(
    !merge.scopedTestFiles?.includes('tests/alpha.test.ts'),
    'unrelated suite stays unselected',
  )
  assert.match(merge.reason, /routed scripts JSON: scripts\/evidence-view-pending\.json$/)

  // Non-merge gates take the same graph lane; preflight keeps its own plan (full lane + affected-suite selection).
  const standalone = plan({ KOVO_MERGE_STREAM_BASE: '' })
  assert.equal(standalone.mode, 'graph', standalone.reason)
  assert.deepEqual(standalone.scopedTestFiles, merge.scopedTestFiles)
  assert.equal(plan({}, ['--preflight']).mode, 'full')

  // A confirmation-kernel src file keeps the full lane even beside a routed JSON.
  put(KERNEL_SRC, 'export const k = 10\n')
  const kernel = plan()
  assert.equal(kernel.mode, 'full')
  assert.match(kernel.reason, /touches confirmation-kernel file: src\/server\/kernel\/core\.ts$/)
  git('checkout', '-q', '--', KERNEL_SRC)

  // A scoped route's guard suite is selected even though nothing imports it.
  put(SIZE, '{"files":{"a":1}}\n')
  const scoped = plan()
  assert.equal(scoped.mode, 'graph', scoped.reason)
  for (const test of routeTests(SIZE))
    assert.ok(scoped.scopedTestFiles?.includes(test), `${test} selected`)
  assert.match(
    scoped.reason,
    /routed scripts JSON: scripts\/evidence-view-pending\.json, scripts\/size-baseline\.json$/,
  )

  git('checkout', '-q', '--', '.')
  put('scripts/foo.json', '{"x":1}\n')
  const unregistered = plan()
  assert.equal(unregistered.mode, 'full')
  assert.match(unregistered.reason, /touches code\/config path: scripts\/foo\.json/)
})
