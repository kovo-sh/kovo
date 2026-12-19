/**
 * Rung-1 (<5s) guard (R305-FLOOD-HOLISTIC-FIX a): the real `worker-gate.sh --preflight --print-plan` routes a diff
 * that ONLY ADDS flat R3-05 pin JSON (`tests/parity/corpus/*.json` + `tests/parity/pin-signatures/*.json`, absent
 * at the base) through test-impact's `dataFileRoute` graph lane instead of `FAST_LANE=full`. Fail-closed twins:
 * editing or deleting an existing corpus pin, or adding any code file beside the pins, keeps preflight's
 * hard-protected full lane.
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
import { dataFileRoute } from '../scripts/lib/test-impact.ts'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const KERNEL_SRC = 'src/server/kernel/oracle.ts'
const OLD_CORPUS = 'tests/parity/corpus/r305-old-fp.json'
const OLD_SIGNATURE = 'tests/parity/pin-signatures/r305-old.json'
const NEW_CORPUS = 'tests/parity/corpus/r305-foo-fp.json'
const NEW_SIGNATURE = 'tests/parity/pin-signatures/r305-foo.json'

interface Plan {
  mode: string
  reason: string
  scopedTestFiles?: string[]
}

function pinRouteTests(): readonly string[] {
  const route = dataFileRoute(NEW_CORPUS)
  assert.ok(route && route.mode !== 'full', 'corpus pins have a scoped data route')
  return route.tests
}

function fixtureRepo(t: TestContext) {
  const base = join(homedir(), '.cache', 'kovo', 'tmp')
  mkdirSync(base, { recursive: true })
  const repo = realpathSync(mkdtempSync(join(base, 'gate-preflight-pins-')))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  const git = (...args: string[]) =>
    execFileSync('git', args, { cwd: repo, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] })
  const put = (path: string, content: string) => {
    mkdirSync(dirname(join(repo, path)), { recursive: true })
    writeFileSync(join(repo, path), content)
  }
  git('init', '-q', '-b', 'main')
  git('config', 'user.name', 'Gate Test')
  git('config', 'user.email', 'gate-test@example.invalid')
  put('.gitignore', '/node_modules/\n/.kovo/\n')
  put(KERNEL_SRC, 'export const k = 1\n')
  put('tests/alpha.test.ts', "import { k } from '../src/server/kernel/oracle.ts'\nvoid k\n")
  for (const file of pinRouteTests()) put(file, 'export {}\n')
  put(OLD_CORPUS, '{"id":"r305-old-fp"}\n')
  put(OLD_SIGNATURE, '{"id":"r305-old"}\n')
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
  git('checkout', '-qb', 'closer')
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    KOVO_GATE_FULL: '0',
    KOVO_GATE_SLICED: '1',
    KOVO_GATE_SHARD_NODES: '0',
    KOVO_GATE_BASE_REF: 'main',
    KOVO_PREFLIGHT_SKIP_TESTS: '1',
  }
  delete env.NODE_TEST_CONTEXT
  delete env.KOVO_GATE_SELECT_BASE_REF
  delete env.KOVO_MERGE_STREAM_BASE
  const plan = (flags: string[] = ['--preflight']): Plan => {
    const r = spawnSync('bash', ['scripts/worker-gate.sh', ...flags, '--print-plan'], {
      cwd: repo,
      env,
      timeout: 30_000,
      encoding: 'utf8',
    })
    assert.equal(r.status, 0, `${r.stdout}${r.stderr}`)
    return JSON.parse(r.stdout) as Plan
  }
  const addPins = () => {
    put(NEW_CORPUS, '{"id":"r305-foo-fp"}\n')
    put(NEW_SIGNATURE, '{"id":"r305-foo"}\n')
    git('add', '-A')
    git('commit', '-qm', 'test(parity): pin r305-foo-fp')
  }
  return { repo, git, put, plan, addPins }
}

test('preflight: purely additive corpus + pin-signature JSON takes the scoped parity data route', t => {
  const { plan, addPins } = fixtureRepo(t)
  addPins()
  const preflight = plan()
  assert.equal(preflight.mode, 'graph', preflight.reason)
  for (const file of pinRouteTests())
    assert.ok(
      preflight.scopedTestFiles?.includes(file),
      `${file} selected: ${preflight.scopedTestFiles}`,
    )
  assert.ok(
    !preflight.scopedTestFiles?.includes('tests/alpha.test.ts'),
    'unrelated suite unselected',
  )
  // The non-preflight gate's lane for the same diff is unchanged.
  assert.equal(plan([]).mode, 'graph')
})

test('preflight: editing or deleting an existing pin, or adding code beside the pins, stays full', t => {
  const { repo, git, put, plan, addPins } = fixtureRepo(t)
  addPins()

  put(OLD_CORPUS, '{"id":"r305-old-fp","v":2}\n')
  const edited = plan()
  assert.equal(edited.mode, 'full', edited.reason)
  assert.match(edited.reason, /^touches code\/config path: tests\/parity\/.+ \(hard-protected\)$/)
  git('checkout', '-q', '--', OLD_CORPUS)

  rmSync(join(repo, OLD_SIGNATURE))
  const deleted = plan()
  assert.equal(deleted.mode, 'full', deleted.reason)
  assert.match(deleted.reason, /\(hard-protected\)$/)
  git('checkout', '-q', '--', OLD_SIGNATURE)

  put('tests/parity/corpus/helper.ts', 'export const helper = 1\n')
  const code = plan()
  assert.equal(code.mode, 'full', code.reason)
  assert.match(code.reason, /\(hard-protected\)$/)
  rmSync(join(repo, 'tests/parity/corpus/helper.ts'))

  put('src/other.ts', 'export const other = 1\n')
  assert.equal(plan().mode, 'full')
  rmSync(join(repo, 'src/other.ts'))

  // Back to the additive-only diff: scoped again.
  assert.equal(plan().mode, 'graph')
})
