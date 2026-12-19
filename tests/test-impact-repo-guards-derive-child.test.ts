/**
 * The out-of-process cold derivation of `repoGuardTests` (`test-impact-repo-guards.mts --derive <request.json>`):
 * - a coordinator whose compute pool parks `local` still derives out of process (the `--derive` child is the cold
 *   half of test selection, not a forbid-local-heavy entrypoint; refusing it forced FULL test reach);
 * - a child that exits before reading a request larger than a pipe buffer fails with its own exit status and stderr,
 *   never a bare parent-side `spawnSync ... EPIPE` (the request travels in a temp file, not stdin).
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { repoGuardTests } from '../scripts/lib/test-impact-repo-guards.mts'

function scratchDir(t: TestContext, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function fixtureRepo(t: TestContext, files: Readonly<Record<string, string>>): string {
  const root = scratchDir(t, 'kovo-repo-guards-derive-')
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return root
}

/** A sandboxed cache, one lane (so 2+ stale tests take the `--derive` child), and a pool that parks `local`. */
function parkedLocalEnv(t: TestContext, extra: NodeJS.ProcessEnv = {}): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    KOVO_CACHE_DIR: scratchDir(t, 'kovo-repo-guards-derive-cache-'),
    KOVO_FAST_TEST_JOBS: '1',
    KOVO_COMPUTE_POOL: JSON.stringify({
      nodes: [{ name: 'kovo-worker-1', host: 'kovo-worker-1' }],
    }),
    ...extra,
  }
  for (const k of [
    'NODE_TEST_CONTEXT',
    'KOVO_POOL_REMOTE',
    'KOVO_ALLOW_LOCAL_HEAVY',
    'KOVO_POOL_OFF',
    'CI',
  ])
    delete env[k]
  return env
}

const WALK_ROOT =
  "import { readdirSync } from 'node:fs'\nimport { join } from 'node:path'\nimport { test } from 'node:test'\n" +
  "test('walk', () => { readdirSync(join(import.meta.dirname, '..'), { recursive: true }) })\n"
const PLAIN = "import { test } from 'node:test'\ntest('plain', () => {})\n"

test('a coordinator whose pool parks local still derives out of process', t => {
  const root = fixtureRepo(t, {
    'tests/walks-root.test.ts': WALK_ROOT,
    'tests/plain-a.test.ts': PLAIN,
    'tests/plain-b.test.ts': PLAIN,
  })
  const scan = repoGuardTests(root, parkedLocalEnv(t))
  assert.deepEqual([scan.cache.hits, scan.cache.misses], [0, 3])
  assert.deepEqual(scan.tests, ['tests/walks-root.test.ts'])
})

test('a child that exits before reading a >pipe-buffer request: error names its exit status and stderr', t => {
  // ~130 KiB of test names: a piped request this size made the parent's own write fail with EPIPE.
  const files: Record<string, string> = {}
  for (let i = 0; i < 1000; i++)
    files[`tests/derive-request-${'x'.repeat(100)}-${i}.test.ts`] = PLAIN
  const root = fixtureRepo(t, files)
  const preload = Buffer.from(
    "process.stderr.write('derive-child-early-exit-probe\\n'); process.exit(7)\n",
  ).toString('base64')
  const env = parkedLocalEnv(t, {
    NODE_OPTIONS:
      `${process.env.NODE_OPTIONS ?? ''} --import=data:text/javascript;base64,${preload}`.trim(),
  })
  assert.throws(
    () => repoGuardTests(root, env),
    (err: unknown) => {
      const msg = err instanceof Error ? err.message : String(err)
      assert.doesNotMatch(msg, /EPIPE/)
      assert.match(msg, /test-impact-repo-guards --derive failed: exit 7;/)
      assert.match(msg, /stderr: derive-child-early-exit-probe/)
      return true
    },
  )
})
