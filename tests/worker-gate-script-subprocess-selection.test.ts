/**
 * worker-gate scripts-only lane: a changed script selects every fast suite that observes it, not only its
 * same-named `tests/<name>.test.ts` pair. Observers are suites that import it, spawn it by path, or spawn another
 * script that spawns it (2026-12-10: a `preflight-provider-canary.mjs` edit skipped `recall-canary-cassettes`,
 * which drives the canary through `recall-canary.mjs`). Reference-scan errors fail closed to the full lane.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'

const root = fileURLToPath(new URL('..', import.meta.url))
const CANARY = 'scripts/preflight-provider-canary.mjs'

function fixture(t: TestContext) {
  const scratch = join(root, '.kovo')
  mkdirSync(scratch, { recursive: true })
  const repo = mkdtempSync(join(scratch, 'gate-script-ref-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  const write = (path: string, content: string) => {
    mkdirSync(dirname(join(repo, path)), { recursive: true })
    writeFileSync(join(repo, path), content)
  }
  const git = (...args: string[]) =>
    execFileSync('git', args, { cwd: repo, encoding: 'utf8' }).trim()
  git('init', '-q', '-b', 'main')
  git('config', 'user.name', 'Gate Test')
  git('config', 'user.email', 'gate-test@example.invalid')
  write('.gitignore', '/.kovo/\n')
  write('scripts/kernel-manifest.json', '{"version":1,"files":["scripts/protected.mts"]}\n')
  write('scripts/protected.mts', 'export const value = 1\n')
  write(CANARY, "process.stdout.write('ok\\n')\n")
  write(
    'scripts/recall-canary.mjs',
    [
      "import { spawnSync } from 'node:child_process'",
      "import { join } from 'node:path'",
      'const REPO_ROOT = process.cwd()',
      "spawnSync(process.execPath, [join(REPO_ROOT, 'scripts', 'preflight-provider-canary.mjs')])",
      '',
    ].join('\n'),
  )
  write('scripts/unrelated.mjs', 'export const unrelated = 1\n')
  write(
    'tests/preflight-provider-canary.test.ts',
    "import '../scripts/preflight-provider-canary.mjs'\n",
  )
  write(
    'tests/canary-direct-spawn.test.ts',
    [
      "import { spawnSync } from 'node:child_process'",
      "spawnSync(process.execPath, ['scripts/preflight-provider-canary.mjs'])",
      '',
    ].join('\n'),
  )
  write(
    'tests/recall-canary-cassettes.test.ts',
    [
      "import { join } from 'node:path'",
      'const repo = process.cwd()',
      "export const cli = join(repo, 'scripts', 'recall-canary.mjs')",
      '',
    ].join('\n'),
  )
  write('tests/unrelated.test.ts', "import '../scripts/unrelated.mjs'\n")
  for (const name of [
    'gen-kernel-manifest.ts',
    'test-tiers.ts',
    'lib/preflight-test-select.ts',
    'lib/test-impact.ts',
  ]) {
    mkdirSync(dirname(join(repo, 'scripts', name)), { recursive: true })
    symlinkSync(join(root, 'scripts', name), join(repo, 'scripts', name))
  }
  copyFileSync(join(root, 'scripts/worker-gate.sh'), join(repo, 'scripts/worker-gate.sh'))
  git('add', '-A')
  git('commit', '-q', '-m', 'base')

  const env: NodeJS.ProcessEnv = {
    ...process.env,
    KOVO_GATE_FIXTURE_REPO: '1',
    KOVO_GATE_FULL: '0',
    KOVO_GATE_SLICED: '1',
    KOVO_GATE_SHARD_NODES: '0',
    KOVO_GATE_BASE_REF: 'main',
    KOVO_TMPDIR: join(repo, '.kovo'),
  }
  return {
    repo,
    write,
    plan() {
      const res = spawnSync('bash', ['scripts/worker-gate.sh', '--print-plan'], {
        cwd: repo,
        encoding: 'utf8',
        env,
        timeout: 4_000,
      })
      assert.ifError(res.error)
      assert.equal(res.status, 0, res.stdout + res.stderr)
      return JSON.parse(res.stdout)
    },
  }
}

test('a changed script selects importing, path-spawning, and transitively spawning suites', t => {
  const { write, plan } = fixture(t)
  write(CANARY, "process.stdout.write('changed\\n')\n")
  const p = plan()
  assert.equal(p.mode, 'scripts-only', p.reason)
  assert.deepEqual(p.changedFiles, [CANARY])
  assert.equal(p.fastTestMode, 'scoped')
  assert.deepEqual(p.scopedTestFiles, [
    'tests/canary-direct-spawn.test.ts',
    'tests/preflight-provider-canary.test.ts',
    'tests/recall-canary-cassettes.test.ts',
  ])
  // The same-named pair is today's selection; the extra observers are listed for the gate log.
  assert.deepEqual(p.referenceTestFiles, [
    'tests/canary-direct-spawn.test.ts',
    'tests/recall-canary-cassettes.test.ts',
  ])
})

test('the reference scan fails closed to the full lane when the graph cannot be built', t => {
  const { write, plan } = fixture(t)
  write(CANARY, "process.stdout.write('changed\\n')\n")
  write('tests/unresolvable.test.ts', "import '../scripts/missing-helper.mjs'\n")
  const p = plan()
  assert.equal(p.mode, 'full')
  assert.match(p.reason, /could not classify/)
})

test('a deleted script runs the full fast suite because no graph node can reach it', t => {
  const { repo, plan } = fixture(t)
  rmSync(join(repo, 'scripts/recall-canary.mjs'))
  const p = plan()
  assert.equal(p.mode, 'scripts-only', p.reason)
  assert.equal(p.fastTestMode, 'full')
  assert.deepEqual(p.scopedTestFiles, [])
  assert.match(p.reason, /no paired suite for scripts\/recall-canary\.mjs/)
})
