/** Shared pieces of the temp checkouts that run the real scripts/worker-self-check.sh. */
import { execFileSync, spawnSync } from 'node:child_process'
import { copyFileSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import type { TestContext } from 'node:test'
import { hermeticHostEnv } from './hermetic-host-env.ts'
import { startForTest } from './spawn-async.ts'

const ROOT = resolve(import.meta.dirname, '../..')
export const SELF_CHECK_SELECT = 'scripts/lib/worker-self-check-select.mts'
export const SELF_CHECK_RUN = 'scripts/lib/worker-self-check-run.mts'

/** A script body that runs this repo's own `rel` over the temp checkout (its import closure is not copied). */
export const forwardToRepo = (rel: string): string =>
  `import { spawnSync } from 'node:child_process'\n` +
  `const argv = [${JSON.stringify(join(ROOT, rel))}, ...process.argv.slice(2)]\n` +
  `process.exit(spawnSync(process.execPath, argv, { stdio: 'inherit' }).status ?? 1)\n`

/** A selector stub printing one well-formed selection of `tests`, all must-run. */
export const selectionStub = (tests: readonly string[]): string => {
  const selection = {
    mode: 'scoped',
    reason: 'stub',
    selectedTests: tests,
    classByTest: Object.fromEntries(tests.map(t => [t, 'must-run'])),
    deferredTests: [],
    budgetMs: 15_000,
    jobs: 2,
  }
  return `console.log(${JSON.stringify(JSON.stringify(selection))})\n`
}

/**
 * A checkout on branch `agents/w` over a `main` holding `files`: the real self-check, selector and runner; every other
 * step passes.
 */
export function selfCheckCheckout(
  t: Pick<TestContext, 'after'>,
  files: Readonly<Record<string, string>>,
) {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'self-check-budget-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const wt = join(dir, 'wt')
  const env = hermeticHostEnv(dir, { KOVO_FAST_TEST_JOBS: '1', KOVO_FAST_TEST_TIMINGS: 'off' })
  const put = (rel: string, body: string) => {
    mkdirSync(dirname(join(wt, rel)), { recursive: true })
    writeFileSync(join(wt, rel), body)
  }
  const git = (...args: string[]) => execFileSync('git', args, { cwd: wt, env, encoding: 'utf8' })
  put('scripts/worker-self-check.sh', '')
  copyFileSync(join(ROOT, 'scripts/worker-self-check.sh'), join(wt, 'scripts/worker-self-check.sh'))
  put(SELF_CHECK_SELECT, forwardToRepo(SELF_CHECK_SELECT))
  put(SELF_CHECK_RUN, forwardToRepo(SELF_CHECK_RUN))
  put('scripts/lib/prefer-mise-node.sh', 'prefer_mise_node() { :; }\n')
  put('scripts/self-check-kernel-parity.sh', 'exit 0\n')
  put('scripts/kernel-manifest.json', JSON.stringify({ files: [] }))
  for (const rel of [
    'scripts/check-oxfmt-changed.mjs',
    'scripts/lib/pre-enqueue-static-ratchets.mts',
    'scripts/lib/stale-revert-guard.mts',
    'scripts/check-zero-contention-registries.ts',
    'node_modules/typescript/bin/tsc',
  ])
    put(rel, '')
  put('.gitignore', 'node_modules/\n.kovo/\n')
  for (const [rel, body] of Object.entries(files)) put(rel, body)
  git('init', '-q', '-b', 'main')
  git('add', '-A')
  git('commit', '-qm', 'base')
  git('switch', '-qc', 'agents/w')
  const command = ['scripts/worker-self-check.sh', '--base', 'main']
  const selfCheck = (extra: Readonly<Record<string, string>> = {}) => {
    const r = spawnSync('bash', command, {
      cwd: wt,
      env: { ...env, ...extra },
      encoding: 'utf8',
      maxBuffer: 64 << 20,
    })
    return { status: r.status, out: r.stdout + r.stderr }
  }
  /** The same, while the test goes on. */
  const startSelfCheck = (extra: Readonly<Record<string, string>> = {}) =>
    startForTest(t, 'bash', command, { cwd: wt, env: { ...env, ...extra } })
  return { dir, wt, put, git, selfCheck, startSelfCheck }
}
