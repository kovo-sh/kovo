/**
 * Real-process fixture for merge-lock ownership tests: a throwaway git repo with `main` + `feat/x`, and the env that
 * runs the REAL scripts/merge-stream.sh against it with a serialized gate (the merge lock is taken before the gate).
 */
import { execFileSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import type { TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { spawnDisposable } from './disposable.ts'

export const REPO_ROOT = resolve(fileURLToPath(new URL('../..', import.meta.url)))
export const MERGE_STREAM_SH = join(REPO_ROOT, 'scripts/merge-stream.sh')
export const LOCK_LIB = join(REPO_ROOT, 'scripts/lib/kovo-dispatch-merge-lock.mjs')

export type MergeLockRepo = {
  repo: string
  lockDir: string
  /** File the gate writes: the lease it saw in its env (`none` when consumed). Absent = the gate never ran. */
  gateMark: string
  baseSha: string
  env: NodeJS.ProcessEnv
  /** argv (after `bash`) of one serialized `merge-stream.sh feat/x` run whose gate records `gateMark`. */
  argv: string[]
  mainSha(): string
}

export function makeMergeLockRepo(t: TestContext): MergeLockRepo {
  const root = mkdtempSync(join(REPO_ROOT, '.kovo-merge-lock-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const state = join(root, 'state')
  mkdirSync(state)
  const git = (...args: string[]) =>
    execFileSync('git', ['-C', repo, ...args], { encoding: 'utf8' }).trim()
  execFileSync('git', ['init', '-q', '-b', 'main', repo])
  git('config', 'user.email', 'merge-lock-test@example.invalid')
  git('config', 'user.name', 'Merge Lock Tester')
  git('config', 'commit.gpgsign', 'false')
  writeFileSync(join(repo, 'base.txt'), 'base\n')
  git('add', '.')
  git('commit', '-q', '-m', 'initial main')
  const baseSha = git('rev-parse', 'main')
  git('checkout', '-q', '-b', 'feat/x')
  writeFileSync(join(repo, 'x.txt'), 'x\n')
  git('add', '.')
  git('commit', '-q', '-m', 'x: add x.txt')
  git('checkout', '-q', '--detach', 'main')
  const lockDir = join(state, 'merge.lock')
  const gateMark = join(state, 'gate-saw')
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    // The host's own registry may park `local`; this fixture gates in place on any host.
    KOVO_COMPUTE_POOL: JSON.stringify({ nodes: ['local'] }),
    KOVO_GATE_STATE_DIR: state,
    KOVO_MERGE_WARM_SLOTS: '0',
    KOVO_NO_REMOTE_SYNC: '1',
    KOVO_TSC_CACHE_FILE: join(state, 'seed.tsbuildinfo'),
    KOVO_MERGE_LOCK_DIR: lockDir,
    KOVO_SERIALIZE_MAIN_GATE: '1',
    KOVO_MERGE_LOCK_WAIT_SEC: '1',
    KOVO_MERGE_STREAM_VERBOSE: '1',
  }
  for (const k of ['KOVO_MERGE_LOCK_TOKEN', 'KOVO_GATE_FULL', 'KOVO_MAIN_GUARD_OVERRIDE'])
    delete env[k]
  const gate = `printf '%s' "\${KOVO_MERGE_LOCK_TOKEN:-none}" > '${gateMark}'`
  const argv = [
    MERGE_STREAM_SH,
    'feat/x',
    '--base',
    'main',
    '--skip-ci-check',
    '--skip-kernel-review',
    '--json',
    '--gate-cmd',
    gate,
  ]
  return { repo, lockDir, gateMark, baseSha, env, argv, mainSha: () => git('rev-parse', 'main') }
}

/** The `--json` verdict line merge-stream.sh prints last. */
export function mergeStatus(stdout: string): string {
  const last = stdout.trim().split('\n').pop() ?? ''
  return (JSON.parse(last) as { status: string }).status
}

export function gateSaw(fx: MergeLockRepo): string | null {
  return existsSync(fx.gateMark) ? readFileSync(fx.gateMark, 'utf8') : null
}

export type ChildRun = { code: number | null; stdout: string; stderr: string }

/** Run `cmd args` in `fx.repo` as a direct child of THIS process (own group, torn down with the test). */
export function runChild(
  t: TestContext,
  fx: MergeLockRepo,
  cmd: string,
  args: readonly string[],
  extraEnv: NodeJS.ProcessEnv = {},
): Promise<ChildRun> {
  const env = { ...fx.env, ...extraEnv }
  const { child } = spawnDisposable(t, cmd, args, {
    cwd: fx.repo,
    env,
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  return new Promise(done => {
    let stdout = ''
    let stderr = ''
    child.stdout?.setEncoding('utf8').on('data', (d: string) => (stdout += d))
    child.stderr?.setEncoding('utf8').on('data', (d: string) => (stderr += d))
    child.on('close', code => done({ code, stdout, stderr }))
  })
}
