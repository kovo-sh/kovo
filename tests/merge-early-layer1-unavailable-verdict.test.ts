/**
 * merge-stream.sh direct path (`--integration` promotions bypass the merge train) with `local` parked in the
 * registry: the remote fast gate passes, then the early Layer-1 flip gate (scripts/lib/merge-early-layer1.sh) runs
 * on the pool and no node places it. That outcome has no verdict, so the landing reports `GATE_UNAVAILABLE` (exit 75,
 * retried), never `GATE_FAILED` (a BOUNCE status that blames the branch), and the flip gate never runs on this host.
 *
 * Hermetic, < 5s: a temp git repo whose branch touches src/server/engine/ and ships a stand-in flip gate; the remote
 * gate's pick / remote-gate go through a KOVO_POOL_SCHEDULER_BIN shim; the early Layer-1 pool pick is the real
 * pool-scheduler against a registry that holds only the disabled `local` node.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const MERGE_STREAM = join(ROOT, 'scripts', 'merge-stream.sh')
const GIT_ENV = {
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@t.local',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@t.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
/** The caller's env minus every KOVO_ / GIT_ / CI knob (a CI=1 host would read the pool as off: local enabled). */
const cleanEnv = () =>
  Object.fromEntries(
    Object.entries(process.env).filter(([k]) => !/^(?:_?KOVO_|GIT_|CI$|GITHUB_ACTIONS$)/.test(k)),
  ) as Record<string, string>

function scratch(t: TestContext, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

test('merge-stream.sh --integration: early Layer-1 with no pool node is GATE_UNAVAILABLE, never GATE_FAILED', t => {
  const dir = scratch(t, 'kovo-early-l1-unavail-')
  const repo = join(dir, 'repo')
  mkdirSync(repo)
  const marker = join(dir, 'flip-gate-ran-locally')
  const git = (...args: string[]) =>
    execFileSync('git', args, { cwd: repo, env: { ...cleanEnv(), ...GIT_ENV }, encoding: 'utf8' })
  git('init', '-q', '-b', 'main')
  git('config', 'core.hooksPath', '.no-hooks')
  mkdirSync(join(repo, 'scripts'))
  writeFileSync(
    join(repo, 'scripts', 'verify-flip-gates.sh'),
    `#!/bin/bash\necho "$@" >>${JSON.stringify(marker)}\nexit 0\n`,
  )
  git('add', '-A')
  git('commit', '-qm', 'base')
  const base = git('rev-parse', 'HEAD').trim()
  git('checkout', '-qb', 'b1')
  mkdirSync(join(repo, 'src', 'server', 'engine'), { recursive: true })
  writeFileSync(join(repo, 'src', 'server', 'engine', 'loop.ts'), 'export const loop = 1\n')
  git('add', '-A')
  git('commit', '-qm', 'feat(engine): loop')
  git('checkout', '-q', 'main')

  // Remote fast gate: w1 places and its remote gate passes (exit 0).
  const scheduler = join(dir, 'scheduler.mjs')
  writeFileSync(
    scheduler,
    String.raw`const [command] = process.argv.slice(2)
if (command === 'pick') console.log(JSON.stringify({ action: 'place', local: false, host: 'w1', node: 'w1', leaseId: '' }))
`,
  )
  mkdirSync(join(dir, 'bin'))
  writeFileSync(join(dir, 'bin', 'ssh'), '#!/bin/sh\nexit 1\n', { mode: 0o755 })

  const r = spawnSync(
    'bash',
    [
      MERGE_STREAM,
      'b1',
      '--integration',
      '--remote-gate',
      'auto',
      '--json',
      '--skip-ci-check',
      '--skip-kernel-review',
      '--no-warm-slot',
    ],
    {
      cwd: repo,
      encoding: 'utf8',
      input: '',
      timeout: 60_000,
      env: {
        ...cleanEnv(),
        ...GIT_ENV,
        CI: '0',
        GITHUB_ACTIONS: 'false',
        PATH: `${join(dir, 'bin')}:${process.env.PATH}`,
        TMPDIR: dir,
        KOVO_GATE_STATE_DIR: dir,
        KOVO_STATE_DIR: dir,
        KOVO_PROC_ROOT: dir,
        KOVO_COMPUTE_POOL: JSON.stringify([{ name: 'local', disabled: true }]),
        KOVO_POOL_SCHEDULER_BIN: scheduler,
        KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
        KOVO_NO_REMOTE_SYNC: '1',
      },
    },
  )
  const verdict = JSON.parse(r.stdout.trim().split('\n').at(-1) ?? '{}') as Record<string, unknown>
  assert.match(r.stderr, /Layer-1 flip gate running in parallel on pool/, r.stderr)
  assert.equal(verdict.status, 'GATE_UNAVAILABLE', `${r.stdout}\n${r.stderr}`)
  assert.equal(r.status, 75, r.stderr)
  assert.match(
    String(verdict.reason),
    /^GATE_UNAVAILABLE: early Layer-1 flip gate: local node disabled/,
  )
  assert.equal(existsSync(marker), false, 'the flip gate never ran on the merge host')
  assert.equal(git('rev-parse', 'main').trim(), base, 'base untouched')
})
