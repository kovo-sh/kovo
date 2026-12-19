/**
 * QA 12c462955 (n7): merge-stream.sh reads every gate / kernel-review child exit through rc_verdict
 * (scripts/lib/merge-rc-verdict.sh -> scripts/lib/merge-infra-verdict.mts gateVerdict). An infra exit (75 queue /
 * lease timeout, 137 OOM kill, a missing rc) is GATE_UNAVAILABLE exit 75 (retried), never GATE_FAILED /
 * KERNEL_REVIEW_FAILED, and in a train it aborts as GATE_UNAVAILABLE instead of ejecting the branch. Real process:
 * the actual merge-stream.sh on a temp repo; the kernel reviewer is killed through a `node` PATH shim.
 */
import { spawnSync } from 'node:child_process'
import assert from 'node:assert/strict'
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const MERGE_STREAM_SH = join(REPO_ROOT, 'scripts/merge-stream.sh')
const CLASSIFIER = join(REPO_ROOT, 'scripts/lib/merge-infra-verdict.mts')

function tempDir(t: TestContext, prefix: string): string {
  const d = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(d, { recursive: true, force: true }))
  return d
}

function setup(t: TestContext) {
  const repo = tempDir(t, 'kovo-ms-infra-repo-')
  const stateDir = tempDir(t, 'kovo-ms-infra-state-')
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8' })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
  }
  git('init', '-q', '-b', 'main')
  git('config', 'user.email', 't@example.com')
  git('config', 'user.name', 'T')
  git('config', 'core.hooksPath', '/dev/null')
  writeFileSync(join(repo, 'a.txt'), 'a\n')
  git('add', '.')
  git('commit', '-q', '-m', 'init')
  git('checkout', '-q', '-b', 'feat/x')
  writeFileSync(join(repo, 'b.txt'), 'b\n')
  git('add', '.')
  git('commit', '-q', '-m', 'feat: b')
  git('checkout', '-q', 'main')
  return { repo, stateDir }
}

/** `node` shim: the trusted kernel reviewer is SIGKILLed (OOM-kill shape); every other node call is the real node. */
function reviewerKillShim(t: TestContext): string {
  const bin = tempDir(t, 'kovo-ms-infra-bin-')
  mkdirSync(bin, { recursive: true })
  const shim = join(bin, 'node')
  writeFileSync(
    shim,
    `#!/usr/bin/env bash\ncase "\${1:-}" in */merge-train-kernel-review.mts) kill -9 $$ ;; esac\n` +
      `exec ${JSON.stringify(process.execPath)} "$@"\n`,
  )
  chmodSync(shim, 0o755)
  return bin
}

function run(
  repo: string,
  stateDir: string,
  args: string[],
  o: { readonly reviewKernel?: boolean; readonly pathPrefix?: string } = {},
) {
  const env: NodeJS.ProcessEnv = { ...process.env, KOVO_GATE_STATE_DIR: stateDir }
  for (const k of [
    'KOVO_STATE_DIR',
    'KOVO_MERGE_LOG_DIR',
    'KOVO_MERGE_STREAM_VERBOSE',
    'KOVO_GATE_FULL',
  ])
    delete env[k]
  delete env.KOVO_MAIN_GUARD_OVERRIDE
  if (o.pathPrefix) env.PATH = `${o.pathPrefix}:${env.PATH ?? ''}`
  const extra = o.reviewKernel ? [] : ['--skip-kernel-review']
  return spawnSync(
    'bash',
    [MERGE_STREAM_SH, ...args, '--base', 'main', '--skip-ci-check', '--no-warm-slot', ...extra],
    { cwd: repo, env, encoding: 'utf8', timeout: 60_000 },
  )
}

/** The final `merge-stream: <STATUS>` line (stdout on success, stderr on failure). */
const statusLine = (res: { readonly stdout: string; readonly stderr: string }): string =>
  `${res.stdout}\n${res.stderr}`
    .trimEnd()
    .split('\n')
    .filter(l => l.startsWith('merge-stream: '))
    .at(-1) ?? ''

describe('merge-stream.sh: gate / kernel-review infra exits are no verdict', () => {
  for (const [name, gate] of [
    ['exit 75 (queue / lease timeout)', 'exit 75'],
    ['exit 137 (OOM kill)', 'kill -9 $$'],
  ] as const) {
    test(`merged-tree gate ${name} -> GATE_UNAVAILABLE exit 75, never GATE_FAILED`, t => {
      const { repo, stateDir } = setup(t)
      const res = run(repo, stateDir, ['feat/x', '--gate-cmd', gate])
      const line = statusLine(res)
      assert.equal(res.status, 75, `${res.stdout}\n${res.stderr}`)
      assert.match(
        line,
        /^merge-stream: GATE_UNAVAILABLE — merged-tree gate named no verdict \((setup|crash): /,
      )
      assert.doesNotMatch(res.stdout + res.stderr, /GATE_FAILED/)
    })
  }

  test('a gate that ran and failed (exit 7) is still GATE_FAILED relaying 7', t => {
    const { repo, stateDir } = setup(t)
    const res = run(repo, stateDir, ['feat/x', '--gate-cmd', 'exit 7'])
    assert.equal(res.status, 7, res.stderr)
    assert.match(statusLine(res), /^merge-stream: GATE_FAILED — merged-tree gate exited 7; /)
  })

  test('a killed kernel review lane -> GATE_UNAVAILABLE exit 75, never KERNEL_REVIEW_FAILED', t => {
    const { repo, stateDir } = setup(t)
    const pathPrefix = reviewerKillShim(t)
    const res = run(repo, stateDir, ['feat/x', '--gate-cmd', 'true', '--dry-run'], {
      reviewKernel: true,
      pathPrefix,
    })
    assert.equal(res.status, 75, `${res.stdout}\n${res.stderr}`)
    assert.match(
      statusLine(res),
      /^merge-stream: GATE_UNAVAILABLE — independent kernel review lane check named no verdict \(crash: /,
    )
    assert.doesNotMatch(res.stdout + res.stderr, /KERNEL_REVIEW_FAILED/)
  })

  test('train: a killed gate aborts as GATE_UNAVAILABLE (exit 75), never ejects the branch', t => {
    const { repo, stateDir } = setup(t)
    const res = run(repo, stateDir, ['--train', 'feat/x', '--gate-cmd', 'kill -9 $$'])
    assert.equal(res.status, 75, `${res.stdout}\n${res.stderr}`)
    assert.match(res.stdout, /^TRAIN_MERGED= TRAIN_FAILED= /m)
    assert.match(statusLine(res), /^merge-stream: TRAIN_ABORTED /)
  })

  test('train: a gate that ran and failed still ejects the branch (TRAIN_FAILED)', t => {
    const { repo, stateDir } = setup(t)
    const res = run(repo, stateDir, ['--train', 'feat/x', '--gate-cmd', 'exit 1'])
    assert.equal(res.status, 1, res.stderr)
    assert.match(res.stdout, /^TRAIN_MERGED= TRAIN_FAILED=feat\/x /m)
  })
})

describe('rc-verdict CLI (the one classifier merge-stream.sh shells into)', () => {
  const verdict = (rc: string) =>
    spawnSync(process.execPath, [CLASSIFIER, 'rc-verdict', rc, 'gate'], {
      encoding: 'utf8',
    }).stdout.trim()

  test('75 / 124 / 127 / 137 / a missing rc are inconclusive; 0 and 1 are conclusive', () => {
    assert.match(verdict('75'), /^inconclusive setup: /)
    assert.match(verdict('124'), /^inconclusive timeout: /)
    assert.match(verdict('127'), /^inconclusive spawn: /)
    assert.match(verdict('137'), /^inconclusive crash: /)
    assert.match(verdict(''), /^inconclusive no_verdict: /)
    assert.equal(verdict('0'), 'conclusive')
    assert.equal(verdict('1'), 'conclusive')
  })
})
