/**
 * merge-queue-daemon.mjs legacy `--once` pass: a rework brief stamps the sha that was GATED, not the branch's
 * live head after the gate. A fix committed while the gate ran is new work: `--status` must list it as ready
 * (and a later pass must gate it), never park it as "awaiting rework".
 * Hermetic: temp git repo + temp state dir, a PATH-free stub merge command that moves the branch mid-gate,
 * real daemon processes.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'

const DAEMON = fileURLToPath(new URL('../scripts/merge-queue-daemon.mjs', import.meta.url))
const BRANCH = 'agents/rework-race'

function fixture(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-rework-sha-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const state = join(root, 'state')
  mkdirSync(repo)
  const inherited = Object.entries(process.env).filter(
    ([k]) => !/^(?:_?KOVO_|GIT_|NODE_TEST)/.test(k),
  )
  const env: Record<string, string> = {
    ...Object.fromEntries(inherited),
    GIT_AUTHOR_NAME: 'rework-sha',
    GIT_AUTHOR_EMAIL: 'rework-sha@test.local',
    GIT_COMMITTER_NAME: 'rework-sha',
    GIT_COMMITTER_EMAIL: 'rework-sha@test.local',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    KOVO_TMPDIR: join(root, 'tmp'),
    KOVO_POOL_OFF: '1',
  }
  const git = (args: string[], input?: string) => {
    const r = spawnSync('git', args, { cwd: repo, env, input, encoding: 'utf8' })
    assert.equal(r.status, 0, r.stderr)
    return r.stdout.trim()
  }
  git(['init', '-q', '-b', 'main'])
  writeFileSync(join(repo, 'README'), 'base\n')
  git(['add', '-A'])
  git(['commit', '-q', '-m', 'base'])
  const base = git(['rev-parse', 'HEAD'])
  const commit = (parent: string, body: string) => {
    git(['read-tree', parent])
    const blob = git(['hash-object', '-w', '--stdin'], body)
    git(['update-index', '--add', '--cacheinfo', `100644,${blob},src/work.ts`])
    return git(['commit-tree', git(['write-tree']), '-p', parent, '-m', body.trim()])
  }
  const gated = commit(base, 'export const broken = 1\n')
  const fixed = commit(gated, 'export const fixed = 1\n')
  git(['read-tree', base])
  git(['update-ref', `refs/heads/${BRANCH}`, gated])
  // Stub merge-stream: the worker commits its fix (branch -> `fixed`) while the gate on `gated` runs, then
  // the gate reports a deterministic failure for the branch.
  const stub = join(root, 'stub-merge.sh')
  writeFileSync(
    stub,
    [
      '#!/usr/bin/env bash',
      'set -euo pipefail',
      `echo "$*" >> ${JSON.stringify(join(root, 'calls'))}`,
      `git -C ${JSON.stringify(repo)} update-ref refs/heads/${BRANCH} ${fixed}`,
      `echo "== merge-train: gate #1 main + [${BRANCH}]"`,
      'echo "FAILED: tsc --noEmit"',
      'echo "src/work.ts(1,1): error TS2304: Cannot find name broken."',
      `echo "TRAIN_GATE FAIL [${BRANCH}] (rc=1)"`,
      `echo "TRAIN_MERGED= TRAIN_FAILED=${BRANCH} TRAIN_CONFLICT= TRAIN_SKIP_KERNEL="`,
      'echo "merge-stream: TRAIN_FAILED"',
      'exit 1',
      '',
    ].join('\n'),
  )
  const daemon = (args: string[]) =>
    spawnSync(process.execPath, [DAEMON, ...args], {
      cwd: repo,
      env,
      encoding: 'utf8',
      timeout: 20_000,
    })
  const calls = () => {
    try {
      return readFileSync(join(root, 'calls'), 'utf8').trim().split('\n')
    } catch {
      return []
    }
  }
  return { state, gated, fixed, daemon, mergeCmd: `bash ${stub}`, calls, git }
}

test('rework brief records the gated sha; a head that moved during the gate stays ready', t => {
  const f = fixture(t)
  const pass = f.daemon([
    '--once',
    '--json',
    '--no-push',
    '--remote-gate',
    'local',
    '--merge-cmd',
    f.mergeCmd,
  ])
  assert.equal(pass.status, 1, `${pass.stdout}\n${pass.stderr}`)
  assert.equal(f.calls().length, 1, 'one train invocation')
  assert.equal(
    f.git(['rev-parse', `refs/heads/${BRANCH}`]),
    f.fixed,
    'stub moved the branch mid-gate',
  )

  const brief = JSON.parse(
    readFileSync(join(f.state, 'rework-briefs', 'agents-rework-race.json'), 'utf8'),
  )
  assert.equal(brief.classification, 'deterministic')
  assert.equal(
    brief.headSha,
    f.gated,
    'brief stamps the sha that was gated, not the post-gate live head',
  )

  const status = f.daemon(['--status', '--json'])
  assert.equal(status.status, 0, status.stderr)
  const s = JSON.parse(status.stdout)
  assert.deepEqual(
    s.skipped_rework,
    [],
    'the fix committed during the gate is not parked as awaiting rework',
  )
  assert.deepEqual(
    s.ready.map((e: { branch: string; head: string }) => [e.branch, e.head]),
    [[BRANCH, f.fixed]],
  )
  assert.equal(s.failed_rework[0].stale, true, 'the brief is stale against the new head')

  // The new head re-enters the queue: the next pass gates it.
  const again = f.daemon([
    '--once',
    '--json',
    '--no-push',
    '--remote-gate',
    'local',
    '--merge-cmd',
    f.mergeCmd,
  ])
  assert.equal(again.status, 1, `${again.stdout}\n${again.stderr}`)
  assert.equal(f.calls().length, 2, 'the moved head was gated again rather than skipped')
})

test('a head unchanged since its failed gate stays parked for rework', t => {
  const f = fixture(t)
  f.git(['update-ref', `refs/heads/${BRANCH}`, f.fixed])
  // Gate `fixed` itself (the stub re-points the branch at the same sha): no movement during the gate.
  const pass = f.daemon([
    '--once',
    '--json',
    '--no-push',
    '--remote-gate',
    'local',
    '--merge-cmd',
    f.mergeCmd,
  ])
  assert.equal(pass.status, 1, `${pass.stdout}\n${pass.stderr}`)
  const s = JSON.parse(f.daemon(['--status', '--json']).stdout)
  assert.deepEqual(s.ready, [])
  assert.deepEqual(
    s.skipped_rework.map((e: { branch: string; head: string }) => [e.branch, e.head]),
    [[BRANCH, f.fixed]],
  )
  const again = f.daemon([
    '--once',
    '--json',
    '--no-push',
    '--remote-gate',
    'local',
    '--merge-cmd',
    f.mergeCmd,
  ])
  assert.equal(again.status, 0, `${again.stdout}\n${again.stderr}`)
  assert.equal(f.calls().length, 1, 'parked head is not re-gated')
})
