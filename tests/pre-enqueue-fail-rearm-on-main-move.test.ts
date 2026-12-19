/**
 * Proof (P1 candidate `sticky-refusal-no-rearm`): a pre-enqueue FAIL verdict on branch B @ X was computed against
 * the main of that moment. Once main moves (e.g. main's own typecheck break is fixed), re-enqueueing B @ X must
 * re-arm: the queue must not keep refusing with `ENQUEUE_REFUSED_PRE_ENQUEUE_FAIL` forever without re-checking.
 * Clean twin: with main UNMOVED the FAIL head stays refused (that behavior is correct and must keep passing).
 * Drives the real `merge-train-queue.mjs enqueue --skip-check` CLI and `enqueueBranch` (orphan repair / discovery /
 * remerge path) against a throwaway git repo + state dir.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { recordPreEnqueueVerdict } from '../scripts/lib/pre-enqueue-deferral.mts'
import type { PreEnqueueResult } from '../scripts/lib/pre-enqueue-check.mts'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const QUEUE_CLI = join(ROOT, 'scripts', 'lib', 'merge-train-queue.mjs')
const q = await import(pathToFileURL(QUEUE_CLI).href)

const FAILED_ON_OLD_MAIN: PreEnqueueResult = {
  ok: false,
  reason: 'tsc',
  detail: 'error TS2304 introduced by main',
  failedFiles: [],
  firstError: 'error TS2304',
  elapsedMs: 1,
  selected: 1,
  deferredBuild: 0,
  selection: 'graph',
}

function fixture(t: TestContext) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-pre-enqueue-rearm-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  const g = (...a: string[]) =>
    execFileSync('git', ['-C', repo, '-c', 'user.email=t@t', '-c', 'user.name=t', ...a], {
      encoding: 'utf8',
    }).trim()
  g('init', '-q', '-b', 'main')
  g('commit', '-q', '--allow-empty', '-m', 'base (main later found red)')
  g('checkout', '-q', '-b', 'agents/b')
  g('commit', '-q', '--allow-empty', '-m', 'branch work')
  g('checkout', '-q', 'main')
  const dir = seedThisHostTrainRecord(join(repo, '.state'))
  const head = g('rev-parse', 'refs/heads/agents/b')
  recordPreEnqueueVerdict(dir, { branch: 'agents/b', sha: head, result: FAILED_ON_OLD_MAIN })
  const env = { ...process.env, KOVO_STATE_DIR: dir, KOVO_GATE_STATE_DIR: dir }
  const run = (...a: string[]) =>
    spawnSync(process.execPath, [QUEUE_CLI, ...a], {
      cwd: repo,
      env,
      encoding: 'utf8',
      timeout: 20_000,
    })
  const moveMain = () => g('commit', '-q', '--allow-empty', '-m', 'fix main typecheck break')
  return { repo, dir, head, run, moveMain }
}

test('clean twin: main unmoved, the FAIL head stays refused', t => {
  const { repo, run } = fixture(t)
  const r = run('enqueue', '--branch', 'agents/b', '--repo', repo, '--skip-check')
  assert.equal(r.status, 1, r.stderr)
  assert.match(r.stderr, /ENQUEUE_REFUSED_PRE_ENQUEUE_FAIL branch=agents\/b/)
})

test('after main moves, `enqueue --skip-check` of the same FAIL head is re-armed, not refused', t => {
  const { repo, run, moveMain } = fixture(t)
  moveMain()
  const r = run('enqueue', '--branch', 'agents/b', '--repo', repo, '--skip-check')
  assert.doesNotMatch(
    r.stderr,
    /ENQUEUE_REFUSED_PRE_ENQUEUE_FAIL/,
    'a FAIL verdict computed against an older main must not wedge the head after main moves',
  )
  assert.equal(r.status, 0, r.stderr)
})

test('after main moves, enqueueBranch (remerge / repair / discovery path) admits the same FAIL head', t => {
  const { dir, head, moveMain } = fixture(t)
  moveMain()
  const r = q.enqueueBranch(
    { branch: 'agents/b', sha: head },
    { file: join(dir, 'merge-train-queue.json') },
  )
  assert.equal(r.refused, undefined, `refused after main moved: ${r.refused}`)
  assert.equal(r.enqueued, true)
})
