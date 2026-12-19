/**
 * A red-reverted landing is never re-armed at the same head (scripts/lib/merge-train-queue.mjs `enqueueBranch`).
 *
 * merge-train-red-revert re-opens the culprit's landed ticket as `failed` / REVERTED_RED, keeping its `landedSha`.
 * That head's commits stay in main's history under the revert, so re-gating the SAME head can only settle a NOOP,
 * i.e. reverted work reported as landed. A same-sha re-enqueue after main moved must leave the ticket failed; only a
 * new head (the re-applied fix) re-arms it. Clean twin: an ordinary failed ticket (never landed) still re-arms.
 * The real `merge-train-queue.mjs enqueue` CLI runs end to end against a throwaway git repo + state dir.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const QUEUE_CLI = join(ROOT, 'scripts', 'lib', 'merge-train-queue.mjs')
const q = await import(pathToFileURL(QUEUE_CLI).href)

const OLD_MAIN = '1'.repeat(40)
const NEW_MAIN = '2'.repeat(40)
const HEAD = 'a'.repeat(40)

function failedTicket(extra: Record<string, unknown>) {
  return {
    branch: 'agents/culprit',
    sha: HEAD,
    stream: 'culprit',
    state: 'failed',
    attempts: 1,
    infraFaults: 0,
    failedMainSha: OLD_MAIN,
    updatedAt: '2026-12-13T00:00:00.000Z',
    ...extra,
  }
}

function seed(t: { after: (fn: () => void) => void }, entry: Record<string, unknown>) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-mtq-revert-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const file = join(dir, 'merge-train-queue.json')
  writeFileSync(file, JSON.stringify({ schema: q.QUEUE_SCHEMA, updatedAt: null, entries: [entry] }))
  return { dir, file }
}

const REVERTED = {
  status: 'REVERTED_RED',
  landedSha: 'b'.repeat(40),
  reason: 'red: tests/x.test.ts',
}

test('a red-reverted head re-enqueued at the same sha after main moved stays failed', t => {
  const { file } = seed(t, failedTicket(REVERTED))
  const r = q.enqueueBranch({ branch: 'agents/culprit', sha: HEAD, mainSha: NEW_MAIN }, { file })
  assert.equal(r.enqueued, false)
  const [e] = q.readQueue(file).entries
  assert.deepEqual([e.state, e.status, e.landedSha], ['failed', 'REVERTED_RED', REVERTED.landedSha])
})

test('the re-applied fix (a new head) re-arms the reverted ticket', t => {
  const { file } = seed(t, failedTicket(REVERTED))
  const fix = 'c'.repeat(40)
  const r = q.enqueueBranch({ branch: 'agents/culprit', sha: fix, mainSha: NEW_MAIN }, { file })
  assert.equal(r.enqueued, true)
  const [e] = q.readQueue(file).entries
  assert.deepEqual([e.state, e.sha, e.landedSha], ['queued', fix, null])
})

test('clean twin: an ordinary failed head (never landed) still re-arms once main moved', t => {
  const { file } = seed(t, failedTicket({ status: 'GATE_FAILED', landedSha: null }))
  const r = q.enqueueBranch({ branch: 'agents/culprit', sha: HEAD, mainSha: NEW_MAIN }, { file })
  assert.equal(r.enqueued, true)
  assert.equal(q.readQueue(file).entries[0].state, 'queued')
})

test('real `merge-train-queue.mjs enqueue` process refuses to re-arm the reverted head', t => {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-mtq-revert-repo-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  const g = (...a: string[]) =>
    execFileSync('git', ['-C', repo, '-c', 'user.email=t@t', '-c', 'user.name=t', ...a], {
      encoding: 'utf8',
    }).trim()
  g('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'f.txt'), 'work\n')
  g('add', '-A')
  g('commit', '-q', '-m', 'culprit work')
  const head = g('rev-parse', 'HEAD')
  g('branch', 'agents/culprit')
  g('revert', '--no-edit', 'HEAD') // main moves on: the red-revert landing
  const { dir } = seed(t, failedTicket({ ...REVERTED, sha: head, failedMainSha: head }))
  const env = {
    ...process.env,
    KOVO_STATE_DIR: seedThisHostTrainRecord(dir),
    KOVO_GATE_STATE_DIR: dir,
  }
  const args = [QUEUE_CLI, 'enqueue', '--branch', 'agents/culprit', '--repo', repo, '--skip-check']
  const r = spawnSync(process.execPath, args, { cwd: repo, env, encoding: 'utf8', timeout: 20_000 })
  assert.equal(r.status, 0, r.stderr)
  const out = JSON.parse(r.stdout.trim().split('\n').at(-1) as string)
  assert.deepEqual([out.enqueued, out.state, out.status], [false, 'failed', 'REVERTED_RED'])
  assert.match(r.stderr, /REARM_REFUSED_LANDED_HEAD branch=agents\/culprit/)
})
