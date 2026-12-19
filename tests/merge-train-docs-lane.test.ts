/**
 * NORMAL-LANE-STARVE: b — a ticket whose diff the ONE docs classifier (worker-gate.sh `--print-plan`, read through
 * pre-enqueue-tree-check.mts `isDocsLane`) calls docs-only skips the priority line: the real `merge-train-queue.mjs
 * enqueue` records `docsOnly` and starts the existing operator fast lane (`merge-queue-daemon.mjs --fast-lane`),
 * which publishes its wait marker (consumers yield to it) while a batch holds the consumer flock. A mixed docs+code
 * diff stays in its lane. Loopback boundary: a fixture repo whose `scripts/worker-gate.sh` is a `--print-plan` stub.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { setTimeout as delay } from 'node:timers/promises'
import { readFastLaneWait } from '../scripts/lib/merge-train-fast-lane-wait.mts'
import { docsLaneStatusLine, openDocsLaneTickets } from '../scripts/lib/merge-batch-docs-lane.mts'
import { formatStatusLines } from '../scripts/lib/merge-train-priority.mts'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'

const QUEUE = resolve(
  dirname(fileURLToPath(import.meta.url)),
  '..',
  'scripts',
  'lib',
  'merge-train-queue.mjs',
)
// The untyped queue module (its .d.mts declares the public surface only).
const q = await import(pathToFileURL(QUEUE).href)

/** `--print-plan` stub: docs-only iff every `main...HEAD` path is markdown (the real classifier's JSON contract). */
const PLAN_STUB = `#!/usr/bin/env bash
[[ "$1" == --print-plan ]] || exit 2
mode=docs-only
for f in $(git diff --name-only "$(git merge-base "$KOVO_GATE_BASE_REF" HEAD)" HEAD); do
  [[ "$f" == *.md ]] || mode=full
done
printf '{"mode":"%s","reason":"stub plan"}\\n' "$mode"
`

function fixture(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-docs-lane-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const state = seedThisHostTrainRecord(join(root, 'state'))
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  const git = (...args: string[]) =>
    execFileSync('git', ['-c', 'user.email=t@t', '-c', 'user.name=t', ...args], {
      cwd: repo,
      encoding: 'utf8',
    }).trim()
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'scripts', 'worker-gate.sh'), PLAN_STUB)
  writeFileSync(join(repo, 'README.md'), 'base\n')
  git('add', '-A')
  git('commit', '-qm', 'base')
  const branch = (name: string, files: Record<string, string>) => {
    git('checkout', '-qb', name, 'main')
    for (const [f, body] of Object.entries(files)) {
      mkdirSync(dirname(join(repo, f)), { recursive: true })
      writeFileSync(join(repo, f), body)
    }
    git('add', '-A')
    git('commit', '-qm', name)
    git('checkout', '-q', 'main')
    return git('rev-parse', name)
  }
  const env = {
    ...process.env,
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    KOVO_TMPDIR: join(root, 'tmp'),
    KOVO_MERGE_NO_PUSH: '1',
  }
  const enqueue = (name: string, sha: string) =>
    spawnSync(
      process.execPath,
      [QUEUE, 'enqueue', '--branch', name, '--sha', sha, '--repo', repo, '--skip-check'],
      { cwd: repo, env, encoding: 'utf8' },
    )
  return { repo, state, branch, enqueue }
}

test('a docs-only ticket skips the line: enqueue starts the fast lane, which consumers yield to', async t => {
  const f = fixture(t)
  const docs = f.branch('agents/docs-note', { 'docs/note.md': 'a note\n' })
  // A batch holds the consumer flock: the fast lane waits on it and publishes its wait marker.
  const batch = q.acquireQueueLock(join(f.state, 'merge-queue.lock'), 0)
  assert.ok(batch, 'test holds the consumer flock')
  let pid = 0
  t.after(() => {
    // Stop the fast lane before it can take the released flock (it polls every FAST_LANE_POLL_MS).
    if (pid) process.kill(pid, 'SIGKILL')
    batch.release()
  })
  const r = f.enqueue('agents/docs-note', docs)
  assert.equal(r.status, 0, r.stderr)
  assert.equal(JSON.parse(r.stdout).docsOnly, true)
  const line =
    /DOCS_LANE branch=agents\/docs-note sha=\w{12} decision=docs-only fast_lane_pid=(\d+) /.exec(
      r.stderr,
    )
  assert.ok(line, r.stderr)
  pid = Number(line[1])
  let wait = readFastLaneWait(f.state)
  for (let i = 0; i < 40 && !wait; i++) {
    await delay(100)
    wait = readFastLaneWait(f.state)
  }
  assert.ok(
    wait,
    'the docs fast lane published its wait marker (rolling-train consumers yield to it)',
  )
  assert.equal(wait.pid, pid)
  assert.deepEqual(wait.branches, ['agents/docs-note'])
  const entries = q.readQueue(join(f.state, 'merge-train-queue.json')).entries
  assert.match(
    formatStatusLines(entries),
    /^agents\/docs-note state=queued sha=\w{12} lane=docs-only$/m,
  )
  assert.equal(
    docsLaneStatusLine(openDocsLaneTickets(entries)),
    '  docs_lane:           agents/docs-note [queued]',
  )
})

test('a mixed docs+code diff does not take the docs lane', t => {
  const f = fixture(t)
  const mixed = f.branch('agents/mixed', {
    'docs/note.md': 'a note\n',
    'src/app.ts': 'export {}\n',
  })
  const r = f.enqueue('agents/mixed', mixed)
  assert.equal(r.status, 0, r.stderr)
  assert.equal(JSON.parse(r.stdout).docsOnly, false)
  assert.match(r.stderr, /DOCS_LANE branch=agents\/mixed sha=\w{12} decision=code\n/)
  assert.doesNotMatch(r.stderr, /fast_lane_pid=/)
  assert.equal(readFastLaneWait(f.state), null)
})
