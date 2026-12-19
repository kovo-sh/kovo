/**
 * Queued-recheck batch (merge-train-queued-recheck.mts `runBatchRemote`): the shipped batch script really runs under
 * bash (PATH-shimmed `git` / `node`, no pool, no network). Per ticket it frames `load`, then `fmt` over the touched
 * files only; a ticket with no touched files frames no `fmt`; there is no whole-repo clone step any more. A pick
 * that places nothing never ships a script (unplaced, fail closed).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { runBatchRemote } from '../scripts/lib/merge-train-queued-recheck.mts'

const ticket = (id: string, files: string[]) => ({
  ticket: { branch: `agents/${id}`, sha: `${id}-sha` },
  id,
  rev: `${id}-rev`,
  files,
  deleted: [],
  conflicted: [],
})

function shims(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'queued-recheck-shim-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  mkdirSync(join(dir, 'bin'))
  // `git read-tree` always loads; the format check fails when its stdin file list names bad.ts.
  writeFileSync(join(dir, 'bin', 'git'), '#!/bin/sh\necho "git $*"\n')
  writeFileSync(
    join(dir, 'bin', 'node'),
    '#!/bin/sh\nlist=$(cat)\necho "fmt $* :: $list"\ncase "$list" in *bad.ts*) exit 1;; esac\n',
  )
  for (const f of ['git', 'node']) chmodSync(join(dir, 'bin', f), 0o755)
  return dir
}

test('the shipped batch frames load + fmt per ticket, skips fmt with no files, and runs no clone step', async t => {
  const dir = shims(t)
  let script = ''
  const run = await runBatchRemote({
    repo: dir,
    mainSha: 'base-sha',
    env: { ...process.env, KOVO_TMPDIR: dir },
    jobs: [ticket('t1', ['src/ok.ts']), ticket('t2', ['src/bad.ts']), ticket('t3', [])],
    typecheck: null,
    pool: {
      scheduler: () => ({
        status: 0,
        stdout: '{"action":"place","node":"n1","host":"h1"}',
        stderr: '',
      }),
      remoteExec: async args => {
        script = readFileSync(args[args.indexOf('--cmd-file') + 1]!, 'utf8')
        const r = spawnSync('bash', ['-c', script], {
          encoding: 'utf8',
          env: { ...process.env, PATH: `${join(dir, 'bin')}:${process.env.PATH}` },
        })
        return { status: r.status, stdout: '{}', stderr: r.stdout + r.stderr }
      },
      now: () => 0,
    },
  })
  assert.equal(run.kind, 'ran')
  if (run.kind !== 'ran') return
  assert.doesNotMatch(script, /check-clones/)
  assert.deepEqual([...run.frames.keys()].sort(), [
    't1:fmt',
    't1:load',
    't2:fmt',
    't2:load',
    't3:load',
  ])
  const rc = (key: string): number | null => {
    const f = run.frames.get(key)
    return typeof f === 'object' ? f.rc : null
  }
  assert.equal(rc('t1:fmt'), 0)
  assert.equal(rc('t2:fmt'), 1, 'a format failure is framed, never swallowed')
  assert.equal(run.frames.has('t3:fmt'), false, 'no touched files, no format check')
})

test('a pick that places nothing never ships or runs a batch script', async t => {
  const dir = shims(t)
  let executed = false
  const run = await runBatchRemote({
    repo: dir,
    mainSha: 'base-sha',
    env: { ...process.env, KOVO_TMPDIR: dir },
    jobs: [ticket('t1', ['src/ok.ts'])],
    typecheck: null,
    pool: {
      scheduler: () => ({
        status: 0,
        stdout: '{"action":"wait","reason":"pool_saturated"}',
        stderr: '',
      }),
      remoteExec: async () => {
        executed = true
        return { status: 0, stdout: '{}', stderr: '' }
      },
      now: () => 0,
    },
  })
  assert.equal(executed, false)
  assert.deepEqual(run, { kind: 'unplaced', reason: 'pick: pool_saturated' })
})

test('bootstrap: the check-clones stub exits 0 under the pre-reload daemon argv (--root .)', () => {
  const r = spawnSync(
    process.execPath,
    ['--experimental-strip-types', 'scripts/check-clones.ts', '--root', '.'],
    { encoding: 'utf8' },
  )
  assert.equal(r.status, 0, r.stderr)
})
