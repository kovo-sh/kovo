/**
 * The `--dag` runner's cmd and landing modules (kovo-dispatch-dag-cmd.mts, kovo-dispatch-dag-landing.mts): a real bash
 * cmd node (exit, timeout, abort: the whole process group dies), a real off-loop merge-stream child, a node's target
 * refusal, and each module loading first on its own (no import cycle through kovo-dispatch-dag.mjs).
 */
import assert from 'node:assert/strict'
import { type ChildProcess, execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { killCmdGroup, runDagCmd } from '../scripts/lib/kovo-dispatch-dag-cmd.mts'
import {
  markMainlineLanding,
  nodeTargetRefusal,
  requeueTargetHeads,
  runMergeStreamOffLoop,
} from '../scripts/lib/kovo-dispatch-dag-landing.mts'
import { repairMergeFailedRow } from '../scripts/lib/kovo-dispatch-dag-repair.mts'

const lib = (file: string) => new URL(`../scripts/lib/${file}`, import.meta.url).href

function setup(t: TestContext) {
  const repoRoot = mkdtempSync(join(tmpdir(), 'kovo-dag-cmd-'))
  t.after(() => rmSync(repoRoot, { recursive: true, force: true }))
  let log = ''
  const stderr = { write: (c: string | Uint8Array) => (log += String(c)) }
  const abort = { aborted: false, children: new Set<ChildProcess>() }
  return { repoRoot, env: process.env, stderr, abort, log: () => log }
}
/** A cmd whose background grandchild outlives bash unless the whole group is killed. */
const HANG = 'sleep 60 & echo $! > pid; echo up; wait'
const isAlive = (pid: number): boolean => {
  try {
    // A killed orphan may stay a zombie until init reaps it: that is dead too.
    return !/^\d+ \(.*\) Z/.test(readFileSync(`/proc/${pid}/stat`, 'utf8'))
  } catch {
    return false
  }
}
async function assertGroupDead(repoRoot: string): Promise<void> {
  const pid = Number(readFileSync(join(repoRoot, 'pid'), 'utf8'))
  assert.ok(pid > 0)
  for (let i = 0; i < 100 && isAlive(pid); i++) await new Promise(r => setTimeout(r, 10))
  assert.equal(isAlive(pid), false, `grandchild ${pid} outlived its group kill`)
}

test('a cmd node runs at the repo root, forwards its output and maps its exit', async t => {
  const f = setup(t)
  const ok = await runDagCmd({ id: 'a', cmd: 'pwd; echo err >&2', title: 'T' }, f)
  assert.deepEqual(ok, { exit: 0, detail: null })
  assert.match(f.log(), /^\[kovo-dispatch\] DAG_CMD_START id=a .*T/)
  assert.ok(f.log().includes(f.repoRoot) && f.log().includes('err\n'))
  assert.deepEqual(await runDagCmd({ id: 'b', cmd: 'exit 7' }, f), {
    exit: 7,
    detail: 'cmd-failed',
  })
  assert.equal(f.abort.children.size, 0)
})

test('a timed-out cmd node kills its whole group and exits 124', async t => {
  const f = setup(t)
  const r = await runDagCmd({ id: 'slow', cmd: HANG }, { ...f, timeoutSec: 1 })
  assert.deepEqual(r, { exit: 124, detail: 'cmd-timeout' })
  assert.match(f.log(), /\[kovo-dispatch\] DAG_CMD_TIMEOUT id=slow after=1s\n/)
  await assertGroupDead(f.repoRoot)
})

test('an abort kills a running cmd group, and nothing starts after it', async t => {
  const f = setup(t)
  const stderr = {
    write: (c: string | Uint8Array) => {
      if (!String(c).includes('up')) return
      f.abort.aborted = true
      for (const child of f.abort.children) killCmdGroup(child, 'SIGTERM')
    },
  }
  const r = await runDagCmd({ id: 'run', cmd: HANG }, { ...f, stderr })
  assert.equal(r.detail, 'aborted')
  assert.notEqual(r.exit, 0)
  await assertGroupDead(f.repoRoot)
  const late = await runDagCmd({ id: 'late', cmd: 'touch started' }, f)
  assert.deepEqual(late, r)
  assert.throws(() => readFileSync(join(f.repoRoot, 'started')))
})

test('an off-loop merge child sits in the abort set while it runs and settles its parsed outcome', async t => {
  const f = setup(t)
  mkdirSync(join(f.repoRoot, 'scripts'))
  const script = 'echo "merge-stream: BLOCKED $1"; exit 3\n'
  writeFileSync(join(f.repoRoot, 'scripts/merge-stream.sh'), script)
  const said: string[] = []
  const say = (l: string) => said.push(l)
  const run = runMergeStreamOffLoop('agents/x', { ...f, say })
  assert.equal(f.abort.children.size, 1)
  const r = await run
  assert.equal(r.exit, 3)
  assert.match(r.line, /merge-stream: BLOCKED agents\/x/)
  assert.equal(f.abort.children.size, 0)
  assert.match(said[0] ?? '', /MERGE_START branch=agents\/x cmd=bash scripts\/merge-stream\.sh/)
})

test("a node's own target may not be another job's branch; an unlanded failure stays unmarked", async t => {
  const f = setup(t)
  const job = (stream: string) => ({ stream, mode: 'implement' })
  const node = { id: 'n', kind: 'job', job: job('n'), targetBranch: 'agents/other' } as const
  const other = { id: 'o', kind: 'job', job: job('other') } as const
  const opts = { targetBranch: null, promoteMain: false, autoMerge: true }
  assert.match(nodeTargetRefusal({ ...opts, dag: [node, other] }, node) ?? '', /own branch/)
  assert.equal(nodeTargetRefusal({ ...opts, dag: [node] }, node), null)
  const say = (l: string) => assert.fail(l)
  const failed = { exit: 1, detail: 'merge-failed' }
  assert.equal(markMainlineLanding(failed, node, { repoRoot: f.repoRoot }, undefined, say), failed)
  await requeueTargetHeads({ ...opts, dag: [other] }, { repo: f.repoRoot, env: f.env, say })
})

test('each module loads first on its own, and kovo-dispatch-dag.mjs re-exports the moved symbols', async () => {
  for (const m of ['cmd', 'landing', 'repair']) {
    const src = `await import(${JSON.stringify(lib(`kovo-dispatch-dag-${m}.mts`))})`
    execFileSync(process.execPath, ['--input-type=module', '-e', src], { stdio: 'pipe' })
  }
  const dag = await import(lib('kovo-dispatch-dag.mjs'))
  assert.equal(dag.runDagCmd, runDagCmd)
  assert.equal(dag.runMergeStreamOffLoop, runMergeStreamOffLoop)
  assert.equal(dag.repairMergeFailedRow, repairMergeFailedRow)
})
