/**
 * --dag early node-failure alert + one bounded salvage (dag-runner.mts).
 *
 * Failure class: a failed DAG node with dependents surfaced only in the final DAG summary, after every unrelated
 * sibling settled (up to 45m later), and a soft / transient merge bounce silently starved its downstream wave. Now the
 * moment such a node fails it emits DAG_NODE_FAIL_EARLY + appends `<state>/dag-early-failures.jsonl`, and a branch
 * with own commits that failed only a soft non-kernel check or a transient merge gets ONE salvage landing.
 * Hermetic: real temp git repo + state dir, stubbed plan / merge seams, zero LLM / network (<5s).
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync, existsSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

type Rec = Record<string, any>
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const load = async (rel: string) => (await import(pathToFileURL(join(REPO_ROOT, rel)).href)) as Rec
const dag = await load('scripts/lib/kovo-dispatch-dag.mjs')
const runner = await load('scripts/lib/dag-runner.mts')
const cli = await load('scripts/kovo-dispatch.mjs')

const roots: string[] = []
after(() => roots.forEach(r => rmSync(r, { recursive: true, force: true })))
const tmp = () => {
  const d = mkdtempSync(join(tmpdir(), 'kovo-dag-early-fail-'))
  roots.push(d)
  return d
}

/** A git repo whose `agents/<stream>` branches each carry `ahead` own commits past the returned base. */
function gitRepo(streams: string[], ahead = 1) {
  const repo = tmp()
  const git = (...a: string[]) =>
    execFileSync('git', ['-C', repo, ...a], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    }).trim()
  git('init', '-q', '-b', 'main')
  git('config', 'user.email', 't@example.invalid')
  git('config', 'user.name', 't')
  git('config', 'commit.gpgsign', 'false')
  writeFileSync(join(repo, 'a.txt'), 'a\n')
  git('add', '.')
  git('commit', '-qm', 'base')
  const base = git('rev-parse', 'HEAD')
  for (const s of streams) {
    git('checkout', '-qb', `agents/${s}`, base)
    for (let i = 0; i < ahead; i++) {
      writeFileSync(join(repo, `${s}-${i}.txt`), `${i}\n`)
      git('add', '.')
      git('commit', '-qm', `${s} ${i}`)
    }
  }
  git('checkout', '-q', 'main')
  return { repo, base }
}

const failedRow = (stream: string, summary: string, detail = 'merge-failed') => ({
  stream,
  branch: `agents/${stream}`,
  exit: 1,
  detail,
  merge: { exit: 1, status: 'GATE_FAILED', line: 'merge-stream: GATE_FAILED', summary },
})

interface ChainOpts {
  entries: Rec[]
  failing: Record<string, Rec>
  ahead?: number
  holdSibling?: boolean
  remergeExit?: number
  preRuns?: (stateDir: string) => void
}

async function runChain(o: ChainOpts) {
  const streams = o.entries.map(e => e.stream)
  const { repo, base } = gitRepo(streams, o.ahead ?? 1)
  const stateDir = tmp()
  o.preRuns?.(stateDir)
  const nodes = dag.parseDagManifest(o.entries, { baseDir: tmp(), normalizeJob: cli.normalizeJob })
  const err = { text: '' }
  const executed: string[] = []
  const remerged: string[] = []
  let releaseSibling = () => {}
  const siblingGate = new Promise<void>(r => (releaseSibling = r))
  let alertBeforeSiblingDone = false
  const code = await dag.runDagDispatch(
    { dag: nodes, jobs: nodes.map((n: Rec) => n.job), autoMerge: true, redLockWaitSec: 1 },
    {
      planFor: (p: Rec) => ({
        repoRoot: repo,
        baseSha: base,
        jobs: [{ branch: `agents/${p.jobs[0].stream}` }],
      }),
      executePlan: async (_p: Rec, p: Rec) => {
        const stream = p.jobs[0].stream
        executed.push(stream)
        if (stream === 'sibling' && o.holdSibling) {
          await siblingGate
          alertBeforeSiblingDone = /DAG_NODE_FAIL_EARLY/.test(err.text)
        }
        const row = o.failing[stream]
        if (row) return { exitCode: 1, rows: [row] }
        return {
          exitCode: 0,
          rows: [{ stream, branch: `agents/${stream}`, exit: 0, detail: null }],
        }
      },
      remerge: async (branch: string) => (
        remerged.push(branch),
        { exit: o.remergeExit ?? 0, status: 'MERGED', line: 'merge-stream: MERGED' }
      ),
      redLockFile: join(stateDir, 'main-red.lock'),
      leaseTouchedFiles: () => [],
      poolOk: () => true,
      env: { KOVO_STATE_DIR: stateDir, HOME: stateDir },
      stdout: { write: () => true },
      stderr: {
        write: (c: string) => {
          err.text += c
          if (/DAG_NODE_FAIL_EARLY|DAG_DONE id=up/.test(c)) releaseSibling()
          return true
        },
      },
      signalTarget: {},
    },
  )
  const ledger = join(stateDir, runner.DAG_EARLY_FAILURES_FILE)
  const records = existsSync(ledger)
    ? readFileSync(ledger, 'utf8')
        .trim()
        .split('\n')
        .filter(Boolean)
        .map(l => JSON.parse(l))
    : []
  return { code, err: err.text, executed, remerged, records, base, alertBeforeSiblingDone }
}

describe('dag-runner: pure decisions', () => {
  it('downstreamDependents walks transitive dependsOn edges only', () => {
    const nodes = [
      { id: 'a', dependsOn: [] },
      { id: 'b', dependsOn: ['a'] },
      { id: 'c', dependsOn: ['b'] },
      { id: 'd', dependsOn: [] },
    ]
    assert.deepEqual(runner.downstreamDependents(nodes, 'a').sort(), ['b', 'c'])
    assert.deepEqual(runner.downstreamDependents(nodes, 'd'), [])
  })

  it('salvages only own commits + a no-verdict merge-unsettled row; merge-failed is auto-repair-owned', () => {
    const land = async () => ({ exit: 0, detail: null })
    const d = (detail: string, ahead: number | null) =>
      runner.salvageDecision({ detail, land }, ahead)
    assert.equal(d('merge-unsettled', 2).kind, 'salvage')
    // pmr-850accdbf50f: runAutoRepair is the sole retry owner of merge-failed rows (flake / fast-test / base-moved).
    assert.equal(d('merge-failed', 1).reason, 'auto-repair-owned')
    assert.equal(d('merge-unsettled', 0).reason, 'no-own-commits')
    assert.equal(d('merge-unsettled', null).reason, 'commits-ahead-unknown')
    assert.equal(d('blocked-red-main', 3).reason, 'not-transient:blocked-red-main')
    assert.equal(runner.salvageDecision({ detail: 'merge-unsettled', land: null }, 1).kind, 'skip')
  })
})

describe('--dag: early failure alert + bounded salvage', () => {
  it('alerts before an unrelated sibling finishes and salvages a merge-unsettled bounce', async () => {
    const r = await runChain({
      entries: [
        { stream: 'up', promptFile: 'up.md' },
        { stream: 'down', promptFile: 'down.md', dependsOn: ['up'] },
        { stream: 'sibling', promptFile: 'sibling.md' },
      ],
      failing: { up: failedRow('up', 'lock busy', 'merge-unsettled') },
      holdSibling: true,
    })
    assert.ok(
      r.alertBeforeSiblingDone,
      'DAG_NODE_FAIL_EARLY landed while the sibling was still running',
    )
    assert.match(
      r.err,
      /DAG_NODE_FAIL_EARLY run_id=- id=up branch=agents\/up .*commits_ahead=1 downstream=1/,
    )
    assert.match(r.err, /DAG_NODE_SALVAGE_DONE id=up exit=0/)
    assert.deepEqual(r.remerged, ['agents/up'])
    assert.ok(r.executed.includes('down'), 'the salvaged node releases its dependent')
    assert.doesNotMatch(r.err, /DAG_SKIP id=down/)
    assert.equal(r.code, 0)
    assert.equal(r.records.length, 1)
    const rec = r.records[0]
    assert.deepEqual(Object.keys(rec).sort(), [
      'at',
      'branch',
      'commitsAhead',
      'downstreamCount',
      'jobId',
      'reason',
      'runId',
      'sha',
    ])
    assert.equal(rec.jobId, 'up')
    assert.equal(rec.branch, 'agents/up')
    assert.equal(rec.commitsAhead, 1)
    assert.equal(rec.downstreamCount, 1)
    assert.match(rec.sha, /^[0-9a-f]{40}$/)
    assert.equal(rec.reason, 'merge-unsettled')
  })

  // pmr-850accdbf50f: a row still merge-failed after runAutoRepair carries the owner's final verdict; the early hook
  // never re-merges the unchanged branch (no third flake landing, no lucky-pass fast-test, no --auto-repair 0 bypass).
  for (const [label, summary] of [
    ['fast-test', 'not ok 3 - tests/flaky.test.ts'],
    ['unrelated flake', 'UNRELATED_GATE_FLAKE not ok 1 - tests/other.test.ts'],
    ['base-moved', 'BASE_MOVED main advanced'],
  ] as const) {
    it(`a merge-failed ${label} bounce alerts but is never re-merged here`, async () => {
      const r = await runChain({
        entries: [
          { stream: 'up', promptFile: 'up.md' },
          { stream: 'down', promptFile: 'down.md', dependsOn: ['up'] },
        ],
        failing: { up: failedRow('up', summary) },
      })
      assert.match(r.err, /DAG_NODE_FAIL_EARLY .*salvage=skip:auto-repair-owned/)
      assert.doesNotMatch(r.err, /DAG_NODE_SALVAGE_START/)
      assert.deepEqual(r.remerged, [])
      assert.match(r.err, /DAG_SKIP id=down reason=upstream-failed/)
      assert.notEqual(r.code, 0)
    })
  }

  it('a kernel-review reject alerts but never salvages; dependents skip', async () => {
    const r = await runChain({
      entries: [
        { stream: 'up', promptFile: 'up.md' },
        { stream: 'down', promptFile: 'down.md', dependsOn: ['up'] },
      ],
      failing: { up: failedRow('up', 'BLOCKED_KERNEL_REVIEW R3-05') },
    })
    assert.match(r.err, /DAG_NODE_FAIL_EARLY .*salvage=skip:auto-repair-owned/)
    assert.deepEqual(r.remerged, [])
    assert.match(r.err, /DAG_SKIP id=down reason=upstream-failed/)
    assert.equal(r.records[0].reason, 'merge-failed:kernel-review')
    assert.notEqual(r.code, 0)
  })

  it('a failed salvage landing keeps the node failed (one attempt only)', async () => {
    const r = await runChain({
      entries: [
        { stream: 'up', promptFile: 'up.md' },
        { stream: 'down', promptFile: 'down.md', dependsOn: ['up'] },
      ],
      failing: { up: failedRow('up', 'lock busy', 'merge-unsettled') },
      remergeExit: 1,
    })
    assert.deepEqual(r.remerged, ['agents/up'])
    assert.match(r.err, /DAG_NODE_SALVAGE_DONE id=up exit=1/)
    assert.match(r.err, /DAG_SKIP id=down/)
  })

  it('a failed node nobody waits on emits no alert and no ledger row', async () => {
    const r = await runChain({
      entries: [{ stream: 'up', promptFile: 'up.md' }],
      failing: { up: failedRow('up', 'not ok 1 - tests/x.test.ts') },
    })
    assert.doesNotMatch(r.err, /DAG_NODE_FAIL_EARLY/)
    assert.deepEqual(r.records, [])
    assert.deepEqual(r.remerged, [])
  })

  it('a pending after-branch waiter in another live --dag run counts as downstream', async () => {
    const r = await runChain({
      entries: [{ stream: 'up', promptFile: 'up.md' }],
      failing: { up: failedRow('up', 'error TS2322', 'merge-failed') },
      preRuns: stateDir => {
        const dir = join(stateDir, 'dag-runs', 'other-run')
        mkdirSync(dir, { recursive: true })
        const node = {
          id: 'waiter',
          stream: 'waiter',
          status: 'pending',
          lease: null,
          dependsOn: [],
          afterBranches: ['agents/up'],
        }
        const meta = {
          version: 1,
          runId: 'other-run',
          pid: process.pid,
          startTs: 0,
          repo: '/x',
          ownerRoom: null,
          baseRef: 'b',
          waveTitle: '',
          appendDeadlineTs: null,
          closed: false,
          closedTs: null,
          nodes: [node],
        }
        writeFileSync(join(dir, 'meta.json'), JSON.stringify(meta))
      },
    })
    assert.match(
      r.err,
      /DAG_NODE_FAIL_EARLY .*downstream=1 after_branch_waiters=1 salvage=skip:auto-repair-owned/,
    )
    assert.equal(r.records[0].downstreamCount, 1)
    assert.deepEqual(r.remerged, [])
  })
})
