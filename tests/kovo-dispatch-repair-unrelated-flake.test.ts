/**
 * kovo-dispatch auto-repair: a merge gate that fails only on flaky test files the branch never touched
 * (`unrelated_gate_flake`) is re-merged unchanged once (AUTO_REPAIR_REMERGE_FLAKE), never handed to a
 * repair worker; a repeat flake stops (AUTO_REPAIR_STOP). Touched files, typecheck failures and
 * unparseable summaries keep the normal repair path. Scripted deps + one real git repo (<5s).
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

type Rec = Record<string, any>
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const load = async (rel: string) => (await import(pathToFileURL(join(REPO_ROOT, rel)).href)) as Rec
const dag = await load('scripts/lib/kovo-dispatch-dag.mjs')
const results = await load('scripts/lib/kovo-dispatch-results.mjs')
const brief = await load('scripts/lib/kovo-dispatch-repair-brief.mts')

const roots: string[] = []
after(() => roots.forEach(r => rmSync(r, { recursive: true, force: true })))
const tmp = () => {
  const d = mkdtempSync(join(tmpdir(), 'kovo-repair-flake-'))
  roots.push(d)
  return d
}
const git = (cwd: string, ...args: string[]) =>
  execFileSync('git', ['-C', cwd, ...args], { encoding: 'utf8' }).trim()

const FLAKY = 'tests/suite-gate-scoping-and-reachability.test.ts'
const FAST_PHASE = 'fast behavioral suites + quarantine/orphan gate'
const flakeSummary = (file: string) =>
  [
    `  FAIL       61.0s  ${FAST_PHASE}`,
    `worker-gate: FAILED_PHASES=${FAST_PHASE}`,
    `FAIL ${file}`,
    `TEST_TIMEOUT ${file}: suite still running at the 60s wall cap (killed)`,
  ].join('\n')
const bounce = (summary: string) => ({
  exit: 1,
  detail: 'merge-failed',
  merge: { exit: 1, line: 'merge-stream: GATE_FAILED — gate exited 1', summary },
})
const known = (files: string[]) => () => ({ kind: 'known', files })

function harness(row: Rec, branchFiles: () => Rec, remerges: Rec[]) {
  const said: string[] = []
  const calls = { remerge: 0, redispatch: 0, prompts: [] as string[] }
  const run = () =>
    dag.runAutoRepair(row, {
      attempts: 2,
      mainRedLocked: () => false,
      branchFiles,
      say: (l: string) => said.push(l),
      rebase: async () => ({ ok: true, conflict: false, note: 'rebased onto main' }),
      remerge: async () => remerges[calls.remerge++] ?? assert.fail('unexpected remerge'),
      redispatch: async (_r: Rec, prompt: string) => (
        calls.redispatch++,
        calls.prompts.push(prompt),
        bounce('  | check-unwired: FAIL')
      ),
      reformat: async () => assert.fail('no format repair expected'),
    })
  return { said, calls, run }
}

describe('unrelated_gate_flake classification', () => {
  it('only flaky untouched test files -> unrelated_gate_flake naming them', () => {
    const v = results.classifyMergeResult(
      bounce(flakeSummary(FLAKY)).merge,
      { touchesKernel: false },
      known(['scripts/a.mjs']),
    )
    assert.deepEqual(v, { repairable: false, reason: 'unrelated_gate_flake', files: [FLAKY] })
  })

  it('a branch test file listed only in GATE_FILE_MS / GATE_TIMING still gets the flake verdict', () => {
    const own = 'tests/ui-own-branch.test.ts'
    const summary = [
      flakeSummary(FLAKY),
      `GATE_FILE_MS {"${own}":12,"${FLAKY}":4800}`,
      `GATE_TIMING phases=typecheck:40,fast:60 ${own}`,
    ].join('\n')
    const v = results.classifyMergeResult(
      bounce(summary).merge,
      { touchesKernel: false },
      known([own]),
    )
    assert.deepEqual(v, { repairable: false, reason: 'unrelated_gate_flake', files: [FLAKY] })
    const named = [summary, `  | ${own}: assertion failed`].join('\n')
    const kept = results.classifyMergeResult(
      bounce(named).merge,
      { touchesKernel: false },
      known([own]),
    )
    assert.equal(kept.reason, 'fast-test')
  })

  it('a plain FAIL without a flake-class line, unknown branch files, or no third arg keep fast-test', () => {
    const plain = [`worker-gate: FAILED_PHASES=${FAST_PHASE}`, `FAIL ${FLAKY}`].join('\n')
    const scope = { touchesKernel: false }
    const reason = (s: string, files?: () => Rec) =>
      results.classifyMergeResult(bounce(s).merge, scope, files).reason
    assert.equal(reason(plain, known([])), 'fast-test')
    assert.equal(
      reason(flakeSummary(FLAKY), () => ({ kind: 'unknown' })),
      'fast-test',
    )
    assert.equal(reason(flakeSummary(FLAKY)), 'fast-test')
  })

  it('a passing pre-enqueue summary (tsc=ok) is never read as a tsc failure', () => {
    const passOk =
      'merge-train-queue: PRE_ENQUEUE_CHECK branch=agents/x sha=abc ok=1 selected=1472 tsc=ok deferred_build=59'
    const v = results.classifyMergeResult(
      { exit: 1, line: 'merge: no result', summary: passOk },
      { touchesKernel: false },
      known([]),
    )
    assert.notEqual(v.reason, 'tsc')
    const real = results.classifyMergeResult(
      { exit: 1, line: 'merge-stream: GATE_FAILED', summary: 'src/a.ts(1,1): error TS2322: bad' },
      { touchesKernel: false },
      known([]),
    )
    assert.equal(real.reason, 'tsc')
  })

  it('a flake plus a ratchet phase failure keeps the gate verdict', () => {
    const mixed = [
      `worker-gate: FAILED_PHASES=${FAST_PHASE};static: architecture anti-entropy ratchets`,
      `TEST_TIMEOUT ${FLAKY}: suite still running at the 60s wall cap (killed)`,
    ].join('\n')
    const v = results.classifyMergeResult(bounce(mixed).merge, { touchesKernel: false }, known([]))
    assert.equal(v.reason, 'fast-test')
  })
})

describe('runAutoRepair: unrelated gate flake', () => {
  it('(a) untouched TEST_TIMEOUT -> one remerge, no redispatch', async () => {
    const row = { stream: 's', branch: 'agents/s', ...bounce(flakeSummary(FLAKY)) }
    const h = harness(row, known(['scripts/a.mjs']), [
      { exit: 0, detail: null, merge: { exit: 0 } },
    ])
    const out = await h.run()
    assert.equal(out.exit, 0)
    assert.equal(out.repaired, 0)
    assert.deepEqual([h.calls.remerge, h.calls.redispatch], [1, 0])
    assert.deepEqual(h.said, [`[kovo-dispatch] AUTO_REPAIR_REMERGE_FLAKE job=s files=${FLAKY}`])
  })

  it('(b) the flaky file is touched by the branch -> today repair path', async () => {
    const row = { stream: 's', branch: 'agents/s', ...bounce(flakeSummary(FLAKY)) }
    const h = harness(row, known([FLAKY]), [])
    await h.run()
    assert.deepEqual([h.calls.remerge, h.calls.redispatch], [0, 2])
    assert.ok(h.said.includes('[kovo-dispatch] AUTO_REPAIR job=s attempt=1/2 reason=fast-test'))
    assert.match(h.calls.prompts[0], /never edit other tests' timeouts, quarantine entries/)
  })

  it('(c) a typecheck failure -> today repair path', async () => {
    const tsc = [
      '  FAIL       12.0s  typecheck',
      `worker-gate: FAILED_PHASES=typecheck;${FAST_PHASE}`,
      "src/x.ts(1,1): error TS2304: Cannot find name 'y'.",
      `TEST_TIMEOUT ${FLAKY}: suite still running at the 60s wall cap (killed)`,
    ].join('\n')
    const h = harness({ stream: 's', branch: 'agents/s', ...bounce(tsc) }, known([]), [])
    await h.run()
    assert.deepEqual([h.calls.remerge, h.calls.redispatch], [0, 2])
    assert.ok(h.said.includes('[kovo-dispatch] AUTO_REPAIR job=s attempt=1/2 reason=tsc'))
  })

  it('(d) an unparseable summary -> today repair path', async () => {
    const odd = [`worker-gate: FAILED_PHASES=${FAST_PHASE}`, 'not ok 3 - something'].join('\n')
    const h = harness({ stream: 's', branch: 'agents/s', ...bounce(odd) }, known([]), [])
    await h.run()
    assert.deepEqual([h.calls.remerge, h.calls.redispatch], [0, 2])
  })

  it('(e) the same flake after MAX_UNRELATED_FLAKE_REMERGES (2) remerges -> AUTO_REPAIR_STOP with the reason', async () => {
    const row = { stream: 's', branch: 'agents/s', ...bounce(flakeSummary(FLAKY)) }
    const h = harness(row, known([]), [bounce(flakeSummary(FLAKY)), bounce(flakeSummary(FLAKY))])
    const out = await h.run()
    assert.equal(out.exit, 1)
    assert.deepEqual([h.calls.remerge, h.calls.redispatch], [2, 0])
    assert.equal(
      h.said.at(-1),
      '[kovo-dispatch] AUTO_REPAIR_STOP job=s reason=unrelated_gate_flake (owned by de-flake; not branch-repairable)',
    )
  })

  it('a different bounce after the flake remerge still gets the full repair budget', async () => {
    const row = { stream: 's', branch: 'agents/s', ...bounce(flakeSummary(FLAKY)) }
    const h = harness(row, known([]), [bounce('  | check-unwired: FAIL')])
    const out = await h.run()
    assert.equal(out.repaired, 2)
    assert.deepEqual([h.calls.remerge, h.calls.redispatch], [1, 2])
  })
})

describe('repairMergeFailedRow: branch files from real git history', () => {
  it('re-merges an untouched-flake bounce through merge-stream without dispatching a worker', async () => {
    const root = tmp()
    const repo = join(root, 'repo')
    const wt = join(root, 'wt')
    execFileSync('git', ['init', '-q', '-b', 'main', repo])
    git(repo, 'config', 'user.name', 't')
    git(repo, 'config', 'user.email', 't@t')
    writeFileSync(join(repo, 'README.md'), 'x\n')
    git(repo, 'add', '-A')
    git(repo, 'commit', '-q', '-m', 'init')
    git(repo, 'worktree', 'add', '-q', '-b', 'agents/s', wt)
    writeFileSync(join(wt, 'deleted-module.ts'), 'export {}\n')
    git(wt, 'add', '-A')
    git(wt, 'commit', '-q', '-m', 'stream change')
    const merges: string[][] = []
    const said: string[] = []
    const out = await dag.repairMergeFailedRow(
      { stream: 's', branch: 'agents/s', model: 'opus', ...bounce(flakeSummary(FLAKY)) },
      {
        plan: {
          repoRoot: repo,
          baseSha: git(repo, 'rev-parse', 'main'),
          mergeLock: join(root, 'lock'),
          timeoutSec: null,
          pool: 'local',
          jobs: [{ stream: 's', local: { worktree: wt } }],
        },
        attempts: 2,
        env: {
          ...process.env,
          KOVO_TMPDIR: join(root, 'kt'),
          KOVO_POOL_OFF: '1',
          KOVO_GATE_STATE_DIR: join(root, 'gate'),
        },
        say: (l: string) => said.push(l),
        git: results.defaultGit,
        mergeDeps: {
          spawn: (_cmd: string, args: string[]) => (
            merges.push(args),
            { status: 0, stdout: 'merge-stream: MERGED agents/s\n', stderr: '' }
          ),
        },
        dispatchRepair: async () => assert.fail('an unrelated flake never dispatches a worker'),
      },
    )
    assert.equal(out.exit, 0)
    assert.equal(merges.length, 1)
    assert.equal(merges[0][1], 'agents/s')
    assert.ok(said.includes(`[kovo-dispatch] AUTO_REPAIR_REMERGE_FLAKE job=s files=${FLAKY}`))
  })
})

describe('repair brief guard', () => {
  it('forbids editing unrelated tests', () => {
    const prompt = brief.buildRepairPrompt({
      stream: 's',
      branch: 'agents/s',
      reason: 'fast-test',
      summary: '',
      phaseTails: '',
      rebase: { conflict: false, note: 'ok' },
      attempt: 1,
      attempts: 1,
      touchesKernel: false,
    })
    assert.match(prompt, /Edit only files this branch already changes/)
  })
})
