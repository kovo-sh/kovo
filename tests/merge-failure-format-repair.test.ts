/**
 * kovo-dispatch merge-failure classification from the authoritative `worker-gate: FAILED_PHASES=` line and
 * the deterministic $0 formatting repair (PRE_GATE_OXFMT for code + Markdown, AUTO_REPAIR_OXFMT re-merge
 * with zero LLM repair spawns). Real git worktrees + the real check-oxfmt-changed / oxfmt binaries (<5s).
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync } from 'node:fs'
import { writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

type Rec = Record<string, any>
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const load = async (rel: string) => (await import(pathToFileURL(join(REPO_ROOT, rel)).href)) as Rec
const dag = await load('scripts/lib/kovo-dispatch-dag.mjs')
const results = await load('scripts/lib/kovo-dispatch-results.mjs')

const roots: string[] = []
after(() => roots.forEach(r => rmSync(r, { recursive: true, force: true })))
const tmp = () => {
  const d = mkdtempSync(join(tmpdir(), 'kovo-fmt-repair-'))
  roots.push(d)
  return d
}
const git = (cwd: string, ...args: string[]) =>
  execFileSync('git', ['-C', cwd, ...args], { encoding: 'utf8' }).trim()

/** worker-gate.sh `phase_summary` output: `  %-8s %7ss  %s` rows, FAILED_PHASES, `-- STATUS label` tails. */
function gateLog(rows: Array<[string, string]>, tails: Record<string, string[]> = {}) {
  const failed = rows.filter(([s]) => ['FAIL', 'ABORTED', 'KILLED'].includes(s))
  return [
    '== oxfmt changed-files format gate',
    'oxfmt-changed: 3 canonical + 2 legacy file(s): OK',
    '== phase summary',
    ...rows.map(([s, label]) => `  ${s.padEnd(8)} ${'12.3'.padStart(7)}s  ${label}`),
    `worker-gate: FAILED_PHASES=${failed.map(([, l]) => l).join('; ')}`,
    ...failed.flatMap(([s, label]) =>
      tails[label]
        ? [`-- ${s} ${label} (last 12 log lines)`, ...tails[label].map(t => `   | ${t}`)]
        : [],
    ),
    'worker-gate: FAIL (93s)',
    'merge-stream: GATE_FAILED — gate exited 1',
  ].join('\n')
}
const FAST = 'fast behavioral suites / quarantine / orphan check'
const OXFMT = 'static: oxfmt changed-files format gate'
const MARKDOWN = 'static: Markdown formatting'
const classify = (log: string) =>
  results.classifyMergeFailure(results.extractMergeErrorSummary(log)) as Rec

describe('classifyMergeFailure reads FAILED_PHASES first', () => {
  it('a passing oxfmt check + failing fast suites is fast-test, never oxfmt', () => {
    const log = gateLog([
      ['PASS', 'static checks (34/34)'],
      ['PASS', 'typecheck'],
      ['FAIL', FAST],
    ])
    assert.deepEqual(classify(log), { repairable: true, reason: 'fast-test' })
  })

  it('Markdown formatting alone (fail-fast collateral aside) is oxfmt; a mixed bounce is not', () => {
    assert.deepEqual(classify(gateLog([['FAIL', MARKDOWN]])), { repairable: true, reason: 'oxfmt' })
    const collateral = gateLog([
      ['FAIL', OXFMT],
      ['ABORTED', 'static: clone & safety-primitive dedup ratchet'],
      ['KILLED', `fast behavioral suites (fail-fast after '${OXFMT.slice(8)}')`],
    ])
    assert.equal(classify(collateral).reason, 'oxfmt')
    const mixed = gateLog([
      ['FAIL', OXFMT],
      ['FAIL', 'typecheck'],
    ])
    assert.equal(classify(mixed).reason, 'tsc')
    const other = gateLog([['FAIL', 'static: run-scoped state ratchet']])
    assert.deepEqual(classify(other), { repairable: true, reason: 'static-other' })
    const kernel = gateLog([['FAIL', 'static: confirmation-kernel review']])
    assert.deepEqual(classify(kernel), { repairable: false, reason: 'kernel-review' })
  })

  it('the summary keeps the FAILED_PHASES line even under > 60 trailing signal lines', () => {
    const tail = Array.from({ length: 90 }, (_, i) => `not ok ${i} - tests/t${i}.test.ts`)
    const log = gateLog([['FAIL', MARKDOWN]], { [MARKDOWN]: tail })
    const summary = results.extractMergeErrorSummary(log)
    assert.ok(summary.split('\n').length <= 60)
    assert.match(summary, /^worker-gate: FAILED_PHASES=static: Markdown formatting$/m)
    assert.equal(results.classifyMergeFailure(summary).reason, 'oxfmt')
  })
})

describe('runAutoRepair formatting bounces', () => {
  const row = (log: string) => ({
    stream: 's',
    branch: 'agents/s',
    exit: 1,
    detail: 'merge-failed',
    merge: {
      exit: 1,
      line: 'merge-stream: GATE_FAILED',
      summary: results.extractMergeErrorSummary(log),
    },
  })
  const rebase = async () => ({ ok: true, conflict: false, note: 'rebased onto main' })

  it('a fast-test bounce hands the failing phase tail to the LLM repair and never reformats', async () => {
    const log = gateLog(
      [
        ['PASS', 'static checks (34/34)'],
        ['FAIL', FAST],
      ],
      {
        [FAST]: ['not ok 3 - tests/widget.test.ts', 'first-failing-test: tests/widget.test.ts'],
      },
    )
    const prompts: string[] = []
    const out = await dag.runAutoRepair(row(log), {
      attempts: 1,
      mainRedLocked: () => false,
      rebase,
      reformat: () => assert.fail('fast-test bounces are never reformatted'),
      remerge: () => assert.fail('fast-test bounces need a worker'),
      redispatch: async (_r: unknown, p: string) => (prompts.push(p), { exit: 0, detail: null }),
    })
    assert.equal(out.exit, 0)
    assert.match(prompts[0], /reason: fast-test/)
    assert.match(
      prompts[0],
      /Failing worker-gate phases[^]*FAIL fast behavioral suites[^]*widget\.test/,
    )
  })

  it('an unfixable formatting bounce (legacy long lines) still falls back to one worker', async () => {
    const said: string[] = []
    const out = await dag.runAutoRepair(row(gateLog([['FAIL', OXFMT]])), {
      attempts: 1,
      mainRedLocked: () => false,
      rebase,
      say: (l: string) => said.push(l),
      reformat: async () => ({ fixed: false, reason: 'legacy-lines-only' }),
      remerge: () => assert.fail('nothing was fixed: no bare re-merge'),
      redispatch: async () => ({ exit: 0, detail: null }),
    })
    assert.equal(out.exit, 0)
    assert.ok(
      said.includes('[kovo-dispatch] AUTO_REPAIR_OXFMT job=s fixed=0 reason=legacy-lines-only'),
    )
  })
})

/** Repo whose `main` carries the real gate config; `agents/s` (own worktree) drifts code + Markdown. */
function driftedBranch() {
  const root = tmp()
  const repo = join(root, 'repo')
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  git(root, 'init', '-q', '-b', 'main', repo)
  git(repo, 'config', 'user.email', 't@example.invalid')
  git(repo, 'config', 'user.name', 'test')
  for (const rel of ['.oxfmtrc.json', 'scripts/check-oxfmt-changed.mjs'])
    copyFileSync(join(REPO_ROOT, rel), join(repo, rel))
  writeFileSync(join(repo, 'scripts/kernel-manifest.json'), '{"files":[]}\n')
  writeFileSync(join(repo, 'README.md'), '# r\n')
  writeFileSync(join(repo, '.gitignore'), 'node_modules\n')
  git(repo, 'add', '-A')
  git(repo, 'commit', '-q', '-m', 'base')
  const wt = join(root, 'wt')
  git(repo, 'worktree', 'add', '-q', '-b', 'agents/s', wt)
  symlinkSync(join(REPO_ROOT, 'node_modules'), join(wt, 'node_modules'))
  mkdirSync(join(wt, 'docs'))
  mkdirSync(join(wt, '.agents'))
  writeFileSync(join(wt, 'scripts/x.ts'), 'export const x = {a:1,b:"two"}\n')
  writeFileSync(join(wt, 'docs/n.md'), '# N\n\n* one\n* two\n')
  writeFileSync(join(wt, '.agents/rule.md'), '# R\n\n* agent doc\n')
  git(wt, 'add', '-A')
  git(wt, 'commit', '-q', '-m', 'feat: drift')
  return { repo, wt }
}
const oxfmtDifferent = (wt: string, files: string[]) => {
  try {
    execFileSync(join(wt, 'node_modules/.bin/oxfmt'), ['--list-different', '--', ...files], {
      cwd: wt,
      encoding: 'utf8',
    })
    return []
  } catch (err) {
    return String((err as { stdout?: string }).stdout ?? '')
      .split('\n')
      .filter(Boolean)
  }
}

describe('deterministic $0 oxfmt (real check-oxfmt-changed + oxfmt)', () => {
  it('PRE_GATE_OXFMT formats drifted .ts and .md files, never agent docs', () => {
    const { wt } = driftedBranch()
    const said: string[] = []
    const job = { stream: 's', mode: 'implement', branch: 'agents/s', localWorktree: wt }
    const r = results.runPreGateOxfmtAll(job, {
      env: process.env,
      say: (l: string) => said.push(l),
    })
    assert.deepEqual([r.fixed, r.reason, r.files], [true, null, ['docs/n.md', 'scripts/x.ts']])
    assert.match(said.at(-1)!, /PRE_GATE_OXFMT job=s fixed=1 files=2/)
    assert.equal(git(wt, 'log', '-1', '--format=%s'), results.PRE_GATE_OXFMT_MSG)
    assert.deepEqual(oxfmtDifferent(wt, ['docs/n.md', 'scripts/x.ts']), [])
    assert.equal(readFileSync(join(wt, 'docs/n.md'), 'utf8'), '# N\n\n- one\n- two\n')
    assert.equal(readFileSync(join(wt, '.agents/rule.md'), 'utf8'), '# R\n\n* agent doc\n')
    assert.equal(git(wt, 'status', '--porcelain'), '')
  })

  it('a Markdown-formatting merge bounce is reformatted and re-merged with zero LLM repair spawns', async () => {
    const { repo, wt } = driftedBranch()
    const merges: string[][] = []
    const said: string[] = []
    const plan = {
      repoRoot: repo,
      baseSha: git(repo, 'rev-parse', 'main'),
      mergeLock: join(repo, '..', 'lock'),
      timeoutSec: null,
      jobs: [{ stream: 's', local: { worktree: wt } }],
    }
    const log = gateLog([['FAIL', MARKDOWN]], { [MARKDOWN]: ['docs/n.md (0ms)'] })
    const out = await dag.repairMergeFailedRow(
      {
        stream: 's',
        branch: 'agents/s',
        model: 'opus',
        exit: 1,
        detail: 'merge-failed',
        merge: {
          exit: 1,
          line: 'merge-stream: GATE_FAILED',
          summary: results.extractMergeErrorSummary(log),
        },
      },
      {
        plan,
        attempts: 2,
        env: { ...process.env, KOVO_GATE_STATE_DIR: join(repo, '..', 'gate') },
        say: (l: string) => said.push(l),
        git: results.defaultGit,
        rebaseStream: () => ({ ok: true, conflict: false, note: 'rebased onto main' }),
        mergeDeps: {
          spawn: (cmd: string, args: string[]) => (
            merges.push([cmd, ...args]),
            { status: 0, stdout: 'merge-stream: PASS', stderr: '' }
          ),
        },
        dispatchRepair: () => assert.fail('a formatting-only bounce never spawns an LLM repair'),
      },
    )
    assert.deepEqual([out.exit, out.repaired, out.detail], [0, 1, null])
    assert.ok(said.includes('[kovo-dispatch] AUTO_REPAIR job=s attempt=1/2 reason=oxfmt'))
    assert.ok(said.includes('[kovo-dispatch] AUTO_REPAIR_OXFMT job=s fixed=1'))
    assert.deepEqual(merges, [
      ['bash', 'scripts/merge-stream.sh', 'agents/s', '--remote-gate', 'auto'],
    ])
    assert.equal(git(repo, 'log', '-1', '--format=%s', 'agents/s'), results.PRE_GATE_OXFMT_MSG)
    assert.deepEqual(oxfmtDifferent(wt, ['docs/n.md', 'scripts/x.ts']), [])
  })
})
